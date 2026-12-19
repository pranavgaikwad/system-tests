package tests

import (
	"context"
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/rh-ecosystem-edge/eco-goinfra/pkg/deployment"
	"github.com/rh-ecosystem-edge/eco-goinfra/pkg/reportxml"

	"github.com/medik8s/system-tests/tests/internal/helpers"
	"github.com/medik8s/system-tests/tests/internal/labels"
	. "github.com/medik8s/system-tests/tests/internal/medik8sinittools"
	"github.com/medik8s/system-tests/tests/internal/medik8sparams"
	"github.com/medik8s/system-tests/tests/mdr-operator/internal/mdrparams"

	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// The trusted-namespace boundary spec (RHWA-2455) verifies the CVE-2026-133354
// fix on the MDR 5.8 stream: a controller-side check ignores
// MachineDeletionRemediation CRs outside the trusted namespaces. The trusted
// set for MDR is the operator namespace, every
// openshift-workload-availability* namespace, and -- as the operator-specific
// exception -- the openshift-machine-api namespace, where MachineHealthCheck
// creates its remediation requests. An ignored CR gets no conditions and no
// events, while an identical trusted CR is processed.
//
// The trusted positive control is nondestructive: every CR names a synthetic
// node, so the controller writes its node-not-found conditions without ever
// looking up or deleting a Machine. The destructive trusted remediation cycle
// stays covered by the NHC-triggered MDR spec (reportxml.ID("66138")) in the
// same lanes.

var _ = Describe("MDR Trusted-Namespace Boundary",
	Ordered,
	ContinueOnFailure,
	Label(labels.OperatorMDR, mdrparams.Label), func() {
		var ctx context.Context

		BeforeAll(func() {
			ctx = context.Background()

			By("Verifying MDR deployment is ready")

			mdrDeployment, err := deployment.Pull(
				APIClient, mdrparams.OperatorDeploymentName, medik8sparams.OperatorNs)
			Expect(err).ToNot(HaveOccurred(), "Failed to get MDR deployment")
			Expect(mdrDeployment.IsReady(medik8sparams.DefaultTimeout)).To(BeTrue(),
				"MDR deployment is not Ready")

			By("Verifying the boundary node name matches no cluster node")

			node := &corev1.Node{}
			err = APIClient.Get(ctx, client.ObjectKey{Name: mdrparams.MDRBoundaryTestName}, node)
			Expect(k8serrors.IsNotFound(err)).To(BeTrue(),
				"Test requires %q to not be a real node name -- a matching node would make MDR "+
					"look up and delete its Machine",
				mdrparams.MDRBoundaryTestName)

			By("Pre-cleaning the stale boundary tenant namespace from previous runs")

			Expect(helpers.DeleteNamespaceAndWait(ctx, APIClient, mdrparams.BoundaryTenantNamespace,
				medik8sparams.DefaultTimeout, mdrparams.DefaultPollInterval)).To(Succeed(),
				"Stale namespace %q must be fully removed before the boundary spec recreates it",
				mdrparams.BoundaryTenantNamespace)

			By("Creating the tenant namespace outside the trusted set")

			Expect(helpers.EnsureLabeledNamespace(ctx, APIClient,
				mdrparams.BoundaryTenantNamespace)).To(Succeed(),
				"Failed to create boundary namespace %q", mdrparams.BoundaryTenantNamespace)

			By("Pre-cleaning stale boundary CRs from previous runs")

			for _, namespace := range []string{
				medik8sparams.OperatorNs,
				mdrparams.MachineAPINamespace,
				mdrparams.BoundaryTenantNamespace,
			} {
				helpers.DeleteRemediationCR(ctx, APIClient, mdrBoundaryGVK(),
					mdrparams.MDRBoundaryTestName, namespace, mdrparams.DefaultPollInterval,
					mdrparams.RemediationCRDeletionTimeout, GinkgoWriter.Printf)
			}

			DeferCleanup(func() {
				By("DeferCleanup: removing the boundary CRs and the tenant namespace")

				for _, namespace := range []string{
					medik8sparams.OperatorNs,
					mdrparams.MachineAPINamespace,
					mdrparams.BoundaryTenantNamespace,
				} {
					helpers.DeleteRemediationCR(ctx, APIClient, mdrBoundaryGVK(),
						mdrparams.MDRBoundaryTestName, namespace, mdrparams.DefaultPollInterval,
						mdrparams.RemediationCRDeletionTimeout, GinkgoWriter.Printf)
				}

				if err := helpers.DeleteNamespaceAndWait(ctx, APIClient,
					mdrparams.BoundaryTenantNamespace,
					medik8sparams.DefaultTimeout, mdrparams.DefaultPollInterval); err != nil {
					GinkgoWriter.Printf("Warning: failed to remove namespace %q: %v\n",
						mdrparams.BoundaryTenantNamespace, err)
				}
			})
		})

		It("Verify a tenant-namespace MachineDeletionRemediation is ignored while copies in the "+
			"operator namespace and openshift-machine-api are processed",
			reportxml.ID("2455"),
			Label(
				labels.OperatorMDR,
				labels.TierSmoke,
				labels.DisruptionNonDestructive,
				labels.PlatformAny,
				labels.ComponentRemediation,
				labels.FrequencyPresubmit,
				labels.StabilityCandidate,
			), func() {
				By("Creating the trusted MachineDeletionRemediation in the operator namespace")

				trustedMDR := buildMDRInNamespace(medik8sparams.OperatorNs, mdrparams.MDRBoundaryTestName)
				Expect(APIClient.Create(ctx, trustedMDR)).To(Succeed(),
					"Trusted MachineDeletionRemediation must be admitted")

				By("Verifying the controller processes the trusted CR: node-not-found conditions " +
					"and event appear")

				assertMDRProcessed(ctx, medik8sparams.OperatorNs, mdrparams.MDRBoundaryTestName)

				By("Creating the identical MachineDeletionRemediation in openshift-machine-api")

				machineAPIErr := APIClient.Create(ctx, buildMDRInNamespace(
					mdrparams.MachineAPINamespace, mdrparams.MDRBoundaryTestName))
				Expect(machineAPIErr).To(Succeed(),
					"MachineDeletionRemediation in %q must be admitted: the boundary fix keeps "+
						"this namespace trusted because MachineHealthCheck creates its "+
						"remediation requests here",
					mdrparams.MachineAPINamespace)

				By("Verifying the controller honors the openshift-machine-api request")

				assertMDRProcessed(ctx, mdrparams.MachineAPINamespace, mdrparams.MDRBoundaryTestName)

				By("Creating the identical MachineDeletionRemediation in the tenant namespace")

				foreignMDR := buildMDRInNamespace(mdrparams.BoundaryTenantNamespace,
					mdrparams.MDRBoundaryTestName)
				Expect(APIClient.Create(ctx, foreignMDR)).To(Succeed(),
					"Tenant MachineDeletionRemediation must be admitted: the reduced fix guards "+
						"at reconcile time, not at admission")

				By("Watching the tenant CR: no conditions and no events may appear")

				Consistently(func() error {
					return assertMDRIgnored(ctx, mdrparams.BoundaryTenantNamespace,
						mdrparams.MDRBoundaryTestName)
				}, medik8sparams.BoundaryObservationTimeout, mdrparams.DefaultPollInterval).Should(Succeed(),
					"Tenant-namespace MachineDeletionRemediation %s/%s must stay completely "+
						"inert: identical CRs in %q and %q are actively processed, so only the "+
						"namespace differs",
					mdrparams.BoundaryTenantNamespace, mdrparams.MDRBoundaryTestName,
					medik8sparams.OperatorNs, mdrparams.MachineAPINamespace)

				By("Deleting all three CRs and verifying none is held by a finalizer")

				for _, namespace := range []string{
					medik8sparams.OperatorNs,
					mdrparams.MachineAPINamespace,
					mdrparams.BoundaryTenantNamespace,
				} {
					cr := buildMDRInNamespace(namespace, mdrparams.MDRBoundaryTestName)
					Expect(APIClient.Delete(ctx, cr)).To(Succeed())
					Eventually(func() error {
						return mdrCRGone(ctx, namespace, mdrparams.MDRBoundaryTestName)
					}, mdrparams.RemediationCRDeletionTimeout, mdrparams.DefaultPollInterval).Should(Succeed(),
						"MachineDeletionRemediation %s/%s must delete without a held finalizer",
						namespace, mdrparams.MDRBoundaryTestName)
				}
			})
	})

// mdrBoundaryGVK returns the GroupVersionKind of the MachineDeletionRemediation CRD.
func mdrBoundaryGVK() schema.GroupVersionKind {
	return schema.GroupVersionKind{
		Group:   mdrparams.CRDGroup,
		Version: mdrparams.CRDVersion,
		Kind:    "MachineDeletionRemediation",
	}
}

// buildMDRInNamespace builds an empty-spec MachineDeletionRemediation CR in an
// explicit namespace. The CR name is the node it targets.
func buildMDRInNamespace(namespace, name string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": mdrparams.CRDGroup + "/" + mdrparams.CRDVersion,
			"kind":       "MachineDeletionRemediation",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
			},
			"spec": map[string]interface{}{},
		},
	}
}

// assertMDRProcessed verifies a trusted MDR CR reached its node-not-found
// terminal state: the Processing and Succeeded conditions carry the
// RemediationCannotStartNodeNotFound reason and the RemediationCannotStart
// warning event was recorded against the CR.
func assertMDRProcessed(ctx context.Context, namespace, name string) {
	Eventually(func() error {
		state, err := helpers.FetchCRProcessingState(ctx, APIClient, EventsClient, mdrBoundaryGVK(),
			namespace, name)
		if err != nil {
			return err
		}

		if reason := helpers.CRConditionReason(state, mdrparams.ProcessingConditionType); reason !=
			mdrparams.ConditionReasonNodeNotFound {
			return fmt.Errorf("Processing condition reason is %q, want %q", reason,
				mdrparams.ConditionReasonNodeNotFound)
		}

		if reason := helpers.CRConditionReason(state, mdrparams.SucceededConditionType); reason !=
			mdrparams.ConditionReasonNodeNotFound {
			return fmt.Errorf("Succeeded condition reason is %q, want %q", reason,
				mdrparams.ConditionReasonNodeNotFound)
		}

		if err := helpers.WaitForEvents(ctx, EventsClient, helpers.InvolvedObjectRef{
			Kind: "MachineDeletionRemediation", Name: name, Namespace: namespace,
		}, []helpers.EventExpectation{
			{
				Reason:        mdrparams.MDREventRemediationCannotStart,
				Type:          corev1.EventTypeWarning,
				MessageSubstr: mdrparams.MDREventTargetNodeFailedMessage,
			},
		}, medik8sparams.DefaultTimeout, mdrparams.DefaultPollInterval); err != nil {
			return err
		}

		return nil
	}, medik8sparams.BoundaryProcessingTimeout, mdrparams.DefaultPollInterval).Should(Succeed(),
		"MachineDeletionRemediation %s/%s must be processed to its node-not-found terminal state",
		namespace, name)
}

// assertMDRIgnored verifies an MDR CR the operator must ignore carries none of
// the signs of processing: no finalizer, no status conditions, and no events.
func assertMDRIgnored(ctx context.Context, namespace, name string) error {
	state, err := helpers.FetchCRProcessingState(ctx, APIClient, EventsClient, mdrBoundaryGVK(),
		namespace, name)
	if err != nil {
		return err
	}

	if len(state.Finalizers) > 0 {
		return fmt.Errorf("CR %s/%s has finalizers %v but must stay untouched", namespace, name,
			state.Finalizers)
	}

	if len(state.Conditions) > 0 {
		return fmt.Errorf("CR %s/%s has status conditions %v but must stay untouched", namespace,
			name, state.Conditions)
	}

	if state.EventCount > 0 {
		return fmt.Errorf("CR %s/%s has %d events but must stay untouched", namespace, name,
			state.EventCount)
	}

	return nil
}

// mdrCRGone returns nil once the CR is gone from the API server.
func mdrCRGone(ctx context.Context, namespace, name string) error {
	cr := &unstructured.Unstructured{}
	cr.SetGroupVersionKind(mdrBoundaryGVK())
	err := APIClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, cr)
	if k8serrors.IsNotFound(err) {
		return nil
	}

	if err != nil {
		return err
	}

	return fmt.Errorf("CR %s/%s still exists", namespace, name)
}
