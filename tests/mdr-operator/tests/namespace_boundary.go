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
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// The trusted-namespace boundary spec (RHWA-2455) verifies the CVE-2026-133354
// fix on the MDR 5.8 stream: a controller-side check ignores
// MachineDeletionRemediation CRs outside the trusted namespaces. The trusted
// set for MDR is the operator namespace, every
// openshift-workload-availability or openshift-workload-availability-* namespace,
// and the exact openshift-machine-api namespace, where MachineHealthCheck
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

			Expect(helpers.DeleteRemediationCR(ctx, APIClient, mdrGVK,
				mdrparams.MDRBoundaryTestName, mdrparams.MachineAPINamespace, mdrparams.DefaultPollInterval,
				mdrparams.RemediationCRDeletionTimeout, GinkgoWriter.Printf)).To(BeTrue(),
				"Stale machine-api boundary CR must be gone")

			DeferCleanup(func() {
				By("DeferCleanup: removing the boundary CRs and the tenant namespace")

				for _, namespace := range []string{
					mdrparams.MachineAPINamespace,
					mdrparams.BoundaryTenantNamespace,
				} {
					helpers.DeleteRemediationCR(ctx, APIClient, mdrGVK,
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

		It("Verify a tenant-namespace MachineDeletionRemediation is ignored while the copy in "+
			"openshift-machine-api is processed",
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
				By("Creating the trusted MachineDeletionRemediation in openshift-machine-api")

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
					return helpers.CheckCRIgnored(ctx, APIClient, EventsClient, mdrGVK,
						mdrparams.BoundaryTenantNamespace, mdrparams.MDRBoundaryTestName)
				}, medik8sparams.BoundaryObservationTimeout, mdrparams.DefaultPollInterval).Should(Succeed(),
					"Tenant-namespace MachineDeletionRemediation %s/%s must stay completely "+
						"inert: the identical CR in %q is actively processed, so only the "+
						"namespace differs",
					mdrparams.BoundaryTenantNamespace, mdrparams.MDRBoundaryTestName,
					mdrparams.MachineAPINamespace)

				By("Deleting both CRs and verifying neither is held by a finalizer")

				for _, namespace := range []string{
					mdrparams.MachineAPINamespace,
					mdrparams.BoundaryTenantNamespace,
				} {
					Expect(helpers.DeleteRemediationCR(ctx, APIClient, mdrGVK,
						mdrparams.MDRBoundaryTestName, namespace, mdrparams.DefaultPollInterval,
						mdrparams.RemediationCRDeletionTimeout, GinkgoWriter.Printf)).To(BeTrue(),
						"MachineDeletionRemediation %s/%s must delete without a held finalizer",
						namespace, mdrparams.MDRBoundaryTestName)
				}
			})
	})

// buildMDRInNamespace builds an empty-spec MachineDeletionRemediation CR in an
// explicit namespace. The CR name is the node it targets.
func buildMDRInNamespace(namespace, name string) *unstructured.Unstructured {
	resource := buildMDR(name)
	resource.SetNamespace(namespace)

	return resource
}

// assertMDRProcessed verifies a trusted MDR CR reached its node-not-found
// terminal state: the Processing and Succeeded conditions carry the
// RemediationCannotStartNodeNotFound reason and the RemediationCannotStart
// warning event was recorded against the CR.
func assertMDRProcessed(ctx context.Context, namespace, name string) {
	Eventually(func() error {
		state, err := helpers.FetchCRProcessingState(ctx, APIClient, EventsClient, mdrGVK,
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
	}, medik8sparams.DefaultTimeout, mdrparams.DefaultPollInterval).Should(Succeed(),
		"MachineDeletionRemediation %s/%s must be processed to its node-not-found terminal state",
		namespace, name)
}
