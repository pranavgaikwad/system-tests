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
	"github.com/medik8s/system-tests/tests/snr-operator/internal/snrparams"

	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// The trusted-namespace boundary spec (RHWA-2455) verifies the CVE-2026-133354
// fix on the SNR 5.8 stream: a controller-side check ignores
// SelfNodeRemediation CRs outside the operator namespace and the
// openshift-workload-availability* prefix, in both the manager role and the
// agent role. An ignored CR gets no conditions, no phase, and no events, while
// an identical trusted CR is actively processed by the manager.
//
// The trusted positive control is nondestructive: the CR names a synthetic
// node, so the manager writes its node-not-found conditions and never reaches
// the finalizer or reboot stages, and no agent ever matches the CR. The
// destructive trusted remediation cycle stays covered by the worker and
// master remediation specs (reportxml.ID("52416") and siblings) in the same
// lanes, and the peer-health behaviour of foreign CRs is covered by the
// peer-health boundary spec in this suite.

var _ = Describe("SNR Trusted-Namespace Boundary",
	Ordered,
	ContinueOnFailure,
	Label(labels.OperatorSNR, snrparams.Label), func() {
		var ctx context.Context

		BeforeAll(func() {
			ctx = context.Background()

			By("Verifying SNR controller-manager deployment is ready")

			snrDeployment, err := deployment.Pull(
				APIClient, snrparams.OperatorDeploymentName, medik8sparams.OperatorNs)
			Expect(err).ToNot(HaveOccurred(), "Failed to get SNR deployment")
			Expect(snrDeployment.IsReady(medik8sparams.DefaultTimeout)).To(BeTrue(),
				"SNR deployment is not Ready")

			By("Verifying the boundary node name matches no cluster node")

			node := &corev1.Node{}
			err = APIClient.Get(ctx, client.ObjectKey{Name: snrparams.BoundaryNodeName}, node)
			Expect(k8serrors.IsNotFound(err)).To(BeTrue(),
				"Test requires %q to not be a real node name -- a matching node would make the "+
					"agent on it self-fence",
				snrparams.BoundaryNodeName)

			By("Pre-cleaning the stale boundary tenant namespace from previous runs")

			Expect(helpers.DeleteNamespaceAndWait(ctx, APIClient, snrparams.BoundaryTenantNamespace,
				medik8sparams.DefaultTimeout, snrparams.DefaultPollInterval)).To(Succeed(),
				"Stale namespace %q must be fully removed before the boundary spec recreates it",
				snrparams.BoundaryTenantNamespace)

			By("Creating the tenant namespace outside the trusted set")

			Expect(helpers.EnsureLabeledNamespace(ctx, APIClient,
				snrparams.BoundaryTenantNamespace)).To(Succeed(),
				"Failed to create boundary namespace %q", snrparams.BoundaryTenantNamespace)

			By("Pre-cleaning stale boundary CRs from previous runs")

			for _, namespace := range []string{
				medik8sparams.OperatorNs,
				snrparams.BoundaryTenantNamespace,
			} {
				helpers.DeleteRemediationCR(ctx, APIClient, snrGVK,
					snrparams.BoundaryNodeName, namespace, snrparams.DefaultPollInterval,
					snrparams.RemediationCRDeletionTimeout, GinkgoWriter.Printf)
			}

			DeferCleanup(func() {
				By("DeferCleanup: removing the boundary CRs and the tenant namespace")

				for _, namespace := range []string{
					medik8sparams.OperatorNs,
					snrparams.BoundaryTenantNamespace,
				} {
					helpers.DeleteRemediationCR(ctx, APIClient, snrGVK,
						snrparams.BoundaryNodeName, namespace, snrparams.DefaultPollInterval,
						snrparams.RemediationCRDeletionTimeout, GinkgoWriter.Printf)
				}

				if err := helpers.DeleteNamespaceAndWait(ctx, APIClient,
					snrparams.BoundaryTenantNamespace,
					medik8sparams.DefaultTimeout, snrparams.DefaultPollInterval); err != nil {
					GinkgoWriter.Printf("Warning: failed to remove namespace %q: %v\n",
						snrparams.BoundaryTenantNamespace, err)
				}
			})
		})

		It("Verify a tenant-namespace SelfNodeRemediation is ignored while the identical "+
			"operator-namespace CR is processed",
			reportxml.ID("2455"),
			Label(
				labels.OperatorSNR,
				labels.TierSmoke,
				labels.DisruptionNonDestructive,
				labels.PlatformAny,
				labels.ComponentRemediation,
				labels.FrequencyPresubmit,
				labels.StabilityCandidate,
			), func() {
				By("Creating the trusted SelfNodeRemediation in the operator namespace")

				trustedSNR := buildBoundarySNRCR(medik8sparams.OperatorNs, snrparams.BoundaryNodeName)
				Expect(APIClient.Create(ctx, trustedSNR)).To(Succeed(),
					"Trusted SelfNodeRemediation must be admitted")

				By("Verifying the manager processes the trusted CR: node-not-found conditions " +
					"and event appear")

				assertSNRProcessed(ctx, medik8sparams.OperatorNs, snrparams.BoundaryNodeName)

				By("Creating the identical SelfNodeRemediation in the tenant namespace")

				foreignSNR := buildBoundarySNRCR(snrparams.BoundaryTenantNamespace,
					snrparams.BoundaryNodeName)
				Expect(APIClient.Create(ctx, foreignSNR)).To(Succeed(),
					"Tenant SelfNodeRemediation must be admitted: the reduced fix guards at "+
						"reconcile time, not at admission")

				By("Watching the tenant CR: no conditions, no phase, no finalizer, and no events " +
					"may appear")

				Consistently(func() error {
					return assertSNRIgnored(ctx, snrparams.BoundaryTenantNamespace,
						snrparams.BoundaryNodeName)
				}, medik8sparams.BoundaryObservationTimeout, snrparams.DefaultPollInterval).Should(Succeed(),
					"Tenant-namespace SelfNodeRemediation %s/%s must stay completely inert: the "+
						"identical CR in %q is actively processed, so only the namespace differs",
					snrparams.BoundaryTenantNamespace, snrparams.BoundaryNodeName,
					medik8sparams.OperatorNs)

				By("Deleting both CRs and verifying neither is held by a finalizer")

				for _, snrCR := range []*unstructured.Unstructured{trustedSNR, foreignSNR} {
					Expect(APIClient.Delete(ctx, snrCR)).To(Succeed())
					Eventually(func() error {
						return snrCRGone(ctx, snrCR)
					}, snrparams.RemediationCRDeletionTimeout, snrparams.DefaultPollInterval).Should(Succeed(),
						"SelfNodeRemediation %s/%s must delete without a held finalizer",
						snrCR.GetNamespace(), snrCR.GetName())
				}
			})
	})

// buildBoundarySNRCR builds an empty-spec SelfNodeRemediation CR in an
// explicit namespace. The CR name is the node it targets. Named distinctly
// from buildSNRCRInNamespace (rhwa-system-tests#174) to stay
// collision-free whichever merges first.
func buildBoundarySNRCR(namespace, name string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": snrparams.CRDGroup + "/" + snrparams.CRDVersion,
			"kind":       "SelfNodeRemediation",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
			},
		},
	}
}

// assertSNRProcessed verifies a trusted SNR CR reached its node-not-found
// terminal state: the Processing and Succeeded conditions carry the
// RemediationSkippedNodeNotFound reason and the RemediationCannotStart warning
// event was recorded against the CR.
func assertSNRProcessed(ctx context.Context, namespace, name string) {
	Eventually(func() error {
		state, err := helpers.FetchCRProcessingState(ctx, APIClient, EventsClient, snrGVK,
			namespace, name)
		if err != nil {
			return err
		}

		if reason := helpers.CRConditionReason(state, snrparams.SNRConditionProcessing); reason !=
			snrparams.SNRReasonNodeNotFound {
			return fmt.Errorf("Processing condition reason is %q, want %q", reason,
				snrparams.SNRReasonNodeNotFound)
		}

		if reason := helpers.CRConditionReason(state, snrparams.SNRConditionSucceeded); reason !=
			snrparams.SNRReasonNodeNotFound {
			return fmt.Errorf("Succeeded condition reason is %q, want %q", reason,
				snrparams.SNRReasonNodeNotFound)
		}

		if err := helpers.WaitForEvents(ctx, EventsClient, helpers.InvolvedObjectRef{
			Kind: snrGVK.Kind, Name: name, Namespace: namespace,
		}, []helpers.EventExpectation{
			{Reason: snrparams.SNREventRemediationCannotStart, Type: corev1.EventTypeWarning},
		}, medik8sparams.DefaultTimeout, snrparams.DefaultPollInterval); err != nil {
			return err
		}

		return nil
	}, medik8sparams.BoundaryProcessingTimeout, snrparams.DefaultPollInterval).Should(Succeed(),
		"SelfNodeRemediation %s/%s must be processed to its node-not-found terminal state",
		namespace, name)
}

// assertSNRIgnored verifies an SNR CR the operator must ignore carries none of
// the signs of processing: no finalizer, no status conditions, no phase, and
// no events.
func assertSNRIgnored(ctx context.Context, namespace, name string) error {
	state, err := helpers.FetchCRProcessingState(ctx, APIClient, EventsClient, snrGVK,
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

	if state.Phase != "" {
		return fmt.Errorf("CR %s/%s has status phase %q but must stay untouched", namespace, name,
			state.Phase)
	}

	if state.EventCount > 0 {
		return fmt.Errorf("CR %s/%s has %d events but must stay untouched", namespace, name,
			state.EventCount)
	}

	return nil
}

// snrCRGone returns nil once the CR is gone from the API server.
func snrCRGone(ctx context.Context, cr *unstructured.Unstructured) error {
	current := cr.DeepCopy()
	err := APIClient.Get(ctx, client.ObjectKey{
		Namespace: cr.GetNamespace(), Name: cr.GetName(),
	}, current)
	if k8serrors.IsNotFound(err) {
		return nil
	}

	if err != nil {
		return err
	}

	return fmt.Errorf("CR %s/%s still exists", cr.GetNamespace(), cr.GetName())
}
