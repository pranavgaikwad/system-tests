package tests

import (
	"context"
	"fmt"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/rh-ecosystem-edge/eco-goinfra/pkg/deployment"
	"github.com/rh-ecosystem-edge/eco-goinfra/pkg/reportxml"

	"github.com/medik8s/system-tests/tests/far-operator/internal/farparams"
	"github.com/medik8s/system-tests/tests/internal/helpers"
	"github.com/medik8s/system-tests/tests/internal/labels"
	. "github.com/medik8s/system-tests/tests/internal/medik8sinittools"
	"github.com/medik8s/system-tests/tests/internal/medik8sparams"

	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// The trusted-namespace boundary specs (RHWA-2455) verify the CVE-2026-133354
// fix on the FAR 5.8 stream: a controller-side check ignores
// FenceAgentsRemediation and FenceAgentsRemediationTemplate CRs outside the
// operator namespace and the openshift-workload-availability* prefix. An
// ignored CR gets no conditions, no events, and no finalizer, while an
// identical trusted CR is actively processed.
//
// Both trusted positive controls are nondestructive: the trusted remediation
// names a synthetic node, so the reconciler writes its node-not-found
// conditions without ever executing a fence agent, and the trusted template
// runs fence-agent status validation against an unreachable TEST-NET-1
// address, which fails harmlessly inside the manager container. The
// destructive trusted remediation cycle stays covered by the existing FAR
// specs (reportxml.ID("61229") and its siblings) in the same lanes.

var _ = Describe("FAR Trusted-Namespace Boundary",
	Ordered,
	ContinueOnFailure,
	Label(labels.OperatorFAR, farparams.Label), func() {
		var ctx context.Context

		BeforeAll(func() {
			ctx = context.Background()

			By("Verifying FAR controller deployment is ready")

			farDeployment, err := deployment.Pull(
				APIClient, farparams.OperatorDeploymentName, medik8sparams.OperatorNs)
			Expect(err).ToNot(HaveOccurred(), "Failed to get FAR deployment")
			Expect(farDeployment.IsReady(medik8sparams.DefaultTimeout)).To(BeTrue(),
				"FAR deployment is not Ready -- webhook will be unreachable")

			By("Waiting for the FAR admission webhook to be reachable")

			waitForFARWebhookReady(ctx)

			By("Verifying the boundary node name matches no cluster node")

			node := &corev1.Node{}
			err = APIClient.Get(ctx, client.ObjectKey{Name: farparams.BoundaryNodeName}, node)
			Expect(k8serrors.IsNotFound(err)).To(BeTrue(),
				"Test requires %q to not be a real node name -- a matching node would trigger fencing",
				farparams.BoundaryNodeName)

			By("Pre-cleaning stale boundary namespaces from previous runs")

			for _, namespace := range []string{
				farparams.BoundaryTenantNamespace,
				farparams.BoundaryPrefixNamespace,
			} {
				Expect(helpers.DeleteNamespaceAndWait(ctx, APIClient, namespace,
					medik8sparams.DefaultTimeout, farparams.DefaultPollInterval)).To(Succeed(),
					"Stale namespace %q must be fully removed before the boundary specs recreate it",
					namespace)
			}

			By("Creating the tenant namespace outside the trusted set and the prefix-trusted namespace")

			for _, namespace := range []string{
				farparams.BoundaryTenantNamespace,
				farparams.BoundaryPrefixNamespace,
			} {
				Expect(helpers.EnsureLabeledNamespace(ctx, APIClient, namespace)).To(Succeed(),
					"Failed to create boundary namespace %q", namespace)
			}

			DeferCleanup(func() {
				By("DeferCleanup: removing the boundary namespaces")

				for _, namespace := range []string{
					farparams.BoundaryTenantNamespace,
					farparams.BoundaryPrefixNamespace,
				} {
					if err := helpers.DeleteNamespaceAndWait(ctx, APIClient, namespace,
						medik8sparams.DefaultTimeout, farparams.DefaultPollInterval); err != nil {
						GinkgoWriter.Printf("Warning: failed to remove namespace %q: %v\n", namespace, err)
					}
				}
			})

			By("Pre-cleaning stale boundary CRs from previous runs")

			for _, namespace := range []string{
				medik8sparams.OperatorNs,
				farparams.BoundaryTenantNamespace,
				farparams.BoundaryPrefixNamespace,
			} {
				for _, gvk := range []schema.GroupVersionKind{farGVK, farTemplateGVK} {
					for _, name := range []string{
						farparams.BoundaryRemediationTestName,
						farparams.BoundaryTemplateName,
					} {
						helpers.DeleteRemediationCR(ctx, APIClient, gvk, name, namespace,
							farparams.DefaultPollInterval, farparams.RemediationCRDeletionTimeout,
							GinkgoWriter.Printf)
					}
				}
			}
		})

		It("Verify a tenant-namespace FenceAgentsRemediation is ignored while trusted copies "+
			"are processed",
			reportxml.ID("2455"),
			Label(
				labels.OperatorFAR,
				labels.TierSmoke,
				labels.DisruptionNonDestructive,
				labels.PlatformAny,
				labels.ComponentRemediation,
				labels.FrequencyPresubmit,
				labels.StabilityCandidate,
			), func() {
				By("Creating the trusted FenceAgentsRemediation in the operator namespace")

				trustedFAR := buildFARForNegativeTestInNamespace(medik8sparams.OperatorNs,
					farparams.BoundaryRemediationTestName)
				Expect(APIClient.Create(ctx, trustedFAR)).To(Succeed(),
					"Trusted FenceAgentsRemediation must be admitted")

				By("Verifying the controller processes the trusted CR: node-not-found conditions " +
					"and event appear")

				assertFARProcessed(ctx, medik8sparams.OperatorNs, farparams.BoundaryRemediationTestName)

				By("Creating the identical FenceAgentsRemediation in the prefix-trusted namespace")

				prefixFAR := buildFARForNegativeTestInNamespace(farparams.BoundaryPrefixNamespace,
					farparams.BoundaryRemediationTestName)
				Expect(APIClient.Create(ctx, prefixFAR)).To(Succeed(),
					"Prefix-trusted FenceAgentsRemediation must be admitted")

				By("Verifying the controller processes the prefix-namespace CR the same way")

				assertFARProcessed(ctx, farparams.BoundaryPrefixNamespace,
					farparams.BoundaryRemediationTestName)

				By("Creating the identical FenceAgentsRemediation in the tenant namespace")

				foreignFAR := buildFARForNegativeTestInNamespace(farparams.BoundaryTenantNamespace,
					farparams.BoundaryRemediationTestName)
				Expect(APIClient.Create(ctx, foreignFAR)).To(Succeed(),
					"Tenant FenceAgentsRemediation must be admitted: the reduced fix guards at "+
						"reconcile time, not at admission")

				By("Watching the tenant CR: no conditions, no events, and no finalizer may appear")

				Consistently(func() error {
					return assertFARIgnored(ctx, farparams.BoundaryTenantNamespace,
						farparams.BoundaryRemediationTestName)
				}, medik8sparams.BoundaryObservationTimeout, farparams.DefaultPollInterval).Should(Succeed(),
					"Tenant-namespace FenceAgentsRemediation %s/%s must stay completely inert: "+
						"identical CRs in %q and %q are actively processed, so only the namespace differs",
					farparams.BoundaryTenantNamespace, farparams.BoundaryRemediationTestName,
					medik8sparams.OperatorNs, farparams.BoundaryPrefixNamespace)

				By("Deleting all three CRs and verifying none is held by a finalizer")

				for _, farCR := range []*unstructured.Unstructured{trustedFAR, prefixFAR, foreignFAR} {
					Expect(APIClient.Delete(ctx, farCR)).To(Succeed())
					Eventually(func() error {
						return farCRGone(ctx, farCR)
					}, farparams.RemediationCRDeletionTimeout, farparams.DefaultPollInterval).Should(Succeed(),
						"FenceAgentsRemediation %s/%s must delete without a held finalizer",
						farCR.GetNamespace(), farCR.GetName())
				}
			})

		It("Verify a tenant-namespace FenceAgentsRemediationTemplate runs no fence agent "+
			"validation while the trusted template is validated",
			reportxml.ID("2455"),
			Label(
				labels.OperatorFAR,
				labels.TierSmoke,
				labels.DisruptionNonDestructive,
				labels.PlatformAny,
				labels.ComponentController,
				labels.FrequencyPresubmit,
				labels.StabilityCandidate,
			), func() {
				By("Creating the trusted FenceAgentsRemediationTemplate with status validation " +
					"for a synthetic node")

				trustedTemplate := buildFARTemplateInNamespace(medik8sparams.OperatorNs,
					farparams.BoundaryTemplateName)
				Expect(APIClient.Create(ctx, trustedTemplate)).To(Succeed(),
					"Trusted FenceAgentsRemediationTemplate must be admitted")

				By("Verifying the template reconciler validates the trusted template: the " +
					"validation condition appears with reason ValidationFailed for the unreachable BMC")

				Eventually(func() error {
					return assertTemplateValidationFinished(ctx, medik8sparams.OperatorNs,
						farparams.BoundaryTemplateName)
				}, medik8sparams.BoundaryProcessingTimeout, farparams.DefaultPollInterval).Should(Succeed(),
					"Trusted FenceAgentsRemediationTemplate %s/%s must reach condition %q with "+
						"reason %q: the fence agent status command must really run against the "+
						"unreachable TEST-NET-1 BMC",
					medik8sparams.OperatorNs, farparams.BoundaryTemplateName,
					farparams.FARConditionStatusValidationSucceeded, farparams.FARReasonValidationFailed)

				By("Creating the identical FenceAgentsRemediationTemplate in the tenant namespace")

				foreignTemplate := buildFARTemplateInNamespace(farparams.BoundaryTenantNamespace,
					farparams.BoundaryTemplateName)
				Expect(APIClient.Create(ctx, foreignTemplate)).To(Succeed(),
					"Tenant FenceAgentsRemediationTemplate must be admitted: the reduced fix "+
						"guards at reconcile time, not at admission")

				By("Watching the tenant template: no conditions and no validation errors may appear")

				Consistently(func() error {
					return assertFARIgnored(ctx, farparams.BoundaryTenantNamespace,
						farparams.BoundaryTemplateName)
				}, medik8sparams.BoundaryObservationTimeout, farparams.DefaultPollInterval).Should(Succeed(),
					"Tenant-namespace FenceAgentsRemediationTemplate %s/%s must stay completely "+
						"inert: the identical template in %q runs fence agent validation, so only "+
						"the namespace differs",
					farparams.BoundaryTenantNamespace, farparams.BoundaryTemplateName,
					medik8sparams.OperatorNs)

				By("Deleting both templates and verifying neither is held by a finalizer")

				for _, template := range []*unstructured.Unstructured{trustedTemplate, foreignTemplate} {
					Expect(APIClient.Delete(ctx, template)).To(Succeed())
					Eventually(func() error {
						return farCRGone(ctx, template)
					}, farparams.RemediationCRDeletionTimeout, farparams.DefaultPollInterval).Should(Succeed(),
						"FenceAgentsRemediationTemplate %s/%s must delete without a held finalizer",
						template.GetNamespace(), template.GetName())
				}
			})
	})

// buildFARForNegativeTestInNamespace builds a FAR CR whose name matches no node,
// so a trusted copy is processed to its node-not-found terminal state without
// executing any fence agent command.
func buildFARForNegativeTestInNamespace(namespace, name string) *unstructured.Unstructured {
	farCR := buildFARForNegativeTest(name, farparams.FenceAgentIPMI,
		ipmiSharedParams(nil), ipmiNodeParams(name))
	farCR.Object["metadata"].(map[string]interface{})["namespace"] = namespace

	return farCR
}

// buildFARTemplateInNamespace builds a FenceAgentsRemediationTemplate whose
// embedded spec matches the boundary remediation CR and whose
// statusValidationSample covers every named node.
func buildFARTemplateInNamespace(namespace, name string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "fence-agents-remediation.medik8s.io/v1alpha1",
			"kind":       "FenceAgentsRemediationTemplate",
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
			},
			"spec": map[string]interface{}{
				"statusValidationSample": farparams.FARStatusValidationSample,
				"template": map[string]interface{}{
					"spec": map[string]interface{}{
						"agent":               farparams.FenceAgentIPMI,
						"sharedparameters":    ipmiSharedParams(nil),
						"nodeparameters":      ipmiNodeParams(farparams.BoundaryNodeName),
						"retrycount":          farparams.FARCRRetryCount,
						"retryinterval":       farparams.FARCRRetryInterval,
						"timeout":             farparams.FARCRTimeout,
						"remediationStrategy": farparams.FARCRRemediationStrategy,
					},
				},
			},
		},
	}
}

// assertFARProcessed verifies a trusted FAR CR reached its node-not-found
// terminal state: the Processing and Succeeded conditions carry the
// RemediationFinishedNodeNotFound reason and the NodeNotFound warning event
// was recorded against the CR.
func assertFARProcessed(ctx context.Context, namespace, name string) {
	Eventually(func() error {
		state, err := helpers.FetchCRProcessingState(ctx, APIClient, EventsClient, farGVK,
			namespace, name)
		if err != nil {
			return err
		}

		if reason := helpers.CRConditionReason(state, farparams.FARConditionProcessing); reason !=
			farparams.FARReasonNodeNotFound {
			return fmt.Errorf("Processing condition reason is %q, want %q", reason,
				farparams.FARReasonNodeNotFound)
		}

		if reason := helpers.CRConditionReason(state, farparams.FARConditionSucceeded); reason !=
			farparams.FARReasonNodeNotFound {
			return fmt.Errorf("Succeeded condition reason is %q, want %q", reason,
				farparams.FARReasonNodeNotFound)
		}

		if err := helpers.WaitForEvents(ctx, EventsClient, helpers.InvolvedObjectRef{
			Kind: farGVK.Kind, Name: name, Namespace: namespace,
		}, []helpers.EventExpectation{
			{Reason: farparams.FAREventNodeNotFound, Type: corev1.EventTypeWarning},
		}, farparams.EventVerifyTimeout, farparams.EventVerifyInterval); err != nil {
			return err
		}

		return nil
	}, medik8sparams.BoundaryProcessingTimeout, farparams.DefaultPollInterval).Should(Succeed(),
		"FenceAgentsRemediation %s/%s must be processed to its node-not-found terminal state",
		namespace, name)
}

// assertFARIgnored verifies a FAR CR the operator must ignore carries none of
// the signs of processing: no finalizer, no status conditions, and no events.
func assertFARIgnored(ctx context.Context, namespace, name string) error {
	state, err := helpers.FetchCRProcessingState(ctx, APIClient, EventsClient, farGVK,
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

// assertTemplateValidationFinished verifies the template's status validation
// condition reached its terminal failure state for the unreachable BMC.
func assertTemplateValidationFinished(ctx context.Context, namespace, name string) error {
	state, err := helpers.FetchCRProcessingState(ctx, APIClient, EventsClient, farTemplateGVK,
		namespace, name)
	if err != nil {
		return err
	}

	if helpers.CRConditionReason(state, farparams.FARConditionStatusValidationSucceeded) !=
		farparams.FARReasonValidationFailed {
		return fmt.Errorf("condition %q reason is %q, want %q",
			farparams.FARConditionStatusValidationSucceeded,
			helpers.CRConditionReason(state, farparams.FARConditionStatusValidationSucceeded),
			farparams.FARReasonValidationFailed)
	}

	return nil
}

// farCRGone returns nil once the CR is gone from the API server.
func farCRGone(ctx context.Context, cr *unstructured.Unstructured) error {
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
