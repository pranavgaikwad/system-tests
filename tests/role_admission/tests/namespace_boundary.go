package tests

import (
	"context"
	"fmt"
	"slices"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/rh-ecosystem-edge/eco-goinfra/pkg/deployment"
	"github.com/rh-ecosystem-edge/eco-goinfra/pkg/reportxml"

	"github.com/medik8s/system-tests/tests/internal/helpers"
	"github.com/medik8s/system-tests/tests/internal/labels"
	. "github.com/medik8s/system-tests/tests/internal/medik8sinittools"
	"github.com/medik8s/system-tests/tests/internal/medik8sparams"
	"github.com/medik8s/system-tests/tests/role_admission/internal/roleadmissionparams"

	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

var _ = Describe("Workload Availability Security - Trusted Namespace Boundary",
	Serial,
	Ordered,
	ContinueOnFailure,
	Label(
		labels.OperatorFAR,
		labels.OperatorSNR,
		labels.OperatorSBR,
		labels.OperatorMDR,
		labels.OperatorInterop,
	),
	func() {
		ctx := context.Background()

		BeforeAll(func() {
			for _, operator := range boundaryOperators() {
				By(fmt.Sprintf("Verifying the %s controller-manager deployment is ready", operator.name))

				operatorDeployment, err := deployment.Pull(
					APIClient, operator.deploymentName, medik8sparams.OperatorNs)
				Expect(err).ToNot(HaveOccurred(),
					"Failed to get the %s deployment; the boundary specs require "+
						"FAR, SNR, SBR and MDR to be installed", operator.name)
				Expect(operatorDeployment.IsReady(medik8sparams.DefaultTimeout)).To(BeTrue(),
					"%s deployment is not Ready", operator.name)
			}

			// SBR's StorageBasedRemediation reconciler runs in the sbr-agent
			// DaemonSet, not in its controller-manager, and that DaemonSet
			// exists only while a StorageBasedRemediationConfig CR does. The
			// deployment check above proves the operator is up; this proves
			// the remediation controller it is supposed to test is too --
			// creating the default StorageBasedRemediationConfig (deleted in
			// cleanup) when the cluster has none.
			By("Ensuring the sbr-agent DaemonSet pods are Running " +
				"(the SBR remediation controller runs there, not in the controller-manager)")

			ensureSBRAgentRunning(ctx)
		})

		It("Verify the FAR, SNR, SBR and MDR controllers ignore remediation CRs "+
			"created outside the trusted namespaces for a node that does not exist",
			reportxml.ID("2453"),
			Label(
				labels.TierResiliency,
				labels.DisruptionNonDestructive,
				labels.PlatformAny,
				labels.FrequencyNightly,
				labels.ComponentController,
				labels.StabilityCandidate,
			),
			func() {
				By("Verifying the fake target node name does not belong to a real cluster node")

				node := &corev1.Node{}
				nodeErr := APIClient.Get(ctx, client.ObjectKey{Name: roleadmissionparams.TestNodeName}, node)
				Expect(k8serrors.IsNotFound(nodeErr)).To(BeTrue(),
					"Node %q must not exist in the cluster; otherwise the boundary test could remediate it",
					roleadmissionparams.TestNodeName)

				By("Creating a foreign namespace for the controller boundary test")

				namespace := createBoundaryNamespace(ctx)
				DeferCleanup(func() {
					Expect(deleteBoundaryNamespace(ctx, namespace)).To(Succeed(),
						"cleanup of namespace %q must succeed", namespace.Name)
				})

				// Cycle through each operator one at a time: create its
				// remediation CR in the foreign namespace and prove the
				// controller ignores it.
				for _, operator := range boundaryOperators() {
					exerciseOperatorBoundary(ctx, operator, roleadmissionparams.TestNodeName, namespace, nil)
				}

				for _, operator := range boundaryOperators() {
					if operator.name == "SBR" {
						continue
					}

					By(fmt.Sprintf("%s: processing the identical CR in the operator namespace and checking clean removal",
						operator.name))

					exerciseTrustedBoundary(ctx, operator, medik8sparams.OperatorNs)
				}

				By("FAR: processing the identical CR in a generated prefix-trusted namespace and checking clean removal")

				prefixNamespace := createTrustedBoundaryNamespace(ctx)
				farOperator := boundaryOperators()[0]
				exerciseTrustedBoundary(ctx, farOperator, prefixNamespace.Name)
				Expect(deleteBoundaryNamespace(ctx, prefixNamespace)).To(Succeed())

				By("MDR: processing the identical CR in openshift-machine-api and checking clean removal")

				exerciseTrustedBoundary(ctx, boundaryOperators()[3], "openshift-machine-api")

				By("SBR: creating a foreign detect-only config with the deployed shared storage class")

				trustedConfig := readTrustedBoundaryConfig(ctx)
				sharedStorageClass, _, configErr := unstructured.NestedString(
					trustedConfig.Object, "spec", "sharedStorageClass")
				Expect(configErr).ToNot(HaveOccurred())
				Expect(sharedStorageClass).ToNot(BeEmpty())
				configOperator := boundaryOperator{
					name: "SBR", kind: "StorageBasedRemediationConfig", group: roleadmissionparams.SBRCRDGroup,
					spec: map[string]interface{}{
						"sharedStorageClass": sharedStorageClass,
						"detectOnlyMode":     roleadmissionparams.DefaultSBRCDetectOnlyMode,
					},
				}
				foreignConfig := buildBoundaryCR(configOperator, "test-sbrc-boundary", namespace.Name)
				deferBoundaryResourceDeletion(ctx, configOperator, foreignConfig)
				Expect(APIClient.Create(ctx, foreignConfig)).To(Succeed())

				By("SBR: verifying the foreign config stays inert and creates no privileged artifacts")

				Consistently(func() error {
					if err := verifyForeignCRIsIgnored(ctx, configOperator, foreignConfig.GetName(), namespace.Name); err != nil {
						return err
					}

					return assertNoPrivilegedConfigArtifacts(ctx, namespace.Name, foreignConfig.GetName())
				}, medik8sparams.BoundaryObservationTimeout, roleadmissionparams.DefaultPollInterval).Should(Succeed())

				By("SBR: deleting the foreign config and checking clean removal")

				deleteCheckedBoundaryCR(ctx, configOperator, foreignConfig.GetName(), namespace.Name)

				By("SBR: verifying the deployed trusted config created its ServiceAccount and both ClusterRoleBindings")

				_, serviceAccountErr := APIClient.CoreV1Interface.ServiceAccounts(medik8sparams.OperatorNs).Get(
					ctx, "sbr-agent", metav1.GetOptions{})
				Expect(serviceAccountErr).ToNot(HaveOccurred())
				for _, bindingName := range []string{
					"sbr-agent-" + medik8sparams.OperatorNs + "-" + roleadmissionparams.DefaultSBRCName,
					"sbr-operator-sbr-agent-privileged-scc-" + medik8sparams.OperatorNs,
				} {
					_, bindingErr := APIClient.K8sClient.RbacV1().ClusterRoleBindings().Get(ctx, bindingName, metav1.GetOptions{})
					Expect(bindingErr).ToNot(HaveOccurred(), "Trusted config must create ClusterRoleBinding %s", bindingName)
				}

				By("FAR: creating a trusted template with status validation for one synthetic node")

				templateOperator := farOperator
				templateOperator.kind = "FenceAgentsRemediationTemplate"
				trustedTemplate := buildBoundaryTemplate(templateOperator, medik8sparams.OperatorNs)
				deferBoundaryResourceDeletion(ctx, templateOperator, trustedTemplate)
				Expect(APIClient.Create(ctx, trustedTemplate)).To(Succeed())

				By("FAR: verifying the trusted template status command reaches ValidationFailed")

				assertBoundaryTemplateValidated(ctx, trustedTemplate)

				By("FAR: creating the identical template in the tenant namespace")

				foreignTemplate := buildBoundaryTemplate(templateOperator, namespace.Name)
				deferBoundaryResourceDeletion(ctx, templateOperator, foreignTemplate)
				Expect(APIClient.Create(ctx, foreignTemplate)).To(Succeed())

				By("FAR: verifying the foreign template has no conditions, events, or finalizer")

				Consistently(func() error {
					return verifyForeignCRIsIgnored(ctx, templateOperator, foreignTemplate.GetName(), namespace.Name)
				}, medik8sparams.BoundaryObservationTimeout, roleadmissionparams.DefaultPollInterval).Should(Succeed())

				By("FAR: deleting both templates and checking clean removal")

				for _, template := range []*unstructured.Unstructured{trustedTemplate, foreignTemplate} {
					deleteCheckedBoundaryCR(ctx, templateOperator, template.GetName(), template.GetNamespace())
				}
			})

		It("Verify the FAR, SNR, SBR and MDR controllers ignore foreign-namespace "+
			"remediation CRs named after a real node",
			reportxml.ID("2453"),
			Label(
				labels.TierResiliency,
				labels.DisruptionDestructive,
				labels.PlatformAny,
				labels.FrequencyNightly,
				labels.ComponentController,
				labels.StabilityCandidate,
			),
			func() {
				// A regressed build honors the foreign CRs and remediates the
				// real target they name, so this spec requires enough Ready
				// masters to survive the resulting reboot or Machine deletion.
				By("Verifying at least 3 Ready master nodes for etcd quorum safety")

				masterCount, err := countReadyMasterNodes(ctx, APIClient)
				Expect(err).ToNot(HaveOccurred())
				Expect(masterCount).To(BeNumerically(">=", roleadmissionparams.MinReadyMasterNodes),
					"This destructive spec can remediate its target on a regressed build; "+
						"it requires at least %d Ready masters for etcd quorum",
					roleadmissionparams.MinReadyMasterNodes)

				By("Selecting the real target node the foreign CRs will name")

				targetNode, err := selectMasterNode(ctx, APIClient)
				Expect(err).ToNot(HaveOccurred(), "Failed to select a target node")
				targetNodeName := targetNode.Name
				GinkgoWriter.Printf("Namespace boundary target node: %s\n", targetNodeName)

				By("Recording the target node boot ID and creation timestamp")

				oldBootID, err := helpers.GetNodeBootIDFromAPI(ctx, APIClient, targetNodeName)
				Expect(err).ToNot(HaveOccurred(),
					"Must read boot ID from target node %s", targetNodeName)
				GinkgoWriter.Printf("Pre-test target boot ID: %s\n", oldBootID)

				baseline := &nodeBaseline{
					name:              targetNodeName,
					bootID:            oldBootID,
					creationTimestamp: targetNode.CreationTimestamp,
				}

				By("Pre-cleaning any stale remediation CRs for the target node")

				for _, operator := range boundaryOperators() {
					deleteBoundaryCR(ctx, operator, targetNodeName, medik8sparams.OperatorNs)
				}

				By("Creating a foreign namespace for the controller boundary test")

				namespace := createBoundaryNamespace(ctx)
				DeferCleanup(func() {
					Expect(deleteBoundaryNamespace(ctx, namespace)).To(Succeed(),
						"cleanup of namespace %q must succeed", namespace.Name)
				})

				// DeferCleanup is LIFO, so the cleanups registered here run
				// after the per-operator cleanups registered inside the loop
				// below: the node-recovery safety net and the cluster
				// snapshot see the cluster only once every foreign CR is gone.
				DeferCleanup(func() {
					By("DeferCleanup: waiting for the target node to be Ready")

					if readyErr := helpers.WaitForNodeReady(
						ctx, APIClient, targetNodeName,
						roleadmissionparams.DefaultPollInterval, roleadmissionparams.NodeReadyTimeout,
						GinkgoWriter.Printf,
					); readyErr != nil {
						GinkgoWriter.Printf("WARNING: target %s did not become Ready within %s: %v\n",
							targetNodeName, roleadmissionparams.NodeReadyTimeout, readyErr)
						AddReportEntry("safety-net-recovery-failed",
							fmt.Sprintf("node %s did not recover: %v", targetNodeName, readyErr))
					}
				})
				DeferCleanup(func() {
					By("DeferCleanup: taking an snr-watch.sh cluster snapshot")
					printSNRWatchSnapshot(ctx)
				})

				// Cycle through each operator one at a time, watching the
				// real target node for the whole observation window of each.
				for _, operator := range boundaryOperators() {
					exerciseOperatorBoundary(ctx, operator, targetNodeName, namespace, baseline)
				}

				By("Confirming the real target node was never remediated")

				Expect(baseline.verifyNotRemediated(ctx)).To(Succeed(),
					"A foreign-namespace remediation CR must never remediate node %s", targetNodeName)

				By("SBR: creating a trusted remediation for the real target with cleanup registered first")

				readTrustedBoundaryConfig(ctx)
				prefixNamespace := createTrustedBoundaryNamespace(ctx)
				sbrOperator := boundaryOperators()[2]
				trustedSBR := buildBoundaryCR(sbrOperator, targetNodeName, prefixNamespace.Name)
				DeferCleanup(func() {
					_, patchErr := APIClient.CoreV1Interface.Nodes().Patch(ctx, targetNodeName, types.MergePatchType,
						[]byte(`{"spec":{"unschedulable":false}}`), metav1.PatchOptions{})
					if patchErr != nil {
						GinkgoWriter.Printf("WARNING: failed to uncordon node %s: %v\n", targetNodeName, patchErr)
					}
				})
				deferBoundaryResourceDeletion(ctx, sbrOperator, trustedSBR)
				Expect(APIClient.Create(ctx, trustedSBR)).To(Succeed())

				By("SBR: verifying the trusted remediation gains its finalizer and cordons the target without reboot")

				Eventually(func() error {
					state, stateErr := helpers.FetchCRProcessingState(ctx, APIClient, EventsClient, sbrOperator.gvk(),
						prefixNamespace.Name, targetNodeName)
					if stateErr != nil {
						return stateErr
					}
					if !slices.Contains(state.Finalizers, "medik8s.io/sbr-remediation-finalizer") {
						return fmt.Errorf("trusted SBR must gain medik8s.io/sbr-remediation-finalizer")
					}

					return verifyBoundaryCordon(ctx, baseline, true)
				}, medik8sparams.DefaultTimeout, roleadmissionparams.DefaultPollInterval).Should(Succeed())

				By("SBR: deleting the trusted remediation and checking finalizer release and normal uncordon")

				deleteCheckedBoundaryCR(ctx, sbrOperator, targetNodeName, prefixNamespace.Name)
				Eventually(func() error {
					return verifyBoundaryCordon(ctx, baseline, false)
				}, medik8sparams.DefaultTimeout, roleadmissionparams.DefaultPollInterval).Should(Succeed())

				By("SBR: verifying the target boot ID did not change during the trusted cordon cycle")

				Expect(baseline.verifyNotRemediated(ctx)).To(Succeed())
			})
	})

// exerciseOperatorBoundary creates one foreign-namespace remediation CR for
// the given operator, named after nodeName, and proves the controller-side
// trusted-namespace gate ignores it: the API server must accept the create
// (the operators deliberately deploy no trusted-namespace admission webhook;
// FAR's pre-existing spec-validation webhook is satisfied by the table's
// minimal spec), the controller must log the denial, and the CR must stay
// untouched -- no finalizer, no status conditions. When baseline is not nil,
// the real target node is verified untouched for the whole observation window
// too. Each CR's YAML and the controller's denial line are printed through
// GinkgoWriter, so a failed run's output (or
// -ginkgo.always-emit-ginkgo-writer) carries the evidence.
func exerciseOperatorBoundary(
	ctx context.Context, operator boundaryOperator, nodeName string,
	namespace *corev1.Namespace, baseline *nodeBaseline,
) {
	By(fmt.Sprintf("%s: creating %s %s/%s outside the trusted namespaces",
		operator.name, operator.kind, namespace.Name, nodeName))

	foreignCR := buildBoundaryCR(operator, nodeName, namespace.Name)
	createdTime := metav1.Now()
	Expect(APIClient.Create(ctx, foreignCR)).To(Succeed(),
		"Creating a %s outside the trusted namespaces must succeed: the remediation "+
			"operators deploy no trusted-namespace admission webhook (FAR's own "+
			"spec-validation webhook is satisfied by the table's minimal spec), so "+
			"the API server must accept the create",
		operator.kind)
	printBoundaryCRYaml(ctx, operator,
		fmt.Sprintf("%s: created foreign-namespace %s", operator.name, operator.kind),
		nodeName, namespace.Name)

	// DeferCleanup runs LIFO, so these are registered in reverse execution
	// order: the log dump and the CR dump run before the delete and capture
	// the evidence -- how the controller reacted, and the CR's final state.
	// That is what distinguishes an ignored CR (untouched, denial logged)
	// from one a regressed controller processed (finalizer, conditions).
	DeferCleanup(func() {
		By(fmt.Sprintf("DeferCleanup: deleting the foreign-namespace %s", operator.kind))
		deleteBoundaryCR(ctx, operator, nodeName, namespace.Name)
	})
	DeferCleanup(func() {
		By(fmt.Sprintf("DeferCleanup: dumping the live foreign-namespace %s", operator.kind))
		printBoundaryCRYaml(ctx, operator,
			fmt.Sprintf("%s: live foreign-namespace %s at teardown", operator.name, operator.kind),
			nodeName, namespace.Name)
	})
	DeferCleanup(func() {
		By(fmt.Sprintf("DeferCleanup: dumping the %s controller logs that mention the foreign CR", operator.name))
		printBoundaryControllerLogs(ctx, operator, &createdTime, nodeName)
	})

	By(fmt.Sprintf("%s: waiting for the controller to log the denial", operator.name))

	Eventually(func() error {
		return waitForBoundaryDenialLog(ctx, operator, &createdTime, nodeName, namespace.Name)
	}, roleadmissionparams.NamespaceBoundaryDenialLogTimeout, roleadmissionparams.DefaultPollInterval).Should(Succeed(),
		"The %s controller must log that it ignores the foreign-namespace %s", operator.name, operator.kind)

	By(fmt.Sprintf("%s: verifying the foreign %s is never processed", operator.name, operator.kind))

	Consistently(func() error {
		if err := verifyForeignCRIsIgnored(ctx, operator, nodeName, namespace.Name); err != nil {
			return err
		}

		if baseline != nil {
			return baseline.verifyNotRemediated(ctx)
		}

		return nil
	}, roleadmissionparams.NamespaceBoundaryObservationWindow, roleadmissionparams.DefaultPollInterval).Should(Succeed(),
		"The %s controller must never process a foreign-namespace %s", operator.name, operator.kind)
}
