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
	"github.com/medik8s/system-tests/tests/sbr-operator/internal/sbrparams"

	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// The trusted-namespace boundary specs (RHWA-2455) verify the CVE-2026-133354
// fix on the SBR 5.8 stream: a controller-side check ignores
// StorageBasedRemediationConfig and StorageBasedRemediation CRs outside the
// operator namespace and the openshift-workload-availability* prefix. An
// ignored CR gets no finalizer, no conditions, no events, and no privileged
// children, while an identical trusted CR is actively processed.
//
// The trusted positive control is kept nondestructive: a detect-only config
// mints the agent RBAC (the critical finding) without fencing capability, and
// the trusted remediation stops being destructive at the cordon step because
// the detect-only victim agent never acts on the fence message. The full
// destructive trusted remediation cycle stays covered by the functional
// remediation specs (reportxml.ID("88737"), ("88879")) in the same lanes.

var _ = Describe("SBR Trusted-Namespace Boundary",
	Ordered,
	ContinueOnFailure,
	Label(labels.OperatorSBR, sbrparams.Label), func() {
		var (
			ctx               context.Context
			storageClass      string
			targetNodeName    string
			targetNodeBootID  string
			trustedSBRC       *unstructured.Unstructured
			boundarySBRCGVK   = sbrBoundaryGVK("StorageBasedRemediationConfig")
			boundaryRemGVK    = sbrBoundaryGVK("StorageBasedRemediation")
			boundaryNamespace = []string{
				sbrparams.BoundaryTenantNamespace,
				sbrparams.BoundaryPrefixNamespace,
			}
		)

		BeforeAll(func() {
			ctx = context.Background()

			By("Verifying SBR operator deployment is ready")

			sbrDeployment, err := deployment.Pull(
				APIClient, sbrparams.OperatorDeploymentName, medik8sparams.OperatorNs)
			Expect(err).ToNot(HaveOccurred(), "Failed to get SBR deployment")
			Expect(sbrDeployment.IsReady(medik8sparams.DefaultTimeout)).To(BeTrue(),
				"SBR deployment is not Ready")

			By("Discovering a ReadWriteMany StorageClass for the boundary config")

			storageClass = discoverRWXStorageClass()

			By("Pre-cleaning stale boundary namespaces from previous runs")

			for _, namespace := range boundaryNamespace {
				Expect(helpers.DeleteNamespaceAndWait(ctx, APIClient, namespace,
					medik8sparams.DefaultTimeout, sbrparams.DefaultPollInterval)).To(Succeed(),
					"Stale namespace %q must be fully removed before the boundary specs recreate it",
					namespace)
			}

			By("Creating the tenant namespace outside the trusted set and the prefix-trusted namespace")

			for _, namespace := range boundaryNamespace {
				Expect(helpers.EnsureLabeledNamespace(ctx, APIClient, namespace)).To(Succeed(),
					"Failed to create boundary namespace %q", namespace)
			}

			DeferCleanup(func() {
				By("DeferCleanup: removing the boundary namespaces")

				for _, namespace := range boundaryNamespace {
					if err := helpers.DeleteNamespaceAndWait(ctx, APIClient, namespace,
						medik8sparams.DefaultTimeout, sbrparams.DefaultPollInterval); err != nil {
						GinkgoWriter.Printf("Warning: failed to remove namespace %q: %v\n", namespace, err)
					}
				}
			})

			By("Pre-cleaning stale boundary configs and remediations")

			preCleanBoundarySBRC(sbrparams.SBRCBoundaryTestName)

			By("Creating the trusted detect-only StorageBasedRemediationConfig and waiting for its agents")

			trustedSBRC = buildSBRC(sbrparams.SBRCBoundaryTestName, map[string]interface{}{
				"sharedStorageClass": storageClass,
				"detectOnlyMode":     "Enabled",
			})
			Expect(APIClient.Create(ctx, trustedSBRC)).To(Succeed(),
				"StorageBasedRemediationConfig %q must be created in %q",
				sbrparams.SBRCBoundaryTestName, medik8sparams.OperatorNs)
			waitForSBRCReady(sbrparams.SBRCBoundaryTestName)

			DeferCleanup(func() {
				By("DeferCleanup: removing the trusted boundary config")

				deleteSBRCAndWait(trustedSBRC, sbrparams.SBRCBoundaryTestName)
			})

			By("Selecting the worker node the remediation boundary specs target")

			targetNodeName = selectBoundaryTargetNode()
			var bootErr error
			targetNodeBootID, bootErr = helpers.GetNodeBootIDFromAPI(ctx, APIClient, targetNodeName)
			Expect(bootErr).ToNot(HaveOccurred(),
				"Must read the boot ID of node %q before the boundary specs start", targetNodeName)
			GinkgoWriter.Printf("Boundary target node: %q (boot ID %q)\n", targetNodeName, targetNodeBootID)

			DeferCleanup(func() {
				By("DeferCleanup: restoring the boundary target node schedulability")

				uncordonNodeBestEffort(targetNodeName)
			})
		})

		It("Verify a tenant-namespace StorageBasedRemediationConfig mints no privileged resources "+
			"while the identical trusted config is fully processed",
			reportxml.ID("2455"),
			Label(
				labels.OperatorSBR,
				labels.TierSmoke,
				labels.DisruptionNonDestructive,
				labels.PlatformAny,
				labels.ComponentController,
				labels.FrequencyPresubmit,
				labels.StabilityCandidate,
			), func() {
				By("Verifying the trusted config was processed: cleanup finalizer, agent ServiceAccount, " +
					"and cluster-scoped ClusterRoleBindings exist")

				trustedState, trustedErr := helpers.FetchCRProcessingState(ctx, APIClient, EventsClient,
					boundarySBRCGVK, medik8sparams.OperatorNs, sbrparams.SBRCBoundaryTestName)
				Expect(trustedErr).ToNot(HaveOccurred(),
					"Trusted StorageBasedRemediationConfig must be readable")
				Expect(trustedState.Finalizers).To(ContainElement(sbrparams.SBRCleanupFinalizer),
					"StorageBasedRemediationConfig %s/%s must carry the operator finalizer %q",
					medik8sparams.OperatorNs, sbrparams.SBRCBoundaryTestName, sbrparams.SBRCleanupFinalizer)
				_, saErr := APIClient.K8sClient.CoreV1().ServiceAccounts(medik8sparams.OperatorNs).Get(
					ctx, sbrparams.AgentServiceAccountName, metav1.GetOptions{})
				Expect(saErr).ToNot(HaveOccurred(),
					"ServiceAccount %s/%s must exist for the trusted config: the operator's own "+
						"processing proves the minting path works",
					medik8sparams.OperatorNs, sbrparams.AgentServiceAccountName)
				assertClusterRoleBindingExists(ctx, sbrparams.AgentClusterRoleBindingPrefix+
					medik8sparams.OperatorNs+"-"+sbrparams.SBRCBoundaryTestName)
				assertClusterRoleBindingExists(ctx, sbrparams.AgentPrivilegedSCCClusterRoleBindingPrefix+
					medik8sparams.OperatorNs)

				By("Creating the identical StorageBasedRemediationConfig in the tenant namespace")

				foreignSBRC := buildSBRCInNamespace(sbrparams.BoundaryTenantNamespace,
					sbrparams.SBRCBoundaryTestName, map[string]interface{}{
						"sharedStorageClass": storageClass,
						"detectOnlyMode":     "Enabled",
					})
				Expect(APIClient.Create(ctx, foreignSBRC)).To(Succeed(),
					"Tenant StorageBasedRemediationConfig must be admitted: the reduced fix guards "+
						"at reconcile time, not at admission")

				By("Watching the tenant namespace: no finalizer, no conditions, no events, and no " +
					"privileged resources may appear")

				Consistently(func() error {
					if err := assertForeignConfigInert(ctx, boundarySBRCGVK,
						sbrparams.BoundaryTenantNamespace, sbrparams.SBRCBoundaryTestName); err != nil {
						return err
					}

					return assertNoPrivilegedConfigArtifacts(ctx,
						sbrparams.BoundaryTenantNamespace, sbrparams.SBRCBoundaryTestName)
				}, medik8sparams.BoundaryObservationTimeout, sbrparams.DefaultPollInterval).Should(Succeed(),
					"Tenant-namespace StorageBasedRemediationConfig %s/%s must stay completely inert: "+
						"the trusted copy in %q is actively processed, so only the namespace differs",
					sbrparams.BoundaryTenantNamespace, sbrparams.SBRCBoundaryTestName,
					medik8sparams.OperatorNs)

				By("Deleting the tenant config and verifying no finalizer holds it")

				Expect(APIClient.Delete(ctx, foreignSBRC)).To(Succeed())
				Eventually(func() error {
					err := APIClient.Get(ctx, client.ObjectKey{
						Namespace: sbrparams.BoundaryTenantNamespace,
						Name:      sbrparams.SBRCBoundaryTestName,
					}, &unstructured.Unstructured{})

					if k8serrors.IsNotFound(err) {
						return nil
					}

					return err
				}, medik8sparams.DefaultTimeout, sbrparams.DefaultPollInterval).Should(Succeed(),
					"Tenant StorageBasedRemediationConfig must delete immediately: the operator "+
						"never added a finalizer to it")
			})

		It("Verify a tenant-namespace StorageBasedRemediation leaves its target node untouched "+
			"while an operator-namespace CR cordons it",
			reportxml.ID("2455"),
			Label(
				labels.OperatorSBR,
				labels.TierAcceptance,
				labels.DisruptionDestructive,
				labels.PlatformAny,
				labels.ComponentRemediation,
				labels.FrequencyNightly,
				labels.StabilityCandidate,
			), func() {
				DeferCleanup(func() {
					By("DeferCleanup: removing boundary remediation CRs and restoring the target node")

					forceCleanupBoundaryCR(boundaryRemGVK, sbrparams.BoundaryTenantNamespace, targetNodeName)
					forceCleanupBoundaryCR(boundaryRemGVK, medik8sparams.OperatorNs, targetNodeName)
					forceCleanupBoundaryCR(boundaryRemGVK, sbrparams.BoundaryPrefixNamespace, targetNodeName)
					uncordonNodeBestEffort(targetNodeName)
				})

				By("Creating the tenant-namespace StorageBasedRemediation naming a real worker node")

				foreignSBR := buildSBRInNamespace(sbrparams.BoundaryTenantNamespace, targetNodeName)
				Expect(APIClient.Create(ctx, foreignSBR)).To(Succeed(),
					"Tenant StorageBasedRemediation must be admitted: the reduced fix guards at "+
						"reconcile time, not at admission")

				By("Watching the target node and the tenant CR: no cordon, no taint, no reboot, " +
					"and no CR writes")

				Consistently(func() error {
					if err := assertNodeUntouched(ctx, targetNodeName, targetNodeBootID); err != nil {
						return err
					}

					return assertForeignConfigInert(ctx, boundaryRemGVK,
						sbrparams.BoundaryTenantNamespace, targetNodeName)
				}, medik8sparams.BoundaryObservationTimeout, sbrparams.DefaultPollInterval).Should(Succeed(),
					"Node %q must stay untouched by the tenant-namespace StorageBasedRemediation %s/%s",
					targetNodeName, sbrparams.BoundaryTenantNamespace, targetNodeName)

				By("Deleting the tenant CR and verifying no finalizer holds it")

				Expect(APIClient.Delete(ctx, foreignSBR)).To(Succeed())
				Eventually(func() error {
					return getCRNotFound(ctx, boundaryRemGVK,
						sbrparams.BoundaryTenantNamespace, targetNodeName)
				}, medik8sparams.DefaultTimeout, sbrparams.DefaultPollInterval).Should(Succeed(),
					"Tenant StorageBasedRemediation must delete immediately: the operator never "+
						"added a finalizer to it")

				By("Creating the identical StorageBasedRemediation in the operator namespace")

				trustedSBR := buildSBR(targetNodeName)
				Expect(APIClient.Create(ctx, trustedSBR)).To(Succeed(),
					"Operator-namespace StorageBasedRemediation must be admitted")

				By("Verifying the agents process the trusted CR: finalizer added, node cordoned")

				Eventually(func() error {
					if err := expectCRHasFinalizer(ctx, boundaryRemGVK, medik8sparams.OperatorNs,
						targetNodeName, sbrparams.SBRRemediationFinalizer); err != nil {
						return err
					}

					return expectNodeCordoned(ctx, targetNodeName)
				}, medik8sparams.DefaultTimeout, sbrparams.DefaultPollInterval).Should(Succeed(),
					"Trusted StorageBasedRemediation %s/%s must gain finalizer %q and cordon node %q: "+
						"the identical tenant CR was ignored, so only the namespace differs",
					medik8sparams.OperatorNs, targetNodeName, sbrparams.SBRRemediationFinalizer,
					targetNodeName)

				By("Deleting the trusted CR and verifying normal finalizer release and uncordon")

				Expect(APIClient.Delete(ctx, trustedSBR)).To(Succeed())
				Eventually(func() error {
					if err := getCRNotFound(ctx, boundaryRemGVK, medik8sparams.OperatorNs, targetNodeName); err != nil {
						return err
					}

					return expectNodeUncordoned(ctx, targetNodeName)
				}, medik8sparams.DefaultTimeout, sbrparams.DefaultPollInterval).Should(Succeed(),
					"StorageBasedRemediation %s/%s must be fully removed after the agent releases "+
						"finalizer %q and uncordons node %q",
					medik8sparams.OperatorNs, targetNodeName, sbrparams.SBRRemediationFinalizer,
					targetNodeName)

				By("Verifying the target node never rebooted")

				currentBootID, bootErr := helpers.GetNodeBootIDFromAPI(ctx, APIClient, targetNodeName)
				Expect(bootErr).ToNot(HaveOccurred())
				Expect(currentBootID).To(Equal(targetNodeBootID),
					"Node %q must not reboot: the detect-only config keeps the victim agent from "+
						"acting on the fence message", targetNodeName)
			})

		It("Verify a prefix-trusted namespace StorageBasedRemediation is honored like the operator namespace",
			reportxml.ID("2455"),
			Label(
				labels.OperatorSBR,
				labels.TierAcceptance,
				labels.DisruptionDestructive,
				labels.PlatformAny,
				labels.ComponentRemediation,
				labels.FrequencyNightly,
				labels.StabilityCandidate,
			), func() {
				DeferCleanup(func() {
					By("DeferCleanup: removing the prefix-namespace CR and restoring the target node")

					forceCleanupBoundaryCR(boundaryRemGVK, sbrparams.BoundaryPrefixNamespace, targetNodeName)
					uncordonNodeBestEffort(targetNodeName)
				})

				By("Creating a StorageBasedRemediation in the prefix-trusted namespace")

				prefixSBR := buildSBRInNamespace(sbrparams.BoundaryPrefixNamespace, targetNodeName)
				Expect(APIClient.Create(ctx, prefixSBR)).To(Succeed(),
					"Prefix-trusted StorageBasedRemediation must be admitted")

				By("Verifying the agents process the prefix-namespace CR: finalizer added, node cordoned")

				Eventually(func() error {
					if err := expectCRHasFinalizer(ctx, boundaryRemGVK, sbrparams.BoundaryPrefixNamespace,
						targetNodeName, sbrparams.SBRRemediationFinalizer); err != nil {
						return err
					}

					return expectNodeCordoned(ctx, targetNodeName)
				}, medik8sparams.DefaultTimeout, sbrparams.DefaultPollInterval).Should(Succeed(),
					"StorageBasedRemediation %s/%s must be processed: namespaces matching the "+
						"%q* prefix belong to the trusted set",
					sbrparams.BoundaryPrefixNamespace, targetNodeName,
					medik8sparams.TrustedNamespacePrefix)

				By("Deleting the prefix-namespace CR and verifying normal finalizer release and uncordon")

				Expect(APIClient.Delete(ctx, prefixSBR)).To(Succeed())
				Eventually(func() error {
					if err := getCRNotFound(ctx, boundaryRemGVK,
						sbrparams.BoundaryPrefixNamespace, targetNodeName); err != nil {
						return err
					}

					return expectNodeUncordoned(ctx, targetNodeName)
				}, medik8sparams.DefaultTimeout, sbrparams.DefaultPollInterval).Should(Succeed(),
					"StorageBasedRemediation %s/%s must be fully removed after finalizer release",
					sbrparams.BoundaryPrefixNamespace, targetNodeName)

				By("Verifying the target node never rebooted")

				currentBootID, bootErr := helpers.GetNodeBootIDFromAPI(ctx, APIClient, targetNodeName)
				Expect(bootErr).ToNot(HaveOccurred())
				Expect(currentBootID).To(Equal(targetNodeBootID),
					"Node %q must not reboot: the detect-only config keeps the victim agent from "+
						"acting on the fence message", targetNodeName)
			})
	})

// sbrBoundaryGVK returns the GroupVersionKind of the given SBR CRD kind.
func sbrBoundaryGVK(kind string) schema.GroupVersionKind {
	return schema.GroupVersionKind{
		Group:   sbrparams.CRDGroup,
		Version: sbrparams.CRDVersion,
		Kind:    kind,
	}
}

// buildSBRCInNamespace builds a StorageBasedRemediationConfig CR in an explicit namespace.
func buildSBRCInNamespace(namespace, name string, spec map[string]interface{}) *unstructured.Unstructured {
	return buildSBRUnstructuredInNamespace(namespace, "StorageBasedRemediationConfig", name, spec)
}

// buildSBRInNamespace builds an empty-spec StorageBasedRemediation CR in an explicit namespace.
func buildSBRInNamespace(namespace, nodeName string) *unstructured.Unstructured {
	return buildSBRUnstructuredInNamespace(namespace, "StorageBasedRemediation", nodeName,
		map[string]interface{}{})
}

// buildSBRUnstructuredInNamespace is buildSBRUnstructured with an explicit namespace.
func buildSBRUnstructuredInNamespace(
	namespace, kind, name string, spec map[string]interface{},
) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": sbrparams.CRDGroup + "/" + sbrparams.CRDVersion,
			"kind":       kind,
			"metadata": map[string]interface{}{
				"name":      name,
				"namespace": namespace,
			},
			"spec": spec,
		},
	}
}

// selectBoundaryTargetNode picks the worker the remediation boundary specs fence at.
// It skips nodes hosting SBR controller pods and skips the whole spec when fewer
// than two schedulable workers remain, because the agent on the target node skips
// its own node's CR and a second agent must exist to process it.
func selectBoundaryTargetNode() string {
	controllerNodes := controllerPodNodes()
	nodeList, err := APIClient.CoreV1Interface.Nodes().List(context.TODO(), metav1.ListOptions{
		LabelSelector: "node-role.kubernetes.io/worker",
	})
	Expect(err).ToNot(HaveOccurred(), "Failed to list worker nodes")
	schedulableWorkers := 0
	targetNodeName := ""

	for nodeIdx := range nodeList.Items {
		node := &nodeList.Items[nodeIdx]
		if !isNodeSchedulable(node) || controllerNodes[node.Name] {
			continue
		}

		schedulableWorkers++

		if targetNodeName == "" {
			targetNodeName = node.Name
		}
	}

	if schedulableWorkers < sbrparams.BoundaryMinWorkers {
		Skip(fmt.Sprintf(
			"SBR boundary specs need at least %d schedulable worker nodes without SBR controller "+
				"pods, found %d: the agent on the target node skips its own node's CR, so a second "+
				"agent must exist to process it",
			sbrparams.BoundaryMinWorkers, schedulableWorkers))
	}

	return targetNodeName
}

// assertForeignConfigInert verifies that a CR the operator must ignore carries
// none of the signs of processing: no finalizer, no status conditions, and no
// events. It returns an error so both Eventually and Consistently can use it.
func assertForeignConfigInert(
	ctx context.Context, gvk schema.GroupVersionKind, namespace, name string,
) error {
	state, err := helpers.FetchCRProcessingState(ctx, APIClient, EventsClient,
		gvk, namespace, name)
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

// assertNodeUntouched verifies the named node is still schedulable, carries no
// out-of-service taint, and did not reboot since the recorded boot ID.
func assertNodeUntouched(ctx context.Context, nodeName, expectedBootID string) error {
	return verifyNodeUntouchedByBoundary(ctx, nodeName, expectedBootID, false)
}

// expectNodeCordoned returns an error unless the node is cordoned.
func expectNodeCordoned(ctx context.Context, nodeName string) error {
	return verifyNodeUntouchedByBoundary(ctx, nodeName, "", true)
}

// expectNodeUncordoned returns an error unless the node is schedulable again and
// carries no out-of-service taint.
func expectNodeUncordoned(ctx context.Context, nodeName string) error {
	node, err := APIClient.CoreV1Interface.Nodes().Get(ctx, nodeName, metav1.GetOptions{})
	if err != nil {
		return err
	}

	if node.Spec.Unschedulable {
		return fmt.Errorf("node %q is still cordoned", nodeName)
	}

	if err := expectNoOutOfServiceTaint(node); err != nil {
		return err
	}

	return nil
}

// verifyNodeUntouchedByBoundary is the shared node-state check for the boundary
// specs. When wantCordon is true it expects the cordon; otherwise it expects the
// node untouched, including an unchanged boot ID when one was recorded.
func verifyNodeUntouchedByBoundary(
	ctx context.Context, nodeName, expectedBootID string, wantCordon bool,
) error {
	node, err := APIClient.CoreV1Interface.Nodes().Get(ctx, nodeName, metav1.GetOptions{})
	if err != nil {
		return err
	}

	if wantCordon {
		if !node.Spec.Unschedulable {
			return fmt.Errorf("node %q is not cordoned yet", nodeName)
		}

		return nil
	}

	if node.Spec.Unschedulable {
		return fmt.Errorf("node %q is cordoned but no trusted CR names it", nodeName)
	}

	if err := expectNoOutOfServiceTaint(node); err != nil {
		return err
	}

	if expectedBootID != "" {
		bootID, bootErr := helpers.GetNodeBootIDFromAPI(ctx, APIClient, nodeName)
		if bootErr != nil {
			return bootErr
		}

		if bootID != expectedBootID {
			return fmt.Errorf("node %q rebooted (boot ID %q, expected %q)", nodeName, bootID,
				expectedBootID)
		}
	}

	return nil
}

// expectNoOutOfServiceTaint returns an error when the node carries the
// out-of-service taint.
func expectNoOutOfServiceTaint(node *corev1.Node) error {
	for _, taint := range node.Spec.Taints {
		if taint.Key == corev1.TaintNodeOutOfService {
			return fmt.Errorf("node %q carries the out-of-service taint", node.Name)
		}
	}

	return nil
}

// assertClusterRoleBindingExists fails the spec when the named ClusterRoleBinding
// is missing: its presence is the trusted control proving the operator's
// privileged minting path works.
func assertClusterRoleBindingExists(ctx context.Context, name string) {
	_, err := APIClient.K8sClient.RbacV1().ClusterRoleBindings().Get(ctx, name, metav1.GetOptions{})
	ExpectWithOffset(1, err).ToNot(HaveOccurred(),
		"ClusterRoleBinding %q must exist: the trusted config's processing proves the minting "+
			"path the tenant config must not trigger", name)
}

// assertNoPrivilegedConfigArtifacts verifies none of the resources a processed
// StorageBasedRemediationConfig creates exist for a config the operator must
// ignore. The names are derived from the config namespace and name exactly as
// the config controller derives them, and the tenant namespace is empty and
// test-owned, so any match is attributable to the operator acting on the
// tenant config.
func assertNoPrivilegedConfigArtifacts(ctx context.Context, namespace, configName string) error {
	_, err := APIClient.K8sClient.CoreV1().ServiceAccounts(namespace).Get(
		ctx, sbrparams.AgentServiceAccountName, metav1.GetOptions{})
	if err == nil {
		return fmt.Errorf("ServiceAccount %s/%s exists but no trusted config names namespace %q",
			namespace, sbrparams.AgentServiceAccountName, namespace)
	}

	_, err = APIClient.PersistentVolumeClaims(namespace).Get(
		ctx, configName+sbrparams.SharedStoragePVCSuffix, metav1.GetOptions{})
	if err == nil {
		return fmt.Errorf("PVC %s/%s exists but no trusted config names namespace %q",
			namespace, configName+sbrparams.SharedStoragePVCSuffix, namespace)
	}

	_, err = APIClient.DaemonSets(namespace).Get(
		ctx, sbrparams.SBRAgentDaemonSetPrefix+configName, metav1.GetOptions{})
	if err == nil {
		return fmt.Errorf("DaemonSet %s/%s exists but no trusted config names namespace %q",
			namespace, sbrparams.SBRAgentDaemonSetPrefix+configName, namespace)
	}

	_, err = APIClient.K8sClient.NetworkingV1().NetworkPolicies(namespace).Get(
		ctx, sbrparams.NetworkPolicyNamePrefix+configName, metav1.GetOptions{})
	if err == nil {
		return fmt.Errorf("NetworkPolicy %s/%s exists but no trusted config names namespace %q",
			namespace, sbrparams.NetworkPolicyNamePrefix+configName, namespace)
	}

	jobName := configName + sbrparams.DeviceInitJobSuffix
	_, err = APIClient.K8sClient.BatchV1().Jobs(namespace).Get(ctx, jobName, metav1.GetOptions{})
	if err == nil {
		return fmt.Errorf("Job %s/%s exists but no trusted config names namespace %q",
			namespace, jobName, namespace)
	}

	for _, bindingName := range []string{
		sbrparams.AgentClusterRoleBindingPrefix + namespace + "-" + configName,
		sbrparams.AgentPrivilegedSCCClusterRoleBindingPrefix + namespace,
	} {
		_, err = APIClient.K8sClient.RbacV1().ClusterRoleBindings().Get(
			ctx, bindingName, metav1.GetOptions{})
		if err == nil {
			return fmt.Errorf(
				"ClusterRoleBinding %q exists but no trusted config names namespace %q",
				bindingName, namespace)
		}
	}

	return nil
}

// expectCRHasFinalizer returns an error unless the CR carries the finalizer.
func expectCRHasFinalizer(
	ctx context.Context, gvk schema.GroupVersionKind, namespace, name, finalizer string,
) error {
	cr := &unstructured.Unstructured{}
	cr.SetGroupVersionKind(gvk)
	if err := APIClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, cr); err != nil {
		return err
	}

	for _, found := range cr.GetFinalizers() {
		if found == finalizer {
			return nil
		}
	}

	return fmt.Errorf("CR %s/%s has finalizers %v, missing %q", namespace, name,
		cr.GetFinalizers(), finalizer)
}

// getCRNotFound returns nil once the CR is gone from the API server.
func getCRNotFound(ctx context.Context, gvk schema.GroupVersionKind, namespace, name string) error {
	cr := &unstructured.Unstructured{}
	cr.SetGroupVersionKind(gvk)
	err := APIClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, cr)
	if k8serrors.IsNotFound(err) {
		return nil
	}

	if err != nil {
		return err
	}

	return fmt.Errorf("CR %s/%s still exists", namespace, name)
}

// forceCleanupBoundaryCR removes a boundary CR even when a stale finalizer wedges
// it: the CRs are test-owned, so stripping their finalizers in cleanup cannot
// wedge anyone else's objects. NotFound is success.
func forceCleanupBoundaryCR(gvk schema.GroupVersionKind, namespace, name string) {
	cr := &unstructured.Unstructured{}
	cr.SetGroupVersionKind(gvk)
	err := APIClient.Get(context.Background(), client.ObjectKey{Namespace: namespace, Name: name}, cr)
	if k8serrors.IsNotFound(err) {
		return
	}

	if err != nil {
		GinkgoWriter.Printf("Warning: get CR %s/%s for cleanup: %v\n", namespace, name, err)

		return
	}

	if len(cr.GetFinalizers()) > 0 {
		cr.SetFinalizers(nil)
		if updateErr := APIClient.Update(context.Background(), cr); updateErr != nil &&
			!k8serrors.IsNotFound(updateErr) {
			GinkgoWriter.Printf("Warning: clear finalizers on %s/%s: %v\n", namespace, name, updateErr)
		}
	}

	if deleteErr := APIClient.Delete(context.Background(), cr); deleteErr != nil &&
		!k8serrors.IsNotFound(deleteErr) {
		GinkgoWriter.Printf("Warning: delete CR %s/%s: %v\n", namespace, name, deleteErr)
	}
}

// preCleanBoundarySBRC removes a stale StorageBasedRemediationConfig of the
// boundary specs from every namespace the specs use, waiting until it is fully
// gone: a leftover config keeps a DaemonSet of agents running and disturbs the
// trusted fixture the specs are about to create.
func preCleanBoundarySBRC(name string) {
	for _, namespace := range []string{
		medik8sparams.OperatorNs,
		sbrparams.BoundaryTenantNamespace,
		sbrparams.BoundaryPrefixNamespace,
	} {
		stale := buildSBRCInNamespace(namespace, name, map[string]interface{}{})
		if err := APIClient.Delete(context.Background(), stale); err != nil &&
			!k8serrors.IsNotFound(err) {
			GinkgoWriter.Printf("Warning: pre-clean delete config %s/%s: %v\n", namespace, name, err)
		}
	}

	Eventually(func() error {
		return getCRNotFound(context.Background(), sbrBoundaryGVK("StorageBasedRemediationConfig"),
			medik8sparams.OperatorNs, name)
	}, medik8sparams.DefaultTimeout, sbrparams.DefaultPollInterval).Should(Succeed(),
		"Stale trusted StorageBasedRemediationConfig %q must be fully removed before the "+
			"boundary specs recreate it", name)
}

// uncordonNodeBestEffort removes any cordon the boundary specs left on the node.
// It never fails the suite: a stuck cordon is an operator defect the specs
// already reported through their own assertions.
func uncordonNodeBestEffort(nodeName string) {
	node, err := APIClient.CoreV1Interface.Nodes().Get(
		context.TODO(), nodeName, metav1.GetOptions{})
	if err != nil {
		GinkgoWriter.Printf("DeferCleanup: could not get node %s: %v\n", nodeName, err)

		return
	}

	if !node.Spec.Unschedulable {
		return
	}

	GinkgoWriter.Printf("DeferCleanup: node %s still cordoned after boundary CR removal; "+
		"patching to uncordon\n", nodeName)
	patch := []byte(`{"spec":{"unschedulable":false}}`)
	if _, patchErr := APIClient.CoreV1Interface.Nodes().Patch(
		context.TODO(), nodeName, types.MergePatchType, patch, metav1.PatchOptions{},
	); patchErr != nil {
		GinkgoWriter.Printf("DeferCleanup: failed to uncordon node %s: %v\n", nodeName, patchErr)
	}
}
