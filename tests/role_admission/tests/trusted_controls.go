package tests

import (
	"context"
	"fmt"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/medik8s/system-tests/tests/internal/helpers"
	. "github.com/medik8s/system-tests/tests/internal/medik8sinittools"
	"github.com/medik8s/system-tests/tests/internal/medik8sparams"
	"github.com/medik8s/system-tests/tests/role_admission/internal/roleadmissionparams"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func createTrustedBoundaryNamespace(ctx context.Context) *corev1.Namespace {
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		GenerateName: medik8sparams.TrustedNamespacePrefix + "-",
		Labels:       map[string]string{helpers.BoundaryNamespaceLabel: "true"},
	}}
	Expect(APIClient.Create(ctx, namespace)).To(Succeed())
	DeferCleanup(func() {
		Expect(deleteBoundaryNamespace(ctx, namespace)).To(Succeed())
	})

	return namespace
}

func deferBoundaryResourceDeletion(ctx context.Context, operator boundaryOperator, resource *unstructured.Unstructured) {
	DeferCleanup(func() {
		deleteBoundaryCR(ctx, operator, resource.GetName(), resource.GetNamespace())
	})
}

func deleteCheckedBoundaryCR(ctx context.Context, operator boundaryOperator, name, namespace string) {
	Expect(helpers.DeleteRemediationCR(ctx, APIClient, operator.gvk(), name, namespace,
		roleadmissionparams.DefaultPollInterval, roleadmissionparams.RemediationCRDeletionTimeout,
		GinkgoWriter.Printf)).To(BeTrue(), "%s %s/%s must disappear without a held finalizer",
		operator.kind, namespace, name)
}

// The same table entry must produce node-not-found conditions and a Warning event in a trusted namespace.
func assertTrustedBoundaryProcessed(ctx context.Context, operator boundaryOperator, namespace string) {
	reasons := map[string]string{
		"FAR": "RemediationFinishedNodeNotFound",
		"SNR": "RemediationSkippedNodeNotFound",
		"MDR": "RemediationCannotStartNodeNotFound",
	}
	eventReason := "RemediationCannotStart"
	if operator.name == "FAR" {
		eventReason = "NodeNotFound"
	}
	Eventually(func() error {
		state, err := helpers.FetchCRProcessingState(ctx, APIClient, EventsClient, operator.gvk(),
			namespace, roleadmissionparams.TestNodeName)
		if err != nil {
			return err
		}
		for _, conditionType := range []string{"Processing", "Succeeded"} {
			if reason := helpers.CRConditionReason(state, conditionType); reason != reasons[operator.name] {
				return fmt.Errorf("%s %s reason is %q, want %q", operator.kind,
					conditionType, reason, reasons[operator.name])
			}
		}
		events, err := helpers.ListEventsForObject(ctx, EventsClient, helpers.InvolvedObjectRef{
			Kind: operator.kind, Name: roleadmissionparams.TestNodeName, Namespace: namespace,
		})
		if err != nil {
			return err
		}
		for _, event := range events {
			if event.Type == corev1.EventTypeWarning && event.Reason == eventReason &&
				(operator.name != "MDR" || strings.Contains(event.Message, "Could not get remediation target Node")) {
				return nil
			}
		}

		return fmt.Errorf("%s %s must have a Warning event with reason %s", operator.kind, namespace, eventReason)
	}, medik8sparams.DefaultTimeout, roleadmissionparams.DefaultPollInterval).Should(Succeed())
}

func exerciseTrustedBoundary(ctx context.Context, operator boundaryOperator, namespace string) {
	resource := buildBoundaryCR(operator, roleadmissionparams.TestNodeName, namespace)
	deferBoundaryResourceDeletion(ctx, operator, resource)
	Expect(APIClient.Create(ctx, resource)).To(Succeed())
	assertTrustedBoundaryProcessed(ctx, operator, namespace)
	deleteCheckedBoundaryCR(ctx, operator, resource.GetName(), namespace)
}

func readTrustedBoundaryConfig(ctx context.Context) *unstructured.Unstructured {
	config := &unstructured.Unstructured{}
	config.SetGroupVersionKind(sbrcGVK())
	Expect(APIClient.Get(ctx, client.ObjectKey{
		Name: roleadmissionparams.DefaultSBRCName, Namespace: medik8sparams.OperatorNs,
	}, config)).To(Succeed(), "The boundary controls require the deployed config named config")
	mode, _, err := unstructured.NestedString(config.Object, "spec", "detectOnlyMode")
	Expect(err).ToNot(HaveOccurred())
	Expect(mode).To(Equal(roleadmissionparams.DefaultSBRCDetectOnlyMode),
		"The trusted boundary control requires detect-only agents")

	return config
}

// Only NotFound establishes absence. Permission and transport errors must fail this check.
func assertNoPrivilegedConfigArtifacts(ctx context.Context, namespace, configName string) error {
	for _, object := range []client.Object{
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "sbr-agent", Namespace: namespace}},
		&corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: configName + "-shared-storage", Namespace: namespace}},
		&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Name: "sbr-agent-" + configName, Namespace: namespace}},
		&networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "sbr-agent-" + configName, Namespace: namespace}},
		&batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: configName + "-sbr-device-init", Namespace: namespace}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "sbr-agent-" + namespace + "-" + configName}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "sbr-operator-sbr-agent-privileged-scc-" + namespace}},
	} {
		err := APIClient.Get(ctx, client.ObjectKeyFromObject(object), object)
		if err == nil {
			return fmt.Errorf("foreign config must not create %T %s", object, client.ObjectKeyFromObject(object))
		}
		if !k8serrors.IsNotFound(err) {
			return err
		}
	}

	return nil
}

// This is the reviewed SafeUpgradeTemplate fixture, scoped here because FAR's internal package is not accessible.
func buildBoundaryTemplate(operator boundaryOperator, namespace string) *unstructured.Unstructured {
	operator.spec = map[string]interface{}{
		"statusValidationSample": int64(1),
		"template": map[string]interface{}{"spec": map[string]interface{}{
			"agent": "fence_ipmilan", "retrycount": int64(7), "retryinterval": "7s", "timeout": "45s",
			"remediationStrategy": "ResourceDeletion",
			"sharedparameters": map[string]interface{}{
				"--action": "reboot", "--ip": "192.0.2.1", "--username": "fbc-test",
				"--password": "unused-not-a-real-secret", "--lanplus": "",
			},
			"nodeparameters": map[string]interface{}{
				"--ipport": map[string]interface{}{roleadmissionparams.TestNodeName: "6233"},
			},
		}},
	}

	return buildBoundaryCR(operator, "boundary-template", namespace)
}

func assertBoundaryTemplateValidated(ctx context.Context, template *unstructured.Unstructured) {
	Eventually(func() error {
		current := template.DeepCopy()
		if err := APIClient.Get(ctx, client.ObjectKeyFromObject(current), current); err != nil {
			return err
		}
		conditions, _, err := unstructured.NestedSlice(current.Object, "status", "conditions")
		if err != nil {
			return err
		}
		for _, rawCondition := range conditions {
			condition, ok := rawCondition.(map[string]interface{})
			if ok && condition["type"] == "FenceAgentStatusValidationSucceeded" &&
				condition["status"] == "False" && condition["reason"] == "ValidationFailed" &&
				condition["observedGeneration"] == current.GetGeneration() {
				return nil
			}
		}

		return fmt.Errorf("trusted template must report current-generation ValidationFailed")
	}, medik8sparams.DefaultTimeout, roleadmissionparams.DefaultPollInterval).Should(Succeed())
}

func verifyBoundaryCordon(ctx context.Context, baseline *nodeBaseline, wantCordoned bool) error {
	if err := baseline.verifyNotRemediated(ctx); err != nil {
		return err
	}
	node := &corev1.Node{}
	if err := APIClient.Get(ctx, client.ObjectKey{Name: baseline.name}, node); err != nil {
		return err
	}
	if node.Spec.Unschedulable != wantCordoned {
		return fmt.Errorf("node %s cordon is %t, want %t", baseline.name, node.Spec.Unschedulable, wantCordoned)
	}

	return nil
}
