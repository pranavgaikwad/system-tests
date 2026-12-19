package helpers

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

const (
	testBoundaryNamespace = "boundary-test-ns"
	testBoundaryCRName    = "boundary-test-node"
	testBoundaryTimeout   = 250 * time.Millisecond
)

func boundaryTestGVK() schema.GroupVersionKind {
	return schema.GroupVersionKind{
		Group:   "remediation.medik8s.io",
		Version: "v1alpha1",
		Kind:    "BoundaryTestRemediation",
	}
}

// boundaryTestCR builds an unstructured CR carrying the given finalizers,
// conditions and phase under its status.
func boundaryTestCR(finalizers []string, conditions []interface{}, phase string) *unstructured.Unstructured {
	cr := &unstructured.Unstructured{
		Object: map[string]interface{}{
			"apiVersion": "remediation.medik8s.io/v1alpha1",
			"kind":       "BoundaryTestRemediation",
			"metadata": map[string]interface{}{
				"name":      testBoundaryCRName,
				"namespace": testBoundaryNamespace,
			},
		},
	}
	cr.SetFinalizers(finalizers)
	if len(conditions) > 0 || phase != "" {
		status := map[string]interface{}{}

		if len(conditions) > 0 {
			status["conditions"] = conditions
		}

		if phase != "" {
			status["phase"] = phase
		}

		cr.Object["status"] = status
	}

	return cr
}

func boundaryTestScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	scheme := runtime.NewScheme()
	gvk := boundaryTestGVK()
	scheme.AddKnownTypeWithName(gvk, &unstructured.Unstructured{})
	scheme.AddKnownTypeWithName(gvk.GroupVersion().WithKind(gvk.Kind+"List"), &unstructured.UnstructuredList{})

	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("failed to register core types: %v", err)
	}

	return scheme
}

func TestFetchCRProcessingStateCapturesProcessingSigns(t *testing.T) {
	gvk := boundaryTestGVK()
	processedCR := boundaryTestCR(
		[]string{"remediation.medik8s.io/test-finalizer"},
		[]interface{}{
			map[string]interface{}{
				"type":   "Processing",
				"status": "True",
				"reason": "RemediationStarted",
			},
		},
		"Fencing-Started",
	)
	k8sClient := fake.NewClientBuilder().WithScheme(boundaryTestScheme(t)).WithObjects(processedCR).Build()
	event := &corev1.Event{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: "boundary-test-event-",
			Namespace:    testBoundaryNamespace,
		},
		InvolvedObject: corev1.ObjectReference{
			Kind:      gvk.Kind,
			Name:      testBoundaryCRName,
			Namespace: testBoundaryNamespace,
		},
		Reason: "RemediationStarted",
		Type:   corev1.EventTypeNormal,
	}
	clientset := k8sfake.NewSimpleClientset(event)
	state, err := FetchCRProcessingState(context.Background(), k8sClient, clientset, gvk,
		testBoundaryNamespace, testBoundaryCRName)
	if err != nil {
		t.Fatalf("FetchCRProcessingState failed: %v", err)
	}
	if len(state.Finalizers) != 1 || state.Finalizers[0] != "remediation.medik8s.io/test-finalizer" {
		t.Errorf("expected the CR finalizer to be captured, got %v", state.Finalizers)
	}
	if len(state.Conditions) != 1 {
		t.Fatalf("expected one status condition, got %d", len(state.Conditions))
	}
	if state.Conditions[0]["reason"] != "RemediationStarted" {
		t.Errorf("expected condition reason RemediationStarted, got %v", state.Conditions[0]["reason"])
	}
	if state.Phase != "Fencing-Started" {
		t.Errorf("expected phase Fencing-Started, got %q", state.Phase)
	}
	if state.EventCount != 1 {
		t.Errorf("expected one event against the CR, got %d", state.EventCount)
	}
}

func TestFetchCRProcessingStateForIgnoredCRStaysZero(t *testing.T) {
	gvk := boundaryTestGVK()
	ignoredCR := boundaryTestCR(nil, nil, "")
	k8sClient := fake.NewClientBuilder().WithScheme(boundaryTestScheme(t)).WithObjects(ignoredCR).Build()
	clientset := k8sfake.NewSimpleClientset()
	state, err := FetchCRProcessingState(context.Background(), k8sClient, clientset, gvk,
		testBoundaryNamespace, testBoundaryCRName)
	if err != nil {
		t.Fatalf("FetchCRProcessingState failed: %v", err)
	}
	if len(state.Finalizers) != 0 || len(state.Conditions) != 0 || state.Phase != "" ||
		state.EventCount != 0 {
		t.Errorf("expected an ignored CR to keep every processing sign at zero, got %+v", state)
	}
}

func TestFetchCRProcessingStateReportsMissingCR(t *testing.T) {
	gvk := boundaryTestGVK()
	k8sClient := fake.NewClientBuilder().WithScheme(boundaryTestScheme(t)).Build()
	clientset := k8sfake.NewSimpleClientset()
	_, err := FetchCRProcessingState(context.Background(), k8sClient, clientset, gvk,
		testBoundaryNamespace, testBoundaryCRName)
	if !k8serrors.IsNotFound(err) {
		t.Errorf("expected a NotFound error for the missing CR, got %v", err)
	}
}

func TestCheckCRIgnored(t *testing.T) {
	for _, testCase := range []struct {
		name       string
		finalizers []string
		conditions []interface{}
		phase      string
		event      bool
		wantError  bool
	}{
		{name: "ignored"},
		{name: "finalizer", finalizers: []string{"test-finalizer"}, wantError: true},
		{name: "condition", conditions: []interface{}{map[string]interface{}{"type": "Processing"}}, wantError: true},
		{name: "phase", phase: "Started", wantError: true},
		{name: "event", event: true, wantError: true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			k8sClient := fake.NewClientBuilder().WithScheme(boundaryTestScheme(t)).
				WithObjects(boundaryTestCR(testCase.finalizers, testCase.conditions, testCase.phase)).Build()
			clientset := k8sfake.NewSimpleClientset()
			if testCase.event {
				_, err := clientset.CoreV1().Events(testBoundaryNamespace).Create(context.Background(),
					&corev1.Event{
						ObjectMeta: metav1.ObjectMeta{Name: "boundary-event", Namespace: testBoundaryNamespace},
						InvolvedObject: corev1.ObjectReference{
							Kind: boundaryTestGVK().Kind, Name: testBoundaryCRName, Namespace: testBoundaryNamespace,
						},
					}, metav1.CreateOptions{})
				if err != nil {
					t.Fatal(err)
				}
			}
			err := CheckCRIgnored(context.Background(), k8sClient, clientset, boundaryTestGVK(),
				testBoundaryNamespace, testBoundaryCRName)
			if (err != nil) != testCase.wantError {
				t.Errorf("CheckCRIgnored error = %v, wantError = %t", err, testCase.wantError)
			}
		})
	}
}

func TestFindCRConditionAndReason(t *testing.T) {
	state := CRProcessingState{
		Conditions: []map[string]interface{}{
			{"type": "Processing", "status": "True", "reason": "RemediationStarted"},
			{"type": "Succeeded", "status": "Unknown", "reason": "RemediationStarted"},
		},
	}
	found := findCRCondition(state, "Succeeded")
	if found == nil {
		t.Fatal("expected to find the Succeeded condition")
	}
	if found["status"] != "Unknown" {
		t.Errorf("expected Succeeded status Unknown, got %v", found["status"])
	}
	if findCRCondition(state, "Disabled") != nil {
		t.Error("expected no Disabled condition to be found")
	}
	if reason := CRConditionReason(state, "Processing"); reason != "RemediationStarted" {
		t.Errorf("expected Processing reason RemediationStarted, got %q", reason)
	}
	if reason := CRConditionReason(state, "Disabled"); reason != "" {
		t.Errorf("expected an empty reason for an absent condition, got %q", reason)
	}
}

func TestEnsureLabeledNamespaceCreatesAndLabels(t *testing.T) {
	k8sClient := fake.NewClientBuilder().WithScheme(boundaryTestScheme(t)).Build()

	if err := EnsureLabeledNamespace(context.Background(), k8sClient, testBoundaryNamespace); err != nil {
		t.Fatalf("EnsureLabeledNamespace failed: %v", err)
	}

	namespace := &corev1.Namespace{}
	if err := k8sClient.Get(context.Background(), client.ObjectKey{Name: testBoundaryNamespace},
		namespace); err != nil {
		t.Fatalf("failed to get the created namespace: %v", err)
	}
	if namespace.Labels[BoundaryNamespaceLabel] != "true" {
		t.Errorf("expected the namespace to carry %q=true, got %v",
			BoundaryNamespaceLabel, namespace.Labels)
	}

	if err := EnsureLabeledNamespace(context.Background(), k8sClient, testBoundaryNamespace); err != nil {
		t.Fatalf("second EnsureLabeledNamespace failed: %v", err)
	}
}

func TestBoundaryNamespaceRejectsUnownedNamespace(t *testing.T) {
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: testBoundaryNamespace, Annotations: map[string]string{"owner": "someone-else"},
	}}
	k8sClient := fake.NewClientBuilder().WithScheme(boundaryTestScheme(t)).WithObjects(namespace).Build()
	if err := EnsureLabeledNamespace(context.Background(), k8sClient, testBoundaryNamespace); err == nil {
		t.Fatal("expected refusal to adopt an unowned namespace")
	}
	if err := DeleteNamespaceAndWait(context.Background(), k8sClient, testBoundaryNamespace,
		testBoundaryTimeout, 10*time.Millisecond); err == nil {
		t.Fatal("expected refusal to delete an unowned namespace")
	}
	if err := k8sClient.Get(context.Background(), client.ObjectKey{Name: testBoundaryNamespace},
		namespace); err != nil {
		t.Fatalf("unowned namespace must remain: %v", err)
	}
	if namespace.Labels[BoundaryNamespaceLabel] != "" || namespace.Annotations["owner"] != "someone-else" {
		t.Fatalf("unowned namespace changed: %+v", namespace)
	}
}

func TestDeleteNamespaceAndWaitRemovesExistingAndToleratesMissing(t *testing.T) {
	k8sClient := fake.NewClientBuilder().WithScheme(boundaryTestScheme(t)).
		WithObjects(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
			Name: testBoundaryNamespace, Labels: map[string]string{BoundaryNamespaceLabel: "true"},
		}}).
		Build()

	if err := DeleteNamespaceAndWait(context.Background(), k8sClient, testBoundaryNamespace,
		testBoundaryTimeout, 10*time.Millisecond); err != nil {
		t.Fatalf("DeleteNamespaceAndWait failed on an existing namespace: %v", err)
	}

	err := k8sClient.Get(context.Background(), client.ObjectKey{Name: testBoundaryNamespace},
		&corev1.Namespace{})
	if !k8serrors.IsNotFound(err) {
		t.Errorf("expected the namespace to be gone, got %v", err)
	}

	// A namespace that never existed is success: cleanup must tolerate IsNotFound.
	if err := DeleteNamespaceAndWait(context.Background(), k8sClient,
		"boundary-never-existed", testBoundaryTimeout, 10*time.Millisecond); err != nil {
		t.Errorf("DeleteNamespaceAndWait must tolerate a missing namespace: %v", err)
	}
}
