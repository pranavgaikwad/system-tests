package helpers

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// BoundaryNamespaceLabel marks namespaces created by the trusted-namespace
// boundary specs, so a leftover from an interrupted run is recognizable as
// test-owned before it is pre-cleaned.
const BoundaryNamespaceLabel = "test.medik8s.io/boundary-test"

// EnsureLabeledNamespace refuses to adopt a namespace without the boundary label.
func EnsureLabeledNamespace(ctx context.Context, apiClient client.Client, name string) error {
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name: name, Labels: map[string]string{BoundaryNamespaceLabel: "true"},
	}}
	if err := apiClient.Create(ctx, namespace); err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("create namespace %s: %w", name, err)
	}

	namespace = &corev1.Namespace{}
	if err := apiClient.Get(ctx, client.ObjectKey{Name: name}, namespace); err != nil {
		return fmt.Errorf("get namespace %s: %w", name, err)
	}

	if namespace.Labels[BoundaryNamespaceLabel] != "true" {
		return fmt.Errorf("refusing to adopt namespace %s without %s=true", name, BoundaryNamespaceLabel)
	}

	return nil
}

// DeleteNamespaceAndWait deletes the named namespace when it still exists and
// has the boundary label. It waits for absence and accepts NotFound.
func DeleteNamespaceAndWait(
	ctx context.Context, apiClient client.Client, name string, timeout, pollInterval time.Duration,
) error {
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
	if err := apiClient.Get(waitCtx, client.ObjectKey{Name: name}, namespace); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}

		return fmt.Errorf("get namespace %s: %w", name, err)
	}
	if namespace.Labels[BoundaryNamespaceLabel] != "true" {
		return fmt.Errorf("refusing to delete namespace %s without %s=true", name, BoundaryNamespaceLabel)
	}
	if err := apiClient.Delete(waitCtx, namespace); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("delete namespace %s: %w", name, err)
	}

	return wait.PollUntilContextCancel(waitCtx, pollInterval, true,
		func(ctx context.Context) (bool, error) {
			err := apiClient.Get(ctx, client.ObjectKey{Name: name}, &corev1.Namespace{})
			if apierrors.IsNotFound(err) {
				return true, nil
			}

			if err != nil {
				return false, err
			}

			return false, nil
		})
}

// CRProcessingState captures the externally visible signs of an operator
// having processed a custom resource: finalizers, status conditions, the
// status phase, and the number of events recorded against it. A CR the
// operator ignores keeps all four at their zero values.
type CRProcessingState struct {
	Finalizers []string
	Conditions []map[string]interface{}
	Phase      string
	EventCount int
}

// FetchCRProcessingState reads one CR and its events. The returned error
// wraps the underlying API error, so callers can branch on IsNotFound.
func FetchCRProcessingState(
	ctx context.Context,
	apiClient client.Client,
	clientset kubernetes.Interface,
	gvk schema.GroupVersionKind,
	namespace, name string,
) (CRProcessingState, error) {
	cr := &unstructured.Unstructured{}
	cr.SetGroupVersionKind(gvk)
	if err := apiClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, cr); err != nil {
		return CRProcessingState{}, err
	}

	events, err := ListEventsForObject(ctx, clientset,
		InvolvedObjectRef{Kind: gvk.Kind, Name: name, Namespace: namespace})
	if err != nil {
		return CRProcessingState{}, err
	}

	rawConditions, _, _ := unstructured.NestedSlice(cr.Object, "status", "conditions")
	conditions := make([]map[string]interface{}, 0, len(rawConditions))
	for _, rawCondition := range rawConditions {
		if condition, ok := rawCondition.(map[string]interface{}); ok {
			conditions = append(conditions, condition)
		}
	}

	phase, _, _ := unstructured.NestedString(cr.Object, "status", "phase")

	return CRProcessingState{
		Finalizers: cr.GetFinalizers(),
		Conditions: conditions,
		Phase:      phase,
		EventCount: len(events),
	}, nil
}

// findCRCondition returns the status condition with the given type, or nil
// when the CR carries no such condition.
func findCRCondition(state CRProcessingState, conditionType string) map[string]interface{} {
	for _, condition := range state.Conditions {
		if condition["type"] == conditionType {
			return condition
		}
	}

	return nil
}

// CRConditionReason returns the reason of the condition with the given type,
// or an empty string when the condition is absent.
func CRConditionReason(state CRProcessingState, conditionType string) string {
	condition := findCRCondition(state, conditionType)
	if condition == nil {
		return ""
	}

	reason, _ := condition["reason"].(string)

	return reason
}

// CheckCRIgnored rejects any visible processing of the given resource kind.
func CheckCRIgnored(
	ctx context.Context, apiClient client.Client, clientset kubernetes.Interface,
	gvk schema.GroupVersionKind, namespace, name string,
) error {
	state, err := FetchCRProcessingState(ctx, apiClient, clientset, gvk, namespace, name)
	if err != nil {
		return err
	}
	if len(state.Finalizers) != 0 || len(state.Conditions) != 0 || state.Phase != "" || state.EventCount != 0 {
		return fmt.Errorf("%s %s/%s must stay untouched, got %+v", gvk.Kind, namespace, name, state)
	}

	return nil
}
