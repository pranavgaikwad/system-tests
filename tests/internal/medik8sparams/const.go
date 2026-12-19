package medik8sparams

import (
	"os"
	"strings"
	"time"
)

const (
	// Label represents medik8s label that can be used for test cases selection.
	Label = "medik8s"
	// OperatorNs custom namespace of medik8s operators.
	OperatorNs = "openshift-workload-availability"
	// DefaultTimeout represents the default timeout.
	DefaultTimeout = 300 * time.Second

	// DefaultWorkloadImage is used when WORKLOAD_IMAGE is not set. It is
	// suitable for local connected runs; CI and disconnected clusters can
	// still override it with a mirrored image.
	DefaultWorkloadImage = "registry.access.redhat.com/ubi9/ubi-minimal:latest"

	// TrustedNamespacePrefix is the namespace prefix every medik8s operator
	// trusts in addition to its own namespace (medik8s/common pkg/boundary
	// DefaultTrustedPrefixes). The prefix namespace itself and every
	// "<prefix>-*" namespace are honored; on OpenShift only cluster
	// administrators can create them.
	TrustedNamespacePrefix = "openshift-workload-availability"
	// BoundaryObservationTimeout is how long the trusted-namespace boundary
	// specs watch a tenant-namespace CR to prove the operator performs no
	// privileged action on it.
	BoundaryObservationTimeout = 2 * time.Minute
	// BoundaryProcessingTimeout is how long the trusted-namespace boundary
	// specs wait for a trusted CR's processing signals (conditions, events,
	// finalizers).
	BoundaryProcessingTimeout = 5 * time.Minute
)

// WorkloadImage is the container image used for test workload pods. Set
// WORKLOAD_IMAGE to override the connected-cluster default. In Prow CI this is
// written to SHARED_DIR/workload_image by the medik8s-lib step and exported by
// the e2e-test commands block. Disconnected clusters should set it to a
// mirrored image.
var WorkloadImage = func() string {
	if img := strings.TrimSpace(os.Getenv("WORKLOAD_IMAGE")); img != "" {
		return img
	}

	return DefaultWorkloadImage
}()
