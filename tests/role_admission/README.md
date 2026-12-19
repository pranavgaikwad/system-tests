# Role Admission suite

Cross-operator security tests for the workload-availability remediation
operators: FAR, SNR, SBR and MDR. This suite lives outside the per-operator
directories because its specs exercise all four operators in one run.

## Trusted Namespace Boundary ([RHWA-2453](https://redhat.atlassian.net/browse/RHWA-2453))

A remediation CR (`FenceAgentsRemediation`, `SelfNodeRemediation`,
`StorageBasedRemediation`, `MachineDeletionRemediation`) must only be honored
when it is created in the operator's trusted namespaces. The remediation
operators deploy **no trusted-namespace admission webhook**: the API server
accepts a CR in any namespace, and enforcement is the controller-side gate
that runs before the real reconciler. (FAR keeps its pre-existing
*spec-validation* webhook; the operator table's minimal spec satisfies it.)
A tenant with namespace `edit` can still create a remediation CR in their own
namespace, but every controller must ignore it instead of acting on it with
cluster-wide privileges.

Two specs cycle through the four operators one at a time, creating each
operator's CR in a generated foreign namespace:

1. **Fake node** (non-destructive, `reportxml.ID("2453")`) — the CRs name the
   nonexistent node `incorrect-node-name`. Per operator: the create must
   succeed (proving no trusted-namespace webhook blocks it), the controller
   must log its `Ignoring <Kind> in untrusted namespace` denial naming the CR,
   and the CR must never gain a finalizer, conditions, phase, or events.
   Trusted FAR, SNR, and MDR copies must reach node-not-found conditions and Warning events.
   FAR also uses a generated prefix-trusted namespace.
   MDR also uses `openshift-machine-api`, creating only the remediation CR there.
   A foreign SBR config must create none of its seven privileged artifacts.
   The deployed trusted config must have its ServiceAccount and both ClusterRoleBindings.
   A trusted FAR template must fail status validation against TEST-NET-1 address `192.0.2.1`.
   Its identical foreign copy must remain untouched.
   All added CRs must disappear without held finalizers.
2. **Real node** (destructive, nightly) — the same cycle naming a real master
   node (gated on ≥3 Ready masters), additionally verifying the node stays
   Ready with an unchanged boot ID and no remediation taints. On a regressed
   build a controller honors the foreign CR and reboots, taints, fences or
   Machine-deletes the target — the regression signal.
   After those checks, a trusted SBR request must cordon the master and gain its finalizer.
   Deletion must release the finalizer and remove the cordon without changing the node boot ID.
   The spec registers deletion and an uncordon recovery callback before creation.

The SNR suite separately checks its peer-health reader under RHWA-2453.
One API-isolated worker must ignore a foreign request, then reboot for a trusted request during the same fault.
See [the SNR catalog](../snr-operator/README.md).

Each CR's YAML and each controller's denial line are printed through
`GinkgoWriter`: emitted on failure, or on passing runs with
`-ginkgo.always-emit-ginkgo-writer`.

Full specification: [docs/TESTCASES/rhwa-2453.md](../../docs/TESTCASES/rhwa-2453.md).

- **Operators**: FAR, SNR, SBR and MDR candidate builds containing the
  controller-side trusted-namespace gate, all installed in
  `openshift-workload-availability`
- **SBR setup is self-provisioned**: SBR's remediation controller runs in the
  **sbr-agent DaemonSet**, not its controller-manager, and that DaemonSet only
  exists while a `StorageBasedRemediationConfig` CR does. When no agent pods
  are Running, `BeforeAll` creates the default SBRC with
  `spec.sharedStorageClass` set to the first RWX-compatible StorageClass it
  finds (fs mode requires shared storage) and `spec.detectOnlyMode: Enabled`
  (the agent keeps watching `StorageBasedRemediation` CRs — all the specs
  need — but skips the watchdog pre-flight check, which SNR's agent would
  otherwise hold busy on the same nodes), waits up to 15 minutes for the
  DaemonSet to roll, and deletes the config in cleanup; a pre-existing config
  named `config` that cannot roll (a leftover from an aborted run) is
  repaired to exactly these two fields.
- **Cluster**: spec 1 any topology (targets a fake node); spec 2 needs 3+
  Ready masters
- **Trusted SBR controls**: the deployed config must be named `config`, with detect-only enabled and a nonempty shared storage class.
- **Environment**: connected or disconnected, with RWX-compatible storage.
  The runner needs administrator permissions to create `openshift-*` namespaces and read ClusterRoleBindings.

### Running it

```bash
export KUBECONFIG=/absolute/path/to/kubeconfig
export ECO_TEST_FEATURES=role_admission
export ECO_TEST_LABELS='role-admission && stability:candidate'
export WORKLOAD_IMAGE=registry.access.redhat.com/ubi9/ubi-minimal:latest

scripts/test-runner.sh
```

Both specs are the only `stability:candidate` specs in this suite, so the
label filter above selects exactly them. To run non-destructive spec 1 only,
add `&& disruption:nondestructive` to `ECO_TEST_LABELS`. Or invoke ginkgo
directly:

```bash
ginkgo -v --label-filter="role-admission && stability:candidate" \
    --focus="Trusted Namespace Boundary" ./tests/role_admission/...
```

While it runs, `tools/watch/medik8s-controller-logs.sh` is the live signal: it
tails all four controllers at once and greps for exactly the denial pattern
(`Ignoring <Kind> in untrusted namespace`), so each line that scrolls by is a
controller acknowledging it ignored a foreign-namespace CR — silence from an
operator whose CR was just created is the regression signal. Complement it
with `tools/watch/snr-watch.sh --loop` for cluster state (foreign-namespace
CRs, and the real target staying Ready); run `tools/node-preflight.sh` first
to confirm the cluster is healthy.

Use `watch -n 5 -d tools/watch/boundary-watch.sh` to see the added conditions, artifact checks, and cordon cycle.
On macOS without `watch`, use `tools/watch/boundary-watch.sh --loop`.
Record node boot IDs before the run.
Foreign CR fields must remain empty.
The SBR trusted cordon must clear without a changed boot ID.
