package tests

import (
	"context"
	"fmt"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/rh-ecosystem-edge/eco-goinfra/pkg/deployment"
	"github.com/rh-ecosystem-edge/eco-goinfra/pkg/pod"
	"github.com/rh-ecosystem-edge/eco-goinfra/pkg/reportxml"

	"github.com/medik8s/system-tests/tests/internal/helpers"
	"github.com/medik8s/system-tests/tests/internal/labels"
	. "github.com/medik8s/system-tests/tests/internal/medik8sinittools"
	"github.com/medik8s/system-tests/tests/internal/medik8sparams"
	"github.com/medik8s/system-tests/tests/snr-operator/internal/snrparams"
)

// The peer-health boundary specs (RHWA-2455) verify the CVE-2026-133354 fix
// on the SNR 5.8 stream in the one place the reconciler guard does not reach:
// the peer-health gRPC server. When an agent loses api-server connectivity it
// asks its peers whether a SelfNodeRemediation CR names it, and reboots itself
// when a peer says no. The fix makes the peer skip CRs outside the trusted
// namespaces, so a tenant-namespace CR must never produce an unhealthy
// verdict, while an operator-namespace CR still must.
//
// Both specs isolate one worker's agent from the api-server only, leaving the
// peer channel open, and pin minPeersForRemediation to 1 so a single peer
// verdict decides. The pair is the counterfactual: the trusted CR reboots the
// isolated node through the peer channel, proving the channel works and the
// verdict can be unhealthy; the foreign CR leaves the node alone, proving the
// peer answered -- an unanswered consult self-fences the node after
// maxTimeForNoPeersResponse (30s), so surviving the observation window is
// itself proof that a peer responded with the healthy verdict.
//
// The destructive trusted remediation cycle through the normal reconcile path
// stays covered by worker_remediation.go and master_remediation.go; the
// reconciler-side foreign rejection stays covered by the role_admission suite
// (RHWA-2453).

var _ = Describe("SNR Peer-Health Trusted-Namespace Boundary",
	Serial,
	Ordered,
	ContinueOnFailure,
	Label(labels.OperatorSNR, snrparams.Label,
		labels.DisruptionDestructive, labels.FrequencyNightly), func() {
		var (
			ctx              context.Context
			rebootNodeName   string
			healthyNodeName  string
			routeTool        string
			originalMinPeers int64
			originalFound    bool
		)

		BeforeAll(func() {
			ctx = context.Background()

			By("Verifying the SNR controller-manager deployment is ready")

			snrDeployment, err := deployment.Pull(
				APIClient, snrparams.OperatorDeploymentName, medik8sparams.OperatorNs)
			Expect(err).ToNot(HaveOccurred(), "Failed to get SNR deployment")
			Expect(snrDeployment.IsReady(medik8sparams.DefaultTimeout)).To(BeTrue(),
				"SNR deployment is not Ready")

			By("Verifying the cluster has enough Ready worker nodes")

			readyWorkerCount, countErr := helpers.CountReadyWorkerNodes(ctx, APIClient)
			Expect(countErr).ToNot(HaveOccurred(), "Failed to count Ready worker nodes")
			if readyWorkerCount < snrparams.MinWorkersForPeerCheck {
				Skip(fmt.Sprintf(
					"the peer-health boundary specs need at least %d Ready worker nodes, found %d",
					snrparams.MinWorkersForPeerCheck, readyWorkerCount))
			}

			By("Selecting the two worker nodes under test")

			rebootNode, selectErr := helpers.SelectWorkerNode(ctx, APIClient)
			Expect(selectErr).ToNot(HaveOccurred(), "Failed to select the worker node to reboot")
			rebootNodeName = rebootNode.Name
			healthyNode, healthyErr := helpers.SelectWorkerNode(ctx, APIClient, rebootNodeName)
			Expect(healthyErr).ToNot(HaveOccurred(),
				"Failed to select a second worker node distinct from %q", rebootNodeName)
			healthyNodeName = healthyNode.Name
			Expect(healthyNodeName).ToNot(Equal(rebootNodeName),
				"The two specs must isolate different nodes")
			GinkgoWriter.Printf(
				"Nodes under test: %s (must reboot on a trusted CR), %s (must not reboot on a "+
					"foreign CR); minPeersForRemediation pinned to %d\n",
				rebootNodeName, healthyNodeName, snrparams.BoundaryPeerHealthMinPeers)

			By("Verifying the SNR agent DaemonSet pods are Running")

			Eventually(
				verifyDSPodsRunning, snrparams.DSPodRestartTimeout, snrparams.DefaultPollInterval).Should(Succeed(),
				"SNR DaemonSet pods must be Running before the peer-health boundary specs start")

			By("Resolving how to manipulate routes inside the agent container")

			routeTool = resolveRouteTool(agentPodNameOnNode(rebootNodeName))

			By("Pinning minPeersForRemediation to one peer verdict for both specs")

			originalMinPeers, originalFound = readSNRCMinPeers()
			GinkgoWriter.Printf("minPeersForRemediation: original %d (set=%t)\n",
				originalMinPeers, originalFound)
			setSNRCMinPeers(snrparams.BoundaryPeerHealthMinPeers)

			DeferCleanup(func() {
				By("DeferCleanup: restoring the original minPeersForRemediation")

				restoreSNRCMinPeers(originalMinPeers, originalFound)
			})

			By("Letting every agent re-discover its peers after the rollout")

			Consistently(
				verifyDSPodsRunning, snrparams.PeerListSettleTimeout,
				snrparams.DefaultPollInterval).Should(Succeed(),
				"SNR DaemonSet pods must stay Running while every agent refreshes its peer list")

			By("Asserting the agent container carries the pinned MIN_PEERS_FOR_REMEDIATION")

			podName := agentPodNameOnNode(rebootNodeName)
			Expect(agentMinPeersEnv(podName)).
				To(Equal(fmt.Sprintf("%d", snrparams.BoundaryPeerHealthMinPeers)),
					"Agent pod %q must carry %s=%d rendered from the SNRC",
					podName, snrparams.MinPeersEnvVarName, snrparams.BoundaryPeerHealthMinPeers)

			By("Pre-cleaning stale boundary CRs and the tenant namespace")

			Expect(helpers.DeleteNamespaceAndWait(ctx, APIClient, snrparams.BoundaryTenantNamespace,
				medik8sparams.DefaultTimeout, snrparams.DefaultPollInterval)).To(Succeed(),
				"Stale namespace %q must be fully removed before the peer-health specs recreate it",
				snrparams.BoundaryTenantNamespace)
			Expect(helpers.EnsureLabeledNamespace(ctx, APIClient,
				snrparams.BoundaryTenantNamespace)).To(Succeed(),
				"Failed to create boundary namespace %q", snrparams.BoundaryTenantNamespace)

			for _, namespace := range []string{
				medik8sparams.OperatorNs,
				snrparams.BoundaryTenantNamespace,
			} {
				helpers.DeleteRemediationCR(ctx, APIClient, snrGVK, rebootNodeName, namespace,
					snrparams.DefaultPollInterval, snrparams.RemediationCRDeletionTimeout,
					GinkgoWriter.Printf)
				helpers.DeleteRemediationCR(ctx, APIClient, snrGVK, healthyNodeName, namespace,
					snrparams.DefaultPollInterval, snrparams.RemediationCRDeletionTimeout,
					GinkgoWriter.Printf)
			}

			DeferCleanup(func() {
				By("DeferCleanup: removing the boundary CRs and the tenant namespace")

				for _, node := range []string{rebootNodeName, healthyNodeName} {
					for _, namespace := range []string{
						medik8sparams.OperatorNs,
						snrparams.BoundaryTenantNamespace,
					} {
						helpers.DeleteRemediationCR(ctx, APIClient, snrGVK, node, namespace,
							snrparams.DefaultPollInterval, snrparams.RemediationCRDeletionTimeout,
							GinkgoWriter.Printf)
					}
				}

				if err := helpers.DeleteNamespaceAndWait(ctx, APIClient,
					snrparams.BoundaryTenantNamespace,
					medik8sparams.DefaultTimeout, snrparams.DefaultPollInterval); err != nil {
					GinkgoWriter.Printf("Warning: failed to remove namespace %q: %v\n",
						snrparams.BoundaryTenantNamespace, err)
				}
			})
		})

		It("Verify a peer reports unhealthy for a trusted-namespace SelfNodeRemediation and the "+
			"isolated agent reboots its node",
			reportxml.ID("2455"),
			Label(
				labels.OperatorSNR,
				labels.TierResiliency,
				labels.DisruptionDestructive,
				labels.PlatformAny,
				labels.ComponentRemediation,
				labels.FrequencyNightly,
				labels.StabilityCandidate,
			), func() {
				agent := prepareAPIOnlyIsolatedAgent(ctx, rebootNodeName, routeTool)

				DeferCleanup(func() {
					By("DeferCleanup: removing the trusted CR, blackhole routes, and waiting for recovery")

					helpers.DeleteRemediationCR(ctx, APIClient, snrGVK, rebootNodeName,
						medik8sparams.OperatorNs, snrparams.DefaultPollInterval,
						snrparams.RemediationCRDeletionTimeout, GinkgoWriter.Printf)
					removeBlackholeRoutes(agent)
					Expect(helpers.WaitForNodeReady(ctx, APIClient, rebootNodeName,
						snrparams.DefaultPollInterval, snrparams.NodeReadyTimeout,
						GinkgoWriter.Printf)).To(Succeed(),
						"Node %q must return Ready after the peer-confirmed self-fence reboot",
						rebootNodeName)
					Eventually(
						verifyDSPodsRunning, snrparams.DSPodRestartTimeout,
						snrparams.DefaultPollInterval).Should(Succeed(),
						"SNR DaemonSet pods must be Running again after the reboot")
				})

				By("Isolating the agent from the api-server while every peer stays reachable")

				isolationDone := isolateAgentInBackground(agent, snrparams.IsolationRebootHoldDuration)

				By("Waiting for the blackhole routes to be applied inside the agent pod")

				Eventually(func() error {
					return verifyBlackholeRoutesApplied(agent)
				}, medik8sparams.DefaultTimeout, snrparams.DefaultPollInterval).Should(Succeed(),
					"The agent on node %q must really lose the api-server before the trusted CR "+
						"is created; without the fault the reboot below proves nothing about the "+
						"peer channel", rebootNodeName)

				By("Creating the trusted SelfNodeRemediation naming the isolated node")

				trustedSNR := buildBoundarySNRCR(medik8sparams.OperatorNs, rebootNodeName)
				Expect(APIClient.Create(ctx, trustedSNR)).To(Succeed(),
					"Trusted SelfNodeRemediation must be admitted")

				By("Asserting the node reboots: the peer channel delivered the unhealthy verdict")

				Expect(helpers.WaitForNodeReboot(ctx, APIClient, rebootNodeName, agent.bootID,
					snrparams.DefaultPollInterval, snrparams.NodeReadyTimeout,
					GinkgoWriter.Printf)).To(Succeed(),
					"Node %q must reboot: its api-server is unreachable, so the agent can only "+
						"learn about the trusted SelfNodeRemediation from a peer, and the peer "+
						"must report it unhealthy", rebootNodeName)

				// The reboot kills the exec mid-window; its outcome is reported
				// but not asserted on -- the boot ID change above is the verdict.
				select {
				case isolationErr := <-isolationDone:
					GinkgoWriter.Printf(
						"isolation exec ended (%v), expected when the node reboots\n", isolationErr)
				case <-time.After(snrparams.IsolationExecTimeout):
					GinkgoWriter.Printf("isolation exec still running after the reboot; ignoring\n")
				}
			})

		It("Verify a peer skips a tenant-namespace SelfNodeRemediation and the isolated agent "+
			"leaves its node alone",
			reportxml.ID("2455"),
			Label(
				labels.OperatorSNR,
				labels.TierResiliency,
				labels.DisruptionDestructive,
				labels.PlatformAny,
				labels.ComponentRemediation,
				labels.FrequencyNightly,
				labels.StabilityCandidate,
			), func() {
				agent := prepareAPIOnlyIsolatedAgent(ctx, healthyNodeName, routeTool)

				DeferCleanup(func() {
					By("DeferCleanup: dumping the peer agents' untrusted-namespace handling as evidence")

					if err := findMessageInDSPodLogs(snrparams.SNRUntrustedNamespaceLogMsg,
						snrparams.BoundaryLogWindow); err != nil {
						GinkgoWriter.Printf("peer skip-line lookup (evidence only): %v\n", err)
					} else {
						GinkgoWriter.Printf(
							"peer skip-line found in the agent logs (evidence only): %q\n",
							snrparams.SNRUntrustedNamespaceLogMsg)
					}

					By("DeferCleanup: removing the foreign CR and any leftover blackhole routes")

					helpers.DeleteRemediationCR(ctx, APIClient, snrGVK, healthyNodeName,
						snrparams.BoundaryTenantNamespace, snrparams.DefaultPollInterval,
						snrparams.RemediationCRDeletionTimeout, GinkgoWriter.Printf)
					removeBlackholeRoutes(agent)

					Eventually(func() error {
						return verifyNoBlackholeRoutes(agent)
					}, medik8sparams.DefaultTimeout, snrparams.DefaultPollInterval).Should(Succeed(),
						"Agent pod %q must have no blackhole route left to the api-server",
						agent.podName)
				})

				By("Creating the foreign SelfNodeRemediation naming the node under test")

				foreignSNR := buildBoundarySNRCR(snrparams.BoundaryTenantNamespace, healthyNodeName)
				Expect(APIClient.Create(ctx, foreignSNR)).To(Succeed(),
					"Tenant SelfNodeRemediation must be admitted: the reduced fix guards at "+
						"reconcile time, not at admission")

				By("Isolating the agent from the api-server while every peer stays reachable")

				// Gated, unlike the previous spec: this one asserts that nothing
				// happened, and nothing happens just as convincingly when the
				// fault was never applied. The exec runs to completion here
				// because the node is expected to survive.
				Expect(isolateAgent(agent, snrparams.IsolationHoldDuration)).To(Succeed(),
					"The agent on node %q must really lose the api-server for the whole "+
						"observation window; without the fault the no-reboot assertion below "+
						"proves nothing", healthyNodeName)

				By("Asserting the node under test did not reboot and stays Ready")

				// An agent whose peers never answer self-fences after
				// maxTimeForNoPeersResponse (30s), so a node that survives the
				// whole window proved that a peer answered -- with the healthy
				// verdict, because the only SelfNodeRemediation naming it lives
				// outside the trusted namespaces. A regressed peer that honors
				// the foreign CR reports unhealthy and the node reboots here.
				Consistently(func() error {
					return verifyNodeNotRebooted(ctx, healthyNodeName, agent.bootID)
				}, snrparams.RebootSettleWindow, snrparams.DefaultPollInterval).Should(Succeed(),
					"Node %q must not reboot: the peer-health server must skip the "+
						"tenant-namespace SelfNodeRemediation %s/%s",
					healthyNodeName, snrparams.BoundaryTenantNamespace, healthyNodeName)

				By("Verifying the foreign CR was never processed")

				Expect(assertSNRIgnored(ctx, snrparams.BoundaryTenantNamespace,
					healthyNodeName)).To(Succeed(),
					"Tenant-namespace SelfNodeRemediation %s/%s must stay completely inert",
					snrparams.BoundaryTenantNamespace, healthyNodeName)
			})
	})

// prepareAPIOnlyIsolatedAgent collects the handle on the agent pod running on
// nodeName and the addresses whose blackholing cuts that agent off from the
// api-server alone. Peer addresses are deliberately left out: the peer channel
// is the behaviour under test.
func prepareAPIOnlyIsolatedAgent(ctx context.Context, nodeName, resolvedRouteTool string) isolatedAgent {
	By(fmt.Sprintf("Resolving the api-server addresses to blackhole for node %q", nodeName))

	apiIPs := apiServerClusterIPs()
	Expect(apiIPs).ToNot(BeEmpty(),
		"Service default/kubernetes must report at least one cluster IP to blackhole")

	By("Recording the boot ID of the node under test")

	bootID, bootErr := helpers.GetNodeBootIDFromAPI(ctx, APIClient, nodeName)
	Expect(bootErr).ToNot(HaveOccurred(),
		"Must read the boot ID of node %q before the fault injection", nodeName)

	return isolatedAgent{
		podName:      agentPodNameOnNode(nodeName),
		routeTool:    resolvedRouteTool,
		blackholeIPs: apiIPs,
		bootID:       bootID,
	}
}

// isolateAgentInBackground applies the blackhole routes inside the agent pod
// without blocking the spec, so the spec can act -- create the trusted CR --
// while the isolation holds. The returned channel yields the exec's outcome
// when it ends: the reboot that ends it early is the expected success shape
// for the trusted-CR spec. The pod is pulled in the calling goroutine because
// the builder's Expect calls must stay on the spec goroutine.
func isolateAgentInBackground(agent isolatedAgent, hold time.Duration) <-chan error {
	agentPod, pullErr := pod.Pull(APIClient, agent.podName, medik8sparams.OperatorNs)
	Expect(pullErr).ToNot(HaveOccurred(), "Failed to pull agent pod %q", agent.podName)

	var script strings.Builder
	fmt.Fprint(&script, "rc=0; ")
	for _, blockIP := range agent.blackholeIPs {
		fmt.Fprintf(&script, "%s route replace blackhole %s || rc=1; ", agent.routeTool, blockIP)
	}
	fmt.Fprintf(&script, "sleep %d; ", int(hold.Seconds()))
	for _, blockIP := range agent.blackholeIPs {
		fmt.Fprintf(&script, "%s route delete blackhole %s; ", agent.routeTool, blockIP)
	}
	fmt.Fprint(&script, "exit $rc")
	done := make(chan error, 1)
	GinkgoWriter.Printf("Blackholing %v inside agent pod %s in the background for %s\n",
		agent.blackholeIPs, agent.podName, hold)

	go func() {
		output, execErr := agentPod.ExecCommandWithTimeout(
			[]string{"sh", "-c", script.String()},
			snrparams.IsolationExecTimeout,
			snrparams.ManagerContainerName,
		)
		if execErr != nil {
			done <- fmt.Errorf("isolation exec ended early: %w (output: %q)",
				execErr, strings.TrimSpace(output.String()))

			return
		}

		done <- nil
	}()

	return done
}

// verifyBlackholeRoutesApplied returns nil once every address the isolation is
// supposed to cut off has a blackhole route inside the agent pod.
func verifyBlackholeRoutesApplied(agent isolatedAgent) error {
	agentPod, pullErr := pod.Pull(APIClient, agent.podName, medik8sparams.OperatorNs)
	if pullErr != nil {
		return fmt.Errorf("failed to pull agent pod %q: %w", agent.podName, pullErr)
	}

	output, execErr := agentPod.ExecCommandWithTimeout(
		[]string{"sh", "-c", agent.routeTool + " -4 route show"},
		medik8sparams.DefaultTimeout,
		snrparams.ManagerContainerName,
	)
	if execErr != nil {
		return fmt.Errorf("failed to read routes inside agent pod %q: %w", agent.podName, execErr)
	}

	routes := output.String()
	for _, blockIP := range agent.blackholeIPs {
		if !strings.Contains(routes, "blackhole "+blockIP) {
			return fmt.Errorf("agent pod %q has no blackhole route for %q yet",
				agent.podName, blockIP)
		}
	}

	return nil
}
