package tests

import (
	"context"
	"fmt"
	"strconv"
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

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Both halves use the same agent during one API-only fault. Survival alone
// cannot establish a healthy peer response. The trusted control must start a
// reboot before the fault expires, not later through normal reconciliation.
var _ = Describe("SNR Peer-Health Trusted-Namespace Boundary",
	Serial,
	Ordered,
	Label(labels.OperatorSNR, snrparams.Label,
		labels.DisruptionDestructive, labels.FrequencyNightly), func() {
		var (
			ctx       context.Context
			nodeName  string
			routeTool string
		)

		BeforeAll(func() {
			ctx = context.Background()

			By("Verifying the SNR controller-manager deployment is ready")

			snrDeployment, err := deployment.Pull(
				APIClient, snrparams.OperatorDeploymentName, medik8sparams.OperatorNs)
			Expect(err).ToNot(HaveOccurred(), "Failed to get SNR deployment")
			Expect(snrDeployment.IsReady(medik8sparams.DefaultTimeout)).To(BeTrue(),
				"SNR deployment must be Ready")

			By("Verifying the cluster has enough Ready worker nodes")

			readyWorkerCount, countErr := helpers.CountReadyWorkerNodes(ctx, APIClient)
			Expect(countErr).ToNot(HaveOccurred(), "Failed to count Ready worker nodes")
			if readyWorkerCount < snrparams.MinWorkersForPeerCheck {
				Skip(fmt.Sprintf("peer-health boundary spec needs at least %d Ready workers, found %d",
					snrparams.MinWorkersForPeerCheck, readyWorkerCount))
			}

			By("Selecting the worker node for both peer-health checks")

			targetNode, selectErr := helpers.SelectWorkerNode(ctx, APIClient)
			Expect(selectErr).ToNot(HaveOccurred(), "Failed to select the worker node")
			nodeName = targetNode.Name

			By("Verifying the SNR agent DaemonSet pods are Running")

			Eventually(verifyDSPodsRunning, snrparams.DSPodRestartTimeout,
				snrparams.DefaultPollInterval).Should(Succeed())

			By("Resolving how to manipulate routes inside the agent container")

			routeTool = resolveRouteTool(agentPodNameOnNode(nodeName))

			By("Pinning minPeersForRemediation to one peer verdict for both halves")

			originalMinPeers, originalFound := readSNRCMinPeers()
			DeferCleanup(func() {
				By("DeferCleanup: restoring the original minPeersForRemediation")

				restoreSNRCMinPeers(originalMinPeers, originalFound)
			})
			setSNRCMinPeers(snrparams.BoundaryPeerHealthMinPeers)

			By("Letting every agent re-discover its peers after the rollout")

			Consistently(verifyDSPodsRunning, snrparams.PeerListSettleTimeout,
				snrparams.DefaultPollInterval).Should(Succeed())

			By("Asserting the agent container carries the pinned MIN_PEERS_FOR_REMEDIATION")

			Expect(agentMinPeersEnv(agentPodNameOnNode(nodeName))).
				To(Equal(fmt.Sprintf("%d", snrparams.BoundaryPeerHealthMinPeers)))

			By("Pre-cleaning stale boundary CRs and the tenant namespace")

			Expect(helpers.DeleteNamespaceAndWait(ctx, APIClient, snrparams.BoundaryTenantNamespace,
				medik8sparams.DefaultTimeout, snrparams.DefaultPollInterval)).To(Succeed())
			DeferCleanup(func() {
				By("DeferCleanup: removing the boundary CRs and the tenant namespace")

				for _, namespace := range []string{medik8sparams.OperatorNs, snrparams.BoundaryTenantNamespace} {
					helpers.DeleteRemediationCR(ctx, APIClient, snrGVK, nodeName, namespace,
						snrparams.DefaultPollInterval, snrparams.RemediationCRDeletionTimeout,
						GinkgoWriter.Printf)
				}
				if err := helpers.DeleteNamespaceAndWait(ctx, APIClient, snrparams.BoundaryTenantNamespace,
					medik8sparams.DefaultTimeout, snrparams.DefaultPollInterval); err != nil {
					GinkgoWriter.Printf("Warning: failed to remove boundary namespace: %v\n", err)
				}
			})
			Expect(helpers.EnsureLabeledNamespace(ctx, APIClient, snrparams.BoundaryTenantNamespace)).To(Succeed())
			Expect(helpers.DeleteRemediationCR(ctx, APIClient, snrGVK, nodeName, medik8sparams.OperatorNs,
				snrparams.DefaultPollInterval, snrparams.RemediationCRDeletionTimeout,
				GinkgoWriter.Printf)).To(BeTrue(), "Stale trusted boundary CR must be gone before isolation")
		})

		It("Verify a peer skips a tenant SelfNodeRemediation but honors a trusted copy on the same isolated node",
			reportxml.ID("2453"),
			Label(
				labels.OperatorSNR,
				labels.TierResiliency,
				labels.DisruptionDestructive,
				labels.PlatformAny,
				labels.ComponentRemediation,
				labels.FrequencyNightly,
				labels.StabilityCandidate,
			), func() {
				agent := prepareAPIOnlyIsolatedAgent(ctx, nodeName, routeTool)

				By("Recording the node creation timestamp before fault injection")

				baseline := &corev1.Node{}
				Expect(APIClient.Get(ctx, client.ObjectKey{Name: nodeName}, baseline)).To(Succeed())
				creationTimestamp := baseline.CreationTimestamp

				By("Checking the configured SNR timers fit the observation and isolation windows")

				trustedResponseBound, foreignObservation, isolationDuration := checkBoundaryPeerTimers(ctx, baseline)
				DeferCleanup(func() {
					By("DeferCleanup: removing both CRs, blackhole routes, and waiting for node and agent recovery")

					for _, namespace := range []string{medik8sparams.OperatorNs, snrparams.BoundaryTenantNamespace} {
						helpers.DeleteRemediationCR(ctx, APIClient, snrGVK, nodeName, namespace,
							snrparams.DefaultPollInterval, snrparams.RemediationCRDeletionTimeout,
							GinkgoWriter.Printf)
					}
					removeBlackholeRoutes(agent)
					Expect(helpers.WaitForNodeReady(ctx, APIClient, nodeName,
						snrparams.DefaultPollInterval, snrparams.NodeReadyTimeout,
						GinkgoWriter.Printf)).To(Succeed(), "The target node must recover before config restoration")
					Eventually(verifyDSPodsRunning, snrparams.DSPodRestartTimeout,
						snrparams.DefaultPollInterval).Should(Succeed())
					Expect(verifyNoBlackholeRoutes(agent)).To(Succeed())
				})
				DeferCleanup(func() {
					By("DeferCleanup: dumping the peer agents' untrusted-namespace handling as evidence")

					if err := findMessageInDSPodLogs(snrparams.SNRUntrustedNamespaceLogMsg,
						snrparams.BoundaryLogWindow); err != nil {
						GinkgoWriter.Printf("peer skip-line lookup (evidence only): %v\n", err)
					} else {
						GinkgoWriter.Printf("peer skip-line found (evidence only): %q\n",
							snrparams.SNRUntrustedNamespaceLogMsg)
					}
				})

				By("Creating the foreign SelfNodeRemediation naming the node under test")

				foreignSNR := buildBoundarySNRCR(snrparams.BoundaryTenantNamespace, nodeName)
				Expect(APIClient.Create(ctx, foreignSNR)).To(Succeed())

				By("Isolating the agent from the api-server while every peer stays reachable")

				isolationStart := time.Now()
				isolationDeadline := isolationStart.Add(isolationDuration)
				isolationDone := isolateAgentInBackground(agent, isolationDuration)

				By("Waiting for the blackhole routes to be applied inside the agent pod")

				Eventually(func() error {
					return verifyBlackholeRoutesApplied(agent)
				}, snrparams.IsolationHoldDuration, snrparams.DefaultPollInterval).Should(Succeed())

				By("Checking the foreign target keeps its boot ID, Ready state, " +
					"and creation timestamp during verified isolation")

				Consistently(func() error {
					if err := verifyBlackholeRoutesApplied(agent); err != nil {
						return err
					}
					if err := verifyNodeNotRebooted(ctx, nodeName, agent.bootID); err != nil {
						return err
					}
					current := &corev1.Node{}
					if err := APIClient.Get(ctx, client.ObjectKey{Name: nodeName}, current); err != nil {
						return err
					}
					if !current.CreationTimestamp.Equal(&creationTimestamp) {
						return fmt.Errorf("node %s creation timestamp changed", nodeName)
					}

					return nil
				}, foreignObservation, snrparams.DefaultPollInterval).Should(Succeed())

				By("Verifying the foreign CR was never processed")

				Expect(helpers.CheckCRIgnored(ctx, APIClient, EventsClient, snrGVK,
					snrparams.BoundaryTenantNamespace, nodeName)).To(Succeed())

				By("Creating the trusted SelfNodeRemediation while the same isolation still applies")

				Expect(verifyBlackholeRoutesApplied(agent)).To(Succeed())
				trustedSNR := buildBoundarySNRCR(medik8sparams.OperatorNs, nodeName)
				Expect(APIClient.Create(ctx, trustedSNR)).To(Succeed())

				By("Requiring reboot initiation before the verified isolation expires")

				remaining := time.Until(isolationDeadline) - snrparams.DefaultPollInterval
				Expect(trustedResponseBound).To(BeNumerically("<", remaining),
					"Complete trusted-response bound %s must fit actual remaining isolation %s after CR creation. "+
						"Route checks, foreign CR checks, and trusted CR creation must fit the reserved setup time",
					trustedResponseBound, remaining)
				isolationCompleted := false
				// The route script removes routes only at its deadline. A reboot can
				// interrupt exec, but normal completion must never satisfy this check.
				Eventually(func() error {
					if !time.Now().Before(isolationDeadline) {
						return fmt.Errorf("API isolation expired before reboot initiation")
					}
					select {
					case isolationErr := <-isolationDone:
						isolationCompleted = isolationErr == nil
					default:
					}
					if isolationCompleted {
						return fmt.Errorf("isolation script completed before reboot initiation")
					}
					current := &corev1.Node{}
					if err := APIClient.Get(ctx, client.ObjectKey{Name: nodeName}, current); err != nil {
						return err
					}
					if !current.CreationTimestamp.Equal(&creationTimestamp) {
						return fmt.Errorf("node %s was replaced instead of rebooted", nodeName)
					}
					if current.Status.NodeInfo.BootID == agent.bootID && helpers.IsNodeReady(current) {
						return fmt.Errorf("node %s has not started its reboot during isolation", nodeName)
					}
					if !time.Now().Before(isolationDeadline) {
						return fmt.Errorf("reboot initiation was not observed before isolation expired")
					}

					return nil
				}, remaining, snrparams.DefaultPollInterval).Should(Succeed())

				By("Waiting for the same node to report a new boot ID after reboot initiation")

				Expect(helpers.WaitForNodeReboot(ctx, APIClient, nodeName, agent.bootID,
					snrparams.DefaultPollInterval, snrparams.NodeReadyTimeout,
					GinkgoWriter.Printf)).To(Succeed())
				current := &corev1.Node{}
				Expect(APIClient.Get(ctx, client.ObjectKey{Name: nodeName}, current)).To(Succeed())
				Expect(current.CreationTimestamp.Equal(&creationTimestamp)).To(BeTrue(),
					"The same node must return after the reboot")
			})
	})

func buildBoundarySNRCR(namespace, name string) *unstructured.Unstructured {
	resource := buildSNRCR("SelfNodeRemediation", name, nil)
	resource.SetNamespace(namespace)

	return resource
}

func checkBoundaryPeerTimers(ctx context.Context, targetNode *corev1.Node) (time.Duration, time.Duration, time.Duration) {
	snrc := snrcForPatch()
	Expect(APIClient.Get(ctx, client.ObjectKeyFromObject(snrc), snrc)).To(Succeed())
	// Use the SNR CRD defaults only when the live config omits a field.
	timers := map[string]time.Duration{
		"apiCheckInterval":          15 * time.Second,
		"apiServerTimeout":          5 * time.Second,
		"peerDialTimeout":           5 * time.Second,
		"peerRequestTimeout":        7 * time.Second,
		"peerApiServerTimeout":      5 * time.Second,
		"maxTimeForNoPeersResponse": 30 * time.Second,
	}
	for field, defaultDuration := range timers {
		value, found, err := unstructured.NestedString(snrc.Object, "spec", field)
		Expect(err).ToNot(HaveOccurred(), "SNRC timer %s must be a string", field)
		duration := defaultDuration
		if found {
			var parseErr error
			duration, parseErr = time.ParseDuration(value)
			Expect(parseErr).ToNot(HaveOccurred(), "SNRC timer %s must be a duration", field)
		}
		Expect(duration).To(BeNumerically(">", 0), "SNRC timer %s must be positive", field)
		timers[field] = duration
	}
	threshold, found, err := unstructured.NestedInt64(snrc.Object, "spec", "maxApiErrorThreshold")
	Expect(err).ToNot(HaveOccurred())
	if !found {
		threshold = 3
	}
	Expect(threshold).To(BeNumerically(">", 0), "SNRC maxApiErrorThreshold must be positive")
	watchdogSeconds, err := strconv.ParseInt(
		targetNode.Annotations["self-node-remediation.medik8s.io/watchdog-timeout"], 10, 64)
	Expect(err).ToNot(HaveOccurred(), "Node %s must expose watchdog-timeout as integer seconds", targetNode.Name)
	Expect(watchdogSeconds).To(BeNumerically(">=", 0), "Node %s watchdog-timeout must be nonnegative", targetNode.Name)
	watchdogTimeout := time.Duration(watchdogSeconds) * time.Second
	consultationBound := time.Duration(threshold)*(timers["apiCheckInterval"]+timers["apiServerTimeout"]) +
		timers["peerDialTimeout"] + timers["peerRequestTimeout"] + timers["peerApiServerTimeout"]
	// Allow one minute after watchdog expiry for reboot and node-state propagation.
	nodeObservationAllowance := snrparams.RebootSettleWindow
	trustedResponseBound := consultationBound + watchdogTimeout + nodeObservationAllowance
	foreignResponseBound := trustedResponseBound + timers["maxTimeForNoPeersResponse"]
	// Reserve the full initial route wait plus one minute for further route checks,
	// the foreign CR check, and trusted CR creation. Keep other isolation specs unchanged.
	setupReserve := snrparams.IsolationHoldDuration + time.Minute
	observationReserve := snrparams.DefaultPollInterval
	pollReserve := snrparams.DefaultPollInterval
	observation := max(snrparams.IsolationHoldDuration+snrparams.RebootSettleWindow,
		foreignResponseBound+observationReserve)
	fault := max(snrparams.IsolationRebootHoldDuration,
		observation+trustedResponseBound+setupReserve+pollReserve)
	const maxFaultDuration = 15 * time.Minute
	if fault > maxFaultDuration {
		Skip(fmt.Sprintf("SNR peer-health timing requires fault %s beyond the %s limit: "+
			"foreign bound=%s, observation=%s, trusted bound=%s, setup reserve=%s, poll reserve=%s. "+
			"SNRC %s timers=%v, maxApiErrorThreshold=%d, "+
			"node %s watchdog-timeout=%s, node observation allowance=%s. "+
			"Reduce these SNRC timers, maxApiErrorThreshold, or the target watchdog timeout before retrying",
			fault, maxFaultDuration, foreignResponseBound, observation, trustedResponseBound, setupReserve, pollReserve,
			snrparams.SNRConfigName, timers, threshold, targetNode.Name, watchdogTimeout, nodeObservationAllowance))
	}

	return trustedResponseBound, observation, fault
}

func prepareAPIOnlyIsolatedAgent(ctx context.Context, nodeName, resolvedRouteTool string) isolatedAgent {
	By("Resolving the api-server addresses to blackhole for the target node")

	apiIPs := apiServerClusterIPs()
	Expect(apiIPs).ToNot(BeEmpty(), "The Kubernetes Service must report an address to isolate")

	By("Recording the boot ID of the node under test")

	bootID, bootErr := helpers.GetNodeBootIDFromAPI(ctx, APIClient, nodeName)
	Expect(bootErr).ToNot(HaveOccurred(), "Must read the target node boot ID")

	return isolatedAgent{
		podName: agentPodNameOnNode(nodeName), routeTool: resolvedRouteTool,
		blackholeIPs: apiIPs, bootID: bootID,
	}
}

// Pull the pod before the goroutine because builder assertions must run on the spec goroutine.
func isolateAgentInBackground(agent isolatedAgent, hold time.Duration) <-chan error {
	agentPod, pullErr := pod.Pull(APIClient, agent.podName, medik8sparams.OperatorNs)
	Expect(pullErr).ToNot(HaveOccurred(), "Failed to get agent pod %q", agent.podName)
	var script strings.Builder
	fmt.Fprint(&script, "rc=0; ")
	for _, blockIP := range agent.blackholeIPs {
		fmt.Fprintf(&script, "%s %s route replace blackhole %s || rc=1; ",
			agent.routeTool, ipFamilyFlag(blockIP), blockIP)
	}
	fmt.Fprintf(&script, "sleep %d; ", int(hold.Seconds()))
	for _, blockIP := range agent.blackholeIPs {
		fmt.Fprintf(&script, "%s %s route delete blackhole %s; ",
			agent.routeTool, ipFamilyFlag(blockIP), blockIP)
	}
	fmt.Fprint(&script, "exit $rc")
	execTimeout := max(snrparams.IsolationExecTimeout, hold+time.Minute)
	done := make(chan error, 1)
	go func() {
		output, execErr := agentPod.ExecCommandWithTimeout(
			[]string{"sh", "-c", script.String()}, execTimeout,
			snrparams.ManagerContainerName)
		if execErr != nil {
			done <- fmt.Errorf("isolation exec ended: %w (output: %q)", execErr, strings.TrimSpace(output.String()))

			return
		}
		done <- nil
	}()

	return done
}

func verifyBlackholeRoutesApplied(agent isolatedAgent) error {
	agentPod, pullErr := pod.Pull(APIClient, agent.podName, medik8sparams.OperatorNs)
	if pullErr != nil {
		return pullErr
	}
	for _, blockIP := range agent.blackholeIPs {
		output, execErr := agentPod.ExecCommandWithTimeout(
			[]string{"sh", "-c", fmt.Sprintf("%s %s route show %s",
				agent.routeTool, ipFamilyFlag(blockIP), blockIP)},
			snrparams.DefaultPollInterval, snrparams.ManagerContainerName)
		if execErr != nil {
			return fmt.Errorf("read route for %s: %w", blockIP, execErr)
		}
		if !strings.Contains(output.String(), "blackhole "+blockIP) {
			return fmt.Errorf("agent pod %s has no blackhole route for %s", agent.podName, blockIP)
		}
	}

	return nil
}
