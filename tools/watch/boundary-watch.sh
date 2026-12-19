#!/usr/bin/env bash
#
# Snapshot of everything the trusted-namespace boundary specs (RHWA-2455)
# touch: node Ready/cordon/boot ID/taints, the remediation and SBR-config CRs
# of all four operators in every namespace (finalizers, condition reasons,
# phase -- the signs of processing), and the privileged artifacts that must
# never appear in the test-owned boundary namespaces (ServiceAccounts, PVCs,
# DaemonSets, NetworkPolicies, Jobs, and the SBR ClusterRoleBindings).
#
#   watch -n 5 -d tools/watch/boundary-watch.sh   # Linux, or macOS with `brew install watch`
#   tools/watch/boundary-watch.sh --loop          # anywhere: self-refreshing, marks changes with *
#   tools/watch/boundary-watch.sh                 # one snapshot and exit
#
# What to look for while a boundary spec runs:
#   - a foreign-namespace CR must keep FINALIZERS '-' and REASONS '-' forever;
#     anything appearing there means the controller processed it (regression)
#   - the trusted copies flip REASONS through the operator's terminal reasons
#     (RemediationCannotStartNodeNotFound / RemediationFinishedNodeNotFound /
#     RemediationSkippedNodeNotFound) and SBR trusted CRs gain
#     'medik8s.io/sbr-remediation-finalizer'
#   - the SBR trusted remediation cordons its target: CORDON flips to YES on
#     the node line, and back to '-' after the CR is deleted
#   - the artifact block selects the seven exact names generated for the SBR
#     boundary config. Standard accounts are excluded. Resource rows indicate
#     unexpected processing. Read failures are not empty results.
#   - a rebooting node shows Ready -> Unknown, then the unreachable/not-ready
#     taints, then the boot ID changes as it comes back (SNR peer-health spec)
#
# Portability: POSIX shell constructs, bash 3.2 (macOS system bash) and bash 5
# alike. Needs only `oc` and `awk` -- the BSD awk on macOS and gawk on Fedora
# both handle what is used here. Set BOUNDARY_WATCH_NS to watch an operator
# namespace other than openshift-workload-availability.

set -u

NS="${BOUNDARY_WATCH_NS:-openshift-workload-availability}"
interval=5
loop=0

BOUNDARY_LABEL="test.medik8s.io/boundary-test=true"

usage() {
	cat <<'EOF'
usage: boundary-watch.sh [--loop] [-n SECONDS]

  --loop         refresh in-script instead of exiting, marking changed lines
                 with '*' (use when `watch` is unavailable, e.g. on macOS)
  -n SECONDS     refresh interval for --loop (default 5)
  -h, --help     this message

Set BOUNDARY_WATCH_NS to watch an operator namespace other than
openshift-workload-availability.
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
	--loop) loop=1 ;;
	-n | --interval)
		if [ $# -lt 2 ]; then
			echo "boundary-watch: $1 needs a value" >&2
			exit 2
		fi
		interval="$2"
		shift
		;;
	-h | --help)
		usage
		exit 0
		;;
	*)
		echo "boundary-watch: unknown option: $1" >&2
		usage >&2
		exit 2
		;;
	esac
	shift
done

if ! command -v oc >/dev/null 2>&1; then
	echo "boundary-watch: 'oc' not found in PATH" >&2
	exit 2
fi

# nodes prints one line per node. Built from custom-columns rather than JSON so
# no python3 is needed -- macOS does not ship one unless the Xcode command line
# tools are installed.
nodes() {
	oc get nodes --no-headers -o custom-columns=\
'N:.metadata.name,R:.status.conditions[?(@.type=="Ready")].status,C:.spec.unschedulable,B:.status.nodeInfo.bootID,T:.spec.taints[*].key' \
		2>/dev/null |
		awk '
			BEGIN { printf "  %-26s %-8s %-7s %-9s %s\n", "NAME", "READY", "CORDON", "BOOTID", "TAINTS" }
			{
				cordon = ($3 == "true") ? "YES" : "-"
				boot   = ($4 == "<none>" || $4 == "") ? "?" : substr($4, 1, 8)
				taints = $5
				gsub(/node-role\.kubernetes\.io\/|node\.kubernetes\.io\//, "", taints)
				if (taints == "<none>" || taints == "") taints = "-"
				printf "  %-26s %-8s %-7s %-9s %s\n", $1, $2, cordon, boot, taints
				seen++
			}
			END { if (seen == 0) print "  <api unreachable>" }
		'
}

# crs prints the boundary CR kinds across all namespaces: namespace, name,
# finalizers, condition reasons and phase -- exactly the processing signs the
# specs assert on. An ignored CR keeps every one of them empty.
crs() {
	for resource in fenceagentsremediation fenceagentsremediationtemplate selfnoderemediation \
		storagebasedremediation storagebasedremediationconfig machinedeletionremediation; do
		echo "  [$resource]"
		if ! rows="$(oc get "$resource" -A --no-headers -o custom-columns=\
'NS:.metadata.namespace,N:.metadata.name,F:.metadata.finalizers,R:.status.conditions[*].reason,P:.status.phase' \
			2>&1)"; then
			echo "  <read failed: $rows>"
			continue
		fi
		if [ -z "$rows" ] || [ "$rows" = "No resources found" ]; then
			echo "  none"
			continue
		fi
		echo "$rows" | awk '
			BEGIN {
				printf "  %-38s %-38s %-28s %-32s %s\n", "NAMESPACE", "NAME", "FINALIZERS", "REASONS", "PHASE"
			}
			{
				finalizers = ($3 == "<none>" || $3 == "") ? "-" : substr($3, 1, 26)
				reasons    = ($4 == "<none>" || $4 == "") ? "-" : substr($4, 1, 30)
				phase      = ($5 == "<none>" || $5 == "") ? "-" : substr($5, 1, 18)
				printf "  %-38s %-38s %-28s %-32s %s\n", $1, $2, finalizers, reasons, phase
				seen++
			}
		'
	done
}

# boundary_namespaces lists the namespaces the boundary specs own, discovered
# by the label EnsureLabeledNamespace stamps on them so nothing foreign is
# ever shown or implied.
boundary_namespaces() {
	oc get namespaces -l "$BOUNDARY_LABEL" --no-headers -o custom-columns='N:.metadata.name'
}

# artifacts prints the privileged resources that must never exist inside the
# boundary namespaces, plus the cluster-scoped ClusterRoleBindings whose names
# are derived from those namespaces. Standard Kubernetes accounts are excluded.
artifacts() {
	for bns in $1; do
		echo "  [$bns]"
		for resource in serviceaccount persistentvolumeclaim daemonset networkpolicy job; do
			case "$resource" in
			serviceaccount) expected="sbr-agent" ;;
			persistentvolumeclaim) expected="test-sbrc-boundary-shared-storage" ;;
			daemonset | networkpolicy) expected="sbr-agent-test-sbrc-boundary" ;;
			job) expected="test-sbrc-boundary-sbr-device-init" ;;
			esac
			if rows="$(oc get "$resource" -n "$bns" --no-headers -o custom-columns='N:.metadata.name' 2>&1)"; then
				echo "$rows" | awk -v r="$resource" -v expected="$expected" \
					'$1 == expected { printf "    %-20s %s\n", r, $1 }'
			else
				echo "    <$resource read failed: $rows>"
			fi
		done
		if rows="$(oc get clusterrolebindings --no-headers -o custom-columns='N:.metadata.name' 2>&1)"; then
			echo "$rows" | awk -v bns="$bns" \
				'$1 == "sbr-agent-" bns "-test-sbrc-boundary" ||
				 $1 == "sbr-operator-sbr-agent-privileged-scc-" bns {
					printf "    %-20s %s\n", "clusterrolebinding", $1
				}'
		else
			echo "    <clusterrolebinding read failed: $rows>"
		fi
	done
}

# pods prints the operator pods, so an operator restarting mid-run is visible.
operator_pods() {
	oc get pods -n "$NS" --no-headers -o wide 2>/dev/null |
		awk '
			NF >= 7 {
				age = $(NF - 4)
				sub(/m[0-9]+s$/, "m", age)
				printf "  %-58s %-5s %-18s %-6s %s\n", $1, $2, $3, age, $(NF - 2)
				seen++
			}
			END { if (seen == 0) print "  <no pods, or api unreachable>" }
		'
}

snapshot() {
	echo "=== nodes (record boot IDs before the run; they are what the assertions compare) ==="
	nodes

	echo
	echo "=== boundary CRs (foreign CRs must keep - in every column) ==="
	crs

	echo
	echo "=== SBR artifacts in boundary namespaces (resource rows indicate unexpected processing) ==="
	if ! bns_list="$(boundary_namespaces 2>&1)"; then
		echo "  <namespace read failed: $bns_list>"
	elif [ "$bns_list" = "No resources found" ]; then
		echo "  <no namespaces labelled $BOUNDARY_LABEL>"
	elif [ -n "$bns_list" ]; then
		artifacts "$bns_list"
	else
		echo "  <no namespaces labelled $BOUNDARY_LABEL>"
	fi

	echo
	echo "=== operator pods ($NS) ==="
	operator_pods
}

# changed marks every line that was not in the previous tick with a leading '*'
# -- the in-script replacement for `watch -d`.
changed() {
	awk '
		NR == FNR {
			previous[$0] = 1
			next
		}
		{
			prefix = ($0 in previous) ? "  " : "* "
			print prefix $0
		}
	' "$1" -
}

if [ "$loop" -ne 1 ]; then
	snapshot

	exit 0
fi

tmp="$(mktemp "${TMPDIR:-/tmp}/boundary-watch.XXXXXX")"
previous=""

cleanup() {
	rm -f "$tmp" "$previous"
}
trap cleanup EXIT

while true; do
	snapshot >"$tmp" 2>&1
	clear 2>/dev/null || true
	echo "boundary-watch: refreshing every ${interval}s (* = changed since last tick)"
	echo
	if [ -n "$previous" ]; then
		changed "$previous" <"$tmp"
	else
		cat "$tmp"
	fi
	if [ -n "$previous" ]; then
		rm -f "$previous"
	fi
	previous="$tmp"
	tmp="$(mktemp "${TMPDIR:-/tmp}/boundary-watch.XXXXXX")"
	sleep "$interval"
done
