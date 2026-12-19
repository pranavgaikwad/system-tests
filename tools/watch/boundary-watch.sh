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
#   - the boundary namespaces (label test.medik8s.io/boundary-test=true) must
#     stay empty of the listed artifacts: any sbr-agent ServiceAccount,
#     DaemonSet, PVC, NetworkPolicy or Job there, or any ClusterRoleBinding
#     named after one of those namespaces, is the critical finding firing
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
	oc get fenceagentsremediation,fenceagentsremediationtemplate,selfnoderemediation,storagebasedremediation,storagebasedremediationconfig,machinedeletionremediation \
		-A --no-headers -o custom-columns=\
'NS:.metadata.namespace,N:.metadata.name,F:.metadata.finalizers,R:.status.conditions[*].reason,P:.status.phase' \
		2>/dev/null |
		awk '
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
			END { if (seen == 0) print "  none" }
		'
}

# boundary_namespaces lists the namespaces the boundary specs own, discovered
# by the label EnsureLabeledNamespace stamps on them so nothing foreign is
# ever shown or implied.
boundary_namespaces() {
	oc get namespaces -l "$BOUNDARY_LABEL" --no-headers 2>/dev/null | awk '{ print $1 }'
}

# artifacts prints the privileged resources that must never exist inside the
# boundary namespaces, plus the cluster-scoped ClusterRoleBindings whose names
# are derived from those namespaces. All names are read from the cluster, so
# an empty block is the pass state and any line is a finding.
artifacts() {
	for bns in $(boundary_namespaces); do
		echo "  [$bns]"
		for resource in serviceaccount persistentvolumeclaim daemonset networkpolicy job; do
			oc get "$resource" -n "$bns" --no-headers 2>/dev/null |
				awk -v r="$resource" '{ printf "    %-20s %s\n", r, $0 }'
		done
		oc get clusterrolebindings --no-headers -o custom-columns='N:.metadata.name' 2>/dev/null |
			awk -v bns="$bns" '$1 ~ bns { printf "    %-20s %s\n", "clusterrolebinding", $1 }'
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
	echo "=== boundary-namespace artifacts (any line is the critical finding) ==="
	bns_list="$(boundary_namespaces)"
	if [ -n "$bns_list" ]; then
		artifacts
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
