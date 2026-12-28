#!/usr/bin/env bash
# Runs risk/valkey's live rows against fixtures owned by this run. Each phase
# runs inside its own testenv lease, because valkey-tls and valkey-tls-cluster
# both publish the VALKEY_TLS_* names:
#
#   tools/testenv -services=valkey-tls,valkey-tls-standalone,valkey-tls-cluster3,valkey-tls-cluster3-replicas -- scripts/risk-valkey-ci.sh topology
#   tools/testenv -services=valkey-tls-cluster -- scripts/risk-valkey-ci.sh single-shard
#
# RISK_VALKEY_TEST names the integration test binary, built once from
# risk/valkey with -tags integration. The admission rows read the
# IDENTITY_RISK_VALKEY_TEST_* names, mapped here onto the fixture each row
# needs. Every named row must pass; a skipped or missing row fails the phase.
# TestOwnedNativeRestartRejectsOriginalReplayAndFreshDebit needs a restart
# runner no fixture provides and stays out. COVER_DIR, when set, collects
# one statement-coverage profile per run; the binary must then be built
# with -cover.
set -euo pipefail

phase="${1:?phase required: topology or single-shard}"
binary="${RISK_VALKEY_TEST:?RISK_VALKEY_TEST must name the risk/valkey integration test binary}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
runs=0

# run ENDPOINT CA PASSWORD ROW... runs the rows with the admission names
# mapped onto one fixture, then requires each row to have passed.
run() {
  local endpoint=$1 ca=$2 password=$3
  shift 3
  local pattern
  pattern="$(IFS='|'; echo "$*")"
  : >"$log"
  runs=$((runs + 1))
  local cover=()
  [[ -n "${COVER_DIR:-}" ]] && mkdir -p "$COVER_DIR" && cover=(-test.coverprofile="$COVER_DIR/integration-risk_valkey-$phase-$runs.out")
  (cd "$root/risk/valkey" &&
    IDENTITY_RISK_VALKEY_TEST_ENDPOINT="$endpoint" IDENTITY_RISK_VALKEY_TEST_CA="$ca" \
      IDENTITY_RISK_VALKEY_TEST_PASSWORD_FILE="$password" \
      "$binary" -test.count=1 -test.timeout=600s -test.v ${cover[@]+"${cover[@]}"} -test.run "^($pattern)\$") | tee "$log"
  if grep -q -- '--- SKIP' "$log"; then
    echo "a risk/valkey live row skipped" >&2
    exit 1
  fi
  local row
  for row in "$@"; do
    grep -q -- "--- PASS: $row " "$log" || { echo "$row did not pass" >&2; exit 1; }
  done
}

case "$phase" in
  topology)
    run "$VALKEY_TLS_STANDALONE_ENDPOINT" "$VALKEY_TLS_STANDALONE_CA_FILE" "$VALKEY_TLS_STANDALONE_PASSWORD_FILE" \
      TestCheckTopologyLiveValkey TestClusterRoutingLiveValkey TestClusterReplicatedLiveValkey TestOwnedCurrentAdmissionLiveValkey
    # Last in the lease: its loss proof disturbs the replicated pair.
    run "$VALKEY_TLS_ENDPOINT" "$VALKEY_TLS_CA_FILE" "$VALKEY_TLS_PASSWORD_FILE" TestReplicatedPrimaryLiveValkey
    ;;
  single-shard)
    run "$VALKEY_TLS_ENDPOINT" "$VALKEY_TLS_CA_FILE" "$VALKEY_TLS_PASSWORD_FILE" TestClusterSingleShardLiveValkey
    ;;
  *) echo "phase must be topology or single-shard" >&2; exit 2 ;;
esac
