#!/usr/bin/env bash
# Runs one shard of the reference module's integration tests against
# fixtures owned by this run.
#
#   tools/testenv -services=valkey-tls,valkey-tls-standalone -- scripts/reference-ci.sh SHARD COUNT
#
# REFERENCE_CI_MODE=mutation runs scripts/mutation-ci.sh for CI_MODULE on the
# fixtures instead of a test shard.
#
# CI_MODULE selects another module whose integration tests run on the same
# task-owned fixtures, such as password/postgres; it defaults to reference. The identitytest and baseline
# host binaries are built only for reference.
#
# It starts a task-owned PostgreSQL cluster (PG_BIN names its bin directory)
# under RUNNER_TEMP or TMPDIR, maps the testenv TLS Valkey fixture onto the
# names the reference tests read, builds the identitytest test binary once for
# every IDENTITYTEST_REFERENCE_*_BINARY host, and runs the tests whose names
# hash to SHARD of COUNT. The generated database password stays in a mode-600
# file and is never printed.
set -euo pipefail

shard="${1:?shard index required}"; count="${2:?shard count required}"
(( shard >= 0 && shard < count )) || { echo "shard must be in [0, $count)" >&2; exit 2; }
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
module="${CI_MODULE:-reference}"
# Only modules built for this fixture contract; anything else fails closed.
case "$module" in
  reference | password/postgres | postgres | session/postgres | mfa/postgres | risk/postgres | apikey/postgres | \
    delivery/postgres | otp/postgres | i18n | anonymous/postgres | magiclink/postgres | http/organization/consumer) ;;
  *) echo "CI_MODULE must name a module this fixture serves (see the allowlist)" >&2; exit 2 ;;
esac
pg_bin="${PG_BIN:?PG_BIN must name the PostgreSQL bin directory}"
# The tests require a clean absolute root, so drop TMPDIR's trailing slash.
temp="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
work="$(mktemp -d "${temp%/}/reference-ci.XXXXXX")"
pg="$work/postgres"
server=""
outage=""
cleanup() {
  if [[ -n "$outage" ]]; then
    kill "$outage" 2>/dev/null || true
    wait "$outage" 2>/dev/null || true
    # Never hand testenv a frozen container, even after a failed or
    # interrupted run.
    docker unpause "$container" >/dev/null 2>&1 || true
  fi
  if [[ -n "$server" ]]; then
    # SIGINT is PostgreSQL's fast shutdown.
    kill -INT "$server" 2>/dev/null || true
    wait "$server" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

# PostgreSQL: the tests need a private 0700 root with data/ and socket/, the
# superuser postgres with a generated password, and an identity_test
# database; some connect over loopback TCP without a password, so the
# disposable cluster trusts local connections. Each test creates and drops its
# own database.
mkdir -m 0700 "$pg" "$pg/socket"
password="$work/password"
(umask 077; head -c 32 /dev/urandom | base64 | tr -d '\n' >"$password")
# Mask it in GitHub Actions logs in case any tool ever prints it.
[[ -n "${GITHUB_ACTIONS:-}" ]] && echo "::add-mask::$(cat "$password")"
"$pg_bin/initdb" -D "$pg/data" -U postgres --pwfile="$password" --auth=trust \
  --encoding=UTF8 --no-locale >"$work/initdb.log"
chmod 0700 "$pg/data"
# A fixed port can collide with a port Docker published for testenv's
# containers, which come from the ephemeral range (32768 and up), so pick a
# free port below it unless one is given.
listening() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
port="${REFERENCE_POSTGRES_PORT:-}"
if [[ -z "$port" ]]; then
  for _ in $(seq 1 50); do
    candidate=$((20000 + RANDOM % 12000))
    listening "$candidate" || { port="$candidate"; break; }
  done
  [[ -n "$port" ]] || { echo "no free loopback port for the reference PostgreSQL" >&2; exit 1; }
fi
# Trust authentication is safe only on the cluster this script just created;
# refuse to run if anything already listens on the port.
if listening "$port"; then
  echo "something already listens on 127.0.0.1:$port; the reference fixture needs a free port" >&2; exit 1
fi
# A disposable test cluster needs no durability; without it commits avoid the
# multi-second fsync stalls that cause deadline and unknown-commit flakes.
"$pg_bin/postgres" -D "$pg/data" -k "$pg/socket" -h 127.0.0.1 -p "$port" -c max_connections=300 \
  -c fsync=off -c synchronous_commit=off -c full_page_writes=off >"$work/postgres.log" 2>&1 &
server=$!
ready=""
for _ in $(seq 1 100); do
  if "$pg_bin/pg_isready" -h "$pg/socket" -p "$port" -U postgres >/dev/null 2>&1; then ready=1; break; fi
  sleep 0.1
done
[[ -n "$ready" ]] || { echo "PostgreSQL did not become ready" >&2; cat "$work/postgres.log" >&2; exit 1; }
"$pg_bin/createdb" -h "$pg/socket" -p "$port" -U postgres identity_test
export IDENTITY_REFERENCE_POSTGRES_ROOT="$pg" IDENTITY_REFERENCE_POSTGRES_PORT="$port" IDENTITY_REFERENCE_PASSWORD_FILE="$password"
# The risk tests take a DSN; build it from the file without echoing it.
IDENTITY_RISK_POSTGRES_TEST_DSN="postgres://postgres:$(jq -rn --rawfile p "$password" '$p|@uri')@127.0.0.1:$port/identity_test?sslmode=disable"
export IDENTITY_RISK_POSTGRES_TEST_DSN
# Populated-upgrade migration tests take the task-owned loopback cluster and
# its data directory explicitly.
export IDENTITY_POSTGRES_TEST_DSN="$IDENTITY_RISK_POSTGRES_TEST_DSN" IDENTITY_POSTGRES_TEST_DATA_DIRECTORY="$pg/data"
# Each module's integration tests name the same task-owned cluster under
# their own variable.
export IDENTITY_SESSION_POSTGRES_TEST_DSN="$IDENTITY_RISK_POSTGRES_TEST_DSN" IDENTITY_MFA_TEST_DSN="$IDENTITY_RISK_POSTGRES_TEST_DSN" \
  IDENTITY_OTP_POSTGRES_TEST_DSN="$IDENTITY_RISK_POSTGRES_TEST_DSN" IDENTITY_TEST_POSTGRES_DSN="$IDENTITY_RISK_POSTGRES_TEST_DSN" \
  IDENTITY_I18N_POSTGRES_TEST_DSN="$IDENTITY_RISK_POSTGRES_TEST_DSN" GOLIB_APIKEY_TEST_POSTGRES_DSN="$IDENTITY_RISK_POSTGRES_TEST_DSN" \
  GOLIB_ORGANIZATION_TEST_POSTGRES_DSN="$IDENTITY_RISK_POSTGRES_TEST_DSN" IDENTITY_EMAIL_OTP_RESET_PGROOT="$pg"

# Valkey: testenv exports VALKEY_TLS_*, the replicated primary the topology
# tests read directly.
if [[ -n "${VALKEY_TLS_ENDPOINT:-}" ]]; then
  # Only the disposable loopback primary testenv started for this run.
  vport="${VALKEY_TLS_ADDRESS##*:}"
  [[ "$VALKEY_TLS_ADDRESS" == "127.0.0.1:$vport" && "$VALKEY_TLS_ENDPOINT" == "rediss://localhost:$vport" &&
    "$(basename "$(dirname "$VALKEY_TLS_PASSWORD_FILE")")" == valkey-tls-* ]] ||
    { echo "VALKEY_TLS_* must name the disposable testenv TLS Valkey on loopback" >&2; exit 1; }
  [[ -n "${GITHUB_ACTIONS:-}" ]] && echo "::add-mask::$(cat "$VALKEY_TLS_PASSWORD_FILE")"
fi

# The three-shard cluster fixtures the cluster topology tests read directly.
for cluster in CLUSTER3 CLUSTER3R; do
  endpoint="VALKEY_TLS_${cluster}_ENDPOINT" secret="VALKEY_TLS_${cluster}_PASSWORD_FILE"
  [[ -n "${!endpoint:-}" ]] || continue
  [[ "${!endpoint}" == rediss://localhost:* && "$(basename "$(dirname "${!secret}")")" == valkey-tls-* ]] ||
    { echo "VALKEY_TLS_${cluster}_* must name a disposable testenv TLS Valkey cluster on loopback" >&2; exit 1; }
  [[ -n "${GITHUB_ACTIONS:-}" ]] && echo "::add-mask::$(cat "${!secret}")"
done

# The standalone velocity profile refuses a primary with replicas, so it uses
# the replica-free testenv primary, reached as user default with the
# PostgreSQL password; add that as a second password for that user. The
# session-cache tests dial 127.0.0.1 by address, which only this primary's
# certificate names. The API-key projections are standalone too, and the
# organization one requires the endpoint by address.
if [[ -n "${VALKEY_TLS_STANDALONE_ENDPOINT:-}" ]]; then
  sport="${VALKEY_TLS_STANDALONE_ADDRESS##*:}"
  [[ "$VALKEY_TLS_STANDALONE_ADDRESS" == "127.0.0.1:$sport" && "$VALKEY_TLS_STANDALONE_ENDPOINT" == "rediss://localhost:$sport" &&
    "$(basename "$(dirname "$VALKEY_TLS_STANDALONE_PASSWORD_FILE")")" == valkey-tls-standalone-* ]] ||
    { echo "VALKEY_TLS_STANDALONE_* must name the disposable testenv TLS Valkey on loopback" >&2; exit 1; }
  [[ -n "${GITHUB_ACTIONS:-}" ]] && echo "::add-mask::$(cat "$VALKEY_TLS_STANDALONE_PASSWORD_FILE")"
  resp() { local a; printf '*%d\r\n' "$#"; for a in "$@"; do printf '$%d\r\n%s\r\n' "${#a}" "$a"; done; }
  reply="$({ resp AUTH default "$(cat "$VALKEY_TLS_STANDALONE_PASSWORD_FILE")"; resp ACL SETUSER default ">$(cat "$password")"; sleep 1; } |
    openssl s_client -quiet -no_ign_eof -connect "127.0.0.1:$sport" -servername localhost -CAfile "$VALKEY_TLS_STANDALONE_CA_FILE" 2>/dev/null)"
  [[ "$(printf '%s' "$reply" | tr -d '\r' | grep -c '^+OK$')" == 2 ]] || { echo "could not add the reference Valkey credential" >&2; exit 1; }
  export IDENTITY_REFERENCE_VALKEY_PORT="$sport" IDENTITY_REFERENCE_TRUST_FILE="$VALKEY_TLS_STANDALONE_CA_FILE"
  export APIKEY_VALKEY_ENDPOINT="rediss://127.0.0.1:$sport" APIKEY_VALKEY_CA_FILE="$VALKEY_TLS_STANDALONE_CA_FILE" APIKEY_VALKEY_PASSWORD_FILE="$VALKEY_TLS_STANDALONE_PASSWORD_FILE"
  # The risk velocity TLS tests read the same replica-free primary by name.
  export IDENTITY_RISK_VALKEY_TEST_ENDPOINT="$VALKEY_TLS_STANDALONE_ENDPOINT" IDENTITY_RISK_VALKEY_TEST_PASSWORD_FILE="$VALKEY_TLS_STANDALONE_PASSWORD_FILE" \
    IDENTITY_RISK_VALKEY_TEST_CA="$VALKEY_TLS_STANDALONE_CA_FILE"
  cache="$work/session-cache"
  mkdir -m 0700 "$cache"
  printf '%s' "$sport" >"$cache/port"
  cp "$VALKEY_TLS_STANDALONE_PASSWORD_FILE" "$cache/password"
  cp "$VALKEY_TLS_STANDALONE_CA_FILE" "$cache/server.crt"
  export IDENTITY_REFERENCE_SESSION_CACHE_FIXTURE="$cache"
  # The session-cache tests request an owned outage by writing pause and wait
  # for paused; withdrawing pause asks for the cache back. Freezing the
  # container makes every cache call time out while the primary stays healthy.
  container="${VALKEY_TLS_STANDALONE_CONTAINER:?testenv must name the standalone Valkey container}"
  [[ "$container" == golib-valkey-tls-standalone-*-primary ]] || { echo "unexpected standalone Valkey container" >&2; exit 1; }
  (
    while :; do
      if [[ -e "$cache/pause" && ! -e "$cache/paused" ]]; then
        docker pause "$container" >/dev/null && touch "$cache/paused"
      elif [[ ! -e "$cache/pause" && -e "$cache/paused" ]]; then
        docker unpause "$container" >/dev/null && rm -f "$cache/paused"
      fi
      sleep 0.05
    done
  ) &
  outage=$!
fi

# The scheduled mutation job runs the module's mutants on this same fixture,
# with the same cluster, database and roles the tests get, instead of the
# hashed test shard; SHARD and COUNT are then unused.
if [[ "${REFERENCE_CI_MODE:-}" == mutation ]]; then
  "$root/scripts/mutation-ci.sh" "$module"
  exit
fi

# Browser interoperability tests drive a local Chrome when one is installed.
if [[ -z "${WEBAUTHN_BROWSER_BINARY:-}" ]] && command -v google-chrome >/dev/null; then
  WEBAUTHN_BROWSER_BINARY="$(command -v google-chrome)"
  export WEBAUTHN_BROWSER_BINARY
fi

if [[ "$module" == reference ]]; then
  # Every Reference host runs the same identitytest test binary under its own
  # -test.run selector, so one build serves every host variable.
  (cd "$root/identitytest" && GOWORK=off go test -c -tags=integration -o "$work/identitytest.test" .)
  # The baseline registration test runs the normally built baseline executable.
  (cd "$root/reference" && GOWORK=off go build -o "$work/identity-baseline" ./cmd/identity-baseline)
  export IDENTITY_BASELINE_BINARY="$work/identity-baseline"
  while read -r name; do
    export "$name=$work/identitytest.test"
  done < <(cd "$root/reference" && grep -rhoE 'IDENTITYTEST_REFERENCE_[A-Z0-9_]+_BINARY' --include='*.go' . | sort -u)
fi

# Assign each test to a shard by the FNV-1a hash of its name. Discovery
# fails closed: a failed or empty listing is an error, never zero tests.
cd "$root/$module"
listing="$work/tests"
GOWORK=off go test -tags=integration -list '.*' ./... >"$work/list.out"
# Tests the hashed shards cannot host, each with its reason. The
# reference-topology CI job runs them by name through REFERENCE_REQUIRED:
# - TestReferenceVelocityClusterSingleShardTopology needs a valkey-tls-cluster
#   lease, and testenv cannot lease it beside the valkey-tls primary that
#   every other Valkey test reads.
# - TestReferenceVelocityClusterTopology and
#   TestReferenceVelocityClusterReplicatedTopology need the three-shard
#   cluster fixtures, which only that job starts.
skipped='^(TestReferenceVelocityClusterSingleShardTopology|TestReferenceVelocityClusterTopology|TestReferenceVelocityClusterReplicatedTopology)$'
grep -E '^(Test|Example|Fuzz)' "$work/list.out" | grep -Ev "$skipped" | sort -u >"$listing" || true
total=$(( $(wc -l <"$listing") ))
(( total > 0 )) || { echo "test discovery found no tests" >&2; exit 1; }
selected=()
while read -r name; do
  hash=2166136261
  for (( i = 0; i < ${#name}; i++ )); do
    printf -v code '%d' "'${name:i:1}"
    hash=$(( ((hash ^ code) * 16777619) & 0xffffffff ))
  done
  (( hash % count == shard )) && selected+=("$name")
done <"$listing"
if (( ${#selected[@]} == 0 )); then
  (( total < count )) && { echo "shard $shard of $count selects none of $total tests"; exit 0; }
  echo "shard $shard of $count selects none of $total tests" >&2; exit 1
fi
echo "shard $shard of $count: ${#selected[@]} of $total tests"
pattern="^($(IFS='|'; echo "${selected[*]}"))\$"
# REFERENCE_RUN narrows a local check to one named test.
[[ -n "${REFERENCE_RUN:-}" ]] && pattern="^(${REFERENCE_RUN})\$"
# REFERENCE_REQUIRED runs exactly these space-separated tests, skipped ones
# included, and fails unless each passed: a skip or a name matching nothing
# is a failure, not an empty pass.
required=()
if [[ -n "${REFERENCE_REQUIRED:-}" ]]; then
  read -r -a required <<<"$REFERENCE_REQUIRED"
  pattern="^($(IFS='|'; echo "${required[*]}"))\$"
fi
# COVER_DIR collects this shard's statement coverage of the module's packages.
cover=()
[[ -n "${COVER_DIR:-}" ]] && mkdir -p "$COVER_DIR" && cover=(-coverpkg=./... -covermode=atomic -coverprofile="$COVER_DIR/integration-${module//\//_}-$shard.out")
if (( ${#required[@]} == 0 )); then
  GOWORK=off go test -tags=integration -count=1 -p=1 -timeout=30m ${cover[@]+"${cover[@]}"} -run "$pattern" ./...
  exit
fi
log="$work/required.log"
GOWORK=off go test -tags=integration -count=1 -p=1 -timeout=30m -v ${cover[@]+"${cover[@]}"} -run "$pattern" ./... | tee "$log"
! grep -q -- '--- SKIP' "$log" || { echo "a required reference test skipped" >&2; exit 1; }
for name in "${required[@]}"; do
  grep -q -- "--- PASS: $name " "$log" || { echo "$name did not pass" >&2; exit 1; }
done
