#!/usr/bin/env bash
# Runs one shard of the reference module's integration tests against
# fixtures owned by this run.
#
#   tools/testenv -services=valkey-tls -- scripts/reference-ci.sh SHARD COUNT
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
pg_bin="${PG_BIN:?PG_BIN must name the PostgreSQL bin directory}"
work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/reference-ci.XXXXXX")"
pg="$work/postgres"
server=""
cleanup() {
  if [[ -n "$server" ]]; then
    # SIGINT is PostgreSQL's fast shutdown.
    kill -INT "$server" 2>/dev/null || true
    wait "$server" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

# PostgreSQL: the tests need a private 0700 root with data/ and socket/, a
# superuser password over loopback TCP, trust only on the private socket, and
# an identity_test database. Each test creates and drops its own database.
mkdir -m 0700 "$pg" "$pg/socket"
password="$work/password"
(umask 077; head -c 32 /dev/urandom | base64 | tr -d '\n' >"$password")
# Mask it in GitHub Actions logs in case any tool ever prints it.
[[ -n "${GITHUB_ACTIONS:-}" ]] && echo "::add-mask::$(cat "$password")"
"$pg_bin/initdb" -D "$pg/data" -U postgres --pwfile="$password" --auth-local=trust --auth-host=scram-sha-256 \
  --encoding=UTF8 --no-locale >"$work/initdb.log"
chmod 0700 "$pg/data"
port="${REFERENCE_POSTGRES_PORT:-55432}"
"$pg_bin/postgres" -D "$pg/data" -k "$pg/socket" -h 127.0.0.1 -p "$port" -c max_connections=300 >"$work/postgres.log" 2>&1 &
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

# Valkey: testenv exports VALKEY_TLS_*; the API-key and session-cache tests
# read the same loopback TLS primary under their own names.
if [[ -n "${VALKEY_TLS_ENDPOINT:-}" ]]; then
  export APIKEY_VALKEY_ENDPOINT="$VALKEY_TLS_ENDPOINT" APIKEY_VALKEY_CA_FILE="$VALKEY_TLS_CA_FILE" APIKEY_VALKEY_PASSWORD_FILE="$VALKEY_TLS_PASSWORD_FILE"
  cache="$work/session-cache"
  mkdir -m 0700 "$cache"
  printf '%s' "${VALKEY_TLS_ADDRESS##*:}" >"$cache/port"
  cp "$VALKEY_TLS_PASSWORD_FILE" "$cache/password"
  cp "$VALKEY_TLS_CA_FILE" "$cache/server.crt"
  export IDENTITY_REFERENCE_SESSION_CACHE_FIXTURE="$cache"
fi

# Browser interoperability tests drive a local Chrome when one is installed.
if [[ -z "${WEBAUTHN_BROWSER_BINARY:-}" ]] && command -v google-chrome >/dev/null; then
  export WEBAUTHN_BROWSER_BINARY="$(command -v google-chrome)"
fi

# Every Reference host runs the same identitytest test binary under its own
# -test.run selector, so one build serves every host variable.
(cd "$root/identitytest" && GOWORK=off go test -c -tags=integration -o "$work/identitytest.test" .)
while read -r name; do
  export "$name=$work/identitytest.test"
done < <(cd "$root/reference" && grep -rhoE 'IDENTITYTEST_REFERENCE_[A-Z0-9_]+_BINARY' --include='*.go' . | sort -u)

# Assign each test to a shard by the FNV-1a hash of its name. Discovery
# fails closed: a failed or empty listing is an error, never zero tests.
cd "$root/reference"
listing="$work/tests"
GOWORK=off go test -tags=integration -list '.*' ./... >"$work/list.out"
grep -E '^(Test|Example|Fuzz)' "$work/list.out" | sort -u >"$listing" || true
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
GOWORK=off go test -tags=integration -count=1 -p=1 -timeout=30m -run "$pattern" ./...
