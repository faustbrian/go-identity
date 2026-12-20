# B1: a clean public consumer

This walkthrough uses the ordinary published `identity-baseline` command, not
an internal test harness. The command composes the public Reference API; its
`exercise` operation is an HTTPS client and never queries domain tables or
creates account fixtures. The enabled baseline is password registration,
email-possession verification, password signin, session read and logout.

Use Go 1.27 and PostgreSQL 18 tools (`initdb`, `postgres`, `pg_isready`,
`createdb`) on `PATH`, plus Python 3 for choosing an available loopback port.
The local server makes real, padded HIBP range requests over verified HTTPS;
outbound access to `api.pwnedpasswords.com` is required. Screening failure denies
registration rather than bypassing it. Email is captured locally, never sent.

## Run from an empty directory

Run the following in one shell. It creates its own PostgreSQL cluster with
trust authentication, bound only to loopback, and removes it on exit. Do not
substitute an application database. Keep the terminal open until `exercise`
finishes; the command generates its own password, keys and TLS certificate.

```sh
set -eu
umask 077
scratch=$(mktemp -d "${TMPDIR:-/tmp}/identity-b1.XXXXXX")
scratch=$(cd "$scratch" && pwd -P)
postgres_pid=
baseline_pid=
cleanup() {
    if [ -n "$baseline_pid" ]; then
        kill -INT "$baseline_pid" 2>/dev/null || true
        wait "$baseline_pid" || true
    fi
    if [ -n "$postgres_pid" ]; then
        kill -INT "$postgres_pid" 2>/dev/null || true
        wait "$postgres_pid" || true
    fi
    if [ -d "$scratch/go-mod" ]; then
        chmod -R u+w "$scratch/go-mod"
    fi
    rm -rf "$scratch"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

export GOWORK=off GOTOOLCHAIN=local GOMAXPROCS=2
export GOCACHE="$scratch/go-build" GOMODCACHE="$scratch/go-mod" GOTMPDIR="$scratch/go-tmp"
mkdir -p "$GOCACHE" "$GOMODCACHE" "$GOTMPDIR" "$scratch/consumer"
cd "$scratch/consumer"
go mod init example.com/identity-b1
go get github.com/faustbrian/go-identity/reference/cmd/identity-baseline@v0.0.0-20261220043511-ea4df15fab66
go build -p=2 -o "$scratch/identity-baseline" github.com/faustbrian/go-identity/reference/cmd/identity-baseline

port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')
https_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')
origin="https://127.0.0.1:$https_port"
initdb -D "$scratch/postgres" --username=postgres --auth=trust --encoding=UTF8 --locale=C > "$scratch/initdb.log"
postgres -D "$scratch/postgres" -h 127.0.0.1 -p "$port" -k "$scratch" > "$scratch/postgres.log" 2>&1 &
postgres_pid=$!
ps -p "$postgres_pid" -o command=
attempt=0
until pg_isready -h "$scratch" -p "$port" -U postgres >/dev/null; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 50 ]
    sleep 0.1
done
createdb -h "$scratch" -p "$port" -U postgres identity_b1
printf 'host=127.0.0.1 port=%s user=postgres dbname=identity_b1 sslmode=disable search_path=public\n' "$port" > "$scratch/postgres.dsn"

"$scratch/identity-baseline" init --local-capture --directory "$scratch/private"
"$scratch/identity-baseline" migrate --local-capture --directory "$scratch/private" --dsn-file "$scratch/postgres.dsn" --origin "$origin"
"$scratch/identity-baseline" serve --local-capture --directory "$scratch/private" --dsn-file "$scratch/postgres.dsn" --origin "$origin" > "$scratch/serve.log" 2>&1 &
baseline_pid=$!
ps -p "$baseline_pid" -o command=
attempt=0
until grep -q '^local HTTPS baseline ready;' "$scratch/serve.log"; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 50 ]
    sleep 0.1
done
"$scratch/identity-baseline" exercise --local-capture --directory "$scratch/private" --origin "$origin"
```

The commands select an available loopback HTTPS port and pass the same
`--origin` to `migrate`, `serve` and `exercise`. The generated certificate covers loopback addresses;
the client trusts that certificate and does not disable TLS verification.

Success is reported only after registration, captured delivery, verification,
signin, authenticated session read, logout and rejection of the saved original
session. Before success the client also checks that an unverified account and
a wrong password cannot sign in, and logout without CSRF is forbidden. No
password, session credential, verification link or private key is printed.

`--local-capture` is required for every operation: this is a disposable local
profile, not a production deployment command. Optional reset, password-change,
email-OTP and OAuth-registration selections are not part of B1. The source
configuration is [graph.go](../../cmd/identity-baseline/graph.go); the HTTPS
consumer is [exercise.go](../../cmd/identity-baseline/exercise.go).

## Focused clean-consumer proof

[`TestBaselineB1CleanConsumer`](../../cmd/identity-baseline/b1_clean_consumer_integration_test.go)
runs the separately built ordinary binary from an empty working directory. It
uses the binary's public `init`, `migrate` and `exercise` operations against the
native Reference graph, migrations, delivery worker and a real disposable
PostgreSQL database. The test controls HIBP provider IO only; screening logic
and all domain/session authorities remain native. It neither contacts HIBP
nor requires Valkey.

Keep the walkthrough shell open so its private binary and caches remain
available. Stop its server and PostgreSQL, then start a separate, fresh
task-owned cluster for the test. The native audit installation creates
cluster-wide roles, so a second database in the already migrated walkthrough
cluster is not a fresh-install fixture.

```sh
kill -INT "$baseline_pid"
wait "$baseline_pid" || true
baseline_pid=
kill -INT "$postgres_pid"
wait "$postgres_pid" || true
postgres_pid=

initdb -D "$scratch/proof-postgres" --username=postgres --auth=trust --encoding=UTF8 --locale=C > "$scratch/proof-initdb.log"
postgres -D "$scratch/proof-postgres" -h 127.0.0.1 -p "$port" -k "$scratch" > "$scratch/proof-postgres.log" 2>&1 &
postgres_pid=$!
ps -p "$postgres_pid" -o command=
attempt=0
until pg_isready -h "$scratch" -p "$port" -U postgres >/dev/null; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 50 ]
    sleep 0.1
done
createdb -h "$scratch" -p "$port" -U postgres identity_test
```

Change to the checked-out `reference` module, keeping the same shell variables,
and run the focused check with the binary built from the clean module above:

```sh
IDENTITY_REFERENCE_POSTGRES_PORT="$port" \
IDENTITY_B1_CONSUMER_BINARY="$scratch/identity-baseline" \
GOWORK=off go test -p=2 -tags=integration,cleanconsumer -count=1 \
    -run '^TestBaselineB1CleanConsumer$' ./cmd/identity-baseline
```

Exit the walkthrough shell when finished. Its cleanup trap stops the proof
cluster by its recorded PID before removing both private clusters and caches.

The test creates and drops its own database. Its parent fixture also creates
and removes the native cluster-scoped audit roles, so the entire PostgreSQL
cluster must be task-owned. The binary must resolve the exact public module
pin above without `replace` directives, a workspace or sibling repositories.
The `cleanconsumer` build tag makes the separately built public binary an
explicit prerequisite; the ordinary baseline integration tests do not need it.
This proves B1 only, not the remaining M39 profiles or W3 qualification.
