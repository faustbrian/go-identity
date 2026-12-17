# Contributing

This repository is a planned, non-releasable scaffold, not an implemented Go
application or installable library. Read [AGENTS.md](AGENTS.md),
[the current planning scope](docs/goal.md) and [SECURITY.md](SECURITY.md).
Implementation programs and frozen planning records require their own
authorization; changing verification does not activate them.

## Verification

`scripts/check.sh` runs the same checks as CI: `go vet`, `go test -race`, the
glippy lint configured in `.glippy.toml`, govulncheck and gosec, for every
module. Tool versions are pinned in `tools/go.mod`, so the Go toolchain is the
only prerequisite. Run one step with `scripts/check.sh test` (or `vet`, `lint`,
`vuln`, `gosec`), and limit a run to some modules with
`CHECK_MODULES="session oauth/postgres" scripts/check.sh`; CI splits the
modules into shards this way. Every step checks each module on its own,
against the versions pinned in its `go.mod`. The arrays at the top of the
script select the modules whose tests run, which of those run with `-race` and
which must pass gosec. No module promises a stable API yet, so the API comparison
(`API_BASE=<commit> scripts/check.sh api`) checks none. CI also runs a short
fuzz smoke for the `impersonation` and `oauth/onetap` fuzz targets.

`vet` and `test` use the `integration` build tag. CI provides PostgreSQL as a
service container through `TEST_DATABASE_URL`, and runs the `apikey/valkey`
and `session/valkey` modules under `tools/testenv`, which starts a TLS-only
Valkey primary and replica in Docker and sets the `VALKEY_TLS_*` variables
their tests read. Locally, with Docker running:

```bash
(cd tools && GOWORK=off go build -o ../testenv ./testenv)
TEST_DATABASE_URL='postgres://test:test@127.0.0.1:5432/test?sslmode=disable' \
CHECK_MODULES='apikey/valkey session/valkey' \
./testenv -services=valkey-tls -- scripts/check.sh test
```

Point `TEST_DATABASE_URL` only at a disposable loopback PostgreSQL cluster;
the tests create and drop their own databases.

glippy accepts the existing findings recorded in each module's
`.glippy-baseline.json`; new findings fail. Fix a finding, or suppress it
inline with `//glippy:ignore <rule> <reason>`. Regenerate a module's baseline
after fixing findings, from its directory, with:

```bash
GOWORK=off go tool -modfile=<repo>/tools/go.mod glippy lint --config=<repo>/.glippy.toml --generate-baseline=.glippy-baseline.json ./...
```

Secret scanning runs gitleaks with `.gitleaks.toml`:

```bash
GOWORK=off go tool -modfile=tools/go.mod gitleaks git --config=.gitleaks.toml --redact --no-banner .
```

Reviewed false positives go in `.gitleaksignore` as exact finding
fingerprints.
