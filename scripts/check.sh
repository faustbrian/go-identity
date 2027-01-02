#!/usr/bin/env bash
# Runs this repository's checks for every Go module in it. CI runs the same
# script, so a local run reproduces CI apart from service containers.
#
#   scripts/check.sh            gofmt, vet, tests, lint, vulnerability and gosec scans
#   scripts/check.sh test       one step only: build, fmt, vet, test, lint, vuln or gosec
#   CHECK_MODULES="a b" scripts/check.sh
#                               check only the named modules (CI shards them)
#   API_BASE=<commit> scripts/check.sh api
#                               fail on incompatible API changes since <commit>
#
# Modules are the tracked go.mod files outside tools/. build, vet and test run
# through a temporary go.work, so a nested module builds against the root
# module at this commit. lint, vuln, gosec and api check each module on its
# own, against the versions pinned in its go.mod. Tool versions come from
# tools/go.mod. CHECK_MODULES, a space-separated list of module directories,
# limits the checks to those modules; any go.work still holds every module.
#
# Per-module settings ("all" means every module; "." is the root):
#   TEST_MODULES  modules whose tests run with TEST_TAGS
#   UNIT_MODULES  other modules whose untagged unit tests run
#   RACE_MODULES  modules whose tests run with -race
#   GOSEC_MODULES modules that must pass gosec
#   API_MODULES   modules whose exported API must stay compatible
#   TEST_TAGS     build tags for go vet and go test, e.g. "integration";
#                 the environment may set it for one run, as CI does to vet
#                 the integration build without running its tests
set -euo pipefail

# These modules' integration tests run with TEST_TAGS against the fixtures
# CI provides; most other modules' integration tests need bespoke fixtures.
TEST_MODULES=(
  apikey/valkey http/oauth http/oauthserver http/scim http/sso identitytest/postgresfixture identitytest/reference impersonation
  impersonation/postgres oauth oauth/onetap oauth/postgres oauth/providers
  oauth/proxy session/valkey
)
# Every other module runs its untagged unit tests, which need no fixtures.
# Its integration tests keep their bespoke fixtures and stay out of CI.
UNIT_MODULES=(all)
# Every module passed a -race sweep of its untagged tests (2026-12-23). The
# TEST_MODULES among them were already racing their tagged tests, except
# oauth, which has no integration-tagged files of its own, so its tagged run
# is the swept one.
RACE_MODULES=(all)
GOSEC_MODULES=(
  apikey/valkey http/oauth http/scim http/sso identitytest/postgresfixture identitytest/reference impersonation
  impersonation/postgres oauth oauth/onetap oauth/postgres oauth/providers
  oauth/proxy reference session/postgres session/valkey
)
# No module promises a stable API yet.
API_MODULES=()
# Live PostgreSQL and Valkey tests carry the integration tag.
TEST_TAGS="${TEST_TAGS:-integration}"
# false runs build, vet and test per module against its own go.mod, for repos
# whose modules pin versions that cannot share one workspace.
# The modules pin different versions of shared dependencies; a go.work would
# select the highest, and go-authentication/v2 v2.1.0 drops
# authentication.Proof, which three modules' tests use.
WORKSPACE=false

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
# go tool -modfile cannot run in workspace mode, so tools see each module alone.
tool() { GOWORK=off go tool -modfile="$root/tools/go.mod" "$@"; }
selected() {
  local item="$1"; shift
  for entry in "$@"; do [[ "$entry" == all || "$entry" == "$item" ]] && return 0; done
  return 1
}

modules=()
while IFS= read -r file; do
  modules+=("$(dirname "$file")")
done < <(git ls-files -- '*go.mod' ':!:tools/go.mod' ':(exclude,glob)**/testdata/**' | sort)
(( ${#modules[@]} )) || { echo "no Go modules found" >&2; exit 1; }
# Every per-module list names real modules, so a typo or a moved module fails
# loudly instead of silently dropping a check.
known() {
  local item="$1" module
  for module in "${modules[@]}"; do [[ "$module" == "$item" ]] && return 0; done
  return 1
}
validate_list() {
  local name="$1"; shift
  for entry in "$@"; do
    [[ "$entry" == all ]] || known "$entry" || { echo "$name: $entry is not a module" >&2; exit 2; }
  done
}
validate_list TEST_MODULES ${TEST_MODULES[@]+"${TEST_MODULES[@]}"}
validate_list UNIT_MODULES ${UNIT_MODULES[@]+"${UNIT_MODULES[@]}"}
validate_list RACE_MODULES ${RACE_MODULES[@]+"${RACE_MODULES[@]}"}
validate_list GOSEC_MODULES ${GOSEC_MODULES[@]+"${GOSEC_MODULES[@]}"}
validate_list API_MODULES ${API_MODULES[@]+"${API_MODULES[@]}"}
checked=("${modules[@]}")
if [[ -n "${CHECK_MODULES:-}" ]]; then
  read -r -a checked <<<"$CHECK_MODULES"
  (( ${#checked[@]} )) || { echo "CHECK_MODULES names no module" >&2; exit 2; }
  for module in "${checked[@]}"; do
    known "$module" || { echo "CHECK_MODULES: $module is not a module" >&2; exit 2; }
  done
fi

work="$(mktemp -d)"
trap 'git worktree remove --force "$work/base" 2>/dev/null || true; rm -rf "$work"' EXIT
if [[ "$WORKSPACE" == true ]]; then
  export GOWORK="$work/go.work"
  go work init
  for module in "${modules[@]}"; do go work use "$module"; done
else
  export GOWORK=off
fi

steps=("${@:-fmt vet test lint vuln gosec}")
read -r -a steps <<<"${steps[*]}"
tags=()
[[ -n "$TEST_TAGS" ]] && tags=(-tags="$TEST_TAGS")
# CI always runs the tests; locally, unchanged packages may come from the cache.
count=()
[[ -n "${CI:-}" ]] && count=(-count=1)

for module in "${checked[@]}"; do
  for step in "${steps[@]}"; do
    case "$step" in
      build)
        echo "== $module: go build"
        (cd "$module" && go build ${tags[@]+"${tags[@]}"} ./...) ;;
      fmt)
        echo "== $module: gofmt -l"
        # The module's tracked Go files, whatever their build tags, without
        # those of a nested module, which its own shard checks.
        pathspec=("$module/*.go")
        [[ "$module" == . ]] && pathspec=("*.go")
        for other in "${modules[@]}"; do
          if [[ "$other" != "$module" && ( "$module" == . || "$other" == "$module"/* ) ]]; then
            pathspec+=(":(exclude)$other/**")
          fi
        done
        unformatted="$(git ls-files -z -- "${pathspec[@]}" | xargs -0 gofmt -l)"
        if [[ -n "$unformatted" ]]; then
          echo "$unformatted"
          echo "$module: not gofmt-clean; run gofmt -w on the files above" >&2
          exit 1
        fi ;;
      vet)
        echo "== $module: go vet"
        (cd "$module" && go vet ${tags[@]+"${tags[@]}"} ./...) ;;
      test)
        race=()
        selected "$module" ${RACE_MODULES[@]+"${RACE_MODULES[@]}"} && race=(-race)
        # COVER_DIR collects one statement-coverage profile per module.
        cover=()
        [[ -n "${COVER_DIR:-}" ]] && mkdir -p "$COVER_DIR" && cover=(-covermode=atomic -coverprofile="$COVER_DIR/unit-${module//\//_}.out")
        if selected "$module" ${TEST_MODULES[@]+"${TEST_MODULES[@]}"}; then
          echo "== $module: go test ${race[*]-}"
          (cd "$module" && go test ${tags[@]+"${tags[@]}"} ${race[@]+"${race[@]}"} ${cover[@]+"${cover[@]}"} ${count[@]+"${count[@]}"} ./...)
        elif selected "$module" ${UNIT_MODULES[@]+"${UNIT_MODULES[@]}"}; then
          echo "== $module: go test (unit) ${race[*]-}"
          (cd "$module" && go test ${race[@]+"${race[@]}"} ${cover[@]+"${cover[@]}"} ${count[@]+"${count[@]}"} ./...)
        fi ;;
      lint)
        echo "== $module: glippy"
        # glippy reads contract files relative to the module, so a module's
        # .glippy-contracts.toml is added to its copy of the config.
        config="$root/.glippy.toml"
        if [[ -f "$module/.glippy-contracts.toml" ]]; then
          config="$work/glippy-${module//\//_}.toml"
          awk '{ print } /^\[analysis\]$/ { print "contract-files = [\".glippy-contracts.toml\"]" }' "$root/.glippy.toml" >"$config"
        fi
        # glippy loads packages offline, so download the module's own
        # dependencies first.
        (cd "$module" && GOWORK=off go list -deps -test ./... >/dev/null && tool glippy lint --config="$config" --reporter=text --color=never ./...) ;;
      vuln)
        echo "== $module: govulncheck"
        (cd "$module" && tool govulncheck ./...) ;;
      gosec)
        selected "$module" ${GOSEC_MODULES[@]+"${GOSEC_MODULES[@]}"} || continue
        echo "== $module: gosec"
        # tools/cmd/gosecpkg runs gosec's rules over the module's own packages
        # loaded by pattern. Stock gosec passes a package's files as arguments,
        # which go/packages splits into partial loads past about 16 KiB, so a
        # large package was only partly analysed. Every #nosec must name its
        # rules and give a reason; generated files are excluded.
        [[ -x "$work/gosecpkg" ]] || (cd "$root/tools" && GOWORK=off go build -o "$work/gosecpkg" ./cmd/gosecpkg)
        (cd "$module" && GOWORK=off "$work/gosecpkg" ./...) ;;
      api)
        selected "$module" ${API_MODULES[@]+"${API_MODULES[@]}"} || continue
        : "${API_BASE:?set API_BASE to the commit to compare against}"
        [[ -d "$work/base" ]] || git worktree add --quiet --detach "$work/base" "$API_BASE"
        [[ -f "$work/base/$module/go.mod" ]] || { echo "== $module: new since $API_BASE, no API to compare"; continue; }
        echo "== $module: apidiff against $API_BASE"
        path="$(cd "$module" && GOWORK=off go list -m)"
        export_file="$work/api-${module//\//_}.export"
        (cd "$work/base/$module" && tool apidiff -m -w "$export_file" "$path")
        changes="$(cd "$module" && tool apidiff -m -incompatible "$export_file" "$path")"
        if [[ -n "$changes" ]]; then
          echo "$changes"
          echo "$module: incompatible API changes; title the pull request with \"!:\" for a planned major version" >&2
          exit 1
        fi ;;
      *)
        echo "unknown step: $step" >&2
        exit 2 ;;
    esac
  done
done
