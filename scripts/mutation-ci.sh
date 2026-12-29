#!/usr/bin/env bash
# Mutation-tests one module with gremlins and checks every surviving mutant
# against .mutation-dispositions.
#
#   scripts/mutation-ci.sh MODULE
#
# MODULE is a module directory such as oauth2. gremlins runs every covered
# mutant of the module's packages; tools/cmd/mutgate then fails on any mutant
# that ended neither KILLED nor NOT VIABLE and has no current, reviewed
# disposition, on a NOT COVERED mutant outside an uncovered block that a
# .coverage-exclusions entry holds, on a failed run, and on a stale or
# expired disposition. The JSON report and gremlins' coverage profile are
# written to $MUTATION_OUT (default $RUNNER_TEMP/mutation or ./mutation).
# MUTATION_TAGS, a comma-separated list of build tags such as integration,
# selects tagged tests; the fixtures they need must already be running, for
# example under tools/testenv. MUTATION_ENV, space-separated NAME=VALUE
# pairs, sets environment for those tests; a VALUE of @OTHER copies the
# variable OTHER, such as a fixture address testenv exported.
# MUTATION_TEST_TIMEOUT, such as 5m, is the go test -timeout of the suite's
# coverage run. A gate file beside the report records mutgate's status.
# MUTATION_SHARD=I/N runs one of N shards: mutgate places each of the
# module's files in one group, gremlins walks only shard I's files, and
# mutgate checks only their dispositions.
set -euo pipefail

module="${1:?module directory required}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ -f "$root/$module/go.mod" ]] || { echo "$module is not a module directory" >&2; exit 2; }
out="${MUTATION_OUT:-${RUNNER_TEMP:-$root}/mutation}"
mkdir -p "$out"
base="${module//\//_}"
shard=()
excludes=()
if [[ -n "${MUTATION_SHARD:-}" ]]; then
  base="$base.${MUTATION_SHARD//\//-of-}"
  shard=(-shard "$MUTATION_SHARD")
fi
report="$out/$base.json"
coverage="$out/$base.cover.out"
export GOWORK=off
(cd "$root/tools" && go build -o "$out/mutgate" ./cmd/mutgate)
if [[ -n "${MUTATION_SHARD:-}" ]]; then
  patterns="$("$out/mutgate" -root "$root" -module "$module" "${shard[@]}" -shard-excludes)"
  while IFS= read -r pattern; do
    if [[ -n "$pattern" ]]; then excludes+=(-E "$pattern"); fi
  done <<<"$patterns"
fi
read -r -a pairs <<<"${MUTATION_ENV:-}"
for pair in ${pairs[@]+"${pairs[@]}"}; do
  [[ "$pair" == *=* ]] || { echo "MUTATION_ENV: $pair is not NAME=VALUE" >&2; exit 2; }
  name="${pair%%=*}" value="${pair#*=}"
  if [[ "$value" == @* ]]; then
    from="${value#@}"
    [[ -n "${!from:-}" ]] || { echo "MUTATION_ENV: $from is not set" >&2; exit 2; }
    value="${!from}"
  fi
  export "$name=$value"
done
tags=()
[[ -n "${MUTATION_TAGS:-}" ]] && tags=(--tags "$MUTATION_TAGS")
# MUTATION_TEST_TIMEOUT bounds gremlins' coverage run of the whole suite,
# which passes no -timeout of its own; each mutant run's explicit -timeout
# still overrides it.
if [[ -n "${MUTATION_TEST_TIMEOUT:-}" ]]; then
  export GOFLAGS="${GOFLAGS:+$GOFLAGS }-timeout=$MUTATION_TEST_TIMEOUT"
fi
# A threshold or status failure is mutgate's to judge, so gremlins' own
# exit code only matters when it could not produce a report.
status=0
(cd "$root/$module" && go tool -modfile="$root/tools/go.mod" gremlins unleash --workers 1 ${tags[@]+"${tags[@]}"} ${excludes[@]+"${excludes[@]}"} -o "$report" --coverage-profile-out "$coverage" .) || status=$?
[[ -s "$report" && -s "$coverage" ]] || { echo "gremlins wrote no report or coverage profile (exit $status)" >&2; exit 1; }
# The gate file records that mutgate judged the report: 0 when every mutant
# is settled, 1 when some are not, 2 when it could not read its inputs. CI
# fails the job when it is missing or 2; a missing report exits above.
gate=0
"$out/mutgate" -root "$root" -module "$module" ${shard[@]+"${shard[@]}"} -dispositions "$root/.mutation-dispositions" -exclusions "$root/.coverage-exclusions" -coverage "$coverage" "$report" || gate=$?
echo "$gate" >"$out/$base.gate"
exit "$gate"
