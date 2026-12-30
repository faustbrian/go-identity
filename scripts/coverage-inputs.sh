#!/usr/bin/env bash
# Usage: coverage-inputs.sh JOBS_NDJSON ARTIFACTS_NDJSON
#
# The coverage job merges every test shard's profile, so its floors and
# exclusions mean something only when every shard succeeded and uploaded
# a profile. Given the run's jobs and artifacts, one JSON object per line,
# this names each failed shard and each group whose profiles are missing,
# and exits 1 if there is any.
set -euo pipefail
jobs=$1 artifacts=$2
missing=0
# Each coverage test group and the prefix of the profile artifacts its
# shards upload.
for pair in check:cover-check- reference:cover-reference- password-postgres:cover-password-postgres- integration-required:cover-integration- risk-valkey-integration:cover-risk-valkey; do
	group=${pair%%:*} prefix=${pair#*:}
	# shellcheck disable=SC2016 # $g is a jq variable, not a shell one.
	select='select(.name == $g or (.name | startswith($g + " (")))'
	shards=$(jq -s --arg g "$group" "[.[] | $select] | length" "$jobs")
	failed=$(jq -rs --arg g "$group" ".[] | $select | select(.conclusion != \"success\") | \"\(.name): \(.conclusion // .status)\"" "$jobs")
	uploaded=$(jq -s --arg p "$prefix" '[.[] | select(.name | startswith($p))] | length' "$artifacts")
	if ((shards == 0)); then
		echo "$group: no shard ran"
		missing=1
	fi
	if [[ -n "$failed" ]]; then
		echo "$failed"
		missing=1
	fi
	if ((uploaded < shards)); then
		echo "$group: $uploaded of $shards shard profiles uploaded"
		missing=1
	fi
done
exit "$missing"
