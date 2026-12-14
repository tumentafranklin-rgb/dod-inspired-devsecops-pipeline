#!/usr/bin/env bash
set -euo pipefail

image="${1:?Usage: bash scan-image.sh IMAGE REPORT_PATH}"
report="${2:?Usage: bash scan-image.sh IMAGE REPORT_PATH}"

mkdir -p -- "$(dirname -- "$report")"
trivy image --scanners vuln --severity HIGH,CRITICAL --exit-code 0 \
  --format json --output "$report" "$image"

jq -e '.Results | type == "array" and length > 0' "$report" >/dev/null

fixable_count="$(jq '[.Results[].Vulnerabilities[]? |
  select((.FixedVersion // "") != "")] | length' "$report")"

if (( fixable_count > 0 )); then
  printf 'BLOCKED: %s high or critical findings have a listed fix.\n' "$fixable_count" >&2
  jq -r '.Results[].Vulnerabilities[]? |
    select((.FixedVersion // "") != "") |
    "\(.VulnerabilityID) \(.PkgName) \(.InstalledVersion) -> \(.FixedVersion)"' "$report" >&2
  exit 1
fi

printf 'PASS: No high or critical findings with a listed fix. Report: %s\n' "$report"
