#!/usr/bin/env bash
set -euo pipefail

image="${1:?Usage: bash scan-image.sh IMAGE REPORT_PATH [DECISION_PATH]}"
report="${2:?Missing report path}"
decision="${3:-reports/policy-decision.json}"

mkdir -p -- "$(dirname -- "$report")"
mkdir -p -- "$(dirname -- "$decision")"

# Prevent reuse of stale security evidence.
rm -f -- "$report" "$decision"

# Require an external authority checkout.
: "${AUTHORITY_TEST_DIR:?BLOCK: External authority required}"

# Obtain the expected identity independently from Docker.
expected_id="$(docker image inspect "$image" --format '{{.Id}}')"

if [[ ! "$expected_id" =~ ^sha256:[a-f0-9]{64}$ ]]; then
    echo "BLOCK: Invalid Docker image identity" >&2
    exit 1
fi

printf 'Scanning image: %s\n' "$image"
printf 'Expected image ID: %s\n' "$expected_id"

# Scan the local immutable image ID.
trivy image \
    --image-src docker \
    --scanners vuln \
    --severity HIGH,CRITICAL \
    --exit-code 0 \
    --format json \
    --output "$report" \
    "$expected_id"

# Evaluate using the verified external security authority.
python3 -B -m governance.run_external_policy \
    --authority "$AUTHORITY_TEST_DIR" \
    "$report" \
    --expected-image-id "$expected_id" \
    --output "$decision"
