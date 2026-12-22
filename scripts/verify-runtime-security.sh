#!/usr/bin/env bash
set -euo pipefail

container="${1:?Usage: verify-runtime-security.sh CONTAINER}"

echo "Verifying runtime security: $container"

docker inspect "$container" | jq -e '
  .[0] |
  .State.Running == true and
  .Config.User == "10001:10001" and
  .HostConfig.Privileged == false and
  .HostConfig.ReadonlyRootfs == true and
  (.HostConfig.CapDrop | index("ALL") != null) and
  (.HostConfig.SecurityOpt |
    index("no-new-privileges:true") != null) and
  .HostConfig.Memory == 134217728 and
  .HostConfig.NanoCpus == 500000000 and
  .HostConfig.PidsLimit == 64
' >/dev/null

echo "PASS: Docker security configuration"

docker exec "$container" sh -eu -c '
  test "$(id -u)" = "10001"
  test "$(id -g)" = "10001"

  for field in CapPrm CapEff CapBnd; do
    grep -Eq "^${field}:[[:space:]]+0000000000000000$" \
      /proc/1/status
  done

  grep -Eq "^NoNewPrivs:[[:space:]]+1$" /proc/1/status
  grep -Eq "^Seccomp:[[:space:]]+2$" /proc/1/status
'

echo "PASS: Kernel security restrictions"

docker exec "$container" sh -eu -c '
  awk '\''$2 == "/" && $4 ~ /(^|,)ro(,|$)/ {
    found=1
  } END {exit !found}'\'' /proc/mounts
'

echo "PASS: Read-only root filesystem"

docker exec "$container" sh -eu -c '
  awk '\''$2 == "/tmp" &&
    $4 ~ /(^|,)nosuid(,|$)/ &&
    $4 ~ /(^|,)nodev(,|$)/ &&
    $4 ~ /(^|,)noexec(,|$)/ {
      found=1
    } END {exit !found}'\'' /proc/mounts
'

echo "PASS: Temporary filesystem restrictions"

docker exec "$container" sh -eu -c '
  file="$(mktemp /tmp/security-test.XXXXXX)"
  trap "rm -f -- \"$file\"" EXIT
  printf "security-test" > "$file"
  test "$(cat "$file")" = "security-test"
'

echo "PASS: Temporary storage functionality"

echo "PASS: All runtime security assertions"
