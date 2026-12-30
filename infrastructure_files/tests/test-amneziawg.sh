#!/bin/bash
set -eo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
source "$script_dir/getting-started.sh"
compose_command=$(check_docker_compose)
read -r -a compose <<< "$compose_command"
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT

check_settings() {
  "${compose[@]}" config --format json | jq -e '
    .services["netbird-server"].environment |
    .NETBIRD_AMNEZIA_H1 == "100000" and .NETBIRD_AMNEZIA_I1 == "<r 16>"
  ' >/dev/null || { echo "Lost AmneziaWG settings in $PWD" >&2; exit 1; }
}

mkdir "$test_dir/setup"
cd "$test_dir/setup"
printf 'EXISTING=value\n' > .env
(
  NETBIRD_DOMAIN=netbird.test
  NETBIRD_AGENT_NETWORK=false
  export NETBIRD_AMNEZIA_H1=100000 NETBIRD_AMNEZIA_I1='<r 16>'
  initialize_default_values
  generate_configuration_files
)
check_settings
grep -qx 'EXISTING=value' .env
[[ "$(stat -c '%a' .env 2>/dev/null || stat -f '%Lp' .env)" == 600 ]]
