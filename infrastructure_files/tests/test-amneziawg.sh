#!/bin/bash
set -eo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

compose_command=$(source "$script_dir/getting-started.sh" && check_docker_compose)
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
  source "$script_dir/getting-started.sh"
  NETBIRD_DOMAIN=netbird.test
  NETBIRD_AGENT_NETWORK=false
  export NETBIRD_AMNEZIA_H1=100000 NETBIRD_AMNEZIA_I1='<r 16>'
  initialize_default_values
  generate_configuration_files
)
check_settings
grep -qx 'EXISTING=value' .env
[[ "$(stat -c '%a' .env 2>/dev/null || stat -f '%Lp' .env)" == 600 ]]

for layout in . artifacts; do
  (
    source "$script_dir/migrate.sh"
    DOCKER_COMPOSE_CMD=$compose_command
    INSTALL_DIR="$test_dir/legacy-$layout"
    mkdir -p "$INSTALL_DIR/$layout"
    cd "$INSTALL_DIR"
    DOMAIN=netbird.test
    printf 'EXISTING=value\n' > .env
    cat > "$layout/docker-compose.yml" <<'YAML'
services:
  management:
    image: netbirdio/management
    environment:
      - NETBIRD_AMNEZIA_H1=100000
      - NETBIRD_AMNEZIA_I1=<r 16>
      - OTHER_SETTING=ignore
YAML
    BACKUP_DIR="$INSTALL_DIR/backup"
    mkdir "$BACKUP_DIR"
    preserve_amnezia_settings
    if [[ "$layout" == artifacts ]]; then PROXY_TYPE=$PROXY_TYPE_CADDY; fi
    generate_dashboard_env
    generate_docker_compose
    check_settings
    grep -qx 'EXISTING=value' .env
    grep -qx 'EXISTING=value' "$BACKUP_DIR/.env"
    if grep -q OTHER_SETTING .env; then exit 1; fi
  )
done

mkdir "$test_dir/enterprise"
cd "$test_dir/enterprise"
printf 'NETBIRD_AMNEZIA_I1=<r 16>\n' > server.env
cat > docker-compose.yml <<'YAML'
services:
  netbird-server:
    image: netbirdio/netbird-server
    env_file: server.env
    environment:
      NETBIRD_AMNEZIA_H1: "100000"
YAML
# Load only the renderer. The migration script runs the migration when sourced.
source <(sed -n '/^render_override() {/,/^}/p' "$script_dir/migrate-to-enterprise.sh")
COMBINED_SERVICE=netbird-server render_override > docker-compose.override.yml
export NB_LICENSE_KEY=test NETBIRD_LICENSE_SERVER_BASE_URL=https://example.test
check_settings
