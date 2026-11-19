#!/usr/bin/env sh
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
WORKSPACE="$(CDPATH= cd -- "$ROOT/../.." && pwd)"
COMPOSE_FILE="$ROOT/devnet/podman-compose.yml"
TMP_DIR="$WORKSPACE/.tmp/network-devnet"
NODE_BIN_DIR="$TMP_DIR/bin"
IMAGE_TAG="localhost/riadchain-node:devnet"
PROJECT_NAME=riadchain-node
VALIDATOR=riadchain-validator
BACKUP=riadchain-backup
VALIDATOR_IP=172.29.251.2
BACKUP_IP=172.29.251.3
NETWORK_MANIFEST="$TMP_DIR/network.json"
NETWORK_TOKEN="$TMP_DIR/rpc-token"
RUNTIME_IMAGE="$TMP_DIR/runtime-image.id"
export RIADCHAIN_DEVNET_IMAGE="$IMAGE_TAG"
export RIADCHAIN_VALIDATOR_RPC_PORT="${RIADCHAIN_VALIDATOR_RPC_PORT:-19545}"
export RIADCHAIN_BACKUP_RPC_PORT="${RIADCHAIN_BACKUP_RPC_PORT:-19546}"
export RIADCHAIN_DEVNET_FIXTURE_DIR="$TMP_DIR"

validate_ports() {
  for port in "$RIADCHAIN_VALIDATOR_RPC_PORT" "$RIADCHAIN_BACKUP_RPC_PORT"; do
    case "$port" in
      ''|*[!0-9]*) echo "Devnet RPC ports must be integers from 1 to 65535" >&2; return 1 ;;
    esac
    if [ "${#port}" -gt 5 ] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
      echo "Devnet RPC ports must be integers from 1 to 65535" >&2
      return 1
    fi
  done
  if [ "$RIADCHAIN_VALIDATOR_RPC_PORT" -eq "$RIADCHAIN_BACKUP_RPC_PORT" ]; then
    echo "Devnet nodes require distinct RPC ports" >&2
    return 1
  fi
}

validate_image_id() {
  image_hex="${1#sha256:}"
  case "$1" in
    sha256:*) ;;
    *) echo "Devnet image requires a full sha256 config ID" >&2; return 1 ;;
  esac
  case "$image_hex" in
    ''|*[!0-9a-f]*) echo "Devnet image requires a full sha256 config ID" >&2; return 1 ;;
  esac
  if [ "${#image_hex}" -ne 64 ]; then
    echo "Devnet image requires a full sha256 config ID" >&2
    return 1
  fi
}

assert_runtime_image() {
  validate_image_id "$1"
  for container in "$VALIDATOR" "$BACKUP"; do
    actual="$(podman inspect --type container --format '{{.Image}} {{.State.Running}}' "$container")"
    case "$actual" in
      "$1 true"|"${1#sha256:} true") ;;
      *) echo "$container is not running the selected devnet image; run start and inspect diagnostics" >&2; return 1 ;;
    esac
  done
}

compose() {
  command -v podman-compose >/dev/null 2>&1 || {
    echo "Devnet requires the podman-compose provider; install podman-compose" >&2
    return 127
  }
  # 1.0/1.1 use type=bool: text "false" or "0" is True. Empty disables pods.
  # Newer releases resolve empty through the YAML x-podman.in_pod: false.
  # Do not select an arbitrary `podman compose` provider with other defaults.
  BUILDAH_FORMAT="${BUILDAH_FORMAT:-docker}" \
    podman-compose --in-pod= -f "$COMPOSE_FILE" -p "$PROJECT_NAME" "$@"
}

containers_exist() {
  podman container exists "$VALIDATOR" 2>/dev/null || podman container exists "$BACKUP" 2>/dev/null
}

build_runtime() {
  set -e
  mkdir -p "$NODE_BIN_DIR"
  build_dir="$(mktemp -d "$TMP_DIR/runtime-build.XXXXXX")"
  extract_container=""
  cleanup_build() {
    if [ -n "$extract_container" ]; then
      podman rm --force "$extract_container" >/dev/null 2>&1 || true
    fi
    rm -rf -- "$build_dir"
  }
  trap cleanup_build EXIT HUP INT TERM
  if [ -n "${RIADCHAIN_DEVNET_IMAGE_ID:-}" ]; then
    # CI loads its cached production build once. Only an explicit immutable
    # config ID may select that build; a missing or changed tag fails closed.
    image_id="$RIADCHAIN_DEVNET_IMAGE_ID"
    validate_image_id "$image_id"
    loaded_id="$(podman image inspect --format '{{.Id}}' "$IMAGE_TAG")"
    if [ "${loaded_id#sha256:}" != "$image_hex" ]; then
      echo "Loaded devnet image does not match the selected config ID" >&2
      return 1
    fi
  else
    # Compile once on the runtime's Debian baseline. Host-built executables can
    # require a newer libc than the image and fail before the daemon can log.
    BUILDAH_FORMAT="${BUILDAH_FORMAT:-docker}" podman build \
      --iidfile "$build_dir/image.id" --tag "$IMAGE_TAG" \
      --file "$WORKSPACE/Dockerfile" "$WORKSPACE" >&2
    image_id="$(cat "$build_dir/image.id")"
  fi
  image_id="sha256:${image_id#sha256:}"
  validate_image_id "$image_id"
  extract_container="$(podman create "$image_id")"
  for binary in riadchaind riadchain-cli; do
    podman cp --archive=false "$extract_container:/usr/local/bin/$binary" "$build_dir/$binary" >&2
    chmod 0755 "$build_dir/$binary"
    mv -f -- "$build_dir/$binary" "$NODE_BIN_DIR/$binary"
  done
  printf '%s\n' "$image_id"
}

network_identity() {
  RIADCHAIN_DEVNET_GENESIS_HASH="$(jq -er '.genesis | select(test("^[0-9a-f]{96}$"))' "$NETWORK_MANIFEST")"
  RIADCHAIN_DEVNET_VALIDATOR_ADDRESS="$(jq -er '.accounts[0]' "$NETWORK_MANIFEST")"
  backup_account="$(jq -er '.accounts[1]' "$NETWORK_MANIFEST")"
  export RIADCHAIN_DEVNET_GENESIS_HASH RIADCHAIN_DEVNET_VALIDATOR_ADDRESS
}

write_config() {
  cat > "$TMP_DIR/$1.toml" <<EOF
data_dir = "/var/lib/riadchain"

[network]
genesis = "$RIADCHAIN_DEVNET_GENESIS_HASH"

[[network.peers]]
account = "$4"
listen = "$2:5317"
remote = "$3:5317"

[network.rpc]
listen = "$2:8545"
token_file = "rpc-token"
EOF
}

prepare_network() {
  umask 077
  if [ ! -f "$NETWORK_MANIFEST" ]; then
    [ ! -e "$TMP_DIR/validator" ] && [ ! -e "$TMP_DIR/backup" ] || {
      echo "Original devnet identities exist without a saved genesis report" >&2
      return 1
    }
    report="$NETWORK_MANIFEST.pending"
    "$NODE_BIN_DIR/riadchain-cli" init "$TMP_DIR/validator" "$TMP_DIR/backup" \
      --succession-seconds 30 > "$report"
    mv -- "$report" "$NETWORK_MANIFEST"
  fi
  network_identity
  if [ ! -f "$NETWORK_TOKEN" ]; then
    printf '%s\n' "${RIADCHAIN_NODE_AUTH_TOKEN:-devnet-test-token-not-for-production}" > "$NETWORK_TOKEN"
  fi
  write_config validator "$VALIDATOR_IP" "$BACKUP_IP" "$backup_account"
  write_config backup "$BACKUP_IP" "$VALIDATOR_IP" "$RIADCHAIN_DEVNET_VALIDATOR_ADDRESS"
}

node_read() {
  podman exec "$1" /usr/local/bin/riadchain-cli --config /etc/riadchain/node.toml "$2"
}

wait_ready() {
  deadline=$(($(date +%s) + 60))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    if node_read "$1" healthcheck >/dev/null 2>&1; then
      return
    fi
    sleep 1
  done
  echo "Timed out waiting for $1" >&2
  # Surface the actual admission/storage error rather than suggesting that a
  # timeout is a consensus failure. Never disable the node's fail-closed guard.
  node_read "$1" healthcheck >&2 || true
  podman logs --tail 50 "$1" >&2 || true
  return 1
}

start() {
  validate_ports
  RIADCHAIN_DEVNET_IMAGE="$(build_runtime)"
  export RIADCHAIN_DEVNET_IMAGE
  prepare_network
  compose up -d --force-recreate
  assert_runtime_image "$RIADCHAIN_DEVNET_IMAGE"
  wait_ready "$VALIDATOR"
  wait_ready "$BACKUP"
  status
  # A later test invocation must verify these exact running binaries, not a
  # mutable tag or unrelated containers left on the same local RPC ports.
  printf '%s\n' "$RIADCHAIN_DEVNET_IMAGE" > "$RUNTIME_IMAGE.pending"
  mv -- "$RUNTIME_IMAGE.pending" "$RUNTIME_IMAGE"
}

stop() {
  if containers_exist; then
    compose down
  else
    echo "Devnet is already stopped"
  fi
}

status() {
  compose ps
  node_read "$VALIDATOR" status
  node_read "$BACKUP" status
}

test_devnet() {
  validate_ports
  [ -f "$RUNTIME_IMAGE" ] || {
    echo "No qualified devnet start is recorded; run start first" >&2
    return 1
  }
  assert_runtime_image "$(cat "$RUNTIME_IMAGE")"
  network_identity
  node_read "$VALIDATOR" healthcheck
  node_read "$BACKUP" healthcheck
  export RIADCHAIN_VALIDATOR_RPC="http://127.0.0.1:$RIADCHAIN_VALIDATOR_RPC_PORT"
  export RIADCHAIN_BACKUP_RPC="http://127.0.0.1:$RIADCHAIN_BACKUP_RPC_PORT"
  RIADCHAIN_NODE_AUTH_TOKEN="$(cat "$NETWORK_TOKEN")"
  export RIADCHAIN_NODE_AUTH_TOKEN
  cargo test --locked --manifest-path "$WORKSPACE/Cargo.toml" \
    -p riadchain-node --test live_devnet -- --ignored --nocapture
}

diagnostics() {
  # Read only bounded, non-secret runtime identity and cgroup information.
  # These diagnostics do not mount host cgroups, grant privileges or relax
  # memory admission when a container cannot see its unified hierarchy.
  podman info --format 'cgroup version={{.Host.CgroupsVersion}} manager={{.Host.CgroupManager}}' || true
  for container in "$VALIDATOR" "$BACKUP"; do
    if ! podman container exists "$container" 2>/dev/null; then
      echo "$container was not created"
      continue
    fi
    podman inspect --type container --format '{{.Name}} {{.State.Status}} exit={{.State.ExitCode}} image={{.Image}}' "$container" || true
    podman logs --tail 100 "$container" || true
    if [ "$(podman inspect --type container --format '{{.State.Running}}' "$container")" = true ]; then
      podman exec "$container" sh -c 'cat /proc/self/cgroup; grep " - cgroup2 " /proc/self/mountinfo' || true
    fi
  done
}

case "${1:-start}" in
  start) start ;;
  stop) stop ;;
  restart) stop; start ;;
  clean)
    stop
    rm -rf -- "$TMP_DIR"
    ;;
  status) status ;;
  logs)
    case "${2:-validator}" in
      validator) podman logs "$VALIDATOR" ;;
      backup) podman logs "$BACKUP" ;;
      *) echo "Expected validator or backup" >&2; exit 1 ;;
    esac
    ;;
  test) test_devnet ;;
  diagnostics) diagnostics ;;
  *)
    echo "usage: $0 {start|stop|restart|clean|status|logs [validator|backup]|test|diagnostics}" >&2
    exit 1
    ;;
esac
