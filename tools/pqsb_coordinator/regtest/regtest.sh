#!/usr/bin/env bash
# The PQSB coordinator's regtest network: Bitcoin Core 28.1 and btc-rpc-explorer, in Docker.
#   ./regtest.sh up          start; create the "miner" wallet and mine 101 blocks the first time
#   ./regtest.sh mine [N]    mine N blocks (default 1) to the miner wallet
#   ./regtest.sh send ADDR BTC   pay ADDR from the miner wallet and mine a block
#   ./regtest.sh cli ARGS... bitcoin-cli on the node
#   ./regtest.sh mempool     also run mempool at http://127.0.0.1:3006, which labels PQSB spends (the first time it
#                            builds mempool's images from source: about 10 minutes)
#   ./regtest.sh down        stop and delete the chain
set -euo pipefail
cd "$(dirname "$0")"
cli() { docker compose exec -T bitcoind bitcoin-cli -regtest -rpcuser=pqsb -rpcpassword=pqsb "$@"; }
# The node does not reload wallets when its container restarts: load (or create) the miner wallet when needed
ensure_miner() {
  cli listwallets | grep -q '"miner"' || cli loadwallet miner >/dev/null 2>&1 || cli createwallet miner >/dev/null
}
# mempool's PQSB detection (December 2026) is newer than its published images, so they are built from this commit
export MEMPOOL_COMMIT=${MEMPOOL_COMMIT:-d89abebc}
MEMPOOL_SRC=${MEMPOOL_SRC:-$HOME/.cache/pqsb-regtest/mempool}
have_mempool_images() {
  docker image inspect "pqsb-mempool-backend:$MEMPOOL_COMMIT" "pqsb-mempool-frontend:$MEMPOOL_COMMIT" >/dev/null 2>&1
}
build_mempool() {
  if [ ! -d "$MEMPOOL_SRC/.git" ]; then
    mkdir -p "$(dirname "$MEMPOOL_SRC")"
    git clone --filter=blob:none https://github.com/mempool/mempool.git "$MEMPOOL_SRC"
  fi
  git -C "$MEMPOOL_SRC" fetch -q origin && git -C "$MEMPOOL_SRC" checkout -q --force "$MEMPOOL_COMMIT"
  # mempool's docker/init.sh lays out the build contexts; it uses GNU sed, so run it in Linux
  docker run --rm -v "$MEMPOOL_SRC":/m -w /m alpine sh docker/init.sh >/dev/null
  (cd "$MEMPOOL_SRC" && docker buildx build --load --tag "pqsb-mempool-backend:$MEMPOOL_COMMIT" \
     --build-context rustgbt=./rust --build-context backend=./backend --build-arg commitHash="$MEMPOOL_COMMIT" ./backend/)
  (cd "$MEMPOOL_SRC" && docker buildx build --load --tag "pqsb-mempool-frontend:$MEMPOOL_COMMIT" \
     --build-arg commitHash="$MEMPOOL_COMMIT" ./frontend/)
}

miner_addr() { ensure_miner; cli -rpcwallet=miner getnewaddress; }

case "${1:-}" in
  up)
    if have_mempool_images; then docker compose --profile mempool up -d --wait; else docker compose up -d --wait; fi
    ensure_miner
    if [ "$(cli getblockcount)" -lt 101 ]; then
      cli generatetoaddress 101 "$(miner_addr)" >/dev/null
    fi
    echo "regtest at block $(cli getblockcount)"
    echo "  RPC       http://127.0.0.1:18443  (pqsb / pqsb)"
    echo "  explorer  http://127.0.0.1:3002"
    if have_mempool_images; then echo "  mempool   http://127.0.0.1:3006"; fi
    ;;
  mempool)
    have_mempool_images || build_mempool
    docker compose --profile mempool up -d
    echo "mempool at http://127.0.0.1:3006 (give it a minute to index the chain)"
    ;;
  mine)
    cli generatetoaddress "${2:-1}" "$(miner_addr)" >/dev/null
    echo "block $(cli getblockcount)"
    ;;
  send)
    ensure_miner
    txid=$(cli -rpcwallet=miner sendtoaddress "$2" "$3")
    cli generatetoaddress 1 "$(miner_addr)" >/dev/null
    echo "$txid"
    ;;
  cli)
    shift; cli "$@"
    ;;
  down)
    docker compose --profile mempool down -v
    ;;
  *)
    sed -n '2,10p' "$0"; exit 1
    ;;
esac
