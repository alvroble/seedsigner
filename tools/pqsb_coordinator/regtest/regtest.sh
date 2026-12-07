#!/usr/bin/env bash
# The PQSB coordinator's regtest network: Bitcoin Core 28.1 and btc-rpc-explorer, in Docker.
#   ./regtest.sh up          start; create the "miner" wallet and mine 101 blocks the first time
#   ./regtest.sh mine [N]    mine N blocks (default 1) to the miner wallet
#   ./regtest.sh send ADDR BTC   pay ADDR from the miner wallet and mine a block
#   ./regtest.sh cli ARGS... bitcoin-cli on the node
#   ./regtest.sh down        stop and delete the chain
set -euo pipefail
cd "$(dirname "$0")"
cli() { docker compose exec -T bitcoind bitcoin-cli -regtest -rpcuser=pqsb -rpcpassword=pqsb "$@"; }
miner_addr() { cli -rpcwallet=miner getnewaddress; }

case "${1:-}" in
  up)
    docker compose up -d --wait
    if ! cli listwallets | grep -q '"miner"'; then
      cli loadwallet miner >/dev/null 2>&1 || cli createwallet miner >/dev/null
    fi
    if [ "$(cli getblockcount)" -lt 101 ]; then
      cli generatetoaddress 101 "$(miner_addr)" >/dev/null
    fi
    echo "regtest at block $(cli getblockcount)"
    echo "  RPC       http://127.0.0.1:18443  (pqsb / pqsb)"
    echo "  explorer  http://127.0.0.1:3002"
    ;;
  mine)
    cli generatetoaddress "${2:-1}" "$(miner_addr)" >/dev/null
    echo "block $(cli getblockcount)"
    ;;
  send)
    txid=$(cli -rpcwallet=miner sendtoaddress "$2" "$3")
    cli generatetoaddress 1 "$(miner_addr)" >/dev/null
    echo "$txid"
    ;;
  cli)
    shift; cli "$@"
    ;;
  down)
    docker compose down -v
    ;;
  *)
    sed -n '2,8p' "$0"; exit 1
    ;;
esac
