#!/usr/bin/env bash
# The whole PSBT flow on regtest, with the simulated SeedSigner (SeedSigner's own code, test seed) in place of the
# device. Every step is a coordinator command you can also run by hand. At the end, open the links in the explorer.
#
#   ./regtest.sh up && ./demo.sh
#
# PYTHON: the interpreter with the coordinator's requirements (default python3).
set -euo pipefail
cd "$(dirname "$0")"
PY=${PYTHON:-python3}
STATE=${STATE:-$(mktemp -d)/demo.json}
C="$PY ../pqsb_coordinator.py --network regtest --rpc-user pqsb --rpc-password pqsb --state $STATE --no-show"
DEV="$PY ../sim_seedsigner.py --network regtest"
W=$(mktemp -d)
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
sign() {  # the device: scan the PSBT, sign, show the result; the coordinator reads it back, checks and broadcasts it
  $DEV sign < "$1" > "$W/signed.txt"
  out=$($C read --input "$W/signed.txt"); echo "$out"
  id=$(grep -o 'broadcast [a-z]*-[0-9]*' <<<"$out" | cut -d' ' -f2)
  $C broadcast "$id"
  ./regtest.sh mine >/dev/null
}

step "1. Export the xpub from the device (UR crypto-account) and import it as a watch-only wallet"
$DEV xpub > "$W/xpub.txt"
$C import-xpub --input "$W/xpub.txt"

step "2. Fund the wallet from the node's miner: three coins"
for btc in 0.5 0.3 0.2; do ./regtest.sh send "$($C receive | head -1)" $btc >/dev/null; done
$C coins

step "3. Coin control: spend only the 0.3 BTC coin, 0.1 BTC to the miner"
COIN=$($C coins | awk '$2 == "30,000,000" {print $1; exit}')
$C send --to "$(./regtest.sh cli -rpcwallet=miner getnewaddress)":10000000 --coin "$COIN" --fee-rate 3 --out "$W/send.b64"
sign "$W/send.b64"

step "4. Export two fresh PQSB vaults (level 64) from the device and import them"
BASE=$(( $(date +%s) % 100000 * 2 ))
for i in $BASE $((BASE + 1)); do $DEV vault --level 64 --index $i > "$W/vault$i.txt"; $C import-vault --input "$W/vault$i.txt"; done
V0=64/$BASE; V1=64/$((BASE + 1))
V0_ADDR=$($C vaults | awk -v v="$V0" '$2 ~ v"$" {print $NF}')

step "5. Fund vault $V0 from the wallet: 0.2 BTC"
$C send --to "$V0_ADDR":20000000 --fee-rate 2 --out "$W/fund.b64"
sign "$W/fund.b64"
$C vaults --refresh

step "6. Spend vault $V0: 0.05 BTC back to the wallet, the change to vault $V1"
$C spend "$V0" --to "$($C receive | head -1)":5000000 --change-vault "$V1" --fee-rate 2 --out "$W/vault-spend.b64"
sign "$W/vault-spend.b64"
$C vaults --refresh

step "7. A second spend of $V0 is refused"
if $C spend "$V0" --all "$V0_ADDR" 2>&1; then echo "UNEXPECTED: a second spend was built"; exit 1; fi

step "Done. In the explorer:"
$C history
