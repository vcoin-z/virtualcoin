#!/bin/sh
# Manual Linux seed launch for the two dedicated operators. Never run during packaging.
set -eu
umask 077
case "${1:-}" in
    node1) other=node2.virtualcoin.ca ;;
    node2) other=node1.virtualcoin.ca ;;
    *) echo "Select the assigned seed host with ./VirtualCoin-Seed node1 or ./VirtualCoin-Seed node2." >&2; exit 2 ;;
esac
[ "$#" = 1 ] && [ "$(id -u)" != 0 ] || { echo "Use one seed role and a dedicated unprivileged user." >&2; exit 2; }
root=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
dir="$HOME/.virtualcoin-471-seed"
case "$dir" in /*) ;; *) exit 2 ;; esac
[ ! -L "$dir" ] || exit 2
if [ ! -d "$dir" ]; then mkdir -m 700 -- "$dir"; fi
[ "$(stat -c %a -- "$dir")" = 700 ] && [ "$(stat -c %u -- "$dir")" = "$(id -u)" ] || exit 2
[ ! -e "$dir/.cookie" ] && [ ! -L "$dir/.cookie" ] || { echo "Node may already be running. Check for clean shutdown." >&2; exit 1; }
cd "$root"
printf '%s  %s\n' '@@NODE@@' pc1/virtualcoind '@@CLI@@' pc1/virtualcoin-cli '@@BOOT@@' pc1/bootstrap.dat | sha256sum --strict --check -
echo "Starting VirtualCoin 4.71 seed $1 in the foreground. Public P2P 28755. Local RPC 28754."
exec "$root/pc1/virtualcoind" -noconf -nosettings -chain=main "-datadir=$dir" -server=1 \
 -disablewallet=1 -networkactive=1 -listen=1 -port=28755 -listenonion=0 -natpmp=0 \
 -fixedseeds=0 -dnsseed=1 -dns=1 "-addnode=$other:28755" -rpcport=28754 \
 -rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 -rest=0 -prune=0 -assumevalid=0 \
 "-loadblock=$root/pc1/bootstrap.dat"
