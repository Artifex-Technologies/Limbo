#!/bin/sh
# The release check "nobody takes a guest's firewall table away" (docs/HOST-FIREWALL.md "Limbo's own tables"): the real kernel and the
# real nft, with `nft flush ruleset`, in a throwaway user and network namespace, as scripts/netns-sinkhole.sh, which says what it needs.
#
#   sh scripts/netns-tables.sh
set -eu
cd "$(dirname "$0")/../rust"
out=$(scripts/nicecargo.sh test --locked --offline --test tables_netns --no-run 2>&1) || { echo "$out"; exit 1; }
bin=$(echo "$out" | sed -n 's/.*Executable tests\/tables_netns\.rs (\(.*\))/\1/p' | tail -n 1)
[ -x "$bin" ] || { echo "$out"; echo "netns-tables: no test binary found"; exit 1; }
LIMBO_NETNS_TEST=1 unshare -rn "$bin" --nocapture --test-threads=1
