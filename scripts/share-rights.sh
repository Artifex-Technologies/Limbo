#!/bin/sh
# What a guest sees of a read-only shared folder that is somebody's own (LIM-64, rust/limbo/src/share.rs): files of several accounts on
# a disk in memory, and what root can read of them once Limbo has laid the folder out for virtiofsd. It runs in a mount namespace of
# its own, so nothing of it is left on the computer, and without root in a user namespace too, with the numbers of /etc/subuid.
#
#   sh scripts/share-rights.sh          # or with SUDO=sudo where user namespaces are not allowed
#
# Needs: cargo, util-linux (unshare, mount), Linux 6.3 or newer (such mounts on tmpfs), and without SUDO shadow's newuidmap.
set -eu
cd "$(dirname "$0")/../rust"
out=$(scripts/nicecargo.sh test --locked --offline --test share_rights --no-run 2>&1) || { echo "$out"; exit 1; }
bin=$(echo "$out" | sed -n 's/.*Executable tests\/share_rights\.rs (\(.*\))/\1/p' | tail -n 1)
[ -x "$bin" ] || { echo "$out"; echo "share-rights: no test binary found"; exit 1; }
own="--user --map-root-user --map-auto"
[ -z "${SUDO:-}" ] || own=
# shellcheck disable=SC2086
${SUDO:-} env LIMBO_SHARE_TEST=1 unshare $own --mount "$bin" --exact a_guest_sees_what_the_folders_account_may_read --nocapture --test-threads=1
