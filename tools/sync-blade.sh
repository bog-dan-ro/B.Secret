#!/bin/sh
# sync-blade.sh [CMD...] -- copy this tree to the blade's /root/src/B.Secret (content compare,
# not mtimes: ninja must see what changed) and run CMD there, default tools/blade-test.sh.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
blade=${BLADE:-root@192.168.0.25}
ssh="ssh -i $HOME/.ssh/claude_netblade -o IdentitiesOnly=yes -o PKCS11Provider=none"
rsync -rlpgoDzc --delete --exclude .git --exclude 'build*' -e "$ssh" "$here/" "$blade:/root/src/B.Secret/"
[ $# -gt 0 ] || set -- tools/blade-test.sh
$ssh "$blade" "cd /root/src/B.Secret && $*"
