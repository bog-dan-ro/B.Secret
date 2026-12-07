#!/bin/sh
# blade-piv-live.sh [--readonly] -- on the blade, as root: run bsecret-piv-live as bogdan in a
# fresh logind seat session (bogdan reaches the card only from an active seat session) through
# /root/work/sectest/seat-run.sh, which refuses while B.QS or Xorg run.
# A full run reads the PIN from $PIN_FILE (default /root/work/bsecret-pin, root-only) and copies
# the recorded sessions to tests/apdu/slot83-p384-roundtrip.txt in this tree.
set -eu
src=$(cd "$(dirname "$0")/.." && pwd)
work=/tmp/bsecret-live
rm -rf "$work"
install -d -m 700 -o bogdan -g bogdan "$work"
install -m 755 "$src/build/tests/bsecret-piv-live" "$work/"
if [ "${1:-}" = "--readonly" ]; then
    exec /root/work/sectest/seat-run.sh "$work/bsecret-piv-live" --readonly
fi
install -m 600 -o bogdan -g bogdan "${PIN_FILE:-/root/work/bsecret-pin}" "$work/pin"
rc=0
/root/work/sectest/seat-run.sh sh -c "exec $work/bsecret-piv-live --record $work/slot83-p384-roundtrip.txt < $work/pin" \
    || rc=$?
rm -f "$work/pin"
if [ -f "$work/slot83-p384-roundtrip.txt" ]; then
    cp "$work/slot83-p384-roundtrip.txt" "$src/tests/apdu/"
fi
exit "$rc"
