#!/bin/sh
# blade-piv-live.sh [--readonly | --sign | --slots] -- on the blade, as root: run bsecret-piv-live as bogdan in a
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
if [ "${1:-}" = "--slots" ]; then # the manager's CardInfo: no PIN; copies tests/apdu/retired-slots.txt
    rc=0
    /root/work/sectest/seat-run.sh "$work/bsecret-piv-live" --slots --record "$work/retired-slots.txt" || rc=$?
    if [ -f "$work/retired-slots.txt" ]; then
        cp "$work/retired-slots.txt" "$src/tests/apdu/"
    fi
    exit "$rc"
fi
mode= transcript=slot83-p384-roundtrip.txt
if [ "${1:-}" = "--sign" ]; then # the SSH agent's slot 9A operations instead
    mode=--sign transcript=slot9a-p384-sign.txt
fi
install -m 600 -o bogdan -g bogdan "${PIN_FILE:-/root/work/bsecret-pin}" "$work/pin"
rc=0
/root/work/sectest/seat-run.sh sh -c "exec $work/bsecret-piv-live $mode --record $work/$transcript < $work/pin" \
    || rc=$?
rm -f "$work/pin"
if [ -f "$work/$transcript" ]; then
    cp "$work/$transcript" "$src/tests/apdu/"
fi
exit "$rc"
