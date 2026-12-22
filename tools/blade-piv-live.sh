#!/bin/sh
# blade-piv-live.sh [--readonly | --sign | --info | --pin | --puk | --unblock | --generate SLOT] -- on the blade, as
# root: run bsecret-piv-live as bogdan in a fresh logind seat session (bogdan reaches the card only from an active seat
# session) through /root/work/sectest/seat-run.sh, which refuses while B.QS or Xorg run; AS_ROOT=1 runs it as root
# instead (pcscd lets root in), for when a display is busy. The recorded sessions are copied to tests/apdu/.
# Secrets come from root-only files, removed from the work directory afterwards: the PIN from $PIN_FILE (default
# /root/work/bsecret-pin), the PUK from $PUK_FILE (/root/work/bsecret-puk), the management key in hex from $KEY_FILE
# (/root/work/bsecret-mgmkey).
#   (none)         slot 83 round trip (PIN)           -> slot83-p384-roundtrip.txt
#   --readonly     slot 83 key and tries, no VERIFY
#   --sign         slot 9A signature (PIN)            -> slot9a-p384-sign.txt
#   --info         the manager's CardInfo (no PIN)    -> card-info.txt
#   --pin          PIN to a temporary one and back    -> change-pin.txt
#   --puk          PUK to a temporary one and back    -> change-puk.txt
#   --unblock      RESET RETRY COUNTER, the same PIN  -> unblock-pin.txt
#   --generate 85  a P-384 key in empty slot 85        -> generate-85.txt
set -eu
src=$(cd "$(dirname "$0")/.." && pwd)
work=/tmp/bsecret-live
rm -rf "$work"
install -d -m 700 -o bogdan -g bogdan "$work"
install -m 755 "$src/build/tests/bsecret-piv-live" "$work/"

run() { # command line for sh -c, as bogdan in a seat session or as root
    if [ "${AS_ROOT:-0}" = 1 ]; then
        sh -c "$1"
    else
        /root/work/sectest/seat-run.sh sh -c "$1"
    fi
}
secret() { # $1: file; copied for bogdan into the work directory
    install -m 600 -o bogdan -g bogdan "$1" "$work/in"
}

mode=${1:-}
args= transcript= input=
case $mode in
--readonly) exec /root/work/sectest/seat-run.sh "$work/bsecret-piv-live" --readonly ;;
--info | --slots) args=--info transcript=card-info.txt ;;
--sign) args=--sign transcript=slot9a-p384-sign.txt input=pin ;;
--pin) args=--pin transcript=change-pin.txt input=pin ;;
--puk) args=--puk transcript=change-puk.txt input=puk ;;
--unblock) args=--unblock transcript=unblock-pin.txt input=puk-pin ;;
--generate) args="--generate $2" transcript=generate-$2.txt input=key ;;
'') transcript=slot83-p384-roundtrip.txt input=pin ;;
*) echo "unknown mode $mode" >&2; exit 2 ;;
esac
case $input in
pin) secret "${PIN_FILE:-/root/work/bsecret-pin}" ;;
puk) secret "${PUK_FILE:-/root/work/bsecret-puk}" ;;
key) secret "${KEY_FILE:-/root/work/bsecret-mgmkey}" ;;
puk-pin)
    { cat "${PUK_FILE:-/root/work/bsecret-puk}"; echo; cat "${PIN_FILE:-/root/work/bsecret-pin}"; } | tr -s '\n' >"$work/in"
    chown bogdan:bogdan "$work/in"
    chmod 600 "$work/in"
    ;;
*) : >"$work/in" ;;
esac
rc=0
run "exec $work/bsecret-piv-live $args --record $work/$transcript < $work/in" || rc=$?
rm -f "$work/in"
if [ -f "$work/$transcript" ]; then
    cp "$work/$transcript" "$src/tests/apdu/"
fi
exit "$rc"
