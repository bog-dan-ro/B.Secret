#!/bin/sh
# with-swtpm.sh CMD [ARG...] -- run CMD against a fresh software TPM: swtpm with its state in a new
# temporary directory (removed afterwards), BSECRET_TPM_TCTI pointing at its socket and the TSS
# logging silenced. Exits 77 (ctest SKIP_RETURN_CODE) when swtpm is not installed.
# swtpm's own dictionary-attack defaults apply: 3 failures, then 1000 s of lockout.
set -eu
if ! command -v swtpm >/dev/null 2>&1; then
    echo "swtpm not installed: skipped"
    exit 77
fi
d=$(mktemp -d "${TMPDIR:-/tmp}/bsecret-swtpm.XXXXXX")
cleanup() {
    if [ -f "$d/pid" ]; then kill "$(cat "$d/pid")" 2>/dev/null || true; fi
    rm -rf "$d"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
# The swtpm TCTI needs the control channel at <socket>.ctrl.
swtpm socket --tpm2 --tpmstate dir="$d" --server type=unixio,path="$d/sock" \
    --ctrl type=unixio,path="$d/sock.ctrl" --flags not-need-init,startup-clear --pid file="$d/pid" --daemon
export BSECRET_TPM_TCTI="swtpm:path=$d/sock" TSS2_LOG=all+none
status=0
"$@" || status=$?
exit "$status"
