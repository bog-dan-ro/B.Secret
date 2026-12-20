#!/bin/sh
# run.sh BUILD_DIR [SECONDS] [TARGET] -- write the seed corpora and fuzz TARGET: vault (the vault
# parsers, default), proto (the protocol decoders), piv (the card's answers), pinentry (an Assuan session)
# or ssh (the SSH agent's parsers). Host only; BUILD_DIR
# configured with clang, -DBSECRET_FUZZ=ON -DBSECRET_SANITIZE='address;undefined'.
# Crashes land in BUILD_DIR/fuzz/ as crash-*; add them to the corpus once fixed.
set -eu
build=$(cd "$1" && pwd)
source=$(cd "$(dirname "$0")/.." && pwd)
seconds=${2:-300}
target=${3:-vault}
case $target in
vault) corpus=$build/fuzz/corpus; maxlen=4096 ;;
proto) corpus=$build/fuzz/proto-corpus; maxlen=81936 ;; # kMaxCoreMessage + 16: every size bound in reach
piv) corpus=$build/fuzz/piv-corpus; maxlen=8192 ;; # a few sessions of answers up to 258 bytes each
pinentry) corpus=$build/fuzz/pinentry-corpus; maxlen=16384 ;; # a conversation, lines over the 1000-byte limit
ssh) corpus=$build/fuzz/ssh-corpus; maxlen=70000 ;; # an agent message over the broker's 64 KiB limit
*) echo "unknown target $target (vault, proto, piv, pinentry or ssh)" >&2; exit 2 ;;
esac
mkdir -p "$build/fuzz/corpus" "$build/fuzz/proto-corpus" "$build/fuzz/piv-corpus" "$build/fuzz/pinentry-corpus" \
    "$build/fuzz/ssh-corpus"
"$build/fuzz/bsecret-fuzz-seeds" "$build/fuzz/corpus" "$build/fuzz/proto-corpus" "$build/fuzz/piv-corpus" \
    "$source/tests/apdu/slot83-p384-roundtrip.txt" "$build/fuzz/pinentry-corpus" "$build/fuzz/ssh-corpus"
exec "$build/fuzz/bsecret-fuzz-$target" -max_total_time="$seconds" -max_len="$maxlen" -print_final_stats=1 \
    -artifact_prefix="$build/fuzz/$target-" "$corpus"
