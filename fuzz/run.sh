#!/bin/sh
# run.sh BUILD_DIR [SECONDS] [TARGET] -- write the seed corpora and fuzz TARGET: vault (the vault
# parsers, default) or proto (the protocol decoders). Host only; BUILD_DIR configured with clang,
# -DBSECRET_FUZZ=ON -DBSECRET_SANITIZE='address;undefined'.
# Crashes land in BUILD_DIR/fuzz/ as crash-*; add them to the corpus once fixed.
set -eu
build=$(cd "$1" && pwd)
seconds=${2:-300}
target=${3:-vault}
case $target in
vault) corpus=$build/fuzz/corpus; maxlen=4096 ;;
proto) corpus=$build/fuzz/proto-corpus; maxlen=73744 ;; # kMaxCoreMessage + 16: every size bound in reach
*) echo "unknown target $target (vault or proto)" >&2; exit 2 ;;
esac
mkdir -p "$build/fuzz/corpus" "$build/fuzz/proto-corpus"
"$build/fuzz/bsecret-fuzz-seeds" "$build/fuzz/corpus" "$build/fuzz/proto-corpus"
exec "$build/fuzz/bsecret-fuzz-$target" -max_total_time="$seconds" -max_len="$maxlen" -print_final_stats=1 \
    -artifact_prefix="$build/fuzz/$target-" "$corpus"
