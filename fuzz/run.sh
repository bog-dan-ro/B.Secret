#!/bin/sh
# run.sh BUILD_DIR [SECONDS] -- write the seed corpus and fuzz the vault parsers (host only;
# BUILD_DIR configured with clang, -DBSECRET_FUZZ=ON -DBSECRET_SANITIZE='address;undefined').
# Crashes land in BUILD_DIR/fuzz/ as crash-*; add them to the corpus once fixed.
set -eu
build=$(cd "$1" && pwd)
seconds=${2:-300}
corpus=$build/fuzz/corpus
mkdir -p "$corpus"
"$build/fuzz/bsecret-fuzz-seeds" "$corpus"
exec "$build/fuzz/bsecret-fuzz-vault" -max_total_time="$seconds" -print_final_stats=1 \
    -artifact_prefix="$build/fuzz/" "$corpus"
