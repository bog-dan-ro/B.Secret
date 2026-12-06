#!/bin/sh
# check-needed.sh BINARY PATTERN... -- fail if the ELF BINARY's dynamic section NEEDs a library whose
# name contains any PATTERN.
set -eu
bin=$1
shift
needed=$(readelf -dW "$bin" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')
echo "$bin needs:" $needed
for pattern in "$@"; do
    if printf '%s\n' "$needed" | grep -qF "$pattern"; then
        echo "FORBIDDEN: $pattern"
        exit 1
    fi
done
