#!/bin/sh
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cc=${CC:-cc}

# -O0 is intentional.  The upstream QUIC translation unit relies on aliasing
# patterns that the compiler at -O2 optimizes incorrectly in some toolchains.
"$cc" -std=c11 -O0 -g -fPIC -shared -I"$here" \
    "$here/codec_api.c" "$here/quic.c" \
    -o "$here/libspicecodec.so"
