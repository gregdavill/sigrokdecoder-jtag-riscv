#!/bin/sh
# This file is part of the sigrokdecode-jtag-riscv project.
# SPDX-License-Identifier: BSD-3-Clause

## End-to-end check against the real libsigrokdecode and the real jtag
## decoder: generate a synthetic capture, then decode it with sigrok-cli.
##
## libsigrokdecode loads every decoder from a single directory, so this
## builds a scratch directory of symlinks to the installed decoders plus
## this one, and points SIGROKDECODE_DIR at it.
##
## Usage: tools/run_sigrok_cli.sh [annotation-rows]
##   e.g. tools/run_sigrok_cli.sh transactions:progbuf:warnings

set -e

here=$(cd "$(dirname "$0")/.." && pwd)
rows=${1:-}

: "${SYSTEM_DECODERS:=/opt/homebrew/share/libsigrokdecode/decoders}"
if [ ! -d "$SYSTEM_DECODERS" ]; then
    SYSTEM_DECODERS=/usr/share/libsigrokdecode/decoders
fi
if [ ! -d "$SYSTEM_DECODERS" ]; then
    echo "installed sigrok decoders not found; set SYSTEM_DECODERS" >&2
    exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/decoders"

for d in "$SYSTEM_DECODERS"/*; do
    ln -sfn "$d" "$work/decoders/$(basename "$d")"
done
ln -sfn "$here/src/jtag_riscv" "$work/decoders/jtag_riscv"

python3 "$here/tools/gen_jtag_capture.py" -o "$work/cap.bin"

# capstone must be importable by the interpreter libsigrokdecode embeds,
# which is not the one this package was installed into; a local venv can be
# handed over via PYTHONPATH.
venv_sp=$(ls -d "$here"/.venv/lib/python*/site-packages 2>/dev/null | head -1 || true)
if [ -n "$venv_sp" ]; then
    PYTHONPATH="${PYTHONPATH:+$PYTHONPATH:}$venv_sp"
    export PYTHONPATH
fi

set -x
SIGROKDECODE_DIR="$work/decoders" sigrok-cli \
    -i "$work/cap.bin" -I binary:numchannels=4:samplerate=1000000 \
    -P jtag:tck=0:tms=1:tdi=2:tdo=3,jtag_riscv \
    -A "jtag_riscv${rows:+=$rows}"
