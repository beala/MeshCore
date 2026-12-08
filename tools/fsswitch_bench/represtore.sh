#!/bin/bash
S=${BENCH_DIR:-/tmp/fsswitch_bench}; T=$(cd "$(dirname "$0")" && pwd); HEX=${1:-$S/new_rep.hex}
$T/ocd.sh -c 'reset halt' -c 'flash erase_address 0xB3000 0x41000' -c "flash write_image $S/gold_rep_int.bin 0xED000 bin" \
  -c "verify_image $S/gold_rep_int.bin 0xED000 bin" -c "program $HEX verify" -c 'reset halt' | grep -iE "verified|error|fail" | tr '\n' ' '; echo
