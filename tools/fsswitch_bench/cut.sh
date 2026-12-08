#!/bin/bash
# cut.sh <label> <gdb location> <hits to let pass>: restore the old state, boot the new firmware, stop at
# the location's (n+1)th hit, cut USB power, power back, check what the radio has.
S=${BENCH_DIR:-/tmp/fsswitch_bench}; T=$(cd "$(dirname "$0")" && pwd); O=~/.platformio/packages/tool-openocd
LABEL=$1; LOC=$2; SKIP=${3:-0}; ELF=${ELF:-$S/new_v2_companion.elf}; HEX=${HEX:-$S/new_v2_companion.hex}
echo "=== $LABEL: $LOC after $SKIP hits"
${RESTORE:-$T/restore.sh} $HEX > /dev/null
$O/bin/openocd -s $O/openocd/scripts -f interface/cmsis-dap.cfg -c 'transport select swd' -c 'adapter speed 2000' \
  -f target/nordic/nrf52.cfg > $S/ocd_server.log 2>&1 &
OCD=$!; sleep 2
cat > $S/cut_now.gdb <<G
set pagination off
set confirm off
target extended-remote :3333
monitor reset halt
hbreak $LOC
ignore 1 $SKIP
continue
printf "STOPPED\n"
bt 4
G
timeout 60 ~/.platformio/packages/toolchain-gccarmnoneeabi/bin/arm-none-eabi-gdb -q -batch -x $S/cut_now.gdb $ELF 2>&1 \
  | grep -E "STOPPED|^#[0-9]" | cut -c1-150
uhubctl -l 5-1.3 -p 2 -a off > /dev/null; kill $OCD; wait $OCD 2>/dev/null; sleep 3
uhubctl -l 5-1.3 -p 2 -a on > /dev/null
${CHECK:-$T/check.sh}
