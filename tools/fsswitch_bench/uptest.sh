#!/bin/bash
# uptest.sh <upstream hex> <fluxcore hex> <tag>: blank flash, upstream set up, then the fluxcore update
S=${BENCH_DIR:-/tmp/fsswitch_bench}; T=$(cd "$(dirname "$0")" && pwd)
P=${PORT:-/dev/serial/by-id/usb-Seeed_Studio_XIAO_nRF52840_1AE2A6FD3E022354-if00}
m() { timeout 40 meshcli -s $P "$@" 2>&1 | grep -v "^INFO"; }
summary() { m infos | grep -E '"name"|public_key|radio_freq|radio_sf'; m get_channels | grep -E "^[0-9]+:" | head -3; m contacts | tail -1; }
$T/ocd.sh -c 'reset halt' -c 'flash erase_address 0xB3000 0x41000' -c "program $1 verify" -c 'reset run' | grep -ciE "verified"
sleep 15
m set radio 908.0,62.5,7,5 | tail -1; m set name up-$3 | tail -1; m reboot >/dev/null; sleep 15
m add_channel "#uptest" | tail -1
python3 $T/addcontacts.py $P 150 | tail -1; sleep 8
m reboot >/dev/null; sleep 15
echo "--- upstream after its own reboot"; summary
$T/ocd.sh -c 'reset halt' -c "dump_image $S/up_$3_int.bin 0xED000 0x7000" -c "program $2 verify" -c 'reset run' | grep -ciE "verified"
sleep 20
echo "--- fluxcore first boot"; python3 $T/ccli.py $P "get fs" "get vault"; summary
m reboot >/dev/null; sleep 15
echo "--- fluxcore second boot"; python3 $T/ccli.py $P "get fs"; summary
