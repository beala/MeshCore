#!/bin/bash
# check.sh: after a boot, what the radio has, compared with the reference
S=${BENCH_DIR:-/tmp/fsswitch_bench}; T=$(cd "$(dirname "$0")" && pwd); P=/dev/serial/by-id/usb-Seeed_Studio_XIAO_nRF52840_1AE2A6FD3E022354-if00
sleep 4; for i in $(seq 1 20); do [ -e $P ] && break; sleep 1; done; sleep 4
python3 $T/ccli.py $P "get fs" "get vault" 2>&1
timeout 30 meshcli -s $P infos 2>&1 | grep -E "public_key|\"name\"|radio_freq" | tr -s ' ' | tr '\n' ' '; echo
timeout 30 meshcli -s $P get_channels 2>&1 | grep -c fstestch | sed 's/^/channel fstestch: /'
timeout 30 meshcli -s $P contacts 2>&1 | grep -v "^INFO" | sort > $S/after_contacts.txt
echo "contacts: $(grep -c . $S/after_contacts.txt) lines; differences from reference: $(diff $S/before_contacts.txt $S/after_contacts.txt | grep -c '^[<>]')"
