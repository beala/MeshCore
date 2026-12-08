#!/bin/bash
S=${BENCH_DIR:-/tmp/fsswitch_bench}; T=$(cd "$(dirname "$0")" && pwd); P=/dev/serial/by-id/usb-Seeed_Studio_XIAO_nRF52840_1AE2A6FD3E022354-if00
sleep 4; for i in $(seq 1 20); do [ -e $P ] && break; sleep 1; done; sleep 5
python3 $T/cli.py "get fs" "get vault" "get name" "get public.key" "get freq" "get tx" "get guest.password" "region" "get acl" 2>&1 | cut -c1-170
