#!/bin/bash
# ocd.sh <openocd commands...> : runs openocd against the probe XIAO
O=~/.platformio/packages/tool-openocd
timeout 120 $O/bin/openocd -s $O/openocd/scripts -f interface/cmsis-dap.cfg -c 'transport select swd' -c 'adapter speed 2000' -f target/nordic/nrf52.cfg -c init "$@" -c exit 2>&1 | grep -vE "^Info : |^Warn : (Transport|An adapter)|^Open On-Chip|^Licensed|^For bug|^debug_level|^none sep|^$"
