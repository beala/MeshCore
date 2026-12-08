# Bench scripts for the littlefs 2 switch (docs/littlefs2_plan.md, "Built")

Power-cut tests on a XIAO nRF52840 with the Pico 2 SWD probe and its USB on a hub port `uhubctl`
can switch (5-1.3 port 2 on the bench). Images and firmware go in `$BENCH_DIR` (default
/tmp/fsswitch_bench):

- `old_v1_companion.hex`, `new_v2_companion.hex` / `.elf`: a littlefs 1 release and the build under test;
- `gold_int.bin` (0xED000, 28 KB) and `gold_ext.bin` (0xD4000, 100 KB): littlefs 1 filesystems dumped
  from a configured radio (`ocd.sh -c 'reset halt' -c "dump_image ..."`). `mkimg` adds N made-up
  contacts (and with BOND=1 a Bluetooth bond file) to a dump: `gcc -I<littlefs1> mkimg.c lfs.c lfs_util.c`,
  littlefs 1 from test/test_lfs1reader/lfs1;
- `before_contacts.txt`: `meshcli contacts | sort` on the old firmware, for `check.sh`.

**Set the reference radio to the bench frequency (908 MHz) before dumping `gold_int.bin`.** Every test boots
from it, so anything a test sends (`meshcli advert`, a message) goes out on the reference's frequency: one
left on the mesh's own frequency sends on the real mesh. (Companions don't advert at boot; repeaters do, so
`gold_rep_int.bin` must be on 908 too.) To make one: `restore.sh` the littlefs 1 release, `reset run`,
`meshcli set radio 908.0,62.5,7,5`, then halt and dump 0xED000.

`restore.sh [hex]` puts the littlefs 1 state back (spare flash and vault blank) and flashes the build;
`cut.sh <label> <gdb location> <hits to skip>` boots it, stops at the location (use `*0x<addr>` from
`arm-none-eabi-nm`: the build has no line info), cuts USB power, and runs `check.sh`. With
`RESTORE=represtore.sh CHECK=repcheck.sh` the same for a repeater (`gold_rep_int.bin`). `ls2` lists a
littlefs 2 image dumped afterwards. `addcontacts.py` adds contacts through the companion protocol (for
QSPI builds, whose contacts can't be written over SWD). `blepair.exp` tries to pair from a laptop; it
didn't get past BlueZ "AuthenticationCanceled" on the bench.
