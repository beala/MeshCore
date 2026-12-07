#!/bin/bash
# Builds and runs the flash power-cut simulators (see README.md). Uses the littlefs sources PlatformIO
# already downloaded: v1.7 from the MeshCore fork of the Adafruit nRF52 core (what the firmware builds),
# v2.11 from the Pico core. Override with LFS1_DIR / LFS2_DIR.
#
#   tools/flashsim/run.sh          # every case (a minute or two)
#   tools/flashsim/run.sh v1|v2|fit
#   tools/flashsim/run.sh pr2964   # upstream PR #2964's design; needs LFS_PR_DIR, the littlefs folder of
#                                  # github.com/oltaco/Adafruit_nRF52_Arduino (branch lfs2-testing)
set -e
cd "$(dirname "$0")/../.."
P=~/.platformio/packages
LFS1_DIR=${LFS1_DIR:-$(ls -d $P/framework-arduinoadafruitnrf52@src-*/libraries/Adafruit_LittleFS/src/littlefs 2>/dev/null | head -1)}
LFS2_DIR=${LFS2_DIR:-$P/framework-arduinopico/libraries/LittleFS/lib/littlefs}
OUT=.pio/flashsim
mkdir -p $OUT
QUIET="-DLFS_NO_DEBUG -DLFS_NO_WARN -DLFS_NO_ERROR -DLFS_NO_ASSERT -DLFS_NO_TRACE"
CC="${CC:-cc} -O2 -w $QUIET"

build_v1() {
  [ -f "$LFS1_DIR/lfs.c" ] || { echo "littlefs 1.7 not found: build an nRF52 env once, or set LFS1_DIR"; exit 1; }
  grep -q "LFS_VERSION 0x00010007" "$LFS1_DIR/lfs.h" || echo "warning: $LFS1_DIR is not littlefs 1.7 (the stock Adafruit 1.6 has a rename bug)"
  for t in sim_v1 fit_v1 lsfs_v1; do
    $CC -I"$LFS1_DIR" tools/flashsim/$t.c tools/flashsim/port.c "$LFS1_DIR/lfs.c" "$LFS1_DIR/lfs_util.c" -o $OUT/$t
  done
}
build_v2() {
  [ -f "$LFS2_DIR/lfs.c" ] || { echo "littlefs 2 not found: build an RP2040 env once, or set LFS2_DIR"; exit 1; }
  for t in sim_v2 fit_v2; do
    $CC -I"$LFS2_DIR" tools/flashsim/$t.c "$LFS2_DIR/lfs.c" "$LFS2_DIR/lfs_util.c" -o $OUT/$t
  done
  $CC -DNPAGES=10 -I"$LFS2_DIR" tools/flashsim/sim_v2.c "$LFS2_DIR/lfs.c" "$LFS2_DIR/lfs_util.c" -o $OUT/sim_v2_10pages
}

what=${1:-all}
if [ "$what" = all ] || [ "$what" = v1 ]; then
  build_v1
  echo "=== littlefs 1.7, as the firmware runs it"
  for order in first last; do
    for save in remove rename; do $OUT/sim_v1 --save $save --order $order; done
  done
  $OUT/sim_v1 --device ideal --save remove
  $OUT/sim_v1 --device ideal --save rename
  $OUT/sim_v1 --device page4k --save rename
  echo "=== with the spare-page journal"
  for order in first last; do $OUT/sim_v1 --device journal --save rename --order $order; done
  $OUT/sim_v1 --device journal --save rename --torn
  $OUT/sim_v1 --device journal --save rename --order last --torn
  $OUT/sim_v1 --save remove --torn
fi
if [ "$what" = all ] || [ "$what" = v2 ]; then
  build_v2
  echo "=== littlefs 2.11, 4 KB blocks, direct driver, torn cuts"
  for set in usb repeater ble ble-flat; do
    for save in remove trunc rename; do $OUT/sim_v2 $set $save; done
  done
  echo "--- 10 pages (40 KB) for the stock bond folders:"
  $OUT/sim_v2_10pages ble trunc
fi
if [ "$what" = pr2964 ] || { [ "$what" = all ] && [ -n "$LFS_PR_DIR" ]; }; then
  [ -f "$LFS_PR_DIR/lfs.c" ] || { echo "set LFS_PR_DIR to the PR's Adafruit_LittleFS/src/littlefs folder"; exit 1; }
  $CC -I"$LFS_PR_DIR" tools/flashsim/sim_pr2964.c tools/flashsim/port.c "$LFS_PR_DIR/lfs.c" "$LFS_PR_DIR/lfs_util.c" -o $OUT/sim_pr2964
  echo "=== upstream PR #2964 (littlefs 2, 4 KB ExtraFS, chunked contacts), torn cuts"
  for s in extrafs internal repeater; do $OUT/sim_pr2964 $s; done
  $OUT/sim_pr2964 extrafs chain
  if [ -n "$LFS1_DIR" ]; then
    $CC -I"$LFS1_DIR" tools/flashsim/mkimg_v1.c tools/flashsim/port.c "$LFS1_DIR/lfs.c" "$LFS1_DIR/lfs_util.c" -o $OUT/mkimg_v1
    $OUT/mkimg_v1 $OUT/repeater_v1.bin
    $CC -DLFS_MIGRATE -I"$LFS_PR_DIR" tools/flashsim/sim_migrate.c tools/flashsim/port.c "$LFS_PR_DIR/lfs.c" "$LFS_PR_DIR/lfs_util.c" -o $OUT/sim_migrate
    echo "=== the PR's in-place littlefs 1 -> 2 upgrade of InternalFS at first boot, torn cuts"
    for m in cache ideal journal; do $OUT/sim_migrate $OUT/repeater_v1.bin $m; done
  fi
fi
if [ "$what" = all ] || [ "$what" = fit ]; then
  build_v1
  build_v2
  echo "=== does a second /contacts3 fit? (100 KB ExtraFS, 100 advert blobs, 40 channels)"
  for n in 150 200 236 240 350; do
    echo -n "v1 $n contacts: "; $OUT/fit_v1 102400 $n 100 40 | tail -1
    echo -n "v2 $n contacts: "; $OUT/fit_v2 100 $n 100 40 | sed 's/.*; //'
  done
fi
