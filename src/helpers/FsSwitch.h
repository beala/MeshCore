#pragma once

// The switch of the nRF52's internal-flash filesystems from littlefs 1 (128-byte blocks, behind a page
// cache that erased pages under live data) to littlefs 2 with 4 KB blocks. See docs/littlefs2_plan.md.
//
// It runs once per filesystem, at the first boot of a littlefs 2 firmware, and a power cut at any point
// only makes it start again at the next boot:
//
// - InternalFS that moves (every firmware but the companion: InternalFS is 100 KB at 0xD4000 now). The
//   old filesystem at 0xED000 is read and left alone while its files are copied into the new one; only
//   then is it erased, its first page first. A littlefs 1 filesystem still at 0xED000 means "copy again".
//
// - InternalFS that stays (the companion's, at 0xED000) and the companion's ExtraFS (0xD4000). The files
//   are first copied, with a CRC, to the free flash between the end of the program and the key vault
//   (0xD0000) - the "stage", a one-copy KeyVault holding a marker that names the filesystem. Only then is
//   the filesystem formatted and the files written back; then the stage is cleared. A stage naming the
//   filesystem means "write back again". Contacts are staged packed (ContactChunks.h) and come back as
//   chunk files. /adv_blobs isn't carried over.
//
//   Before the format, the old filesystem's small files (the key first, then the settings) also go into
//   the key vault, so a radio coming from firmware without one is covered too. When the spare flash is
//   too small for the stage (the RAK4631 companion has one page) it goes in RAM, keeping 16 KB of heap
//   for littlefs; a cut during that write-back loses the contacts (the key and settings come back from
//   the vault). When even RAM is short, the contacts that don't fit are dropped (they come back from
//   adverts). When nothing at all could hold the files, the radio reboots and tries again, 3 times, then
//   goes ahead.
//
// Bluetooth bond files move from /adafruit/bond_prph/<MAC> to /bp_<MAC> on the way (FlatBonds.cpp).
// QSPI flash keeps littlefs's own lfs_migrate (its blocks were 4 KB already).

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#if defined(NRF52_PLATFORM)
class CustomLFS2;
#endif

namespace fsswitch {

#if defined(NRF52_PLATFORM)
// The companion's ExtraFS: brings littlefs 1 over if it has to, then mounts (formats if all else fails).
// scratch: RAM nothing uses yet (the empty contact table), for staging when the spare flash is too small.
bool beginExtra(CustomLFS2& fs, uint8_t* scratch = NULL, size_t scratch_len = 0);
#endif

// What the switch did at this boot, for 'get fs'.
#if defined(NRF52_PLATFORM)
void report(char* reply, size_t max);
#else
inline void report(char* reply, size_t max) { if (max) snprintf(reply, max, "> no littlefs switch on this platform"); }
#endif

}
