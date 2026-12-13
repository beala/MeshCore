#pragma once

/**
 * RAM that a reset leaves as it was, on nRF52: for the clock, the crash report and the flash-wear
 * counts, which are worth having after a reboot, a crash or the watchdog. A power cut loses it.
 *
 * `__attribute__((noinit))` is not enough. It only stops this firmware's own startup clearing the
 * variable; the variable still sits just after the firmware's other variables, low in RAM, and
 * something that runs before the firmware on every reset (the bootloader) wipes RAM down there. Where
 * it stops differs with the bootloader. On a build with few variables (a repeater) the records were
 * inside that part and came back as zeros every time; on a companion, with its large tables, they were
 * above it, so it looked as if it worked. Measured on a Heltec T1, 4 Dec 2026: a pattern written from
 * 0x20012824 up to the main stack came back whole; a record at 0x2000F86C came back as zeros.
 *
 * So the records live at the top of the heap's space, just under the main stack, and the heap is
 * stopped short of them (__wrap__sbrk in NRF52Board.cpp, put in place by -Wl,--wrap=_sbrk in
 * nrf52_base). They sit at the bottom of the reserved part, leaving the rest of it as a gap under the
 * stack, in case a bootloader's own stack reaches lower than this firmware's.
 *
 * Every record must carry a magic number or a checksum and be ignored when it doesn't fit: after a
 * power cut, or on a board whose bootloader does reach here, it holds anything at all.
 */
#if defined(NRF52_PLATFORM)

#include <stdint.h>

extern "C" char __HeapLimit[];   // from the linker script: the end of the heap's space, where the main stack's begins

#define KEPT_RAM_SIZE  1024      // taken off the top of the heap

namespace keptram {
  // where each record starts, and the room it has
  enum { TIME_AT = 0,        TIME_ROOM = 32,
         CRASH_AT = 32,      CRASH_ROOM = 64,
         REBOOT_TS_AT = 96,  REBOOT_TS_ROOM = 32,
         FLASH_WEAR_AT = 128, FLASH_WEAR_ROOM = 384,
         FS_SWITCH_AT = 512, FS_SWITCH_ROOM = 16,
         RADIO_HEALTH_AT = 528, RADIO_HEALTH_ROOM = 24 };   // ends at 552: the rest is the gap

  inline char* base() { return (char*)((uintptr_t)__HeapLimit - KEPT_RAM_SIZE); }
}

// the record of type T at its place: KEPT_RAM(clockcal::TimeKeep, TIME)
#define KEPT_RAM(T, NAME) \
  (*(T*)(keptram::base() + keptram::NAME##_AT + 0 * sizeof(char[sizeof(T) <= keptram::NAME##_ROOM ? 1 : -1])))

#endif
