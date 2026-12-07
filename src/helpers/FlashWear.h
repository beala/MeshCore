#pragma once
// Counts what the filesystems write to flash ('get flash.wear'). The chip keeps no wear count of its
// own, so this is the only gauge there is: bytes programmed, syncs, and page erases, page by page for
// the chip's own flash. Counts start at power-up (they are kept through a reset, not through a power cut).
//
// nRF52 internal flash: LittleFS works in 128-byte blocks, and the layer under it (Adafruit's flash
// cache) keeps one 4 KB page in RAM and erases and reprograms that whole page when a write moves to
// another page or the filesystem syncs. Tracker follows the same rule, so its page erases are the ones
// the chip does, less the few where the page came out unchanged.
#include <stdint.h>
#include <stddef.h>

namespace flashwear {

static const uint32_t PAGE = 4096;
static const uint32_t RATED_CYCLES = 10000;   // nRF52840: erase cycles guaranteed per page

struct Stats {
  uint32_t magic;
  uint32_t ms_lo, ms_hi;        // time counted, ms (64 bits)
  uint32_t last_ms;
  uint64_t bytes;               // programmed by the filesystems (the chip programs whole pages: erases x 4096)
  uint32_t syncs;
  uint32_t erases;              // internal flash pages erased
  uint32_t ext_erases;          // external flash sectors erased
  uint64_t ext_bytes;
  static const int PAGES = 40;  // the internal pages followed: 160 KB below the bootloader
  uint32_t page_base;           // address of page[0]
  uint16_t page[PAGES];
};

// Adds the time since the last call to the time counted. now_ms is millis(). The stats are kept through a
// reset but millis() starts again from 0, so the first call after a reset (first_since_reset) adds nothing:
// counting on from the kept last_ms would add up to 49.7 days. The time between the last call before a
// reset and the reset is therefore not counted.
inline void addTime(Stats& s, uint32_t now_ms, bool first_since_reset) {
  if (first_since_reset) s.last_ms = now_ms;
  uint32_t d = now_ms - s.last_ms;   // right across the 49.7-day wrap of millis() too
  s.last_ms = now_ms;
  uint32_t lo = s.ms_lo + d;
  if (lo < s.ms_lo) s.ms_hi++;
  s.ms_lo = lo;
}
inline double hoursCounted(const Stats& s) {
  return ((double)s.ms_hi * 4294967296.0 + s.ms_lo) / 3600000.0;
}
// decimals to print a per-day rate with: one when under 10 a day, so a slow rate doesn't read as 0
inline int rateDecimals(double per_day) { return per_day < 10 ? 1 : 0; }

class Tracker {
  Stats* _s;
  uint32_t _cur = 0xFFFFFFFF;   // the page the cache holds, changed
public:
  explicit Tracker(Stats* s) : _s(s) { }
  void count(uint32_t page_addr) {
    _s->erases++;
    uint32_t i = (page_addr - _s->page_base) / PAGE;
    if (page_addr >= _s->page_base && i < (uint32_t)Stats::PAGES && _s->page[i] < 0xFFFF) _s->page[i]++;
  }
  // len bytes written at addr (a filesystem "erase" is a write of 0xFF)
  void write(uint32_t addr, uint32_t len, bool data) {
    if (data) _s->bytes += len;
    for (uint32_t a = addr & ~(PAGE - 1); a < addr + len; a += PAGE) {
      if (a == _cur) continue;
      if (_cur != 0xFFFFFFFF) count(_cur);
      _cur = a;
    }
  }
  void sync() {
    _s->syncs++;
    if (_cur != 0xFFFFFFFF) count(_cur);
    _cur = 0xFFFFFFFF;
  }
  int hottest(uint32_t* n) const {
    int b = 0;
    for (int i = 1; i < Stats::PAGES; i++) if (_s->page[i] > _s->page[b]) b = i;
    *n = _s->page[b];
    return b;
  }
};

// nRF52: follow a filesystem. base: the flash address of its block 0, or 0 for an external chip.
// Call after the filesystem's begin().
struct lfs_config_fwd;
void attach(void* adafruit_littlefs, uint32_t base);
// the reply to 'get flash.wear'
void report(char* reply, size_t max);

}
