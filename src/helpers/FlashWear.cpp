#include "FlashWear.h"

#if defined(NRF52_PLATFORM)
#include <Arduino.h>
#include "KeptRam.h"
#include <Adafruit_LittleFS.h>
#include <stdio.h>
#include <string.h>

namespace flashwear {

static const uint32_t MAGIC = 0x46575232;   // "FWR2" (FWR1 counted up to 49.7 days too many at each restart)
#define stats KEPT_RAM(Stats, FLASH_WEAR)   // a reset leaves it as it was
static Tracker tracker(&stats);

struct Hooked {
  const struct lfs_config* cfg;
  uint32_t base;
  int (*prog)(const struct lfs_config*, lfs_block_t, lfs_off_t, const void*, lfs_size_t);
  int (*erase)(const struct lfs_config*, lfs_block_t);
  int (*sync)(const struct lfs_config*);
};
static Hooked hooked[3];
static int n_hooked = 0;

static bool counting;   // false again after every reset, unlike the stats

static void tick() {
  if (stats.magic != MAGIC) {
    memset(&stats, 0, sizeof(stats));
    stats.magic = MAGIC;
    stats.page_base = 0xF4000 - Stats::PAGES * PAGE;   // up to the bootloader
  }
  addTime(stats, millis(), !counting);
  counting = true;
}

static Hooked* find(const struct lfs_config* c) {
  for (int i = 0; i < n_hooked; i++) if (hooked[i].cfg == c) return &hooked[i];
  return &hooked[0];
}

static int progHook(const struct lfs_config* c, lfs_block_t block, lfs_off_t off, const void* buf, lfs_size_t size) {
  Hooked* h = find(c);
  tick();
  if (h->base) tracker.write(h->base + block * c->block_size + off, size, true);
  else stats.ext_bytes += size;
  return h->prog(c, block, off, buf, size);
}
static int eraseHook(const struct lfs_config* c, lfs_block_t block) {
  Hooked* h = find(c);
  tick();
  if (h->base) tracker.write(h->base + block * c->block_size, c->block_size, false);
  else stats.ext_erases++;
  return h->erase(c, block);
}
static int syncHook(const struct lfs_config* c) {
  Hooked* h = find(c);
  tick();
  if (h->base) tracker.sync();
  return h->sync(c);
}

void attach(void* fs, uint32_t base) {
  if (n_hooked >= 3 || !fs) return;
  tick();
  // the config is the filesystem's own (not const where it lives); only its three write calls are swapped
  struct lfs_config* cfg = (struct lfs_config*)((Adafruit_LittleFS*)fs)->_getFS()->cfg;
  if (!cfg || cfg->prog == progHook) return;
  Hooked& h = hooked[n_hooked++];
  h.cfg = cfg; h.base = base; h.prog = cfg->prog; h.erase = cfg->erase; h.sync = cfg->sync;
  cfg->prog = progHook; cfg->erase = eraseHook; cfg->sync = syncHook;
}

void report(char* reply, size_t max) {
  tick();
  double hours = hoursCounted(stats);
  double days = hours / 24.0;
  if (days < 1.0 / 1440) days = 1.0 / 1440;
  uint32_t top;
  int p = tracker.hottest(&top);
  double all_per_day = stats.erases / days;
  int n = snprintf(reply, max, "> %.1f h: %lu page erases (%.*f/day), %lu KB written, %lu syncs",
                   hours, (unsigned long)stats.erases, rateDecimals(all_per_day), all_per_day, (unsigned long)(stats.bytes / 1024), (unsigned long)stats.syncs);
  if (n < (int)max && top) {
    double per_day = top / days;
    n += snprintf(&reply[n], max - n, " | worst page %05lX: %lu (%.*f/day, %lu in %.0f days)",
                  (unsigned long)(stats.page_base + (uint32_t)p * PAGE), (unsigned long)top, rateDecimals(per_day), per_day,
                  (unsigned long)RATED_CYCLES, RATED_CYCLES / per_day);
  }
  if (n < (int)max && (stats.ext_erases || stats.ext_bytes))
    snprintf(&reply[n], max - n, " | ext chip: %lu erases, %lu KB", (unsigned long)stats.ext_erases, (unsigned long)(stats.ext_bytes / 1024));
}

}
#endif
