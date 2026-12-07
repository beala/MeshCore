#include "KeyVaultStore.h"

#if defined(NRF52_PLATFORM)

#include <Arduino.h>
#include <Adafruit_LittleFS.h>
#include <InternalFileSystem.h>
#include <flash/flash_nrf5x.h>
#include <stdio.h>
#include <string.h>

using namespace Adafruit_LittleFS_Namespace;

extern uint32_t __etext, __data_start__, __data_end__;   // the linker's: program end, initialised data
extern uint32_t __keyvault_base __attribute__((weak));   // only the QSPI companions' linker script sets it

namespace keyvault {

uint32_t base() {
  uint32_t b = (uint32_t) &__keyvault_base;
  return b ? b : KEYVAULT_BASE;
}

namespace {

struct NrfFlash : KeyVault::Flash {
  const uint8_t* map(uint32_t addr) override { return (const uint8_t*) addr; }
  bool write(uint32_t addr, const void* src, uint32_t len) override {
    return flash_nrf5x_write(addr, src, len) == (int) len;   // through the core's page cache
  }
  void flush() override { flash_nrf5x_flush(); }
};

struct LfsFiles : KeyVault::Files {
  Adafruit_LittleFS* fs[2] = { NULL, NULL };
  File f = File(InternalFS);   // closed until open()
  bool exists(uint8_t i, const char* path) override { return i < 2 && fs[i] && fs[i]->exists(path); }
  int32_t open(uint8_t i, const char* path) override {
    if (i >= 2 || !fs[i]) return -1;
    f = fs[i]->open(path, FILE_O_READ);
    if (!f || f.isDirectory()) { f.close(); return -1; }
    return (int32_t) f.size();
  }
  int read(uint8_t* buf, int len) override { return f ? f.read(buf, len) : -1; }
  void close() override { if (f) f.close(); }
  bool create(uint8_t i, const char* path, const uint8_t* data, uint32_t len) override {
    if (i >= 2 || !fs[i]) return false;
    File w = fs[i]->open(path, FILE_O_WRITE);   // missing, so this starts it empty
    if (!w) return false;
    bool ok = w.write(data, len) == len;
    w.close();
    if (!ok) fs[i]->remove(path);
    return ok;
  }
};

NrfFlash flash;
KeyVault vault(flash, base(), KEYVAULT_COPY_SIZE);
LfsFiles files;
const KeyVault::Entry* entries = NULL;
int num_entries = 0;
bool on = false;
bool pending = false;
unsigned long due_at = 0, last_save = 0;
bool saved_once = false;
int restored = 0;
int failures = 0;
uint32_t program_end = 0;

const unsigned long SETTLE_MS = 5000;              // batch a burst of saves
const unsigned long MIN_GAP_MS = 60UL * 60 * 1000; // settings: at most hourly

void saveNow() {
  if (!on) return;
  if (vault.save(files, entries, num_entries) < 0) failures++;
  pending = false;
  last_save = millis();
  saved_once = true;
}

}  // namespace

KeyVault* early() {
  uint32_t end = (uint32_t) &__etext + ((uint32_t) &__data_end__ - (uint32_t) &__data_start__);
  return end <= base() ? &vault : NULL;
}

void begin(void* fs0, void* fs1, const KeyVault::Entry* list, int n) {
  program_end = (uint32_t) &__etext + ((uint32_t) &__data_end__ - (uint32_t) &__data_start__);
  on = program_end <= base();
  if (!on) return;
  files.fs[0] = (Adafruit_LittleFS*) fs0;
  files.fs[1] = (Adafruit_LittleFS*) fs1;
  entries = list;
  num_entries = n;
  restored = vault.restoreMissing(files);
  saveNow();
}

void changed() {
  if (!on) return;
  unsigned long now = millis();
  unsigned long at = now + SETTLE_MS;
  if (saved_once && (long) (last_save + MIN_GAP_MS - at) > 0) at = last_save + MIN_GAP_MS;
  if (!pending || (long) (due_at - at) > 0) due_at = at;
  pending = true;
}

void changedNow() {
  saveNow();
}

void loop() {
  if (pending && (long) (millis() - due_at) >= 0) saveNow();
}

void wipe() {
  if (!on) return;
  vault.wipe();
  pending = false;
}

void report(char* reply, size_t max) {
  if (!on) {
    snprintf(reply, max, "> off: the program reaches 0x%lX, past the vault at 0x%lX", (unsigned long) program_end,
             (unsigned long) base());
    return;
  }
  uint32_t seq = vault.seq();
  if (seq == 0) {
    snprintf(reply, max, "> empty%s", failures ? " (a save failed)" : "");
    return;
  }
  snprintf(reply, max, "> copy %lu, %lu of %u B, %d file%s restored at boot%s%s", (unsigned long) seq,
           (unsigned long) vault.usedBytes(), (unsigned) (KEYVAULT_COPY_SIZE - KeyVault::HEADER_SIZE), restored,
           restored == 1 ? "" : "s", pending ? ", save waiting" : "", failures ? ", a save failed" : "");
}

}  // namespace keyvault

#endif
