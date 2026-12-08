#include "FsSwitch.h"

#if defined(NRF52_PLATFORM)

#include <Arduino.h>
#include <InternalFileSystem.h>
#include <flash/flash_nrf5x.h>
#include <stdio.h>
#include <string.h>
#include "ContactChunks.h"
#include "FlatBonds.h"
#include "KeyVault.h"
#include "KeyVaultStore.h"
#include "Lfs1Reader.h"
#include "KeptRam.h"

using namespace Adafruit_LittleFS_Namespace;

extern uint32_t __etext, __data_start__, __data_end__;

namespace fsswitch {

namespace {

#ifndef FSSWITCH_HEAP_RESERVE
#define FSSWITCH_HEAP_RESERVE (16 * 1024)   // left free for littlefs while the stage is in RAM
#endif

const uint32_t V1_BLOCK = 128;
const uint32_t OLD_INTERNAL = 0xED000, OLD_INTERNAL_SIZE = 7 * 4096;
const uint32_t EXTRA_ADDR = 0xD4000, EXTRA_SIZE = 0x19000;
const uint8_t MARK_FS = 2;   // the stage's marker entry: fs 2, "/switch", one byte = the filesystem
const char* const MARK_PATH = "/switch";
const char* const CONTACTS = "/contacts3";
#if defined(EXTRAFS) || defined(QSPIFLASH)
const bool CONTACTS_ELSEWHERE = true;    // the companion keeps contacts on ExtraFS or the QSPI chip
#else
const bool CONTACTS_ELSEWHERE = false;
#endif

// Whether ExtraFS, still littlefs 1, holds a contacts list: then InternalFS's /contacts3 is an old copy
// (DataStore::migrateToSecondaryFS moves it only when ExtraFS has none, and leaves it). Can't tell for
// the QSPI chip or an ExtraFS already switched: false, and the copy goes back as a plain file for
// DataStore to sort out.
bool extraHasContacts() {
#if defined(QSPIFLASH)
  return false;
#else
  Lfs1Reader ex((const uint8_t*) EXTRA_ADDR, V1_BLOCK, EXTRA_SIZE / V1_BLOCK);
  if (!ex.mount()) return false;
  Lfs1Reader::Info info;
  return ex.stat(CONTACTS, &info) == 0 && info.size >= CONTACT_RECORD_SIZE;
#endif
}

enum State : uint8_t { NONE = 0, COPIED, STAGED, REDONE, FAILED, NO_ROOM };

struct Result {
  uint8_t state = NONE;
  uint16_t files = 0, failed = 0;
  uint16_t contacts = 0, dropped = 0;
  uint8_t in_ram = 0;   // staged in RAM, not flash
  uint16_t stale = 0;    // InternalFS contacts left out: an old copy of what ExtraFS holds
  char fail_path[24] = "";   // the first file that couldn't be written, for get fs
  uint32_t fail_len = 0;
  bool fail_open = false;    // its open failed (else the write came up short)
} result[2];   // 0 InternalFS, 1 ExtraFS

void noteFailed(Result& r, const char* path, uint32_t len, bool open_failed) {
  if (r.failed++) return;
  snprintf(r.fail_path, sizeof(r.fail_path), "%s", path);
  r.fail_len = len;
  r.fail_open = open_failed;
}

// ---- flash ----

struct NrfFlash : KeyVault::Flash {
  const uint8_t* map(uint32_t addr) override { return (const uint8_t*) addr; }
  bool write(uint32_t addr, const void* src, uint32_t len) override {
    return flash_nrf5x_write(addr, src, len) == (int) len;
  }
  void flush() override { flash_nrf5x_flush(); }
};
NrfFlash nrf_flash;

uint32_t stageBase() {
  uint32_t end = (uint32_t) &__etext + ((uint32_t) &__data_end__ - (uint32_t) &__data_start__);
  return (end + 4095) & ~4095u;
}
uint32_t stageSize() {
  uint32_t b = stageBase();
  uint32_t end = keyvault::base();   // the stage runs up to the vault
  uint32_t size = b < end ? end - b : 0;
#ifdef FSSWITCH_STAGE_CAP
  if (size > FSSWITCH_STAGE_CAP) size = FSSWITCH_STAGE_CAP;   // bench: make the RAM stage and no-room paths run
#endif
  return size;
}

// ---- the old filesystem's files, as the stage sees them ----

// a file to carry over: its name in the new filesystem, and in the old one
struct Item {
  char path[KeyVault::MAX_PATH + 1];
  char old[64];
  uint32_t size;
};
const int MAX_ITEMS = 40;

// Maps an old path to its new one: bonds lose their folders. false: leave it behind.
bool newPath(const char* old, char* out, size_t n) {
  static const char* const dirs[2] = { "/adafruit/bond_prph/", "/adafruit/bond_cntr/" };
  static const char* const pre[2] = { FLATBONDS_PRPH, FLATBONDS_CNTR };
  for (int i = 0; i < 2; i++) {
    size_t dl = strlen(dirs[i]);
    if (strncmp(old, dirs[i], dl) == 0) {
      int w = snprintf(out, n, "/%s%s", pre[i], old + dl);
      return w > 0 && (size_t) w < n;
    }
  }
  if (strcmp(old, "/adv_blobs") == 0) return false;   // advert copies: they come back
  int w = snprintf(out, n, "%s", old);
  return w > 0 && (size_t) w < n;
}

struct Walk {
  Lfs1Reader* rd;
  Item* items;
  int n;
  char dir[64];
};

bool walkCb(void* ctx, const Lfs1Reader::Info& info) {
  Walk* w = (Walk*) ctx;
  char full[64];
  int len = snprintf(full, sizeof(full), "%s/%s", strcmp(w->dir, "/") == 0 ? "" : w->dir, info.name);
  if (len <= 0 || len >= (int) sizeof(full)) return true;
  if (info.type == Lfs1Reader::TYPE_DIR) {
    if (strlen(w->dir) > 1 && strchr(w->dir + 1, '/')) return true;   // two levels down is enough
    Walk sub = *w;
    snprintf(sub.dir, sizeof(sub.dir), "%s", full);
    w->rd->list(full, walkCb, &sub);
    w->n = sub.n;
    return true;
  }
  if (w->n >= MAX_ITEMS) return false;
  Item& it = w->items[w->n];
  if (!newPath(full, it.path, sizeof(it.path))) return true;
  snprintf(it.old, sizeof(it.old), "%s", full);
  it.size = info.size;
  w->n++;
  return true;
}

int listOld(Lfs1Reader& rd, Item* items) {
  Walk w;
  w.rd = &rd;
  w.items = items;
  w.n = 0;
  snprintf(w.dir, sizeof(w.dir), "/");
  rd.list("/", walkCb, &w);
  return w.n;
}

// KeyVault::Files over the old filesystem, for staging. The contacts file is served packed, and cut at
// a whole record when it would pass contacts_limit bytes.
struct OldFiles : KeyVault::Files {
  Lfs1Reader* rd = NULL;
  Item* items = NULL;
  int n = 0;
  uint8_t fs_index = 0;
  uint32_t contacts_limit = 0;
  uint16_t contacts_kept = 0, contacts_all = 0;

  int cur = -1;           // the open item, or MAX_ITEMS for the marker
  uint32_t pos = 0;       // plain file: read position; contacts: next record
  uint8_t pk[contactchunks::PACKED_MAX];
  uint32_t pk_len = 0, pk_off = 0;

  int find(uint8_t fs, const char* path) {
    if (fs == MARK_FS && strcmp(path, MARK_PATH) == 0) return MAX_ITEMS;
    if (fs != fs_index) return -1;
    for (int i = 0; i < n; i++) if (strcmp(items[i].path, path) == 0) return i;
    return -1;
  }
  bool isContacts(int i) { return i >= 0 && i < MAX_ITEMS && strcmp(items[i].path, CONTACTS) == 0; }

  // the packed size of the contacts kept within the limit
  uint32_t contactsPacked() {
    int i = find(fs_index, CONTACTS);
    uint32_t total = 0, recs = items[i].size / CONTACT_RECORD_SIZE;
    contacts_all = (uint16_t) recs;
    contacts_kept = 0;
    uint8_t rec[CONTACT_RECORD_SIZE];
    for (uint32_t r = 0; r < recs; r++) {
      if (rd->read(items[i].old, r * CONTACT_RECORD_SIZE, rec, CONTACT_RECORD_SIZE) != (int) CONTACT_RECORD_SIZE) break;
      uint32_t l = contactchunks::pack(rec, pk);
      if (total + l > contacts_limit) break;
      total += l;
      contacts_kept++;
    }
    return total;
  }

  bool exists(uint8_t fs, const char* path) override { return find(fs, path) >= 0; }
  int32_t open(uint8_t fs, const char* path) override {
    cur = find(fs, path);
    pos = 0;
    pk_len = pk_off = 0;
    if (cur < 0) return -1;
    if (cur == MAX_ITEMS) return 1;
    if (isContacts(cur)) return (int32_t) contactsPacked();
    return (int32_t) items[cur].size;
  }
  int read(uint8_t* buf, int len) override {
    if (cur < 0) return -1;
    if (cur == MAX_ITEMS) {
      if (pos > 0 || len < 1) return -1;
      buf[0] = fs_index;
      pos = 1;
      return 1;
    }
    if (!isContacts(cur)) {
      int r = rd->read(items[cur].old, pos, buf, (uint32_t) len);
      if (r > 0) pos += (uint32_t) r;
      return r;
    }
    int done = 0;
    while (done < len) {
      if (pk_off == pk_len) {
        if (pos >= contacts_kept) break;
        uint8_t rec[CONTACT_RECORD_SIZE];
        if (rd->read(items[cur].old, pos * CONTACT_RECORD_SIZE, rec, CONTACT_RECORD_SIZE) != (int) CONTACT_RECORD_SIZE) return -1;
        pk_len = contactchunks::pack(rec, pk);
        pk_off = 0;
        pos++;
      }
      uint32_t take = pk_len - pk_off;
      if (take > (uint32_t) (len - done)) take = (uint32_t) (len - done);
      memcpy(buf + done, pk + pk_off, take);
      pk_off += take;
      done += (int) take;
    }
    return done;
  }
  void close() override { cur = -1; }
  bool create(uint8_t, const char*, const uint8_t*, uint32_t) override { return false; }
};

uint32_t entryLen(const char* path, uint32_t data_len) { return (4 + (uint32_t) strlen(path) + data_len + 3) & ~3u; }

// ---- writing back ----

// The folders a path is in, made in the new filesystem (the switch keeps files two levels down; only
// Bluetooth bond folders become flat names, newPath). Errors are left to the open that follows.
void makeParents(Adafruit_LittleFS& fs, const char* path) {
  char dir[KeyVault::MAX_PATH + 1];
  for (const char* p = strchr(path + 1, '/'); p; p = strchr(p + 1, '/')) {
    size_t l = (size_t) (p - path);
    if (l >= sizeof(dir)) return;
    memcpy(dir, path, l);
    dir[l] = 0;
    if (!fs.exists(dir)) fs.mkdir(dir);
  }
}

// 0 written, 1 the open failed, 2 the write came up short
int writeFile(Adafruit_LittleFS& fs, const char* path, const uint8_t* data, uint32_t len) {
  makeParents(fs, path);
  File f = fs.open(path, FILE_O_WRITE);
  if (!f) return 1;
  f.seek(0);
  bool ok = f.write(data, len) == len;
  f.close();
  return ok ? 0 : 2;
}

// Contacts from packed records (staged) as chunk files.
struct ContactsOut {
  Adafruit_LittleFS* fs;
  const uint8_t* data;
  uint32_t len;
  int written = 0;
  bool ok = true;
  // InternalFS on a board that keeps contacts on another filesystem: one plain /contacts3, as littlefs 1
  // had it, which DataStore::migrateToSecondaryFS moves there at boot if that one has none (chunk files
  // here would never be read)
  void runPlain() {
    makeParents(*fs, CONTACTS);
    File f = fs->open(CONTACTS, FILE_O_WRITE);
    if (!f) { ok = false; return; }
    f.seek(0);
    uint8_t recs[5 * CONTACT_RECORD_SIZE];
    uint32_t off = 0;
    int got;
    while (ok && (got = records(off, recs, 5)) > 0) {
      ok = f.write(recs, (size_t) got * CONTACT_RECORD_SIZE) == (size_t) got * CONTACT_RECORD_SIZE;
      if (ok) written += got;
    }
    f.close();
    if (!ok) fs->remove(CONTACTS);   // a part copy would be taken for the whole list
  }

  // the next 'count' records from 'off'; returns how many it got
  int records(uint32_t& off, uint8_t* recs, int count) {
    int got = 0;
    while (got < count && off < len) {
      uint32_t used = contactchunks::unpack(data + off, len - off, recs + got * CONTACT_RECORD_SIZE);
      if (!used) { off = len; break; }
      off += used;
      got++;
    }
    return got;
  }

  void run() {
    static const uint8_t zero[CONTACT_RECORD_SIZE] = { 0 };
    uint32_t off = 0;
    for (int chunk = 0; chunk < MAX_CHUNKS && off < len; chunk++) {
      // a chunk's records in 5 batches of 5 (760 bytes at a time on the stack), twice: hash, then write
      uint32_t start = off;
      ChunkHeader h;
      memset(&h, 0, sizeof(h));
      int count = 0;
      {
        uint8_t recs[5 * CONTACT_RECORD_SIZE];
        uint32_t o = start;
        contactchunks::Hasher hs;
        // the header goes first into the hash, but it needs the count: count first
        uint32_t c = start;
        uint8_t one[CONTACT_RECORD_SIZE];
        while (count < SLOTS_PER_CHUNK && records(c, one, 1) == 1) count++;
        h.magic = CHUNK_MAGIC;
        h.version = CHUNK_VERSION;
        h.chunk_index = (uint8_t) chunk;
        h.valid_count = (uint8_t) count;
        for (int i = 0; i < SLOTS_PER_CHUNK; i++) h.tombstones[i] = i < count ? 0 : 1;
        hs.add((const uint8_t*) &h, sizeof(h));
        int left = count;
        while (left > 0) {
          int got = records(o, recs, left > 5 ? 5 : left);
          if (got <= 0) break;
          hs.add(recs, (size_t) got * CONTACT_RECORD_SIZE);
          left -= got;
        }
        for (int i = count; i < SLOTS_PER_CHUNK; i++) hs.add(zero, sizeof(zero));
        hs.finish(h.sha256);
      }
      char name[20];
      contactchunks::chunkName(name, sizeof(name), chunk);
      File f = fs->open(name, FILE_O_WRITE);
      if (!f) { ok = false; return; }
      f.seek(0);
      bool w = f.write((const uint8_t*) &h, sizeof(h)) == sizeof(h);
      uint8_t recs[5 * CONTACT_RECORD_SIZE];
      off = start;
      int left = count;
      while (w && left > 0) {
        int got = records(off, recs, left > 5 ? 5 : left);
        if (got <= 0) { w = false; break; }
        w = f.write(recs, (size_t) got * CONTACT_RECORD_SIZE) == (size_t) got * CONTACT_RECORD_SIZE;
        left -= got;
      }
      for (int i = count; w && i < SLOTS_PER_CHUNK; i++) w = f.write(zero, sizeof(zero)) == sizeof(zero);
      f.close();
      if (!w) { ok = false; return; }
      written += count;
    }
  }
};

struct WriteBack {
  Adafruit_LittleFS* fs;
  uint8_t fs_index;
  Result* res;
};

bool writeBackCb(void* ctx, uint8_t fs, const char* path, const uint8_t* data, uint32_t len) {
  WriteBack* wb = (WriteBack*) ctx;
  if (fs != wb->fs_index) return true;
  if (strcmp(path, CONTACTS) == 0) {
    ContactsOut co;
    co.fs = wb->fs;
    co.data = data;
    co.len = len;
    if (wb->fs_index == 0 && CONTACTS_ELSEWHERE) co.runPlain(); else co.run();
    wb->res->contacts = (uint16_t) co.written;
    if (co.ok) wb->res->files++; else noteFailed(*wb->res, path, len, false);
    return true;
  }
  int w = writeFile(*wb->fs, path, data, len);
  if (w == 0) wb->res->files++; else noteFailed(*wb->res, path, len, w == 1);
  return true;
}

bool markCb(void* ctx, uint8_t fs, const char* path, const uint8_t* data, uint32_t len) {
  int* mark = (int*) ctx;
  if (fs == MARK_FS && strcmp(path, MARK_PATH) == 0 && len == 1) { *mark = data[0]; return false; }
  return true;
}

// the filesystem the stage is for, or -1
int stagedFor(KeyVault& stage) {
  int mark = -1;
  stage.forEach(markCb, &mark);
  return mark;
}

bool formatAndMount(CustomLFS2& fs) {
  flash_nrf5x_flush();
  if (!fs.formatRegion()) return false;
  return fs.CustomLFS2::begin(false);
}

void writeBack(CustomLFS2& fs, KeyVault& stage, uint8_t fs_index, bool again) {
  Result& r = result[fs_index];
  uint16_t dropped = r.dropped, stale = r.stale;
  r = Result();
  r.dropped = dropped;
  r.stale = stale;
  if (!formatAndMount(fs)) { r.state = FAILED; return; }
  WriteBack wb = { &fs, fs_index, &r };
  stage.forEach(writeBackCb, &wb);
  r.state = again ? REDONE : STAGED;
  stage.wipe();
}

// ---- filling the key vault from the old filesystem ----
//
// A radio coming from firmware without the vault has nothing there. Before a format, the old
// filesystem's small files go into the vault, so that if the write-back doesn't finish they come back at
// boot (keyvault::begin restores what's missing). The vault's entries for the other filesystem stay.

struct SeedFiles : KeyVault::Files {
  KeyVault::Files* old = NULL;   // this filesystem's files
  KeyVault* v = NULL;            // the vault, for the other filesystem's
  uint8_t fs_index = 0;
  bool from_old = false;
  const uint8_t* d = NULL;
  int32_t dl = 0, dp = 0;
  bool exists(uint8_t fs, const char* path) override {
    if (fs == fs_index) return old->exists(fs, path);
    const uint8_t* x;
    return v->find(fs, path, &x) >= 0;
  }
  int32_t open(uint8_t fs, const char* path) override {
    from_old = fs == fs_index;
    if (from_old) return old->open(fs, path);
    dp = 0;
    dl = v->find(fs, path, &d);
    return dl;
  }
  int read(uint8_t* buf, int len) override {
    if (from_old) return old->read(buf, len);
    int t = dl - dp;
    if (t > len) t = len;
    if (t <= 0) return 0;
    memcpy(buf, d + dp, (size_t) t);
    dp += t;
    return t;
  }
  void close() override { if (from_old) old->close(); }
  bool create(uint8_t, const char*, const uint8_t*, uint32_t) override { return false; }
};

const int MAX_KEEP = 16;
char keep_paths[MAX_KEEP][KeyVault::MAX_PATH + 1];
uint8_t keep_fs[MAX_KEEP];
int keep_n = 0;

bool keepCb(void* ctx, uint8_t fs, const char* path, const uint8_t*, uint32_t) {
  uint8_t skip = *(uint8_t*) ctx;
  if (fs == skip || fs == MARK_FS || keep_n >= MAX_KEEP) return true;
  snprintf(keep_paths[keep_n], sizeof(keep_paths[0]), "%s", path);
  keep_fs[keep_n++] = fs;
  return true;
}

bool isKey(const char* path) {
  size_t l = strlen(path);
  return l > 3 && strcmp(path + l - 3, ".id") == 0;
}

// Returns true when every key file (*.id) of the old filesystem is in the vault afterwards.
bool seedVault(KeyVault::Files& old, Item* items, int n, uint8_t fs_index) {
  KeyVault* v = keyvault::early();
  if (!v) return false;
#ifdef FSSWITCH_TEST_NO_SEED
  return false;   // bench: run the reboot-and-retry path
#endif
  KeyVault::Entry* list = new KeyVault::Entry[MAX_ITEMS + MAX_KEEP];
  int ln = 0;
  for (int pass = 0; pass < 3; pass++) {   // the key first, then the settings, then the rest
    for (int i = 0; i < n; i++) {
      const char* p = items[i].path;
      if (strcmp(p, CONTACTS) == 0 || items[i].size > 0xFFFF) continue;
      int rank = isKey(p) ? 0 : (strstr(p, "prefs") ? 1 : 2);
      if (rank == pass) list[ln++] = { fs_index, p };
    }
  }
  keep_n = 0;
  v->forEach(keepCb, &fs_index);
  for (int i = 0; i < keep_n; i++) list[ln++] = { keep_fs[i], keep_paths[i] };

  SeedFiles sf;
  sf.old = &old;
  sf.v = v;
  sf.fs_index = fs_index;
  int saved = v->save(sf, list, ln);
  if (saved < 0) saved = v->save(sf, list, ln);
  bool ok = saved >= 0;
  for (int i = 0; ok && i < n; i++) {
    const uint8_t* x;
    if (isKey(items[i].path)) ok = v->find(fs_index, items[i].path, &x) == (int) items[i].size;
  }
  delete[] list;
  return ok;
}

// When nothing holds the old files (no stage, no vault), the switch doesn't format: it reboots and tries
// again, up to 3 times, counted in RAM that a reset keeps (KeptRam.h). Then it goes ahead.
struct SwitchTries { uint32_t magic; uint32_t tries; };
const uint32_t TRIES_MAGIC = 0x46535754;   // "FSWT"

bool holdOff() {
  SwitchTries& t = KEPT_RAM(SwitchTries, FS_SWITCH);
  if (t.magic != TRIES_MAGIC || t.tries > 3) { t.magic = TRIES_MAGIC; t.tries = 0; }
  if (t.tries >= 3) return false;
  t.tries++;
  delay(500);
  NVIC_SystemReset();
  return true;
}

// RAM in place of flash, for a stage that doesn't fit in the spare flash (a board whose program leaves
// little of it, the RAK4631 companion: 4 KB). It doesn't survive a cut: the few seconds of writing back
// are then a window where a cut loses what was staged (the key, settings and channels come back from the
// vault; the contacts come back from adverts).
struct RamFlash : KeyVault::Flash {
  const uint8_t* map(uint32_t addr) override { return (const uint8_t*) addr; }
  bool write(uint32_t addr, const void* src, uint32_t len) override { memcpy((void*) addr, src, len); return true; }
  void flush() override {}
};
RamFlash ram_flash;

// In place: stage, format, write back.
void switchInPlace(CustomLFS2& fs, uint8_t fs_index, uint32_t addr, uint32_t size, uint8_t* scratch = NULL,
                   size_t scratch_len = 0) {
  uint32_t sb = stageBase(), ss = stageSize();
  bool flash_ok = ss >= 4096;
  KeyVault flash_stage(nrf_flash, flash_ok ? sb : 0, flash_ok ? ss : 4096, 1);

  if (flash_ok && stagedFor(flash_stage) == fs_index) {   // a write-back was cut short
    writeBack(fs, flash_stage, fs_index, true);
    return;
  }
  if (fs.CustomLFS2::begin(false)) return;   // littlefs 2 already

  Lfs1Reader old((const uint8_t*) addr, V1_BLOCK, size / V1_BLOCK);
  if (!old.mount()) return;   // nothing to bring over: begin() formats

  Item* items = new Item[MAX_ITEMS];
  KeyVault::Entry* list = new KeyVault::Entry[MAX_ITEMS + 1];
  int n = listOld(old, items);

  OldFiles of;
  of.rd = &old;
  of.items = items;
  of.n = n;
  of.fs_index = fs_index;

  // the stage's entries: the marker, the small files, then the contacts
  int ln = 0;
  list[ln++] = { MARK_FS, MARK_PATH };
  uint32_t small = entryLen(MARK_PATH, 1);
  int contacts = -1;
  for (int i = 0; i < n; i++) {
    if (strcmp(items[i].path, CONTACTS) == 0) { contacts = i; continue; }
    if (items[i].size > 0xFFFF) { result[fs_index].dropped++; continue; }
    list[ln++] = { fs_index, items[i].path };
    small += entryLen(items[i].path, items[i].size);
  }
  uint32_t need = small + KeyVault::HEADER_SIZE;
  if (contacts >= 0 && fs_index == 0 && CONTACTS_ELSEWHERE && extraHasContacts()) {
    result[fs_index].stale = (uint16_t) (items[contacts].size / CONTACT_RECORD_SIZE);   // left out
    contacts = -1;
  }
  if (contacts >= 0) {
    of.contacts_limit = 0xFFFF;
    need += entryLen(CONTACTS, of.contactsPacked());
    list[ln++] = { fs_index, CONTACTS };
  }

  // the key and settings into the vault first: then a cut or a failure from here on can't lose them
  bool seeded = seedVault(of, items, n, fs_index);
  bool can_hold = !seeded && keyvault::early() != NULL;   // a failure worth a reboot and another try

  // where to stage: the spare flash if it all fits there, else the caller's scratch RAM if it's bigger,
  // else the heap, keeping a reserve for littlefs's own buffers (it takes them from the heap when it
  // mounts and opens files), else whichever is biggest with the contacts cut to fit
  uint8_t* ram = NULL;
  uint32_t room = flash_ok ? ss : 0;
  bool in_ram = false, borrowed = false;
  if (room < need && scratch && scratch_len > room && scratch_len >= 4096) {
    ram = scratch;
    room = (uint32_t) scratch_len & ~3u;
    in_ram = borrowed = true;
  }
  if (room < need) {
    void* reserve = malloc(FSSWITCH_HEAP_RESERVE);
    if (reserve) {
      uint32_t want = need < 4096 ? 4096 : (need + 2047) & ~2047u;
      for (uint32_t try_size = want; try_size > room && try_size >= 4096; try_size -= 2048) {
        uint8_t* p = (uint8_t*) malloc(try_size);
        if (p) {
          ram = p;
          in_ram = true;
          borrowed = false;
          room = try_size;
          break;
        }
      }
      free(reserve);
    }
  }
  if (room < 4096) {   // nowhere to stage
    if (can_hold) holdOff();
    result[fs_index].state = NO_ROOM;   // the format follows: the key and settings come back from the vault
    delete[] items;
    delete[] list;
    return;
  }
  if (contacts >= 0) {
    uint32_t left = room > small + KeyVault::HEADER_SIZE ? room - small - KeyVault::HEADER_SIZE : 0;
    uint32_t over = entryLen(CONTACTS, 0) + 4;
    of.contacts_limit = left > over ? left - over : 0;
    if (of.contacts_limit > 0xFFFF) of.contacts_limit = 0xFFFF;
  }

  KeyVault ram_stage(ram_flash, (uint32_t) ram, room, 1);
  KeyVault& stage = in_ram ? ram_stage : flash_stage;
  if (in_ram) memset(ram, 0xFF, room);

  int saved = stage.save(of, list, ln);
  if (saved < 0) saved = stage.save(of, list, ln);   // once more
  if (saved < 0 || stagedFor(stage) != fs_index) {
    if (!borrowed) free(ram);
    if (can_hold) holdOff();
    result[fs_index].state = FAILED;   // the format follows
    ram = NULL;
  } else {
    if (contacts >= 0 && of.contacts_kept < of.contacts_all) result[fs_index].dropped += of.contacts_all - of.contacts_kept;
    writeBack(fs, stage, fs_index, false);
    if (in_ram) result[fs_index].in_ram = 1;
  }
  if (!borrowed) free(ram);
  delete[] items;
  delete[] list;
}

// Moved: copy from the old place, then erase it.
void switchMoved(CustomLFS2& fs) {
  Lfs1Reader old((const uint8_t*) OLD_INTERNAL, V1_BLOCK, OLD_INTERNAL_SIZE / V1_BLOCK);
  if (!old.mount()) return;   // nothing there (or already erased): begin() mounts or formats

  Result& r = result[0];
  Item* items = new Item[MAX_ITEMS];
  int n = listOld(old, items);
  if (!formatAndMount(fs)) { r.state = FAILED; delete[] items; return; }
  uint8_t buf[256];
  for (int i = 0; i < n; i++) {
    makeParents(fs, items[i].path);
    File f = fs.open(items[i].path, FILE_O_WRITE);
    bool opened = (bool) f, ok = opened;
    if (ok) f.seek(0);
    uint32_t pos = 0;
    while (ok && pos < items[i].size) {
      int got = old.read(items[i].old, pos, buf, sizeof(buf));
      ok = got > 0 && f.write(buf, (size_t) got) == (size_t) got;
      pos += got > 0 ? (uint32_t) got : 0;
    }
    if (f) f.close();
    if (ok) r.files++; else { noteFailed(r, items[i].path, items[i].size, !opened); fs.remove(items[i].path); }
  }
  delete[] items;
  if (r.failed) { r.state = FAILED; return; }   // the old one stays: the next boot tries again
  flash_nrf5x_flush();
  for (uint32_t a = OLD_INTERNAL; a < OLD_INTERNAL + OLD_INTERNAL_SIZE; a += 4096) flash_nrf5x_erase(a);   // page 0 first
  r.state = COPIED;
}

}  // namespace

bool beginExtra(CustomLFS2& fs, uint8_t* scratch, size_t scratch_len) {
  switchInPlace(fs, 1, EXTRA_ADDR, EXTRA_SIZE, scratch, scratch_len);
  if (fs.CustomLFS2::begin(false)) return true;
  return fs.CustomLFS2::begin(true);
}

void report(char* reply, size_t max) {
  static const char* const names[] = { "no switch", "copied", "switched", "switch finished", "switch FAILED",
                                       "no room to switch" };
  static const char* const fsn[] = { "InternalFS", "ExtraFS" };
  int o = 0;
#ifdef QSPIFLASH
  int n = 1;   // contacts and channels are on the QSPI chip, which littlefs converts itself (lfs_migrate)
#else
  int n = internalfs_location[0] == EXTRA_ADDR ? 1 : 2;   // moved InternalFS: no ExtraFS (it took its place)
#endif
  for (int i = 0; i < n && o < (int) max; i++) {
    const Result& r = result[i];
    int w = snprintf(reply + o, max - o, "%s%s 0x%lX: %s", i ? "; " : "> ", fsn[i],
                     i == 0 ? (unsigned long) internalfs_location[0] : (unsigned long) EXTRA_ADDR, names[r.state]);
    if (w > 0) o += w;
    if (r.state != NONE && o < (int) max) {
      w = snprintf(reply + o, max - o, " (%u files", r.files);
      if (w > 0) o += w;
      if (r.failed && o < (int) max) {
        w = snprintf(reply + o, max - o, ", %u failed: %s %lu B %s", r.failed, r.fail_path, (unsigned long) r.fail_len,
                     r.fail_open ? "not opened" : "short write");
        if (w > 0) o += w;
      }
      if (r.contacts && o < (int) max) { w = snprintf(reply + o, max - o, ", %u contacts", r.contacts); if (w > 0) o += w; }
      if (r.dropped && o < (int) max) { w = snprintf(reply + o, max - o, ", %u left behind", r.dropped); if (w > 0) o += w; }
      if (r.in_ram && o < (int) max) { w = snprintf(reply + o, max - o, ", staged in RAM"); if (w > 0) o += w; }
      if (r.stale && o < (int) max) {
        w = snprintf(reply + o, max - o, ", old copy of %u contacts dropped", r.stale);
        if (w > 0) o += w;
      }
      if (o < (int) max) { w = snprintf(reply + o, max - o, ")"); if (w > 0) o += w; }
    }
  }
#ifdef QSPIFLASH
  if (o < (int) max) snprintf(reply + o, max - o, "; contacts on the QSPI chip");
#endif
}

}  // namespace fsswitch

// InternalFS calls this once, before its first mount.
void internalfs_before_mount(InternalFileSystem& fs) {
  if (fs.getFlashAddr() == 0xED000) fsswitch::switchInPlace(fs, 0, 0xED000, 7 * 4096);
  else fsswitch::switchMoved(fs);
}

#endif
