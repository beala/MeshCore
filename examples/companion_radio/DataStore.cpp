#include <Arduino.h>
#include "DataStore.h"
#include <SHA256.h>
#include <helpers/KeyVaultStore.h>

#if defined(NRF52_PLATFORM)
// What the key vault keeps (helpers/KeyVaultStore.h): fs 0 = _fs, 1 = the contacts and channels FS
static const KeyVault::Entry VAULT_FILES[] = {
  { 0, "/_main.id" },     // the key: first, so it always fits
  { 0, "/prefs.json" },
  { 1, "/channels2" },
};
#endif

#if defined(NRF52_PLATFORM) && (defined(EXTRAFS) || defined(QSPIFLASH))
  // littlefs 2 rewrites a file from the changed byte to its end: keep the advert copies to 2 blocks
  #define MAX_BLOBRECS 40
#elif defined(EXTRAFS) || defined(QSPIFLASH)
  #define MAX_BLOBRECS 100
#else
  #define MAX_BLOBRECS 20
#endif

DataStore::DataStore(FILESYSTEM& fs, mesh::RTCClock& clock) : _fs(&fs), _fsExtra(nullptr), _clock(&clock),
#if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
    identity_store(fs, "")
#elif defined(RP2040_PLATFORM)
    identity_store(fs, "/identity")
#else
    identity_store(fs, "/identity")
#endif
{
}

#if defined(EXTRAFS) || defined(QSPIFLASH)
DataStore::DataStore(FILESYSTEM& fs, FILESYSTEM& fsExtra, mesh::RTCClock& clock) : _fs(&fs), _fsExtra(&fsExtra), _clock(&clock),
#if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
    identity_store(fs, "")
#elif defined(RP2040_PLATFORM)
    identity_store(fs, "/identity")
#else
    identity_store(fs, "/identity")
#endif
{
}
#endif

static File openWrite(FILESYSTEM* fs, const char* filename) {
#if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
  fs->remove(filename);
  return fs->open(filename, FILE_O_WRITE);
#elif defined(RP2040_PLATFORM)
  return fs->open(filename, "w");
#else
  return fs->open(filename, "w", true);
#endif
}

#if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
  static uint32_t _ContactsChannelsTotalBlocks = 0;
#endif

#if defined(NRF52_PLATFORM)
// A whole-file save that a cut can't leave half done: write <name>.tmp, then rename it over <name>
// (littlefs 2 replaces the old file in the same commit). Leftover .tmp files are removed at boot.
static bool saveAtomic(FILESYSTEM* fs, const char* filename, bool (*write)(File& f, void* ctx), void* ctx) {
  char tmp[40];
  int n = snprintf(tmp, sizeof(tmp), "%s.tmp", filename);
  if (n <= 0 || n >= (int) sizeof(tmp)) return false;
  File f = openWrite(fs, tmp);
  if (!f) return false;
  bool ok = write(f, ctx);
  f.close();
  if (ok) ok = fs->rename(tmp, filename);
  if (!ok) fs->remove(tmp);
  return ok;
}

static void removeTemps(FILESYSTEM* fs) {
  if (!fs) return;
  char names[8][40];
  int n = 0;
  File dir = fs->open("/", FILE_O_READ);
  if (!dir) return;
  File f(*fs);
  while (n < 8 && (f = dir.openNextFile(FILE_O_READ))) {
    const char* name = f.name();
    size_t l = strlen(name);
    if (!f.isDirectory() && l > 4 && l < sizeof(names[0]) - 1 && strcmp(name + l - 4, ".tmp") == 0) {
      snprintf(names[n++], sizeof(names[0]), "/%s", name);
    }
    f.close();
  }
  dir.close();
  for (int i = 0; i < n; i++) fs->remove(names[i]);
}
#endif

void DataStore::begin() {
#if defined(RP2040_PLATFORM)
  identity_store.begin();
#endif

#if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
  _ContactsChannelsTotalBlocks = _getContactsChannelsFS()->_getFS()->cfg->block_count;
  #if defined(NRF52_PLATFORM)
  memset(_chunk_sig, 0, sizeof(_chunk_sig));
  removeTemps(_fs);   // saves a cut cut short (saveAtomic)
  if (_fsExtra) removeTemps(_fsExtra);
  #endif
  checkAdvBlobFile();
  #if defined(EXTRAFS) || defined(QSPIFLASH)
  migrateToSecondaryFS();
  #endif
  #if defined(NRF52_PLATFORM)
  // before anything loads the key: a formatted filesystem gets its key, settings and channels back
  keyvault::begin(_fs, _getContactsChannelsFS(), VAULT_FILES, sizeof(VAULT_FILES) / sizeof(VAULT_FILES[0]));
  #endif
#else
  // init 'blob store' support
  _fs->mkdir("/bl");
#endif
}

#if defined(ESP32)
  #include <SPIFFS.h>
  #include <nvs_flash.h>
#elif defined(RP2040_PLATFORM)
  #include <LittleFS.h>
#elif defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
  #if defined(QSPIFLASH)
    #pragma GCC diagnostic push   // the library hides Adafruit_LittleFS::begin() (-Woverloaded-virtual)
    #pragma GCC diagnostic ignored "-Woverloaded-virtual"
    #include <CustomLFS2_QSPIFlash.h>
    #pragma GCC diagnostic pop
  #elif defined(EXTRAFS)
    #pragma GCC diagnostic push   // the library hides Adafruit_LittleFS::begin() (-Woverloaded-virtual)
    #pragma GCC diagnostic ignored "-Woverloaded-virtual"
    #include <CustomLFS2.h>
    #pragma GCC diagnostic pop
  #else 
    #include <InternalFileSystem.h>
  #endif
#endif

#if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
int _countLfsBlock(void *p, lfs_block_t block){
      if (block > _ContactsChannelsTotalBlocks) {
        MESH_DEBUG_PRINTLN("ERROR: Block %d exceeds filesystem bounds - CORRUPTION DETECTED!", block);
        return LFS_ERR_CORRUPT;  // return error to abort lfs_traverse() gracefully
    }
  lfs_size_t *size = (lfs_size_t*) p;
  *size += 1;
    return 0;
}

lfs_ssize_t _getLfsUsedBlockCount(FILESYSTEM* fs) {
  lfs_size_t size = 0;
#if defined(NRF52_PLATFORM)
  int err = lfs_fs_traverse(fs->_getFS(), _countLfsBlock, &size);   // littlefs 2
#else
  int err = lfs_traverse(fs->_getFS(), _countLfsBlock, &size);
#endif
  if (err) {
    MESH_DEBUG_PRINTLN("ERROR: lfs_traverse() error: %d", err);
    return 0;
  }
  return size;
}
#endif

uint32_t DataStore::getStorageUsedKb() const {
#if defined(ESP32)
  return SPIFFS.usedBytes() / 1024;
#elif defined(RP2040_PLATFORM)
  FSInfo info;
  info.usedBytes = 0;
  _fs->info(info);
  return info.usedBytes / 1024;
#elif defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
  const lfs_config* config = _getContactsChannelsFS()->_getFS()->cfg;
  int usedBlockCount = _getLfsUsedBlockCount(_getContactsChannelsFS());
  int usedBytes = config->block_size * usedBlockCount;
  return usedBytes / 1024;
#else
  return 0;
#endif
}

uint32_t DataStore::getStorageTotalKb() const {
#if defined(ESP32)
  return SPIFFS.totalBytes() / 1024;
#elif defined(RP2040_PLATFORM)
  FSInfo info;
  info.totalBytes = 0;
  _fs->info(info);
  return info.totalBytes / 1024;
#elif defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
  const lfs_config* config = _getContactsChannelsFS()->_getFS()->cfg;
  int totalBytes = config->block_size * config->block_count;
  return totalBytes / 1024;
#else
  return 0;
#endif
}

File DataStore::openRead(const char* filename) {
#if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
  return _fs->open(filename, FILE_O_READ);
#elif defined(RP2040_PLATFORM)
  return _fs->open(filename, "r");
#else
  return _fs->open(filename, "r", false);
#endif
}

File DataStore::openRead(FILESYSTEM* fs, const char* filename) {
#if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
  return fs->open(filename, FILE_O_READ);
#elif defined(RP2040_PLATFORM)
  return fs->open(filename, "r");
#else
  return fs->open(filename, "r", false);
#endif
}

bool DataStore::removeFile(const char* filename) {
  return _fs->remove(filename);
}

bool DataStore::removeFile(FILESYSTEM* fs, const char* filename) {
  return fs->remove(filename);
}

File DataStore::openWriteFile(FILESYSTEM* fs, const char* filename) {
  return openWrite(fs, filename);
}

bool DataStore::renameFile(FILESYSTEM* fs, const char* from, const char* to) {
#if !defined(NRF52_PLATFORM)
  if (fs->exists(to)) fs->remove(to);   // littlefs 2 (nRF52) replaces 'to' in the same commit
#endif
  return fs->rename(from, to);
}

bool DataStore::formatFileSystem() {
  keyvault::wipe();   // first: a factory reset must not get the old key back
#if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
  if (_fsExtra == nullptr) {
    return _fs->format();
  } else {
    return _fs->format() && _fsExtra->format();
  }
#elif defined(RP2040_PLATFORM)
  return LittleFS.format();
#elif defined(ESP32)
  bool fs_success = ((fs::SPIFFSFS *)_fs)->format();
  esp_err_t nvs_err = nvs_flash_erase(); // no need to reinit, will be done by reboot
  return fs_success && (nvs_err == ESP_OK);
#elif defined(MESHCORE_HOST_TEST)   // the PC test builds' in-memory filesystem
  return _fs->format();
#else
  #error "need to implement format()"
#endif
}

bool DataStore::loadMainIdentity(mesh::LocalIdentity &identity) {
  return identity_store.load("_main", identity);
}

bool DataStore::saveMainIdentity(const mesh::LocalIdentity &identity) {
  return identity_store.save("_main", identity);   // IdentityStore puts it in the vault
}

void DataStore::loadPrefs(NodePrefs& prefs) {
  prefs.clearBlockRules();   // read over prefs already in use (a clone copy): no old rule may stay
  prefs.clearQuiet();
  if (_fs->exists("/prefs.json")) {
    File file = openRead(_fs, "/prefs.json");
    if (file) {
      prefs.loadSerial(file);   // new Serial prefs
      file.close();
    }
  } else if (_fs->exists("/new_prefs")) {
    loadPrefsInt("/new_prefs", prefs);
    if (savePrefs(prefs) ) {                // save to new format
      //_fs->remove("/new_prefs"); // remove old
    }
  }
}

void DataStore::loadPrefsInt(const char *filename, NodePrefs& _prefs) {
  File file = openRead(_fs, filename);
  if (file) {
    uint8_t pad[8];

    file.read((uint8_t *)&_prefs.airtime_factor, sizeof(float));                           // 0
    file.read((uint8_t *)_prefs.node_name, sizeof(_prefs.node_name));                      // 4
    file.read(pad, 4);                                                                     // 36
    file.read((uint8_t *)&_prefs.node_lat, sizeof(_prefs.node_lat));                       // 40
    file.read((uint8_t *)&_prefs.node_lon, sizeof(_prefs.node_lon));                       // 48
    file.read((uint8_t *)&_prefs.freq, sizeof(_prefs.freq));                               // 56
    file.read((uint8_t *)&_prefs.sf, sizeof(_prefs.sf));                                   // 60
    file.read((uint8_t *)&_prefs.cr, sizeof(_prefs.cr));                                   // 61
    file.read((uint8_t *)&_prefs._client_repeat, sizeof(_prefs._client_repeat));             // 62
    file.read((uint8_t *)&_prefs.manual_add_contacts, sizeof(_prefs.manual_add_contacts)); // 63
    file.read((uint8_t *)&_prefs.bw, sizeof(_prefs.bw));                                   // 64
    file.read((uint8_t *)&_prefs.tx_power_dbm, sizeof(_prefs.tx_power_dbm));               // 68
    file.read((uint8_t *)&_prefs.telemetry_mode_base, sizeof(_prefs.telemetry_mode_base)); // 69
    file.read((uint8_t *)&_prefs.telemetry_mode_loc, sizeof(_prefs.telemetry_mode_loc));   // 70
    file.read((uint8_t *)&_prefs.telemetry_mode_env, sizeof(_prefs.telemetry_mode_env));   // 71
    file.read((uint8_t *)&_prefs.rx_delay_base, sizeof(_prefs.rx_delay_base));             // 72
    file.read((uint8_t *)&_prefs.advert_loc_policy, sizeof(_prefs.advert_loc_policy));     // 76
    file.read((uint8_t *)&_prefs.multi_acks, sizeof(_prefs.multi_acks));                   // 77
    file.read((uint8_t *)&_prefs.path_hash_mode, sizeof(_prefs.path_hash_mode));           // 78
    file.read(pad, 1);                                                                     // 79
    file.read((uint8_t *)&_prefs.ble_pin, sizeof(_prefs.ble_pin));                         // 80
    file.read((uint8_t *)&_prefs.buzzer_quiet, sizeof(_prefs.buzzer_quiet));               // 84
    file.read((uint8_t *)&_prefs.gps_enabled, sizeof(_prefs.gps_enabled));                 // 85
    file.read((uint8_t *)&_prefs.gps_interval, sizeof(_prefs.gps_interval));               // 86
    file.read((uint8_t *)&_prefs.autoadd_config, sizeof(_prefs.autoadd_config));           // 87
    file.read((uint8_t *)&_prefs.autoadd_max_hops, sizeof(_prefs.autoadd_max_hops));       // 88
    file.read((uint8_t *)&_prefs.rx_boosted_gain, sizeof(_prefs.rx_boosted_gain));         // 89
    file.read((uint8_t *)_prefs.default_scope_name, sizeof(_prefs.default_scope_name));    // 90
    file.read((uint8_t *)_prefs.default_scope_key, sizeof(_prefs.default_scope_key));     // 121

    // migrate old fields
    _prefs.setRepeatEn(_prefs._client_repeat != 0);

    file.close();
  }
}

int DataStore::readFile(const char* filename, uint8_t* buf, int maxlen) {
  if (!_fs->exists(filename)) return -1;
  File f = openRead(_fs, filename);
  if (!f) return -1;
  int n = f.read(buf, maxlen);
  f.close();
  return n;
}

bool DataStore::savePrefs(NodePrefs& _prefs) {
#if defined(NRF52_PLATFORM)
  bool success = saveAtomic(_fs, "/prefs.json", [](File& f, void* ctx) { return ((NodePrefs*) ctx)->saveSerial(f); }, &_prefs);
  if (success) keyvault::changed();
  return success;
#else
  File file = openWrite(_fs, "/prefs.json");
  if (file) {
    bool success = _prefs.saveSerial(file);
    file.close();
    if (success) keyvault::changed();
    return success;
  }
  return false;
#endif
}

void DataStore::loadContacts(DataStoreHost* host) {
#if defined(NRF52_PLATFORM)
  convertLegacyContacts();
  loadContactChunks(host);
#else
  loadContactsLegacy(host);
#endif
}

void DataStore::saveContacts(DataStoreHost* host, bool (*filter)(const ContactInfo& c)) {
#if defined(NRF52_PLATFORM)
  saveContactChunks(host, filter);
#else
  saveContactsLegacy(host, filter);
#endif
}

#if defined(NRF52_PLATFORM)
// ---- contacts as chunk files (helpers/ContactChunks.h) ----

static bool readExact(File& f, uint8_t* buf, uint32_t len) { return f.read(buf, len) == (int) len; }

// Contact saves and loads run only from the main loop, whose stack is small: their buffers live here.
static uint8_t chunk_rec[CONTACT_RECORD_SIZE];        // one record, being written or read
static uint8_t chunk_hash_rec[CONTACT_RECORD_SIZE];   // one record, being hashed
static ChunkHeader chunk_hdr;
static contactchunks::Hasher* chunk_hasher() { static contactchunks::Hasher h; return &h; }

// Writes chunk 'chunk' with 'count' records got from rec(i, buf), via a temp file and a rename.
static bool writeChunk(FILESYSTEM* fs, int chunk, const ChunkHeader& h, int count,
                       bool (*rec)(void* ctx, int i, uint8_t* buf), void* ctx) {
  char name[24], tmp[28];
  contactchunks::chunkName(name, sizeof(name), chunk);
  snprintf(tmp, sizeof(tmp), "%s.tmp", name);
  File f = openWrite(fs, tmp);
  if (!f) return false;
  static const uint8_t zero[CONTACT_RECORD_SIZE] = { 0 };
  uint8_t* r = chunk_rec;
  bool ok = f.write((const uint8_t*) &h, sizeof(h)) == sizeof(h);
  for (int i = 0; ok && i < SLOTS_PER_CHUNK; i++) {
    if (i < count) ok = rec(ctx, i, r) && f.write(r, CONTACT_RECORD_SIZE) == CONTACT_RECORD_SIZE;
    else ok = f.write(zero, sizeof(zero)) == sizeof(zero);
  }
  f.close();
  if (ok) ok = fs->rename(tmp, name);
  if (!ok) fs->remove(tmp);
  return ok;
}

static void headerFor(ChunkHeader& h, int chunk, int count, bool (*rec)(void* ctx, int i, uint8_t* buf), void* ctx) {
  memset(&h, 0, sizeof(h));
  h.magic = CHUNK_MAGIC;
  h.version = CHUNK_VERSION;
  h.chunk_index = (uint8_t) chunk;
  h.valid_count = (uint8_t) count;
  for (int i = 0; i < SLOTS_PER_CHUNK; i++) h.tombstones[i] = i < count ? 0 : 1;
  contactchunks::Hasher& hs = *chunk_hasher();
  hs.reset();
  hs.add((const uint8_t*) &h, sizeof(h));
  static const uint8_t zero[CONTACT_RECORD_SIZE] = { 0 };
  uint8_t* r = chunk_hash_rec;
  for (int i = 0; i < SLOTS_PER_CHUNK; i++) {
    if (i < count && rec(ctx, i, r)) hs.add(r, CONTACT_RECORD_SIZE);
    else hs.add(zero, sizeof(zero));
  }
  hs.finish(h.sha256);
}

// An old monolithic /contacts3 (left by lfs_migrate on QSPI flash, or by a clone copy) becomes chunks,
// from its end: each chunk is written, then the file is cut short by the records it took, so the two
// never need room for a whole second copy. A cut on the way leaves records in both places at worst;
// loading drops the duplicates (MyMesh::onContactLoaded).
struct LegacyRecs { File* f; uint32_t first; };
static bool legacyRec(void* ctx, int i, uint8_t* buf) {
  LegacyRecs* l = (LegacyRecs*) ctx;
  return l->f->seek((l->first + (uint32_t) i) * CONTACT_RECORD_SIZE) && readExact(*l->f, buf, CONTACT_RECORD_SIZE);
}

void DataStore::convertLegacyContacts() {
  FILESYSTEM* fs = _getContactsChannelsFS();
  while (fs->exists("/contacts3")) {
    File f = fs->open("/contacts3", FILE_O_WRITE);   // read and cut
    if (!f) return;
    uint32_t recs = f.size() / CONTACT_RECORD_SIZE;
    if (recs == 0) { f.close(); fs->remove("/contacts3"); return; }
    int chunk = (int) ((recs - 1) / SLOTS_PER_CHUNK);
    if (chunk >= MAX_CHUNKS) {   // more than 350 (never written so): drop the excess
      f.truncate(MAX_CHUNKS * SLOTS_PER_CHUNK * CONTACT_RECORD_SIZE);
      f.close();
      continue;
    }
    LegacyRecs l = { &f, (uint32_t) chunk * SLOTS_PER_CHUNK };
    int count = (int) (recs - l.first);
    ChunkHeader& h = chunk_hdr;
    headerFor(h, chunk, count, legacyRec, &l);
    bool ok = writeChunk(fs, chunk, h, count, legacyRec, &l);
    if (ok) ok = f.truncate(l.first * CONTACT_RECORD_SIZE);
    f.close();
    if (!ok) return;   // the rest stays in /contacts3 and is tried again next boot
    if (chunk == 0) fs->remove("/contacts3");
  }
}

void DataStore::removeContactChunks() {
  FILESYSTEM* fs = _getContactsChannelsFS();
  for (int k = 0; k < MAX_CHUNKS; k++) {
    char name[24];
    contactchunks::chunkName(name, sizeof(name), k);
    if (fs->exists(name)) fs->remove(name);
  }
  memset(_chunk_sig, 0, sizeof(_chunk_sig));
}

void DataStore::loadContactChunks(DataStoreHost* host) {
  FILESYSTEM* fs = _getContactsChannelsFS();
  memset(_chunk_sig, 0, sizeof(_chunk_sig));
  bool full = false;
  for (int k = 0; k < MAX_CHUNKS && !full; k++) {
    char name[24];
    contactchunks::chunkName(name, sizeof(name), k);
    if (!fs->exists(name)) continue;
    File f = openRead(fs, name);
    if (!f) continue;
    // pass 1: check the header and the hash, a record at a time
    ChunkHeader& h = chunk_hdr;
    bool ok = f.size() == CHUNK_FILE_SIZE && readExact(f, (uint8_t*) &h, sizeof(h));
    ok = ok && h.magic == CHUNK_MAGIC && h.version == CHUNK_VERSION && h.chunk_index == k;
    uint8_t want[32];
    if (ok) {
      int n = 0;
      for (int i = 0; i < SLOTS_PER_CHUNK; i++) if (h.tombstones[i] == 0) n++;
      ok = n == h.valid_count;
      memcpy(want, h.sha256, 32);
      memset(h.sha256, 0, 32);
    }
    uint8_t* r = chunk_rec;
    if (ok) {
      contactchunks::Hasher& hs = *chunk_hasher();
      hs.reset();
      hs.add((const uint8_t*) &h, sizeof(h));
      for (int i = 0; ok && i < SLOTS_PER_CHUNK; i++) {
        ok = readExact(f, r, CONTACT_RECORD_SIZE);
        hs.add(r, CONTACT_RECORD_SIZE);
      }
      uint8_t got[32];
      hs.finish(got);
      ok = ok && memcmp(want, got, 32) == 0;
    }
    // pass 2: the contacts
    if (ok) {
      memcpy(_chunk_sig[k], want, sizeof(_chunk_sig[k]));
      for (int i = 0; i < SLOTS_PER_CHUNK && !full; i++) {
        if (h.tombstones[i] != 0) continue;
        if (!f.seek((uint32_t) (i + 1) * CONTACT_RECORD_SIZE) || !readExact(f, r, CONTACT_RECORD_SIZE)) break;
        ContactInfo c = ContactInfo();
        contactchunks::fromRecord(r, c);
        if (!host->onContactLoaded(c)) full = true;
      }
    } else {
      MESH_DEBUG_PRINTLN("loadContacts: chunk %d doesn't check out, skipped", k);
    }
    f.close();
  }
}

// the save's contacts, as records: host index 'from' on, those 'filter' keeps
struct SaveRecs {
  DataStoreHost* host;
  bool (*filter)(const ContactInfo& c);
  uint32_t from;   // host index of the chunk's first contact
  int cached = -1;
  uint32_t cached_idx = 0;
};
static bool saveRec(void* ctx, int i, uint8_t* buf) {
  SaveRecs* s = (SaveRecs*) ctx;
  // walk forward from the chunk's start (or from the last record found, when i follows it)
  uint32_t idx = s->from;
  int seen = 0;
  if (s->cached >= 0 && s->cached <= i) { idx = s->cached_idx; seen = s->cached; }
  ContactInfo c;
  while (s->host->getContactForSave(idx, c)) {
    if (!s->filter || s->filter(c)) {
      if (seen == i) {
        contactchunks::toRecord(c, buf);
        s->cached = i;
        s->cached_idx = idx;
        return true;
      }
      seen++;
    }
    idx++;
  }
  return false;
}

// Whether a contact of the new chunk k+1 is in chunk k on disk now: it moved toward the back (a contact
// before it became saveable), so chunk k+1 must be written before chunk k, or a cut between the two
// writes would leave it in neither.
static bool movedBack(FILESYSTEM* fs, int k, const SaveRecs& next, int next_count) {
  char name[24];
  contactchunks::chunkName(name, sizeof(name), k);
  File f = fs->open(name, FILE_O_READ);
  if (!f) return false;
  static uint8_t old_keys[SLOTS_PER_CHUNK][8];
  int n = 0;
  ChunkHeader& h = chunk_hdr;
  if (f.size() == CHUNK_FILE_SIZE && readExact(f, (uint8_t*) &h, sizeof(h))) {
    for (int i = 0; i < SLOTS_PER_CHUNK; i++) {
      if (!readExact(f, chunk_rec, CONTACT_RECORD_SIZE)) break;
      if (h.tombstones[i] == 0) memcpy(old_keys[n++], chunk_rec, 8);   // the public key's first 8 bytes
    }
  }
  f.close();
  SaveRecs s = next;
  s.cached = -1;
  for (int i = 0; i < next_count; i++) {
    if (!saveRec(&s, i, chunk_rec)) break;
    for (int o = 0; o < n; o++) if (memcmp(old_keys[o], chunk_rec, 8) == 0) return true;
  }
  return false;
}

void DataStore::saveContactChunks(DataStoreHost* host, bool (*filter)(const ContactInfo& c)) {
  FILESYSTEM* fs = _getContactsChannelsFS();
  // the new layout: where each chunk's contacts start in the host's list, and how many
  static SaveRecs chunk[MAX_CHUNKS];
  static int count[MAX_CHUNKS];
  int chunks = 0;
  uint32_t idx = 0;
  while (chunks < MAX_CHUNKS) {
    int n = 0;
    uint32_t next = idx;
    ContactInfo c;
    while (n < SLOTS_PER_CHUNK && host->getContactForSave(next, c)) {
      if (!filter || filter(c)) n++;
      next++;
    }
    while (host->getContactForSave(next, c) && filter && !filter(c)) next++;   // what the filter left out
    if (n == 0) break;
    chunk[chunks].host = host;
    chunk[chunks].filter = filter;
    chunk[chunks].from = idx;
    count[chunks++] = n;
    idx = next;
  }
  // which chunks changed
  static bool changed[MAX_CHUNKS];
  for (int k = 0; k < chunks; k++) {
    chunk[k].cached = -1;
    headerFor(chunk_hdr, k, count[k], saveRec, &chunk[k]);
    char name[24];
    contactchunks::chunkName(name, sizeof(name), k);
    changed[k] = memcmp(_chunk_sig[k], chunk_hdr.sha256, sizeof(_chunk_sig[k])) != 0 || !fs->exists(name);
  }
  // the order: first to last, except that a run of chunks whose contacts moved toward the back goes last
  // to first (see movedBack), so a cut anywhere leaves every contact in at least one chunk
  int k = 0;
  while (k < chunks) {
    int m = k;
    while (m + 1 < chunks && changed[m] && changed[m + 1] && movedBack(fs, m, chunk[m + 1], count[m + 1])) m++;
    for (int j = m; j >= k; j--) {
      if (!changed[j]) continue;
      chunk[j].cached = -1;
      headerFor(chunk_hdr, j, count[j], saveRec, &chunk[j]);   // again: one header at a time, for the stack
      chunk[j].cached = -1;
      if (writeChunk(fs, j, chunk_hdr, count[j], saveRec, &chunk[j])) memcpy(_chunk_sig[j], chunk_hdr.sha256, sizeof(_chunk_sig[j]));
      else memset(_chunk_sig[j], 0, sizeof(_chunk_sig[j]));
    }
    k = m + 1;
  }
  for (k = chunks; k < MAX_CHUNKS; k++) {   // the list got shorter: these contacts are in earlier chunks now
    char name[24];
    contactchunks::chunkName(name, sizeof(name), k);
    if (fs->exists(name)) fs->remove(name);
    memset(_chunk_sig[k], 0, sizeof(_chunk_sig[k]));
  }
}
#endif

#if !defined(NRF52_PLATFORM)
void DataStore::removeContactChunks() {}
#endif

void DataStore::loadContactsLegacy(DataStoreHost* host) {
File file = openRead(_getContactsChannelsFS(), "/contacts3");
    if (file) {
      bool full = false;
      while (!full) {
        ContactInfo c;
        uint8_t pub_key[32];
        uint8_t unused;

        bool success = (file.read(pub_key, 32) == 32);
        success = success && (file.read((uint8_t *)&c.name, 32) == 32);
        success = success && (file.read(&c.type, 1) == 1);
        success = success && (file.read(&c.flags, 1) == 1);
        success = success && (file.read(&unused, 1) == 1);
        success = success && (file.read((uint8_t *)&c.sync_since, 4) == 4); // was 'reserved'
        success = success && (file.read((uint8_t *)&c.out_path_len, 1) == 1);
        success = success && (file.read((uint8_t *)&c.last_advert_timestamp, 4) == 4);
        success = success && (file.read(c.out_path, 64) == 64);
        success = success && (file.read((uint8_t *)&c.lastmod, 4) == 4);
        success = success && (file.read((uint8_t *)&c.gps_lat, 4) == 4);
        success = success && (file.read((uint8_t *)&c.gps_lon, 4) == 4);

        if (!success) break; // EOF

        c.id = mesh::Identity(pub_key);
        if (!host->onContactLoaded(c)) full = true;
      }
      file.close();
    }
}

void DataStore::saveContactsLegacy(DataStoreHost* host, bool (*filter)(const ContactInfo& c)) {
  File file = openWrite(_getContactsChannelsFS(), "/contacts3");
  if (file) {
    uint32_t idx = 0;
    ContactInfo c;
    uint8_t unused = 0;

    while (host->getContactForSave(idx, c)) {
      if (filter && !filter(c)) {
        idx++;  // advance to next contact
        continue;
      }
      bool success = (file.write(c.id.pub_key, 32) == 32);
      success = success && (file.write((uint8_t *)&c.name, 32) == 32);
      success = success && (file.write(&c.type, 1) == 1);
      success = success && (file.write(&c.flags, 1) == 1);
      success = success && (file.write(&unused, 1) == 1);
      success = success && (file.write((uint8_t *)&c.sync_since, 4) == 4);
      success = success && (file.write((uint8_t *)&c.out_path_len, 1) == 1);
      success = success && (file.write((uint8_t *)&c.last_advert_timestamp, 4) == 4);
      success = success && (file.write(c.out_path, 64) == 64);
      success = success && (file.write((uint8_t *)&c.lastmod, 4) == 4);
      success = success && (file.write((uint8_t *)&c.gps_lat, 4) == 4);
      success = success && (file.write((uint8_t *)&c.gps_lon, 4) == 4);

      if (!success) break; // write failed

      idx++;  // advance to next contact
    }
    file.close();
  }
}

void DataStore::loadChannels(DataStoreHost* host) {
    File file = openRead(_getContactsChannelsFS(), "/channels2");
    if (file) {
      bool full = false;
      uint8_t channel_idx = 0;
      while (!full) {
        ChannelDetails ch;
        uint8_t unused[4];

        bool success = (file.read(unused, 4) == 4);
        success = success && (file.read((uint8_t *)ch.name, 32) == 32);
        success = success && (file.read((uint8_t *)ch.channel.secret, 32) == 32);

        if (!success) break; // EOF

        if (host->onChannelLoaded(channel_idx, ch)) {
          channel_idx++;
        } else {
          full = true;
        }
      }
      file.close();
    }
}

static bool writeChannels(File& file, void* ctx) {
  DataStoreHost* host = (DataStoreHost*) ctx;
  uint8_t channel_idx = 0;
  ChannelDetails ch;
  uint8_t unused[4];
  memset(unused, 0, 4);

  while (host->getChannelForSave(channel_idx, ch)) {
    bool success = (file.write(unused, 4) == 4);
    success = success && (file.write((uint8_t *)ch.name, 32) == 32);
    success = success && (file.write((uint8_t *)ch.channel.secret, 32) == 32);

    if (!success) return false; // write failed
    channel_idx++;
  }
  return true;
}

void DataStore::saveChannels(DataStoreHost* host) {
#if defined(NRF52_PLATFORM)
  if (saveAtomic(_getContactsChannelsFS(), "/channels2", writeChannels, host)) keyvault::changed();
#else
  File file = openWrite(_getContactsChannelsFS(), "/channels2");
  if (file) {
    writeChannels(file, host);
    file.close();
    keyvault::changed();
  }
#endif
}

// Encryption policies are written alternately to two files, so a failed or interrupted write
// always leaves the previous version intact. Each file:
//   "MCPT" | version(1) | seq(4, LE) | count(2, LE) | count * (id(8) | policy(1)) | SHA256(all before)[0..7]
// The newest valid file (highest seq) wins. The caller compares seq with the one it last saved,
// so a lost or rolled-back file can be detected instead of silently relaxing policies.
static const char* CRYPTO_POL_FILES[2] = { "/crypto_pa", "/crypto_pb" };
static const uint8_t CRYPTO_POL_MAGIC[4] = { 'M', 'C', 'P', 'T' };
#define CRYPTO_POL_VERSION  1

bool DataStore::readCryptoPolicyFile(const char* filename, CryptoPolicyTable* table, uint32_t& seq) {
  File file = openRead(_getContactsChannelsFS(), filename);
  if (!file) return false;

  SHA256 sha;
  uint8_t hdr[11];
  bool ok = file.read(hdr, sizeof(hdr)) == sizeof(hdr)
         && memcmp(hdr, CRYPTO_POL_MAGIC, 4) == 0 && hdr[4] == CRYPTO_POL_VERSION;
  uint16_t count = 0;
  if (ok) {
    sha.update(hdr, sizeof(hdr));
    memcpy(&seq, &hdr[5], 4);
    count = hdr[9] | (hdr[10] << 8);
    ok = count <= MAX_CRYPTO_POLICIES;
  }
  if (ok && table) table->clear();
  for (int i = 0; ok && i < count; i++) {
    uint8_t rec[9];
    ok = file.read(rec, sizeof(rec)) == sizeof(rec);
    if (ok) {
      sha.update(rec, sizeof(rec));
      if (table) ok = table->setById(rec, rec[8]);
    }
  }
  if (ok) {
    uint8_t expect[8], got[8];
    sha.finalize(expect, sizeof(expect));
    ok = file.read(got, sizeof(got)) == sizeof(got) && memcmp(expect, got, sizeof(got)) == 0;
  }
  file.close();
  if (!ok && table) table->clear();
  return ok;
}

bool DataStore::checkCryptoPolicyFile(const char* filename, uint32_t& seq) {
  return readCryptoPolicyFile(filename, NULL, seq);
}

// returns false (and an empty table, seq 0) if no valid policy file exists
bool DataStore::loadCryptoPolicies(CryptoPolicyTable& table, uint32_t& seq) {
  table.clear();
  seq = 0;
  int best = -1;
  uint32_t best_seq = 0;
  for (int i = 0; i < 2; i++) {
    uint32_t s;
    if (checkCryptoPolicyFile(CRYPTO_POL_FILES[i], s) && (best < 0 || s > best_seq)) {
      best = i;
      best_seq = s;
    }
  }
  if (best >= 0 && readCryptoPolicyFile(CRYPTO_POL_FILES[best], &table, seq)) return true;

  // early experimental builds wrote a bare list of records to /crypto_pol
  File file = openRead(_getContactsChannelsFS(), "/crypto_pol");
  if (file) {
    uint8_t rec[9];
    while (file.read(rec, sizeof(rec)) == sizeof(rec)) {
      if (!table.setById(rec, rec[8])) break;
    }
    file.close();
    return table.count() > 0;
  }
  return false;
}

bool DataStore::saveCryptoPolicies(const CryptoPolicyTable& table, uint32_t seq) {
  const char* filename = CRYPTO_POL_FILES[seq & 1];   // alternate, never overwriting the newest good copy
  File file = openWrite(_getContactsChannelsFS(), filename);
  if (!file) return false;

  SHA256 sha;
  uint8_t hdr[11];
  memcpy(hdr, CRYPTO_POL_MAGIC, 4);
  hdr[4] = CRYPTO_POL_VERSION;
  memcpy(&hdr[5], &seq, 4);
  uint16_t count = table.count();
  hdr[9] = count & 0xFF;
  hdr[10] = count >> 8;
  bool ok = file.write(hdr, sizeof(hdr)) == sizeof(hdr);
  sha.update(hdr, sizeof(hdr));
  for (int i = 0; ok && i < count; i++) {
    const CryptoPolicyTable::Entry& e = table.entry(i);
    uint8_t rec[9];
    memcpy(rec, e.id, 8);
    rec[8] = e.policy;
    ok = file.write(rec, sizeof(rec)) == sizeof(rec);
    sha.update(rec, sizeof(rec));
  }
  uint8_t check[8];
  sha.finalize(check, sizeof(check));
  ok = ok && file.write(check, sizeof(check)) == sizeof(check);
  file.close();

  // read it back: only report success if the file on flash is valid and current
  uint32_t got_seq;
  ok = ok && checkCryptoPolicyFile(filename, got_seq) && got_seq == seq;
  if (ok) removeFile(_getContactsChannelsFS(), "/crypto_pol");   // drop the old format
  return ok;
}

#if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)

#define MAX_ADVERT_PKT_LEN   (2 + 32 + PUB_KEY_SIZE + 4 + SIGNATURE_SIZE + MAX_ADVERT_DATA_SIZE)

struct BlobRec {
  uint32_t timestamp;
  uint8_t  key[7];
  uint8_t  len;
  uint8_t  data[MAX_ADVERT_PKT_LEN];
};

void DataStore::checkAdvBlobFile() {
  if (!_getContactsChannelsFS()->exists("/adv_blobs")) {
    File file = openWrite(_getContactsChannelsFS(), "/adv_blobs");
    if (file) {
      BlobRec zeroes;
      memset(&zeroes, 0, sizeof(zeroes));
      for (int i = 0; i < MAX_BLOBRECS; i++) {     // pre-allocate to fixed size
        file.write((uint8_t *) &zeroes, sizeof(zeroes));
      }
      file.close();
    }
  }
}

void DataStore::migrateToSecondaryFS() {
  // migrate old adv_blobs, contacts3 and channels2 files to secondary FS if they don't already exist
  if (!_fsExtra->exists("/adv_blobs")) {
    if (_fs->exists("/adv_blobs")) {
    File oldAdvBlobs = openRead(_fs, "/adv_blobs");
    File newAdvBlobs = openWrite(_fsExtra, "/adv_blobs");

    if (oldAdvBlobs && newAdvBlobs) {
      BlobRec rec;
      size_t count = 0;

      // Copy 20 BlobRecs from old to new
      while (count < 20 && oldAdvBlobs.read((uint8_t *)&rec, sizeof(rec)) == sizeof(rec)) {
        newAdvBlobs.seek(count * sizeof(BlobRec));
        newAdvBlobs.write((uint8_t *)&rec, sizeof(rec));
        count++;
      }
    }
    if (oldAdvBlobs) oldAdvBlobs.close();
    if (newAdvBlobs) newAdvBlobs.close();
    _fs->remove("/adv_blobs");
    }
  }
  // contacts: on nRF52 ExtraFS holds them as chunk files (/contacts3_NN), so "no /contacts3 there" alone
  // would copy an old InternalFS list over them. If ExtraFS has contacts, InternalFS's are an old copy
  // (this migration never removed it when ExtraFS already had some): removed, with any chunk files
  // the littlefs 2 switch once wrote there.
  bool extra_has_contacts = _fsExtra->exists("/contacts3");
#if defined(NRF52_PLATFORM)
  {
    char name[20];
    contactchunks::chunkName(name, sizeof(name), 0);
    if (_fsExtra->exists(name)) extra_has_contacts = true;
    if (_fs != _fsExtra) {
      for (int k = 0; k < MAX_CHUNKS; k++) {
        contactchunks::chunkName(name, sizeof(name), k);
        if (_fs->exists(name)) _fs->remove(name);
      }
    }
  }
#endif
  if (extra_has_contacts && _fs != _fsExtra && _fs->exists("/contacts3")) _fs->remove("/contacts3");
  if (!extra_has_contacts) {
    if (_fs->exists("/contacts3")) {
      File oldFile = openRead(_fs, "/contacts3");
      File newFile = openWrite(_fsExtra, "/contacts3");

      if (oldFile && newFile) {
        uint8_t buf[64];
        int n;
        while ((n = oldFile.read(buf, sizeof(buf))) > 0) {
          newFile.write(buf, n);
        }
      }
      if (oldFile) oldFile.close();
      if (newFile) newFile.close();
      _fs->remove("/contacts3");
    }
  }
  if (!_fsExtra->exists("/channels2")) {
    if (_fs->exists("/channels2")) {
      File oldFile = openRead(_fs, "/channels2");
      File newFile = openWrite(_fsExtra, "/channels2");

      if (oldFile && newFile) {
        uint8_t buf[64];
        int n;
        while ((n = oldFile.read(buf, sizeof(buf))) > 0) {
          newFile.write(buf, n);
        }
      }
      if (oldFile) oldFile.close();
      if (newFile) newFile.close();
      _fs->remove("/channels2");
    }
  }
  // cleanup nodes which have been testing the extra fs, copy _main.id and new_prefs back to primary
  if (_fsExtra->exists("/_main.id")) {
      if (_fs->exists("/_main.id")) {_fs->remove("/_main.id");}
      File oldFile = openRead(_fsExtra, "/_main.id");
      File newFile = openWrite(_fs, "/_main.id");

      if (oldFile && newFile) {
        uint8_t buf[64];
        int n;
        while ((n = oldFile.read(buf, sizeof(buf))) > 0) {
          newFile.write(buf, n);
        }
      }
      if (oldFile) oldFile.close();
      if (newFile) newFile.close();
      _fsExtra->remove("/_main.id");
  }
  if (_fsExtra->exists("/new_prefs")) {
    if (_fs->exists("/new_prefs")) {_fs->remove("/new_prefs");}
      File oldFile = openRead(_fsExtra, "/new_prefs");
      File newFile = openWrite(_fs, "/new_prefs");

      if (oldFile && newFile) {
        uint8_t buf[64];
        int n;
        while ((n = oldFile.read(buf, sizeof(buf))) > 0) {
          newFile.write(buf, n);
        }
      }
      if (oldFile) oldFile.close();
      if (newFile) newFile.close();
      _fsExtra->remove("/new_prefs");
  }
  // remove files from where they should not be anymore
  if (_fs->exists("/adv_blobs")) {
    _fs->remove("/adv_blobs");
  }
  if (_fs->exists("/contacts3")) {
    _fs->remove("/contacts3");
  }
  if (_fs->exists("/channels2")) {
    _fs->remove("/channels2");
  }
  if (_fsExtra->exists("/_main.id")) {
    _fsExtra->remove("/_main.id");
  }
  if (_fsExtra->exists("/new_prefs")) {
    _fsExtra->remove("/new_prefs");
  }
}

uint8_t DataStore::getBlobByKey(const uint8_t key[], int key_len, uint8_t dest_buf[]) {
  File file = openRead(_getContactsChannelsFS(), "/adv_blobs");
  uint8_t len = 0;  // 0 = not found
  if (file) {
    BlobRec tmp;
    while (file.read((uint8_t *) &tmp, sizeof(tmp)) == sizeof(tmp)) {
      if (memcmp(key, tmp.key, sizeof(tmp.key)) == 0) {  // only match by 7 byte prefix
        len = tmp.len;
        memcpy(dest_buf, tmp.data, len);
        break;
      }
    }
    file.close();
  }
  return len;
}

uint32_t DataStore::getBlobSavedAt(const uint8_t key[], int key_len) {
  File file = openRead(_getContactsChannelsFS(), "/adv_blobs");
  uint32_t saved_at = 0;  // 0 = not found
  if (file) {
    BlobRec tmp;
    while (file.read((uint8_t *) &tmp, sizeof(tmp)) == sizeof(tmp)) {
      if (memcmp(key, tmp.key, sizeof(tmp.key)) == 0 && tmp.len > 0) {  // same 7 byte prefix match as getBlobByKey
        saved_at = tmp.timestamp;
        break;
      }
    }
    file.close();
  }
  return saved_at;
}

bool DataStore::putBlobByKey(const uint8_t key[], int key_len, const uint8_t src_buf[], uint8_t len) {
  if (len < PUB_KEY_SIZE+4+SIGNATURE_SIZE || len > MAX_ADVERT_PKT_LEN) return false;
  checkAdvBlobFile();
  File file = _getContactsChannelsFS()->open("/adv_blobs", FILE_O_WRITE);
  if (file) {
    uint32_t pos = 0, found_pos = 0;
    uint32_t min_timestamp = 0xFFFFFFFF;

    // search for matching key OR evict by oldest timestamp
    BlobRec tmp;
    file.seek(0);
    while (file.read((uint8_t *) &tmp, sizeof(tmp)) == sizeof(tmp)) {
      if (memcmp(key, tmp.key, sizeof(tmp.key)) == 0) {  // only match by 7 byte prefix
        found_pos = pos;
        break;
      }
      if (tmp.timestamp < min_timestamp) {
        min_timestamp = tmp.timestamp;
        found_pos = pos;
      }

      pos += sizeof(tmp);
    }

    memcpy(tmp.key, key, sizeof(tmp.key));  // just record 7 byte prefix of key
    memcpy(tmp.data, src_buf, len);
    tmp.len = len;
    tmp.timestamp = _clock->getCurrentTime();

    file.seek(found_pos);
    file.write((uint8_t *) &tmp, sizeof(tmp));

    file.close();
    return true;
  }
  return false; // error
}
bool DataStore::deleteBlobByKey(const uint8_t key[], int key_len) {
  return true; // this is just a stub on NRF52/STM32 platforms
}
#else
inline void makeBlobPath(const uint8_t key[], int key_len, char* path, size_t path_size) {
  char fname[18];
  if (key_len > 8) key_len = 8; // just use first 8 bytes (prefix)
  mesh::Utils::toHex(fname, key, key_len);
  sprintf(path, "/bl/%s", fname);
}

uint8_t DataStore::getBlobByKey(const uint8_t key[], int key_len, uint8_t dest_buf[]) {
  char path[64];
  makeBlobPath(key, key_len, path, sizeof(path));

  if (_fs->exists(path)) {
    File f = openRead(_fs, path);
    if (f) {
      int len = f.read(dest_buf, 255); // currently MAX 255 byte blob len supported!!
      f.close();
      return len;
    }
  }
  return 0; // not found
}

bool DataStore::putBlobByKey(const uint8_t key[], int key_len, const uint8_t src_buf[], uint8_t len) {
  char path[64];
  makeBlobPath(key, key_len, path, sizeof(path));

  File f = openWrite(_fs, path);
  if (f) {
    int n = f.write(src_buf, len);
    f.close();
    if (n == len) return true; // success!

    _fs->remove(path); // blob was only partially written!
  }
  return false; // error
}

uint32_t DataStore::getBlobSavedAt(const uint8_t key[], int key_len) {
  return 0;   // one file per key here, with no save time: every advert is saved, as before
}

bool DataStore::deleteBlobByKey(const uint8_t key[], int key_len) {
  char path[64];
  makeBlobPath(key, key_len, path, sizeof(path));

  _fs->remove(path);
  
  return true; // return true even if file did not exist
}
#endif
