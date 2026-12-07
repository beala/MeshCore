#include "IdentityStore.h"
#include "KeyVaultStore.h"

bool IdentityStore::load(const char *name, mesh::LocalIdentity& id) {
  bool loaded = false;
  char filename[40];
  snprintf(filename, sizeof(filename), "%s/%s.id", _dir, name);
  if (_fs->exists(filename)) {
#if defined(RP2040_PLATFORM)
    File file = _fs->open(filename, "r");
#else
    File file = _fs->open(filename);
#endif
    if (file) {
      loaded = id.readFrom(file);
      file.close();
    }
  }
  return loaded;
}

bool IdentityStore::load(const char *name, mesh::LocalIdentity& id, char display_name[], int max_name_sz) {
  bool loaded = false;
  char filename[40];
  snprintf(filename, sizeof(filename), "%s/%s.id", _dir, name);
  if (_fs->exists(filename)) {
#if defined(RP2040_PLATFORM)
    File file = _fs->open(filename, "r");
#else
    File file = _fs->open(filename);
#endif
    if (file) {
      loaded = id.readFrom(file);

      int n = max_name_sz;   // up to 32 bytes
      if (n > 32) n = 32;
      file.read((uint8_t *) display_name, n);
      display_name[n - 1] = 0;  // ensure null terminator

      file.close();
    }
  }
  return loaded;
}

bool IdentityStore::save(const char *name, const mesh::LocalIdentity& id) {
  char filename[40];
  snprintf(filename, sizeof(filename), "%s/%s.id", _dir, name);

#if defined(NRF52_PLATFORM)
  // write <name>.id.tmp, then rename it over: a cut can't leave the key file half written
  char tmpname[48];
  snprintf(tmpname, sizeof(tmpname), "%s.tmp", filename);
  _fs->remove(tmpname);
  File file = _fs->open(tmpname, FILE_O_WRITE);
#elif defined(STM32_PLATFORM)
  _fs->remove(filename);
  File file = _fs->open(filename, FILE_O_WRITE);
#elif defined(RP2040_PLATFORM)
  File file = _fs->open(filename, "w");
#else
  File file = _fs->open(filename, "w", true);
#endif
  if (file) {
    bool success = id.writeTo(file);
    file.close();
#if defined(NRF52_PLATFORM)
    success = success && _fs->rename(tmpname, filename);
    if (!success) _fs->remove(tmpname);
#endif
    MESH_DEBUG_PRINTLN("IdentityStore::save() write - %s", success ? "OK" : "Err");
    if (success) keyvault::changedNow();   // a new key goes into the vault at once
    return success;
  }
  MESH_DEBUG_PRINTLN("IdentityStore::save() failed");
  return false;
}

bool IdentityStore::save(const char *name, const mesh::LocalIdentity& id, const char display_name[]) {
  char filename[40];
  snprintf(filename, sizeof(filename), "%s/%s.id", _dir, name);

#if defined(NRF52_PLATFORM)
  // write <name>.id.tmp, then rename it over: a cut can't leave the key file half written
  char tmpname[48];
  snprintf(tmpname, sizeof(tmpname), "%s.tmp", filename);
  _fs->remove(tmpname);
  File file = _fs->open(tmpname, FILE_O_WRITE);
#elif defined(STM32_PLATFORM)
  _fs->remove(filename);
  File file = _fs->open(filename, FILE_O_WRITE);
#elif defined(RP2040_PLATFORM)
  File file = _fs->open(filename, "w");
#else
  File file = _fs->open(filename, "w", true);
#endif
  if (file) {
    bool ok = id.writeTo(file);

    uint8_t tmp[32];
    memset(tmp, 0, sizeof(tmp));
    int n = strlen(display_name);
    if (n > (int) sizeof(tmp)-1) n = sizeof(tmp)-1;
    memcpy(tmp, display_name, n);
    ok = file.write(tmp, sizeof(tmp)) == sizeof(tmp) && ok;

    file.close();
#if defined(NRF52_PLATFORM)
    ok = ok && _fs->rename(tmpname, filename);
    if (!ok) { _fs->remove(tmpname); return false; }
#else
    (void) ok;   // as before: no way back from a half-written file here
#endif
    keyvault::changedNow();
    return true;
  }
  return false;
}
