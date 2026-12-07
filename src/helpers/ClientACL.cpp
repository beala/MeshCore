#include "ClientACL.h"
#include "SafeSave.h"

static File openWrite(FILESYSTEM* _fs, const char* filename) {
  #if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
    _fs->remove(filename);
    return _fs->open(filename, FILE_O_WRITE);
  #elif defined(RP2040_PLATFORM)
    return _fs->open(filename, "w");
  #else
    return _fs->open(filename, "w", true);
  #endif
}

static File openRead(FILESYSTEM* _fs, const char* filename) {
  #if defined(RP2040_PLATFORM)
    return _fs->open(filename, "r");
  #else
    return _fs->open(filename);
  #endif
}

// The newest timestamp accepted from each admin: 8 bytes of public key, then the timestamp.
// Written to STAMPS_NEW and renamed, so a power cut leaves one whole file or the other.
#define STAMPS_FILE  "/s_stamps"
#define STAMPS_NEW   "/s_stamps.new"
#define STAMP_KEY_LEN  8

void ClientACL::loadStamps() {
  const char* name = _fs->exists(STAMPS_FILE) ? STAMPS_FILE : STAMPS_NEW;   // only the new one: cut off before the rename
  if (!_fs->exists(name)) return;
  File file = openRead(_fs, name);
  if (!file) return;
  uint8_t key[STAMP_KEY_LEN];
  uint32_t stamp;
  while (file.read(key, sizeof(key)) == sizeof(key) && file.read((uint8_t *) &stamp, 4) == 4) {
    ClientInfo* c = getClient(key, sizeof(key));
    if (c && stamp > c->saved_stamp) {
      c->saved_stamp = stamp;
      c->last_timestamp = stamp;       // a login or text command has to be newer than this
      c->last_req_timestamp = stamp;   // and so does a request
    }
  }
  file.close();
}

bool ClientACL::saveStamps() {
  File file = openWrite(_fs, STAMPS_NEW);
  if (!file) return false;
  bool success = true;
  for (int i = 0; i < num_clients && success; i++) {
    auto c = &clients[i];
    if (c->saved_stamp == 0 || !c->isAdmin()) continue;
    success = (file.write(c->id.pub_key, STAMP_KEY_LEN) == STAMP_KEY_LEN);
    success = success && (file.write((uint8_t *) &c->saved_stamp, 4) == 4);
  }
  file.close();
  if (!success) return false;   // the old file stays
#if !defined(NRF52_PLATFORM)
  if (_fs->exists(STAMPS_FILE)) _fs->remove(STAMPS_FILE);   // littlefs 2 (nRF52) replaces it in the rename
#endif
  return _fs->rename(STAMPS_NEW, STAMPS_FILE);
}

void ClientACL::noteStamp(ClientInfo* c) {
  if (_fs == NULL || c == NULL || !c->isAdmin() || c->last_timestamp <= c->saved_stamp) return;
  c->saved_stamp = c->last_timestamp;
  saveStamps();   // if it fails the command still runs, as it did before stamps were kept
}

void ClientACL::load(FILESYSTEM* fs, const mesh::LocalIdentity& self_id) {
  _fs = fs;
  num_clients = 0;
  if (_fs->exists("/s_contacts")) {
  #if defined(RP2040_PLATFORM)
    File file = _fs->open("/s_contacts", "r");
  #else
    File file = _fs->open("/s_contacts");
  #endif
    if (file) {
      bool full = false;
      while (!full) {
        ClientInfo c;
        uint8_t pub_key[32];
        uint8_t unused[2];

        memset((void*) &c, 0, sizeof(c));

        bool success = (file.read(pub_key, 32) == 32);
        success = success && (file.read((uint8_t *) &c.permissions, 1) == 1);
        success = success && (file.read((uint8_t *) &c.extra.room.sync_since, 4) == 4);
        success = success && (file.read(unused, 2) == 2);
        success = success && (file.read((uint8_t *)&c.out_path_len, 1) == 1);
        success = success && (file.read(c.out_path, 64) == 64);
        success = success && (file.read(c.shared_secret, PUB_KEY_SIZE) == PUB_KEY_SIZE); // will be recalculated below

        if (!success) break; // EOF

        c.id = mesh::Identity(pub_key);
        self_id.calcSharedSecret(c.shared_secret, pub_key);  // recalculate shared secrets in case our private key changed
        if (num_clients < MAX_CLIENTS) {
          clients[num_clients++] = c;
        } else {
          full = true;
        }
      }
      file.close();
    }
  }
  loadStamps();
}

void ClientACL::save(FILESYSTEM* fs, bool (*filter)(ClientInfo*)) {
  _fs = fs;
  char tmp[SAFESAVE_TMP_LEN];
  File file = safesave::open(_fs, "/s_contacts", tmp);
  if (file) {
    bool all = true;
    uint8_t unused[2];
    memset(unused, 0, sizeof(unused));

    for (int i = 0; i < num_clients; i++) {
      auto c = &clients[i];
      if (c->permissions == 0 || (filter && !filter(c))) continue;    // skip deleted entries, or by filter function

      bool success = (file.write(c->id.pub_key, 32) == 32);
      success = success && (file.write((uint8_t *) &c->permissions, 1) == 1);
      success = success && (file.write((uint8_t *) &c->extra.room.sync_since, 4) == 4);
      success = success && (file.write(unused, 2) == 2);
      success = success && (file.write((uint8_t *)&c->out_path_len, 1) == 1);
      success = success && (file.write(c->out_path, 64) == 64);
      success = success && (file.write(c->shared_secret, PUB_KEY_SIZE) == PUB_KEY_SIZE);

      if (!success) { all = false; break; } // write failed
    }
    safesave::close(_fs, file, "/s_contacts", tmp, all);   // on failure the old list stays
  }
}

bool ClientACL::clear() {
  if (!_fs) return false; // no filesystem, nothing to clear
  if (_fs->exists("/s_contacts")) {
    _fs->remove("/s_contacts");
  }
  if (_fs->exists(STAMPS_FILE)) _fs->remove(STAMPS_FILE);
  if (_fs->exists(STAMPS_NEW)) _fs->remove(STAMPS_NEW);
  memset((void*) clients, 0, sizeof(clients));
  num_clients = 0;
  return true;
}

ClientInfo* ClientACL::getClient(const uint8_t* pubkey, int key_len) {
  for (int i = 0; i < num_clients; i++) {
    if (memcmp(pubkey, clients[i].id.pub_key, key_len) == 0) return &clients[i];  // already known
  }
  return NULL;  // not found
}

ClientInfo* ClientACL::putClient(const mesh::Identity& id, uint8_t init_perms) {
  uint32_t min_time = 0xFFFFFFFF;
  ClientInfo* oldest = NULL;
  for (int i = 0; i < num_clients; i++) {
    if (id.matches(clients[i].id)) return &clients[i];  // already known
    if (!clients[i].isAdmin() && clients[i].last_activity < min_time) {
      oldest = &clients[i];
      min_time = oldest->last_activity;
    }
  }

  ClientInfo* c;
  if (num_clients < MAX_CLIENTS) {
    c = &clients[num_clients++];
  } else {
    if (oldest == NULL) return NULL; // every entry is an admin, so don't evict
    c = oldest;  // evict least active contact
  }
  memset((void*) c, 0, sizeof(*c));
  c->permissions = init_perms;
  c->id = id;
  c->out_path_len = OUT_PATH_UNKNOWN;
  return c;
}

bool ClientACL::applyPermissions(const mesh::LocalIdentity& self_id, const uint8_t* pubkey, int key_len, uint8_t perms) {
  ClientInfo* c;
  if ((perms & PERM_ACL_ROLE_MASK) == PERM_ACL_GUEST) {  // guest role is not persisted in contacts
    c = getClient(pubkey, key_len);
    if (c == NULL) return false;   // partial pubkey not found

    num_clients--;   // delete from contacts[]
    int i = c - clients;
    while (i < num_clients) {
      clients[i] = clients[i + 1];
      i++;
    }
  } else {
    if (key_len < PUB_KEY_SIZE) return false;   // need complete pubkey when adding/modifying

    mesh::Identity id(pubkey);
    c = putClient(id, 0);
    if (c == NULL) return false; // couldn't put client

    c->permissions = perms;  // update their permissions
    self_id.calcSharedSecret(c->shared_secret, pubkey);
  }
  // a removed or demoted admin's stamp goes from the file too (it would come back at the next boot)
  if (_fs && _fs->exists(STAMPS_FILE)) saveStamps();
  return true;
}
