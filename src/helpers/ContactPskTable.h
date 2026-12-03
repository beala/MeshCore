#pragma once

#include <MeshCore.h>
#include <CryptoV2.h>
#include <string.h>

#ifndef MAX_CONTACT_PSKS
  #define MAX_CONTACT_PSKS  16
#endif

/**
 * Pre-shared keys for contacts, by the contact's public key (docs/contact_psk.md). A contact
 * with one has it mixed into the secret its direct messages are encrypted with.
 */
class ContactPskTable {
public:
  struct Entry {
    uint8_t pub_key[PUB_KEY_SIZE];
    uint8_t psk[mesh::CryptoV2::PSK_SIZE];
  };

private:
  Entry _entries[MAX_CONTACT_PSKS];
  int _num = 0;

  int find(const uint8_t* pub_key) const {
    for (int i = 0; i < _num; i++) {
      if (memcmp(_entries[i].pub_key, pub_key, PUB_KEY_SIZE) == 0) return i;
    }
    return -1;
  }

public:
  /** \returns  the contact's pre-shared key, or NULL if it has none */
  const uint8_t* get(const uint8_t* pub_key) const {
    int i = find(pub_key);
    return i >= 0 ? _entries[i].psk : NULL;
  }

  /** \returns  false if the table is full */
  bool set(const uint8_t* pub_key, const uint8_t* psk) {
    int i = find(pub_key);
    if (i < 0) {
      if (_num >= MAX_CONTACT_PSKS) return false;
      i = _num++;
      memcpy(_entries[i].pub_key, pub_key, PUB_KEY_SIZE);
    }
    memcpy(_entries[i].psk, psk, sizeof(_entries[i].psk));
    return true;
  }

  void remove(const uint8_t* pub_key) {
    int i = find(pub_key);
    if (i < 0) return;
    _entries[i] = _entries[--_num];
    memset(&_entries[_num], 0, sizeof(Entry));
  }

  void clear() { memset(_entries, 0, sizeof(_entries)); _num = 0; }
  int count() const { return _num; }
  const Entry& entry(int i) const { return _entries[i]; }
};
