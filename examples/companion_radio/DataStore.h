#pragma once

#include <helpers/IdentityStore.h>
#include <helpers/ContactInfo.h>
#include <helpers/ChannelDetails.h>
#include <helpers/CompanionNodePrefs.h>
#include <helpers/CryptoPolicyTable.h>
#include <helpers/ContactChunks.h>

class DataStoreHost {
public:
  virtual bool onContactLoaded(const ContactInfo& contact) =0;
  virtual bool getContactForSave(uint32_t idx, ContactInfo& contact) =0;
  virtual bool onChannelLoaded(uint8_t channel_idx, const ChannelDetails& ch) =0;
  virtual bool getChannelForSave(uint8_t channel_idx, ChannelDetails& ch) =0;
};

class DataStore {
  FILESYSTEM* _fs;
  FILESYSTEM* _fsExtra;
  mesh::RTCClock* _clock;
  IdentityStore identity_store;

  void loadPrefsInt(const char *filename, NodePrefs& prefs);
  void loadContactsLegacy(DataStoreHost* host);
  void saveContactsLegacy(DataStoreHost* host, bool (*filter)(const ContactInfo& c));
#if defined(NRF52_PLATFORM)
  uint8_t _chunk_sig[MAX_CHUNKS][8];   // the start of each contacts chunk's hash, as last loaded or written
  void convertLegacyContacts();
  void loadContactChunks(DataStoreHost* host);
  void saveContactChunks(DataStoreHost* host, bool (*filter)(const ContactInfo& c));
#endif
#if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
  void checkAdvBlobFile();
#endif

public:
  DataStore(FILESYSTEM& fs, mesh::RTCClock& clock);
  DataStore(FILESYSTEM& fs, FILESYSTEM& fsExtra, mesh::RTCClock& clock);
  void begin();
  bool formatFileSystem();
  FILESYSTEM* getPrimaryFS() const { return _fs; }
  FILESYSTEM* getSecondaryFS() const { return _fsExtra; }
  bool loadMainIdentity(mesh::LocalIdentity &identity);
  bool saveMainIdentity(const mesh::LocalIdentity &identity);
  void loadPrefs(NodePrefs& prefs);
  bool savePrefs(NodePrefs& prefs);
  void loadContacts(DataStoreHost* host);
  void saveContacts(DataStoreHost* host, bool (*filter)(const ContactInfo& c) = NULL);
  void removeContactChunks();   // nRF52: before a clone copy's /contacts3 takes their place
  void loadChannels(DataStoreHost* host);
  void saveChannels(DataStoreHost* host);
  bool loadCryptoPolicies(CryptoPolicyTable& table, uint32_t& seq);
  bool saveCryptoPolicies(const CryptoPolicyTable& table, uint32_t seq);
  void migrateToSecondaryFS();
  uint8_t getBlobByKey(const uint8_t key[], int key_len, uint8_t dest_buf[]);
  bool putBlobByKey(const uint8_t key[], int key_len, const uint8_t src_buf[], uint8_t len);
  uint32_t getBlobSavedAt(const uint8_t key[], int key_len);
  bool deleteBlobByKey(const uint8_t key[], int key_len);
  File openRead(const char* filename);
  int readFile(const char* filename, uint8_t* buf, int maxlen);         // returns bytes read, or -1
  File openRead(FILESYSTEM* fs, const char* filename);
  bool removeFile(const char* filename);
  bool removeFile(FILESYSTEM* fs, const char* filename);
  File openWriteFile(FILESYSTEM* fs, const char* filename);   // empty, for writing
  bool renameFile(FILESYSTEM* fs, const char* from, const char* to);   // replaces 'to'
  FILESYSTEM* getContactsFS() const { return _getContactsChannelsFS(); }   // contacts, channels, crypto policies
  uint32_t getStorageUsedKb() const;
  uint32_t getStorageTotalKb() const;

private:
  bool checkCryptoPolicyFile(const char* filename, uint32_t& seq);
  bool readCryptoPolicyFile(const char* filename, CryptoPolicyTable* table, uint32_t& seq);
  FILESYSTEM* _getContactsChannelsFS() const { if (_fsExtra) return _fsExtra; return _fs;};
};
