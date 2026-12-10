#pragma once

#include <helpers/ClockStore.h>
#include <Arduino.h>
#include <Mesh.h>

/*------------ Frame Protocol --------------*/
#define FIRMWARE_VER_CODE 14

#ifndef FIRMWARE_BUILD_DATE
#define FIRMWARE_BUILD_DATE "15 Oct 2026"
#endif

#ifndef FIRMWARE_VERSION
#define FIRMWARE_VERSION "v1.18.0"
#endif

#if defined(NRF52_PLATFORM) || defined(STM32_PLATFORM)
#include <InternalFileSystem.h>
#elif defined(RP2040_PLATFORM)
#include <LittleFS.h>
#elif defined(ESP32)
#include <SPIFFS.h>
#endif

#include "DataStore.h"
#include <helpers/CompanionNodePrefs.h>

#include <RTClib.h>
#include <helpers/ArduinoHelpers.h>
#include <helpers/meters/Meters.h>
#include <helpers/BaseSerialInterface.h>
#include <helpers/DamagedRx.h>
#include <helpers/FreqPrint.h>
#include <helpers/BlockList.h>
#include <helpers/meshtastic/MeshtasticRx.h>
#include <helpers/weather/SensorTracker.h>
#include <helpers/aircraft/Uat.h>
#include <helpers/aircraft/AdsB.h>
#include <helpers/weather/Fisb.h>
#include <helpers/weather/Metar.h>
#include <helpers/IdentityStore.h>
#include <helpers/SimpleMeshTables.h>
#include <helpers/StaticPoolPacketManager.h>
#include <helpers/CloneCoordinator.h>
#include <helpers/WellKnownChannel.h>
#include <helpers/SharedBlock.h>
#include <helpers/CloneTransfer.h>
#include <target.h>

/* ---------------------------------- CONFIGURATION ------------------------------------- */

#ifndef LORA_FREQ
#define LORA_FREQ 915.0
#endif
#ifndef LORA_BW
#define LORA_BW 250
#endif
#ifndef LORA_SF
#define LORA_SF 10
#endif
#ifndef LORA_CR
#define LORA_CR 5
#endif
#ifndef LORA_TX_POWER
#define LORA_TX_POWER 20
#endif
#ifndef MAX_LORA_TX_POWER
#define MAX_LORA_TX_POWER LORA_TX_POWER
#endif

#ifndef MAX_CONTACTS
#define MAX_CONTACTS 100
#endif

#ifndef OFFLINE_QUEUE_SIZE
#define OFFLINE_QUEUE_SIZE 16
#endif

#ifndef BLE_NAME_PREFIX
#define BLE_NAME_PREFIX "MeshCore-"
#endif

#include <helpers/BaseChatMesh.h>
#include <helpers/TransportKeyStore.h>
#include <helpers/MeshEventListener.h>

/* -------------------------------------------------------------------------------------- */

#define REQ_TYPE_GET_STATUS             0x01 // same as _GET_STATS
#define REQ_TYPE_KEEP_ALIVE             0x02
#define REQ_TYPE_GET_TELEMETRY_DATA     0x03

struct AdvertPath {
  uint8_t pubkey_prefix[7];
  uint8_t path_len;
  char    name[32];
  uint32_t recv_timestamp;
  uint8_t path[MAX_PATH_SIZE];
};

// a restart after a command ('reboot', a stopped copy): time for the reply and the app's confirmation to go out
#define REBOOT_DELAY_MS   1500
#define REBOOT_WAIT_MS    10000   // ...but no longer than this, even if something is still queued

class MyMesh : public BaseChatMesh, public DataStoreHost {
public:
  bool blockStateOk() const { return _block.selfCheck() && _block_seen.selfCheck(); }   // for the fuzzers
  MyMesh(mesh::Radio &radio, mesh::RNG &rng, mesh::RTCClock &rtc, SimpleMeshTables &tables, DataStore& store);

  void begin();
  void startInterface(BaseSerialInterface &serial);
  void setListener(MeshEventListener* listener) { _listener = listener; }

  const char *getNodeName();
  NodePrefs *getNodePrefs();
  uint32_t getBLEPin();
  void setBLEPin(uint32_t active_pin);

  void loop();
  void handleCmdFrame(size_t len);

  void enterCLIRescue() override;
  void savePrefs() override {
    _prefs.node_lat = sensors.node_lat;
    _prefs.node_lon = sensors.node_lon;
    _store->savePrefs(_prefs);
    _prefs.clearDirty();
  }

protected:
  float getAirtimeBudgetFactor() const override;
  int getInterferenceThreshold() const override;
  bool getCADEnabled() const override;
  int getAGCResetInterval() const override {
    return ((int)_prefs.agc_reset_interval) * 4000;   // milliseconds
  }
  int calcRxDelay(float score, uint32_t air_time) const override;
  uint32_t getRetransmitDelay(const mesh::Packet *packet) override;
  uint32_t getDirectRetransmitDelay(const mesh::Packet *packet) override;
  uint8_t getExtraAckTransmitCount() const override;
  uint8_t getFloodRetries(const mesh::Packet* packet) override;
  uint32_t getFloodRetryWait(const mesh::Packet* packet) override;
  bool allowReplyTo(const ContactInfo& to) override;
  void onSiblingPacket(const ContactInfo& to, mesh::Packet* pkt, uint8_t type) override;
  void onSelfDataRecv(mesh::Packet* packet, uint8_t type, const uint8_t* data, size_t len) override;
  bool filterRecvFloodPacket(mesh::Packet* packet) override;
  bool allowPacketForward(const mesh::Packet* packet) override;

  void sendFloodScoped(const TransportKey& scope, mesh::Packet* pkt, uint32_t delay_millis);
  void sendFloodScoped(const ContactInfo& recipient, mesh::Packet* pkt, uint32_t delay_millis=0) override;
  void sendFloodScoped(const mesh::GroupChannel& channel, mesh::Packet* pkt, uint32_t delay_millis=0) override;

  void logRxRaw(float snr, float rssi, const uint8_t raw[], int len) override;
  bool isAutoAddEnabled() const override;
  bool shouldAutoAddContactType(uint8_t type) const override;
  bool shouldOverwriteWhenFull() const override;
  uint8_t getAutoAddMaxHops() const override;
  void onContactsFull() override;
  void onContactOverwrite(const uint8_t* pub_key) override;
  bool onContactPathRecv(ContactInfo& from, uint8_t* in_path, uint8_t in_path_len, uint8_t* out_path, uint8_t out_path_len, uint8_t extra_type, uint8_t* extra, uint8_t extra_len) override;
  void onDiscoveredContact(ContactInfo &contact, bool is_new, uint8_t path_len, const uint8_t* path) override;
  bool isAdvertBlocked(const mesh::Identity& id, const AdvertDataParser& parser, const ContactInfo* existing) override;
  void onContactPathUpdated(const ContactInfo &contact) override;
  ContactInfo* processAck(const uint8_t *data) override;
  void queueMessage(const ContactInfo &from, uint8_t txt_type, mesh::Packet *pkt, uint32_t sender_timestamp,
                    const uint8_t *extra, int extra_len, const char *text);

  void onMessageRecv(const ContactInfo &from, mesh::Packet *pkt, uint32_t sender_timestamp,
                     const char *text) override;
  void onCommandDataRecv(const ContactInfo &from, mesh::Packet *pkt, uint32_t sender_timestamp,
                         const char *text) override;
  void onCLICommandRecv(const ContactInfo &from, mesh::Packet *pkt, uint32_t sender_timestamp,
                         const char *text, char* reply) override;
  void onSignedMessageRecv(const ContactInfo &from, mesh::Packet *pkt, uint32_t sender_timestamp,
                           const uint8_t *sender_prefix, const char *text) override;
  void onChannelMessageRecv(const mesh::GroupChannel &channel, mesh::Packet *pkt, uint32_t timestamp,
                            const char *text) override;
  void onChannelDataRecv(const mesh::GroupChannel &channel, mesh::Packet *pkt, uint16_t data_type,
                         const uint8_t *data, size_t data_len) override;

  uint8_t onContactRequest(const ContactInfo &contact, uint32_t sender_timestamp, const uint8_t *data,
                           uint8_t len, uint8_t *reply) override;
  void onContactResponse(const ContactInfo &contact, const uint8_t *data, uint8_t len) override;
  void onControlDataRecv(mesh::Packet *packet) override;
  void onRawDataRecv(mesh::Packet *packet) override;
  void onTraceRecv(mesh::Packet *packet, uint32_t tag, uint32_t auth_code, uint8_t flags,
                   const uint8_t *path_snrs, const uint8_t *path_hashes, uint8_t path_len) override;

  uint32_t calcFloodTimeoutMillisFor(uint32_t pkt_airtime_millis) const override;
  uint32_t calcDirectTimeoutMillisFor(uint32_t pkt_airtime_millis, uint8_t path_len) const override;
  void onSendTimeout() override;

  // DataStoreHost methods
  bool onContactLoaded(const ContactInfo& contact) override {
    // a save cut short can leave a contact in two chunks (DataStore::saveContactChunks): keep the first
    if (lookupContactByPubKey(contact.id.pub_key, PUB_KEY_SIZE)) return true;
    return addContact(contact);
  }
  bool getContactForSave(uint32_t idx, ContactInfo& contact) override { return getContactByIdx(idx, contact); }
  bool onChannelLoaded(uint8_t channel_idx, const ChannelDetails& ch) override { return setChannel(channel_idx, ch); }
  bool getChannelForSave(uint8_t channel_idx, ChannelDetails& ch) override { return getChannel(channel_idx, ch); }

  // encryption policy (see CryptoV2.h)
  // If saved policies were lost or rolled back, fail closed: v2 only for everything until 'set crypto.recover'
  uint8_t getCryptoPolicy(const uint8_t* secret) override { return _crypto_lost ? CRYPTO_POLICY_V2_ONLY : crypto_policies.get(secret); }
  void onPeerCryptoV2Recv(int sender_idx, const uint8_t* secret) override;
  void onChannelCryptoV2Recv(const mesh::GroupChannel& channel) override;
  void upgradeCryptoToV2(const uint8_t* secret);
  bool saveCryptoPolicies();
  bool setCryptoPolicy(const uint8_t* secret, uint8_t policy, char* reply);
  ContactInfo* findContactForCLI(const char* arg);
  int findChannelForCLI(const char* arg, ChannelDetails& ch);
  void contactNotFound(const char* name, const char* mode, char* reply);

  void clearPendingReqs() {
    pending_login = pending_status = pending_telemetry = pending_discovery = pending_req = 0;
  }

public:
#if ENV_INCLUDE_GPS == 1
  void applyGpsPrefs() {
    if (_prefs.gps_interval > 0 &&
        sensors.getSettingByKey("gps_interval") != nullptr) {
      char interval[11];
      snprintf(interval, sizeof(interval), "%lu", (unsigned long)_prefs.gps_interval);
      sensors.setSettingValue("gps_interval", interval);
    }
    _prefs.getGpsPrefs()->apply(sensors);
  }
#endif

  // To check if there is pending work
  bool hasPendingWork() const;

private:
  void writeOKFrame();
  void writeErrFrame(uint8_t err_code);
  void writeDisabledFrame();
  void writeContactRespFrame(uint8_t code, const ContactInfo &contact);
  void updateContactFromFrame(ContactInfo &contact, uint32_t& last_mod, const uint8_t *frame, int len);
  void addToOfflineQueue(const uint8_t frame[], int len);
  int getFromOfflineQueue(uint8_t frame[]);
  int getBlobByKey(const uint8_t key[], int key_len, uint8_t dest_buf[]) override { 
    return _store->getBlobByKey(key, key_len, dest_buf);
  }
  bool putBlobByKey(const uint8_t key[], int key_len, const uint8_t src_buf[], int len) override {
    return _store->putBlobByKey(key, key_len, src_buf, len);
  }
  uint32_t getBlobSavedAt(const uint8_t key[], int key_len) override {
    return _store->getBlobSavedAt(key, key_len);
  }

  void checkCLIRescueCmd();
  bool handleCommand(const char* text, uint32_t sender_timestamp, char* reply);
  void checkSerialInterface();

  // console: a contact in the app that is really this radio, for commands and notices
  void fillConsoleContact(ContactInfo& c);
  bool isConsoleKey(const uint8_t* prefix);
  void consoleNote(const char* text);
  void checkConsole();
  bool handleCloneCommand(const char* command, char* reply);
  bool sendClaim();
  void saveCloneState();
  void takeover(char* reply);

  // '/' commands typed in a DM or channel: run here, never sent; the reply shows in the same chat
  #define CHAT_NONE     0
  #define CHAT_CONSOLE  1
  #define CHAT_CONTACT  2
  #define CHAT_CHANNEL  3
  struct ChatRef {
    uint8_t kind;
    uint8_t pub_key[PUB_KEY_SIZE];   // CHAT_CONTACT
    uint8_t channel_idx;             // CHAT_CHANNEL
  };
  static int takeSlashCommand(char* text, int len);
  void queueChatCommand(const ChatRef& from, uint32_t ts, const char* text, int len);
  void postToChat(const ChatRef& to, const char* text);
  void postPart(const ChatRef& to, const char* text);
  void handleSlashCommand(const ChatRef& from, char* cmd, char* reply);

  CloneCoordinator _clone;
  bool _iter_console_pending;    // console contact still to send, at the end of the contacts list
  bool _console_pending;         // a message to the console is waiting to run
  uint32_t _console_ack;
  uint32_t _console_lastmod;
  char _console_cmd[MAX_FRAME_SIZE + 1];
  unsigned long _console_due;    // when to confirm the pending command
  bool _console_offer_pending;   // offer a takeover, because the user sent a message from a backup
  bool _reboot_pending = false;  // 'reboot': restart once its reply and confirmation are out (checkReboot)
  unsigned long _reboot_at = 0;
  uint32_t _rebooted_ts = 0;
  bool _console_ran_reboot = false;   // the pending reboot was typed in the console     // timestamp of the console 'reboot' that restarted this run (reboot_ts)
  void checkReboot();
  uint32_t _console_last_ts;     // timestamp of the last console command, to spot the app resending it
  bool _takeover_offered;        // the last console note offered a takeover, so "yes" accepts it
  ChatRef _console_from;         // the chat the pending command was typed in
  ChatRef _find_chat;            // finder: show find/range results in this chat (kind CHAT_NONE: don't)
  bool _find_started;            // a find request was just sent
  char _sibling_name[32];        // contact another radio with our key last sent to
  unsigned long _sibling_heard;

  bool isValidClientRepeatFreq(uint32_t f) const;

  // helpers, short-cuts
  void saveChannels() { _store->saveChannels(this); }
  void saveContacts();
  static bool contactSaveFilter(const ContactInfo& c);   // which contacts saveContacts() keeps
  int32_t contactsStreamSize();   // the contacts as one /contacts3 file would hold them (clone sends this)
  int contactsStreamRead(uint32_t off, uint8_t* buf, int len);
  void flushContacts();   // save now if anything is waiting (before a reboot or power-off)

  DataStore* _store;
  ClockStore _clock_store;       // the clock saved to flash now and then
  NodePrefs _prefs;
  CryptoPolicyTable crypto_policies;
  uint32_t _crypto_seq = 0;      // seq of the policy file loaded / last saved
  bool _crypto_lost = false;     // the newest saved policies couldn't be loaded
  bool _cli_remote = false;      // handleCommand() is running for a remote admin
  bool _crypto_save_pending = false;     // an auto-upgrade is waiting to be written to flash
  unsigned long _crypto_save_at = 0;
  uint8_t _identity_state = 0;   // 0 loaded from flash, 1 made this boot and saved, 2 made but not saved
  uint32_t pending_login;
  uint32_t pending_status;
  uint32_t pending_telemetry, pending_discovery;   // pending _TELEMETRY_REQ
  uint32_t pending_req;   // pending _BINARY_REQ
  BaseSerialInterface *_serial;
  MeshEventListener* _listener;

  ContactsIterator _iter;
  uint32_t _iter_filter_since;
  uint32_t _most_recent_lastmod;
  uint32_t _active_ble_pin;
  bool _iter_started;
  bool _cli_rescue;
  bool send_unscoped;   // force un-scoped flood (instead of using send_scope)
  char cli_command[80];
  char reply_buf[166];
  uint8_t app_target_ver;
  uint8_t *sign_data;
  uint32_t sign_data_len;
  unsigned long dirty_contacts_expiry;   // a contact changed: save soon
  unsigned long contacts_times_due;      // only advert timestamps moved: save by then (at most hourly)
  bool _app_was_connected;

  TransportKey send_scope;

  uint8_t cmd_frame[MAX_FRAME_SIZE + 1];
  uint8_t out_frame[MAX_FRAME_SIZE + 1];
  CayenneLPP telemetry;

  struct Frame {
    uint8_t len;
    uint8_t buf[MAX_FRAME_SIZE];

    bool isChannelMsg() const;
  };
  int offline_queue_len;
  Frame offline_queue[OFFLINE_QUEUE_SIZE];
  uint16_t _fill_count = 0;          // /fill: test messages to add once the app disconnects
  uint8_t _fill_channel = 0;
  bool _dbg = false;                 // set dbg on: test aids (SYNC notes, /fill)
  uint16_t _sync_count = 0;          // messages handed out in the sync now running (timing)
  unsigned long _sync_started = 0;
  unsigned long _sync_last_reply = 0, _sync_radio_ms = 0, _sync_phone_ms = 0;

  struct AckTableEntry {
    unsigned long msg_sent;
    uint32_t ack;
    ContactInfo* contact;
  };
  #define EXPECTED_ACK_TABLE_SIZE 8
  AckTableEntry expected_ack_table[EXPECTED_ACK_TABLE_SIZE]; // circular table
  int next_ack_idx;

  #define ADVERT_PATH_TABLE_SIZE   16
  AdvertPath advert_paths[ADVERT_PATH_TABLE_SIZE]; // circular table

  // 'find': let other companions make this radio beep, and range to it (MyMeshFind.cpp)
  struct FindAllow {
    uint8_t pub_key[PUB_KEY_SIZE];
    uint32_t last_ts;   // newest request timestamp accepted from them, so old requests can't be replayed
  };
  FindAllow _find_allow[MAX_FIND_ALLOW];
  int _num_find_allow = 0;
  uint8_t _find_peer[PUB_KEY_SIZE];   // finder: who we last asked
  unsigned long _find_asked_at = 0;   // finder: when (0 = no request waiting for an answer)
  bool _find_asked_range = false;
  unsigned long _range_go_at = 0;     // finder: start ranging now (0 = no)
  unsigned long _range_armed_at = 0;  // target: answer ranging once our reply has gone out (0 = no)
  uint32_t _range_sent_mark = 0;
  unsigned long _range_last = 0;      // target: last ranging session, for rate limiting
  bool _range_ext = false;            // this session uses extended ranging
  uint32_t _range_addr = 0;           // ranging address for this session, random, sent inside the encrypted reply
  char _find_status[140];
  unsigned long _find_status_at = 0;

  ContactInfo* findContactByName(const char* name);
  int findAllowIndex(const uint8_t* pub_key) const;
  void loadFindAllow();
  bool saveFindAllow();
  static bool isFindRequest(const char* text);
  void handleFindRequest(const ContactInfo& from, uint32_t sender_timestamp, const char* text, char* reply);
  bool handleFindCommand(const char* command, char* reply);
  bool startFind(ContactInfo* c, const char* msg, char* reply);
  bool onFindReply(const ContactInfo& from, const char* text);
  void findLoop();
  static bool rangingAvailable(float freq);
  void runRanging(bool manager, uint32_t addr);
  void setFindStatus(const char* fmt, ...);

  // Blocking: hide channel messages, adverts and direct messages from people the owner blocked
  // (MyMeshBlock.cpp, docs/blocking.md). The rules are the settings' bytes (_prefs.block_rules).
  block::List _block{_prefs.block_rules};
  block::Seen _block_seen;           // names heard lately on channels, for an editor to offer
  bool _block_save_pending = false;  // rules changed: loop() saves the settings (shallow stack, issue 39)
  class BlockKnown;                  // the radios this one knows, for key rules
  void loadBlock();
  bool handleBlockCommand(const char* command, char* reply, bool& changed);
  void handleBlockSlash(const ChatRef& from, bool unblock, const char* arg, char* reply);
  bool blockChannelText(const char* text);
  bool blockDirect(const ContactInfo& from);

  // Quiet channels: ones only heard for 5 minutes after the owner sends there (MyMeshQuiet.cpp,
  // docs/quiet_channels.md). Which ones is the settings' (_prefs.quiet_ids); a change is saved by
  // loop() like the blocking rules (_block_save_pending).
  QuietChannels _quiet{_prefs.quiet_ids};
#ifdef MAX_GROUP_CHANNELS
  bool quietDrops(const mesh::GroupChannel& channel);
  void quietSent(const mesh::GroupChannel& channel);
  bool quietPrune();
  void handleQuietSlash(const ChannelDetails& ch, const char* arg, char* reply);
#endif

  // A Meshtastic channel heard through the LR2021's on-chip scanner, shown in the app as one more,
  // receive-only channel (MyMeshMeshtastic.cpp, docs/meshtastic_channel.md)
  // its keys, the names learned and packets seen: in the shared block while Meshtastic is on (MyMeshListens.cpp)
  meshtastic::Receiver* mtReceiver() { return _shared.get<meshtastic::Receiver>(HOLD_MT); }
  bool _mt_active = false;           // the radio is listening to it
  uint32_t _mt_shown = 0;            // texts passed to the app
  int _mt_last_len = 0;              // the last packet heard, for 'get mt.last'
  uint8_t _mt_last_head[20] = {}, _mt_last_tail[8] = {};
  bool applyMeshtastic();            // start/stop listening per _prefs.mt; true if the radio was restarted
  void applyRadioPrefs();
  void meshtasticLoop();
  bool handleMeshtasticCommand(const char* command, char* reply);
  bool isMeshtasticChannel(int idx) const;
  void getMeshtasticChannel(ChannelDetails& ch);
  const char* meshtasticChannelName() const;
  void showMeshtasticText(const meshtastic::Message& m, float snr);
  void pushChannelText(uint8_t channel_idx, uint32_t ts, int8_t snr_x4, uint8_t path_len, const char* text, int len);

  // Weather sensors heard in short FSK listens between mesh packets, shown as one more receive-only
  // channel after Meshtastic's (MyMeshWeather.cpp, docs/weather_sensors.md)
  // the sensors heard and when each is due: in the shared block while weather is on (MyMeshListens.cpp)
  wxsensor::Tracker* wxTracker() { return _shared.get<wxsensor::Tracker>(HOLD_WX); }
  bool _wx_active = false;
  bool _wx_win_open = false;         // a listen was asked of the radio for _wx_win
  bool _wx_win_got = false;          // the sensor it was for was heard
  wxsensor::Window _wx_win;
  uint8_t _wx_rx_proto = 0;          // format of the listen the queued packets came from
  bool _wx_scan_report = false;      // post what the scan found to the Radio console when it ends
  void weatherScanReport();
  uint32_t _wx_heard = 0, _wx_bad = 0, _wx_shown = 0, _wx_windows = 0, _wx_listen_ms = 0, _wx_since = 0;
  // A new sensor whose packets carry only an 8-bit check is taken once heard twice (a stray packet
  // passes one in 256)
  // 'set wx.dbg': listen settings for experiments (0 = the default), until reboot
  float _wx_dbg_kbps = 0, _wx_dbg_rxbw = 0, _wx_dbg_dev = 0;
  uint8_t _wx_dbg_pre = 0, _wx_dbg_sync_len = 0, _wx_dbg_sync[8] = {};
  struct WxPending { uint32_t key, at; };
  WxPending _wx_pending[6] = {};
  bool weatherConfirmed(const wxsensor::Reading& r, uint32_t now);
  uint8_t weatherProtocols() const;   // the formats 'set wx.kind' asks for
  // Packets that checked out but didn't decode: models not known yet ('get wx.unknown')
  struct WxUnknown { uint32_t at; uint16_t count; int16_t rssi; uint8_t proto, len, n; uint8_t pkt[32]; };
  WxUnknown _wx_unk[6] = {};
  void weatherUnknown(const uint8_t* buf, int n, float rssi, uint32_t now);
  int weatherUnknownCount() const;
#ifdef FISB_BENCH_TX
  bool weatherBenchTx(const char* command, char* reply);
#endif
  void applyWeather();
  void weatherLoop();
  bool handleWeatherCommand(const char* command, char* reply);
  bool isWeatherChannel(int idx) const;
  void getWeatherChannel(ChannelDetails& ch);
  // The synthetic channels have fixed slots after the regular ones, whichever are on, so a client
  // never sees one move: Meshtastic, then Weather, then Aircraft. A slot whose feature is off reads
  // as an empty channel.
  enum { VCH_MESHTASTIC = 0, VCH_WEATHER = 1, VCH_AIRCRAFT = 2, VCH_DAMAGED = 3, VCH_METAR = 4, VCH_METERS = 5 };
  // One listen at a time: Meshtastic, weather and aircraft each take the radio away from the mesh
  // in their own way, so turning one on turns the others off. Copying a radio and find ranging
  // pause whichever is on while they run.
  enum { LISTEN_MT = 1, LISTEN_WX = 2, LISTEN_AIR = 4, LISTEN_METAR = 8, LISTEN_METERS = 16 };
  void listenOthersOff(uint8_t keep, char* off, size_t n);   // off: a note for the reply, "" if none were on
  void pauseListens();
  void resumeListens();
  bool _listens_paused = false;
  bool listensBusy(char* reply) const;
  void drainFsk();                   // drop packets queued by a listen that's over   // paused: an error in reply, and true
  int virtualChannelCount() const {
    return _meter_active ? 6 : _metar_active ? 5 : _prefs.dmg.en ? 4 : _air_active ? 3 : _wx_active ? 2 : _mt_active ? 1 : 0;
  }
  bool isVirtualChannelSlot(int idx) const;

  // Aircraft heard on 978 MHz (UAT), shown as one more receive-only channel after Weather's
  // (MyMeshAircraft.cpp, docs/aircraft.md)
  struct Plane {
    uint32_t address;
    char callsign[9];
    uat::Report last;
    uint32_t heard_at, posted_at, count, first_at;
    int16_t rssi;
    bool posted;
    // 1090 MHz: the last even [0] and odd [1] position (CPR) fields, and when the position was last fixed
    uint32_t cpr_lat[2], cpr_lon[2], cpr_at[2], pos_at;
    uint8_t bands;   // where it's been heard: 1 = 978, 2 = 1090
  };
  static const int MAX_PLANES = 48;   // near a busy airport 1090 MHz hears dozens within 5 minutes
  struct AirState {       // in the shared block while aircraft is on (MyMeshListens.cpp)
    Plane planes[MAX_PLANES];
    int n;
  };
  AirState* airState() { return _shared.get<AirState>(HOLD_AIR); }
  bool _air_active = false, _air_forever = false, _air_listening = false;
  uint32_t _air_next = 0, _air_heard = 0, _air_bad = 0, _air_fixed = 0, _air_shown = 0, _air_listen_ms = 0, _air_since = 0;
  uint32_t _air_heard_1090 = 0;
  uint16_t _air_band = 978;          // the band of the current (or last) listen
  uint32_t _air_digest_at = 0, _air_digest_from = 0;
#ifdef AIR_TEST
  int _air_test_n = 0;               // 'air test': made-up aircraft (test builds)
  uint32_t _air_test_at = 0;
  void aircraftTestTick(uint32_t now);
#endif
  bool adsbPosition(Plane& p, const adsb::Message& m, uint32_t now, uat::Report* r);
  bool aircraftWanted(const Plane& p, uint32_t* dist) const;
  // copying this radio to another (MyMeshClone.cpp): the radio is on the FLRC link meanwhile
  friend struct CloneIo;
  friend struct CloneFiles;
  bool _xfer_on = false;
  struct CloneState {     // a copy's link and files: in the shared block while it runs (MyMeshClone.cpp)
    clonelink::Session xfer;
    clonelink::BundleSource src;
    clonelink::BundleSink sink;
  };
  CloneState* cloneState() { return _shared.get<CloneState>(HOLD_CLONE); }
  void cloneRelease();
  bool _xfer_sender = false;
  uint32_t _xfer_ok_at = 0;          // receiver: when the copy checked out (commit a moment later)
  float _xfer_freq = 0;
  void cloneLoop();
  void cloneFinish();
  bool cloneCommit();
  bool handleCloneTransferCommand(const char* command, char* reply);
  void postAircraftDigest(uint32_t now);
  void applyAircraft();
  void aircraftLoop();
  bool handleAircraftCommand(const char* command, char* reply);
  int fillDeviceInfo(uint8_t* out);
  int fillSelfInfo(uint8_t* out);
  int fillBattAndStorage(uint8_t* out);
  void handleSideFrame(uint8_t* frame, size_t len);
public:
  void postConsoleNote(const char* text) { consoleNote(text); }   // bench test: pairing report

  // Packets that failed their CRC check, read as far as they go and shown in one more receive-only
  // channel after Aircraft's (MyMeshDamaged.cpp, docs/damaged_packets.md)
  struct DamagedMsg {
    uint32_t at;                 // millis() when first heard; 0 = a free slot
    uint8_t kind;                // damaged::Kind
    char name[32];               // the channel's or the contact's
    uint8_t secret[PUB_KEY_SIZE];
    damaged::Copy c;             // the pieces, merged from copies
    int8_t snr_x4;
    uint8_t path_len;            // the first copy's, for the app's path field (damaged::pathLen)
    uint8_t copies;
    bool whole_heard;            // an intact copy was heard too (shown only with 'set dmg.all on')
  };
  struct DamagedSeen {
    uint32_t at;                 // millis() | 1; 0 = empty
    damaged::Fingerprint print;
  };
private:
  static const int DMG_PENDING = 3, DMG_SEEN = 12;
  uint8_t _dmg_raw[MAX_TRANS_UNIT + 1];
  DamagedMsg _dmg_pending[DMG_PENDING] = {};
  DamagedSeen _dmg_seen[DMG_SEEN] = {};
  uint8_t _dmg_seen_next = 0;
  struct DamagedEvent {          // for 'get dmg.log'
    uint32_t at;
    uint8_t len, n;
    uint16_t good;
    char what;                   // '-' nothing read, 'i' an intact copy was heard, 'j' joined, 'w' waiting
    uint8_t slot;
  };
  static const int DMG_LOG = 8;
  DamagedEvent _dmg_log[DMG_LOG] = {};
  uint8_t _dmg_log_next = 0;
  // why a damaged packet wasn't read, from its header: an advert, an ack, for someone else (another
  // contact's message or a channel we don't have), other traffic (paths, requests, traces...), or ours
  // but too damaged (or the header itself was hit)
  enum { DMG_ADVERT, DMG_ACK, DMG_OTHERS, DMG_TRAFFIC, DMG_TOO_DAMAGED, DMG_KINDS };
  uint32_t _dmg_unread[DMG_KINDS] = {};
  int damagedWhy(const uint8_t* raw, int len);
  void damagedRadioName(const uint8_t* id, int idn, char* out, int n);
  void damagedPostUnread(const uint8_t* raw, int len, int why, float snr);
  // Where the damage comes from: per radio that sent us packets (the last repeater, or the originator;
  // damaged::sender), how many came whole and how many damaged, and at what SNR ('get dmg.from')
  struct DamagedFrom {
    damaged::RadioId who;        // n = 0: the packet didn't say
    uint16_t whole, damaged;
    int32_t whole_snr4, damaged_snr4;   // sums, SNR x4
  };
  static const int DMG_FROM = 12;
  DamagedFrom _dmg_from[DMG_FROM] = {};
  uint8_t _dmg_from_n = 0;
  void damagedCount(const uint8_t* raw, int len, bool damaged, float snr);

  // frequency fingerprints of nearby radios (MyMeshFreq.cpp)
  freqprint::Table _freq;
  void freqNote(const uint8_t* raw, int len, float snr);
  bool freqSender(damaged::RadioId& who, int32_t err, float snr, bool count);
  bool handleFreqCommand(const char* command, char* reply);
  uint32_t _dmg_heard = 0, _dmg_read = 0, _dmg_shown = 0, _dmg_fixed = 0, _dmg_joined = 0, _dmg_dupes = 0;
  bool isDamagedChannel(int idx) const;
  void getDamagedChannel(ChannelDetails& ch);
  void applyDamaged();
  void damagedLoop();
  void damagedNoteIntact(const uint8_t* raw, int len);
  bool damagedHadIntact(const uint8_t* raw, int len, const damaged::Result& r) const;
  bool damagedRead(uint8_t* raw, int len, DamagedMsg& best);
  bool damagedMerge(DamagedMsg& m, const DamagedMsg& in);
  void damagedPost(DamagedMsg& m);
  bool blockDamaged(const DamagedMsg& m, const char* sender, const char* rest, bool name_lost);   // MyMeshBlock.cpp
  void damagedFinish(DamagedMsg& m);
  bool handleDamagedCommand(const char* command, char* reply);
  bool isAircraftChannel(int idx) const;

  // Airport weather: METAR/TAF text from FIS-B ground stations on 978 MHz (MyMeshMetar.cpp,
  // docs/airport_weather.md), one more receive-only channel after Damaged's
  bool _metar_active = false, _metar_listening = false;
  uint32_t _metar_next = 0, _metar_since = 0, _metar_listen_ms = 0;
  uint32_t _metar_frames = 0, _metar_fixed = 0, _metar_bad = 0, _metar_reports = 0, _metar_shown = 0;
  // the airports heard and their last report shown (a hash of kind, airport and time), so each new
  // report is posted once; when full, the one heard longest ago makes room
  struct MetarSeen { char id[5]; uint32_t metar, taf, heard_at; };
  static const int METAR_SEEN = 96;  // a station covers dozens of airports
  struct MetarState {     // in the shared block while airport weather is on (MyMeshListens.cpp)
    MetarSeen seen[METAR_SEEN];
    uint8_t n;
    // scratch for one frame, here rather than on the loop's 4 KB stack
    uint8_t frame[fisb::FRAME_BYTES];
    uint8_t data[fisb::DATA_BYTES];
    fisb::Reports reports;
    char line[fisb::TEXT_MAX];
    metar::Report rep;
  };
  MetarState* metarState() { return _shared.get<MetarState>(HOLD_METAR); }
  MetarSeen* metarSeen(MetarState* ms, const char* where);
  int32_t _metar_stn_lat = 0, _metar_stn_lon = 0;   // the last ground station heard (x 1e5)
  int16_t _metar_stn_rssi = 0;
  uint8_t _metar_stn_slot = 0;
  void applyMetar();
  void metarLoop();
  void metarFrame(const uint8_t* frame, int len, float rssi);
  void metarReport(const char* text, int len);
  int32_t metarMinutesAgo(uint8_t day, uint8_t hour, uint8_t minute);
  bool metarWanted(const char* where) const;
  bool handleMetarCommand(const char* command, char* reply);
  bool isMetarChannel(int idx) const;
  // Utility meters: water, gas and electric meter readings on 915 MHz (MyMeshMeters.cpp,
  // docs/utility_meters.md), the chosen ones shown in a "Meters" channel
  bool _meter_active = false, _meter_listening = false;
  uint8_t _meter_turn = 0, _meter_kind = 1;   // the listen's kind and centre, in turn
  uint8_t _meter_last_bad[32], _meter_last_bad_len = 0, _meter_last_bad_kind = 0;
  float _meter_center = 0;                    // 'set meter.center': one centre for tests (0 = all four)
  uint32_t _meter_next = 0, _meter_since = 0, _meter_listen_ms = 0;
  uint32_t _meter_frames = 0, _meter_bad = 0, _meter_shown = 0, _meter_kind_ok[3] = {};
  struct MeterSeen {
    uint32_t id, total, heard_at, posted_at, posted_total;
    uint32_t period_us;            // how often it sends, as measured (0: not yet)
    uint16_t count, tries, hits;   // frames heard; timed listens for it, and those that caught it
    uint8_t ch_turn;
    uint8_t seq_pos;               // R900: its place in the hop sequence when last heard (0xFF: not known)
    int16_t rssi;
    uint8_t kind, utility, leak_days, leak_now, backflow;   // leak_now, backflow: as last posted
    uint8_t heard_flags;           // as last heard: leak_now | backflow << 2 (for 'get meter.list')
  };
  static const int METER_SEEN = 40;   // 36 meters were in range at the bench
  struct MeterState {     // in the shared block while meters is on (MyMeshListens.cpp)
    MeterSeen seen[METER_SEEN];
    uint8_t n;
  };
  MeterState* meterState() { return _shared.get<MeterState>(HOLD_METER); }
  const MeterState* meterState() const { return _shared.get<MeterState>(HOLD_METER); }
  MeterSeen* meterSeen(uint8_t kind, uint32_t id);
  void applyMeters();
  void meterLoop();
  void meterFrame(uint8_t kind, const uint8_t* chips, int len, float rssi);
  void meterPost(MeterSeen& m, const meters::Reading& r);
  uint8_t meterSearchKinds() const;
  bool meterNextTimed(uint32_t now, int* which, uint32_t* start, uint32_t* end, uint32_t* periods) const;
  int16_t _meter_listen_ch = -1;      // the channel the listen is on (-1: 'meter.center')
  bool _meter_timed = false;         // the listen is a timed one (for a chosen meter)
  uint32_t _meter_timed_tries = 0, _meter_last_win = 1000;
  uint8_t _meter_search_ch[3] = {};
  bool meterWanted(uint32_t id) const;
  bool meterAll() const;
  bool handleMeterCommand(const char* command, char* reply);
  bool isMeterChannel(int idx) const;
  void describePlane(const Plane& p, char* out, size_t n);
  bool weatherShown(const wxsensor::Reading& r) const;
  void showWeather(const char* text, int8_t snr_x4);
  mesh::Radio::FskListen weatherListen(uint8_t proto) const;

  // One block of RAM for the features that never run together: the listens (one at a time) and a clone
  // copy (which pauses them). The one on holds it (helpers/SharedBlock.h); claimed and released in each
  // feature's apply*(), which MyMeshListens.cpp runs. A feature whose state accessor gives NULL doesn't
  // hold it: its lists are empty.
  enum : uint8_t { HOLD_AIR = 1, HOLD_METAR, HOLD_METER, HOLD_WX, HOLD_MT, HOLD_CLONE };
  SharedBlock<MaxSize<AirState, MetarState, MeterState, wxsensor::Tracker, meshtastic::Receiver, CloneState>::value> _shared;
  void reclaimListens();
};

extern MyMesh the_mesh;
