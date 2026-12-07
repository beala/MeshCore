#include <gtest/gtest.h>
#include <cstring>
#include <ed_25519.h>

#include "Dispatcher.cpp"
#include "Mesh.cpp"
// AdvertDataHelpers.cpp is in the native build_src_filter
#include "helpers/BaseChatMesh.cpp"

void StrHelper::strncpy(char* dest, const char* src, size_t buf_sz) {
  if (buf_sz == 0) return;
  std::strncpy(dest, src, buf_sz - 1);
  dest[buf_sz - 1] = 0;
}

namespace mesh {

Identity::Identity() {
  memset(pub_key, 0, sizeof(pub_key));
}

bool Identity::verify(const uint8_t*, const uint8_t*, int) const {
  return true;
}

LocalIdentity::LocalIdentity() : Identity() {
  memset(prv_key, 0, sizeof(prv_key));
}

void LocalIdentity::sign(uint8_t* sig, const uint8_t*, int) const {
  memset(sig, 0, SIGNATURE_SIZE);
}

void LocalIdentity::calcSharedSecret(uint8_t* secret, const uint8_t* other_pub_key) const {
  ed25519_key_exchange(secret, other_pub_key, prv_key);
}

}  // namespace mesh

namespace {

class DummyRadio : public mesh::Radio {
public:
  int recvRaw(uint8_t*, int) override { return 0; }
  uint32_t getEstAirtimeFor(int) override { return 10; }
  float packetScore(float, int) override { return 1.0f; }
  bool startSendRaw(const uint8_t*, int) override { return true; }
  bool isSendComplete() override { return true; }
  void onSendFinished() override {}
  bool isInRecvMode() const override { return true; }
};

class DummyMillisecondClock : public mesh::MillisecondClock {
public:
  unsigned long getMillis() override { return 1000; }
};

class DummyRNG : public mesh::RNG {
public:
  void random(uint8_t* dest, size_t len) override { memset(dest, 0x42, len); }
};

class DummyRTCClock : public mesh::RTCClock {
  uint32_t _now = 1700000000;
public:
  uint32_t getCurrentTime() override { return _now; }
  void setCurrentTime(uint32_t time) override { _now = time; }
};

class DummyPacketManager : public mesh::PacketManager {
public:
  mesh::Packet* allocNew() override { return nullptr; }
  void free(mesh::Packet*) override {}
  void queueOutbound(mesh::Packet*, uint8_t, uint32_t) override {}
  mesh::Packet* getNextOutbound(uint32_t) override { return nullptr; }
  int getOutboundCount(uint32_t) const override { return 0; }
  int getOutboundTotal() const override { return 0; }
  int getFreeCount() const override { return 16; }
  mesh::Packet* getOutboundByIdx(int) override { return nullptr; }
  mesh::Packet* removeOutboundByIdx(int) override { return nullptr; }
  void queueInbound(mesh::Packet*, uint32_t) override {}
  mesh::Packet* getNextInbound(uint32_t) override { return nullptr; }
};

class DummyMeshTables : public mesh::MeshTables {
public:
  bool wasSeen(const mesh::Packet*) override { return false; }
  void markSeen(const mesh::Packet*) override {}
  void clear(const mesh::Packet*) override {}
};

class TestChatMesh : public BaseChatMesh {
public:
  int saves = 0;
  uint32_t saved_at = 0;
  TestChatMesh(mesh::Radio& radio, mesh::MillisecondClock& ms, mesh::RNG& rng,
               mesh::RTCClock& rtc, mesh::PacketManager& mgr, mesh::MeshTables& tables)
      : BaseChatMesh(radio, ms, rng, rtc, mgr, tables) {}

  void onDiscoveredContact(ContactInfo&, bool, uint8_t, const uint8_t*) override {}
  ContactInfo* processAck(const uint8_t*) override { return nullptr; }
  void onContactPathUpdated(const ContactInfo&) override {}
  void onMessageRecv(const ContactInfo&, mesh::Packet*, uint32_t, const char*) override {}
  void onCommandDataRecv(const ContactInfo&, mesh::Packet*, uint32_t, const char*) override {}
  void onCLICommandRecv(const ContactInfo&, mesh::Packet*, uint32_t, const char*, char*) override {}
  void onSignedMessageRecv(const ContactInfo&, mesh::Packet*, uint32_t, const uint8_t*, const char*) override {}
  void onChannelMessageRecv(const mesh::GroupChannel&, mesh::Packet*, uint32_t, const char*) override {}
  uint8_t onContactRequest(const ContactInfo&, uint32_t, const uint8_t*, uint8_t, uint8_t*) override { return 0; }
  void onContactResponse(const ContactInfo&, const uint8_t*, uint8_t) override {}
  uint32_t calcFloodTimeoutMillisFor(uint32_t) const override { return 1000; }
  uint32_t calcDirectTimeoutMillisFor(uint32_t, uint8_t) const override { return 1000; }
  void onSendTimeout() override {}

  bool putBlobByKey(const uint8_t[], int, const uint8_t[], int) override {
    saves++; saved_at = getRTCClock()->getCurrentTime(); return true;
  }
  uint32_t getBlobSavedAt(const uint8_t[], int) override { return saved_at; }
  using BaseChatMesh::advertCopyDue;
  using BaseChatMesh::advert_changed_contact;
  using BaseChatMesh::ADVERT_COPY_REFRESH_SECS;

  void advert(const mesh::Identity& id, uint32_t ts, const char* name, double lat = 0, double lon = 0, bool loc = false) {
    uint8_t app[MAX_ADVERT_DATA_SIZE];
    AdvertDataBuilder b = loc ? AdvertDataBuilder(ADV_TYPE_CHAT, name, lat, lon) : AdvertDataBuilder(ADV_TYPE_CHAT, name);
    int len = b.encodeTo(app);
    mesh::Packet pkt;
    pkt.header = ROUTE_TYPE_FLOOD | (PAYLOAD_TYPE_ADVERT << PH_TYPE_SHIFT);
    pkt.path_len = 0;
    pkt.payload_len = 0;
    onAdvertRecv(&pkt, id, ts, app, len);
  }
};

struct Fixture {
  DummyRadio radio;
  DummyMillisecondClock ms;
  DummyRNG rng;
  DummyRTCClock rtc;
  DummyPacketManager mgr;
  DummyMeshTables tables;
  TestChatMesh chat{radio, ms, rng, rtc, mgr, tables};
  mesh::Identity alice;
  Fixture() { memset(alice.pub_key, 0x11, PUB_KEY_SIZE); rtc.setCurrentTime(1800000000); }
};

}  // namespace

TEST(AdvertCopy, DueRules) {
  const uint32_t now = 1800000000, week = TestChatMesh::ADVERT_COPY_REFRESH_SECS;
  EXPECT_TRUE(TestChatMesh::advertCopyDue(true, now, now));            // something changed
  EXPECT_TRUE(TestChatMesh::advertCopyDue(false, 0, now));             // no copy
  EXPECT_FALSE(TestChatMesh::advertCopyDue(false, now - 60, now));     // fresh and unchanged
  EXPECT_FALSE(TestChatMesh::advertCopyDue(false, now - week + 1, now));
  EXPECT_TRUE(TestChatMesh::advertCopyDue(false, now - week, now));    // a week old
  EXPECT_TRUE(TestChatMesh::advertCopyDue(false, now + 100, now));     // clock went back
}

TEST(AdvertCopy, SavedForNewContactThenOnlyOnChangeOrAge) {
  Fixture f;
  f.chat.advert(f.alice, 1000, "alice");
  EXPECT_EQ(f.chat.saves, 1);                     // new contact
  for (int i = 1; i <= 20; i++) {                 // the same advert, re-signed, every 3 h
    f.rtc.setCurrentTime(1800000000 + i * 3 * 3600);
    f.chat.advert(f.alice, 1000 + i, "alice");
  }
  EXPECT_EQ(f.chat.saves, 1);                     // 60 h, nothing changed: no saves
  f.chat.advert(f.alice, 2000, "alice2");
  EXPECT_EQ(f.chat.saves, 2);                     // name changed
  f.chat.advert(f.alice, 2001, "alice2", 45.5, -122.6, true);
  EXPECT_EQ(f.chat.saves, 3);                     // location added
  f.chat.advert(f.alice, 2002, "alice2", 45.5, -122.6, true);
  EXPECT_EQ(f.chat.saves, 3);                     // same location
  f.chat.advert(f.alice, 2003, "alice2", 45.6, -122.6, true);
  EXPECT_EQ(f.chat.saves, 4);                     // moved
  f.rtc.setCurrentTime(f.chat.saved_at + TestChatMesh::ADVERT_COPY_REFRESH_SECS);
  f.chat.advert(f.alice, 2004, "alice2", 45.6, -122.6, true);
  EXPECT_EQ(f.chat.saves, 5);                     // a week old
}

TEST(AdvertCopy, ChangeFlagForContactSaves) {
  // advert_changed_contact tells the companion to save soon (true) or within the hour (false)
  Fixture f;
  f.chat.advert(f.alice, 1000, "alice");
  EXPECT_TRUE(f.chat.advert_changed_contact);     // added
  f.chat.advert(f.alice, 1001, "alice");
  EXPECT_FALSE(f.chat.advert_changed_contact);    // only timestamps
  f.chat.advert(f.alice, 1002, "alicia");
  EXPECT_TRUE(f.chat.advert_changed_contact);     // renamed
  f.chat.advert(f.alice, 1003, "alicia", 1.0, 2.0, true);
  EXPECT_TRUE(f.chat.advert_changed_contact);     // position
  f.chat.advert(f.alice, 1004, "alicia", 1.0, 2.0, true);
  EXPECT_FALSE(f.chat.advert_changed_contact);
}

TEST(AdvertCopy, ReplayedAdvertNotSaved) {
  Fixture f;
  f.chat.advert(f.alice, 1000, "alice");
  f.chat.advert(f.alice, 999, "mallory");         // older timestamp: rejected before anything is saved
  EXPECT_EQ(f.chat.saves, 1);
}

TEST(AdvertCopy, HostWithoutSaveTimesSavesEveryAdvert) {
  // getBlobSavedAt() returning 0 (no copy / not known, e.g. ESP32 one-file-per-key blobs) keeps the old behaviour
  EXPECT_TRUE(TestChatMesh::advertCopyDue(false, 0, 1800000000));
}
int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
