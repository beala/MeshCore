// Contact chunk files (helpers/ContactChunks.h): the on-disk format of upstream PR #2964, checked
// against a hash computed outside this code (Python hashlib), and the packed form the littlefs 2 switch
// stages contacts in. Runs against the real rweather SHA256: pio test -e native_crypto
#include <gtest/gtest.h>
#include <random>
#include <vector>
#include <cstring>
#include "helpers/ContactInfo.h"
#include "helpers/ContactChunks.cpp"

using namespace contactchunks;

namespace {

std::vector<uint8_t> H(const char* hex) {
  std::vector<uint8_t> v;
  for (const char* p = hex; p[0] && p[1]; p += 2) { unsigned b; sscanf(p, "%2x", &b); v.push_back((uint8_t) b); }
  return v;
}

// record i, byte j = (i*7 + j*13 + 1) & 0xFF, as the Python reference built them
std::vector<uint8_t> refRecords(int n) {
  std::vector<uint8_t> r(n * CONTACT_RECORD_SIZE);
  for (int i = 0; i < n; i++)
    for (int j = 0; j < CONTACT_RECORD_SIZE; j++) r[i * CONTACT_RECORD_SIZE + j] = (uint8_t) ((i * 7 + j * 13 + 1) & 0xFF);
  return r;
}

std::vector<uint8_t> chunkOf(uint8_t index, const std::vector<uint8_t>& recs, int n) {
  std::vector<uint8_t> c(CHUNK_FILE_SIZE, 0);
  ChunkHeader h;
  buildHeader(h, index, recs.data(), (uint8_t) n);
  memcpy(c.data(), &h, sizeof(h));
  if (n) memcpy(c.data() + sizeof(h), recs.data(), n * CONTACT_RECORD_SIZE);
  return c;
}

// a record that looks like a real contact: name and path with zero tails of random length
void randomRecord(std::mt19937& rng, uint8_t rec[CONTACT_RECORD_SIZE]) {
  for (int i = 0; i < CONTACT_RECORD_SIZE; i++) rec[i] = (uint8_t) rng();
  int name = rng() % 33, path = rng() % 65;
  memset(rec + 32 + name, 0, 32 - name);
  memset(rec + 76 + path, 0, 64 - path);
  if (rng() % 4 == 0) memset(rec + 32, 0, 32);
  if (rng() % 4 == 0) memset(rec + 76, 0, 64);
}

}

TEST(ContactChunks, HeaderHashMatchesReference) {
  auto recs = refRecords(2);
  auto c = chunkOf(3, recs, 2);
  EXPECT_EQ(H("1fef6fe16cb4cb4524f906dbc3a3ae2e4511e6588404914c775e101d0d093cc1"),
            std::vector<uint8_t>(c.begin() + 30, c.begin() + 62));
  EXPECT_EQ(0xC047, c[0] | (c[1] << 8));
  EXPECT_EQ(1, c[2]);
  EXPECT_EQ(3, c[3]);
  EXPECT_EQ(2, c[4]);
  for (int k = 0; k < SLOTS_PER_CHUNK; k++) EXPECT_EQ(k < 2 ? 0 : 1, c[5 + k]);
  for (int k = 62; k < CONTACT_RECORD_SIZE; k++) EXPECT_EQ(0, c[k]);   // reserved
}

TEST(ContactChunks, CheckAcceptsGoodAndRejectsBad) {
  for (int n : { 0, 1, 2, 24, 25 }) {
    auto recs = refRecords(n);
    auto c = chunkOf(5, recs, n);
    EXPECT_EQ(n, check(c.data(), 5)) << n;
    EXPECT_EQ(-1, check(c.data(), 4)) << n;   // another chunk's index
  }
  auto recs = refRecords(10);
  auto c = chunkOf(1, recs, 10);
  for (size_t at : { (size_t) 0, (size_t) 2, (size_t) 4, (size_t) 6, (size_t) 40, (size_t) 100, (size_t) 152,
                     (size_t) 152 * 9 + 3, (size_t) 152 * 20, (size_t) CHUNK_FILE_SIZE - 1 }) {
    auto bad = c;
    bad[at] ^= 0x40;
    EXPECT_EQ(-1, check(bad.data(), 1)) << at;
  }
}

TEST(ContactChunks, StreamingHasherMatches) {
  auto recs = refRecords(7);
  auto c = chunkOf(2, recs, 7);
  std::vector<uint8_t> zeroed = c;
  memset(zeroed.data() + 30, 0, 32);
  Hasher h;
  size_t off = 0;
  std::mt19937 rng(1);
  while (off < zeroed.size()) {   // fed in pieces of any size
    size_t n = 1 + rng() % 300;
    if (n > zeroed.size() - off) n = zeroed.size() - off;
    h.add(zeroed.data() + off, n);
    off += n;
  }
  uint8_t out[32];
  h.finish(out);
  EXPECT_EQ(0, memcmp(out, c.data() + 30, 32));
}

TEST(ContactChunks, RecordRoundTrip) {
  std::mt19937 rng(7);
  for (int t = 0; t < 200; t++) {
    uint8_t rec[CONTACT_RECORD_SIZE], back[CONTACT_RECORD_SIZE];
    randomRecord(rng, rec);
    rec[66] = 0;   // the unused byte is always written as 0
    rec[32 + 31] = 0;   // a saved name always ends inside its 32 bytes
    ContactInfo c = ContactInfo();
    fromRecord(rec, c);
    toRecord(c, back);
    EXPECT_EQ(0, memcmp(rec, back, CONTACT_RECORD_SIZE)) << t;
  }
}

TEST(ContactChunks, DamagedNameStillEnds) {
  uint8_t rec[CONTACT_RECORD_SIZE];
  memset(rec, 'A', sizeof(rec));   // no NUL anywhere in the name or after it
  ContactInfo c = ContactInfo();
  fromRecord(rec, c);
  EXPECT_EQ(31u, strlen(c.name));
}

TEST(ContactChunks, PackRoundTrip) {
  std::mt19937 rng(11);
  std::vector<uint8_t> stream;
  std::vector<std::vector<uint8_t>> recs;
  for (int t = 0; t < 500; t++) {
    std::vector<uint8_t> rec(CONTACT_RECORD_SIZE);
    randomRecord(rng, rec.data());
    uint8_t pk[PACKED_MAX];
    uint32_t l = pack(rec.data(), pk);
    ASSERT_GE(l, 58u);
    ASSERT_LE(l, PACKED_MAX);
    stream.insert(stream.end(), pk, pk + l);
    recs.push_back(rec);
  }
  uint32_t off = 0;
  for (size_t i = 0; i < recs.size(); i++) {
    uint8_t back[CONTACT_RECORD_SIZE];
    uint32_t used = unpack(stream.data() + off, (uint32_t) (stream.size() - off), back);
    ASSERT_GT(used, 0u) << i;
    EXPECT_EQ(0, memcmp(recs[i].data(), back, CONTACT_RECORD_SIZE)) << i;
    off += used;
  }
  EXPECT_EQ(stream.size(), off);
}

TEST(ContactChunks, UnpackRejectsShortAndGarbage) {
  std::mt19937 rng(3);
  uint8_t rec[CONTACT_RECORD_SIZE], pk[PACKED_MAX], back[CONTACT_RECORD_SIZE];
  randomRecord(rng, rec);
  uint32_t l = pack(rec, pk);
  for (uint32_t a = 0; a < l; a++) EXPECT_EQ(0u, unpack(pk, a, back)) << a;
  for (int t = 0; t < 20000; t++) {   // anything at all: never reads past avail, never more than a record
    uint8_t junk[PACKED_MAX];
    for (auto& b : junk) b = (uint8_t) rng();
    uint32_t avail = rng() % (PACKED_MAX + 1);
    std::vector<uint8_t> exact(junk, junk + avail);
    uint32_t used = unpack(exact.data(), avail, back);
    EXPECT_LE(used, avail);
  }
}

// Identity.cpp (ed25519 keys) isn't built here; ContactInfo only needs its key bytes
mesh::Identity::Identity() { memset(pub_key, 0, sizeof(pub_key)); }

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
