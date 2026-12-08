#include "ContactChunks.h"
#include "ContactInfo.h"
#include <SHA256.h>
#include <new>
#include <stdio.h>
#include <string.h>

namespace contactchunks {

static_assert(sizeof(SHA256) <= sizeof(((Hasher*) 0)->state), "Hasher::state holds a SHA256");

void chunkName(char* buf, size_t n, int chunk) { snprintf(buf, n, "/contacts3_%02d", chunk); }

// record offsets
enum { R_KEY = 0, R_NAME = 32, R_TYPE = 64, R_FLAGS = 65, R_UNUSED = 66, R_SYNC = 67, R_PATHLEN = 71,
       R_ADVERT = 72, R_PATH = 76, R_LASTMOD = 140, R_LAT = 144, R_LON = 148 };

void toRecord(const ContactInfo& c, uint8_t rec[CONTACT_RECORD_SIZE]) {
  memcpy(rec + R_KEY, c.id.pub_key, 32);
  memcpy(rec + R_NAME, c.name, 32);
  rec[R_TYPE] = c.type;
  rec[R_FLAGS] = c.flags;
  rec[R_UNUSED] = 0;
  memcpy(rec + R_SYNC, &c.sync_since, 4);
  rec[R_PATHLEN] = c.out_path_len;
  memcpy(rec + R_ADVERT, &c.last_advert_timestamp, 4);
  memcpy(rec + R_PATH, c.out_path, 64);
  memcpy(rec + R_LASTMOD, &c.lastmod, 4);
  memcpy(rec + R_LAT, &c.gps_lat, 4);
  memcpy(rec + R_LON, &c.gps_lon, 4);
}

void fromRecord(const uint8_t rec[CONTACT_RECORD_SIZE], ContactInfo& c) {
  c.id = mesh::Identity(rec + R_KEY);
  memcpy(c.name, rec + R_NAME, 32);
  c.name[sizeof(c.name) - 1] = 0;   // a damaged record can't run the name on into the next field
  c.type = rec[R_TYPE];
  c.flags = rec[R_FLAGS];
  memcpy(&c.sync_since, rec + R_SYNC, 4);
  c.out_path_len = rec[R_PATHLEN];
  memcpy(&c.last_advert_timestamp, rec + R_ADVERT, 4);
  memcpy(c.out_path, rec + R_PATH, 64);
  memcpy(&c.lastmod, rec + R_LASTMOD, 4);
  memcpy(&c.gps_lat, rec + R_LAT, 4);
  memcpy(&c.gps_lon, rec + R_LON, 4);
  c.shared_secret_valid = false;
}

Hasher::Hasher() { new (state) SHA256(); }
Hasher::~Hasher() { ((SHA256*) state)->~SHA256(); }
void Hasher::reset() { ((SHA256*) state)->reset(); }
void Hasher::add(const uint8_t* data, size_t len) { ((SHA256*) state)->update(data, len); }
void Hasher::finish(uint8_t out[32]) { ((SHA256*) state)->finalize(out, 32); }

static void headerFields(ChunkHeader& h, uint8_t chunk_index, uint8_t count) {
  memset(&h, 0, sizeof(h));
  h.magic = CHUNK_MAGIC;
  h.version = CHUNK_VERSION;
  h.chunk_index = chunk_index;
  h.valid_count = count;
  for (int i = 0; i < SLOTS_PER_CHUNK; i++) h.tombstones[i] = i < count ? 0 : 1;
}

void buildHeader(ChunkHeader& h, uint8_t chunk_index, const uint8_t* records, uint8_t count) {
  if (count > SLOTS_PER_CHUNK) count = SLOTS_PER_CHUNK;
  headerFields(h, chunk_index, count);
  Hasher hs;
  hs.add((const uint8_t*) &h, sizeof(h));
  hs.add(records, (size_t) count * CONTACT_RECORD_SIZE);
  static const uint8_t zero[CONTACT_RECORD_SIZE] = { 0 };
  for (int i = count; i < SLOTS_PER_CHUNK; i++) hs.add(zero, sizeof(zero));
  hs.finish(h.sha256);
}

int check(const uint8_t* chunk, uint8_t chunk_index) {
  ChunkHeader h;
  memcpy(&h, chunk, sizeof(h));
  if (h.magic != CHUNK_MAGIC || h.version != CHUNK_VERSION || h.chunk_index != chunk_index) return -1;
  int n = 0;
  for (int i = 0; i < SLOTS_PER_CHUNK; i++) if (h.tombstones[i] == 0) n++;
  if (n != h.valid_count) return -1;
  uint8_t want[32];
  memcpy(want, h.sha256, 32);
  memset(h.sha256, 0, 32);
  uint8_t got[32];
  Hasher hs;
  hs.add((const uint8_t*) &h, sizeof(h));
  hs.add(chunk + sizeof(h), (size_t) SLOTS_PER_CHUNK * CONTACT_RECORD_SIZE);
  hs.finish(got);
  return memcmp(want, got, 32) == 0 ? n : -1;
}

static uint8_t usedLen(const uint8_t* p, uint8_t len) {
  while (len > 0 && p[len - 1] == 0) len--;
  return len;
}

uint32_t pack(const uint8_t rec[CONTACT_RECORD_SIZE], uint8_t* out) {
  uint8_t n = usedLen(rec + R_NAME, 32), p = usedLen(rec + R_PATH, 64);
  uint32_t o = 0;
  memcpy(out + o, rec, R_NAME); o += R_NAME;
  out[o++] = n;
  memcpy(out + o, rec + R_NAME, n); o += n;
  memcpy(out + o, rec + R_TYPE, R_PATH - R_TYPE); o += R_PATH - R_TYPE;
  out[o++] = p;
  memcpy(out + o, rec + R_PATH, p); o += p;
  memcpy(out + o, rec + R_LASTMOD, CONTACT_RECORD_SIZE - R_LASTMOD); o += CONTACT_RECORD_SIZE - R_LASTMOD;
  return o;
}

uint32_t unpack(const uint8_t* in, uint32_t avail, uint8_t rec[CONTACT_RECORD_SIZE]) {
  memset(rec, 0, CONTACT_RECORD_SIZE);
  uint32_t o = 0;
  if (avail < R_NAME + 1) return 0;
  memcpy(rec, in, R_NAME); o += R_NAME;
  uint8_t n = in[o++];
  if (n > 32 || avail < o + n + (R_PATH - R_TYPE) + 1) return 0;
  memcpy(rec + R_NAME, in + o, n); o += n;
  memcpy(rec + R_TYPE, in + o, R_PATH - R_TYPE); o += R_PATH - R_TYPE;
  uint8_t p = in[o++];
  if (p > 64 || avail < o + p + (CONTACT_RECORD_SIZE - R_LASTMOD)) return 0;
  memcpy(rec + R_PATH, in + o, p); o += p;
  memcpy(rec + R_LASTMOD, in + o, CONTACT_RECORD_SIZE - R_LASTMOD); o += CONTACT_RECORD_SIZE - R_LASTMOD;
  return o;
}

}
