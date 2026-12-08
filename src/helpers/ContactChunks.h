#pragma once

// Contacts on disk as chunk files (/contacts3_00 to /contacts3_13), the format of upstream PR #2964 so a
// later upstream merge reads them: each chunk is a 152-byte header and 25 slots of one 152-byte contact
// record, 3952 bytes, one 4 KB littlefs block. A save rewrites only the chunks that changed, each one
// whole (write a temp file, then rename over), so a cut leaves every chunk either old or new.
//
// Header: magic 0xC047, version 1, chunk index, valid count, 25 tombstones (0 = slot holds a contact,
// 1 = empty), SHA-256 of the whole chunk with this field zeroed, 90 reserved zero bytes.
//
// The record is the one /contacts3 always used: public key 32, name 32, type, flags, unused, sync_since 4,
// out_path_len, last_advert_timestamp 4, out_path 64, lastmod 4, gps_lat 4, gps_lon 4.
//
// This file has no filesystem code (DataStore.cpp and FsSwitch.cpp do the reading and writing), so the
// native tests cover it.

#include <stdint.h>
#include <stddef.h>

#define CHUNK_MAGIC          0xC047
#define CHUNK_VERSION        1
#define SLOTS_PER_CHUNK      25
#define MAX_CHUNKS           14
#define CONTACT_RECORD_SIZE  152
#define CHUNK_FILE_SIZE      (CONTACT_RECORD_SIZE * (SLOTS_PER_CHUNK + 1))

struct ChunkHeader {
  uint16_t magic;
  uint8_t  version;
  uint8_t  chunk_index;
  uint8_t  valid_count;
  uint8_t  tombstones[SLOTS_PER_CHUNK];
  uint8_t  sha256[32];
  uint8_t  reserved[90];
};
static_assert(sizeof(ChunkHeader) == CONTACT_RECORD_SIZE, "chunk header is one record long");

struct ContactInfo;

namespace contactchunks {

// "/contacts3_07"
void chunkName(char* buf, size_t n, int chunk);

// The record for a contact, and back. fromRecord leaves the parts the record doesn't hold as they were.
void toRecord(const ContactInfo& c, uint8_t rec[CONTACT_RECORD_SIZE]);
void fromRecord(const uint8_t rec[CONTACT_RECORD_SIZE], ContactInfo& c);

// Builds the header of a chunk holding 'count' records in its first slots (the rest empty, zero bytes),
// SHA-256 included. records: count records, back to back.
void buildHeader(ChunkHeader& h, uint8_t chunk_index, const uint8_t* records, uint8_t count);

// Checks a whole chunk (CHUNK_FILE_SIZE bytes). Returns its valid count, or -1 when it doesn't check out.
int check(const uint8_t* chunk, uint8_t chunk_index);

// Streaming versions, for when a whole chunk isn't in RAM: feed the header (with its sha256 zeroed)
// and then all 25 slots in order.
struct Hasher {
  alignas(8) uint8_t state[160];   // the SHA256 object, kept here so this header needs no crypto headers
  Hasher();
  ~Hasher();
  void reset();   // start again
  void add(const uint8_t* data, size_t len);
  void finish(uint8_t out[32]);
};

// A record with the empty tail of its name and out_path left out (58 to 154 bytes), for staging the
// contacts in the little spare flash some boards have (FsSwitch.cpp). Returns the packed length.
uint32_t pack(const uint8_t rec[CONTACT_RECORD_SIZE], uint8_t* out);
// The record back from packed bytes; returns how many bytes it used, 0 if 'avail' is too short or the
// bytes are bad.
uint32_t unpack(const uint8_t* in, uint32_t avail, uint8_t rec[CONTACT_RECORD_SIZE]);
static const uint32_t PACKED_MAX = CONTACT_RECORD_SIZE + 2;

}
