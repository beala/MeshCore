// Fuzzes the contact chunk reader (ContactChunks.cpp): check() on a whole chunk file, fromRecord() on
// each slot it accepts, and unpack()/pack() of staged records (FsSwitch.cpp's one-copy stage).
// Byte 0: the chunk index asked for. Byte 1 bit 0: fix the chunk's SHA-256 up first, so the fuzzer gets
// past the hash to the slots. The rest: the chunk file (cut or zero-padded to CHUNK_FILE_SIZE), and
// after it, packed records.
#include <RNG.h>   // first: MeshCore.h #defines SEED_SIZE, which RNG.h uses as a name
#include <helpers/ContactChunks.h>
#include <helpers/ContactInfo.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

// Identity.cpp links the key code, which wants rweather's RNG; nothing here makes keys
RNGClass::RNGClass() { }
RNGClass::~RNGClass() { }
void RNGClass::rand(uint8_t* data, size_t len) { memset(data, 0, len); }
RNGClass RNG;

// FUZZ_WRITE_SEEDS=<dir>: well-formed inputs (chunks of 0, 3 and 25 contacts built by buildHeader,
// then packed records), so the fuzzer starts past the magic, the index and the hash
extern "C" int LLVMFuzzerInitialize(int*, char***) {
  const char* dir = getenv("FUZZ_WRITE_SEEDS");
  if (!dir) return 0;
  static const uint8_t counts[] = { 0, 3, SLOTS_PER_CHUNK };
  for (int s = 0; s < 3; s++) {
    static uint8_t buf[2 + CHUNK_FILE_SIZE + 4 * contactchunks::PACKED_MAX];
    memset(buf, 0, sizeof(buf));
    uint8_t index = (uint8_t) (s * 5);
    buf[0] = index;
    buf[1] = (uint8_t) (s & 1);   // the hash is right either way; mode 1 recomputes it
    uint8_t* recs = buf + 2 + CONTACT_RECORD_SIZE;
    for (int i = 0; i < counts[s]; i++) {
      uint8_t* r = recs + i * CONTACT_RECORD_SIZE;
      for (int k = 0; k < 32; k++) r[k] = (uint8_t) (i * 7 + k * 13 + s);
      snprintf((char*) r + 32, 32, "seed contact %d", i);
      r[66] = (uint8_t) (i % 4);   // type
      r[72] = (uint8_t) (i % 3);   // out_path_len
    }
    ChunkHeader h;
    contactchunks::buildHeader(h, index, recs, counts[s]);
    memcpy(buf + 2, &h, sizeof(h));
    size_t len = 2 + CHUNK_FILE_SIZE;
    for (int i = 0; i < counts[s] && i < 4; i++) len += contactchunks::pack(recs + i * CONTACT_RECORD_SIZE, buf + len);
    char path[512];
    snprintf(path, sizeof(path), "%s/seed_%d", dir, s);
    FILE* f = fopen(path, "wb");
    if (f) { fwrite(buf, 1, len, f); fclose(f); }
  }
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) return 0;
  uint8_t index = data[0], mode = data[1];
  data += 2; size -= 2;

  static uint8_t chunk[CHUNK_FILE_SIZE];
  size_t n = size < sizeof(chunk) ? size : sizeof(chunk);
  memset(chunk, 0, sizeof(chunk));
  memcpy(chunk, data, n);
  if (mode & 1) {   // a correct hash over whatever the header and slots say
    ChunkHeader h;
    memcpy(&h, chunk, sizeof(h));
    memset(h.sha256, 0, sizeof(h.sha256));
    contactchunks::Hasher hs;
    hs.add((const uint8_t*) &h, sizeof(h));
    hs.add(chunk + sizeof(h), (size_t) SLOTS_PER_CHUNK * CONTACT_RECORD_SIZE);
    hs.finish(h.sha256);
    memcpy(chunk, &h, sizeof(h));
  }
  int valid = contactchunks::check(chunk, index);
  if (valid > SLOTS_PER_CHUNK) abort();
  if (valid >= 0) {
    const ChunkHeader* h = (const ChunkHeader*) chunk;
    for (int i = 0; i < SLOTS_PER_CHUNK; i++) {
      if (h->tombstones[i] != 0) continue;
      ContactInfo c = ContactInfo();
      contactchunks::fromRecord(chunk + (size_t) (i + 1) * CONTACT_RECORD_SIZE, c);
      if (strlen(c.name) >= sizeof(c.name)) abort();
      uint8_t back[CONTACT_RECORD_SIZE];
      contactchunks::toRecord(c, back);
    }
  }

  // packed records after the chunk: unpack, pack again, and the bytes must agree
  const uint8_t* p = data + n;
  uint32_t left = (uint32_t) (size - n);
  while (left > 0) {
    uint8_t rec[CONTACT_RECORD_SIZE];
    uint32_t used = contactchunks::unpack(p, left, rec);
    if (used == 0) break;
    if (used > left || used > contactchunks::PACKED_MAX) abort();
    uint8_t again[contactchunks::PACKED_MAX], rec2[CONTACT_RECORD_SIZE];
    uint32_t plen = contactchunks::pack(rec, again);
    if (plen > contactchunks::PACKED_MAX) abort();
    if (contactchunks::unpack(again, plen, rec2) != plen || memcmp(rec, rec2, sizeof(rec)) != 0) abort();
    p += used; left -= used;
  }
  return 0;
}
