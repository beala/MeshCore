#pragma once

#include <stdint.h>
#include <stddef.h>

// A spare copy of the files a radio must not lose (its key, its settings, its channels), kept in raw
// flash outside every filesystem. When a filesystem is formatted (a power cut in the middle of a save
// can cause that on the nRF52, see docs/littlefs2_plan.md), the files come back from here at boot.
//
// Two copies take turns. Each copy is the files, one after another, then a header at its end with a
// sequence number and a CRC. The header is written last, so a power cut while one copy is written
// leaves that copy failing its CRC and the other one standing. The newest copy that passes is used.
//
// Entry layout: fs (1), path length (1), data length (2, little-endian), path, data, zero padding to 4.
class KeyVault {
public:
  struct Flash {   // the vault's flash, memory-mapped for reading
    virtual const uint8_t* map(uint32_t addr) = 0;
    virtual bool write(uint32_t addr, const void* src, uint32_t len) = 0;   // erases as it needs to
    virtual void flush() = 0;
    virtual ~Flash() {}
  };
  struct Files {   // the filesystems; fs is an index the caller chooses (0 = main, 1 = second)
    virtual bool exists(uint8_t fs, const char* path) = 0;
    virtual int32_t open(uint8_t fs, const char* path) = 0;   // its size, or -1; one file open at a time
    virtual int read(uint8_t* buf, int len) = 0;
    virtual void close() = 0;
    virtual bool create(uint8_t fs, const char* path, const uint8_t* data, uint32_t len) = 0;
    virtual ~Files() {}
  };
  struct Entry { uint8_t fs; const char* path; };

  static const uint32_t MAGIC = 0x544C564B;   // "KVLT"
  static const uint32_t HEADER_SIZE = 16;
  static const int MAX_PATH = 40;

  // copies: 2 (each save leaves the previous copy standing), or 1 for a one-off store that the caller
  // checks before it relies on it (the switch to littlefs 2 stages files this way, FsSwitch.cpp): a cut
  // during a save then leaves no copy at all.
  KeyVault(Flash& flash, uint32_t base, uint32_t copy_size, int copies = 2)
    : _flash(flash), _base(base), _size(copy_size), _copies(copies == 1 ? 1 : 2) {}

  // Saves the listed files that exist, in order, leaving out any that don't fit, unless the newest copy
  // already holds exactly that. Nothing is written when none of them exist (a vault is never replaced by
  // an empty one). Returns 0 unchanged, 1 written, -1 the write didn't check out.
  int save(Files& files, const Entry* list, int n);

  // Writes back every saved file that is missing. Returns how many came back.
  int restoreMissing(Files& files);

  // A saved file's data, straight from flash. Returns its length, or -1 if it isn't saved.
  int find(uint8_t fs, const char* path, const uint8_t** data);

  // Calls fn for each saved file, in order, with its data straight from flash; fn returns false to stop.
  // Returns how many it was called for.
  typedef bool (*EntryFn)(void* ctx, uint8_t fs, const char* path, const uint8_t* data, uint32_t len);
  int forEach(EntryFn fn, void* ctx);

  // Forgets every copy (a factory reset). The next save starts again.
  void wipe();

  uint32_t seq();          // the newest copy's sequence number, 0 = no copy
  uint32_t usedBytes();    // the newest copy's file bytes (with entry headers), 0 = no copy

  static uint32_t crc32(uint32_t crc, const uint8_t* data, uint32_t len);   // start with 0

private:
  struct Header { uint32_t magic, seq, len, crc; };
  Flash& _flash;
  uint32_t _base, _size;
  int _copies;

  uint32_t copyAddr(int copy) const { return _base + (uint32_t)copy * _size; }
  bool readHeader(int copy, Header& h);
  int newest(Header* out = NULL);
  bool sizeEntry(Files& files, const Entry& e, uint32_t used, uint32_t& entry_len, int32_t& data_len);
};
