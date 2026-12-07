#pragma once

#include <stdint.h>
#include <stddef.h>

// Reads a littlefs version 1 filesystem straight from memory-mapped flash, without littlefs's code.
// Used once per radio, at the switch to littlefs 2 (docs/littlefs2_plan.md): the old files are read
// from here and written into the new filesystem, so the switch never has to change the old one in place.
// Read-only. The format follows littlefs 1.7 (BSD-3-Clause, Arm Limited): metadata pairs, entries, and
// files as CTZ skip-lists.
class Lfs1Reader {
public:
  enum { TYPE_REG = 0x11, TYPE_DIR = 0x22 };
  struct Info { uint8_t type; uint32_t size; char name[64]; };

  Lfs1Reader(const uint8_t* base, uint32_t block_size, uint32_t block_count)
    : _base(base), _bs(block_size), _bc(block_count) { _root[0] = _root[1] = 0xFFFFFFFF; }

  // Finds the superblock and root. false: not a version 1 filesystem with this geometry.
  bool mount();

  // 0 and *info filled, or a negative error.
  int stat(const char* path, Info* info);
  // Reads up to len bytes of a file from pos. Returns the count read, or a negative error.
  int read(const char* path, uint32_t pos, uint8_t* buf, uint32_t len);
  // Calls cb for each entry of a folder ("/" for the root); cb returns false to stop.
  // Returns how many entries were seen, or a negative error.
  int list(const char* dir, bool (*cb)(void* ctx, const Info& info), void* ctx);

  enum { ERR_CORRUPT = -84, ERR_NOENT = -2, ERR_NOTDIR = -20, ERR_ISDIR = -21, ERR_INVAL = -22 };

private:
  struct Dir {
    uint32_t pair[2];
    uint32_t rev, size;    // size: bit 31 = the folder continues in tail
    uint32_t tail[2];
    uint32_t off;
    uint32_t hops = 0;     // tails followed: a corrupt image can loop them
  };
  struct Entry {
    uint8_t type, elen, alen, nlen;
    uint32_t u0, u1;       // file: head, size; folder: pair
    uint32_t off;          // in the block of dir.pair[0]
  };

  const uint8_t* _base;
  uint32_t _bs, _bc;
  uint32_t _root[2];

  const uint8_t* block(uint32_t b) const { return b < _bc ? _base + (size_t) b * _bs : NULL; }
  static uint32_t le32(const uint8_t* p) {
    return (uint32_t) p[0] | ((uint32_t) p[1] << 8) | ((uint32_t) p[2] << 16) | ((uint32_t) p[3] << 24);
  }
  int fetch(Dir& dir, const uint32_t pair[2]);
  int next(Dir& dir, Entry& e);
  int find(const char* path, Dir& dir, Entry& e);
  int ctzFind(uint32_t head, uint32_t size, uint32_t pos, uint32_t& blk, uint32_t& off);
  uint32_t ctzIndex(uint32_t& off) const;
};
