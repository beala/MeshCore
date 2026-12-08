#include "Lfs1Reader.h"
#include <string.h>

// littlefs 1's CRC: CRC-32 (0xEDB88320) starting at 0xFFFFFFFF, no final inversion; a block checks out
// when the CRC over its header, entries and stored CRC comes to 0.
static uint32_t lfs1_crc(uint32_t crc, const uint8_t* data, uint32_t len) {
  static const uint32_t rtable[16] = {
    0x00000000, 0x1db71064, 0x3b6e20c8, 0x26d930ac, 0x76dc4190, 0x6b6b51f4, 0x4db26158, 0x5005713c,
    0xedb88320, 0xf00f9344, 0xd6d6a3e8, 0xcb61b38c, 0x9b64c2b0, 0x86d3d2d4, 0xa00ae278, 0xbdbdf21c,
  };
  for (uint32_t i = 0; i < len; i++) {
    crc = (crc >> 4) ^ rtable[(crc ^ (data[i] >> 0)) & 0xf];
    crc = (crc >> 4) ^ rtable[(crc ^ (data[i] >> 4)) & 0xf];
  }
  return crc;
}

static uint32_t popc(uint32_t a) { uint32_t n = 0; while (a) { a &= a - 1; n++; } return n; }
static uint32_t npw2(uint32_t a) { uint32_t r = 0; a -= 1; while (a) { a >>= 1; r++; } return r; }   // ceil(log2)
static uint32_t ctz32(uint32_t a) { uint32_t r = 0; while (!(a & 1)) { a >>= 1; r++; } return r; }  // a != 0

int Lfs1Reader::fetch(Dir& dir, const uint32_t pair[2]) {
  uint32_t tpair[2] = { pair[0], pair[1] };
  bool valid = false;
  for (int i = 0; i < 2; i++) {
    const uint8_t* b = block(tpair[i]);
    if (!b) continue;
    uint32_t rev = le32(b), size = le32(b + 4), sz = size & 0x7FFFFFFF;
    if (valid && (int32_t) (rev - dir.rev) < 0) continue;
    if (sz < 16 + 4 || sz > _bs) continue;
    if (lfs1_crc(0xFFFFFFFF, b, sz) != 0) continue;
    valid = true;
    dir.pair[0] = tpair[i];
    dir.pair[1] = tpair[(i + 1) % 2];
    dir.rev = rev;
    dir.size = size;
    dir.tail[0] = le32(b + 8);
    dir.tail[1] = le32(b + 12);
    dir.off = 16;
  }
  return valid ? 0 : ERR_CORRUPT;
}

int Lfs1Reader::next(Dir& dir, Entry& e) {
  while (dir.off + 12 > (dir.size & 0x7FFFFFFF) - 4) {
    if (!(dir.size & 0x80000000)) return ERR_NOENT;
    if (++dir.hops > _bc) return ERR_CORRUPT;   // more tails than blocks: a loop
    uint32_t tail[2] = { dir.tail[0], dir.tail[1] };
    int err = fetch(dir, tail);
    if (err) return err;
  }
  const uint8_t* b = block(dir.pair[0]) + dir.off;
  e.type = b[0]; e.elen = b[1]; e.alen = b[2]; e.nlen = b[3];
  e.u0 = le32(b + 4); e.u1 = le32(b + 8);
  e.off = dir.off;
  uint32_t esize = 4 + (uint32_t) e.elen + e.alen + e.nlen;
  if (dir.off + esize > (dir.size & 0x7FFFFFFF) - 4) return ERR_CORRUPT;
  dir.off += esize;
  return 0;
}

bool Lfs1Reader::mount() {
  if (_bs < 64 || !_bc) return false;
  Dir dir;
  const uint32_t sb[2] = { 0, 1 };
  if (fetch(dir, sb) != 0) return false;
  const uint8_t* b = block(dir.pair[0]) + 16;   // the superblock entry
  if (b[0] != 0x2E) return false;
  if (memcmp(b + 24, "littlefs", 8) != 0) return false;
  uint32_t bsize = le32(b + 12), bcount = le32(b + 16), version = le32(b + 20);
  if ((version >> 16) != 1 || bsize != _bs || bcount != _bc) return false;
  _root[0] = le32(b + 4);
  _root[1] = le32(b + 8);
  Dir root;
  return fetch(root, _root) == 0;
}

// Finds path. For a folder, e describes it (the root: type DIR, pair = root).
int Lfs1Reader::find(const char* path, Dir& dir, Entry& e) {
  if (_root[0] == 0xFFFFFFFF) return ERR_INVAL;
  e.type = TYPE_DIR; e.elen = 8; e.alen = 0; e.nlen = 0;
  e.u0 = _root[0]; e.u1 = _root[1];
  const char* p = path;
  while (true) {
    while (*p == '/') p++;
    size_t len = strcspn(p, "/");
    if (len == 0) return 0;   // found
    if ((e.type & 0x7F) != TYPE_DIR) return ERR_NOTDIR;
    uint32_t pair[2] = { e.u0, e.u1 };
    int err = fetch(dir, pair);
    if (err) return err;
    bool found = false;
    Entry moved;
    bool have_moved = false;
    while (true) {
      Entry c;
      err = next(dir, c);
      if (err == ERR_NOENT) break;
      if (err) return err;
      uint8_t t = c.type & 0x7F;
      if ((t != TYPE_REG && t != TYPE_DIR) || c.nlen != len) continue;
      const uint8_t* name = block(dir.pair[0]) + c.off + 4 + c.elen + c.alen;
      if (memcmp(name, p, len) != 0) continue;
      if (c.type & 0x80) { moved = c; have_moved = true; continue; }   // left by a rename cut short
      e = c;
      found = true;
      break;
    }
    if (!found) {
      if (!have_moved) return ERR_NOENT;
      e = moved;
    }
    p += len;
  }
}

int Lfs1Reader::stat(const char* path, Info* info) {
  Dir dir;
  Entry e;
  int err = find(path, dir, e);
  if (err) return err;
  if (info) {
    info->type = e.type & 0x7F;
    info->size = info->type == TYPE_REG ? e.u1 : 0;
    const char* last = strrchr(path, '/');
    const char* nm = last ? last + 1 : path;
    size_t n = strlen(nm);
    if (n >= sizeof(info->name)) n = sizeof(info->name) - 1;
    memcpy(info->name, nm, n);
    info->name[n] = 0;
  }
  return 0;
}

uint32_t Lfs1Reader::ctzIndex(uint32_t& off) const {
  uint32_t size = off;
  uint32_t b = _bs - 2 * 4;
  uint32_t i = size / b;
  if (i == 0) return 0;
  i = (size - 4 * (popc(i - 1) + 2)) / b;
  off = size - b * i - 4 * popc(i);
  return i;
}

int Lfs1Reader::ctzFind(uint32_t head, uint32_t size, uint32_t pos, uint32_t& blk, uint32_t& off) {
  uint32_t last = size - 1;
  uint32_t current = ctzIndex(last);
  uint32_t target = ctzIndex(pos);
  while (current > target) {
    uint32_t skip = npw2(current - target + 1) - 1;
    uint32_t tz = ctz32(current);
    if (tz < skip) skip = tz;
    const uint8_t* b = block(head);
    if (!b) return ERR_CORRUPT;
    head = le32(b + 4 * skip);
    if (head < 2 || head >= _bc) return ERR_CORRUPT;
    current -= 1u << skip;
  }
  blk = head;
  off = pos;
  return 0;
}

int Lfs1Reader::read(const char* path, uint32_t pos, uint8_t* buf, uint32_t len) {
  Dir dir;
  Entry e;
  int err = find(path, dir, e);
  if (err) return err;
  if ((e.type & 0x7F) != TYPE_REG) return ERR_ISDIR;
  uint32_t head = e.u0, size = e.u1, done = 0;
  while (done < len && pos < size) {
    uint32_t blk, off;
    err = ctzFind(head, size, pos, blk, off);
    if (err) return err;
    const uint8_t* b = block(blk);
    if (!b || off >= _bs) return ERR_CORRUPT;
    uint32_t n = _bs - off;
    if (n > size - pos) n = size - pos;
    if (n > len - done) n = len - done;
    memcpy(buf + done, b + off, n);
    done += n;
    pos += n;
  }
  return (int) done;
}

int Lfs1Reader::list(const char* path, bool (*cb)(void* ctx, const Info& info), void* ctx) {
  Dir dir;
  Entry e;
  int err = find(path, dir, e);
  if (err) return err;
  if ((e.type & 0x7F) != TYPE_DIR) return ERR_NOTDIR;
  uint32_t pair[2] = { e.u0, e.u1 };
  err = fetch(dir, pair);
  if (err) return err;
  int count = 0;
  while (true) {
    Entry c;
    err = next(dir, c);
    if (err == ERR_NOENT) break;
    if (err) return err;
    uint8_t t = c.type & 0x7F;
    if ((t != TYPE_REG && t != TYPE_DIR) || (c.type & 0x80)) continue;
    Info info;
    info.type = t;
    info.size = t == TYPE_REG ? c.u1 : 0;
    uint32_t n = c.nlen < sizeof(info.name) ? c.nlen : (uint32_t) sizeof(info.name) - 1;
    memcpy(info.name, block(dir.pair[0]) + c.off + 4 + c.elen + c.alen, n);
    info.name[n] = 0;
    if (n == 1 && info.name[0] == '.') continue;
    if (n == 2 && info.name[0] == '.' && info.name[1] == '.') continue;
    count++;
    if (!cb(ctx, info)) break;
  }
  return count;
}
