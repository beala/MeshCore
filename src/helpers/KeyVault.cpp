#include "KeyVault.h"
#include <string.h>

uint32_t KeyVault::crc32(uint32_t crc, const uint8_t* data, uint32_t len) {
  crc = ~crc;
  for (uint32_t i = 0; i < len; i++) {
    crc ^= data[i];
    for (int k = 0; k < 8; k++) crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
  }
  return ~crc;
}

bool KeyVault::readHeader(int copy, Header& h) {
  memcpy(&h, _flash.map(copyAddr(copy) + _size - HEADER_SIZE), sizeof(h));
  if (h.magic != MAGIC || h.seq == 0 || h.seq == 0xFFFFFFFFu || h.len > _size - HEADER_SIZE) return false;
  return crc32(0, _flash.map(copyAddr(copy)), h.len) == h.crc;
}

int KeyVault::newest(Header* out) {
  Header a, b;
  bool va = readHeader(0, a), vb = _copies == 2 && readHeader(1, b);
  int pick = -1;
  if (va && vb) pick = (b.seq > a.seq) ? 1 : 0;
  else if (va) pick = 0;
  else if (vb) pick = 1;
  if (pick >= 0 && out) *out = pick ? b : a;
  return pick;
}

uint32_t KeyVault::seq() {
  Header h;
  return newest(&h) >= 0 ? h.seq : 0;
}

uint32_t KeyVault::usedBytes() {
  Header h;
  return newest(&h) >= 0 ? h.len : 0;
}

// How many bytes the entry for a file takes, if it exists and fits after 'used' bytes.
bool KeyVault::sizeEntry(Files& files, const Entry& e, uint32_t used, uint32_t& entry_len, int32_t& data_len) {
  size_t plen = strlen(e.path);
  if (plen == 0 || plen > (size_t) MAX_PATH) return false;
  data_len = files.open(e.fs, e.path);
  files.close();
  if (data_len < 0 || data_len > 0xFFFF) return false;
  entry_len = (4 + (uint32_t) plen + (uint32_t) data_len + 3) & ~3u;
  return used + entry_len <= _size - HEADER_SIZE;
}

int KeyVault::save(Files& files, const Entry* list, int n) {
  // pass 1: the bytes this save would write, as a length and a CRC
  uint8_t buf[64];
  uint32_t len = 0, crc = 0;
  int found = 0;
  for (int i = 0; i < n; i++) {
    uint32_t entry_len; int32_t data_len;
    if (!sizeEntry(files, list[i], len, entry_len, data_len)) continue;
    uint8_t plen = (uint8_t) strlen(list[i].path);
    uint8_t head[4] = { list[i].fs, plen, (uint8_t) (data_len & 0xFF), (uint8_t) (data_len >> 8) };
    crc = crc32(crc, head, 4);
    crc = crc32(crc, (const uint8_t*) list[i].path, plen);
    if (files.open(list[i].fs, list[i].path) != data_len) { files.close(); return -1; }
    int32_t left = data_len;
    while (left > 0) {
      int r = files.read(buf, left > (int32_t) sizeof(buf) ? (int) sizeof(buf) : (int) left);
      if (r <= 0) { files.close(); return -1; }
      crc = crc32(crc, buf, (uint32_t) r);
      left -= r;
    }
    files.close();
    uint32_t pad = entry_len - (4 + plen + (uint32_t) data_len);
    static const uint8_t zeros[4] = { 0, 0, 0, 0 };
    crc = crc32(crc, zeros, pad);
    len += entry_len;
    found++;
  }
  if (found == 0) return 0;

  Header cur;
  int cur_copy = newest(&cur);
  if (cur_copy >= 0 && cur.len == len && cur.crc == crc) return 0;   // already saved

  // pass 2: write the other copy, the header last
  int target = (cur_copy == 0 && _copies == 2) ? 1 : 0;
  uint32_t addr = copyAddr(target), off = 0;
  for (int i = 0; i < n; i++) {
    uint32_t entry_len; int32_t data_len;
    if (!sizeEntry(files, list[i], off, entry_len, data_len)) continue;
    uint8_t plen = (uint8_t) strlen(list[i].path);
    uint8_t head[4] = { list[i].fs, plen, (uint8_t) (data_len & 0xFF), (uint8_t) (data_len >> 8) };
    if (!_flash.write(addr + off, head, 4)) return -1;
    if (!_flash.write(addr + off + 4, list[i].path, plen)) return -1;
    uint32_t pos = addr + off + 4 + plen;
    if (files.open(list[i].fs, list[i].path) != data_len) { files.close(); return -1; }
    int32_t left = data_len;
    while (left > 0) {
      int r = files.read(buf, left > (int32_t) sizeof(buf) ? (int) sizeof(buf) : (int) left);
      if (r <= 0 || !_flash.write(pos, buf, (uint32_t) r)) { files.close(); return -1; }
      pos += (uint32_t) r;
      left -= r;
    }
    files.close();
    uint32_t pad = entry_len - (4 + plen + (uint32_t) data_len);
    static const uint8_t zeros[4] = { 0, 0, 0, 0 };
    if (pad && !_flash.write(pos, zeros, pad)) return -1;
    off += entry_len;
  }
  if (off != len) return -1;   // a file changed between the passes
  Header h = { MAGIC, (cur_copy >= 0 ? cur.seq : 0) + 1, len, crc };
  if (!_flash.write(addr + _size - HEADER_SIZE, &h, sizeof(h))) return -1;
  _flash.flush();

  Header check;
  return readHeader(target, check) && check.seq == h.seq ? 1 : -1;
}

int KeyVault::restoreMissing(Files& files) {
  Header h;
  int copy = newest(&h);
  if (copy < 0) return 0;
  const uint8_t* p = _flash.map(copyAddr(copy));
  uint32_t off = 0;
  int restored = 0;
  while (off + 4 <= h.len) {
    uint8_t fs = p[off], plen = p[off + 1];
    uint32_t dlen = (uint32_t) p[off + 2] | ((uint32_t) p[off + 3] << 8);
    uint32_t entry_len = (4 + plen + dlen + 3) & ~3u;
    if (plen == 0 || plen > MAX_PATH || off + entry_len > h.len) break;
    char path[MAX_PATH + 1];
    memcpy(path, p + off + 4, plen);
    path[plen] = 0;
    if (!files.exists(fs, path) && files.create(fs, path, p + off + 4 + plen, dlen)) restored++;
    off += entry_len;
  }
  return restored;
}

int KeyVault::find(uint8_t fs, const char* path, const uint8_t** data) {
  Header h;
  int copy = newest(&h);
  if (copy < 0) return -1;
  const uint8_t* p = _flash.map(copyAddr(copy));
  size_t want = strlen(path);
  uint32_t off = 0;
  while (off + 4 <= h.len) {
    uint8_t efs = p[off], plen = p[off + 1];
    uint32_t dlen = (uint32_t) p[off + 2] | ((uint32_t) p[off + 3] << 8);
    uint32_t entry_len = (4 + plen + dlen + 3) & ~3u;
    if (plen == 0 || plen > MAX_PATH || off + entry_len > h.len) break;
    if (efs == fs && plen == want && memcmp(p + off + 4, path, plen) == 0) {
      if (data) *data = p + off + 4 + plen;
      return (int) dlen;
    }
    off += entry_len;
  }
  return -1;
}

int KeyVault::forEach(EntryFn fn, void* ctx) {
  Header h;
  int copy = newest(&h);
  if (copy < 0) return 0;
  const uint8_t* p = _flash.map(copyAddr(copy));
  uint32_t off = 0;
  int n = 0;
  while (off + 4 <= h.len) {
    uint8_t fs = p[off], plen = p[off + 1];
    uint32_t dlen = (uint32_t) p[off + 2] | ((uint32_t) p[off + 3] << 8);
    uint32_t entry_len = (4 + plen + dlen + 3) & ~3u;
    if (plen == 0 || plen > MAX_PATH || off + entry_len > h.len) break;
    char path[MAX_PATH + 1];
    memcpy(path, p + off + 4, plen);
    path[plen] = 0;
    n++;
    if (!fn(ctx, fs, path, p + off + 4 + plen, dlen)) break;
    off += entry_len;
  }
  return n;
}

void KeyVault::wipe() {
  static const uint8_t zero[HEADER_SIZE] = { 0 };
  for (int copy = 0; copy < _copies; copy++) {
    Header h;
    memcpy(&h, _flash.map(copyAddr(copy) + _size - HEADER_SIZE), sizeof(h));
    if (h.magic == MAGIC) _flash.write(copyAddr(copy) + _size - HEADER_SIZE, zero, sizeof(zero));
  }
  _flash.flush();
}
