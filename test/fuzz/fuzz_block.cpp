// libFuzzer: blocking (src/helpers/BlockList.*), the code that reads what strangers send.
// The first byte picks a mode:
//   0: the rest is a saved rules buffer (and its saved count and length) to load, then checks run on it
//   1: a pattern and a text, split at the first 0 byte, through the matcher and the channel checks
//   2+: a script of commands, received texts and seen names, one per 0-terminated piece
// After every step the store must still pass its own load check, and every reply must be terminated
// inside BLOCK_REPLY_CAP bytes of a heap buffer that size (so ASAN sees a write one past it).
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <initializer_list>
#include <helpers/BlockList.h>

using namespace block;

namespace {

struct FuzzKnown : public Known {
  uint8_t keys[6][32];
  const char* names[6] = { "Bob", "Hill top", "", "Al\nx", "Eve", "Z" };
  FuzzKnown() {
    for (int i = 0; i < 6; i++) {
      memset(keys[i], 0x10 * i, 32);
      keys[i][0] = (uint8_t) (0xA0 + (i & 1));   // pairs share a first byte
    }
  }
  int count() override { return 6; }
  bool get(int i, const uint8_t*& key, int& key_len, const char*& name) override {
    if (i < 0 || i >= 6) return false;
    key = keys[i];
    key_len = (i & 2) ? 7 : 32;
    name = names[i];
    return true;
  }
};

void checkStore(List& l, uint8_t* buf) {
  int c, u;
  if (!List::walk(buf, c, u) || c != l.count() || u != l.used()) abort();
}

void checkReply(const char* out) {
  if (memchr(out, 0, BLOCK_REPLY_CAP) == NULL) abort();
}

void runChecks(List& l, const char* text, int len) {
  l.onChannel(text, len);
  int ne = nameEnd(text, len);
  l.onChannelParts(text, ne > 0 ? ne : 0, ne > 0 ? text + ne + 2 : text, ne > 0 ? len - ne - 2 : len, WHAT_DAMAGED);
  l.onSender((const uint8_t*) text, len, text, len, false, WHAT_ADVERT);
  l.onSender((const uint8_t*) text, len, text, len, true, WHAT_DIRECT);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return 0;
  uint8_t mode = data[0];
  data++;
  size--;
  uint8_t* buf = (uint8_t*) malloc(BLOCK_BUF_SIZE);   // its own block, so ASAN sees past it
  memset(buf, 0, BLOCK_BUF_SIZE);
  List l(buf);
  Seen seen;
  FuzzKnown known;
  char* out = (char*) malloc(BLOCK_REPLY_CAP);

  if (mode == 0) {
    int saved_count = size > 0 ? data[0] : 0;
    int saved_used = size > 1 ? data[1] : 0;
    if (size > 2) saved_used |= (data[2] & 1) << 8;
    size_t n = size > 3 ? size - 3 : 0;
    if (n > BLOCK_BUF_SIZE) n = BLOCK_BUF_SIZE;
    if (n) memcpy(buf, data + 3, n);
    l.load(saved_count, saved_used);
    checkStore(l, buf);
    runChecks(l, "Bob: hi @[eve] there", 20);
    bool changed;
    for (const char* c : { "get block", "get block.list", "get block.list 3", "get block.last", "block test bob" }) {
      memset(out, 0x55, BLOCK_REPLY_CAP);
      l.command(c, &known, seen, out, BLOCK_REPLY_CAP, changed);
      checkReply(out);
    }
  } else if (mode == 1) {
    const uint8_t* z = (const uint8_t*) memchr(data, 0, size);
    size_t plen = z ? (size_t) (z - data) : size;
    size_t tlen = z ? size - plen - 1 : 0;
    // copies of exactly their length: no terminator to lean on
    char* pat = (char*) malloc(plen ? plen : 1);
    char* text = (char*) malloc(tlen ? tlen : 1);
    memcpy(pat, data, plen);
    if (tlen) memcpy(text, z + 1, tlen);
    match(pat, (int) plen, text, (int) tlen);
    if (plen >= 1 && plen <= BLOCK_MAX_PATTERN) {
      l.add(KIND_NAME, true, (const uint8_t*) pat, (int) plen);
      l.add(KIND_MSG, false, (const uint8_t*) pat, (int) plen);
      if (plen == BLOCK_KEY_ONE) l.add(KIND_KEY, false, (const uint8_t*) pat, (int) plen);
      l.add(KIND_KEY, true, (const uint8_t*) pat, (int) plen);
    }
    runChecks(l, text, (int) (tlen > 200 ? 200 : tlen));
    memset(out, 0x55, BLOCK_REPLY_CAP);
    l.replyLast(out, BLOCK_REPLY_CAP);
    checkReply(out);
    free(pat);
    free(text);
  } else {
    size_t i = 0;
    while (i < size) {
      uint8_t op = data[i++];
      char line[178];   // commands arrive in MAX_FRAME_SIZE + 1 bytes
      size_t n = 0;
      while (i < size && data[i] != 0 && n < sizeof(line) - 1) line[n++] = (char) data[i++];
      if (i < size) i++;
      line[n] = 0;
      bool changed = false;
      memset(out, 0x55, BLOCK_REPLY_CAP);
      switch (op % 6) {
        case 0: l.command(line, &known, seen, out, BLOCK_REPLY_CAP, changed); checkReply(out); break;
        case 1: runChecks(l, line, (int) n); break;
        case 2: seen.add(line, (int) n); break;
        case 3: l.slashChannel(op & 8, line, seen, out, BLOCK_REPLY_CAP, changed); checkReply(out); break;
        case 4: {
          uint8_t key[32];
          memset(key, 0, sizeof(key));
          memcpy(key, line, n < 32 ? n : 32);
          l.slashDirect(op & 8, key, line, out, BLOCK_REPLY_CAP, changed);
          checkReply(out);
          break;
        }
        case 5: if (n) l.remove(line[0] % 42); break;
      }
      checkStore(l, buf);
      if (seen.count() > BLOCK_SEEN_SIZE / 2) abort();
    }
  }
  free(out);
  free(buf);
  return 0;
}
