// Built for size: the firmware is built with -Ofast, which more than doubles this file, and nothing here
// is speed-critical (the matcher's work is bounded by pattern times text length either way)
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC optimize("Os")
#endif
#include "BlockList.h"
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>

namespace block {

static inline uint8_t lower(uint8_t c) { return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 32) : c; }

bool match(const char* pat, int plen, const char* text, int tlen) {
  const uint8_t* p = (const uint8_t*) pat;
  const uint8_t* t = (const uint8_t*) text;
  if (plen < 0 || tlen < 0) return false;
  int pi = 0, ti = 0;
  int star_p = -1, star_t = 0;   // where to go back to after the last '*'
  while (ti < tlen) {
    if (pi < plen) {
      uint8_t c = p[pi];
      if (c == '*') {
        star_p = ++pi;
        star_t = ti;
        continue;
      }
      if (c == '?') {
        pi++;
        ti++;
        continue;
      }
      int step = 1;
      if (c == '\\' && pi + 1 < plen) {   // an escaped byte; a '\' at the very end is itself
        c = p[pi + 1];
        step = 2;
      }
      if (lower(c) == lower(t[ti])) {
        pi += step;
        ti++;
        continue;
      }
    }
    if (star_p < 0) return false;
    pi = star_p;          // let the last '*' take one more byte
    ti = ++star_t;
  }
  while (pi < plen && p[pi] == '*') pi++;
  return pi == plen;
}

int nameEnd(const char* text, int tlen) {
  for (int i = 1; i + 1 < tlen; i++) {
    if (text[i] == ':' && text[i + 1] == ' ') return i;
  }
  return -1;
}

int escapeName(const char* name, int len, char* out) {
  int n = 0;
  for (int i = 0; i < len; i++) {
    char c = name[i];
    bool esc = c == '*' || c == '?' || c == '\\';
    if (n + (esc ? 2 : 1) > BLOCK_MAX_PATTERN) return -1;
    if (esc) out[n++] = '\\';
    out[n++] = c;
  }
  out[n] = 0;
  return n;
}

int showText(char* out, int room, const char* s, int len, int max) {
  if (room <= 0) return 0;
  if (len < 0) len = 0;
  if (len > max) len = max;
  if (len > room - 1) len = room - 1;
  // don't end inside a multi-byte character: step back to its first byte if its tail is cut off
  if (len > 0) {
    int j = len - 1;
    while (j > 0 && (((uint8_t) s[j]) & 0xC0) == 0x80) j--;
    uint8_t c = (uint8_t) s[j];
    int want = c < 0x80 ? 1 : c < 0xC0 ? 1 : c < 0xE0 ? 2 : c < 0xF0 ? 3 : 4;
    if (len - j < want) len = j;
  }
  for (int i = 0; i < len; i++) {
    uint8_t c = (uint8_t) s[i];
    out[i] = (c < 0x20 || c == 0x7F) ? '?' : (char) c;
  }
  out[len] = 0;
  return len;
}

// ---------------------------------------------------------------- Out

Out::Out(char* p, size_t cap) : _p(p), _cap((int) cap), _n(0) {
  if (_cap > BLOCK_REPLY_CAP) _cap = BLOCK_REPLY_CAP;
  if (_cap > 0) _p[0] = 0;
}

bool Out::add(const char* fmt, ...) {
  if (_n >= _cap - 1) return false;
  va_list ap;
  va_start(ap, fmt);
  int r = vsnprintf(&_p[_n], _cap - _n, fmt, ap);
  va_end(ap);
  if (r < 0 || r >= _cap - _n) {   // didn't fit whole: take it back
    _p[_n] = 0;
    return false;
  }
  _n += r;
  return true;
}

// ---------------------------------------------------------------- Seen

void Seen::clear() { memset(_buf, 0, sizeof(_buf)); }

// keeps only whole entries: one cut off at the end is zeroed
static void trimSeen(uint8_t* b) {
  int pos = 0;
  while (pos < BLOCK_SEEN_SIZE && b[pos]) {
    int l = b[pos];
    if (l > BLOCK_NAME_MAX || pos + 1 + l > BLOCK_SEEN_SIZE) {
      memset(&b[pos], 0, BLOCK_SEEN_SIZE - pos);
      return;
    }
    pos += 1 + l;
  }
  if (pos < BLOCK_SEEN_SIZE) memset(&b[pos], 0, BLOCK_SEEN_SIZE - pos);
}

void Seen::add(const char* name, int len) {
  if (name == NULL || len <= 0) return;
  if (len > BLOCK_NAME_MAX) {   // keep whole characters
    len = BLOCK_NAME_MAX;
    int j = len;
    while (j > 0 && (((uint8_t) name[j]) & 0xC0) == 0x80) j--;
    len = j;
    if (len <= 0) return;
  }
  // already in the list: take it out, it goes to the front
  int pos = 0;
  while (pos < BLOCK_SEEN_SIZE && _buf[pos]) {
    int l = _buf[pos];
    if (pos + 1 + l > BLOCK_SEEN_SIZE) break;
    if (l == len && memcmp(&_buf[pos + 1], name, len) == 0) {
      memmove(&_buf[pos], &_buf[pos + 1 + l], BLOCK_SEEN_SIZE - pos - 1 - l);
      memset(&_buf[BLOCK_SEEN_SIZE - 1 - l], 0, 1 + l);
      break;
    }
    pos += 1 + l;
  }
  int need = 1 + len;
  memmove(&_buf[need], _buf, BLOCK_SEEN_SIZE - need);
  _buf[0] = (uint8_t) len;
  memcpy(&_buf[1], name, len);
  trimSeen(_buf);
}

bool Seen::selfCheck() const {
  int pos = 0;
  while (pos < BLOCK_SEEN_SIZE && _buf[pos]) {
    if (_buf[pos] > BLOCK_NAME_MAX || pos + 1 + _buf[pos] > BLOCK_SEEN_SIZE) return false;
    pos += 1 + _buf[pos];
  }
  for (; pos < BLOCK_SEEN_SIZE; pos++) if (_buf[pos]) return false;
  return true;
}

int Seen::count() const {
  int n = 0, pos = 0;
  while (pos < BLOCK_SEEN_SIZE && _buf[pos] && pos + 1 + _buf[pos] <= BLOCK_SEEN_SIZE) {
    pos += 1 + _buf[pos];
    n++;
  }
  return n;
}

bool Seen::get(int i, const char*& name, int& len) const {
  int pos = 0;
  for (int k = 0; pos < BLOCK_SEEN_SIZE && _buf[pos] && pos + 1 + _buf[pos] <= BLOCK_SEEN_SIZE; k++) {
    if (k == i) {
      name = (const char*) &_buf[pos + 1];
      len = _buf[pos];
      return true;
    }
    pos += 1 + _buf[pos];
  }
  return false;
}

// ---------------------------------------------------------------- List: the store

List::List(uint8_t* buf) : _buf(buf) {
  memset(_hits, 0, sizeof(_hits));
  _last_name[0] = 0;
}

bool List::walk(const uint8_t* buf, int& count, int& used) {
  count = 0;
  int pos = 0;
  while (pos < BLOCK_BUF_SIZE && buf[pos]) {
    uint8_t h = buf[pos];
    int len = h & 31, kind = (h >> 5) & 3;
    bool flag = (h & 0x80) != 0;
    if (len == 0 || kind > KIND_KEY) return false;
    if (kind == KIND_MSG && flag) return false;
    if (kind == KIND_KEY && !flag && len != BLOCK_KEY_ONE) return false;
    if (pos + 1 + len > BLOCK_BUF_SIZE) return false;
    if (kind != KIND_KEY) {   // a pattern: no control bytes (none can be typed)
      for (int i = 0; i < len; i++) if (buf[pos + 1 + i] < 0x20) return false;
    }
    if (++count > BLOCK_MAX_RULES) return false;
    pos += 1 + len;
  }
  used = pos;
  for (int i = pos; i < BLOCK_BUF_SIZE; i++) if (buf[i]) return false;
  return true;
}

bool List::load(int saved_count, int saved_used) {
  int count = 0, used = 0;
  bool ok = walk(_buf, count, used) && count == saved_count && used == saved_used;
  memset(_hits, 0, sizeof(_hits));
  _last_rule = -1;
  _last_what = WHAT_NONE;
  _last_name[0] = 0;
  if (!ok) {
    memset(_buf, 0, BLOCK_BUF_SIZE);
    _count = 0;
    _used = 0;
    _damaged = true;
    return false;
  }
  _count = (uint8_t) count;
  _used = (uint16_t) used;
  _damaged = false;
  return true;
}

bool List::selfCheck() const {
  int c, u;
  return walk(_buf, c, u) && c == _count && u == _used && memchr(_last_name, 0, sizeof(_last_name)) != NULL &&
         _last_rule < (int) _count;
}

uint32_t List::totalHits() const {
  uint32_t t = 0;
  for (int i = 0; i < _count; i++) t += _hits[i];
  return t;
}

bool List::rule(int i, Rule& r) const {
  if (i < 0 || i >= _count) return false;
  int pos = 0;
  for (int k = 0; k < i; k++) pos += 1 + (_buf[pos] & 31);
  uint8_t h = _buf[pos];
  r.kind = (Kind) ((h >> 5) & 3);
  r.flag = (h & 0x80) != 0;
  r.len = h & 31;
  r.data = &_buf[pos + 1];
  return true;
}

static bool sameData(Kind kind, const uint8_t* a, const uint8_t* b, int len) {
  if (kind == KIND_KEY) return memcmp(a, b, len) == 0;
  for (int i = 0; i < len; i++) if (lower(a[i]) != lower(b[i])) return false;
  return true;
}

int List::find(Kind kind, bool flag, const uint8_t* data, int len) const {
  Rule r;
  for (int i = 0; i < _count && rule(i, r); i++) {
    if (r.kind == kind && r.flag == flag && r.len == len && sameData(kind, r.data, data, len)) return i;
  }
  return -1;
}

int List::add(Kind kind, bool flag, const uint8_t* data, int len) {
  if (len < 1 || len > BLOCK_MAX_PATTERN || kind > KIND_KEY) return -2;
  if (kind == KIND_MSG && flag) return -2;
  if (kind == KIND_KEY && !flag && len != BLOCK_KEY_ONE) return -2;
  if (kind != KIND_KEY) {   // a pattern with a control byte would fail the load check and lose every rule
    for (int i = 0; i < len; i++) if (data[i] < 0x20) return -2;
  }
  int dup = find(kind, flag, data, len);
  if (dup >= 0) return -(3 + dup);
  if (_count >= BLOCK_MAX_RULES || _used + 1 + len > BLOCK_BUF_SIZE) return -1;
  _buf[_used] = (uint8_t) (len | (kind << 5) | (flag ? 0x80 : 0));
  memcpy(&_buf[_used + 1], data, len);
  _used += 1 + len;
  _hits[_count] = 0;
  return _count++;
}

void List::removed(int i) {
  if (_last_rule == i) _last_rule = -2;
  else if (_last_rule > i) _last_rule--;
}

bool List::remove(int i) {
  if (i < 0 || i >= _count) return false;
  int pos = 0;
  for (int k = 0; k < i; k++) pos += 1 + (_buf[pos] & 31);
  int len = 1 + (_buf[pos] & 31);
  memmove(&_buf[pos], &_buf[pos + len], BLOCK_BUF_SIZE - pos - len);
  memset(&_buf[BLOCK_BUF_SIZE - len], 0, len);
  memmove(&_hits[i], &_hits[i + 1], _count - i - 1);
  _count--;
  _hits[_count] = 0;
  _used -= len;
  removed(i);
  return true;
}

void List::clear() {
  memset(_buf, 0, BLOCK_BUF_SIZE);
  memset(_hits, 0, sizeof(_hits));
  _count = 0;
  _used = 0;
  if (_last_rule >= 0) _last_rule = -2;
}

// ---------------------------------------------------------------- List: the checks

// a mention "@[...]" in the text whose inside the pattern matches. The inside ends at the first ']'.
static bool mentions(const Rule& r, const char* text, int tlen) {
  for (int i = 0; i + 2 < tlen; i++) {
    if (text[i] != '@' || text[i + 1] != '[') continue;
    int s = i + 2, e = s;
    while (e < tlen && text[e] != ']') e++;
    if (e >= tlen) return false;   // no ']' after it: none after this one either
    if (match((const char*) r.data, r.len, &text[s], e - s)) return true;
  }
  return false;
}

int List::findChannel(const char* text, int tlen) const {
  if (text == NULL || tlen <= 0) return -1;
  int ne = nameEnd(text, tlen);
  Rule r;
  for (int i = 0; i < _count && rule(i, r); i++) {
    if (r.kind == KIND_NAME) {
      if (ne > 0 && match((const char*) r.data, r.len, text, ne)) return i;
      if (r.flag && ne > 0 && mentions(r, &text[ne + 2], tlen - ne - 2)) return i;
    } else if (r.kind == KIND_MSG) {
      const char* rest = ne > 0 ? &text[ne + 2] : text;
      int rlen = ne > 0 ? tlen - ne - 2 : tlen;
      if (match((const char*) r.data, r.len, rest, rlen)) return i;
    }
  }
  return -1;
}

int List::findSender(const uint8_t* key, int klen, const char* name, int nlen, bool fav) const {
  Rule r;
  for (int i = 0; i < _count && rule(i, r); i++) {
    if (r.kind == KIND_KEY) {
      if (key && klen >= r.len && memcmp(key, r.data, r.len) == 0) return i;
    } else if (r.kind == KIND_NAME && !fav && name && nlen > 0) {
      if (match((const char*) r.data, r.len, name, nlen)) return i;
    }
  }
  return -1;
}

void List::record(int rule, What what, const char* name, int nlen) {
  if (rule < 0 || rule >= _count) return;
  if (_hits[rule] < 255) _hits[rule]++;
  _last_rule = (int8_t) rule;
  _last_what = what;
  if (name == NULL || nlen < 0) nlen = 0;
  if (nlen > BLOCK_NAME_MAX) nlen = BLOCK_NAME_MAX;
  memcpy(_last_name, name ? name : "", nlen);
  _last_name[nlen] = 0;
}

int List::onChannel(const char* text, int tlen, What what) {
  int r = findChannel(text, tlen);
  if (r >= 0) {
    int ne = nameEnd(text, tlen);
    record(r, what, text, ne > 0 ? ne : 0);
  }
  return r;
}

int List::onChannelParts(const char* name, int nlen, const char* rest, int rlen, What what) {
  if (name == NULL) nlen = 0;
  if (rest == NULL || rlen < 0) rlen = 0;
  Rule r;
  for (int i = 0; i < _count && rule(i, r); i++) {
    bool hit = false;
    if (r.kind == KIND_NAME) {
      // the name lost: only msg rules (a mention can't be told from text the damage made up)
      hit = nlen > 0 && (match((const char*) r.data, r.len, name, nlen) || (r.flag && mentions(r, rest, rlen)));
    } else if (r.kind == KIND_MSG) {
      hit = match((const char*) r.data, r.len, rest, rlen);
    }
    if (hit) {
      record(i, what, name, nlen);
      return i;
    }
  }
  return -1;
}

int List::onSender(const uint8_t* key, int klen, const char* name, int nlen, bool fav, What what) {
  int r = findSender(key, klen, name, nlen, fav);
  if (r >= 0) record(r, what, name, nlen);
  return r;
}

// ---------------------------------------------------------------- List: replies

static void toHex(char* out, const uint8_t* b, int n) {
  static const char hex[] = "0123456789abcdef";
  for (int i = 0; i < n; i++) {
    out[i * 2] = hex[b[i] >> 4];
    out[i * 2 + 1] = hex[b[i] & 15];
  }
  out[n * 2] = 0;
}

int List::ruleText(int i, char* out, int room) const {
  Rule r;
  if (room <= 0) return 0;
  out[0] = 0;
  if (!rule(i, r)) return 0;
  char data[2 * BLOCK_MAX_PATTERN + 2];
  if (r.kind == KIND_KEY) {
    toHex(data, r.data, r.len);
    if (r.flag) strcat(data, "*");
  } else {
    showText(data, sizeof(data), (const char*) r.data, r.len, BLOCK_MAX_PATTERN);
  }
  const char* word = r.kind == KIND_KEY ? "key" : r.kind == KIND_MSG ? "msg" : r.flag ? "user" : "name";
  int n = snprintf(out, room, "%s %s", word, data);
  if (n < 0) { out[0] = 0; return 0; }
  return n < room ? n : room - 1;
}

void List::replyStatus(char* out, size_t cap) const {
  Out o(out, cap);
  o.add("> %d rule%s, %d of %d bytes, %lu hit%s", _count, _count == 1 ? "" : "s", _used, BLOCK_BUF_SIZE,
        (unsigned long) totalHits(), totalHits() == 1 ? "" : "s");
  if (_damaged) o.add(". The saved rules were damaged and were cleared");
}

void List::replyList(int start, char* out, size_t cap) const {
  Out o(out, cap);
  if (_count == 0) {
    o.add("> no rules");
    return;
  }
  if (start < 1) start = 1;
  if (start > _count) {
    o.add("> no rule %d: there are %d", start, _count);
    return;
  }
  // the header and the "next" line are written once the page is known: room is kept for them
  char head[24];
  const int keep = 32;   // "next: get block.list NN" and the header
  int last = start - 1;
  char page[BLOCK_REPLY_CAP];
  Out p(page, (int) cap - keep > 0 ? (size_t) ((int) cap - keep) : 1);
  for (int i = start - 1; i < _count; i++) {
    char rt[80];
    ruleText(i, rt, sizeof(rt));
    if (!p.add("\n%d %u %s", i + 1, (unsigned) _hits[i], rt)) break;
    last = i + 1;
  }
  snprintf(head, sizeof(head), "> %d-%d of %d", start, last, _count);
  o.add("%s", head);
  o.add("%s", page);
  if (last < _count) o.add("\nnext: get block.list %d", last + 1);
}

static const char* whatWord(uint8_t w) {
  switch (w) {
    case WHAT_CHANNEL: return "channel";
    case WHAT_ADVERT: return "advert";
    case WHAT_DIRECT: return "direct";
    case WHAT_DAMAGED: return "damaged";
    default: return "?";
  }
}

void List::replyLast(char* out, size_t cap) const {
  Out o(out, cap);
  if (_last_rule == -1) {
    o.add("> nothing blocked since the radio started");
    return;
  }
  if (_last_rule >= 0) {
    char rt[80];
    ruleText(_last_rule, rt, sizeof(rt));
    o.add("> %d %s", _last_rule + 1, rt);
  } else {
    o.add("> its rule was removed since");
  }
  char name[BLOCK_NAME_MAX + 1];
  showText(name, sizeof(name), _last_name, (int) strlen(_last_name));
  o.add("\n%s: %s", whatWord(_last_what), name);
}

void List::replyTest(const char* text, char* out, size_t cap) const {
  Out o(out, cap);
  int tlen = (int) strlen(text);
  int r;
  if (nameEnd(text, tlen) > 0) {
    r = findChannel(text, tlen);   // "name: message", as a channel message
  } else {
    // just a name, or a text with no name: name rules first, then msg rules on the whole text
    r = findSender(NULL, 0, text, tlen, false);
    if (r < 0) r = findChannel(text, tlen);
  }
  if (r < 0) {
    o.add("> not blocked");
    return;
  }
  char rt[80];
  ruleText(r, rt, sizeof(rt));
  o.add("> %d %s", r + 1, rt);
}

void List::replySeen(const Seen& seen, int start, char* out, size_t cap) {
  Out o(out, cap);
  int n = seen.count();
  if (n == 0) {
    o.add("> no names heard on channels since the radio started");
    return;
  }
  if (start < 1) start = 1;
  if (start > n) {
    o.add("> no name %d: there are %d", start, n);
    return;
  }
  char page[BLOCK_REPLY_CAP];
  const int keep = 32;
  Out p(page, (int) cap - keep > 0 ? (size_t) ((int) cap - keep) : 1);
  int last = start - 1;
  for (int i = start - 1; i < n; i++) {
    const char* nm;
    int nl;
    if (!seen.get(i, nm, nl)) break;
    char name[BLOCK_NAME_MAX + 1];
    showText(name, sizeof(name), nm, nl);
    if (!p.add("\n%s", name)) break;
    last = i + 1;
  }
  o.add("> %d-%d of %d, newest first", start, last, n);
  o.add("%s", page);
  if (last < n) o.add("\nnext: get block.seen %d", last + 1);
}

// entry i of the known radios, if its name fits the filter, unless an earlier one has the same first 7
// bytes of key
static bool knownFirst(Known* known, int i, const char* filter, const uint8_t*& k, int& kl, const char*& nm) {
  if (!known->get(i, k, kl, nm) || kl < BLOCK_KEY_ONE) return false;
  if (filter && !match(filter, (int) strlen(filter), nm, (int) strlen(nm))) return false;
  for (int j = 0; j < i; j++) {
    const uint8_t* k2;
    int kl2;
    const char* nm2;
    if (known->get(j, k2, kl2, nm2) && kl2 >= BLOCK_KEY_ONE && memcmp(k2, k, BLOCK_KEY_ONE) == 0) return false;
  }
  return true;
}

void List::replyKnown(Known* known, int start, const char* filter, char* out, size_t cap) {
  Out o(out, cap);
  int total = 0, n_all = known ? known->count() : 0;
  const uint8_t* k;
  int kl;
  const char* nm;
  for (int i = 0; i < n_all; i++) if (knownFirst(known, i, filter, k, kl, nm)) total++;
  if (total == 0) {
    o.add(filter ? "> no known radio's name matches" : "> no contacts or radios heard lately");
    return;
  }
  if (start < 1) start = 1;
  if (start > total) {
    o.add("> no radio %d: there are %d", start, total);
    return;
  }
  char page[BLOCK_REPLY_CAP];
  const int keep = 32;
  Out p(page, (int) cap - keep > 0 ? (size_t) ((int) cap - keep) : 1);
  int idx = 0, last = start - 1;
  for (int i = 0; i < n_all; i++) {
    if (!knownFirst(known, i, filter, k, kl, nm)) continue;
    if (++idx < start) continue;
    char kh[2 * BLOCK_KEY_ONE + 1], name[BLOCK_NAME_MAX + 1];
    toHex(kh, k, BLOCK_KEY_ONE);
    showText(name, sizeof(name), nm, (int) strlen(nm));
    if (!p.add("\n%s %c %s", kh, kl > BLOCK_KEY_ONE ? 'c' : 'h', name)) break;
    last = idx;
  }
  o.add("> %d-%d of %d", start, last, total);
  o.add("%s", page);
  if (last < total) o.add("\nnext: get block.known %d", last + 1);
}

// ---------------------------------------------------------------- List: commands

static int hexVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

// a number 1 to 999, the whole string; else -1
static int parseNum(const char* s) {
  int n = 0, k = 0;
  for (; s[k]; k++) {
    if (s[k] < '0' || s[k] > '9' || k >= 3) return -1;
    n = n * 10 + (s[k] - '0');
  }
  return k == 0 ? -1 : n;
}

// copies s without its leading and trailing spaces into out (room bytes); its length, or -1 if longer
static int trimmed(const char* s, char* out, int room) {
  while (*s == ' ') s++;
  int len = (int) strlen(s);
  while (len > 0 && s[len - 1] == ' ') len--;
  if (len > room - 1) return -1;
  memcpy(out, s, len);
  out[len] = 0;
  return len;
}

static const char* addError(int r) {
  return r == -1 ? "Error: no room for another rule (40 rules or 256 bytes). Remove one: unblock <n>"
                 : "Error: that rule can't be stored";
}

int List::addPattern(Kind kind, bool flag, const char* arg, char* out, size_t cap, bool& changed) {
  Out o(out, cap);
  char pat[BLOCK_MAX_PATTERN + 1];
  int len = trimmed(arg, pat, sizeof(pat));
  if (len < 0) {
    o.add("Error: a pattern is at most %d bytes", BLOCK_MAX_PATTERN);
    return -1;
  }
  if (len == 0) {
    o.add("Error: give a pattern, eg. block %s bob*", kind == KIND_MSG ? "msg" : flag ? "user" : "name");
    return -1;
  }
  for (int i = 0; i < len; i++) {
    uint8_t c = (uint8_t) pat[i];
    if (c < 0x20) {
      o.add("Error: no control characters in a pattern");
      return -1;
    }
    if (c == '\\') {
      char e = i + 1 < len ? pat[i + 1] : 0;
      if (e != '*' && e != '?' && e != '\\') {
        o.add("Error: \\ must be followed by *, ? or \\");
        return -1;
      }
      i++;
    }
  }
  int r = add(kind, flag, (const uint8_t*) pat, len);
  char rt[80];
  if (r <= -3) {
    ruleText(-(r + 3), rt, sizeof(rt));
    o.add("> already blocked: %d %s", -(r + 3) + 1, rt);
    return -1;
  }
  if (r < 0) {
    o.add("%s", addError(r));
    return -1;
  }
  changed = true;
  ruleText(r, rt, sizeof(rt));
  o.add("OK - rule %d: %s", r + 1, rt);
  return r;
}

int List::addKey(const char* arg, Known* known, char* out, size_t cap, bool& changed) {
  Out o(out, cap);
  char hex[2 * 32 + 2];
  int hl = trimmed(arg, hex, sizeof(hex));
  bool prefix = hl > 0 && hex[hl - 1] == '*';
  if (prefix) hex[--hl] = 0;
  if (hl <= 0 || hl > 64 || (hl & 1)) {
    o.add("Error: give the key as hex digits, an even count, at most 64, eg. block key a1b2c3");
    return -1;
  }
  uint8_t key[32];
  int kl = hl / 2;
  for (int i = 0; i < kl; i++) {
    int a = hexVal(hex[i * 2]), b = hexVal(hex[i * 2 + 1]);
    if (a < 0 || b < 0) {
      o.add("Error: the key must be hex digits (0-9, a-f)");
      return -1;
    }
    key[i] = (uint8_t) (a * 16 + b);
  }
  if (prefix && kl > BLOCK_MAX_PATTERN) {
    o.add("Error: a whole key is one radio: write it without the *");
    return -1;
  }

  // the known radios it fits, each once (a contact is often also among the adverts heard)
  int n_known = known ? known->count() : 0;
  int matches = 0, first = -1;
  const uint8_t* k;
  int klen;
  const char* nm;
  auto fits = [&](int i) {
    return knownFirst(known, i, NULL, k, klen, nm) && memcmp(k, key, kl < klen ? kl : klen) == 0;
  };
  for (int i = 0; i < n_known; i++) {
    if (fits(i) && matches++ == 0) first = i;
  }

  int r;
  char rt[80];
  const char* who = "";
  if (prefix) {
    r = add(KIND_KEY, true, key, kl);
  } else if (matches > 1) {
    o.add("Error: %d known radios start with %s. Type more of the key:", matches, hex);
    for (int i = 0; i < n_known; i++) {
      if (!fits(i)) continue;
      char kh[2 * BLOCK_KEY_ONE + 1], name[BLOCK_NAME_MAX + 1];
      toHex(kh, k, BLOCK_KEY_ONE);
      showText(name, sizeof(name), nm, (int) strlen(nm));
      if (!o.add("\n%s %s", kh, name)) break;
    }
    return -1;
  } else if (matches == 1) {
    known->get(first, k, klen, who);
    r = add(KIND_KEY, false, k, BLOCK_KEY_ONE);
  } else if (kl >= BLOCK_KEY_ONE) {
    r = add(KIND_KEY, false, key, BLOCK_KEY_ONE);   // a radio not heard yet: its key copied from elsewhere
  } else {
    o.add("Error: no known radio's key starts with %s. To block one not heard yet, type at least %d bytes "
          "(%d hex digits) of its key", hex, BLOCK_KEY_ONE, 2 * BLOCK_KEY_ONE);
    return -1;
  }
  if (r <= -3) {
    ruleText(-(r + 3), rt, sizeof(rt));
    o.add("> already blocked: %d %s", -(r + 3) + 1, rt);
    return -1;
  }
  if (r < 0) {
    o.add("%s", addError(r));
    return -1;
  }
  changed = true;
  ruleText(r, rt, sizeof(rt));
  o.add("OK - rule %d: %s", r + 1, rt);
  if (prefix) {
    o.add(" (catches %d known radio%s now)", matches, matches == 1 ? "" : "s");
  } else {
    char name[BLOCK_NAME_MAX + 1];
    if (matches == 0) {
      o.add(" (not heard yet)");
    } else {
      showText(name, sizeof(name), who, (int) strlen(who));
      o.add(" (%s)", name);
    }
  }
  return r;
}

bool List::command(const char* cmd, Known* known, const Seen& seen, char* out, size_t cap, bool& changed) {
  Out o(out, cap);
  if (strcmp(cmd, "get block") == 0) {
    replyStatus(out, cap);
    return true;
  }
  if (strncmp(cmd, "get block.known", 15) == 0 && (cmd[15] == ' ' || cmd[15] == 0)) {
    // [start] [name pattern]
    const char* a = &cmd[15];
    while (*a == ' ') a++;
    int start = 1;
    if (*a >= '0' && *a <= '9') {
      char num[8];
      int k = 0;
      while (a[k] >= '0' && a[k] <= '9' && k < 7) { num[k] = a[k]; k++; }
      num[k] = 0;
      start = parseNum(num);
      a += k;
      if (start < 1 || (*a && *a != ' ')) {
        o.add("Error: use get block.known [start] [name pattern], eg. get block.known 1 *bob*");
        return true;
      }
      while (*a == ' ') a++;
    }
    char filter[BLOCK_MAX_PATTERN + 1];
    int fl = trimmed(a, filter, sizeof(filter));
    if (fl < 0) {
      o.add("Error: a pattern is at most %d bytes", BLOCK_MAX_PATTERN);
      return true;
    }
    replyKnown(known, start, fl > 0 ? filter : NULL, out, cap);
    return true;
  }
  if (strncmp(cmd, "get block.", 10) == 0) {
    const char* w = &cmd[10];
    const char* arg = strchr(w, ' ');
    int wl = arg ? (int) (arg - w) : (int) strlen(w);
    int start = 1;
    if (arg) {
      while (*arg == ' ') arg++;
      if (*arg) {
        start = parseNum(arg);
        if (start < 1) {
          o.add("Error: the start is a number, eg. get block.%.*s 4", wl < 8 ? wl : 8, w);
          return true;
        }
      }
    }
    if (wl == 4 && memcmp(w, "list", 4) == 0) replyList(start, out, cap);
    else if (wl == 4 && memcmp(w, "seen", 4) == 0) replySeen(seen, start, out, cap);
    else if (wl == 4 && memcmp(w, "last", 4) == 0 && !arg) replyLast(out, cap);
    else o.add("Error: use get block, get block.list, get block.seen, get block.known or get block.last");
    return true;
  }
  if (strcmp(cmd, "unblock all") == 0) {
    int n = _count;
    clear();
    if (n) changed = true;
    o.add("OK - removed %d rule%s", n, n == 1 ? "" : "s");
    return true;
  }
  if (strncmp(cmd, "unblock", 7) == 0 && (cmd[7] == ' ' || cmd[7] == 0)) {
    const char* a = &cmd[7];
    while (*a == ' ') a++;
    char num[8];
    int n = trimmed(a, num, sizeof(num)) > 0 ? parseNum(num) : -1;
    if (n < 1) {
      o.add("Error: use unblock <n> (the rule's number in get block.list) or unblock all");
    } else if (n > _count) {
      o.add("Error: no rule %d: there %s %d", n, _count == 1 ? "is" : "are", _count);
    } else {
      char rt[80];
      ruleText(n - 1, rt, sizeof(rt));
      remove(n - 1);
      changed = true;
      o.add("OK - removed: %s", rt);
    }
    return true;
  }
  if (strncmp(cmd, "block", 5) != 0 || (cmd[5] != ' ' && cmd[5] != 0)) return false;
  const char* a = &cmd[5];
  while (*a == ' ') a++;
  if (strncmp(a, "user ", 5) == 0) addPattern(KIND_NAME, true, &a[5], out, cap, changed);
  else if (strncmp(a, "name ", 5) == 0) addPattern(KIND_NAME, false, &a[5], out, cap, changed);
  else if (strncmp(a, "msg ", 4) == 0) addPattern(KIND_MSG, false, &a[4], out, cap, changed);
  else if (strncmp(a, "key ", 4) == 0) addKey(&a[4], known, out, cap, changed);
  else if (strncmp(a, "test ", 5) == 0 && a[5]) replyTest(&a[5], out, cap);
  else o.add("Error: use block user|name|msg <pattern>, block key <hex>[*], block test <text>, unblock <n>");
  return true;
}

void List::slashChannel(bool unblock, const char* arg, const Seen& seen, char* out, size_t cap, bool& changed) {
  Out o(out, cap);
  char name[BLOCK_MAX_PATTERN + 1];
  int len = trimmed(arg, name, sizeof(name));
  if (len == 0 && !unblock) {   // the names heard lately, to copy from
    int n = seen.count();
    if (n == 0) {
      o.add("> No names heard on channels since the radio started");
      return;
    }
    o.add("> Heard lately:");
    for (int i = 0; i < n; i++) {
      const char* nm;
      int nl;
      if (!seen.get(i, nm, nl)) break;
      char s[BLOCK_NAME_MAX + 1];
      showText(s, sizeof(s), nm, nl);
      if (!o.add("%s%s", i ? ", " : " ", s)) break;
    }
    return;
  }
  if (len == 0) {
    o.add("Error: use /unblock <name>");
    return;
  }
  char pat[BLOCK_MAX_PATTERN + 1];
  int pl = len > 0 ? escapeName(name, len, pat) : -1;
  if (pl < 0) {
    o.add("Error: a name is at most %d bytes (with \\ before each *, ? and \\)", BLOCK_MAX_PATTERN);
    return;
  }
  for (int i = 0; i < pl; i++) {
    if ((uint8_t) pat[i] < 0x20) {
      o.add("Error: no control characters in a name");
      return;
    }
  }
  char shown[BLOCK_NAME_MAX + 1];
  showText(shown, sizeof(shown), name, len);
  if (unblock) {   // the rule for this name, with or without mentions
    int i = find(KIND_NAME, true, (const uint8_t*) pat, pl);
    if (i < 0) i = find(KIND_NAME, false, (const uint8_t*) pat, pl);
    if (i < 0) {
      o.add("Error: no rule for %s. The Radio console lists them all: get block.list", shown);
      return;
    }
    char rt[80];
    ruleText(i, rt, sizeof(rt));
    remove(i);
    changed = true;
    o.add("OK - removed: %s", rt);
    return;
  }
  int r = add(KIND_NAME, true, (const uint8_t*) pat, pl);
  if (r <= -3) {
    o.add("> already blocked: %s", shown);
  } else if (r < 0) {
    o.add("%s", addError(r));
  } else {
    changed = true;
    o.add("OK - blocked %s and @[%s] mentions, rule %d", shown, shown, r + 1);
  }
}

void List::slashDirect(bool unblock, const uint8_t* key, const char* name, char* out, size_t cap, bool& changed) {
  Out o(out, cap);
  char shown[BLOCK_NAME_MAX + 1];
  showText(shown, sizeof(shown), name ? name : "", name ? (int) strlen(name) : 0);
  if (unblock) {
    int i = find(KIND_KEY, false, key, BLOCK_KEY_ONE);
    if (i < 0) {
      o.add("Error: %s isn't blocked by key", shown);
      return;
    }
    remove(i);
    changed = true;
    o.add("OK - %s is no longer blocked by key", shown);
    return;
  }
  int r = add(KIND_KEY, false, key, BLOCK_KEY_ONE);
  if (r <= -3) {
    o.add("> already blocked: %s", shown);
  } else if (r < 0) {
    o.add("%s", addError(r));
  } else {
    changed = true;
    o.add("OK - blocked %s by key, rule %d. Their adverts and messages are hidden", shown, r + 1);
  }
}

}  // namespace block
