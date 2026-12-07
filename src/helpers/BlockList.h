#pragma once
// Blocking on a companion: rules that hide channel messages, adverts and direct messages from people
// the owner has blocked (docs/blocking.md). Plain C++, no Arduino or mesh includes, so the unit tests
// and the fuzzer use exactly this code.
//
// The rules live in 256 packed bytes that belong to the settings (NodePrefs::block_rules); List works
// on them through a pointer. Each rule is a head byte, then 1 to 31 bytes of data:
//   bits 0-4 length of the data, bits 5-6 kind (0 name, 1 msg, 2 key), bit 7 a flag
//   (name: also catch @[name] mentions, a 'user' rule; key: a prefix rule, written with '*'; msg: 0).
// A head byte of 0 ends the list and every byte after it is 0. This is a saved format.
//
// Every text that comes from a stranger is handled as (pointer, length); every reply is written with a
// length known to fit (BLOCK_REPLY_CAP) and a list never cuts a line in half.
#include <stdint.h>
#include <stddef.h>

#define BLOCK_BUF_SIZE     256   // the packed rules, saved in the settings
#define BLOCK_MAX_RULES    40
#define BLOCK_MAX_PATTERN  31    // bytes of a pattern or of a key prefix
#define BLOCK_KEY_ONE      7     // bytes of key kept for a rule that blocks one radio
#define BLOCK_REPLY_CAP    160   // every reply fits in this, the terminator included
#define BLOCK_SEEN_SIZE    128   // the recent channel senders, packed
#define BLOCK_NAME_MAX     31    // bytes of a name kept or shown

namespace block {

enum Kind : uint8_t { KIND_NAME = 0, KIND_MSG = 1, KIND_KEY = 2 };
enum What : uint8_t { WHAT_NONE = 0, WHAT_CHANNEL, WHAT_ADVERT, WHAT_DIRECT, WHAT_DAMAGED };

// Wildcard match of the whole text: '*' any run of bytes, '?' one byte, '\*' '\?' '\\' themselves,
// ASCII letters in either case. A loop with one remembered restart point: work is at most
// plen * tlen steps, whatever the bytes.
bool match(const char* pat, int plen, const char* text, int tlen);

// Where a channel text's name ends: the index of the first ": ", or -1 when it has no name
// (no ": ", or nothing before it)
int nameEnd(const char* text, int tlen);

// A name as a pattern that matches only itself: '*', '?' and '\' escaped. The length written, or -1
// if it doesn't fit in BLOCK_MAX_PATTERN bytes (a shortened rule would block someone else).
int escapeName(const char* name, int len, char* out);

// Copies at most max bytes of s (len bytes) into out (room bytes, the terminator included) for a
// reply: bytes below 0x20 and 0x7F become '?', and a cut never lands inside a UTF-8 character.
// Returns the length written.
int showText(char* out, int room, const char* s, int len, int max = BLOCK_NAME_MAX);

// A reply being built: lines are added whole or not at all, and nothing is written past cap
class Out {
  char* _p;
  int _cap, _n;
public:
  Out(char* p, size_t cap);
  bool add(const char* fmt, ...)
#if defined(__GNUC__)
    __attribute__((format(printf, 2, 3)))
#endif
    ;
  int len() const { return _n; }
  int left() const { return _cap - _n; }
};

// Radios this one knows (its contacts, and adverts heard lately), for key rules
class Known {
public:
  virtual ~Known() { }
  virtual int count() = 0;
  // key: key_len bytes (at least BLOCK_KEY_ONE); name: a C string, may be empty
  virtual bool get(int i, const uint8_t*& key, int& key_len, const char*& name) = 0;
};

// Names heard lately on channels, newest first, packed: a length byte then the name, 0 ends
class Seen {
  uint8_t _buf[BLOCK_SEEN_SIZE];
public:
  Seen() { clear(); }
  void clear();
  void add(const char* name, int len);
  int count() const;
  bool get(int i, const char*& name, int& len) const;
  const uint8_t* raw() const { return _buf; }
  bool selfCheck() const;   // whole entries only, zeros after (for the fuzzers)
};

struct Rule {
  Kind kind;
  bool flag;
  const uint8_t* data;
  uint8_t len;
};

class List {
  uint8_t* _buf;           // BLOCK_BUF_SIZE bytes, the settings'
  uint8_t _count = 0;
  uint16_t _used = 0;
  bool _damaged = false;   // the saved rules didn't pass the load check and were cleared
  uint8_t _hits[BLOCK_MAX_RULES];
  // the last thing blocked
  int8_t _last_rule = -1;  // -1: nothing yet; -2: its rule was removed since
  uint8_t _last_what = WHAT_NONE;
  char _last_name[BLOCK_NAME_MAX + 1];

  int findChannel(const char* text, int tlen) const;
  int findSender(const uint8_t* key, int klen, const char* name, int nlen, bool fav) const;
  void record(int rule, What what, const char* name, int nlen);
  void removed(int i);
  int addKey(const char* hex, Known* known, char* out, size_t cap, bool& changed);
  int addPattern(Kind kind, bool flag, const char* pat, char* out, size_t cap, bool& changed);

public:
  explicit List(uint8_t* buf);

  // Checks the saved bytes: every kind known, every length 1 to 31 and inside the buffer, at most 40
  // rules, zeros after the end, and the count and length saved beside them. If anything is off, the
  // rules are cleared and damaged() says so. Returns false then.
  bool load(int saved_count, int saved_used);
  static bool walk(const uint8_t* buf, int& count, int& used);

  int count() const { return _count; }
  int used() const { return _used; }
  bool damaged() const { return _damaged; }
  uint32_t totalHits() const;
  int hits(int i) const { return i >= 0 && i < _count ? _hits[i] : 0; }
  bool rule(int i, Rule& r) const;
  bool selfCheck() const;   // the buffer passes the load check with this count and length; strings ended

  // n: 0-based. Same kind, flag and data, letters in either case. -1 if none.
  int find(Kind kind, bool flag, const uint8_t* data, int len) const;
  // Adds a rule. The new rule's index; -1 full (count or bytes), -2 bad (length), or -(3 + i) when
  // rule i already is the same.
  int add(Kind kind, bool flag, const uint8_t* data, int len);
  bool remove(int i);
  void clear();

  // The checks on what's received. Each returns the rule that caught it (0-based) and counts the hit,
  // or -1 when it isn't blocked.
  // A channel message's text ("name: message"): name, mention and msg rules.
  int onChannel(const char* text, int tlen, What what = WHAT_CHANNEL);
  // A repaired channel message whose name is already split off (name NULL or nlen 0: lost, so only msg
  // rules), and the rest
  int onChannelParts(const char* name, int nlen, const char* rest, int rlen, What what);
  // An advert or a direct message: key rules (key NULL: none), then name rules unless fav
  int onSender(const uint8_t* key, int klen, const char* name, int nlen, bool fav, What what);

  // Replies, each at most cap bytes with its terminator
  int ruleText(int i, char* out, int room) const;   // "user bob*", "key a1b2c3d4e5f6a7", "key a1*"
  void replyStatus(char* out, size_t cap) const;
  void replyList(int start, char* out, size_t cap) const;   // start: 1-based
  void replyLast(char* out, size_t cap) const;
  void replyTest(const char* text, char* out, size_t cap) const;
  static void replySeen(const Seen& seen, int start, char* out, size_t cap);
  // the known radios, each once: "<first 7 bytes of key, hex> <c contact|h heard> <name>"; filter: a
  // pattern their names must match (NULL: all)
  static void replyKnown(Known* known, int start, const char* filter, char* out, size_t cap);

  // The console commands: 'block ...', 'unblock ...', 'get block[.list|.seen|.last|.known]'. False if the
  // command isn't one of these. changed: the rules changed and want saving.
  bool command(const char* cmd, Known* known, const Seen& seen, char* out, size_t cap, bool& changed);
  // '/block' and '/unblock' typed in a channel (arg: what follows, may be empty)
  void slashChannel(bool unblock, const char* arg, const Seen& seen, char* out, size_t cap, bool& changed);
  // '/block' and '/unblock' typed in a direct message with this contact
  void slashDirect(bool unblock, const uint8_t* key, const char* name, char* out, size_t cap, bool& changed);
};

}  // namespace block
