#pragma once

// Quiet channels (docs/quiet_channels.md): a channel the owner only wants to hear while they use it.
// Messages others send there are dropped, except for a few minutes after the owner sends one.
//
// The quiet channels are QUIET_MAX ids of QUIET_ID_LEN bytes that belong to the settings
// (NodePrefs::quiet_ids): an id is a hash of the channel's key, so the mode follows the channel and not
// its slot. All zero = unused. The open window and the count of dropped messages are kept here, in
// memory only. Plain C++, unit tested (test/test_quiet).

#include <stdint.h>
#include <string.h>

#define QUIET_MAX       8
#define QUIET_ID_LEN    4
#define QUIET_OPEN_MS   (5UL * 60UL * 1000UL)   // how long a send keeps the channel open

class QuietChannels {
  uint8_t* _ids;                  // QUIET_MAX * QUIET_ID_LEN bytes, the settings'
  uint32_t _until[QUIET_MAX];     // millis() when an open window closes
  uint16_t _dropped[QUIET_MAX];   // messages dropped since the start (stops at 65535)
  uint8_t  _open = 0;             // bit i: channel i's window is open

  uint8_t* id(int i) const { return &_ids[i * QUIET_ID_LEN]; }

public:
  bool used(int i) const {
    static const uint8_t zero[QUIET_ID_LEN] = { 0 };
    return memcmp(id(i), zero, QUIET_ID_LEN) != 0;
  }
  explicit QuietChannels(uint8_t* ids) : _ids(ids) { reset(); }

  // after the settings are read again: the windows and counts belonged to the old ones
  void reset() {
    _open = 0;
    memset(_until, 0, sizeof(_until));
    memset(_dropped, 0, sizeof(_dropped));
  }

  int count() const {
    int n = 0;
    for (int i = 0; i < QUIET_MAX; i++) if (used(i)) n++;
    return n;
  }
  bool anyOpen() const { return _open != 0; }

  /** \returns  the channel's place in the table, or -1 if it isn't quiet */
  int find(const uint8_t* ch_id) const {
    for (int i = 0; i < QUIET_MAX; i++) {
      if (used(i) && memcmp(id(i), ch_id, QUIET_ID_LEN) == 0) return i;
    }
    return -1;
  }

  /** Makes a channel quiet, its window closed. \returns  its place, or -1 if the table is full */
  int add(const uint8_t* ch_id) {
    int i = find(ch_id);
    if (i < 0) {
      for (i = 0; i < QUIET_MAX && used(i); i++) { }
      if (i >= QUIET_MAX) return -1;
      memcpy(id(i), ch_id, QUIET_ID_LEN);
      _dropped[i] = 0;
    }
    close(i);
    return i;
  }

  void remove(int i) {
    memset(id(i), 0, QUIET_ID_LEN);
    _dropped[i] = 0;
    close(i);
  }

  void open(int i, uint32_t now) {
    _until[i] = now + QUIET_OPEN_MS;
    _open |= (uint8_t) (1 << i);
  }
  void close(int i) { _open &= (uint8_t) ~(1 << i); }

  /** \returns  ms until the window closes, 0 if it is closed */
  uint32_t openFor(int i, uint32_t now) {
    if (!(_open & (1 << i))) return 0;
    int32_t left = (int32_t) (_until[i] - now);
    if (left <= 0) {
      close(i);
      return 0;
    }
    return (uint32_t) left;
  }

  // Closes the windows whose time is up. Called from the main loop while any is open, so a deadline
  // is never left to be compared after millis() has wrapped past it.
  void tick(uint32_t now) {
    for (int i = 0; i < QUIET_MAX; i++) openFor(i, now);
  }

  uint16_t dropped(int i) const { return _dropped[i]; }

  /** A message came in on a channel. \returns  true if it is to be dropped (and counts it) */
  bool drops(const uint8_t* ch_id, uint32_t now) {
    int i = find(ch_id);
    if (i < 0 || openFor(i, now) > 0) return false;
    if (_dropped[i] < 0xFFFF) _dropped[i]++;
    return true;
  }

  /** The owner sent a message on a channel: a quiet one opens, or stays open longer */
  void sent(const uint8_t* ch_id, uint32_t now) {
    int i = find(ch_id);
    if (i >= 0) open(i, now);
  }
};
