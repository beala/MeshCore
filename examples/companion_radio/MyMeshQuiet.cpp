// Quiet channels (docs/quiet_channels.md): a channel the owner only wants to hear while they use it,
// like #bots or #test. Messages others send there are dropped before the app or the screen sees them,
// except for 5 minutes after the owner sends one there. '/quiet' typed in the channel sets it.
//
// The table, its timing and its counts are in src/helpers/QuietChannels.h (plain C++, unit tested).
// This file wires it to the companion: the two hooks and the command.

#include "MyMesh.h"

#ifdef MAX_GROUP_CHANNELS

#define QUIET_REPLY_CAP  160   // every reply fits in this, the terminator included

// A channel is known by a hash of its key, the one '/crypto' already uses
static void quietId(const mesh::GroupChannel& ch, uint8_t id[QUIET_ID_LEN]) {
  uint8_t h[8];
  mesh::CryptoV2::policyId(ch.secret, h);
  memcpy(id, h, QUIET_ID_LEN);
}

// A message someone sent on a channel: true if it's to be dropped
bool MyMesh::quietDrops(const mesh::GroupChannel& channel) {
  if (!_prefs.anyQuiet()) return false;   // the usual case: no hash to work out
  uint8_t id[QUIET_ID_LEN];
  quietId(channel, id);
  return _quiet.drops(id, (uint32_t) _ms->getMillis());
}

// The owner sent a message on a channel: a quiet one opens for 5 minutes
void MyMesh::quietSent(const mesh::GroupChannel& channel) {
  if (!_prefs.anyQuiet()) return;
  uint8_t id[QUIET_ID_LEN];
  quietId(channel, id);
  _quiet.sent(id, (uint32_t) _ms->getMillis());
}

// Frees the places held by channels this radio no longer has. \returns  true if any was freed
bool MyMesh::quietPrune() {
  uint8_t kept = 0;
  ChannelDetails ch;
  for (int k = 0; k < MAX_GROUP_CHANNELS; k++) {
    if (!getChannel(k, ch)) continue;
    uint8_t id[QUIET_ID_LEN];
    quietId(ch.channel, id);
    int i = _quiet.find(id);
    if (i >= 0) kept |= (uint8_t) (1 << i);
  }
  bool freed = false;
  for (int i = 0; i < QUIET_MAX; i++) {
    if ((kept & (1 << i)) || !_quiet.used(i)) continue;
    _quiet.remove(i);
    freed = true;
  }
  return freed;
}

// '/quiet' typed in a channel
void MyMesh::handleQuietSlash(const ChannelDetails& ch, const char* arg, char* reply) {
  uint8_t id[QUIET_ID_LEN];
  quietId(ch.channel, id);
  uint32_t now = (uint32_t) _ms->getMillis();
  int i = _quiet.find(id);
  const int cap = QUIET_REPLY_CAP;

  if (*arg == 0) {
    if (i < 0) {
      snprintf(reply, cap, "> %.31s: not quiet. /quiet on ignores what others send here until you send something", ch.name);
      return;
    }
    uint32_t left = (_quiet.openFor(i, now) + 999) / 1000;
    if (left > 0) {
      snprintf(reply, cap, "> %.31s: quiet, open for %u min %u s more. %u ignored since the radio started",
               ch.name, (unsigned) (left / 60), (unsigned) (left % 60), (unsigned) _quiet.dropped(i));
    } else {
      snprintf(reply, cap, "> %.31s: quiet. %u ignored since the radio started", ch.name, (unsigned) _quiet.dropped(i));
    }
  } else if (strcmp(arg, "on") == 0) {
    bool is_new = i < 0;
    i = _quiet.add(id);
    if (i < 0 && quietPrune()) i = _quiet.add(id);
    if (i < 0) {
      snprintf(reply, cap, "Error: %d channels are quiet already, the most there can be", QUIET_MAX);
      return;
    }
    if (is_new) _block_save_pending = true;   // loop() saves the settings
    snprintf(reply, cap, "OK - %.31s is quiet: messages here are ignored until you send one, then shown for %d minutes",
             ch.name, (int) (QUIET_OPEN_MS / 60000UL));
  } else if (strcmp(arg, "off") == 0) {
    if (i < 0) {
      snprintf(reply, cap, "OK - %.31s wasn't quiet", ch.name);
      return;
    }
    unsigned n = _quiet.dropped(i);
    _quiet.remove(i);
    _block_save_pending = true;
    snprintf(reply, cap, "OK - %.31s is back to normal. %u were ignored", ch.name, n);
  } else if (i < 0 && (strcmp(arg, "open") == 0 || strcmp(arg, "now") == 0)) {
    snprintf(reply, cap, "Error: %.31s isn't quiet. Send /quiet on first", ch.name);
  } else if (strcmp(arg, "open") == 0) {
    _quiet.open(i, now);
    snprintf(reply, cap, "OK - %.31s is open for %d minutes", ch.name, (int) (QUIET_OPEN_MS / 60000UL));
  } else if (strcmp(arg, "now") == 0) {
    _quiet.close(i);
    snprintf(reply, cap, "OK - %.31s is quiet again", ch.name);
  } else {
    strcpy(reply, "Error: use /quiet, /quiet on, off, open or now");
  }
}

#endif
