#pragma once

#include <stdint.h>
#include <string.h>
#include <helpers/sensors/LPPDataHelpers.h>

/**
 * A telemetry subscription's list of minimum changes (ClientInfo::extra.sensor.min_deltas), and the
 * snapshot of last values beside it (prev_telem). Both hold entries of: channel, LPP type, then a value
 * whose size comes from the type (2 bytes for a voltage, 9 for a GPS position).
 *
 * The subscriber chooses the types, so an entry's size has to be checked against the arrays before
 * anything is read or written at it: a GPS entry starting at byte 8 would otherwise run 5 bytes past
 * the end, into the next client's record.
 */
namespace telemdeltas {

static const uint8_t MAX_LEN = 14;   // sizeof min_deltas and of prev_telem

/**
 * The entry starting at byte 'i' of a list 'len' bytes long.
 * \param sz  OUT: size of the entry's value
 * \returns   false when the list ends at 'i', or the entry wouldn't fit in the arrays
 */
inline bool entryAt(const uint8_t* deltas, uint8_t len, uint8_t i, uint8_t& sz) {
  if (len > MAX_LEN || i + 2 >= len) return false;
  sz = LPPData::getDataSize(deltas[i + 1]);
  return i + 2 + sz <= MAX_LEN;
}

/**
 * True if a value of this size is one number that LPPData::getFloat() and putFloat() can handle. Types
 * made of several numbers (GPS 9 bytes, accelerometer 6, colour 3 x 1 ...) are not: those two shift by
 * the whole size, which is undefined past 4 bytes. Entries that fail this are carried but not compared.
 */
inline bool isNumber(uint8_t type, uint8_t sz) {
  return sz >= 1 && sz <= 4 && type != LPP_COLOUR;
}

/** True if every entry of the list fits. A list that fails this is refused when subscribing. */
inline bool fits(const uint8_t* deltas, uint8_t len) {
  if (len > MAX_LEN) return false;
  uint8_t i = 0, sz;
  while (i + 2 < len) {
    if (!entryAt(deltas, len, i, sz)) return false;
    i += 2 + sz;
  }
  return true;
}

/** Stores a checked list, with the rest of both arrays zeroed. \returns false (nothing stored) if it doesn't fit */
inline bool store(uint8_t dest[MAX_LEN], uint8_t prev[MAX_LEN], uint8_t& dest_len, const uint8_t* deltas, uint8_t len) {
  if (len < 3 || !fits(deltas, len)) return false;
  memset(dest, 0, MAX_LEN);
  memset(prev, 0, MAX_LEN);
  memcpy(dest, deltas, len);
  dest_len = len;
  return true;
}

}  // namespace telemdeltas
