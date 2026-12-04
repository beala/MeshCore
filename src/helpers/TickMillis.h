#pragma once

#include <stdint.h>

/**
 * millis() for a system that counts time in ticks that aren't milliseconds (the nRF52's FreeRTOS:
 * 1024 a second, in 32 bits).
 *
 * The Adafruit core's millis() is tick * 1000 / 1024. When the tick count wraps (48.5 days), that
 * drops from 4,194,303,999 to 0, not from 2^32 - 1: every "now - then" taken across it comes out
 * 100,663,296 ms (28 hours) too large. The clock gained 28 hours, and nothing lets a clock be set back.
 *
 * Here the tick count is carried on past 32 bits, so the result runs through its full 32 bits and
 * wraps the way every "now - then" in the firmware expects.
 */
namespace tickmillis {

/**
 * The tick count carried on past 32 bits.
 *
 * 'state' remembers the wraps counted so far (bits 31..1) and which half of the 32-bit range the last
 * tick seen was in (bit 0). Coming back from the upper half to the lower one is a wrap. It has to be
 * called at least once in each half (24 days).
 *
 * Made for callers that can interrupt each other, without a lock: each one reads the state FIRST, then
 * the tick, and works from that pair alone, so its answer is right whatever the others do meanwhile.
 * It then stores new_state only if the state is still the one it read (compare-and-swap); losing that
 * is fine, because whoever won stored a state at least as new.
 *
 * \param state      as read before 'tick' was
 * \param new_state  OUT: what to store
 */
inline uint64_t extend(uint32_t state, uint32_t tick, uint32_t& new_state) {
  uint32_t wraps = state >> 1;
  uint32_t half = tick >> 31;
  if (half == 0 && (state & 1) != 0) wraps++;
  new_state = (wraps << 1) | half;
  return ((uint64_t)wraps << 32) | tick;
}

inline uint32_t toMillis(uint64_t ticks, uint32_t ticks_per_sec) {
  return (uint32_t)(ticks * 1000 / ticks_per_sec);
}

}  // namespace tickmillis
