#pragma once

#include <Arduino.h>

/**
 * Comparing millis() with a time to act at ("the deadline").
 *
 * Written as `millis() >= deadline`, the test breaks when millis() wraps (every 49.7 days): now is
 * near zero, the deadline is a huge number, and the test stays false until millis() has climbed all
 * the way back: weeks with a screen that won't refresh or switch off, or a battery check that never
 * runs. These work on the difference instead, so the wrap doesn't matter.
 *
 * A deadline counts as still to come only if it is less than a day ahead. Anything else is in the
 * past, however long ago: a deadline last set weeks back (a screen that was off, an alert long gone)
 * reads as passed. So never set one a day or more ahead: it would read as passed at once
 * (millisAhead() keeps a delay inside that). To make something due now, set it to millis(), not to a
 * small number.
 *
 * A deadline of 0 is "not set" and reads as passed, as it did with the plain comparison.
 *
 * What is left: a deadline that passed and is then not looked at for 48.7 days reads as "to come"
 * again for up to a day (32 bits can't tell). For something that shows while its deadline is to come
 * (an alert, a backlight), use millisPendingOrClear(), which forgets the deadline once it has passed.
 * For "within N ms of a moment", use millisWithin(), which has no such day.
 */
static const uint32_t MILLIS_DEADLINE_MAX_AHEAD = 24UL * 60 * 60 * 1000;

/** True while 'deadline' is still to come (for `now < deadline`). A deadline of 0 is "none": never to come. */
static inline bool millisPendingAt(uint32_t now, uint32_t deadline) {
  return deadline != 0 && (uint32_t)(deadline - now - 1) < MILLIS_DEADLINE_MAX_AHEAD;
}
/** True once 'deadline' has been reached (for `now >= deadline`). */
static inline bool millisDueAt(uint32_t now, uint32_t deadline) { return !millisPendingAt(now, deadline); }

/** A deadline 'ms' from now, kept inside the day that counts as ahead (for delays a user can set). */
static inline uint32_t millisAhead(uint32_t ms) {
  return millis() + (ms < MILLIS_DEADLINE_MAX_AHEAD ? ms : MILLIS_DEADLINE_MAX_AHEAD - 1);
}

static inline bool millisPending(uint32_t deadline) { return millisPendingAt(millis(), deadline); }
static inline bool millisDue(uint32_t deadline) { return millisDueAt(millis(), deadline); }

/** As millisPending(), and once the deadline has passed it is set to 0 (none), so it can't come round again. */
template <typename T>
static inline bool millisPendingOrClear(T& deadline) {
  if (millisPending((uint32_t)deadline)) return true;
  deadline = 0;
  return false;
}

/** True for 'span' ms from the moment 'since' (for `now < since + span`); false again after that. */
static inline bool millisWithin(uint32_t since, uint32_t span) {
  return (uint32_t)(millis() - since) < span;
}
