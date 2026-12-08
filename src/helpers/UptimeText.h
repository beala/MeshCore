#pragma once

#include <stdio.h>
#include <MeshCore.h>

// The "uptime" reply, shared by the companion and the CLI of repeaters, room servers and sensors:
// "> up 1d 2h 3m 4s, started by: <reset reason>. The run before crashed: <why>. Stack: N B free".
// The reset reason, last crash and stack low-water mark only where the board can tell. reply must
// hold at least cap + 1 bytes; cap 160 fits the smallest reply buffer handleCommand() is given (166 B).
inline void formatUptime(mesh::MainBoard& board, unsigned long ms, char* reply, int cap = 160) {
  unsigned long secs = ms / 1000;
  int n = snprintf(reply, cap, "> up ");
  if (secs >= 86400 && n < cap) n += snprintf(&reply[n], cap - n, "%lud ", secs / 86400);
  if (secs >= 3600 && n < cap) n += snprintf(&reply[n], cap - n, "%luh ", (secs / 3600) % 24);
  if (n < cap) n += snprintf(&reply[n], cap - n, "%lum %lus", (secs / 60) % 60, secs % 60);
  if (board.isPwrMgtInitialised() && n < cap) {   // why it last started, where the board can tell
    n += snprintf(&reply[n], cap - n, ", started by: %s", board.getResetReasonString(board.getResetReason()));
  }
  const char* crash = board.getLastCrash();
  if (crash && n < cap) n += snprintf(&reply[n], cap - n, ". The run before crashed: %s", crash);
  int stack_free = board.getLoopStackFreeMin();   // least free main-loop stack since boot
  if (stack_free >= 0 && n < cap) snprintf(&reply[n], cap - n, ". Stack: %d B free", stack_free);
}
