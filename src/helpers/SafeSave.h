#pragma once

// Saving a whole file so that a power cut leaves either the old file or the new one, never half of one.
//
// nRF52 (littlefs 2, docs/littlefs2_plan.md): the new bytes go to "<name>.tmp", then a rename puts it over
// <name>, which littlefs 2 does in one commit. Elsewhere: the old remove-then-write.
//
//   char tmp[SAFESAVE_TMP_LEN];
//   File f = safesave::open(fs, "/prefs.json", tmp);
//   bool ok = f && write(f);
//   ok = safesave::close(fs, f, "/prefs.json", tmp, ok);

#include "IdentityStore.h"   // FILESYSTEM, File
#include <stdio.h>

#define SAFESAVE_TMP_LEN 48

namespace safesave {

inline File open(FILESYSTEM* fs, const char* name, char tmp[SAFESAVE_TMP_LEN]) {
#if defined(NRF52_PLATFORM)
  int n = snprintf(tmp, SAFESAVE_TMP_LEN, "%s.tmp", name);
  if (n <= 0 || n >= SAFESAVE_TMP_LEN) tmp[0] = 0;
  fs->remove(tmp);   // left by an earlier cut
  return fs->open(tmp, FILE_O_WRITE);
#elif defined(STM32_PLATFORM)
  tmp[0] = 0;
  fs->remove(name);
  return fs->open(name, FILE_O_WRITE);
#elif defined(RP2040_PLATFORM)
  tmp[0] = 0;
  return fs->open(name, "w");
#else
  tmp[0] = 0;
  return fs->open(name, "w", true);
#endif
}

// Closes f; on nRF52, when ok, renames the temp file over name. Returns whether the save took.
inline bool close(FILESYSTEM* fs, File& f, const char* name, const char* tmp, bool ok) {
  if (f) f.close();
#if defined(NRF52_PLATFORM)
  if (!tmp[0]) return false;
  ok = ok && fs->rename(tmp, name);
  if (!ok) fs->remove(tmp);
#else
  (void) fs; (void) name; (void) tmp;
#endif
  return ok;
}

}
