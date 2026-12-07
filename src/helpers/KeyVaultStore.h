#pragma once

// The key vault (KeyVault.h) on the nRF52: two copies of 8 KB at 0xD0000-0xD3FFF, below ExtraFS
// (0xD4000) and InternalFS (0xED000). Every nRF52 linker script in boards/ ends the program at 0xD0000;
// a build whose program reaches further (a linker script from elsewhere) runs with the vault off.
// Other platforms: no vault, these do nothing.

#include <stddef.h>
#include <stdint.h>
#include "KeyVault.h"

#define KEYVAULT_BASE       0xD0000
#define KEYVAULT_COPY_SIZE  0x2000

namespace keyvault {

#if defined(NRF52_PLATFORM)
// fs0, fs1: the filesystems the list's fs 0 and 1 mean (fs1 may be NULL). Brings back any listed file
// that is missing (call before the key is loaded), then saves the vault if the files differ from it.
void begin(void* fs0_adafruit_littlefs, void* fs1_adafruit_littlefs, const KeyVault::Entry* list, int n);
void changed();      // a listed file was saved: copy it within the hour (settings can change often)
void changedNow();   // the key was saved: copy it now
void loop();
void wipe();         // a factory reset: forget the old key and settings
void report(char* reply, size_t max);   // the reply to 'get vault'
#else
inline void begin(void*, void*, const KeyVault::Entry*, int) {}
inline void changed() {}
inline void changedNow() {}
inline void loop() {}
inline void wipe() {}
inline void report(char* reply, size_t max) { if (max) { reply[0] = 0; } }
#endif

}
