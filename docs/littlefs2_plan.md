# Plan: taking upstream PR #2964 (littlefs 2) into fluxcore

Written 7 Dec 2026. Nothing here is built yet.

**What it's based on.** Upstream [PR #2964](https://github.com/meshcore-dev/MeshCore/pull/2964) ("LFSv2 + Chunked Contacts", oltaco):
- head 0642362, a draft, last changed 22 Aug, conflicts with `dev`;
- its framework: `oltaco/Adafruit_nRF52_Arduino` branch `lfs2-testing` at 11cbc37 (littlefs 2.11);
- its ExtraFS driver: `oltaco/CustomLFS2` at 03e0a52.

**How each claim is known.**
- **[HW]** seen on the probe XIAO over SWD.
- **[SIM]** `tools/flashsim`, the real littlefs code with cuts at every step.
- **[CODE]** read in the source.
- **[EST]** an estimate.

## Why

nRF52 radios lose their key, settings and contacts when power is cut mid-save. [HW]
- The filesystems use 128-byte blocks on flash that erases in 4 KB pages, so the flash cache erases a whole page and writes it back on every save.
- Page 0 holds the filesystem's root records. A cut in that gap fails the mount, and `begin()` then formats.
- On a repeater, 88% of simulated cuts during saves lose something, and 35% format. [SIM]

#2964 is the fix upstream's maintainers back: liamcottle and oltaco both name the same cause.

## What the PR fixes and what it doesn't

| Part | With the PR | How known |
|---|---|---|
| Companion ExtraFS (key, settings, channels, advert records, 350 contacts in 14 chunks) | 0 losses over 300 adverts (3,972 cut points) | [SIM] |
| ExtraFS after several cuts in a row | 2 of 400 runs out of space: each cut can leave a `.tmp`, and the PR only removes one when that chunk is saved again. No data lost. | [SIM] |
| Companion InternalFS (key backup, Bluetooth bonds) | Still 128 B blocks behind the page cache: 50% of cuts during a bond write format it | [SIM] |
| Repeater, room server, sensor | `CommonCLI` untouched: 32% format, 56% lose prefs. Today's risk, unchanged. | [SIM] |
| QSPI (X1) | A failed mount formats; the key's main copy lives there under the PR. The InternalFS backup brings it back. | [CODE] |
| **The switch, InternalFS** | The framework runs `lfs_migrate` in place, and `InternalFS.begin()` is the first thing `setup()` does, while the key is only on InternalFS. 72% (companion) to 91% (repeater) of cut points during it format, and the key is lost. Even on ideal flash it's 43–67%. | [SIM] |
| **The switch, ExtraFS** | `MigrateTo4K` `malloc`s the whole contacts file (350 × 152 B = 53 KB). If that fails it formats anyway: **contacts silently gone**. A fluxcore XIAO has about 53 KB of heap in all [HW, Nov]. A cut between that format and the write-back loses them too. | [CODE] |
| Going back to older firmware | littlefs 1 can't mount the upgraded image [SIM], so `begin()` formats [HW]. **The key is lost.** | [SIM]+[HW] |
| ESP32, RP2040 | The chunk format is common code, so the PR changes their contact files too. ESP32 removes then renames (SPIFFS has no atomic rename). | [CODE] |

**Why `lfs_migrate` can't be retried.** When it's run again after a cut, it fails with `LFS_ERR_EXIST` at its duplicate-name check (`lfs.c:5828`). The new folder the first attempt started already holds the entries it copied, so `begin()` formats. [SIM, with asserts on]
- So it isn't a one-off weak step: a half-done switch can't be finished at all.
- A clean, uncut switch keeps every file byte for byte. [SIM]

**Wear.** The worst ExtraFS page gets 0.27 erases per save round against about 4 today, about 15 times less. [SIM]
- At about 850 contact saves a day, that page reaches its 10,000-erase rating in about 43 days. [EST]
- Today's firmware would get there about 15 times sooner at the same rate. Saves are batched, so the real rate is likely lower, but it hasn't been measured.
- So fewer contact writes stays in the plan, as phase 3.

In short, the PR makes the steady state safe on companions. Its one-time switch puts every radio's key at risk at the first boot.

## Changes needed

### 1. Key vault (every radio, first)

Keep two raw flash pages outside every filesystem, at **0xD2000–0xD3FFF on every nRF52 build**: just below ExtraFS's region.
- One address, so reflashing between a repeater and a companion still finds it.
- The app's flash limit drops by 8 KB in every linker script: to 0xD2000 from 0xD4000 or 0xED000.

**What it holds:** each page carries a CRC-checked copy of the key and settings (about 1.2 KB) and the channels (about 2.7 KB). The pages take turns, A then B, so a cut while writing one leaves the other.

**Written** when any of these happen:
- the key or settings change, which is rare (the clock and admin stamps don't go here);
- a factory reset;
- a new key;
- a clone receive.

Each rewrites the vault, so the old key can't come back.

**Read** at boot when the key file is missing or unreadable, to restore the key and settings.

It doesn't depend on littlefs, so it ships first, in a littlefs 1 release:
- it fixes "lost my key and settings" for every radio straight away;
- it makes the switch safe;
- a downgrade to any fluxcore release that has the vault gets the key back.

**Gates:**
- check the Adafruit bootloader's dual-bank OTA, which can stage a new image above the app and run over the vault;
- check the flash headroom of the tightest build (the T1 had 92 KB free on 7 Nov).

### 2. A switch that can be cut anywhere

Don't use `lfs_migrate`, and don't `malloc`. Add a small read-only littlefs 1 reader to our framework fork:
- it finds a file through the old folders with littlefs's own v1 code (the `lfs1_*` functions, already built under `LFS_MIGRATE`);
- it reads the file's data with v2's code, since the data format is the same.

**First boot**, both filesystems straight to 4 KB blocks, one switch for each radio (see change 3):

1. If v2 mounts, there's nothing to do.
2. Stage what's about to be formatted:
   - Key, settings and channels go into the vault, checked by reading back.
   - Repeaters, room servers and sensors (no ExtraFS in use) copy the whole 28 KB InternalFS image into the unused ExtraFS region first. Every later step reads from that copy, so a cut anywhere just restarts the switch.
   - Companions with ExtraFS:
     - contacts go into the contact table already in RAM, through the normal loader;
     - InternalFS's small files (bonds, block lists, `find_allow`, clock files) are copied onto the new ExtraFS before InternalFS is formatted;
     - ExtraFS goes first.
   - Companions with QSPI: the InternalFS files are copied to QSPI before InternalFS is formatted.
3. If a read fails, don't format. Count the failure in `flash.wear` and boot read-only. After 3 boots like that, format and restore from the vault (key, settings, channels); the rest is lost.
4. Format with 4 KB blocks and write everything back through the normal save paths.
5. Write a done marker, then delete the staged copies.

**What a cut can still cost:** on companions, the contacts, if it falls in the few seconds of step 4, once per radio. They come back from adverts and the phone app. Everything else has a staged copy.

**Gates:**
- [SIM] the reader, prototyped in flashsim against the two v1 images;
- [SIM] the whole switch from a 350-contact companion image and a repeater image, cut at every step;
- [HW] the same on the probe XIAO, with the breakpoint and power cut.

### 3. InternalFS on 4 KB blocks too, decided before phase 2

This removes the page-erase problem everywhere, repeaters included. [SIM, earlier]
- littlefs 2 with 4 KB blocks on the 7 InternalFS pages: 0 losses with the USB companion, repeater and "flat bonds" file sets.
- Bluefruit's bond folders cost 2 blocks each and need 10 pages, so the framework fork writes bonds as files in the root.

**Gate, in phase 0:** a fit run with every fluxcore InternalFS file on a BLE build.
- If it doesn't fit, InternalFS stays at 128 B under v2 with the journal under the page cache.
- The journal on v2 is still to be simulated.

Either way, InternalFS is switched only once.

### 4. Saves on repeaters, room servers and sensors

- Save `CommonCLI` prefs, the ACL, regions and stamps by temp file then rename.
- Take the PR's temp-and-rename `IdentityStore` with `snprintf` (it uses `sprintf`).

### 5. Smaller changes

- **Temp-file sweep:** remove `*.tmp` at mount on every filesystem.
- **Clone:**
  - keep the over-the-air format;
  - the receiver loads contacts into RAM and saves through `saveContacts`, with no 53 KB `/clone_contacts` temp file (it doesn't fit beside the chunks);
  - test a pair on different filesystem versions.
- **Placement:** the often-written small files (`clktime`, stamps) go where they're inline and atomic. ExtraFS is 22 of 25 blocks with 350 contacts. [SIM]
- **Serial:** `CustomLFS2_QSPIFlash.cpp` has 91 `Serial.print` lines, which land in the USB companion's frame stream. Remove them, or put them behind a debug flag.
- **FlashWear:** it hooks littlefs 1's `lfs_config`. Port it to v2 and check that it still counts on the direct driver.
- **Advert records:** 100 → 40 (decision 4).
- **Dependencies:** fork the framework branch and CustomLFS2 into our own repos and pin commits; the PR points at a branch name.
- **ESP32 and RP2040:** take the chunk format, since it's common code. No filesystem change there.
- **Tests:**
  - a host filesystem mock for `DataStore` chunk saves;
  - a fuzzer for the chunk loader (header, tombstones, sha256);
  - ASAN CLI tests.

## Phases

Every phase needs its flashsim cases and an SWD cut test on the probe XIAO before it ships.

| Phase | What | Ships as | Stop if |
|---|---|---|---|
| 0 | Measure and prototype. Flash and RAM cost of the PR branch against upstream `dev`. Free heap at boot. Dual-bank OTA against the vault address. Bond and app-connect writes with a phone. InternalFS 4 KB fit with fluxcore's files. The v1 reader and the switch in flashsim. | nothing | flash cost is more than the tightest build's headroom; OTA touches the vault pages; the switch sim loses anything but contacts in step 4 |
| 1 | Key vault (change 1) on littlefs 1 | a normal release | — |
| 2 | Framework fork with littlefs 2 for every nRF52 build. ExtraFS and InternalFS at 4 KB (or InternalFS + journal), chunks, the switch (change 2), repeater saves, the smaller changes. | one release, after phase 1 has been out a while | the switch cut test loses the key; contacts lost with no cut |
| 3 | Fewer contact saves (`docs/ideas.md` A/B), after measuring the real save rate with FlashWear | release | — |

Porting means bringing the PR's roughly 800 lines across by hand, not merging:
- `DataStore`, `IdentityStore`, `ContactInfo`, `MigrateContactsToChunks`;
- about 9,000 of its lines are a littlefs copy for STM32 that we don't need;
- fluxcore's `DataStore` and `MyMesh` have moved a long way from `dev`.

## Decisions for you

1. **Adopt a stalled draft's disk format, or wait for upstream?** If upstream changes the chunk format before merging, fluxcore radios need a second switch.
   - Recommendation: do phases 0 and 1 now, since the vault is useful on its own.
   - Ask oltaco whether the format is settled before phase 2.
2. **Vault in its own release first, or everything at once?**
   - Recommendation: its own release. It protects every radio now, and makes the switch and any downgrade safe.
3. **Repeaters in the same phase 2 switch as companions?**
   - Recommendation: yes. It's one framework pin and one switch, and it fixes their page-0 problem too.
4. **Advert records 100 → 40?**
   - Recommendation: accept. The oldest go first and come back with the next advert.
5. **Tell upstream?** The switch findings (`lfs_migrate` can't be retried, and the `malloc`) affect every upstream radio if #2964 merges as it is.
   - Recommendation: a short comment on #2964 with the simulator results.
   - I'll show you the text first.
