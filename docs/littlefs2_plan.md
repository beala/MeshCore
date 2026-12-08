# Plan: taking upstream PR #2964 (littlefs 2) into fluxcore

Written 7 Dec 2026. Built the same day: see **Built** at the end for what was done, how it differs from
the plan below, and what is still untested.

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
| **The switch, InternalFS** | The framework runs `lfs_migrate` in place. `setup()` calls it right after the ExtraFS switch (`migrateTo4kBlocks`), while the key is only on InternalFS. 72% (companion) to 91% (repeater) of cut points during it format, and the key is lost. Even on ideal flash it's 43–67%. | [SIM] |
| **The switch, ExtraFS** | `MigrateTo4K` `malloc`s the whole contacts file (350 × 152 B = 53 KB). If that fails it formats anyway: **contacts silently gone**. A fluxcore XIAO has about 53 KB of heap in all [HW, Nov]. A cut between that format and the write-back loses them too. | [CODE] |
| Going back to older firmware | littlefs 1 can't mount the upgraded image [SIM], so `begin()` formats [HW]. **The key is lost.** | [SIM]+[HW] |
| The switch, QSPI (X1) | Already 4 KB blocks under v1, so only `lfs_migrate` runs: all 20 cut points kept every file (small file set). | [SIM] |
| ESP32, RP2040 | The chunk format is common code, so the PR changes their contact files too. ESP32 removes then renames (SPIFFS has no atomic rename). | [CODE] |

**Why `lfs_migrate` rarely recovers on 128 B blocks.** On ideal flash, 16 of the 21 cut points in the middle of the switch end in a format. [SIM, with asserts on]
- The retry gets the same new folder blocks, {6,5}, finds `_main.id` already copied there by the first attempt, and stops with `LFS_ERR_EXIST` at `lfs.c:5828`. `begin()` then formats.
- An uncut switch keeps every file byte for byte. [SIM]

**Wear is a problem today.** The T1, a fluxcore companion on the real mesh, measured 7 Dec with `get flash.wear`: [HW]
- 11,219 page erases in 18.7 h, about 14,400 a day;
- the worst page is 0xD4000, ExtraFS page 0, at 2,760 a day, which passes its 10,000-erase rating in about 4 days.

Under the PR the worst page gets 0.27 erases per save round against about 4 today, about 15 times less. [SIM]
- At the T1's rate (about 690 contact saves a day, from 2,760 ÷ 4), that's about 190 a day, or about 54 days to the rating. [EST]
- littlefs 2 moves a metadata pair after 512 erases (`block_cycles`), which should spread that further. That isn't in the 300-round run.
- Either way, fewer contact saves is needed now and doesn't depend on littlefs, so it's phase 1 below.

In short, the PR makes the steady state safe on companions. Its one-time switch puts every radio's key at risk at the first boot.

## Changes needed

### 1. Key vault (every radio, first)

Keep two raw flash pages outside every filesystem, at **0xD2000–0xD3FFF on every nRF52 build**: just below ExtraFS's region.
- One address, so reflashing between a repeater and a companion still finds it.
- The app's flash limit drops by 8 KB in every linker script: to 0xD2000 from 0xD4000 or 0xED000.

**What it holds:** each page carries a CRC-checked copy of the key and settings (about 1.2 KB) and the channels (about 2.7 KB). The pages take turns, A then B, so a cut while writing one leaves the other.

**Written:**
- at boot, when it's missing or differs from a good key and settings file (so existing radios fill it on the first boot);
- when the key or settings change, which is rare (the clock and admin stamps don't go here);
- on a factory reset, a new key, or a clone receive, so the old key can't come back.

It's written only when the bytes differ.

**Read** at boot when the key file is missing or unreadable, to restore the key and settings. This runs before the firmware would make a new key.

It also holds the switch's state (change 2): an "in progress" flag, a boot counter and a done marker. No filesystem is writable while the switch runs.

A full chip erase from the flasher wipes it, which is intended.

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

1. If the vault's done marker is set, there's nothing to do. Don't go by whether v2 mounts: after a cut in step 4, v2 mounts with the write-back unfinished.
2. Set "in progress" in the vault.
3. Stage what's about to be formatted:
   - Key, settings and channels go into the vault, checked by reading back.
   - Repeaters, room servers and sensors (no ExtraFS in use) copy the whole 28 KB InternalFS image into the unused ExtraFS region first. Every later step reads from that copy, so a cut anywhere just restarts the switch.
   - Companions with ExtraFS:
     - contacts go into the contact table already in RAM, through the normal loader. If there's room, they're also copied raw into the free app flash above the image, with a CRC. The T1 had about 72 KB there in Nov [EST]. With that copy they have a staged copy too;
     - `/crypto_pa` and `/crypto_pb` (2 × 1.2 KB) go into RAM, or with the contacts in that raw copy;
     - InternalFS's small files (bonds, `find_allow`, clock files) are copied onto the new ExtraFS before InternalFS is formatted;
     - ExtraFS goes first.
   - Companions with QSPI: the InternalFS files are copied to QSPI before InternalFS is formatted.
   - Companions with QSPI: the InternalFS files are copied to QSPI before InternalFS is formatted. QSPI itself keeps the PR's `lfs_migrate`, which simulated safe at 4 KB blocks.
4. If a read fails, don't format. Count the failure in `flash.wear` and boot read-only. The boot counter is in the vault: after 3 such boots, format and restore from the vault (key, settings, channels), and the rest is lost.
5. Format with 4 KB blocks, and write everything back through the normal save paths from the staged copies.
6. Set the done marker in the vault, then delete the staged copies.

**What a cut can still cost:** on a companion with no room for the raw contacts copy, the contacts and crypto policies, if the cut falls in the few seconds of step 5, once per radio. Contacts come back from adverts. Everything else has a staged copy.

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

Downgrades to firmware without the vault lose the key after phase 2. The flasher site should warn about that.

Every phase needs its flashsim cases and an SWD cut test on the probe XIAO before it ships.

| Phase | What | Ships as | Stop if |
|---|---|---|---|
| 0 | Measure and prototype. Flash and RAM cost of the PR branch against upstream `dev`. Free heap at boot. Dual-bank OTA against the vault address. Bond and app-connect writes with a phone. InternalFS 4 KB fit with fluxcore's files. The v1 reader and the switch in flashsim. | nothing | flash cost is more than the tightest build's headroom; OTA touches the vault pages; the switch sim loses anything but contacts in step 4 |
| 1 | Key vault (change 1) and fewer contact saves (`docs/ideas.md` A/B, measured with `flash.wear` before and after), both on littlefs 1 | normal releases | — |
| 2 | Framework fork with littlefs 2 for every nRF52 build. ExtraFS and InternalFS at 4 KB (or InternalFS + journal), chunks, the switch (change 2), repeater saves, the smaller changes. | one release, after phase 1 has been out a while | the switch cut test loses the key; contacts lost with no cut |

Porting means bringing the PR's roughly 800 lines across by hand, not merging:
- `DataStore`, `IdentityStore`, `ContactInfo`, `MigrateContactsToChunks`;
- about 9,000 of its lines are a littlefs copy for STM32 that we don't need;
- fluxcore's `DataStore` and `MyMesh` have moved a long way from `dev`.

## Decisions (7 Dec)

1–4 yes, as recommended below. 5 no: nothing goes on #2964 for now. Asking oltaco whether the format is
settled also waits, and gets its own yes before phase 2.

Later on 7 Dec, the user: don't ask about the format, build the whole plan. So nobody upstream was
asked.

Done since:
- Phase 1, fewer saves: the advert copy is saved only when it changed or is a week old, and an advert
  that only moves timestamps saves contacts within the hour (`docs/ideas.md`).
- Phase 1, key vault: `src/helpers/KeyVault.{h,cpp}` (the format, host-tested with a cut at every erase
  and program) and `KeyVaultStore.{h,cpp}` (nRF52: 0xD0000-0xD3FFF, two 8 KB copies through the core's
  page cache). Every nRF52 linker script in `boards/` now ends the program at 0xD0000. Companions keep
  `/_main.id`, `/prefs.json`, `/channels2`; repeaters, room servers and sensors `/_main.id`,
  `/prefs.json`, `/s_contacts`, `/regions2`; KISS modem and secure chat the key. `get vault` reports it.
  Probe XIAO: both filesystems erased over SWD, key, name, radio and channels came back; a cut in the
  page-0 gap during a settings save formatted InternalFS and the key and settings came back.

## The decisions as they were put

1. **Adopt a stalled draft's disk format, or wait for upstream?** If upstream changes the chunk format before merging, fluxcore radios need a second switch.
   - Recommendation: do phases 0 and 1 now. The vault and fewer saves are useful on their own, and the T1's page 0 wear says fewer saves is urgent.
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

## Built (7 Dec)

Phases 1 and 2 are both in, in this order of commits: the key vault (phase 1), the vault below
InternalFS on QSPI companions, then littlefs 2 with the switch.

**What it is.**
- littlefs 2.11.3 and oltaco's CustomLFS2 (03e0a52) are vendored in `lib/Adafruit_LittleFS` and
  `lib/InternalFileSytem` (nRF52 only, `libCompatMode: strict`), in place of the framework's littlefs 1:
  no framework fork to pin. CustomLFS2's `Serial.print`s are behind `QSPI_LOG` (off).
- Both internal-flash filesystems use 4 KB blocks written straight to flash, no page cache in between.
- **Companions:** InternalFS stays at 0xED000 (7 blocks); ExtraFS at 0xD4000 (25 blocks). QSPI keeps
  littlefs's own `lfs_migrate` (`-D LFS_MIGRATE=1`; its blocks were 4 KB already).
- **Repeaters, room servers, sensors, KISS modem, secure chat:** InternalFS moves to 0xD4000 (25 blocks,
  the ExtraFS place they never used), set at link time by `internalfs_location` in each `main.cpp`. A
  full access list (32 × 136 B) doesn't fit in 7 blocks of 4 KB beside everything else.
- **Bluetooth bonds** are flat files in the root (`/bp_<MAC>`, `/bc_<MAC>`), through `-Wl,--wrap` of
  Bluefruit's 10 `bond_*` functions (`FlatBonds.cpp`): its folders would take 6 of InternalFS's 7 blocks.
- **Contacts** are chunk files in the PR's format (`ContactChunks.h`: `/contacts3_NN`, 25 per chunk,
  SHA-256; checked byte for byte against a hash made outside this code). A save rewrites only the chunks
  that changed, each by temp file and rename. A legacy `/contacts3` is converted at load, from its end, a
  chunk at a time. Duplicates are dropped at load (a cut between two chunk renames can leave one twice).
- **Every whole-file save on nRF52 is temp file then rename** (littlefs 2 replaces the old file in one
  commit): the key (`IdentityStore`), companion prefs and channels, repeater prefs (`CommonCLI`), the
  access list, regions, admin stamps (`SafeSave.h`). `*.tmp` files are removed at mount.
- **Advert copies:** 40 (from 100), and `/adv_blobs` isn't carried over in the switch.
- **Clone** sends the contacts from RAM as one `/contacts3` stream (same over-the-air format); the
  receiver removes its chunks and keeps the received file as `/contacts3`, converted at the next boot.
  A contact changing mid-send makes the end-of-send hash disagree and the copy fails, leaving the
  receiver as it was.
- `get fs` (both CLIs) reports the switch.

**The switch (`FsSwitch.cpp`), as built.** It differs from change 2 above:
- **No state in the vault.** A littlefs 1 filesystem still in place means "not switched".
- **Moved (non-companion):** the old files are read in place with `Lfs1Reader` (read-only littlefs 1,
  host-tested against littlefs 1.7's own images and fuzzed), copied into the new filesystem, and only
  then is the old place erased, page 0 first.
- **In place (companion InternalFS and ExtraFS):**
  - the small files, key first, go into the key vault (with the other filesystem's vault entries kept);
  - everything goes into a one-copy stage (a `KeyVault` with a marker naming the filesystem). The stage is
    the spare flash between the program and the vault when it's big enough (the XIAO has 116 KB).
    Otherwise it's the companion's contact table, which is still empty at that point (about 66 KB on
    the XIAO). As a last resort it's the heap, keeping 16 KB for littlefs;
  - contacts are staged packed (empty name and path tails left out);
  - then the format, and the write-back. A stage in flash naming the filesystem means "write back again".
- If nothing could hold the files and the vault didn't take the key, the radio reboots and tries again (3
  times, counted in kept RAM) before it formats.

**Tests.**
- Host: ContactChunks (format vs an outside hash, pack/unpack, corrupt chunks), KeyVault one-copy stage
  with a cut at every erase and program, `forEach`, Lfs1Reader (plus a bound on folder-tail loops). All
  native suites pass, ASAN included. New fuzzer `fuzz_lfs1` (corrupt littlefs 1 images with fixed CRCs);
  all fuzzers ran clean.
- **Hardware, probe XIAO, internal-flash companion with 230 contacts, a channel and a key, vault blank
  (a radio coming from pre-vault firmware), power cut over SWD + `uhubctl`:** [HW]

| Cut | Next boot | Key, name, radio, channel | Contacts |
|---|---|---|---|
| none | switched | same | 230 of 230 |
| after staging, before InternalFS format | write-back again | same | 230 |
| InternalFS done, before ExtraFS format | write-back again | same | 230 |
| InternalFS write-back, 2 files in | write-back again | same | 230 |
| ExtraFS formatted, before the contacts | write-back again | same | 230 |
| in the middle of the contact chunks | write-back again | same | 230 |
| in the middle of staging | starts again | same | 230 |
| RAM stage (forced), none | switched | same | 230 |
| RAM stage, in the middle of the contact chunks | — | same | 125 (the chunks written before the cut) |
| no stage anywhere (forced) | formatted | same, from the vault | 0 |

- **Hardware, upstream MeshCore to fluxcore (7 Dec, upstream dev a362a18f, XIAO USB companion):** blank
  flash, upstream set up (name, 908 MHz, `#uptest` channel, 150 contacts added over the companion
  protocol, rebooted), then fluxcore 1857650d flashed over it (`tools/fsswitch_bench/uptest.sh`). [HW]
  - ExtraFS build (as RAK4631): "switched (2 files); ExtraFS switched (2 files, 150 contacts)";
  - QSPI build (as stock XIAO): "switched (2 files); contacts on the QSPI chip";
  - both: same key, name, radio, channel, 150 contacts (+ fluxcore's own "Radio console"), and the same
    again after a second boot. Going back to upstream would wipe everything: it has no vault.
- **Hardware, repeater (name, radio, tx, guest password, region, an admin):** no cut, a cut while
  copying, a cut before erasing the old place, a cut with only its page 0 erased: every setting the same
  each time. [HW]
- A Bluetooth bond file in the old InternalFS came out as `/bp_<MAC>` with its bytes. [HW]
- **Phone reconnect:** a phone paired with the old Bluetooth companion (Secure Connections, PIN) and
  reconnected by itself after the switch, with no PIN asked: the bond came through `/bp_<MAC>`. [HW]
- **QSPI (XIAO, contacts on the flash chip):** 260 contacts and 3 channels added on the old firmware,
  then the new one: `lfs_migrate` on the chip and the InternalFS switch kept the key, name, radio, all
  3 channels and all 260 contacts. Again on the final code (lfs_migrate in QSPI builds only): the same,
  and two contacts deleted afterwards were gone after a reboot with the other 258 intact, none twice. [HW]
- **Serial DFU from the littlefs 1 release** (`adafruit-nrfutil dfu serial`; the flasher sends the same
  start command): the switch ran at the first boot; key, name, radio, channel and all 230 contacts
  kept. [HW] A repeater the same way: its files copied to 0xD4000, every setting kept, and again after a
  second update. [HW]
- **Serial DFU doesn't write above the program**, even when the new image would fit a second bank: a
  pattern from 0x88000 to 0xCFFFF survived a 367 KB update over a 367 KB program. [HW] (Bluetooth
  over-the-air DFU wasn't tried; its second bank would sit above the program.)
- **A contact deleted after the switch, cut after the first chunk's rename:** 229 of 229 kept, none
  twice. [HW]
- **Junk in the stage area** (random bytes in the spare flash before the switch, as an update could
  leave there): switched, nothing lost. [HW]
- **Reboot-and-retry** forced (`-D FSSWITCH_TEST_NO_SEED`, no stage): 3 tries, then on. [HW]
- **Stack:** the main loop has 1264 B free after 230-contact saves, as on the littlefs 1 build (1256 B);
  the switch's own boot dips to 912 B once. The first chunk save held 14 headers on the stack and
  overflowed it; its buffers are static now. [HW]
- **Going back to a littlefs 1 firmware wipes contacts and channels.** Back to the vault release
  (f689dd02) from a switched QSPI XIAO: key, name and radio restored from the vault ("2 files restored
  at boot"), channels and contacts gone. Updating again switched cleanly with the key kept. [HW] Back to
  firmware older than the vault loses the key too.
- Build: ESP32 (Heltec V3) and Pico W companions build; the STM32 companion overflowed before this work
  (64 KB over, 440 B more now). Every build published on the flasher (24: T1, X1, WisMesh Tag,
  T1000-E, RAK 3401 booster, AB Labs XIAO and WisBlock NiceRF; companions, repeaters, room servers)
  builds on 939fb7d9. Other nRF52 envs weren't all built; the ones that were failed only where they
  fail without this work.
- Bench scripts: `tools/fsswitch_bench`.
- The AB Labs 2.4 GHz companion leaves out the VL53L0X and BME680 drivers to fit (approved 7 Dec):
  7.1 KB left on Bluetooth, 17.4 KB on USB.

**Tests planned and not written.**
- A host test of `DataStore`'s chunk save and load (a mock filesystem, cuts between renames); the
  hardware cut tests above cover it for now.
- A `tools/flashsim` run of the switch itself.

The chunk reader has a fuzzer (`fuzz_chunks`: `check`, `fromRecord`, staged-record `unpack`/`pack`). A
loaded name is now always ended inside its 32 bytes, as a damaged record could leave it unended (the
littlefs 1 loader didn't end it either).

**Still untested.**
- Bluetooth (over-the-air) DFU and UF2 from a littlefs 1 release; serial DFU and SWD were used.
- A RAK4631 companion: it stages in the contact table (its spare flash is one page), so a cut during
  its write-back loses the contacts. Its program has about 4.4 KB left before the vault.
- Wear on the T1 after the switch (`get flash.wear` over a day).
- A clone between a littlefs 1 and a littlefs 2 radio.
- The flasher site should warn that going back to a littlefs 1 firmware wipes contacts and channels
  (and the key too on firmware older than the vault).
