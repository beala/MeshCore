# Ideas

Things worth doing that aren't being done yet. Each entry says what the problem is, what was measured,
the options with what they cost, and where to start, so it can be picked up cold. Newest first. When one
is built, move its write-up to that feature's doc and delete it here.

## Companions wear out their flash saving contacts (Dec 2026)

**The problem.** A companion rewrites its whole contacts file a few seconds after every advert it hears
from a contact it holds, and after every advert at all when it adds contacts automatically and overwrites
the oldest. Usually only two timestamps changed. This is upstream behaviour.

**Where in the code.**

- `BaseChatMesh::onAdvertRecv` (src/helpers/BaseChatMesh.cpp) updates the contact and calls
  `onDiscoveredContact(*from, is_new, ...)`. A contact added by auto-add reaches it with `is_new` false.
- `MyMesh::onDiscoveredContact` (examples/companion_radio/MyMesh.cpp) sets `dirty_contacts_expiry` to 5 s
  ahead (`LAZY_CONTACTS_WRITE_DELAY`) for anything in `contacts[]`, with no check for what changed. So do
  `onContactPathUpdated` and the add, update, remove and reset-path commands.
- `DataStore::saveContacts` removes `/contacts3` and writes every contact again: 152 bytes each, 53 KB for
  350.
- Each advert also rewrote its record in `/adv_blobs` (`DataStore::putBlobByKey`), and LittleFS version 1
  rewrites the rest of that file after it. **Done 7 Dec:** the copy, kept for Share and Export, is now saved
  only when the contact's name, type or position changed, it has none, or it is a week old
  (`BaseChatMesh::advertCopyDue`). On the internal-flash test XIAO, 4 adverts plus mesh traffic went from
  55 erases (33 of them advert copies) to 17 (none). ESP32/RP2040 keep one file per key with no save
  time, so they still save every advert. What's left per advert is the contact save below.
- Under it: `InternalFS` and the 100 KB `ExtraFS` at 0xD4000 are LittleFS v1 with 128-byte blocks on the
  nRF52's 4 KB pages. Adafruit's flash cache erases and reprograms a whole page whenever the filesystem
  syncs or a write moves to another page. A directory's two blocks never move, so one page takes every
  directory update.

**Measured.**

- Adverts: a well-placed radio on a busy mesh heard 3,933 different adverts in 4.5 days (865 a day, 36 an
  hour, never an hour with none), from 587 radios. Repeat copies of an advert don't count: one whose
  timestamp isn't newer is dropped before anything is saved.
- One save, on a Heltec T1 with 116 contacts (`get flash.wear`): 12 to 17 page erases, 20 to 31 KB
  written, 4 to 5 of the erases on the page holding the directory. Three saves came in 55 minutes on a
  bench radio with manual add.
- A settings save: 3 erases, all on one page.
- The nRF52840 guarantees 10,000 erase cycles a page. At 865 saves a day the directory page passes that
  in about 3 days and an average page of the contacts area in 2 to 3 weeks. Chips usually last many times
  the rating, which is presumably why radios survive. Neither the nRF52 nor an external flash chip has a
  wear count or bad-block list to read.
- Boards that keep contacts on an external chip (MeshTracker X1, AB Labs XIAO LR2021) wear that chip
  instead (rated 100,000 cycles, 4 KB blocks).

**What needs keeping.** Per advert: `last_advert_timestamp` and `lastmod`. Rarely: name, type, position,
path. `last_advert_timestamp` is also the replay check for adverts, so if it isn't saved, a power cut
leaves the check stale until that contact's next genuine advert (someone could replay an older advert and
bring back an old name, position or path until then).

**Done 7 Dec (option A, in part):** an advert that only moves a contact's timestamps is saved within the
hour (`CONTACTS_TIMES_WRITE_DELAY`); a new contact or a changed name, type or position still saves after
5 s. Anything waiting is saved before a reboot, power-off, or when the app disconnects. Probe XIAO on the
mesh: 5 adverts from a known contact plus 2.5 min of traffic caused no erases (17 before, 55 before the
advert-copy change); a reboot kept the newer timestamps.

**Options.**

| | What | Wear cut | Cost |
|---|---|---|---|
| A | Save only when something other than the timestamps changed; at most one save an hour; flush on power-off and when the app disconnects | 30 to 100 times | Small; could go upstream |
| B | Keep the timestamps in RAM that a reset leaves alone (`.noinit`, as ClockCal's `TimeKeep` does); only a power cut loses them | Nearly all advert saves | Small |
| C | Two tiers: contacts the user chose (added, favourite, messaged) are saved; radios only heard by advert live in RAM and are learned again | All advert saves for strangers | Medium; heard-only contacts are gone from the radio after a power cut (the app has its own copy) |
| D | A fixed slot per contact, so an update rewrites one page | About 15 times | Medium; new file layout and a migration |
| E | A journal in raw flash: append a ~40-byte change record to an erased page (no erase needed), rotate through the 25 pages, compact when full | 1,000 times or more: a page erased every ~3 days at 865 adverts a day, about 80 years to the rating | Large; storage code beside the filesystem, migration, power-loss handling. Check first how often the nRF52840 lets a word be written between erases (twice, from memory; an append writes each word once) |
| F | LittleFS version 2, which keeps small files as append-only logs and levels wear | Large | The on-flash format changes; a failed migration could lose the radio's identity |

**What Meshtastic does** (NodeDB.cpp, read Dec 2026): A and B. Hearing a node updates RAM only. It saves
when a node's name or key actually changed, at most once a minute, plus on shutdown, reboot, and
favourite or remove; it refuses to save on a low battery; a full list evicts the oldest non-favourite. A
save still rewrites the whole node file. Its last-heard time isn't a replay check, ours is.

**Where to start.** A and B together, then measure with `get flash.wear` on a radio that hears the mesh.
E only if the numbers are still bad. Not F.

## Flash room on the published builds (Dec 2026)

Done: the listening features are left out of companions without an LR2021 (T1 15 → 112 KB free, WisMesh
Tag 63 → 160, T1000-E 140 → 240), and the AB Labs XIAO companion uses the full flash layout (32 → 132).

Still tight: the AB Labs WisBlock NiceRF companion, 44 KB free (an LR2021, so it has every feature, and no
external flash).

- **Link-time optimisation.** Untried; 5 to 10% is a guess. Needs a full retest.
- **Optional I2C sensor drivers on the T1** (VL53L0X, BME680, BME280, BMP280 and the maths they pull in):
  about 40 KB. An upstream feature, so only if nobody attaches sensors.
- **The T1's display fonts** (TFT_eSPI is 41 KB with them): maybe 10 to 20 KB.
- Looked at and dropped: two companion builds per board in the flasher, with and without the listening
  features (not wanted); running code from an external QSPI chip (only the XIAO and X1 have one, and the
  bootloader can't write it); loading code into RAM (RAM is 78% used); removing the Ed25519 library's
  30 KB base-point table (its lookups are already constant-time, a replacement would be new constant-time
  crypto code, and the nRF52's CryptoCell can't sign for us because it wants the 32-byte seed and MeshCore
  keeps the expanded key).
- To see what fills an image: run `nm -S --size-sort` on `firmware.elf` and attribute each symbol to the
  object file under `.pio/build/<env>` that defines it. On the T1 the Ed25519 library is 56 KB, TFT_eSPI
  41 KB, RadioLib 29 KB, TinyUSB 27 KB.

## RAM held by features that aren't running (Dec 2026)

Every feature's memory is reserved at build time and held whether or not the feature is in use. Measured
6 Dec on the MeshTracker X1 Bluetooth companion with `nm -S --size-sort` on `firmware.elf`: 183.7 KB of
the 232 KB the application gets is fixed (77%), which leaves 49.6 KB for the heap. The 4 KB loop stack and
Bluetooth's buffers come out of that; how much is left while running has not been measured on the X1 (on
the XIAO in November the heap peaked at 25 KB).

What the optional features hold on that build (their tables in the mesh object plus their own fixed
buffers; member sizes from `ptype/o class MyMesh` in gdb on a build with `-g`):

| Feature | RAM held |
|---|---|
| Clone copy (`static clonelink::Session xfer`, `MyMeshClone.cpp`) | 7.5 KB |
| Aircraft (`_planes[48]`, UAT buffers) | 6.1 KB |
| Airport weather (`_metar_seen[96]`, three fixed buffers in `MyMeshMetar.cpp`) | 4.2 KB |
| Meters (`_meter_seen[40]`) | 1.6 KB |
| Meshtastic channel (`meshtastic::Receiver _mt`) | 1.5 KB |
| Weather sensors (`wxsensor::Tracker _wx`) | 1.1 KB |
| Total | about 22 KB |

**Done (Dec 2026, branch `ram-share`): one shared block.** `helpers/SharedBlock.h` reserves one fixed
block the size of the biggest user (clone's link, 7.2 KB). The listen that's on, or a clone copy, holds it;
each feature reaches its state through an accessor that gives NULL when it doesn't hold the block, and
claims it in its `apply*()`. A copy takes it from the listen that's on and gives it back on every way it
ends (`reclaimListens()`). X1 Bluetooth companion: 185,840 → 171,952 B of fixed RAM (−13.9 KB).

- Behaviour change: a feature's lists empty when it is switched off, when another takes over, and during
  a clone copy. Weather scans for its sensors again after a copy: a scan of every format, 362 s with
  Ecowitt and La Crosse both on (no sensor was in range of the attic boards to time it).
- Tested 7 Dec on receiver 4 and HQ: each listen on in turn, switching, lists read while off, a copy
  started and stopped mid-listen, a copy that failed to start, a whole copy HQ to receiver 4 (48.8 KB
  over FLRC; the receiver restarted as the backup, HQ's Meshtastic took the block back and heard again),
  a reboot with Meshtastic on. Every hand-over worked. Aircraft and Meshtastic were heard working;
  airport weather, meters and weather sensors heard nothing in the attic, on this build or before it,
  so those three are not seen working. It also found issues 47 and 48 (both older than the block).
- The fuzzers don't reach this: `fuzz_companion` builds without `USE_LR2021`, so no listen runs there.
- Not in the group: damaged-packet repair (about 2.7 KB) and the frequency fingerprint table (0.4 KB)
  run alongside normal mesh traffic.

Looked at and not chosen: each feature allocating when turned on and freeing when turned off. It saves
the full 22 KB with everything off, but every feature needs a "couldn't get memory" answer, every access
a check, and the pool it draws on (49.6 KB) is shared with Bluetooth and the loop stack, so repeated
on/off can fragment it.

- The mesh object is 138 KB of the total: contacts (350), the offline message queue (256) and channels
  (40) on the big builds. Those sizes are build flags per board.

## Clock correction (Dec 2026)

Background in [clock_calibration.md](clock_calibration.md).

- **A FLEX channel for companions.** A receive-only app channel that reports what the radio finds on the
  paging band: carriers and their signal (the `get clk.sweep` scan), each one's kind of frame, how busy it
  is, and the time it sends. It would also let the pager channel be picked from the app. Reading page
  addresses means reading whole frames (up to 1.9 s of the mesh's time each), and on 4-level carriers only
  one of the two bit streams is readable. Message contents should stay out: pager traffic is largely
  hospital and dispatch messages and intercepting it is restricted in the US.
- **Finding the pager channel by itself.** The sweep works (120 channels in 0.41 s); a search would repeat
  it over some minutes, since a carrier only shows while it sends, then try a lock-on listen on what it
  found. The sweep shifts the count the correction runs on, so the fit has to start again after one.
- **FLEX on the SX1262.** The radio-crystal and mesh levels need the LR2021's running count and can't
  move. FLEX could: the SX1262 receives 2-level FSK at 929 MHz with a sync-word interrupt, and timing
  that on the nRF52's own clock compares it straight to the frame grid. Between frames the clock would
  drift with temperature, and outside FLEX coverage there would be no correction. Untried: start with a
  bench listen to see whether it catches frames.
- **Time words in frames other than frame 0.** The standard only requires frame 0 of cycle 0; the carrier
  measured sent them nowhere else.
- **Keep FLEX catches spread in time.** The estimate uses the last 16 frames caught and needs them to span
  an hour, so windows closer than about 4 minutes drop it to the mesh level. Keeping older catches would
  fix that.
- **Fewer flash saves on a board with no external flash.** The time is saved every 6 hours and the offset
  up to as often; once a day, and overwriting in place, would cut the busiest page from 12–24 erases a day
  to about 2.

## Small things

- `get flash.wear` starts again after a firmware update as well as a power cut. Say so in its docs.
- The fluxcore site's front page could mention `get flash.wear`.
