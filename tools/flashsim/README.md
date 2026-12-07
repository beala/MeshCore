# flashsim: power cuts against the nRF52 filesystems, on the PC

nRF52 radios sometimes come back from a reset with a new key, the default name and default radio
settings, or with no contacts. These programs show why, and test fixes before anything is flashed.

Each one runs the real littlefs code against a model of the flash. It saves files the way the
firmware does, cuts the power at every possible point, mounts again and checks every file.

```
tools/flashsim/run.sh        # everything, under a minute
tools/flashsim/run.sh v1     # littlefs 1.7 as the firmware runs it, plus the journal
tools/flashsim/run.sh v2     # littlefs 2.11 with 4 KB blocks
tools/flashsim/run.sh fit    # does a second copy of the contacts file fit?
```

Builds go to `.pio/flashsim/`. The littlefs sources come from PlatformIO's packages:
- version 1.7 from the MeshCore fork of the Adafruit nRF52 core, which is what the firmware builds;
- version 2.11 from the Pico core.

Build an nRF52 env and an RP2040 env once, or point `LFS1_DIR` / `LFS2_DIR` at the sources. The stock
Adafruit core has littlefs 1.6, which also fails some renames; don't use it.

## What goes wrong

- The internal filesystems (InternalFS, 28 KB at 0xED000; ExtraFS, 100 KB at 0xD4000) use 128-byte
  littlefs blocks. The chip erases 4 KB pages.
- The core's flash cache (`InternalFileSytem/src/flash/flash_cache.c`) changes one block by erasing its
  whole page and programming it back. That erases 31 neighbouring blocks littlefs thinks are untouched.
- littlefs keeps its superblock (blocks 0/1) and root directory (2/3) in page 0, so most saves erase
  all four copies at once.
- A reset before the page is programmed back makes the next mount fail. `InternalFileSystem::begin()`
  and `CustomLFS::begin()` then format without asking.
- The saves also delete the file before writing it again (`FILE_O_WRITE` appends and never
  truncates). So a reset mid-save loses that file even on perfect flash.

Confirmed on hardware on 7 Dec 2026, on a XIAO nRF52840 with an SWD probe. gdb stopped the board on
`fal_program(0xED000)`, where page 0 is already blank, and then a USB power cut or a plain reset:
- **repeater:** new key, default name and radio settings;
- **control** (stopped on `fal_erase` before the erase): nothing lost;
- **companion keeping contacts in ExtraFS:** the automatic save after an advert, cut on page 0xD4000,
  formatted ExtraFS: contacts and channels lost, key kept;
- **companion keeping contacts on the QSPI chip:** cut halfway through the automatic contacts save,
  all 253 contacts lost. That one is delete-then-write; the chip's 4 KB blocks match its erase size.

## The cases

`sim_v1` (littlefs 1.7):

| `--device` | What it models |
|---|---|
| `cache` | the firmware today |
| `journal` | spare-page journal under the cache: copy the page to a spare and log (page, CRC); erase and program the real page; boot finishes a cut copy |
| `ideal` | flash that erases 128 B at a time: littlefs's own assumption |
| `page4k` | 4 KB littlefs blocks (the files don't fit in 7) |

- `--save remove|rename`: delete and write, as the firmware does; or write `.new` and rename it over.
- `--order first|last`: settings file created before or after the other files. It moves its
  directory entry to another page.
- `--torn`: a cut leaves half a page programmed or an erase half done. Without it, the cut falls
  between operations.

`sim_v2 <usb|repeater|ble|ble-flat> <remove|trunc|rename>` (littlefs 2.11):
- 4 KB blocks on a driver that writes words into erased flash, with no page cache. Cuts are torn.
- The file sets were measured over SWD; `lsfs_v1` lists a dump.
- `ble` adds the core's bond folders. `ble-flat` keeps the bond files in the root folder.

`fit_v1` / `fit_v2`: whether the companion contacts file can be rewritten in the 100 KB ExtraFS.

## Results (7 Dec 2026)

Percentages are shares of the cut points during the saves, not the chance of loss per power cut.

| Setup | Lost something | Mount fails → format |
|---|---|---|
| firmware today | 88% | 35% |
| rename only | 46–48% (other files' pages erased too) | 0–24% |
| journal + rename, torn or not | 0 | 0 |
| v2, 4 KB blocks, trunc or rename | 0 (usb, repeater, ble-flat) | 0 |
| v2, delete then write | 80–83% | 0 |

- **v2 with the core's bond folders** doesn't fit in 7 pages: every folder is a 2-block pair. It
  needs 10 pages, or bond files in the root folder.
- **Second copy of the contacts file:** v1 fits up to about 238 contacts, v2 up to about 150–200.
  A full 350 fits in neither.
- **Wear:** v1 erased page 0 about 3 times per settings save. On hardware, an ExtraFS companion
  erased page 0xD4000 17 times for 4 adverts. v2 spreads about 1 erase per save over the pages.

## Upstream PR #2964 (`sim_pr2964`, 7 Dec 2026)

[#2964](https://github.com/meshcore-dev/MeshCore/pull/2964) moves every filesystem to littlefs 2:
- **ExtraFS** gets 4 KB blocks, written directly.
- **Contacts** go in 14 chunk files of 25, each saved by writing a temp file and renaming it.
- **Identity and prefs** move to ExtraFS or QSPI, with an identity backup left on InternalFS.

`sim_pr2964` uses the PR's own littlefs and driver settings, with torn cuts.

| Filesystem | Result |
|---|---|
| ExtraFS, full 350 contacts (22 of 25 blocks used) | 0 losses over 300 adverts (3,972 cut points); about 3 page erases per advert, spread out |
| companion InternalFS (identity backup, bonds) | 50% format, 42% a bond file lost: the PR leaves it on 128 B blocks behind the page cache; the identity's main copy is on ExtraFS |
| repeater InternalFS | 32% format, 56% prefs lost: the PR doesn't change `CommonCLI`, so repeaters keep the old risk |

**Chained cuts** (`sim_pr2964 extrafs chain`): three cuts in a row, each followed by a normal boot, then a full run.
- 2 of 400 trials ran out of space.
- Each cut can leave a `/contacts3_NN.tmp` behind. The PR only removes it when that chunk is saved again, so three leftovers fill the 3 spare blocks.
- No data was lost.

**The switch on InternalFS** (`sim_migrate <v1 image> cache|ideal|journal`): the PR's framework runs littlefs's `lfs_migrate` in place at the first boot, and formats if it fails. `InternalFS.begin()` is the first thing `setup()` does, so the key exists only on InternalFS while this runs.

| v1 image | page cache (as the PR runs it) | ideal flash | page cache + journal |
|---|---|---|---|
| companion (SWD dump: key, prefs) | 72% format | 43% format | 50% format |
| repeater (`mkimg_v1`: key, prefs, ACL, regions, clock, stamps) | 91% format | 67% format | 73% format |

The percentages are shares of cut points during the switch, not of radios: the switch takes a second or two, once per radio.

`lfs_migrate` isn't power-safe even on ideal flash.
- Run again after a cut (`sim_migrate <image> ideal v` prints each case), it fails with `LFS_ERR_EXIST` at its duplicate-name check (`lfs.c:5828`).
- The new folder from the first attempt already holds the entries it copied, so `begin()` formats.
- The retry gets the same new folder blocks, {6,5}, and finds `_main.id` already there. 16 of 21 mid-switch cut points format; the other 5 finish.
- A journal under the page cache doesn't help.
- On 4 KB blocks (build both with `-DBS=4096 -DNB=16`, like the X1's QSPI filesystem), all 20 cut points kept every file.
- An uncut switch keeps every file byte for byte, checked against `mkimg_v1`'s contents with asserts on.
- littlefs 1 can't mount the result (`DUMP_V2=<file>`, then `lsfs_v1 <file>`), so older firmware formats it.

Read in the PR's code but not simulated: the switch to 4 KB blocks (`MigrateTo4K.cpp`).
- It reads `/contacts3` and `/channels2` into RAM with `malloc`, formats, then writes them back.
- If the `malloc` fails, they aren't kept; 350 contacts is 53 KB.
- A cut between the format and the end of the write-back loses them.

## Not modelled

- a cut during the journal's own recovery at boot;
- erase or program operations that fail without a cut (the cache ignores their results);
- moving existing radios from v1 to v2.
