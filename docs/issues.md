# Issues to investigate

Found by a read-only audit of the code on 3 Dec 2026 (seven reviewers, one per part of the code base).
Nothing here has been fixed or bench tested. Each entry says where it is, what happens, what sets it off,
what it costs, and how to confirm it. When one is fixed, delete it here.

**How sure.** Each entry carries one of:

- **checked**: the cited code was read a second time and matches.
- **traced**: the reviewer followed the code path; it was not read a second time.
- **bench**: it rests on chip or hardware behaviour and needs a test before anyone acts on it.

Current and time figures are estimates from datasheets or arithmetic, none measured.

**Origin.** *fork* means the code is only in this fork. *upstream* means the same code is on `origin/dev`.

Numbers are kept when an entry is
removed, so they stay as they were in the audit (1, 2, 11, 12, 14, 20, 21, 22 and 25 are fixed; 19 and 27 are fixed here, with what is left written in their entries).

## Fork code, on by default

### 3. Flood retry resends where it can't help

- **Where:** `src/FloodRetry.h:138-150`, `src/Mesh.cpp:56-67`, `examples/simple_repeater/MyMesh.cpp:698`.
  Fork. Traced; how often is a guess.
- **What happens:** an echo counts only if heard after our own transmit with more hops than ours. No such
  echo ever comes when: neighbours already had the packet from someone else (dense clusters); the flood is
  at its hop limit; the recipient marks it do-not-retransmit; neighbours don't serve the packet's region.
  The wait (1 s + 8 airtimes) is also shorter than a neighbour's forward delay can be with `txdelay` 1.5–2
  or `rx_delay_base` set, so the resend goes out before the neighbour forwards.
- **Also:** `hasPendingWork()` (repeater `MyMesh.cpp:1741`) ignores retry slots, so an ESP32 repeater with
  powersaving can sleep 30 s past a due resend.
- **Cost:** about one extra transmission per redundant forward, most where the channel is busiest.
- **Confirm:** `get flood.retry.stats` on a repeater in a dense area (resends against watched); a
  three-radio triangle on the bench; a neighbour set to `txdelay` 2.

### 4. The weather tracker never forgets a lost sensor

- **Where:** `src/helpers/weather/SensorTracker.cpp:113-117` (`hunting`), `:123` (full table returns
  NULL), `:251` (lost sensor gets `period = 0`), `examples/companion_radio/MyMeshWeather.cpp:234-235`.
  Fork. Checked.
- **What happens:** a sensor that misses its expected packets is marked for hunting. Only a new packet from
  it ends that, and nothing removes an entry. While any entry is marked, the radio keeps doing 0.4 s
  hunting listens every 1.5 to 4.5 s, about 12% of the time off the mesh. The table holds 12 sensors; a
  13th is ignored without a word.
- **Trigger:** default settings (`wx.only` empty). A neighbour's sensor heard once at the edge of range; a
  Fine Offset sensor given new batteries (it takes a new ID); sensors heard while driving with
  `wx scan on`. Lasts until `wx off`/`on` or a reboot.
- **Cost:** roughly one mesh packet in eight missed, for good; the user's own replaced sensor may never
  show.
- **Confirm:** unit test: one sensor heard twice then silent for a simulated day, assert hunting stops;
  13 different keys, assert the oldest is replaced. Bench: switch a WH31 off and watch `get wx.stats`.
- **Fix idea:** drop a sensor not heard for some hours, and evict the oldest when full.

### 5. Airport weather posts the same report again and again

- **Where:** `examples/companion_radio/MyMeshMetar.cpp:145` (`metarSeen`, 96 entries) runs before the
  `metar.airports` filter at `:150`. Fork. Checked.
- **What happens:** every airport in every frame takes or refreshes a slot, wanted or not. When a station
  carries more than 96 airports, a wanted airport's slot (holding the hash of the report already shown) is
  pushed out between repeats, and the same METAR or TAF is posted again.
- **Trigger:** a station with more than 96 airports. The docs' dump978 sample holds 133. Not measured on a
  real station.
- **Cost:** the Airport weather channel fills with repeats, which also fill the offline queue (issue 6).
- **Confirm:** `get metar.heard` reading 96 after an hour on a real station; count identical posts. Unit
  test: 120 airports in rotation, one post per report.
- **Fix idea:** filter before `metarSeen`; evict unwanted airports first.

### 6. Listening-feature posts push real messages out of the offline queue

- **Where:** `addToOfflineQueue`, `examples/companion_radio/MyMesh.cpp:236-258` (upstream rule: when full,
  drop the oldest channel frame of any channel). Fork feeders through `pushChannelText`: weather, aircraft,
  meters, METAR, Meshtastic texts, damaged packets. Console notes (`consoleNote`, `MyMesh.cpp:451`) are
  contact frames, which are never evicted. Traced.
- **What happens:** while the app is away, synthetic posts turn the queue over and mesh channel messages
  fall out. If console notes ("New sensor", "New aircraft") fill it, new direct messages are dropped
  although the sender was already ACKed.
- **Trigger:** any listening feature on with the phone away. The queue is 256 on most builds but 16 on the
  12 companion builds without `-D OFFLINE_QUEUE_SIZE` (the NiceRF USB companion among them).
- **Cost:** a phone back after a night finds weather posts where the mesh messages were.
- **Confirm:** bench with the app disconnected, weather on and mesh channel traffic; count what survives.
- **Fix idea:** evict synthetic posts first, or cap them; let console notes be evicted.

### 7. The crypto policy table never forgets

- **Where:** `src/helpers/CryptoPolicyTable.h:55` (128 entries), `upgradeCryptoToV2` in the companion.
  Fork. Traced.
- **What happens:** entries are keyed by secret. Removing or overwriting a contact, or changing a channel's
  secret, leaves the entry. At 129 `set()` fails and the upgrade is dropped without a log.
- **Trigger:** months of contact turnover with auto-add; or a stranger advertising 128 keys and sending one
  v2 message from each (each also costs a crypto file write and a prefs write).
- **Cost:** real contacts stay on legacy with nothing shown.
- **Confirm:** unit test: 129 `set()` calls, delete the contacts, check `count()`.
- **Fix idea:** remove the entry when its contact or channel goes.

### 8. A failed `clone send` from a backup leaves it saved as the main radio

- **Where:** `examples/companion_radio/MyMeshClone.cpp:244-245` (takeover saved at the start), failure
  branch `:347-351`. Fork. Checked.
- **What happens:** the role change is saved before the copy runs. A failed copy neither undoes it nor
  sends the claim, so the real main radio is never told.
- **Trigger:** a copy started from a backup radio fails (wrong code, too far, stopped). Rare.
- **Cost:** two radios both answer as main: duplicate ACKs and paths. The failure message doesn't mention
  the role.
- **Confirm:** put a backup into `clone send` with a wrong code, then `get clone`.

### 9. Clone link control frames aren't authenticated

- **Where:** `src/helpers/CloneTransfer.cpp:307-340`. Fork. Traced.
- **What happens:** `ACK`, `DONE_ACK` and `ABORT` carry only the 4-byte session id, in the clear. A radio in
  range during a copy can forge `DONE_ACK`, so the sender shows "Copied" and sends its claim while the
  receiver saved nothing; or forge `ABORT`.
- **Cost:** a copy can be blocked, or reported as done when it isn't (the user may wipe the old radio). No
  key is exposed: data frames are sealed and CPace holds.
- **Confirm:** a test in `test/test_clone` injecting a forged `DONE_ACK` with the right session id.
- **Fix idea:** seal those frames with the session key, as `DONE` already is.

### 10. Wanted meters heard only now and then cost more mesh time than documented

- **Where:** `examples/companion_radio/MyMeshMeters.cpp:285-288` (`meterSlack`), `:293-321`, `:372-397`.
  Fork. Arithmetic traced; real miss rates not measured.
- **What happens:** the timed window grows with time since the meter was last heard, capped at ±500 ms. An
  R900 not heard for 1.7 h gets a 1 s listen every 14 s, about 7%. After 3 h the 10% search starts. Several
  wanted meters add up.
- **Cost:** a weak wanted meter keeps the radio 5–10% away, against the documented "under 1%".
- **Confirm:** `get meter.stats` listening share over a day with a weak wanted meter.

## Upstream code a stranger can trigger over the air

### 13. The room server rewrites its client file on every login

- **Where:** `examples/simple_room_server/MyMesh.cpp:380`, saved at `:1084`. Upstream. Checked.
- **What happens:** every successful password login schedules `acl.save()`, which removes and rewrites
  `/s_contacts`, though only admin entries are saved and they didn't change. With no room password set, a
  blank password logs in.
- **Trigger:** every app login; a stranger can do it at packet rate.
- **Cost:** the contacts flash-wear problem, driven from the air. Each save is also a power-cut window
  (issue 26).
- **Confirm:** `get flash.wear` before and after a run of logins.
- **Fix idea:** mark dirty only when an admin entry changed.

### 15. A Bluetooth connection that never pairs blocks the owner's phone

- **Where:** `src/helpers/nrf52/SerialBLEInterface.cpp:49-66`, `src/helpers/esp32/SerialBLEInterface.cpp:107-119`.
  Upstream and fork. Traced.
- **What happens:** the first device to connect holds the only slot; later connections are dropped. A
  device that connects and never asks to pair is never timed out.
- **Confirm:** connect from nRF Connect without bonding, then try the app.
- **Fix idea:** disconnect a link not secured within about 10 s.

### 16. Login and path weaknesses on repeaters, room servers and sensors

- **Where:** repeater `MyMesh.cpp:103-156`, `ClientACL.cpp:98-118`; PATH handling at repeater `:960-977`,
  room server `:578`, `SensorMesh.cpp:794-808` (each marked "TODO: prevent replay attacks"). Upstream.
  Traced.
- **What happens:**
  - No limit on password guesses.
  - The guest password is empty by default; each guest login from a new key evicts the least-active
    non-admin entry, including users set with `setperm`, and the next save drops them.
  - A saved user who logs in with the guest password is demoted to guest.
  - A replayed PATH packet (once out of the 160-entry duplicate table) puts an old route back; on the
    sensor it also schedules a flash save.
  - Left from issue 11 (admin replay after a reboot, fixed for admins by `/s_stamps`): a room-password
    user isn't saved, so a recorded login and the posts after it can be replayed after a reboot; requests
    newer than an admin's last command can be too. The fix itself has unit tests but no bench replay yet:
    record a remote `get name` frame, reboot the repeater, replay it from the Heltec, expect no reply.
- **Confirm:** unit tests on `ClientACL`; replay a recorded PATH frame and check `get flash.wear` on a
  sensor.

### 17. `region load` sent remotely traps the node

- **Where:** `examples/simple_repeater/MyMesh.cpp:1508-1538`, `src/helpers/CommonCLI.cpp:924`,
  `src/helpers/RegionMap.h:52`. Upstream. Traced.
- **What happens:** `region load` with any arguments enters an input mode with no timeout. Every later
  command, serial or remote, `reboot` included, is taken as a region line and gets no reply until a blank
  line arrives. On finishing, the default scope, home region and any `denyf *` are silently reset, and
  `region save` makes that permanent.
- **Trigger:** a remote admin using the syntax in `docs/cli_commands.md:813-823`.
- **Confirm:** remote `region load foo F`, then `ver`.
- **Fix idea:** refuse it remotely; time the mode out.

### 18. `set radio` accepts values the chip rejects

- **Where:** `src/helpers/CommonRadioPrefs.cpp:56-72`, `src/helpers/radiolib/CustomSX1262Wrapper.h:15-23`.
  Upstream. Bench (per-chip handling of each rejected value not checked).
- **What happens:** anything in 150–2500 MHz and 7–500 kHz is saved. After reboot the radio's error codes
  are ignored, so a rejected value leaves the build default for that one setting while the others change.
- **Cost:** one remote typo and a reboot can put a hilltop node out of reach.
- **Confirm:** `set radio 910.525,25,7,5`, reboot, `get radio`, and look at the advert on the RTL-SDR.

## Clocks and long uptime

These compound, so they are best fixed together.

### 19. nRF52 `micros()` still steps at 48.5 days

- **Fixed (4 Dec):** `millis()` on nRF52 was the tick count × 1000 / 1024, so when the 32-bit tick count
  wrapped it fell from 4,194,303,999 to 0 and the clock gained 27.96 h (seen on a T1 with the wrap moved to
  90 s after boot). The build now links its own `millis()` (`__wrap_millis` in `NRF52Board.cpp`,
  `-Wl,--wrap=millis` in `nrf52_base`, sums in `TickMillis.h`), which carries the tick count past 32 bits.
  Bench flags: `-DMILLIS_WRAP_TEST=<seconds to the wrap>`, with `-DMILLIS_WRAP_TEST_OLD` for the old sum.
- **Left:** `micros()` is `static inline` in the core's `delay.h`, from the same tick count, so it can't be
  replaced at link time. Code that times with it across the tick wrap sees one wrong interval (14 uses in
  `src` and `examples`; not gone through). `delay()` and FreeRTOS timers count ticks and were never wrong.

### 23. Clock-correction repeaters stamp their boot advert May 2024

- **Where:** `examples/simple_repeater/main.cpp:135-137`, `src/Mesh.cpp:36` and `:631`,
  `CustomLR2021Wrapper.h:545` (`ccTimeStart`). Fork. Boot order checked; the restore point traced.
- **What happens:** the clock is restored on the first loop pass, but `setup()` has already built the boot
  advert. After a power cut the clock restarts at the last 6-hourly save, so adverts are also dropped for
  up to 6 h. The "save once a day" idea in `docs/ideas.md` would stretch that to 24 h.
- **Not in other builds:** without CLOCK_CAL the clock is restored in the app's `begin()` (`ClockStore`,
  and the RAM copy in the clock's constructor), before the boot advert is built. They share the "up to
  6 h behind after a power cut" part.
- **Confirm:** reset a CLOCK_CAL repeater and read its boot advert's timestamp on another radio.
- **Fix idea:** restore the clock before the boot advert; step restored time forward past the last advert.

### 24. ESP32 repeaters stop sleeping for half of every 49.7 days

- **Where:** `examples/simple_repeater/main.cpp:235`. Upstream. Checked.
- **What happens:** the "two minutes after boot" test compares `millis()` to a fixed 120000 with signed
  arithmetic, so it is false from day 24.9 to day 49.7 of each cycle.
- **Cost:** no light sleep for 25 days at a time on solar repeaters.
- **Fix idea:** a one-way flag set at 120 s.

## Storage and radio

### 26. Saves delete the file before writing the new one

- **Where:** `examples/companion_radio/DataStore.cpp:34-38` (`openWrite`), `src/helpers/CommonCLI.cpp:144-160`,
  `ClientACL.cpp:3-12`, `RegionMap.cpp:62-71`, `IdentityStore.cpp:49-51` and `:71-73`, ClockCal's
  `ccOpenWrite`. Upstream. Checked for `DataStore`; the rest traced.
- **What happens:** on nRF52 the file is removed, then created. A reset or brownout in between leaves it
  empty or missing. ESP32 and RP2040 truncate on open, with the same effect.
- **Cost:** contacts lost (with room-server `sync_since`, so a full re-sync); prefs back to build defaults,
  so the radio leaves the user's frequency; admins gone from an ACL; a new identity if the key file is
  caught. The window is open on every contacts save and every room-server login.
- **Also:** any mount failure of the internal filesystem formats it, identity included (Adafruit
  `InternalFileSystem.cpp:133-148`).
- **Confirm:** cut power from a GPIO triggered right after a save debug line, many times.
- **Fix idea:** write a temporary file and rename, as the crypto policy A/B files already do.

### 27. LR2021 receive buffer: fixed in the fork, still in upstream

- **Was:** `RadioLibWrappers.cpp` keeps the LR2021 in receive after a packet, and RadioLib's `readData` takes
  the last packet's length from the front of the FIFO, then empties the FIFO and clears every flag. Bench
  (X1 receiving, T1 sending two packets 30 ms apart, 4 Dec): a read 250–400 ms late lost the second packet
  (its first bytes emptied, its header flag cleared, counted as a receive error); a read 1.5 s late returned
  the first packet's bytes at the second's length as CRC-good.
- **Now:** `CustomLR2021::readData` (plain LoRa receive only). `get radio.fifo` counts both outcomes; the
  write-up is in [companion_cli.md](companion_cli.md) under `get radio.log`. Bench harness: build with
  `-DRXFIFO_TEST` for `set dbg.rxhold <ms>` (leave finished packets unread that long) and `get dbg.fifo`.
- **Left:** upstream (`origin/dev`, RadioLib 7.8.1) has the old path: a PR. Two packets that both finish
  before a read are still lost (only the last one's length is known): the cure is a main loop that isn't
  held up for a whole packet, i.e. the contacts save (ideas.md). Per-packet RSSI and SNR are the chip's
  "last packet" values, so they are right for each read as long as reads keep up.

### 28. Queued packets never age out under duty-cycle limits

- **Where:** `src/helpers/StaticPoolPacketManager.cpp`, `src/Dispatcher.cpp:173`. Upstream. Traced; how
  often is a guess.
- **What happens:** forwards wait for airtime budget in the same 32-packet pool that receive uses. Old
  floods stay queued. When the pool is empty, received packets are dropped with only a debug print.
- **Cost:** a busy repeater sends floods minutes late, then stops receiving, admin commands included, with
  no error flag.
- **Confirm:** airtime factor 9, flood it, watch the queue length and free count.

### 29. The noise floor can't follow a rise of more than 14 dB, and freezes while `mt on`

- **Where:** `src/helpers/radiolib/RadioLibWrappers.cpp:90-104` (`SAMPLING_THRESHOLD`),
  `CustomLR2021Wrapper.h:519`. The threshold is upstream (checked); the freeze during side listening is
  fork (traced).
- **What happens:** only samples below floor + 14 dB count, so after a larger rise no round of 64 ever
  completes; the floor stays low and the radio is polled on every loop pass. While the LR2021 scanner runs
  the floor is never sampled.
- **Cost:** a wrong noise floor in stats and the app; wrong transmit decisions only if `int.thresh` is set.
- **Confirm:** a carrier stepped from off to about −90 dBm on the bench.

### 30. The Meshtastic scan channel never gets its own front-end calibration

- **Where:** `src/helpers/radiolib/CustomLR2021.cpp:112` (`scanStart`), `:225-231` (`calibrateFor`),
  `CustomLR2021.h:509-547`. Fork. Bench.
- **What happens:** the chip keeps up to three calibration slots. Only the mesh frequency's slot is
  refreshed; the scan channel gets one only as a side effect of an FSK listen, and the cache ignores the
  scan frequency.
- **Cost:** possibly lost sensitivity on Meshtastic. It does receive on the bench.
- **Confirm:** after `mt on` read `chipErrors()` for bit 9; compare packet counts and RSSI before and after
  a calibration that names the scan frequency.

### 31. AGC reset with the scanner loaded is untested

- **Where:** `src/helpers/radiolib/CustomLR2021.h:509-547`; `~/workspace/lr2021-re/HANDOFF_from_repo.md:90`.
  Fork. Bench.
- **What happens:** the reset is a warm sleep plus Calibrate ALL. Whether the scanner in PRAM survives warm
  sleep is unknown. If it doesn't, receive start keeps failing and the node is deaf.
- **Trigger:** `agc.reset` above 0 (default 0) with `mt on`.
- **Confirm:** after `resetAGC()` read back the scanner's HELLO and watch `get radio.log`.

### 32. The LR2021 and LR11xx score every packet as SF10

- **Where:** `src/helpers/radiolib/RadioLibWrappers.h:97`; no override in `CustomLR2021Wrapper`. Upstream.
  Checked.
- **Cost:** with `rx_delay_base` above 0 (default 0), flood forwarding delay is biased against SX1262
  repeaters. Low.
- **Fix idea:** an override using the real spreading factor.

### 33. The airtime budget refills slower than configured

- **Where:** `src/Dispatcher.cpp:39-52` (`updateTxBudget`), called every loop from `checkSend`. Upstream.
  Traced.
- **What happens:** the refill drops its fraction on each call, and while waiting on budget it is called
  every few milliseconds. A send that times out (`:118`) is never charged.
- **Confirm:** unit test with a 3 ms mock loop.

## Power

### 34. The GPS serial port is never closed when the GPS is off

- **Where:** `src/helpers/sensors/NmeaGpsDriver.h:118-133` (`startHardware`), `:194-202` (`stopHardware`
  never calls `end()`); `LocationProvider.h:77-90` opens it at boot to look for a GPS. Upstream. Checked;
  the current is not measured.
- **What happens:** GPS off (the default), the sleep between fixes, and "no GPS found" all leave the UART
  receiving, which keeps the nRF52's fast clock on. The fork closes it (`gps_serial_end`) only when the car
  geofence sleeps.
- **Confirm:** measure a T1000-E or RAK repeater with GPS off before and after `gps_serial_end()`.
- **Fix idea:** call `end()` in `stopHardware`, guarded as `gps_serial_end` is.

### 35. The Heltec T1's low-battery shutdown leaves the SX1262 awake

- **Where:** `variants/heltec_t1/T1Board.cpp:13-33`. Upstream. Boot order checked; current is bench.
- **What happens:** the boot voltage check runs before the radio is set up, and the shutdown path never
  puts the radio to sleep. GPS and display enable pins aren't configured yet either. The RAK3401 had the
  same fault fixed (`rak3401::sleepOnboardRadio`).
- **Cost:** the protective shutdown keeps draining a flat battery.
- **Confirm:** battery current after shutdown on a T1 fed 3.0 V.

### 36. MeshTracker X1 power-off doesn't sleep the LR2021

- **Where:** `variants/meshtracker_x1/MeshTrackerX1Board.h:35-72`. Upstream. Bench (the radio's supply
  rail not checked).
- **What happens:** its `powerOff()` goes straight to system off without the base class's peripheral
  shutdown; `PIN_FLASH_EN` stays on.
- **Confirm:** current after `poweroff`.

### 37. Bluetooth keeps advertising while a phone is connected

- **Where:** `src/helpers/nrf52/SerialBLEInterface.cpp:61-64` and `:567-578`; ESP32 `:117-119`, `:271`.
  Fork. Traced; the current is a guess.
- **Confirm:** current on a connected, idle companion with and without advertising.

### 38. The car geofence can save an in-car Wi-Fi network as home

- **Where:** `examples/simple_repeater/MyMesh.cpp:1910-1944` (`geo home set`), `src/helpers/GeoFence.h:241`
  and `:262-288`. Fork. Bench.
- **What happens:** `geo home set` saves the strongest networks heard, unfiltered. A head unit, dashcam or
  phone hotspot in the car is the strongest. One match is enough for HOME, and matching ignores the first
  MAC byte, so randomised hotspot addresses can't be told apart.
- **Cost:** the repeater sleeps away from home whenever the car sits still with that network on.
- **Confirm:** `geo home set` beside a phone hotspot, then `geo scan` elsewhere with the hotspot on.

### 40. `get crypto` can write past its reply buffer

- **Where:** `get crypto` in `MyMesh::handleCommand` (`examples/companion_radio/MyMesh.cpp`, about line
  3039). *fork*, **traced** (by arithmetic, not run).
- **What:** the reply is built with unbounded `sprintf`. A channel entry (up to 31 bytes: ` ch39 `, 16 of
  the name, `: v2only,`) is added while fewer than 100 bytes are written, so the list can end at 130.
  Then ` N contact(s) on v2 or v2only (others legacy)` adds up to 47 and a terminator: about 178 bytes.
  The app's command path gives it `reply_buf[166]` (163 after an `xx|` prefix), and a command over the
  mesh 164.
- **Sets it off:** four or more channels with long names set to v2 or v2only, then `get crypto` from the
  app or site.
- **Cost:** about 12 to 15 bytes written past `reply_buf` into the members after it in `MyMesh`
  (`app_target_ver`, the `sign_data` pointer). Inside the object, so AddressSanitizer does not see it.
- **Confirm:** a companion test or `fuzz_companion` seed with five channels named 16+ bytes on v2only,
  checking the bytes after `reply_buf`.
- **Fix idea:** `snprintf` with the 160-byte cap `uptime` uses, and stop adding channels when the tail
  no longer fits. The other `get crypto` and `set crypto` replies print a 32-byte name into the same
  buffers and fit.

### 41. Two different `NodePrefs` (and `RepeatPrefs`) in one companion image

- **Where:** `src/helpers/CommonCLI.h` (repeater layout) and `src/helpers/CompanionNodePrefs.h` (companion
  layout) both define `struct NodePrefs` with `RadioPrefs` and `RepeatPrefs` inside. A companion image also
  builds `CommonCLI.cpp` and `CommonRadioPrefs.cpp`. *fork*, **seen** in the linker map, not run.
- **What:** member functions with the same name in both (`isDirty`, `clearDirty`, the `RadioPrefs` getters and
  setters, which read `_parent->...` at offsets of their own layout) get one copy in the image; the linker
  keeps whichever it meets first. In the AB Labs 2.4 GHz companion (`-Ofast`) it kept `MyMesh.cpp`'s
  (companion layout) and dropped the same-sized copies from `CommonCLI.cpp`, `CommonRadioPrefs.cpp` and
  `UITask.cpp`; under `-Os` only the companion's copies are emitted. An LTO build reports it as
  `-Wodr` / `-Wlto-type-mismatch`.
- **Cost:** none today. It would bite if code built against `CommonCLI.h`'s layout ran on a companion's
  `NodePrefs`: fields read at wrong offsets. In the XIAO Bluetooth companion's `-Os` map no `CommonCLI::`
  function is left and all four `NodePrefs` vtables come from `MyMesh.cpp`, so nothing of the other layout
  runs there. A change that makes companion code call into `CommonCLI.cpp` would wake it.
- **Fix idea:** give the companion's its own name (or a namespace), so the two never share a symbol.

### 42. The littlefs 2 switch lost one file on a board with a mixed history

- **Where:** `fsswitch::writeBack` (`src/helpers/FsSwitch.cpp`), InternalFS switched in place. *fork*, **seen**
  once, 7 Dec, on MLAT receiver 4 (RAK3401 + NiceRF, B1D7F12129B23E95; MLAT node, companion, then clock-test
  repeater): `get fs` said "switched (6 files, some failed)". The build didn't name the file (it does now).
  HQ, with the same history, switched cleanly.
- **What the flash still shows** (read over USB with a bench-only peek command, dumps in
  `~/workspace/fs2-evidence/2026-12-07-receiver4`):
  - written: `_main.id` 96 B, `com_prefs` 291, `prefs.json` (the repeater's JSON, ~1189 B: the repeater
    and the companion both use that name), `s_contacts` 136, `mlat.cfg` 132, `clkcal` 16;
  - the vault seed taken at the switch (its leftover bytes, offsets checked) held exactly those six. The
    seed takes every staged file except `/contacts3` and files too big for it (over ~6 KB);
  - the new filesystem's log (which keeps deleted names too) has no other name: the lost file's open
    failed, so nothing was created;
  - the internal stage was overwritten by ExtraFS's stage; it had been under 18 KB.
- **So the lost file** was `/contacts3` in InternalFS (a stale copy: fixed since, the switch drops it when
  ExtraFS has contacts), or one file of ~6-16 KB in a folder (also fixed since: the switch makes folders). Neither is confirmed: a stale
  internal `/contacts3` reproduced on the probe XIAO fails differently (chunk files are created and
  `get fs` counts contacts), and a plain big file's open succeeds unless it sits in a folder (below).
- **Cost:** that file. Not the key or the settings (the vault restores those).
- **Confirm:** `get fs` now names a failed file, its size and why: the next board like this says.

### 43. Clone copy fails when the receiver's own contacts and the incoming ones don't both fit

- **Where:** `MyMeshClone.cpp`: the receiver writes the incoming contacts to `/clone_contacts` beside its own
  chunk files and only removes those at the commit. *fork*, **seen** 7 Dec on littlefs 2 (`flash-room`):
  HQ (272 contacts, 45 KB) to receiver 4 (241 contacts), both RAK3401 + NiceRF, contacts in the 100 KB
  ExtraFS: "Copy failed: the receiving radio couldn't store the copy", receiver unchanged. With receiver
  4's contacts removed first, the same copy went through (45 KB in 4.7 s over FLRC, receiver restarted as
  the backup).
- **Cost:** copying onto a radio that already holds a few hundred contacts fails on boards whose contacts
  are in internal flash (RAK4631, T1, NiceRF ...). Nothing is lost; the copy just can't be done.
- **Fix idea:** the receiver writes the incoming contacts as the new chunk files under a second name set and
  swaps at the commit, or drops its own contacts once the whole copy has arrived and checked out (the key
  and settings are what a failed copy must not touch; contacts come back from adverts). The plan's other
  route, receiving into RAM (`docs/littlefs2_plan.md` change 5), needs ~53 KB of heap.

### 46. The key backup writes flash outside the filesystem's lock

- **Where:** `src/helpers/KeyVaultStore.cpp`: the key backup writes through `flash_nrf5x_write()` and
  `flash_nrf5x_flush()`, the core's single 4 KB page cache, from the main loop. Bluetooth bond saves
  (`src/helpers/FlatBonds.cpp`) run in the Bluefruit callback task and write InternalFS, which takes the
  filesystem's lock (`_lockFS`) and then the same page cache. The backup doesn't take that lock. *fork*,
  from reading the code, **not seen**.
- **Cost:** a settings save (which updates the backup) at the moment a phone pairs or reconnects could mix
  the two writes in the one cached page: a damaged bond file, a damaged backup copy, or a page written to
  the wrong place. It was one of two explanations for the X1's crash on 7 Dec; the other, the missing
  flash semaphore, was found and fixed (7cb4e83e), and this one was never ruled out.
- **Fix idea:** take InternalFS's lock around the backup's writes and flush (or a lock shared by every user
  of the page cache).

### 47. After a clone copy that stops or fails, the LR2021's OOK listens hear nothing until a reboot (worked around: the board restarts)

- **Where:** the copy link's GFSK set-up (`CustomLR2021::linkPacketParams`, run by `linkStart` / `linkRx`).
  *fork*, **seen** 7-8 Dec on receiver 4 and HQ (RAK3401 + NiceRF LR2021).
- **What:** after `clone receive` + `clone stop` (or a copy that fails before both radios agree on FLRC),
  every 1090 MHz ADS-B packet fails with a chip *length error* (`get radio.ook.rx`), so aircraft decodes
  nothing; meters (also OOK) are probably the same. The noise floor is unchanged. Only a restart cured it.
- **Worked around (8 Dec):** on LR2021 boards a copy that stops or fails now restarts the board 1.5 s after
  its reply and note (`cloneFinish`). Tested on receiver 4: a stopped copy and a sender that gave up both
  restarted, then aircraft heard 43 and 715 messages on 1090 with no length errors. A finished copy's
  receiver already restarts; a finished sender heard aircraft without one (HQ, 7 Dec). Cost: a few seconds
  offline after a failed copy, and its "Copy failed" note is lost if the app doesn't sync it before then.
- **Cause, not found:** bench bisection puts the trigger at the link's GFSK packet settings (variable
  length, CRC-16, whitening). Packet-engine word 0xF3086C bit 0 is clear when it's broken, but writing it
  doesn't help. Not cures on a real `clone stop`: SetOokPacketParams alone, FLRC packet settings before OOK,
  a full FLRC set-up when the link stops, skipping GetGfskRxStats. `reinitRadio()` at link stop left mesh
  receive dead. Bench commands: `~/workspace/fs2-evidence/issue47/t47_bench.patch` (-DT47_BENCH).
- **Also seen:** `clone receive` failed once in 7 tries on a fresh boot with aircraft on ("couldn't start
  the radio link"); the next six worked.
- **Smaller, not fixed:** `LINK_GFSK` is 0, so `_link_mode` stays 1 after a copy that reached FLRC, and the
  mesh's packet reads (`readData`, `rxPacketWaiting`) then take RadioLib's plain path until a restart.

### 48. Aircraft leaves the loop stack under 600 B free

- **Where:** `aircraftLoop()` and what it calls (`MyMeshAircraft.cpp`). *fork*, **seen** 7 Dec on receiver 4
  and HQ (RAK3401 + NiceRF USB companion): `uptime`'s low-water mark drops from about 1,350-1,550 B free to
  488-520 B free after 90 s of aircraft, on the build before the shared RAM block and on it.
- **Cost:** about 500 B from the 4 KB stack's end; a deeper path (a long post, the digest) could reach it.
- **Fix idea:** find the frame with `-fstack-usage` (the 1090 decode, `describePlane`'s buffers, `text` and
  `msg` arrays of MAX_FRAME_SIZE in the loop) and move the big ones into the aircraft's shared-block state.

## More costs of the contacts save

Additions to "Companions wear out their flash saving contacts" in [ideas.md](ideas.md).

- **Awake for 5 s after every advert.** `hasPendingWork()` (`examples/companion_radio/MyMesh.cpp:3881`)
  is true while a save is pending, so the loop doesn't sleep. Checked. The deadline doesn't need it.
- **Deaf during the save.** The save runs in the main loop for an estimated 1–1.5 s; only one received
  packet is kept in that time (and see issue 27). Traced; time it.
- **Room-server posts also trigger it.** `onSignedMessageRecv` (`MyMesh.cpp:1037-1039`). Traced.
- **CLI `reboot` and `poweroff` don't flush** a pending contacts or crypto save (`:463`, `:2900`). Traced.

## Other hardware, and smaller things

- **SGP40 heater never switched off** (RAK12047): `EnvironmentSensorManager.cpp:914-934` measures every
  second and never sends heater-off. Fork. Checked.
- **INA219/226/260/3221 left converting all the time:** `EnvironmentSensorManager.cpp:357-405`. Upstream.
- **RAK12500 GPS:** polls over I2C on every loop pass with an 8 ms wait (`RakLocationProvider.h:174`), and
  its power-off writes WB_IO2 low directly, which may cut power to other modules
  (`RakI2cGpsDriver.h:69-78`). Upstream. Bench.
- **GPS power cycle stalls the loop:** two `delay(250)` on each L76K reset (`NmeaGpsDriver.h:256-260`), up
  to 300 ms on Airoha stop (`AirohaGpsDriver.h:34-46`). Upstream.
- **Plain vibration driver has no cooldown** (`src/helpers/ui/GenericVibration.cpp:10-13`), so find-me
  would hold the motor on. No build enables the pin today. Checked.
- **SenseCAP Solar never arms the hang detector:** its `loop()` calls `mesh::MainBoard::loop()`, not
  `NRF52Board::loop()` (`variants/sensecap_solar/SenseCapSolarBoard.cpp:127`). Checked.
- **ESP32 has no main-loop watchdog:** nothing calls `enableLoopWDT()`. Traced for arduino-esp32 2.x.
- **Meshtiny companions:** the contacts area (0xD4000) sits inside the firmware area; past 712 KB an update
  overwrites it and the next mount erases firmware. Add a build check. Size not measured.
- **External flash chip:** no wake from deep power-down before the ID read, a mount failure formats the
  chip, and the companion carries on silently unmounted (`CustomLFS_QSPIFlash.cpp:288-382`, companion
  `main.cpp:169-175`). Bench.
- **Packet log** (`log start`, allowed remotely) has no size cap or stop: a filesystem commit per packet
  (repeater `MyMesh.cpp:628-690`).
- **Ethernet telnet CLI** has no login and full rights (`src/helpers/nrf52/EthernetCLI.h`).
- **Uncached key agreement:** `src/Mesh.cpp:366` runs an X25519 for every packet whose source and
  destination hash both equal ours. Compute it once. Fork.
- **Clone link start failure leaves transmit power at 0 dBm** (`CustomLR2021.cpp:584`,
  `MyMeshClone.cpp:263-267`). Fork.
- **SX1262 after a clone:** image calibration stays on the 902–928 MHz default; matters on 868 and 433 MHz
  (`CustomSX1262.h`, `linkStop`). Fork.
- **Find requests rewrite prefs** on every request, even refused ones (`MyMeshFind.cpp:128-129`). Fork.
- **Find ranging** can start its 5 s window before its own reply goes out (`MyMeshFind.cpp:348`). Fork.
- **`sensor set gps` on the companion isn't saved;** a saved `gps_interval` is never restored.
- **App commands with no length check** reuse bytes from the previous frame: remove contact, set radio
  params, set tuning params, set other params (`MyMesh.cpp:1916`, `:2021`).
- **Serial interface:** no timeout between bytes; a frame over 176 bytes is cut and run, not dropped; a USB
  write blocks forever when the host holds the port open without reading.
- **nRF52 BLE receive queue** is changed from two tasks without a lock; a frame may be lost or doubled.
  Suspected.
- **Expected-ACK table** holds 8 sends, and its contact pointers go stale when a contact is removed
  (`MyMesh.h:342-349`, `BaseChatMesh.cpp:936-949`).
- **GPS can step the clock back** (no build sets `GPS_GUARD`); rate limits, telemetry passes and room
  pushes then stall until real time catches up. Suspected.
- **`stats-core` uptime** wraps at 49.7 days (`StatsFormatHelper.h:15`).
- **RX8130CE:** the lost-power flag is cleared at boot without being checked.
- **CC310 return codes ignored** in `src/Utils.cpp` encrypt and decrypt.
- **RadioLib busy-waits** with no bound in `LR2021::scanChannel` and `launchMode`.
- **XIAO LR2021 battery reading** about 1.3% high (multiplier 3.0 against a real 2.96).
- **Dead code:** `Mesh::cancelQueued`, `SimpleMeshTables::restoreFrom`.

## Not audited

- Decoder bodies: weather (Fine Offset, LaCrosse), ADS-B, UAT, FIS-B, METAR, meters; most Meshtastic
  parsing; the damaged-packet merge; clone bundle code after `CloneTransfer.cpp:560`.
- About half of the companion's app-frame handler (roughly lines 1730–1840 and 2125–2700), the login and
  request handlers, `importContact`, the blob code and migration in `DataStore.cpp`, the Wi-Fi interface.
- The clock-correction radio code (`CustomLR2021Wrapper.h` from about line 1100), `handleCommand` there,
  LR2021 link-mode details, the PRAM image against Semtech's.
- Display drivers, I2C bus hangs, LPP helpers.
- RP2040 and STM32 helpers, Heltec V4 PA control, the ESP-NOW bridge, sensor alert retries.
- Whether `docs/payloads.md`, `docs/stats_binary_frames.md` and `docs/nrf52_power_management.md` match the
  code.
