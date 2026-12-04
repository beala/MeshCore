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

Where to start: 11, 12 and 19 are checked and have small fixes. Numbers are kept when an entry is
removed, so they stay as they were in the audit (1 is fixed).

## Fork code, on by default

### 2. A stale busy timer forces a transmit over an incoming packet

- **Where:** `src/Dispatcher.cpp:263-279`, with `Mesh::onPacketHeard` (`src/Mesh.cpp:68-80`) removing the
  queued resend. The latent bug is upstream; only the fork's flood retry removes queued packets. Checked.
- **What happens:** `cad_busy_start` is cleared only after a send finds the channel free. A resend comes
  due while the channel is busy, so the timer is set. The echo arrives and the resend is taken off the
  queue. `checkSend` now returns early on an empty queue and never clears the timer. The next send into a
  busy channel, seconds or hours later, sees "busy for more than 4 s", sets `ERR_EVENT_CAD_TIMEOUT` and
  transmits at once.
- **Trigger:** flood retry on. Companions default to one retry (`CompanionNodePrefs.h:235`), so every
  companion. Repeaters have it off by default.
- **Cost:** our transmit lands on the packet being received; a false CAD-timeout flag. It also cuts a
  reception mid-payload, which feeds issue 27.
- **Confirm:** unit test with a fake radio and clock: busy, remove the queued packet, 10 s later queue a
  new one while busy; it transmits on the first check.
- **Fix idea:** clear `cad_busy_start` when nothing is due.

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

### 11. Admin commands can be replayed after any reboot

- **Where:** `src/helpers/ClientACL.cpp:22-45` (load zeroes the entry), repeater `MyMesh.cpp:885`
  (`sender_timestamp >= client->last_timestamp`); same pattern in the room server (about `:455`) and the
  sensor (`SensorMesh.cpp`, about `:650`). Upstream. Checked.
- **What happens:** the replay check is the last timestamp seen from each client. It isn't saved, so after
  a reboot it is 0, while the admin's shared secret is saved. Any recorded admin packet is accepted again:
  `reboot`, `set repeat off`, `password <old>`, `set radio`.
- **Trigger:** someone who once recorded an admin's remote command replays it after a power cut. Replaying
  `reboot` after each boot keeps the node down.
- **Cost:** a stranger can take the node off the air or put an old password back.
- **Confirm:** send `get name` remotely, record the raw frame, reboot the repeater, replay it from the
  Heltec TX console, and see a reply.
- **Fix idea:** refuse timestamps older than the node's own clock minus a margin, or save the timestamps.

### 12. A telemetry subscription writes past its buffer

- **Where:** `telemHasChanged`, `examples/simple_repeater/MyMesh.cpp:257-292`; SUBSCRIBE handler `:468-486`;
  `examples/simple_sensor/SensorMesh.cpp:109-170`; `src/helpers/ClientACL.h:36-38`. Upstream. Checked.
- **What happens:** SUBSCRIBE caps the list at 14 bytes but not each entry's size, which comes from its LPP
  type (GPS is 9). The snapshot loop writes each value into `prev_telem[14]` with no check. `prev_telem` is
  the end of `ClientInfo`, so the overrun lands in the next client's key, or for the last slot in the
  client count.
- **Trigger:** a SUBSCRIBE from a read-only user or above; on the sensor any password login qualifies. A
  reasonable request (battery, temperature, GPS) already overruns by 4 bytes.
- **Cost:** another user's key corrupted and then saved (that admin locked out); a corrupted client count
  makes every ACL loop overrun.
- **Confirm:** ASAN unit test calling `telemHasChanged` with a list ending in a GPS entry.
- **Fix idea:** stop the loops when `i + 2 + sz` passes the array.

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

### 14. An ACK of zero matches a cleared slot

- **Where:** `examples/companion_radio/MyMesh.cpp:901-911`, `src/helpers/BaseChatMesh.cpp:407-416`.
  Upstream. Checked.
- **What happens:** a received ACK clears its table entry to 0 but keeps the contact pointer, and the match
  loop doesn't skip zeros. ACKs are plain 4-byte packets. A forged ACK of 0 gives the app a "send
  confirmed", and if it came by flood and the contact has a path, a PATH packet goes out 3 s later.
- **Trigger:** anyone in range, any time after one real ACK.
- **Cost:** false "delivered" marks; airtime at every hop of that contact's path.
- **Confirm:** unit test: after one real ACK, feed an ACK of 0 and check for `sendDirect`.
- **Fix idea:** skip entries where `ack == 0`.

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

### 19. nRF52 `millis()` wraps at 48.5 days, and the clock jumps 28 hours ahead

- **Where:** `src/helpers/ArduinoHelpers.h:21-24` (`VolatileRTCClock::tick`); the cause is the Adafruit
  core (`cores/nRF5/delay.c`, `rtos.h:65`): `millis()` is the 1024 Hz tick count × 1000 / 1024. Upstream;
  the fork's TimeKeep makes the wrong time survive resets. Checked.
- **What happens:** when the 32-bit tick count wraps, `millis()` drops from 4,194,303,999 to 0, not from
  2^32. `now - prev_millis` is then 100,663,296 ms too large and the clock gains about 27.96 h.
- **Trigger:** every nRF52 board with no RTC chip, once per 48.5 days of uptime.
- **Cost:** adverts and messages stamped 28 h ahead. `time`, `clock sync` and the app's set-time all refuse
  to move a clock back. When it is finally corrected, neighbours drop the node's adverts for up to 28 h.
  Every other nRF52 timer written to be safe across a 2^32 wrap also sees this step once: millis timers
  fire early, the clock trim takes one oversized step, flash-wear elapsed time is inflated.
- **Confirm:** unit test feeding `VolatileRTCClock` a fake `millis()` going …4194303990 → 5. Bench: set
  `xTickCount` near 0xFFFFF000 over SWD and watch `clock`.
- **Fix idea:** extend the tick count to 64 bits in one place and use it for `millis()`-based time.

### 20. Sending stops after 24.8 days without a transmit

- **Where:** `src/Dispatcher.cpp:262`. Upstream. Checked.
- **What happens:** `next_tx_time` is only refreshed by sending, a short budget or a busy channel. After
  2^31 ms with no transmit the signed comparison turns negative and `checkSend` refuses every packet for
  up to another 24.8 days. Queued packets hold the shared pool (16 on a companion), so receive fails too.
- **Trigger:** a listen-only companion, a KISS modem, or a quiet repeater with adverts off.
- **Confirm:** unit test with a mock clock: queue a packet at start + 2^31 + 1000 and assert it goes out.
- **Fix idea:** refresh `next_tx_time` when the queue is empty.

### 21. Every companion boot sets the clock to the newest contact change

- **Where:** `src/helpers/BaseChatMesh.cpp:61-70` (`bootstrapRTCfromContacts`), called from
  `examples/companion_radio/MyMesh.cpp:1542`. Upstream. Checked.
- **What happens:** it sets the time to the newest `lastmod + 1` without checking whether the clock is
  already later. That overwrites the time an ESP32 keeps across resets and the time in an RTC chip. It
  works the other way too: one `lastmod` in the future pushes the clock ahead on every boot.
- **Cost:** wrong timestamps until the app connects; the radio's own adverts dropped as replays if it
  advertised after the last contact change.
- **Confirm:** on an ESP32 companion compare `clock` before and after `reboot` with the app away.
- **Fix idea:** only move the clock forward.

### 22. A reset puts the clock back to May 2024 on nRF52 builds without clock correction

- **Where:** `src/helpers/ArduinoHelpers.h:14`; the pieces that would fix it (`ClockCal.cpp:290` TimeKeep,
  `CustomLR2021Wrapper.h:551`) only run in CLOCK_CAL builds. Upstream; the fork's crash, hang and
  stack-overwrite reboots make resets more common. Traced.
- **Cost:** a repeater's adverts are dropped by every node that heard it before, until someone sets the
  clock.
- **Confirm:** `reboot` a XIAO SX1262 repeater, then `clock`.
- **Fix idea:** keep TimeKeep in `.noinit` on every nRF52 build.

### 23. Clock-correction repeaters stamp their boot advert May 2024

- **Where:** `examples/simple_repeater/main.cpp:135-137`, `src/Mesh.cpp:36` and `:631`,
  `CustomLR2021Wrapper.h:545` (`ccTimeStart`). Fork. Boot order checked; the restore point traced.
- **What happens:** the clock is restored on the first loop pass, but `setup()` has already built the boot
  advert. After a power cut the clock restarts at the last 6-hourly save, so adverts are also dropped for
  up to 6 h. The "save once a day" idea in `docs/ideas.md` would stretch that to 24 h.
- **Confirm:** reset a CLOCK_CAL repeater and read its boot advert's timestamp on another radio.
- **Fix idea:** restore the clock before the boot advert; step restored time forward past the last advert.

### 24. ESP32 repeaters stop sleeping for half of every 49.7 days

- **Where:** `examples/simple_repeater/main.cpp:235`. Upstream. Checked.
- **What happens:** the "two minutes after boot" test compares `millis()` to a fixed 120000 with signed
  arithmetic, so it is false from day 24.9 to day 49.7 of each cycle.
- **Cost:** no light sleep for 25 days at a time on solar repeaters.
- **Fix idea:** a one-way flag set at 120 s.

### 25. ESP32 Bluetooth stops sending to the app after the 49.7-day wrap

- **Where:** `src/helpers/esp32/SerialBLEInterface.cpp:228`, `:233`, `:271`, `:296`. Upstream (the fork
  copied the pattern at 296). Checked.
- **What happens:** the checks read `millis() >= _last_write + 60`. After the wrap they stay false until
  `millis()` climbs back, up to 49 days. `isWriteBusy()` stays true, which also stalls the contacts
  iterator and the console.
- **Fix idea:** `(long)(millis() - _last_write) >= 60`.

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

### 27. LR2021: two packets waiting in the receive buffer may be read as one

- **Where:** `src/helpers/radiolib/RadioLibWrappers.cpp:158-176`, RadioLib `LR2021::readData`,
  `CustomLR2021.cpp:696-720` (`fskStopInternal`). Continuous receive plus RadioLib's read is upstream; the
  leftovers from FSK listens are fork. Bench.
- **What happens:** the datasheet (5.3.1) says continuous receive appends each packet to the FIFO. RadioLib
  reads the last packet's length from the FIFO's head, then clears it. If two packets arrive before the
  host reads, it gets the first one's bytes cut or padded to the second one's length, reported as CRC good.
  A transmit that cuts a reception, or a listen ended mid-frame, may leave bytes behind the same way.
- **Trigger:** a main-loop stall longer than a packet (a contacts save is 1–1.5 s by estimate) while two
  packets arrive. Not with `mt on`, where the scanner parks after each packet.
- **Cost:** both packets lost; a repeater floods the mixed one, since it can't check MACs.
- **Confirm:** read the FIFO level (0x011C) before each read and count mismatches with the packet length.
  Bench: stall the loop 2 s while the Heltec sends two packets 300 ms apart.
- **Fix idea:** discard surplus bytes before the read; clear the FIFO before each LoRa receive start.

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
- **UI timers:** `companion-new/UITask.cpp:972` keeps `millis()` in an `int`; `BaseUITask`'s auto-off
  isn't wrap-safe.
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
