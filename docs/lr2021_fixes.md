# LR2021 fixes that upstream doesn't have

FluxCore's fixes to the LR2021 radio code that are not in upstream MeshCore, with what goes
wrong without each one, what was measured, and where the code is. Written 13 Dec 2026 against
upstream `dev` at `f22ac137` (12 Dec 2026). Both trees use RadioLib 7.8.1.

Features built on the LR2021 (the Meshtastic channel, the weather, aircraft and meter listens,
clone copy, ranging, clock correction) are not listed here: they have their own pages. This
page is about faults.

## Summary

| Fix | Without it | Commits | Flash, where recorded |
|---|---|---|---|
| [One missed interrupt](#one-missed-interrupt-leaves-the-radio-deaf) | Deaf until a transmit or a reboot | `952f5449`, `2b0d1fd6` | 176 B for the first |
| [Late reads](#late-reads-mangle-or-lose-packets) | Mangled packets passed on as good; packets lost | `3d0ecf77`, `fc16b5be`, `de89e2b1`, `c31d3414` | 272 B, 64 B and 96 B for the last three |
| [Two packets before a read](#two-packets-finished-before-a-read) | One mangled, one lost | `59bc745d` | 640 B |
| [Receive health check](#receive-health-check) | No recovery from a hung receiver, a chip reset or a boot with no calibration | `3f73decc`, `c8d6ae64`, `2b50e32e`, `9653511b`, `d42d8a4b` | 2,176 B for the first; 352 B for `9653511b` with `2b0d1fd6` |
| [Semtech's firmware patch](#semtechs-firmware-patch-pram) | The chip runs its unpatched ROM | `4cb3bb52` | not recorded |
| [PA tables](#pa-tables) | Output stops rising above about 14 dBm | `339691ef` | not recorded |
| [AGC reset](#agc-reset-leaves-the-radio-asleep) | With `agc.reset.interval` on, the radio falls asleep | `67f1be41` | not recorded |
| [Boosted gain report](#rx-boosted-gain-reported-wrongly) | Always reads "disabled" | `a30d6a01` | not recorded |
| [DC-DC converter flag](#dc-dc-converter-and-over-current-flags) | Radio runs from its LDOs | `e978260c`, `7525cd1c` | not recorded |
| [Transmit fault check](#transmit-faults-checked-in-every-build) | A failed transmit is invisible in release builds | `976c8c8d`, `d301f9f9` | not recorded |

Flash figures are for the MeshTracker X1 Bluetooth companion build, as measured when each commit
was made. The others were not measured.

## Receive

Upstream's LR2021 wrapper differs from every other radio in MeshCore in one way that matters
for everything in this section. The other radios start receive again after each packet, which
clears the chip's flags and its buffer each time. The LR2021 is left in receive for good
(`RadioLibWrappers.cpp`: "LR2021 stays in Rx after readData, calling startReceive while still
in Rx throws -706 errors"). In that mode the chip appends every packet's bytes to one receive
buffer (FIFO) and reports only the last finished packet's length.

Semtech's own software does not use the chip this way. Its driver (Lora-net/usp v1.2.1,
`ral_lr20xx.c`) empties the buffer at every receive start, and its radio planner gives each
packet a new receive, even in the "continuous" test mode. The datasheet (5.3.1) says only that
the length "needs to be read after each RxDone interrupt". There is no command that returns the
packet count, the buffer level and the length together.

### One missed interrupt leaves the radio deaf

**What goes wrong.** The chip raises its interrupt line when a packet is done and holds it
high until the flag is cleared by a read. The processor is told only of the rising edge. If
one packet's edge goes unanswered, the line stays high, no edge ever comes again, and no later
packet is announced. The radio stays deaf until something starts receive again: a transmit, or
a reboot. A radio that only listens never recovers.

**Seen.** A MeshTracker X1 (flux.162) was deaf for 4 hours on a busy channel on 13 Dec 2026.
The chip said it was in receive, its signal reading was live, and its flags stood at
`00440111` (RxDone, CRC error, FIFO). Sending one message cured it.

**Measured.** NiceRF board, one interrupt dropped on purpose, health check off: deaf for good
3 of 3 times, with the same flags. Upstream's read loses edges too: over 400 pairs of packets
with reads made 200 ms late, 8 edges were lost with FluxCore's read code and 7 with RadioLib's
own.

**The fix.** `recvRaw` reads the interrupt line's level on every pass. High with no interrupt
noted means a packet is waiting, and it is read (`952f5449`). When an interrupt brings nothing
to read and the chip's flag is still set, the flag is cleared at once (`2b0d1fd6`). After:
heard again at once 5 of 5, and all 15 lost edges in the 400-pair runs were found by the line's
level.

**Where.** `CustomLR2021::rxLineHigh()`, `rxDoneUnread()`; `CustomLR2021Wrapper::recvRaw`.
Counted in `get radio.fifo` ("found by line level", "unread flags cleared").

### Late reads mangle or lose packets

**What goes wrong.** RadioLib's read asks for the last packet's length, takes that many bytes
from the front of the buffer, then empties the buffer and clears every flag. That is right only
when the buffer holds exactly one finished packet. When the main loop is late:

- If the next packet is arriving during the read, its first bytes are emptied out and it is
  lost.
- If two packets have finished, the first packet's bytes come back cut to the second's length
  and are passed on as a good packet.

**Measured.** Two attic NiceRF boards on 908 MHz, 400 pairs of packets (122 then 30 bytes, 800
in all), reads forced 200 ms late, every packet checked byte for byte:

| Read code | HQ: whole / mangled | Receiver 4: whole / mangled |
|---|---|---|
| Upstream's (RadioLib's own) | 229 / 173 | 224 / 176 |
| FluxCore, 4 Dec to 12 Dec (`3d0ecf77`) | 102 / 317 | not run |
| With `fc16b5be` | not run | 413 / 0 |
| With `fc16b5be`, `59bc745d`, `de89e2b1` | 736 / 0 | 728 / 0 |

With no forced delay the final code passed on 120 of 120 whole on both boards.

**The fixes.** Four commits, the second of which repairs a fault in the first:

- `3d0ecf77` (4 Dec): the read uses the chip's count of finished packets. One finished: its
  bytes are read from the front and anything behind it stays, with the arriving packet's flags.
  Otherwise the buffer is emptied and nothing is passed on.
- `fc16b5be` (13 Dec): the count, the level and the length are separate commands, and a packet
  finishing between them made the first commit read the wrong number of bytes. After that every
  packet was read from the wrong place and passed on as good, until receive was started again.
  That is the 317 in the table. Now the count is taken again after the other answers and all of
  it read again if it moved (`rxSnapshot`), and a read is refused when its length no longer
  matches or a packet is shorter than the bytes it had already put in.
- `de89e2b1` (13 Dec): whenever the buffer has to be emptied, receive is left and started
  again. Without that, a packet arriving at that moment left the rest of its bytes at the front
  of the buffer, where the next read took them for a packet. Seen 30 of 30 times in a test
  built to hit it; 0 in 45 runs after.
- `c31d3414` (13 Dec): one case is taken out of that. When the chip reports a finished packet
  and the buffer holds no bytes at all (see [Known and not fixed](#known-and-not-fixed)),
  there is nothing to empty and no packet half in, so the count is taken, the flags are
  cleared and receive is left running. Two attic boards on the live mesh, 32 minutes: 7 such
  events, 0 emptyings, 0 restarts of receive, and the read after each found exactly its packet.

**Where.** `CustomLR2021::readData`, `rxSnapshot`, `rxResync`, `rxPacketWaiting`;
`CustomLR2021Wrapper::recvRaw`. `get radio.fifo` reports "kept", "emptied" and "no bytes".

**Upstream.** Draft PR #3512 describes repeaters passing on made-up packets and proposes
rejecting any read whose buffer level differs from the length. That stops the mangled packets
and drops the ones this code keeps.

### Two packets finished before a read

**What goes wrong.** The chip gives only the last packet's length, so with two finished
packets in the buffer the first can't be cut out directly. Upstream passes on one mangled
packet and loses the other. FluxCore before 13 Dec dropped both.

**The fix.** When the buffer holds just those two, the first packet is whatever lies in front
of the second: the buffer level minus the second's length. It is read and the second left for
the next read (`59bc745d`). This is done only when neither packet failed its CRC and no header
failed, the buffer never overflowed, and the level and the packet count stood still for two
blocks of symbols (22 ms at SF7, 62.5 kHz), so nothing is arriving behind them. Otherwise both
are dropped as before. The first packet is passed on with the second's RSSI and SNR.

**Measured.** In the table above, the last row against the one before it: 728 whole against
413 on the same board.

**Where.** `CustomLR2021::getPacketLength` (an override), `rxBlockWaitMs`. Counted as "split"
in `get radio.fifo`. Build with `-DRX_NO_SPLIT` to leave it out.

### Receive health check

Nothing in upstream checks that an LR2021 in receive is still receiving. The check runs while
the radio should be in mesh receive and covers four states, each seen on real hardware:

| State | Seen | How it is found | What is done |
|---|---|---|---|
| Hung in receive | A NiceRF board deaf for 43 hours; a XIAO + Wio-LR2021 repeater after 4.5 days; caught live on 13 Dec after 6 h 46 m, deaf 31 s | The signal reading is identical 60 times running (30 s) | State recorded, AGC prodded, receive started again |
| Chip reset | Forced on the bench | Semtech's patch no longer loaded, at two checks | Full setup with the settings in use |
| No front-end calibration | One boot of a NiceRF board: noise floor 20 dB high, nothing heard | Error flag bit 9, at two checks | Full setup, at most 5 times per boot |
| Finished packet unread | The X1 above | RxDone set at two checks with no interrupt acted on between | State recorded, receive started again |

The first of these is not understood. On the one hang caught live the gain stood at its lowest
step (G1, where an idle receiver sits at G13), the signal reading was frozen, and a manual gain
step did not free it. Only starting receive again did.

`d42d8a4b` fixes an endless loop in FluxCore's own read code after a chip reset (0 of 10
recoveries before, 10 of 10 after). It has no counterpart upstream.

**Bench.** Forced reset 6 of 6, forced standby 5 of 5, simulated freeze 4 of 4, interrupts
dropped 5 of 5, receive on an uncalibrated frequency recovered within 12 s.

**Where.** `CustomLR2021Wrapper::healthTick`. Reports: `get radio.health`,
`get radio.health.before`, `get radio.hang`, `get radio.hang.reg`, `get radio.hang.log`;
`set radio.health hold|on`. Repeaters pass `get radio.*` to the driver (`e06f82c5`).

## Chip setup

### Semtech's firmware patch (PRAM)

Semtech recommends loading a patch image into the LR2021 after every hardware reset (datasheet
22.3), and their driver does it first. RadioLib has the commands but never calls them and ships
no image, so upstream runs the chip's unpatched ROM. `4cb3bb52` adds Semtech's image unmodified
(type 3, version 0x13, Clear BSD) and loads it from `CustomLR2021::standby()`, once per reset.
Tested on a XIAO + Wio-LR2021: the patch reports loaded, 10 of 10 packets received.

Since updated to version 0x16 (driver v2.1.0, Lora-net/usp v1.3.0), also unmodified. The way it
is loaded didn't change. Not yet tested on a radio.

Semtech's driver README lists the limitations the patch fixes. The ones that matter here: lower
sub-GHz sensitivity with the DC-DC (SIMO) converter, and ranging (RTToF) bias, wrong RSSI and
stalls in extended mode. New in the list since 0x13: LoRa single receive getting stuck when a
header gives a longer payload than the one configured.

### PA tables

RadioLib 7.8.1's sub-GHz PA table tops out at a 17.5 dBm setting and its top entries go down,
so output stops rising above about 14 dBm (jgromes/RadioLib#1909). `339691ef` replaces it with
the reference-design values from datasheet Rev 2.2 (Table 7-19 for 915 MHz, +10 to +22 dBm;
Table 7-21 for 2445 MHz).

This changes the output for a given power setting on every LR2021 board. The Meshnology W12 has
an external PA and limits measured against the old table: they need measuring again before this
goes upstream.

### AGC reset leaves the radio asleep

Upstream has no LR2021 version of `doResetAGC()`, so the generic one puts the chip into warm
sleep and nothing wakes it. With `agc.reset.interval` set, the next receive start fails with
-705. `67f1be41` adds `CustomLR2021::resetAGC()`: sleep, wake, calibrate, then front-end
calibration for the frequency in use.

Measured on an LR2021 repeater with `agc.reset.interval 4`, 30 packets sent to it:

| | Received | `startReceive(-705)` | Advert sent afterwards |
|---|---|---|---|
| Before | 12 of 30 | 20 times | never went on air |
| After | 30 of 30 | none | sent |

### RX boosted gain reported wrongly

`CustomLR2021::_rx_boosted` was never set, so the boot log and `getRxBoostedGainMode()` say
"disabled" whatever the setting. `a30d6a01` records the mode when the radio accepts it.

### DC-DC converter and over-current flags

- `LR2021_USE_SIMO` (`e978260c`): runs the radio from its SIMO DC-DC converter. Off by default,
  because a board without the inductor on LXA/LXB would leave the radio with no supply. Upstream
  PR #3563 turns the converter on for every board.
- `LR2021_OCP_LF` (`7525cd1c`): sets the sub-GHz PA's over-current threshold, at start and
  again after an AGC reset.

## Transmit

### Transmit faults checked in every build

Upstream checks for a transmit fault only in debug builds, so release firmware can't tell that
a transmit failed. `976c8c8d` runs the check after every transmit (one extra chip command) and
`d301f9f9` keeps the last 8 faults, read with `get radio.faults`.

## Diagnostics

Not fixes, but most of the faults above were found with them:

- The receiver's gain step for each packet, from an undocumented tenth byte of the chip's
  packet status (`aeb68817`), and the gain, RSSI and SNR of the last 8 packets (`88a640b1`,
  `get radio.agc`).
- `get radio.chip` (mode, the frequency last given to the chip, flags), `get radio.log` (the
  last radio events), `get radio.fifo`, `get radio.counts`.
- Test builds: `-DRXHEALTH_TEST` forces each fault (`set dbg.rxkill ...`) and adds a sender of
  timed packet pairs that works only on 908 MHz (`set dbg.txpair ...`). `-DRXFIFO_TEST` delays
  reads and checks the sender's packets byte for byte. `-DRX_STOCK_READ` builds with RadioLib's
  own read, for side-by-side runs. `-DRXFIFO_WHY` records why the buffer was emptied, each
  time, with the chip's state then (`get radio.fifo.why` for the count by reason,
  `get radio.fifo.last [n]` for the last 12; the reasons are listed at `RxWhy` in
  `CustomLR2021.h`).

All commands are described in [companion_cli.md](companion_cli.md).

## Known and not fixed

- **The hang in receive.** Its cause is unknown and it has not been reproduced on the bench.
  The health check recovers from it in about 30 s.
- **A finished packet with an empty buffer.** About 0.3 to 0.5% of the time the chip reports a
  finished packet with a valid header, no CRC error and a length, and the buffer holds no bytes.
  Recorded on two attic boards on the live mesh, 13 Dec: every buffer emptying was this (12 of
  12, then 7 of 7 with more detail). In all 7 the length was the previous packet's length, left
  over, while the RSSI and SNR were new; it came 68 to 266 ms after a packet read whole; and
  twice both boards reported it at the same moment, so it is something on the air and not a
  fault in one chip. No packet the other board received was missing at those moments. So
  nothing readable is lost: FluxCore refuses the read. Upstream's read returns that many bytes
  from an empty buffer and passes them on, which is where the made-up packets in upstream PR
  #3512 come from. What is on the air is not known. A likely source is the end of a second
  copy of a flood packet that overlapped the one just received. FluxCore counts these on
  their own (`no bytes` in `get radio.fifo`) and leaves receive running. Semtech lists no
  such limitation (datasheet Rev 2.2 section 22, driver changelog to v2.1.0), and its newer
  chip patch (0x16) changes nothing in receive without a timeout.
- **Deaf to OOK after a stopped clone copy** ([issues.md](issues.md), 47). The board restarts
  itself as a workaround (`1d1b4c79`).
- **Not tested.** The read-path fixes at any setting but SF7, 62.5 kHz; any of 13 Dec's fixes
  on a MeshTracker X1 on the bench; the health check during a Meshtastic scan beyond 4 forced
  resets.

## Related upstream pull requests

| PR | About | Against this page |
|---|---|---|
| #3512 | Made-up packets in continuous receive | Same faults as the two late-read sections; a simpler fix that drops more |
| #3261 | A chip reply read before it is ready, giving a wrong length | Not looked into here. If real, it would affect FluxCore's read path too |
| #3956 | Stale `isReceiving()` state after a packet | FluxCore resets that state after every read, which should cover it; not run against its test |
| #3563 | DC-DC converter on for all LR2021 boards | FluxCore's flag is per board |

## Order for sending upstream

1. The missed-interrupt fix. Small, and the worst fault.
2. The AGC reset fix and the boosted-gain line. Small, with measurements.
3. The patch image, then the PA tables, each alone.
4. The read-path fixes, offered on #3512 first.
5. The health check. The largest, and it adds commands.
