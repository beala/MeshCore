# Keeping the clock right from radio references (LR2021)

A node's clock runs on a 32.768 kHz tuning-fork crystal in the nRF52. It's off by tens of ppm and moves
with temperature: a board in an attic ran 13 to 16 ppm slow and slowed by another 0.8 ppm as the attic
cooled overnight. That's over a second a day, and much more outdoors.

The LR2021's own crystal is temperature compensated and far steadier (within 0.015 ppm all night on
the bench). The radio can also compare it against other radios. So the clock is corrected in two parts:

```
clock error = (nRF clock vs the radio crystal)  +  (radio crystal vs a reference)
               measured all the time               0, the mesh median, or FLEX pager frames
```

Only the clock is trimmed. The radio's carrier is never moved, so nodes can't pull each other along.

Built with `-D CLOCK_CAL` (LR2021 boards on nRF52); off otherwise. The code is in `src/helpers/ClockCal.*`
and `CustomLR2021Wrapper.h`.

## The three levels

1. **Radio crystal** (`radio`). Every 30 s the node reads the radio's 32 MHz count right at a clock tick
   and fits the two over the last 10 minutes. Nothing is sent or received for it. On the bench this left
   about 0.1 ppm (0.009 s a day): the radio crystal's own factory offset.
2. **Mesh median** (`mesh`). Every packet's frequency error (their carrier minus ours) goes into a small
   table, one row per radio with an ID of 2 bytes or more. The median across radios heard in the last
   hour (at least 5, each with 4+ packets) says how far our crystal is from the mesh's middle. Overnight
   this left about 0.16 ppm (0.014 s a day): the mesh median itself sat that far from GPS. It caps the
   worst case: a node whose radio crystal is 1 ppm off ends up within 0.2.
3. **FLEX pager frames** (`flex`, US). Paging networks send frames on a 1.875 s grid locked to GPS. A
   short listen on the pager channel times one frame's sync word on the radio's count; frames caught an
   hour or more apart give the radio crystal against GPS. Running live on 1 Dec the corrected clock came within
   0.01 ppm of GPS (under 1 ms a day) about 3 hours after FLEX took over and stayed there for the 2 hours
   measured; a board beside it on the mesh median stayed at +0.13.

The node uses the best one it has: FLEX if it's on and has caught frames over the last hour or more, else
the mesh median, else the radio crystal alone. The offset from level 2 or 3 changes slowly (a 1 hour time
constant), so one bad estimate can't jump the clock. It's saved to flash every few hours, so a reboot
starts with it.

## FLEX and the mesh

The radio can listen to one thing at a time, so a FLEX listen is time the mesh isn't heard. It's kept small:

- Until the first frame is caught: a 15 s listen. The sync word includes the frame's speed code, so a
  listen hears one of FLEX's five kinds of frame; one that hears nothing tries the next kind a minute later.
  After all five, the wait is 10 minutes, doubling after each round that hears nothing, up to 160 minutes,
  so a channel that has gone quiet costs little. A kind that has caught frames is kept: a lock lost later
  doesn't go back through the other four.
- After that the frames' times are known, so a listen is about 4 s around three predicted frames in a
  row, every 20 minutes (`set clk.flex.every`): 0.3% of the time.
- Not every slot carries a frame, and a channel sends some frames of each minute far more often than
  others (on the first night frames 14 to 16 of each 32 were sent in 60-70% of minutes, the rest in about
  11%). Hits and misses are kept for each frame of the 32, and the next window goes to the soonest three
  frames in a row most likely to hold one (`get clk.flex.frames`). A frame never tried counts as the
  channel's average (as an even bet it looked better than any frame tried, and the windows went exploring).
  A window that never got the radio, or was cut short, isn't scored.
- A listen waits for a quiet radio (no packet coming in, none just heard or sent), and a transmit ends it.
- Only when nothing else is using the radio's FSK listen (weather sensors and the like come first).

## Commands

| Command | What it does |
|---|---|
| `get clk.cal` | the clock's error and trim, the level in use, and each level's estimate |
| `set clk.cal off\|radio\|mesh\|flex` | the highest level allowed (default `mesh`); `off` stops trimming |
| `set clk.flex <MHz>` / `set clk.flex off` | the FLEX channel to listen to (e.g. `929.9375`) |
| `set clk.flex.every <min>` | minutes between FLEX windows once locked (default 20) |
| `get clk.flex` | the speed code listened for, windows, catches, refusals, signal |
| `get clk.flex.frames` | bench: hits/tries for each frame of 32 the windows have aimed at |
| `get clk.flex.dbg`, `get clk.cal.break` | bench: the listens behind the windows; the last flywheel break |
| `set clk.flex.listen <s>` | bench: one FLEX listen now |
| `get clk.cal.t` | for checking: clock tick count, ms since boot, the trim's total in µs |

Example:

```
> flex: -15.509 ppm, mesh | radio -15.513 (20/0) | off +0.004 | mesh +0.066 (10) | flex -
```

The clock's error (the trim is its negative) and the level in use; the clock vs the radio crystal (good pairs
in the window / breaks); the slow offset applied; the mesh median and how many radios; FLEX's estimate
(`-`: none yet).

## Limits

- It corrects the clock's rate, not its time. A node that reboots still needs its time from somewhere
  (FLEX could give it: see below).
- Level 1 needs a temperature-compensated radio crystal. The NiceRF LR2021 modules measured have one.
- Boards with an RTC chip tell the time from that chip, which isn't trimmed.
- The mesh median is only as good as the mesh's middle radio. On the first night it was 0.13 to 0.16 ppm
  fast.
- FLEX is a US paging system. The channel has to be set by hand for now.

## FLEX also carries the time (measured, not in the firmware yet)

The correction above uses only when frames arrive. The frames also say what time it is:

- **Within the hour.** The 4 bytes after the sync word's repeat (bytes 4-7 of the listen's payload) are
  the frame info word: cycle 0-14 and frame 0-127, with a BCH(31,21) code and a checksum. A frame starts
  cycle x 240 s + frame x 1.875 s into the hour. Of 4240 frames caught on the first night 4211 passed both
  checks, and all 4186 that could be timed started at that moment of GPS time with 15 us of spread. GPS
  time has no leap seconds: this tower's hour runs 18 s ahead of UTC.
- **Date, hour and time zone.** The first data block can carry extra block information words: date (type
  001), time (010) and a system word with the time zone and a daylight saving bit (101). The tables are in
  Motorola's MC68175 FLEX decoder datasheet, appendix A. The time is local and is the moment frame 0 of the
  cycle started; the year counts from 1994 modulo 32 (0 is 2026). A carrier that sends time has to send it
  in frame 0 of cycle 0, so once an hour at least; this one also sent it in frame 0 of cycle 9 and not of
  cycle 8.
- **The radio can read them.** This channel's data is 4-level FSK at 1600 symbols a second, which the
  LR2021 can't receive as such. But one of the two bits in each symbol (phase A) is just which side of
  the centre the frequency is on, so the same 2-level listen kept going for 48 bytes reads it: info word,
  second sync, then block 0 as 8 interleaved BCH words. At -93 to -97 dBm 964 of 968 words were usable. The
  frame caught at 21:35:42 on 1 Dec read month 12, day 1, year 0, 21:36:00, GMT-7, standard time: right,
  on the tower's clock.

So a board could set its clock after a restart from one frame. Not known yet: how other carriers do it
(sending time is optional, and the 18 s may be this carrier's), and the frame kinds whose data runs at
3200 symbols a second, which need a different listen. Bench: `set flex <MHz> <sync hex> <min> big` listens
with 48 bytes, `get flex.big <n>` reads frame n.

## The FLEX sync word

The sync word listened for is the inverted speed code followed by the inverted `A6C6AAAA` (6 bytes, e.g.
`4F97 5939 5555` for code B068). The 4 bytes `5939 5555` alone caught nothing on 1 Dec (0 in six 5-minute
listens, with and without preamble detection) while the 6-byte word caught 21 to 60 frames in each, and an
SDR recording during a 4-byte listen showed the frames on the air. Why isn't known; the 6-byte word starts
right where the preamble ends, the 4-byte one 16 bits later.

## How it was measured

On 30 Nov – 1 Dec 2026 two LR2021 boards in an attic logged their clocks against GPS pulses overnight.
One also listened to a FLEX channel. Each level was compared with GPS in 1-hour windows; the
replays and data are kept with the results.

The radio count used is timestamp index 0 with no event source (datasheet 7.3.6). It keeps counting
through transmits, receives and FSK listens (no breaks in 200 readings with a transmit every 30 s), but
only while another index has a source. Index 1 is set to TX done for that.
