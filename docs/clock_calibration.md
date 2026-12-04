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

Built with `-D CLOCK_CAL` (LR2021 boards on nRF52); off otherwise. The repeater builds for the AB Labs XIAO
nRF52 LR2021 and the AB Labs WisBlock NiceRF LR2021 have it. The code is in `src/helpers/ClockCal.*`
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
   measured; a board beside it on the mesh median stayed at +0.13. On 3 Dec, with time setting on as well,
   it measured +0.015 ppm over an hour, against +0.15 for the board on the mesh median.

The node uses the best one it has: FLEX if it's on and has caught frames over the last hour or more, else
the mesh median, else the radio crystal alone. The offset from level 2 or 3 changes slowly (a 1 hour time
constant), so one bad estimate can't jump the clock. It's saved to flash every few hours, so a reboot
starts with it.

## FLEX and the mesh

The radio can listen to one thing at a time, so a FLEX listen is time the mesh isn't heard. It's kept small:

- Until the first frame is caught: a listen of up to a minute, ending at the first frame. A channel's
  traffic repeats every minute and on a quiet channel most of it sits in a few frames of the 32, so shorter
  listens missed often. The sync word includes the frame's speed code, so a listen hears one of FLEX's five
  kinds of frame; one that hears nothing tries the next kind. After all five, the wait is 10 minutes,
  doubling after each round that hears nothing, up to 160 minutes, so a channel that has gone quiet costs
  little.
- A repeater doesn't move, so a channel that has never given a frame and gives none in a day of tries
  has nothing on it: FLEX switches itself off. The channel is kept, `get clk.flex` says what happened, and
  `set clk.flex <MHz>` starts the tries again. A channel that has worked here before is not switched off;
  after a quiet day it is tried once a day.
- A kind that has caught frames is kept and saved, so a lost lock or a reboot doesn't go back through the
  other four. On 2 Dec a board pointed at a channel of another kind (929.6125 MHz, code DEA0) tried B068,
  870C, 7B18, then caught a frame on DEA0, and after a reboot started on DEA0 and caught on its first listen.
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

What it adds up to:

| When | Listening | Share of the time |
|---|---|---|
| Finding the channel's kind of frame | up to 60 s of every 75, one kind after another | up to 80% for the first 6 minutes, then one listen every 10 to 160 minutes |
| Locked | about 4 s every 20 minutes | 0.3% |
| Locked, time setting on, the clock not set yet | plus 0.9 s every 4 minutes | 0.7% together |
| Locked, time setting on, the clock set | plus 0.9 s every 64 minutes | 0.35% together |
| Nothing ever heard for a day | none: switched off | 0 |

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
| `get clk.flex.rx` | bench: the last clock listen as the chip counted it (preambles, syncs, sync failures), listens that saw a signal and no sync, the chip's error flags |
| `set clk.flex.listen <s>` | bench: one FLEX listen now |
| `get clk.sweep <MHz> <n> [dwell us] [step kHz]` | bench: signal strength on n channels (see [Finding the channel](#finding-the-channel)) |
| `set clk.time on\|off` | move the clock to the time FLEX frames carry (default off; see below) |
| `set clk.time.net <s>` | the paging network's clock minus UTC, in seconds (default 18: GPS time) |
| `get clk.time` | what is known of the clock, the last frame's number, the clock against it, what was moved |
| `get clk.time.words` | listens for time words, frames read, the last words and the clock against them |
| `get clk.time.dbg` | bench: the frame-0 listens' timing and what the chip saw in them |
| `set clk.time.all on\|off` | bench: listen at every cycle's frame 0 even with the clock set (not saved) |
| `get clk.cal.t` | for checking: clock tick count, ms since boot, the trim's total in µs, the clock (unix) |

Example:

```
> flex: -15.509 ppm, mesh | radio -15.513 (20/0) | off +0.004 | mesh +0.066 (10) | flex -
```

The clock's error (the trim is its negative) and the level in use; the clock vs the radio crystal (good pairs
in the window / breaks); the slow offset applied; the mesh median and how many radios; FLEX's estimate
(`-`: none yet).

## Limits

- With `set clk.time on` FLEX also sets the time. After a power cut that needs a carrier that sends the
  date and time (see below).
- Level 1 needs a temperature-compensated radio crystal. The NiceRF LR2021 modules measured have one.
- Boards with an RTC chip tell the time from that chip, which isn't trimmed.
- The mesh median is only as good as the mesh's middle radio. On the first night it was 0.13 to 0.16 ppm
  fast.
- FLEX is a US paging system. The channel has to be set by hand for now.
- FLEX's estimate comes from the last 16 frames caught, and they have to span an hour. With `set
  clk.flex.every` under about 4 minutes they don't, and the node falls back to the mesh median.
- A strong transmitter close by costs frames (see [A transmitter nearby](#a-transmitter-nearby)).
- Time words are read from frame 0 of a cycle only. A carrier that sends them only in other frames sets
  nothing.

## The time from FLEX (`set clk.time on`)

The correction above uses only when frames arrive. The frames also say what time it is, and with `set
clk.time on` the clock is set from them. FLEX is trusted for this: it may move the clock any distance,
forward or back. (It isn't authenticated, and neither is GPS. Faking it takes a transmitter on a licensed
paging channel within range of the node.) Mesh adverts are not used: anyone can send those.

### What a frame says

- **Its number, in every frame.** The 4 bytes after the sync word's repeat (bytes 4-7 of the listen's
  payload) are the frame info word: cycle 0-14 and frame 0-127, with a BCH(31,21) code and a checksum. A
  frame starts cycle x 240 s + frame x 1.875 s into the hour. Of 4240 frames caught on the first night 4211
  passed both checks, and all 4186 that could be timed started at that moment of GPS time with 15 us of
  spread. This gives the time within the hour and nothing of the hour.
- **The date and time, in some frames.** Block 0 of frame 0 of a cycle can carry extra block information
  words: date (type 001), time (010) and a system word with the time zone and a daylight saving bit (101).
  The tables are in Motorola's MC68175 FLEX decoder datasheet, appendix A. The time is local and is the
  moment that frame started; the year counts from 1994 modulo 32 (0 is 2026). A carrier that sends time
  has to send it in frame 0 of cycle 0, so once an hour at least. The one measured didn't keep to that. It
  keys up only when it has pages to send, so frame 0 was on the air in about one cycle in six, in no fixed
  cycle. The words came in runs with hours between: over two days 15:47 to 17:23 and 20:11 to 20:35, then
  07:11 to 08:11 and from 11:35 through the afternoon. They were never seen in any frame but frame 0.

### What is known of the clock

| `get clk.time` says | Meaning | A frame number moves it |
|---|---|---|
| `not set` | started from nothing, or from the time last saved to flash (a floor: behind by nobody knows what) | no (`refused`) |
| `kept` | carried through a reset in RAM: behind by the reset, and by less than an hour unless it was down longer | forward, to the first moment that fits |
| `set` | set by the console, GPS, a companion, or FLEX | to the nearest moment that fits, either way, up to 25 minutes |

- The clock is written to RAM that a reset leaves alone every 10 s, and to flash every 6 hours (see
  [Flash writes](#flash-writes)).
  So a reboot, crash or watchdog reset comes back within seconds and the next frame finishes the job. A
  firmware update or a power cut comes back to the flash time, up to 6 hours old: the clock won't read
  earlier than it has, but only time words (or someone setting it) can make it right.
- `set (hour?)`: set from a kept clock and a frame number. Right unless the node was down over an hour.
- A move forward of up to 5 minutes, or back of up to 5 s, is made on one frame. Anything bigger waits for
  a second frame whose number agrees with the frames counted between them (`waiting`); the listen stays
  open for it and the next window comes 20 s later.
- Back by up to 5 s the clock stands still for that long, so it never reads earlier than it has. Back by
  more it steps: MeshCore nodes that heard this node's adverts from the wrong time ignore its adverts until
  its clock passes them again.
- Under 3 ms out, nothing is done.

### Time words

Once frames are numbered, a 0.9 s listen is aimed at frame 0 of a cycle. It opens 0.4 s before the frame's
sync word and reads 48 bytes after it: the info word, the second sync, and block 0 as 8 interleaved BCH
words (up to 2 bits corrected in each).

How often depends on whether the clock needs it:

- **The clock needs the time** (`not set`, `kept`, or `set (hour?)`): every cycle's frame 0, every 4
  minutes. The listen has one moment to start, so it doesn't wait out the pause the radio keeps after
  hearing a packet that others will repeat; it still waits for a packet coming in or going out. Until a
  frame has given its number there is nothing to aim at, so the ordinary windows come every 2 minutes.
- **The clock is set**: one listen every 64 minutes. That is 16 cycles, so each falls one cycle later in
  the hour than the last and all 15 get their turn. It waits its turn like any other listen; one that
  never got the radio tries the next cycle.

- This works where the data runs at 1600 symbols a second (codes B068 and 870C). B068 is 4-level FSK, which
  the LR2021 can't receive as such, but one of the two bits in each symbol (phase A) is just which side
  of the centre the frequency is on, and block information words are repeated in every phase. At -93 to
  -97 dBm 964 of 968 words were usable.
- The words must fit their frame: minute 4 x cycle (plus the zone's odd half or three-quarter hour), no
  seconds.
- A clock that isn't set takes one frame's words if none needed 2 bits corrected. A clock that is set, or
  words that needed 2 bits, wait for a second frame whose words agree (`waiting`).
- The zone is kept from the last system word, for frames that carry the date and time without it.

### Measured (2 and 3 Dec, against GPS pulses)

- Time words set a board's clock three times, each to within 1 ms: from never set (2 Dec 17:11), from the
  flash time after a firmware update (17:23), and from the flash time 4.8 hours behind (3 Dec 07:47).
- How long that takes is up to the carrier. The third waited 8.7 hours from the update: for the first 8
  no time words were on the air.
- With the clock set, eight more frames' words on 3 Dec each found it within about 1 ms.
- The listens every 4 minutes stopped at the set (130 of them by then) and the 64-minute ones took over.

- Set 4971 ms slow: within 1 ms after one frame. Set 3215 ms fast: held, within 1 ms.
- Never set (27 minutes out): left alone.
- Rebooted with nobody setting the clock: came back 6.5 s behind as `kept`, within 0.3 ms after one frame,
  2.5 minutes after start.
- After a firmware update: came back at the flash time, 11 minutes behind, `not set`.
- Frame numbers read the same on 929.6125 MHz, whose data runs at 3200 symbols a second (11 of 12 clean).
- Time words by the radio (bench capture, 1 Dec): the frame at 21:35:42 read month 12, day 1, year 0,
  21:36:00, GMT-7, standard time: right, on the tower's clock.

```
> on, net +18 s, set: cycle 5 frame 14 34s ago, clock -6496.4 ms | moved 1 (+6496 ms), 0 refused, 0 odd, 0 unread, 0 waiting
> 12/5/1 read (0 part, 0 bad, 0 wait), set 1 | 1796186142 310s ago, clock -2.1 ms | c9 12-01-00 21:36+0 z25s+0 fix 0
```

The second line (`get clk.time.words`): listens, frame 0s caught, frames whose words were all read and fit;
frames with a word missing or unreadable (`part`), words that didn't fit their frame (`bad`), waiting for a
second frame; clocks set. Then the last words as UTC and the clock against them, and the last frame with
any word as read: cycle, month-day-year, hour:minute, zone code (`s` standard, `d` daylight), bits corrected.

### The 18 seconds

GPS time has no leap seconds, and this carrier's hour runs 18 s ahead of UTC. The decoder datasheet doesn't
say what a network's clock is set to, so another carrier may differ: `set clk.time.net` is the network's
clock minus UTC.

### Not done

- Time words in frames other than frame 0. The standard only requires frame 0 of cycle 0; a carrier may
  add others, and this one didn't.
- Time words on channels whose data runs at 3200 symbols a second need a different listen.
- Saving to the XIAO's flash chip hasn't been run on a XIAO repeater.
- A power cut hasn't been tried on a board (a firmware update, which also comes back to the flash time, has).
- Switching off after a day with no frame hasn't been run for a day on a board.
- A carrier that sends no time words leaves a node that lost power with the hour unknown.
- Bench: `set flex <MHz> <sync hex> <min> big` listens with 48 bytes, `get flex.big <n>` reads frame n.

## Flash writes

The clock saves two small files. Flash wears a little with every erase, so here is what that costs.

| File | Holds | Written |
|---|---|---|
| `/clktime` | the time (8 bytes) | every 6 hours while the clock is set: 4 a day |
| `/clkcal` | the settings and the slow offset | on a `set clk...` command, and when the offset has moved more than 0.02 ppm, at most every 6 hours: 0 to 4 a day |

Where they go:

- **AB Labs XIAO nRF52 LR2021 repeater:** the XIAO's flash chip (2 MB, outside the nRF52). Files saved to
  the nRF52's own flash by an earlier build are read from there and moved the first time they are written.
- **AB Labs WisBlock NiceRF LR2021 repeater:** the nRF52's own flash. That board has no other flash: the
  pins a flash chip would use are the radio's.

What a save costs, from the filesystem's code (not counted on a board):

- The filesystem (LittleFS version 1) puts a file's data in a fresh block each time, moving around the
  disk, but a directory's two blocks stay where they are. Each save removes the file, creates it and writes
  it: three directory updates and one data block.
- On the nRF52's own flash the filesystem's blocks are 128 bytes and the chip erases 4 KB pages. The
  layer between them erases and reprograms a whole page each time the filesystem syncs. So a save erases
  the page holding the directory about 3 times and one other page once.
- On the XIAO's chip a block is a 4 KB sector, and the two directory sectors take turns: about 1.5 erases
  each for a save.

| | Erases a day on the busiest page | Rated erase cycles | Years to the rating |
|---|---|---|---|
| nRF52's own flash, time saves only | 4 x 3 = 12 | 10,000 | 2.3 |
| nRF52's own flash, time and offset saves both at their most | 8 x 3 = 24 | 10,000 | 1.1 |
| XIAO's flash chip, time saves only | 4 x 1.5 = 6 | 100,000 | 45 |
| XIAO's flash chip, both at their most | 8 x 1.5 = 12 | 100,000 | 23 |

The ratings are the makers' guaranteed minimums over the whole temperature range; parts usually go well
past them. For scale, a companion radio rewrites its whole contact list (up to 53 KB) after every advert it
hears from a contact, and a well-placed radio on a busy mesh hears about 36 different adverts an hour
(865 a day, counted over 4.5 days). Neither flash keeps a wear count or a list of bad blocks, so there is
nothing to read back: the numbers above are all there is to go on.

## A transmitter nearby

A FLEX frame arrives at about -96 dBm here, and a strong transmitter close by can cover it. The test node's
antenna shares an attic with a 1 W repeater's, the two facing each other. One night with that repeater
running and the next day with it nearly silent:

| | Repeater running (11 h) | Nearly silent (8 h) |
|---|---|---|
| Windows that caught a frame | 21 of 31 (68%) | 89 of 97 (92%) |
| Frame-0 listens that saw a preamble and then got the sync word | 4 of 12 | 21 of 33 |
| Frames whose time words were read | 1 | 8 |

It is one night against one day, and the channel's traffic differs between them too, so the sizes are
rough. The rate correction held through both (frames an hour apart are enough); setting the time was what
suffered, because that needs one particular frame. `get clk.flex.rx` counts the listens that saw a signal
and no sync.

## Finding the channel

Not built: the channel is set by hand. What has been tried is the first step, a sweep (`get clk.sweep`).
The radio steps through channels measuring signal strength for a set time on each (the chip's channel
activity detection, `SetCca`): 120 channels at 25 kHz in 0.41 s with 2 ms on each. From 929 to 932 MHz it
found five carriers here (929.6125, 929.6625, 929.9375, 931.0375, 931.9375). A paging carrier that is
sending nothing isn't there to find, so a search would have to repeat the sweep over some minutes and then
try a lock-on listen on what it found.

Two things the datasheet doesn't say: the readings are all zero unless the front end has been calibrated
for the band first, and each channel's measurement has to be waited out (its timeout interrupt) before the
next command. The sweep also shifts the count the clock correction runs on (about 2 ppm after 60 sweeps),
so the correction should start its fit again after one. Don't run it on a node whose clock is being
measured.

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
