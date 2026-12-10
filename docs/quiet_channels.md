# Quiet channels

For a channel you only care about while you're using it, like `#bots` or `#test`. A quiet channel
ignores what others send there. When you send a message on it, it opens for 5 minutes so you see the
replies, then goes quiet again. Companion radios only.

## Commands

Typed in the channel itself. They run on your radio; nothing is sent.

```
/quiet on      make this channel quiet
/quiet off     back to normal
/quiet         is it quiet, how long it stays open, how many messages were ignored
/quiet open    open it for 5 minutes without sending anything
/quiet now     close it early
```

## How it behaves

- **Ignored messages are dropped, not kept hidden.** The app and the screen never get them, and turning
  quiet off brings nothing back.
- **Every message you send there starts the 5 minutes again.** Messages you receive don't, or a busy
  channel would never close. A `/` command isn't a send.
- **Replies from your own radio still show** (the ones with the gear), so `/quiet` answers in a quiet
  channel.
- **The count** in `/quiet` is of messages ignored since the radio started. It isn't saved.
- **A restart closes an open channel.** Which channels are quiet is saved in the settings.
- **The mode belongs to the channel, not its slot.** It's kept under a hash of the channel's key: move
  the channel to another slot and it's still quiet; put a different channel in its slot and that one
  isn't.
- **Up to 8 channels** can be quiet. Places held by channels you've since removed are reused.
- **Blocking is separate.** A message ignored here isn't checked against the blocking rules and its
  sender isn't added to the names `/block` offers.
- **Mentions aren't an exception:** a message that names you is ignored like the rest.
- **A clone copy** carries the quiet channels with the rest of the settings.

Only channel text messages are affected. Direct messages, adverts and the receive-only channels
(Weather, Aircraft, Meshtastic and the others) are not.

## Where it is

- `src/helpers/QuietChannels.h`: the table, the window and the count. Tests: `test/test_quiet`.
- `examples/companion_radio/MyMeshQuiet.cpp`: the two hooks (a message heard, a message sent) and the
  command.
- Settings: section `quiet`, keys `c0` to `c7`, written only for the places in use, so a radio with no
  quiet channel saves the same file as before. Tests: `test/test_companion_node_prefs`.
- End to end on a PC with two companions: `test/fuzz/check_companion_quiet.cpp` (run by
  `test/fuzz/run.sh`).

Cost on an nRF52 companion: 2.3 KB of flash and 112 bytes of RAM.
