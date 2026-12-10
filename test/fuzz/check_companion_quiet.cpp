// Quiet channels, end to end in the real companion firmware (examples/companion_radio) on a PC: two
// companions, a sender and a receiver, joined through the radio mock. The receiver makes a channel
// quiet with '/quiet'; the test checks what reaches its app before it sends there, for 5 minutes after,
// and once the time is up; that another channel is untouched; and that the mode is saved, and follows
// the channel's key and not its slot. Not a fuzzer: built by build.sh and run by run.sh.
//
//   .pio/fuzz/check_companion_quiet      # prints each check, exits 1 if any fails

#include "companion_pair.h"

static std::vector<uint8_t> setChannel(uint8_t idx, const char* name, uint8_t key_byte) {
  std::vector<uint8_t> f = { 32, idx };
  char n[32] = { 0 };
  strncpy(n, name, 31);
  f.insert(f.end(), n, n + 32);
  for (int i = 0; i < 16; i++) f.push_back((uint8_t) (key_byte + i));
  return f;
}
static std::vector<uint8_t> msgOn(uint8_t idx, const std::string& text) {
  std::vector<uint8_t> f = channelMsg(text);
  f[2] = idx;
  return f;
}
// a '/' command typed in a channel on a node, and the radio's reply there
static std::string slash(Node& n, uint8_t idx, const std::string& text) {
  n.sync();
  n.frame(msgOn(idx, text));
  n.run(80);   // checkConsole runs it after a short wait
  std::string all;
  for (auto& s : n.sync()) all += s + "\n";
  return all;
}

int main() {
  rtc_clock.setCurrentTime(1700000000);
  g_mock_millis = 1000;
  Node a(11), b(22);   // a: the others on the channel, "Bob"; b: the owner, whose app is checked
  try {
    a.start();
    b.start();
    a.cli("set name Bob");
    b.cli("set name Rx");
    for (Node* n : { &a, &b }) {
      n->frame(setChannel(1, "#bots", 0x40));
      n->frame(setChannel(2, "#chat", 0x80));
    }

    a.frame(msgOn(1, "one"));
    air(a, b);
    check(has(b.sync(), "c:Bob: one"), "before /quiet, a message on #bots reaches the app");

    std::string r = slash(b, 1, "/quiet");
    check(has({ r }, "#bots: not quiet"), "/quiet says the channel isn't quiet", r);
    radio_driver.sent.clear();
    r = slash(b, 1, "/quiet on");
    check(has({ r }, "OK - #bots is quiet until you send here"), "/quiet on", r);
    check(radio_driver.sent.empty(), "and sends nothing");

    a.frame(msgOn(1, "two"));
    air(a, b);
    a.frame(msgOn(1, "three"));
    air(a, b);
    check(b.sync().empty(), "messages on the quiet channel don't reach the app");
    check(!b.pushed(0x83), "and there's no 'message waiting' push");
    a.frame(msgOn(2, "chat one"));
    air(a, b);
    check(has(b.sync(), "c:Bob: chat one"), "another channel is untouched");
    r = slash(b, 1, "/quiet");
    check(has({ r }, "#bots: quiet. 2 ignored"), "/quiet counts what was ignored", r);

    // the owner sends: the channel opens for 5 minutes
    b.frame(msgOn(1, "ping"));
    air(b, a);
    check(has(a.sync(), "c:Rx: ping"), "the owner's own message goes out");
    a.frame(msgOn(1, "pong"));
    air(a, b);
    check(has(b.sync(), "c:Bob: pong"), "after the owner sends, replies reach the app");
    r = slash(b, 1, "/quiet");
    check(has({ r }, "quiet, open 4 min") && has({ r }, "2 ignored"), "/quiet says how long it stays open", r);

    g_mock_millis += 4 * 60 * 1000;
    a.frame(msgOn(1, "late pong"));
    air(a, b);
    check(has(b.sync(), "c:Bob: late pong"), "still open 4 minutes later");
    g_mock_millis += 60 * 1000;   // a message heard didn't start the 5 minutes again
    a.frame(msgOn(1, "too late"));
    air(a, b);
    check(b.sync().empty(), "closed again after 5 minutes");

    // by hand
    r = slash(b, 1, "/quiet open");
    check(has({ r }, "OK - #bots is open 5 min"), "/quiet open", r);
    a.frame(msgOn(1, "by hand"));
    air(a, b);
    check(has(b.sync(), "c:Bob: by hand"), "and it is open");
    r = slash(b, 1, "/quiet now");
    check(has({ r }, "OK - #bots is quiet again"), "/quiet now", r);
    a.frame(msgOn(1, "shut"));
    air(a, b);
    check(b.sync().empty(), "and it is closed early");
    r = slash(b, 2, "/quiet now");
    check(has({ r }, "Error: #chat isn't quiet"), "/quiet now on a normal channel is an error", r);
    r = slash(b, 1, "/quiet sideways");
    check(has({ r }, "Error: use /quiet"), "a wrong word is an error", r);
    r = slash(b, 1, "/help");
    check(has({ r }, "/quiet on|off"), "/help lists it", r);

    // saved in the settings: quiet after a restart, the window and the count gone
    b.frame(msgOn(1, "open before the restart"));
    air(b, a);
    b.run(4);
    Node b2(22);
    b2.fs = b.fs;   // the same flash
    b2.start();
    a.sync();
    a.frame(msgOn(1, "after restart"));
    air(a, b2);
    check(b2.sync().empty(), "the channel is still quiet after a restart, and closed");
    r = slash(b2, 1, "/quiet");
    check(has({ r }, "#bots: quiet. 1 ignored"), "its count starts again", r);

    // the mode belongs to the channel's key: a new channel in its slot isn't quiet, and the old one
    // put in another slot still is
    for (Node* n : { &a, &b2 }) {
      n->frame(setChannel(1, "#new", 0xC0));
      n->frame(setChannel(3, "#bots", 0x40));
    }
    a.frame(msgOn(1, "in the old slot"));
    air(a, b2);
    check(has(b2.sync(), "c:Bob: in the old slot"), "a different channel put in the slot isn't quiet");
    a.frame(msgOn(3, "moved"));
    air(a, b2);
    check(b2.sync().empty(), "the quiet channel is still quiet in another slot");

    r = slash(b2, 3, "/quiet off");
    check(has({ r }, "OK - #bots is normal again. 2 were ignored"), "/quiet off", r);
    a.frame(msgOn(3, "normal again"));
    air(a, b2);
    check(has(b2.sync(), "c:Bob: normal again"), "and messages reach the app again");

    // the table holds 8; places held by channels that are gone are reused
    for (int k = 0; k < 8; k++) {
      b2.frame(setChannel(4, "#tmp", (uint8_t) (k + 1)));
      r = slash(b2, 4, "/quiet on");
      check(has({ r }, "OK - #tmp is quiet"), "a quiet channel replaced by another, 8 times", r);
    }
    r = slash(b2, 2, "/quiet on");
    check(has({ r }, "OK - #chat is quiet"), "the 9th still fits: the 7 that are gone were dropped", r);
    b2.run(4);
    Node b3(22);
    b3.fs = b2.fs;
    b3.start();
    r = slash(b3, 2, "/quiet");
    check(has({ r }, "#chat: quiet."), "and that is what was saved", r);
    r = slash(b3, 3, "/quiet");
    check(has({ r }, "#bots: not quiet"), "/quiet off was saved too", r);
  } catch (const HarnessStop& s) {
    printf("FAIL  stopped: %s\n", s.why);
    g_fail++;
  }
  printf(g_fail ? "%d check(s) failed\n" : "all checks passed\n", g_fail);
  return g_fail ? 1 : 0;
}
