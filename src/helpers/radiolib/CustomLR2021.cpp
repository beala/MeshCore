#ifdef USE_LR2021

#include "CustomLR2021.h"
#include "lr20xx_pram_lr2021.h"
#include "lr2021_scan_blob.h"
#include "LinkGfsk.h"
#include <Dispatcher.h>

// PRAM write window, from Semtech's LR20xx driver (LR20XX_PRAM_BASE_ADDRESS).
// RadioLib has the same value in LR2021_registers.h, which LR2021.h doesn't include.
#define PRAM_BASE_ADDR    0x801000
// WriteRegMem32 takes at most 32 words per call, as in Semtech's lr20xx_patch_load_pram()
#define PRAM_BLOCK_WORDS  32

// Uploads Semtech's patch image to PRAM and activates it, following
// lr20xx_pram_load_pram_lr2021() from Semtech's LR20xx driver, then checks
// that the chip reports it as loaded.
int16_t CustomLR2021::loadPram() {
  for (uint32_t i = 0; i < pram_lr2021_size; i += PRAM_BLOCK_WORDS) {
    size_t len = pram_lr2021_size - i;
    if (len > PRAM_BLOCK_WORDS) len = PRAM_BLOCK_WORDS;
    int16_t state = writeRegMem32(PRAM_BASE_ADDR + i * 4, &pram_lr2021[i], len);
    if (state != RADIOLIB_ERR_NONE) return state;
  }

  int16_t state = activatePram();
  if (state != RADIOLIB_ERR_NONE) return state;

  bool loaded = false;
  state = checkPramLoaded(&loaded);
  if (state != RADIOLIB_ERR_NONE) return state;
  if (!loaded) return RADIOLIB_ERR_UNKNOWN;

  return getPramVersion(&_pram_version);
}

// ---- On-chip scanner (tools/lr2021_scan/scan.c) ----

#define SCAN_TABLE_ADDR  0x807800   // channel table in the chip's RAM, 3 words per channel
#define SCAN_ENTRY       1          // ActivatePram entry of the scanner
#define SCAN_HELLO       2          // entry that answers "MCS1"
#define SCAN_CAD_SYMBOLS 2
#define SCAN_WAIT_SYMS   8          // after a CAD detection, how long to wait for a preamble
#define SCAN_CAD_FLAGS   0x18       // preamble-only detection, fast CAD (docs/pram-scanner.md in lr2021-re-public)

// CAD detect peaks for a 2-symbol CAD, SF5..SF12 (Semtech datasheet table, as used by the scanner bench)
static const uint8_t SCAN_PEAK_2SYM[8] = { 56, 56, 56, 58, 58, 60, 64, 68 };

int16_t CustomLR2021::loadScanBlob() {
  for (uint32_t i = 0; i < lr2021_scan_blob_words; i += PRAM_BLOCK_WORDS) {
    size_t len = lr2021_scan_blob_words - i;
    if (len > PRAM_BLOCK_WORDS) len = PRAM_BLOCK_WORDS;
    int16_t state = writeRegMem32(PRAM_BASE_ADDR + i * 4, &lr2021_scan_blob[i], len);
    if (state != RADIOLIB_ERR_NONE) return state;
  }
  int16_t state = activatePram();
  if (state != RADIOLIB_ERR_NONE) return state;

  uint8_t req[1] = { SCAN_HELLO };
  uint8_t rsp[4] = { 0 };
  state = SPIcommand(RADIOLIB_LR2021_CMD_ACTIVATE_PRAM, false, rsp, sizeof(rsp), req, sizeof(req));
  if (state != RADIOLIB_ERR_NONE) return state;
  if (memcmp(rsp, "MCS1", 4) != 0) return RADIOLIB_ERR_UNKNOWN;
  _pram_version = 0;
  return RADIOLIB_ERR_NONE;
}

bool CustomLR2021::bwCode(float bw, uint8_t* code) {
  static const struct { float khz; uint8_t code; } table[] = {
    { 31.25f, RADIOLIB_LR2021_LORA_BW_31 }, { 41.67f, RADIOLIB_LR2021_LORA_BW_41 },
    { 62.5f, RADIOLIB_LR2021_LORA_BW_62 }, { 83.34f, RADIOLIB_LR2021_LORA_BW_83 },
    { 101.56f, RADIOLIB_LR2021_LORA_BW_101 }, { 125.0f, RADIOLIB_LR2021_LORA_BW_125 },
    { 203.13f, RADIOLIB_LR2021_LORA_BW_203 }, { 250.0f, RADIOLIB_LR2021_LORA_BW_250 },
    { 500.0f, RADIOLIB_LR2021_LORA_BW_500 },
  };
  for (auto& t : table) {
    if (fabsf(bw - t.khz) < 0.1f) { *code = t.code; return true; }
  }
  return false;
}

static void scanTableEntry(uint32_t* w, float freqMHz, uint8_t sf, uint8_t bw_code, uint8_t cr_code, bool ldro,
                           uint16_t preamble, uint8_t sync) {
  w[0] = (uint32_t)(freqMHz * 1000000.0f + 0.5f);
  uint8_t mod0 = (uint8_t)((sf << 4) | (bw_code & 0x0F));
  uint8_t mod1 = (uint8_t)((cr_code << 4) | (ldro ? 1 : 0));
  uint8_t peak = SCAN_PEAK_2SYM[(sf >= 5 && sf <= 12) ? sf - 5 : 2];
  uint8_t pre = preamble > 255 ? 255 : (uint8_t)preamble;
  w[1] = mod0 | (mod1 << 8) | ((uint32_t)peak << 16) | ((uint32_t)pre << 24);
  // raw sync symbols: each nibble doubled, as SetLoraSyncword does (0x12 -> 2, 4)
  uint8_t s1 = (uint8_t)((sync >> 4) * 2), s2 = (uint8_t)((sync & 0x0F) * 2);
  w[2] = s1 | (s2 << 8);
}

int16_t CustomLR2021::scanCmd(const uint8_t* req, size_t req_len, ScanStatus* st) {
  uint8_t rsp[40] = { 0 };
  int16_t state = SPIcommand(RADIOLIB_LR2021_CMD_ACTIVATE_PRAM, false, rsp, sizeof(rsp), req, req_len);
  if (state != RADIOLIB_ERR_NONE || !st) return state;
  uint32_t v[10];
  for (int i = 0; i < 10; i++) {
    v[i] = rsp[4 * i] | (rsp[4 * i + 1] << 8) | (rsp[4 * i + 2] << 16) | ((uint32_t)rsp[4 * i + 3] << 24);
  }
  st->state = v[0] & 0xFF;
  st->last_hit = (v[0] >> 8) & 0xFF;
  st->channel = (v[0] >> 16) & 0xFF;
  st->hooked = (v[0] >> 24) != 0;
  st->cads = v[1]; st->falses = v[2]; st->lost = v[3]; st->packets = v[4]; st->rounds = v[5];
  st->events = v[6]; st->packets_main = v[7]; st->packets_other = v[8]; st->irq = v[9];
  return state;
}

int16_t CustomLR2021::scanStart() {
  if (_scan_running) scanStop();
  int16_t state = LR2021::standby();
  if (state != RADIOLIB_ERR_NONE) return state;
  this->mod->setRfSwitchState(Module::MODE_RX);

  // channel 0 is MeshCore, from RadioLib's cached settings; then the extra channels
  uint32_t words[3 * (1 + SCAN_MAX_EXTRA)];
  scanTableEntry(&words[0], freqMHz, spreadingFactor, bandwidth, codingRate, ldrOptimize, preambleLengthLoRa, _sync_word);
  for (uint8_t i = 0; i < _scan_extra_n; i++) {
    const ScanChannel& c = _scan_extra[i];
    uint8_t code = RADIOLIB_LR2021_LORA_BW_125;
    bwCode(c.bwKHz, &code);
    bool ldro = (float)(1UL << c.sf) / c.bwKHz >= 16.0f;
    scanTableEntry(&words[3 * (i + 1)], c.freqMHz, c.sf, code, c.cr - 4, ldro, c.preamble, c.sync);
  }
  uint8_t n = 1 + _scan_extra_n;
  state = writeRegMem32(SCAN_TABLE_ADDR, words, 3 * n);
  if (state != RADIOLIB_ERR_NONE) return state;

  // the synthesizer keeps running between hops; a detected preamble stops the RX timeout
  state = setRxTxFallbackMode(RADIOLIB_LR2021_FALLBACK_MODE_FS);
  if (state != RADIOLIB_ERR_NONE) return state;
  uint8_t on = 1;
  state = SPIcommand(RADIOLIB_LR2021_CMD_STOP_TIMEOUT_ON_PREAMBLE, true, &on, 1);
  if (state != RADIOLIB_ERR_NONE) return state;
  state = setDioIrqConfig(irqDioNum, RADIOLIB_LR2021_IRQ_RX_DONE | RADIOLIB_LR2021_IRQ_CRC_ERROR);
  if (state != RADIOLIB_ERR_NONE) return state;
  state = clearIrqState(RADIOLIB_LR2021_IRQ_ALL);
  if (state != RADIOLIB_ERR_NONE) return state;

  uint8_t req[] = { SCAN_ENTRY, 1, n, SCAN_CAD_SYMBOLS, SCAN_WAIT_SYMS, SCAN_CAD_FLAGS };
  ScanStatus st;
  state = scanCmd(req, sizeof(req), &st);
  if (state == RADIOLIB_ERR_NONE) _scan_running = true;
  return state;
}

int16_t CustomLR2021::scanResume(uint8_t* hit) {
  uint8_t req[] = { SCAN_ENTRY, 3 };
  ScanStatus st;
  int16_t state = scanCmd(req, sizeof(req), &st);
  if (hit) *hit = st.last_hit;
  return state;
}

void CustomLR2021::addScanTotals(const ScanStatus& st) {
  _scan_totals.cads += st.cads; _scan_totals.falses += st.falses; _scan_totals.lost += st.lost;
  _scan_totals.packets += st.packets; _scan_totals.rounds += st.rounds; _scan_totals.events += st.events;
  _scan_totals.packets_main += st.packets_main; _scan_totals.packets_other += st.packets_other;
}

int16_t CustomLR2021::scanStop() {
  uint8_t req[] = { SCAN_ENTRY, 0 };
  ScanStatus st;
  int16_t state = scanCmd(req, sizeof(req), &st);
  if (state == RADIOLIB_ERR_NONE) addScanTotals(st);
  _scan_running = false;
  setRxTxFallbackMode(RADIOLIB_LR2021_FALLBACK_MODE_STBY_RC);   // RadioLib's setting
  uint8_t off = 0;
  SPIcommand(RADIOLIB_LR2021_CMD_STOP_TIMEOUT_ON_PREAMBLE, true, &off, 1);
  return state;
}

int16_t CustomLR2021::scanGetStatus(ScanStatus* st) {
  int16_t state = RADIOLIB_ERR_NONE;
  ScanStatus now = {};
  if (_scan_running) {
    uint8_t req[] = { SCAN_ENTRY, 2 };
    state = scanCmd(req, sizeof(req), &now);
    if (state != RADIOLIB_ERR_NONE) return state;
  }
  *st = now;
  st->cads += _scan_totals.cads; st->falses += _scan_totals.falses; st->lost += _scan_totals.lost;
  st->packets += _scan_totals.packets; st->rounds += _scan_totals.rounds; st->events += _scan_totals.events;
  st->packets_main += _scan_totals.packets_main; st->packets_other += _scan_totals.packets_other;
  return state;
}

// ---- LoRa receive FIFO ----

// The FIFO can't be trusted (see readData): empty it and start counting again. Whatever was in it is
// lost, and so is a packet arriving right now (its first bytes go; its read then comes up short and
// lands here again).
void CustomLR2021::rxResync() {
  _rx_resyncs++;
#ifdef RXFIFO_WHY
  if (_why_cur.why == 0) _why_cur.why = 11;
  if (_why_cur.at == 0) { _why_cur.at = this->mod->hal->millis(); _why_cur.irq = getIrqStatus(); }
  this->SPIcommand(RADIOLIB_LR2021_CMD_GET_LORA_PACKET_STATUS, false, _why_cur.st, 6);
  _why_cur.prev_len = _why_prev_len;
  _why_cur.prev_ms = _why_cur.at - _why_prev_at;
  memcpy(_why_cur.prev_st, _why_prev_st, 6);
  _why_count[_why_cur.why < 14 ? _why_cur.why : 0]++;
  _why_log[_why_n % RX_WHY_LOG] = _why_cur;
  _why_n++;
  _why_cur = {};
#endif
  clearRxFifo();
  clearFifoIrqFlags(0x3F, 0);
  clearIrqState(RADIOLIB_LR2021_IRQ_ALL);
  uint16_t fs;
  _rx_valid = getLoRaRxStats(&_rx_seen, &_crc_seen, &_hdr_seen, &fs) == RADIOLIB_ERR_NONE;
  _rx_front = 0;
  _rx_ahead = 0;
}

// One picture of the receive FIFO: the chip's packet counts, the FIFO's level and flags, and the last
// finished packet's length. They are separate commands, and a packet that finished between them gave
// a count saying "one finished" beside the NEXT packet's length: the read then took the wrong number
// of bytes from the front and left the rest there, and every later packet was read from the wrong
// place and passed on as good, for as long as the FIFO neither ran short nor overflowed (bench, 13
// Dec 2026: 400 pairs with the second finishing at the read of the first, 317 of 420 'good' packets
// were such bytes). So the count is taken again at the end, and all of it read again if it moved.
int16_t CustomLR2021::rxSnapshot(uint16_t* rx, uint16_t* crc, uint16_t* hdr, uint16_t* level, uint8_t* rf, size_t* plen) {
  for (int tries = 0; tries < 3; tries++) {
    uint16_t fs = 0, rx2 = 0, crc2 = 0, hdr2 = 0;
    uint8_t tf = 0;
    int16_t st = getLoRaRxStats(rx, crc, hdr, &fs);
    if (st == RADIOLIB_ERR_NONE) st = getRxFifoLevel(level);
    if (st == RADIOLIB_ERR_NONE) st = getFifoIrqFlags(rf, &tf);
    if (st != RADIOLIB_ERR_NONE) return st;
    *plen = LR2021::getPacketLength();
    st = getLoRaRxStats(&rx2, &crc2, &hdr2, &fs);
    if (st != RADIOLIB_ERR_NONE) return st;
    if (rx2 == *rx && hdr2 == *hdr) return RADIOLIB_ERR_NONE;
    _rx_retakes++;
  }
  return RADIOLIB_ERR_UNKNOWN;   // packets finishing faster than they can be counted: not believable
}

// Payload bytes reach the FIFO a block of symbols at a time (4 + the coding rate's extra symbols).
// Two blocks, in ms: a FIFO level that hasn't moved for that long has no payload arriving behind
// it. 0: don't wait (long-interleaved coding, or too slow a setting to hold the main loop for).
uint32_t CustomLR2021::rxBlockWaitMs() const {
  if (this->codingRate < RADIOLIB_LR2021_LORA_CR_4_5 || this->codingRate > RADIOLIB_LR2021_LORA_CR_4_8) return 0;
  if (this->bandwidthKhz < 1.0f || this->spreadingFactor < 5 || this->spreadingFactor > 12) return 0;
  float block_ms = (4.0f + (float)this->codingRate) * (float)(1UL << this->spreadingFactor) / this->bandwidthKhz;
  uint32_t wait = (uint32_t)(2.0f * block_ms) + 2;
  return wait <= 60 ? wait : 0;
}

size_t CustomLR2021::getPacketLength(bool update) {
  size_t last = LR2021::getPacketLength(update);
  _rx_front = 0;
  RX_SPLIT_WHY(0);
#ifndef RX_NO_SPLIT
  if (!_rx_valid || _scan_running || _fsk_active || _link_mode != 0 || last == 0) return last;
  // Two packets finished since the last read? The chip gives the second one's length only. If the
  // FIFO holds those two and nothing more, the first is what lies in front of the second. That is
  // safe to rely on only when:
  //  - neither failed its CRC and no header failed (the chip's counts haven't moved): a failed one
  //    can't be told from a good one here, and a bad header's bytes may be in the FIFO too;
  //  - the FIFO never overflowed;
  //  - nothing is arriving behind them: the FIFO level and the packet count stand still for two
  //    blocks of symbols. A third packet still in its preamble or header has no bytes in yet, and
  //    its bytes will land behind the second packet, where the next read expects them.
  uint16_t rx = 0, crc = 0, hdr = 0, level = 0;
  uint8_t rf = 0;
  size_t second = 0;
  if (rxSnapshot(&rx, &crc, &hdr, &level, &rf, &second) != RADIOLIB_ERR_NONE || (uint16_t)(rx - _rx_seen) != 2) return last;
  if (crc != _crc_seen) { RX_SPLIT_WHY(1); return second; }
  if (hdr != _hdr_seen) { RX_SPLIT_WHY(2); return second; }
  if ((rf & (0x10 | 0x20)) || second == 0 || level <= second) { RX_SPLIT_WHY(3); return second; }
  uint32_t wait = rxBlockWaitMs();
  if (wait == 0) { RX_SPLIT_WHY(4); return second; }
  this->mod->hal->delay(wait);
  uint16_t rx2 = 0, crc2 = 0, hdr2 = 0, level2 = 0;
  uint8_t rf2 = 0;
  size_t second2 = 0;
  if (rxSnapshot(&rx2, &crc2, &hdr2, &level2, &rf2, &second2) != RADIOLIB_ERR_NONE) { RX_SPLIT_WHY(6); return second; }
  if (rx2 != rx || level2 != level || second2 != second || hdr2 != hdr || (rf2 & (0x10 | 0x20))) { RX_SPLIT_WHY(5); return second2; }
  RX_SPLIT_WHY(7);
  last = second;
  _rx_front = level - last;
  _rx_front_rx = rx;
  _rx_front_level = level;
  return _rx_front;
#else
  return last;
#endif
}

int16_t CustomLR2021::readData(uint8_t* data, size_t len) {
  // RadioLib's read takes the LAST packet's length from the FRONT of the FIFO, then empties the FIFO
  // and clears every flag. That is right only when the FIFO holds exactly one finished packet.
  // Measured on the bench (two packets 30 ms apart, the read delayed):
  //  - read while the next packet was arriving: its first bytes were emptied out and its header
  //    flag cleared, so it was lost and counted as a receive error;
  //  - read after both had finished: the first packet's bytes came back at the second one's length,
  //    reported as a good CRC.
  _rx_kind = 3;
  if (!_rx_valid || _scan_running || _fsk_active || _link_mode != 0) return LR2021::readData(data, len);

  uint32_t irq = getIrqStatus();
  uint16_t rx = 0, crc = 0, hdr = 0, level = 0;
  uint8_t rf = 0;
  size_t plen = 0;
  int16_t st = rxSnapshot(&rx, &crc, &hdr, &level, &rf, &plen);
  if (st != RADIOLIB_ERR_NONE) {
    RX_WHY(1);
    rxResync();
    return st;
  }
  uint16_t done = (uint16_t)(rx - _rx_seen);   // packets finished since the last read (the count wraps)
#ifdef RXFIFO_WHY
  _why_cur = {};
  _why_cur.at = this->mod->hal->millis(); _why_cur.irq = irq; _why_cur.level = level; _why_cur.plen = (uint16_t)plen;
  _why_cur.len = (uint16_t)len; _why_cur.ahead = _rx_ahead; _why_cur.done = (uint8_t)done; _why_cur.rf = rf;
  _why_cur.dcrc = (uint8_t)(crc - _crc_seen); _why_cur.dhdr = (uint8_t)(hdr - _hdr_seen); _why_cur.split = _split_why;
#endif

  // Two finished, and getPacketLength() found the first one's length: read it and leave the second,
  // which the next read takes as the one packet at the front. Only if nothing moved since.
  size_t front = _rx_front;
  _rx_front = 0;
  if (front != 0 && done == 2 && rx == _rx_front_rx && level == _rx_front_level && !(rf & (0x10 | 0x20))
      && (len == 0 || len == front)) {
    size_t take = (len != 0 && len < front) ? len : front;
    st = readRadioRxFifo(data, take);
    size_t rest = front - take;
    while (st == RADIOLIB_ERR_NONE && rest > 0) {
      uint8_t drop[16];
      size_t k = rest < sizeof(drop) ? rest : sizeof(drop);
      st = readRadioRxFifo(drop, k);
      rest -= k;
    }
    if (st != RADIOLIB_ERR_NONE) {
      RX_WHY(2);
      rxResync();
      return st;
    }
#ifdef RXFIFO_WHY
    _why_cur = {};
#endif
    _rx_seen = (uint16_t)(rx - 1);   // the second is still to be read: rxPacketWaiting() says so
    _rx_ahead = (uint16_t)(level - front);   // all of the second packet
    _rx_split++;
    _rx_kind = 2;
    return clearIrqState(RADIOLIB_LR2021_IRQ_ALL);
  }

  // One more packet counted as finished, and the FIFO holds no bytes at all. The chip does this by
  // itself: valid header, RxDone, no CRC failure, the length of the packet before, nothing in the
  // FIFO (two attic NiceRF boards on the live mesh, 13 Dec 2026: 19 of 19 FIFO emptyings were this,
  // 0.3 to 0.5% of reads, 68 to 266 ms after a packet read whole, twice on both boards at the same
  // moment; upstream MeshCore PR #3512 reports the same on other boards). There is nothing to read
  // and nothing to empty, and no packet is half in: take the count, clear the flags, and leave
  // receive running, so that a packet just starting is not cut off by a restart.
  if (done == 1 && level == 0 && _rx_ahead == 0 && !(rf & (0x10 | 0x20))) {
    _rx_seen = rx;
    _crc_seen = crc;
    _hdr_seen = hdr;
    _rx_nobytes++;
#ifdef RXFIFO_WHY
    _why_cur = {};
    _nb_pending = true;
#endif
    clearIrqState(RADIOLIB_LR2021_IRQ_ALL);
    return RADIOLIB_ERR_LORA_HEADER_DAMAGED;   // counted as a receive error: no bytes came with it
  }

  // Exactly one packet finished, all of it is there, and nothing was ever pushed out of a full FIFO:
  // it is the one at the front. Bytes behind it belong to a packet still arriving.
  // Two or more finished: only the last one's length is known, so the first can't be cut out.
  // The caller took its length from getPacketLength() a moment ago: if that is no longer the front
  // packet's, something finished in between. And the packet that was arriving at the last read can't
  // be shorter than the bytes it had already put in: if it is, the FIFO's front isn't a packet's start.
  if (done != 1 || plen == 0 || level < plen || (rf & (0x10 | 0x20))   // 0x10 overflow, 0x20 underflow
      || (len != 0 && len != plen) || plen < _rx_ahead) {
#ifdef RXFIFO_WHY
    if (_nb_pending) { _nb_pending = false; _nb_next[2]++; }
#endif
    RX_WHY(done == 0 ? 3 : done != 1 ? 4 : plen == 0 ? 5 : level < plen ? 6 : (rf & (0x10 | 0x20)) ? 7 : (len != 0 && len != plen) ? 8 : 9);
    rxResync();
    return RADIOLIB_ERR_LORA_HEADER_DAMAGED;   // not a CRC failure: there are no bytes to keep as a damaged packet
  }

  size_t take = (len != 0 && len < plen) ? len : plen;
  st = readRadioRxFifo(data, take);
  size_t rest = plen - take;                 // more than the caller has room for: still has to leave the FIFO
  while (st == RADIOLIB_ERR_NONE && rest > 0) {
    uint8_t drop[16];
    size_t k = rest < sizeof(drop) ? rest : sizeof(drop);
    st = readRadioRxFifo(drop, k);
    rest -= k;
  }
  if (st != RADIOLIB_ERR_NONE) {
    RX_WHY(10);
    rxResync();
    return st;
  }
#ifdef RXFIFO_WHY
  if (_nb_pending) { _nb_pending = false; _nb_next[level == plen ? 0 : 1]++; }   // the read after a no-bytes event
  _why_prev_len = (uint16_t)plen; _why_prev_at = _why_cur.at;
  this->SPIcommand(RADIOLIB_LR2021_CMD_GET_LORA_PACKET_STATUS, false, _why_prev_st, 6);
  _why_cur = {};
#endif
  _rx_seen = rx;
  _crc_seen = crc;
  _hdr_seen = hdr;
  _rx_ahead = (uint16_t)(level - plen);

  _rx_kind = level == plen ? 0 : 1;
  if (level == plen) {
    st = clearIrqState(RADIOLIB_LR2021_IRQ_ALL);
  } else {
    // The next packet is on the air with its header in: keep its preamble and header flags, so
    // isReceiving() stays true and nothing is sent over it. Its RxDone will bring the next read.
    _rx_kept++;
    st = clearIrqState(RADIOLIB_LR2021_IRQ_ALL & ~(RADIOLIB_LR2021_IRQ_PREAMBLE_DETECTED | RADIOLIB_LR2021_IRQ_LORA_HEADER_VALID));
  }
  if (irq & RADIOLIB_LR2021_IRQ_CRC_ERROR) return RADIOLIB_ERR_CRC_MISMATCH;   // after the read: the bytes are the caller's to keep
  return st;
}

bool CustomLR2021::rxPacketWaiting() {
  if (!_rx_valid || _scan_running || _fsk_active || _link_mode != 0) return false;
  uint16_t rx = 0, crc, hdr, fs;
  if (getLoRaRxStats(&rx, &crc, &hdr, &fs) != RADIOLIB_ERR_NONE) return false;
  return rx != _rx_seen;
}

// ---- FSK listen ----

// The chip's receive counters (GetGfskRxStats and the like) run on until reset, across packet types:
// each listen starts them at zero, and its counts are added up when it ends (fskStopInternal)
int16_t CustomLR2021::resetRxStats() {
  return SPIcommand(RADIOLIB_LR2021_CMD_RESET_RX_STATS, true, NULL, 0);
}

static uint8_t gfskRxBwCode(float khz) {
  static const struct { float khz; uint8_t code; } table[] = {
    { 14.9f, RADIOLIB_LR2021_GFSK_OOK_RX_BW_14_9 }, { 19.2f, RADIOLIB_LR2021_GFSK_OOK_RX_BW_19_2 },
    { 21.3f, RADIOLIB_LR2021_GFSK_OOK_RX_BW_23_1 }, { 29.8f, RADIOLIB_LR2021_GFSK_OOK_RX_BW_29_8 },
    { 38.5f, RADIOLIB_LR2021_GFSK_OOK_RX_BW_38_5 }, { 59.5f, RADIOLIB_LR2021_GFSK_OOK_RX_BW_59_5 },
    { 76.9f, RADIOLIB_LR2021_GFSK_OOK_RX_BW_76_9 }, { 92.6f, RADIOLIB_LR2021_GFSK_OOK_RX_BW_92_6 },
    { 119.0f, RADIOLIB_LR2021_GFSK_OOK_RX_BW_119_0 }, { 153.8f, RADIOLIB_LR2021_GFSK_OOK_RX_BW_153_8 },
    { 185.2f, RADIOLIB_LR2021_GFSK_OOK_RX_BW_185_2 }, { 238.1f, RADIOLIB_LR2021_GFSK_OOK_RX_BW_238_1 },
    { 307.7f, RADIOLIB_LR2021_GFSK_OOK_RX_BW_307_7 }, { 476.2f, RADIOLIB_LR2021_GFSK_OOK_RX_BW_476_2 },
    { 769.2f, RADIOLIB_LR2021_GFSK_OOK_RX_BW_769_2 }, { 1111.0f, RADIOLIB_LR2021_GFSK_OOK_RX_BW_1111 },
    { 2222.0f, RADIOLIB_LR2021_GFSK_OOK_RX_BW_2222 }, { 2666.0f, RADIOLIB_LR2021_GFSK_OOK_RX_BW_2666 },
    { 3076.0f, RADIOLIB_LR2021_GFSK_OOK_RX_BW_3076 },
  };
  for (auto& t : table) {
    if (khz <= t.khz + 0.05f) return t.code;   // the narrowest setting that is wide enough
  }
  return RADIOLIB_LR2021_GFSK_OOK_RX_BW_3076;
}

static uint16_t feCode(float mhz) {
  uint16_t fe = (uint16_t)((mhz / 4.0f) + 0.5f);
  return fe | ((mhz > RADIOLIB_LR2021_LF_CUTOFF_FREQ) ? RADIOLIB_LR2021_CALIBRATE_FE_HF_PATH : RADIOLIB_LR2021_CALIBRATE_FE_LF_PATH);
}

// Calibrates the front end for the mesh frequency, the FSK listen frequency and the scanner's first
// extra channel (Meshtastic), once per change of any of them. Runs in standby, in LoRa packet type.
int16_t CustomLR2021::calibrateFor(float fskMHz) {
  if (fskMHz == _cal_fsk_mhz && freqMHz == _cal_mesh_mhz) return RADIOLIB_ERR_NONE;
  uint16_t f[3] = { feCode(freqMHz), feCode(fskMHz), feCode(_scan_extra_n ? _scan_extra[0].freqMHz : freqMHz) };
  uint8_t buff[6] = { (uint8_t)(f[0] >> 8), (uint8_t)f[0], (uint8_t)(f[1] >> 8), (uint8_t)f[1], (uint8_t)(f[2] >> 8), (uint8_t)f[2] };
  int16_t state = SPIcommand(RADIOLIB_LR2021_CMD_CALIB_FRONT_END, true, buff, sizeof(buff));
  if (state == RADIOLIB_ERR_NONE) { _cal_fsk_mhz = fskMHz; _cal_mesh_mhz = freqMHz; }
  return state;
}

int16_t CustomLR2021::fskStart(float fMHz, float kbps, float devKHz, float rxbwKHz,
                               const uint8_t* sync, uint8_t syncLen, uint16_t pktLen, uint8_t syncBits, bool noPreamble,
                               uint8_t preDetBits) {
  if (syncLen == 0 || syncLen > RADIOLIB_LR2021_GFSK_SYNC_WORD_LEN || pktLen == 0 || pktLen > FSK_PKT_MAX) return RADIOLIB_ERR_INVALID_SYNC_WORD;
  int16_t state = standby();   // stops a scan or an earlier listen
  if (state != RADIOLIB_ERR_NONE) return state;
  state = calibrateFor(fMHz);  // in LoRa packet type: calibrating in other types can miscalibrate
  if (state != RADIOLIB_ERR_NONE) return state;
  _fsk_active = true;          // from here on, standby()/transmit/sleep put LoRa back
  state = setPacketType(RADIOLIB_LR2021_PACKET_TYPE_GFSK);
  if (state == RADIOLIB_ERR_NONE) state = resetRxStats();   // the chip keeps counting across listens otherwise
  if (state == RADIOLIB_ERR_NONE) {
    state = setGfskModulationParams((uint32_t)(kbps * 1000.0f + 0.5f), RADIOLIB_LR2021_GFSK_BPSK_FLRC_OOK_SHAPING_NONE,
                                    gfskRxBwCode(rxbwKHz), (uint32_t)(devKHz * 1000.0f + 0.5f));
  }
  // after the modulation params: RadioLib's DC-DC workaround in setPacketType() and
  // setGfskModulationParams() retunes to its cached (mesh) frequency
  if (state == RADIOLIB_ERR_NONE) state = setRfFrequency((uint32_t)(fMHz * 1000000.0f + 0.5f));
  if (state == RADIOLIB_ERR_NONE) {
    state = setGfskPacketParams(32, preDetBits ? preDetBits : (noPreamble ? 0 : 16), fsk_long_preamble, false, RADIOLIB_LR2021_GFSK_OOK_ADDR_FILT_DISABLED,
                                RADIOLIB_LR2021_GFSK_OOK_PACKET_FORMAT_FIXED, pktLen, RADIOLIB_LR2021_GFSK_OOK_CRC_OFF, 0);
  }
  if (state == RADIOLIB_ERR_NONE) {
    // SetGfskSyncword: 8 bytes, the sync word right-aligned (its last bit in the last byte), then
    // MSB-first flag and the length in bits
    uint8_t buff[9] = { 0 };
    memcpy(&buff[RADIOLIB_LR2021_GFSK_SYNC_WORD_LEN - syncLen], sync, syncLen);
    uint8_t bits = syncBits ? syncBits : (uint8_t)(syncLen * 8);
    buff[8] = 0x80 | (bits & 0x7F);
    state = SPIcommand(RADIOLIB_LR2021_CMD_SET_GFSK_SYNCWORD, true, buff, sizeof(buff));
  }
  if (state == RADIOLIB_ERR_NONE) state = setDioIrqConfig(irqDioNum, RADIOLIB_LR2021_IRQ_RX_DONE);
  // after the front end calibration above: calibrating overwrites the 1 KB region
  if (state == RADIOLIB_ERR_NONE && pktLen > 256) state = rxFifoBig(true);
  if (state == RADIOLIB_ERR_NONE) {
    this->mod->setRfSwitchState(Module::MODE_RX);
    state = fskRearm();
  }
  if (state != RADIOLIB_ERR_NONE) fskStopInternal();
  return state;
}

// The receive FIFO's 1 KB region (datasheet 5.3.3, table 5-2 and 5-3), or back where it was. In standby.
static const uint32_t REG_RX_FIFO_BASE = 0x00F30028UL, REG_RX_FIFO_SIZE = 0x00F30030UL;

int16_t CustomLR2021::rxFifoBig(bool on) {
  if (on == _fifo_big) return RADIOLIB_ERR_NONE;
  int16_t state;
  if (on) {
    state = readRegMem32(REG_RX_FIFO_BASE, &_fifo_rx_base, 1);
    if (state == RADIOLIB_ERR_NONE) state = readRegMem32(REG_RX_FIFO_SIZE, &_fifo_rx_size, 1);
    if (state != RADIOLIB_ERR_NONE) return state;
    uint32_t base = 0x00804400UL, size = 0x000003E8UL;   // 1000 + 4 implicit bytes
    state = writeRegMem32(REG_RX_FIFO_BASE, &base, 1);
    if (state == RADIOLIB_ERR_NONE) state = writeRegMem32(REG_RX_FIFO_SIZE, &size, 1);
  } else {
    state = writeRegMem32(REG_RX_FIFO_BASE, &_fifo_rx_base, 1);
    if (state == RADIOLIB_ERR_NONE) state = writeRegMem32(REG_RX_FIFO_SIZE, &_fifo_rx_size, 1);
  }
  _fifo_big = on;   // even after an error: putting it back is tried again on the next stop
  if (state == RADIOLIB_ERR_NONE) state = clearRxFifo();
  return state;
}

#ifdef FISB_BENCH_TX
static const uint32_t REG_TX_FIFO_BASE = 0x00F3002CUL, REG_TX_FIFO_SIZE = 0x00F30034UL;

int16_t CustomLR2021::benchFskTx(float fMHz, float kbps, float devKHz, const uint8_t* sync, uint8_t syncLen, uint8_t syncBits,
                                 const uint8_t* data, uint16_t len) {
  if (fMHz < 902.0f || fMHz > 928.0f) return RADIOLIB_ERR_INVALID_FREQUENCY;   // the ISM band only
  if (len == 0 || len > FSK_PKT_MAX || syncLen == 0 || syncLen > RADIOLIB_LR2021_GFSK_SYNC_WORD_LEN) return RADIOLIB_ERR_PACKET_TOO_LONG;
  int16_t state = standby();
  if (state == RADIOLIB_ERR_NONE) state = calibrateFor(fMHz);
  if (state != RADIOLIB_ERR_NONE) return state;
  _fsk_active = true;
  state = setPacketType(RADIOLIB_LR2021_PACKET_TYPE_GFSK);
  if (state == RADIOLIB_ERR_NONE) {
    state = setGfskModulationParams((uint32_t)(kbps * 1000.0f + 0.5f), RADIOLIB_LR2021_GFSK_BPSK_FLRC_OOK_SHAPING_NONE,
                                    gfskRxBwCode(2222.0f), (uint32_t)(devKHz * 1000.0f + 0.5f));
  }
  if (state == RADIOLIB_ERR_NONE) state = setRfFrequency((uint32_t)(fMHz * 1000000.0f + 0.5f));
  if (state == RADIOLIB_ERR_NONE) {
    state = setGfskPacketParams(0, 0, false, false, RADIOLIB_LR2021_GFSK_OOK_ADDR_FILT_DISABLED,
                                RADIOLIB_LR2021_GFSK_OOK_PACKET_FORMAT_FIXED, len, RADIOLIB_LR2021_GFSK_OOK_CRC_OFF, 0);
  }
  if (state == RADIOLIB_ERR_NONE) {
    uint8_t buff[9] = { 0 };   // right-aligned, then MSB first and the length in bits (see fskStart)
    memcpy(&buff[RADIOLIB_LR2021_GFSK_SYNC_WORD_LEN - syncLen], sync, syncLen);
    buff[8] = 0x80 | ((syncBits ? syncBits : syncLen * 8) & 0x7F);
    state = SPIcommand(RADIOLIB_LR2021_CMD_SET_GFSK_SYNCWORD, true, buff, sizeof(buff));
  }
  // the transmit FIFO's 1 KB region (datasheet 5.3.3), so the whole packet goes in before it starts
  uint32_t tx_base = 0, tx_size = 0;
  bool big = len > 256;
  if (state == RADIOLIB_ERR_NONE && big) {
    state = readRegMem32(REG_TX_FIFO_BASE, &tx_base, 1);
    if (state == RADIOLIB_ERR_NONE) state = readRegMem32(REG_TX_FIFO_SIZE, &tx_size, 1);
    uint32_t base = 0x00804000UL, size = 0x000003FCUL;
    if (state == RADIOLIB_ERR_NONE) state = writeRegMem32(REG_TX_FIFO_BASE, &base, 1);
    if (state == RADIOLIB_ERR_NONE) state = writeRegMem32(REG_TX_FIFO_SIZE, &size, 1);
  }
  if (state == RADIOLIB_ERR_NONE) state = clearTxFifo();
  for (uint16_t at = 0; at < len && state == RADIOLIB_ERR_NONE; at += 128) {
    state = writeRadioTxFifo(&data[at], len - at < 128 ? len - at : 128);
  }
  if (state == RADIOLIB_ERR_NONE) state = clearIrqState(RADIOLIB_LR2021_IRQ_ALL);
  if (state == RADIOLIB_ERR_NONE) {
    this->mod->setRfSwitchState(Module::MODE_TX);
    state = setTx(0);
  }
  if (state == RADIOLIB_ERR_NONE) {
    uint32_t start = millis();
    while (!(getIrqStatus() & RADIOLIB_LR2021_IRQ_TX_DONE)) {
      if (millis() - start > 100) { state = RADIOLIB_ERR_TX_TIMEOUT; break; }
    }
  }
  LR2021::standby();
  if (big) {
    writeRegMem32(REG_TX_FIFO_BASE, &tx_base, 1);
    writeRegMem32(REG_TX_FIFO_SIZE, &tx_size, 1);
    clearTxFifo();
  }
  int16_t back = fskStopInternal();
  return state != RADIOLIB_ERR_NONE ? state : back;
}
#endif

#ifdef FISB_BENCH_TX
int16_t CustomLR2021::benchOokTx(float fMHz, uint32_t bps, const uint8_t* chips, uint16_t len) {
  if (fMHz < 902.0f || fMHz > 928.0f) return RADIOLIB_ERR_INVALID_FREQUENCY;   // the ISM band only
  if (len == 0 || len > 255) return RADIOLIB_ERR_PACKET_TOO_LONG;
  int16_t state = standby();
  if (state == RADIOLIB_ERR_NONE) state = calibrateFor(fMHz);
  if (state != RADIOLIB_ERR_NONE) return state;
  _fsk_active = true;
  _fsk_ook = true;
  state = setPacketType(RADIOLIB_LR2021_PACKET_TYPE_OOK);
  if (state == RADIOLIB_ERR_NONE) {
    state = setOokModulationParams(bps, RADIOLIB_LR2021_GFSK_BPSK_FLRC_OOK_SHAPING_NONE, gfskRxBwCode(3076.0f), 0);
  }
  if (state == RADIOLIB_ERR_NONE) state = setRfFrequency((uint32_t)(fMHz * 1000000.0f + 0.5f));
  // no preamble or sync word: the chips carry their own
  if (state == RADIOLIB_ERR_NONE) {
    state = setOokPacketParams(0, RADIOLIB_LR2021_GFSK_OOK_ADDR_FILT_DISABLED, RADIOLIB_LR2021_GFSK_OOK_PACKET_FORMAT_FIXED,
                               len, 0, RADIOLIB_LR2021_OOK_MANCHESTER_OFF);
  }
  if (state == RADIOLIB_ERR_NONE) state = setOokSyncword(NULL, 0, true);
  if (state == RADIOLIB_ERR_NONE) state = clearTxFifo();
  for (uint16_t at = 0; at < len && state == RADIOLIB_ERR_NONE; at += 128) {
    state = writeRadioTxFifo(&chips[at], len - at < 128 ? len - at : 128);
  }
  if (state == RADIOLIB_ERR_NONE) state = clearIrqState(RADIOLIB_LR2021_IRQ_ALL);
  if (state == RADIOLIB_ERR_NONE) {
    this->mod->setRfSwitchState(Module::MODE_TX);
    state = setTx(0);
  }
  if (state == RADIOLIB_ERR_NONE) {
    uint32_t start = millis();
    while (!(getIrqStatus() & RADIOLIB_LR2021_IRQ_TX_DONE)) {
      if (millis() - start > 200) { state = RADIOLIB_ERR_TX_TIMEOUT; break; }
    }
  }
  LR2021::standby();
  int16_t back = fskStopInternal();
  return state != RADIOLIB_ERR_NONE ? state : back;
}
#endif

int16_t CustomLR2021::adsbStart(float fMHz, float rxbwKHz, uint8_t threshDb, uint8_t gain, int8_t threshDbm) {
  // 2 Mchip/s: 1 Mbit/s of Manchester-coded data, as the chip counts it. 11 data bytes then the
  // 3-byte parity (CRC-24, polynomial 0xFFF409, init 0), checked by the chip. The detector: the
  // 8 µs preamble 1010000101000000 (0.5 µs chips, first chip in the LSB), no repeats, falling edge.
  return ookStart(fMHz, 2000000UL, rxbwKHz, 0x0285, 16, 11, 3, RADIOLIB_LR2021_OOK_MANCHESTER_ON_INV, threshDb, gain, threshDbm);
}

int16_t CustomLR2021::ookRawStart(float fMHz, uint32_t bps, float rxbwKHz, uint16_t pattern, uint8_t patBits,
                                  const uint8_t* sync, uint8_t syncLen, uint8_t pktLen, uint8_t threshDb, uint8_t gain,
                                  int8_t threshDbm, uint8_t patRepeats) {
  if (patBits < 2 || patBits > 16 || syncLen > RADIOLIB_LR2021_OOK_SYNC_WORD_LEN) return RADIOLIB_ERR_INVALID_SYNC_WORD;
  return ookStart(fMHz, bps, rxbwKHz, pattern, patBits, pktLen, 0, RADIOLIB_LR2021_OOK_MANCHESTER_OFF, threshDb, gain,
                  threshDbm, sync, syncLen, patRepeats);
}

int16_t CustomLR2021::ookStart(float fMHz, uint32_t bps, float rxbwKHz, uint16_t pattern, uint8_t patBits, uint8_t pktLen,
                               uint8_t crcLen, uint8_t manchester, uint8_t threshDb, uint8_t gain, int8_t threshDbm,
                               const uint8_t* sync, uint8_t syncLen, uint8_t patRepeats) {
  int16_t state = standby();
  if (state != RADIOLIB_ERR_NONE) return state;
  state = calibrateFor(fMHz);
  if (state != RADIOLIB_ERR_NONE) return state;
  _fsk_active = true;
  _fsk_ook = true;
  state = setPacketType(RADIOLIB_LR2021_PACKET_TYPE_OOK);
  if (state == RADIOLIB_ERR_NONE) state = resetRxStats();
  if (state == RADIOLIB_ERR_NONE) {
    state = setOokModulationParams(bps, RADIOLIB_LR2021_GFSK_BPSK_FLRC_OOK_SHAPING_NONE, gfskRxBwCode(rxbwKHz), 0);
  }
  // after the modulation params: the DC-DC workaround retunes to the mesh frequency (see fskStart)
  if (state == RADIOLIB_ERR_NONE) state = setRfFrequency((uint32_t)(fMHz * 1000000.0f + 0.5f));
  if (state == RADIOLIB_ERR_NONE) {
    state = setOokPacketParams(16, RADIOLIB_LR2021_GFSK_OOK_ADDR_FILT_DISABLED, RADIOLIB_LR2021_GFSK_OOK_PACKET_FORMAT_FIXED,
                               pktLen, crcLen, manchester);
  }
  if (state == RADIOLIB_ERR_NONE && crcLen) state = setOokCrcParams(0x1FFF409UL, 0);
  if (state == RADIOLIB_ERR_NONE) state = setOokSyncword(sync, syncLen, true);
  // the sync word as sent (not coded): only matters with Manchester on
  if (state == RADIOLIB_ERR_NONE) state = setOokDetector(pattern, patBits - 1, patRepeats, syncLen > 0, false, 0);
  if (state == RADIOLIB_ERR_NONE && gain) state = setGain(gain > 13 ? 13 : gain);
  if (state == RADIOLIB_ERR_NONE) state = setDioIrqConfig(irqDioNum, RADIOLIB_LR2021_IRQ_RX_DONE);
  if (state == RADIOLIB_ERR_NONE) {
    // detection threshold: noise + margin (datasheet 22.1: the chip's own is fixed by bandwidth)
    this->mod->setRfSwitchState(Module::MODE_RX);
    state = setRx(RADIOLIB_LR2021_RX_TIMEOUT_INF);
    if (state == RADIOLIB_ERR_NONE) {
      // the median of 16 readings: one alone varies by +-5 dB, and may catch a pulse
      delayMicroseconds(300);
      float r[16];
      int nr = 0;
      for (int i = 0; i < 16; i++) {
        float v = 0;
        if (getRssiInst(&v) == RADIOLIB_ERR_NONE && v < 0) r[nr++] = v;
        delayMicroseconds(100);
      }
      for (int i = 1; i < nr; i++) for (int j = i; j > 0 && r[j] < r[j - 1]; j--) { float t = r[j]; r[j] = r[j - 1]; r[j - 1] = t; }
      if (nr) _ook_noise = r[nr / 2];
      LR2021::standby();
      if (threshDbm < 0) setOokDetectionThreshold(threshDbm);
      else if (_ook_noise < 0) setOokDetectionThreshold((int16_t)(_ook_noise + (threshDb ? threshDb : 10)));
    }
  }
  if (state == RADIOLIB_ERR_NONE) {
    this->mod->setRfSwitchState(Module::MODE_RX);
    state = fskRearm();
  }
  if (state != RADIOLIB_ERR_NONE) fskStopInternal();
  return state;
}

int16_t CustomLR2021::fskRearm() {
  int16_t state = clearIrqState(RADIOLIB_LR2021_IRQ_ALL);
  if (state == RADIOLIB_ERR_NONE) state = clearRxFifo();
  // continuous Rx stays in Rx after each packet, and SetRx then is refused (CMD_ERROR): only start it
  uint8_t mode = 0;
  chipStatus(&mode, NULL);
  if (state == RADIOLIB_ERR_NONE && mode != 4) state = setRx(RADIOLIB_LR2021_RX_TIMEOUT_INF);
  return state;
}

int16_t CustomLR2021::fskRead(uint8_t* buf, uint16_t len, float* rssi) {
  if (!_fsk_active) return RADIOLIB_ERR_WRONG_MODEM;
  uint32_t irq = getIrqStatus();
  if (!(irq & RADIOLIB_LR2021_IRQ_RX_DONE)) return RADIOLIB_ERR_RX_TIMEOUT;
  if (_fsk_ook) {
    if (irq & (RADIOLIB_LR2021_IRQ_CRC_ERROR | RADIOLIB_LR2021_IRQ_LEN_ERROR)) return RADIOLIB_ERR_CRC_MISMATCH;
    float high = 0;
    getOokPacketStatus(NULL, NULL, &high, NULL, NULL, NULL);
    if (rssi) *rssi = high;
    return readRadioRxFifo(buf, len);
  }
  float rssiSync = 0;
  getGfskPacketStatus(NULL, NULL, &rssiSync, NULL, NULL, NULL);
  if (rssi) *rssi = rssiSync;
  // in pieces: RadioLib allocates each SPI transfer's buffer
  int16_t state = RADIOLIB_ERR_NONE;
  for (uint16_t at = 0; at < len && state == RADIOLIB_ERR_NONE; at += 128) {
    state = readRadioRxFifo(&buf[at], len - at < 128 ? len - at : 128);
  }
  return state;
}

static const uint32_t LINK_SYNC = 0x4D43434CUL;   // "MCCL"


int16_t CustomLR2021::linkPacketParams(uint8_t len) {
  if (_link_mode == mesh::Radio::LINK_GFSK) {
    // preamble detector 16 bits; no address; 8-bit length (SX126x compatible); CRC-16 inverted; whitened.
    // The length is the packet's in TX, the most accepted in RX.
    return setGfskPacketParams(LINK_GFSK_PBL_BITS, 16, false, false, RADIOLIB_LR2021_GFSK_OOK_ADDR_FILT_DISABLED,
                               RADIOLIB_LR2021_GFSK_OOK_PACKET_FORMAT_VARIABLE_8BIT, len, RADIOLIB_LR2021_GFSK_OOK_CRC16_INV, 1);
  }
  // agc_pbl_len 7 = 32 bits of preamble; sync word 1 (4 bytes), sent and matched; variable length;
  // CRC 3 = 32 bits. The length is the packet's in TX, the most accepted in RX.
  return setFlrcPacketParams(0x07, 4, 1, 0x01, false, 0x03, len);
}

int16_t CustomLR2021::linkRx() {
  this->mod->setRfSwitchState(Module::MODE_RX);
  int16_t state = linkPacketParams(255);
  if (state == RADIOLIB_ERR_NONE) state = clearIrqState(RADIOLIB_LR2021_IRQ_ALL);
  if (state == RADIOLIB_ERR_NONE) state = clearRxFifo();
  // single Rx (timeout 0, datasheet 6.3.5): one packet, then the fallback mode (FS) until re-armed,
  // so the FIFO only ever holds the packet being read
  if (state == RADIOLIB_ERR_NONE) state = setRx(0);
  return state;
}

// packet type and its settings for the link's mode, in standby
int16_t CustomLR2021::linkConfig(uint8_t mode) {
  _link_mode = mode;
  int16_t state;
  if (mode == mesh::Radio::LINK_GFSK) {
    state = setPacketType(RADIOLIB_LR2021_PACKET_TYPE_GFSK);
    if (state == RADIOLIB_ERR_NONE) state = resetRxStats();
    if (state == RADIOLIB_ERR_NONE) {
      state = setGfskModulationParams((uint32_t)(LINK_GFSK_KBPS * 1000.0f + 0.5f), RADIOLIB_LR2021_GFSK_BPSK_FLRC_OOK_SHAPING_GAUSS_BT_0_5,
                                      gfskRxBwCode(LINK_GFSK_RXBW_KHZ), (uint32_t)(LINK_GFSK_DEV_KHZ * 1000.0f + 0.5f));
    }
    if (state == RADIOLIB_ERR_NONE) {
      uint8_t buff[9] = { 0 };   // right-aligned, then MSB first and the length in bits (see fskStart)
      memcpy(&buff[RADIOLIB_LR2021_GFSK_SYNC_WORD_LEN - 4], LINK_SYNC_BYTES, 4);
      buff[8] = 0x80 | 32;
      state = SPIcommand(RADIOLIB_LR2021_CMD_SET_GFSK_SYNCWORD, true, buff, sizeof(buff));
    }
    if (state == RADIOLIB_ERR_NONE) state = setGfskWhiteningParams(0, LINK_GFSK_WHITEN);   // 0: SX126x's
    if (state == RADIOLIB_ERR_NONE) state = setGfskCrcParams(LINK_GFSK_CRC_POLY, LINK_GFSK_CRC_INIT);
  } else if (mode == mesh::Radio::LINK_FLRC) {
    state = setPacketType(RADIOLIB_LR2021_PACKET_TYPE_FLRC);
    if (state == RADIOLIB_ERR_NONE) state = resetRxStats();
    if (state == RADIOLIB_ERR_NONE) {
      state = setFlrcModulationParams(RADIOLIB_LR2021_FLRC_BR_1300, RADIOLIB_LR2021_FLRC_CR_3_4,
                                      RADIOLIB_LR2021_GFSK_BPSK_FLRC_OOK_SHAPING_GAUSS_BT_0_5);
    }
    if (state == RADIOLIB_ERR_NONE) state = setFlrcSyncWord(1, LINK_SYNC);
  } else {
    return RADIOLIB_ERR_WRONG_MODEM;
  }
  // after the modulation params: the DC-DC workaround retunes to the mesh frequency (see fskStart)
  if (state == RADIOLIB_ERR_NONE) state = setRfFrequency((uint32_t)(_link_mhz * 1000000.0f + 0.5f));
  return state;
}

// adds the chip's receive counts for the mode it's leaving (reset when the mode was set up: linkConfig)
void CustomLR2021::linkCollectStats() {
  uint16_t rx = 0, crc = 0, len = 0, pre = 0, sok = 0, sfail = 0, to = 0;
  int16_t st = _link_mode == mesh::Radio::LINK_FLRC ? getFlrcRxStats(&rx, &crc, &len)
                                                    : getGfskRxStats(&rx, &crc, &len, &pre, &sok, &sfail, &to);
  if (st == RADIOLIB_ERR_NONE) {
    _link_stats.packets += rx; _link_stats.crc_err += crc; _link_stats.len_err += len;
  }
}

int16_t CustomLR2021::linkStart(float fMHz, int8_t dbm) {
  int16_t state = standby();
  if (state != RADIOLIB_ERR_NONE) return state;
  state = calibrateFor(fMHz);
  if (state != RADIOLIB_ERR_NONE) return state;
  _fsk_active = true;
  _fsk_link = true;
  _link_mhz = fMHz;
  state = linkConfig(mesh::Radio::LINK_GFSK);
  if (state == RADIOLIB_ERR_NONE) state = LR2021::setOutputPower(dbm);
  // after each packet in or out, keep the synthesizer running (datasheet 6.3.7): quicker turnarounds
  if (state == RADIOLIB_ERR_NONE) state = setRxTxFallbackMode(RADIOLIB_LR2021_FALLBACK_MODE_FS);
  if (state == RADIOLIB_ERR_NONE) {
    state = setDioIrqConfig(irqDioNum, RADIOLIB_LR2021_IRQ_RX_DONE | RADIOLIB_LR2021_IRQ_TX_DONE |
                                       RADIOLIB_LR2021_IRQ_CRC_ERROR | RADIOLIB_LR2021_IRQ_LEN_ERROR);
  }
  if (state == RADIOLIB_ERR_NONE) state = linkRx();
  if (state != RADIOLIB_ERR_NONE) fskStopInternal();
  return state;
}

int16_t CustomLR2021::linkSetMode(uint8_t mode) {
  if (!isLinkActive()) return RADIOLIB_ERR_WRONG_MODEM;
  if (mode == _link_mode) return RADIOLIB_ERR_NONE;
  int16_t state = LR2021::standby();
  linkCollectStats();
  if (state == RADIOLIB_ERR_NONE) state = linkConfig(mode);
  if (state == RADIOLIB_ERR_NONE) state = linkRx();
  return state;
}

int16_t CustomLR2021::linkSend(const uint8_t* buf, uint8_t len, uint32_t timeoutMs) {
  if (!isLinkActive()) return RADIOLIB_ERR_WRONG_MODEM;
  if (len < 6) return RADIOLIB_ERR_PACKET_TOO_LONG;   // variable-length FLRC: 6 bytes at least (GFSK: kept the same)
  int16_t state = LR2021::standby();
  if (state == RADIOLIB_ERR_NONE) state = linkPacketParams(len);
  if (state == RADIOLIB_ERR_NONE) state = clearTxFifo();
  if (state == RADIOLIB_ERR_NONE) state = writeRadioTxFifo(buf, len);
  if (state == RADIOLIB_ERR_NONE) state = clearIrqState(RADIOLIB_LR2021_IRQ_ALL);
  if (state == RADIOLIB_ERR_NONE) {
    this->mod->setRfSwitchState(Module::MODE_TX);
    state = setTx(0);   // no timeout: the packet ends it
  }
  if (state == RADIOLIB_ERR_NONE) {
    uint32_t start = millis();
    while (!(getIrqStatus() & RADIOLIB_LR2021_IRQ_TX_DONE)) {
      if (millis() - start > timeoutMs) { state = RADIOLIB_ERR_TX_TIMEOUT; break; }
    }
  }
  int16_t rx = linkRx();
  return state != RADIOLIB_ERR_NONE ? state : rx;
}

int CustomLR2021::linkRead(uint8_t* buf, uint8_t max, float* rssi) {
  if (!isLinkActive()) return 0;
  uint32_t irq = getIrqStatus();
  if (!(irq & (RADIOLIB_LR2021_IRQ_RX_DONE | RADIOLIB_LR2021_IRQ_CRC_ERROR | RADIOLIB_LR2021_IRQ_LEN_ERROR))) {
    // every 50 ms: still receiving? A single Rx that ended without a packet leaves the chip in FS, deaf
    if (millis() - _link_check_at >= 50) {
      _link_check_at = millis();
      uint8_t mode = 4;
      uint32_t now_irq = chipStatus(&mode, NULL);
      if (mode != 4 && !(now_irq & (RADIOLIB_LR2021_IRQ_RX_DONE | RADIOLIB_LR2021_IRQ_CRC_ERROR | RADIOLIB_LR2021_IRQ_LEN_ERROR))) {
        _link_rearms++;
        linkRx();
      }
    }
    return 0;
  }
  if (irq & (RADIOLIB_LR2021_IRQ_CRC_ERROR | RADIOLIB_LR2021_IRQ_LEN_ERROR)) {
    linkRx();
    return -1;
  }
  uint16_t len = 0;
  float avg = 0, sync = 0;
  if (_link_mode == mesh::Radio::LINK_GFSK) getGfskPacketStatus(&len, &avg, &sync, NULL, NULL, NULL);
  else getFlrcPacketStatus(&len, &avg, &sync, NULL);
  int n = len > max ? max : len;
  if (n > 0) readRadioRxFifo(buf, n);
  if (rssi) *rssi = sync;
  linkRx();
  return n;
}

int16_t CustomLR2021::rssiSweep(float f0MHz, float stepKHz, uint8_t n, uint32_t dwellUs, int8_t* avg, int8_t* mx, uint32_t* tookUs) {
  int16_t state = standby();
  if (state != RADIOLIB_ERR_NONE) return state;
  // always calibrate first: on 2 Dec every sweep that skipped it (already done for this frequency) read
  // nothing on any channel; the datasheet doesn't say why
  _cal_fsk_mhz = 0;
  state = calibrateFor(f0MHz + stepKHz * n / 2000.0f);
  if (state != RADIOLIB_ERR_NONE) return state;
  _fsk_active = true;
  state = setPacketType(RADIOLIB_LR2021_PACKET_TYPE_GFSK);
  if (state == RADIOLIB_ERR_NONE)
    state = setGfskModulationParams(1600, RADIOLIB_LR2021_GFSK_BPSK_FLRC_OOK_SHAPING_NONE, gfskRxBwCode(19.2f), 4800);
  // each measurement ends in the fallback mode: one that keeps the crystal running (the default, standby
  // on the RC oscillator, stops the counter the clock correction reads)
  if (state == RADIOLIB_ERR_NONE) state = setRxTxFallbackMode(RADIOLIB_LR2021_FALLBACK_MODE_STBY_XOSC);
  uint32_t t0 = micros();
  for (uint8_t i = 0; i < n && state == RADIOLIB_ERR_NONE; i++) {
    state = setRfFrequency((uint32_t)((f0MHz + i * stepKHz / 1000.0f) * 1000000.0f + 0.5f));
    if (state != RADIOLIB_ERR_NONE) break;
    clearIrqState(RADIOLIB_LR2021_IRQ_ALL);
    state = setCca(dwellUs * 32, 0xFF);
    if (state != RADIOLIB_ERR_NONE) break;
    // the chip raises Timeout when the measurement is done (a command sent before that fails)
    uint32_t t1 = micros();
    delayMicroseconds(dwellUs);
    while (!(getIrqStatus() & RADIOLIB_LR2021_IRQ_TIMEOUT) && micros() - t1 < dwellUs + 5000) { }
    float lo = 0, hi = 0, av = 0;
    state = getCcaResult(&lo, &hi, &av);
    avg[i] = (int8_t)(av < -127 ? -127 : av);
    mx[i] = (int8_t)(hi < -127 ? -127 : hi);
  }
  *tookUs = micros() - t0;
  setRxTxFallbackMode(RADIOLIB_LR2021_FALLBACK_MODE_STBY_RC);   // RadioLib's setting
  fskStopInternal();
  return state;
}

int16_t CustomLR2021::fskStopInternal() {
  _fsk_active = false;
  resetActivity();   // the IRQ bits meant other things in GFSK/OOK/FLRC
  uint16_t rx = 0, crc = 0, len = 0, pre = 0, sok = 0, sfail = 0, to = 0;
  if (_fsk_link) {
    _fsk_link = false;
    linkCollectStats();
    setRxTxFallbackMode(RADIOLIB_LR2021_FALLBACK_MODE_STBY_RC);   // RadioLib's setting
  } else if (_fsk_ook) {
    _fsk_ook = false;
    if (getOokRxStats(&rx, &crc, &len) == RADIOLIB_ERR_NONE) {
      _ook_stats_raw.packets += rx; _ook_stats_raw.crc_err += crc; _ook_stats_raw.len_err += len;
    }
    setGain(0);   // automatic gain again
  } else if (getGfskRxStats(&rx, &crc, &len, &pre, &sok, &sfail, &to) == RADIOLIB_ERR_NONE) {
    _fsk_stats_raw.packets += rx; _fsk_stats_raw.len_err += len; _fsk_stats_raw.preambles += pre;
    _fsk_stats_raw.sync_ok += sok; _fsk_stats_raw.sync_fail += sfail;
  }
  int16_t state = LR2021::standby();
  if (_fifo_big) rxFifoBig(false);
  // LoRa again, with RadioLib's cached MeshCore settings
  if (state == RADIOLIB_ERR_NONE) state = setPacketType(RADIOLIB_LR2021_PACKET_TYPE_LORA);
  if (state == RADIOLIB_ERR_NONE) state = setRfFrequency((uint32_t)(freqMHz * 1000000.0f + 0.5f));
  if (state == RADIOLIB_ERR_NONE) state = setSpreadingFactor(spreadingFactor);   // all modulation params
  if (state == RADIOLIB_ERR_NONE) state = setPreambleLength(preambleLengthLoRa);  // all packet params
  if (state == RADIOLIB_ERR_NONE) state = LR2021::setSyncWord(_sync_word);
  clearIrqState(RADIOLIB_LR2021_IRQ_ALL);
  return state;
}

#endif
