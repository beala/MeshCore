#pragma once

#include "CustomLR2021.h"
#include "RadioLibWrappers.h"
#include "../RecentHistory.h"
#include "../DamagedRx.h"
#if defined(CLOCK_CAL) && defined(NRF52_PLATFORM)
#include "../ClockCal.h"
#include <InternalFileSystem.h>
#endif

#ifndef USE_LR2021
#define USE_LR2021
#endif

#ifndef LR2021_RX_BOOST_LEVEL
#define LR2021_RX_BOOST_LEVEL 7
#endif

class CustomLR2021Wrapper : public RadioLibWrapper {
  friend class LR2021Ranging;
public:
  struct TxFault {
    uint32_t at_millis;
    uint32_t irq;          // IRQ status after the transmit
    uint16_t chip_errors;  // error register, when the ERROR IRQ was set
  };
  static const int TX_FAULT_HISTORY = 8;

  struct RxGain {
    uint32_t at_millis;
    uint8_t gain_step;  // AGC gain step G1..G13 (13 = most gain)
    int16_t rssi;       // dBm
    int8_t snr_x4;      // dB * 4
  };
  static const int RX_GAIN_HISTORY = 8;

  // Each packet heard (good or failing its CRC) with its frequency error: how far the transmitter's
  // carrier was from ours. It comes from the sender's crystal, so each radio has its own, for
  // 'get radio.freq' (telling transmitters apart).
  struct RxFreq {
    uint32_t at_millis;
    int32_t err_hz;
    int8_t snr_x4;
    uint8_t hdr;        // the packet's first byte
    int16_t from;       // damaged::sender(): the radio we heard it from, -1 unknown
    uint8_t tag[4];     // the payload's first bytes (an advert: its key)
    bool ok;            // passed its CRC
  };
  static const int RX_FREQ_LOG = 16;

  // What the radio did lately, for 'get radio.log': T sent, R heard, E heard with an error,
  // X a transmit started (arg: header byte << 8 | length; x: failed), K/k a copy link frame sent/heard,
  // S couldn't start receiving, L a listen started (arg: modem + 1), l it ended (arg: ms), C a transmit
  // cut it short, H it was skipped for mesh traffic
  struct RadioEvent {
    uint32_t at_millis;
    char what;
    uint16_t arg;
  };
  static const int RADIO_LOG = 24;

private:
  // IRQ bits that mean a transmit went wrong (a missing TX_DONE is also a fault)
  static constexpr uint32_t TX_FAULT_IRQS = RADIOLIB_LR2021_IRQ_EOL | RADIOLIB_LR2021_IRQ_PA_OCP_OVP |
      RADIOLIB_LR2021_IRQ_ERROR | RADIOLIB_LR2021_IRQ_CMD_ERROR | RADIOLIB_LR2021_IRQ_TIMEOUT;

  // Checks how the last transmit ended. Returns true on a fault, with the IRQ status and, when the
  // ERROR bit is set, the chip error register (which is then cleared). Must run before
  // finishTransmit(), which clears all IRQ flags.
  bool checkTxFault(uint32_t* irq_out, uint16_t* err_out) {
    CustomLR2021* radio = (CustomLR2021 *)_radio;
    uint32_t irq = radio->getIrqStatus();
    uint16_t err = 0;
    bool fault = !(irq & RADIOLIB_LR2021_IRQ_TX_DONE) || (irq & TX_FAULT_IRQS);
    if (fault && (irq & RADIOLIB_LR2021_IRQ_ERROR)) {
      // ERROR is a summary bit; the cause is in the chip's error register
      int16_t state = radio->getErrors(&err);
      if (state == RADIOLIB_ERR_NONE) {
        radio->clearErrors();
      } else {
        MESH_DEBUG_PRINTLN("LR2021:   getErrors failed (%d)", state);
      }
    }
    *irq_out = irq;
    *err_out = err;
    return fault;
  }

#ifdef MESH_DEBUG
  // Logs a TX fault: the fault IRQs, a missing TX_DONE, and the decoded chip errors.
  static void logTxFault(uint32_t irq, uint16_t err) {
    static const struct { uint32_t bit; const char* name; } irqFaults[] = {
      { RADIOLIB_LR2021_IRQ_EOL,        "EOL" },
      { RADIOLIB_LR2021_IRQ_PA_OCP_OVP, "PA_OCP_OVP" },
      { RADIOLIB_LR2021_IRQ_ERROR,      "ERROR" },
      { RADIOLIB_LR2021_IRQ_CMD_ERROR,  "CMD_ERROR" },
      { RADIOLIB_LR2021_IRQ_TIMEOUT,    "TIMEOUT" },
    };
    static const char* const errNames[16] = {
      "HF_XOSC_START", "LF_XOSC_START", "PLL_LOCK", "LF_RC_CALIB",
      "HF_RC_CALIB", "PLL_CALIB", "AAF_CALIB", "IMG_CALIB",
      "CHIP_BUSY", "RXFREQ_NO_FE_CAL", "MEAS_UNIT_ADC_CALIB", "PA_OFFSET_CALIB",
      "PPF_CALIB", "SRC_CALIB", "SRC_SATURATION_CALIB", "SRC_TOLERANCE_CALIB",
    };
    MESH_DEBUG_PRINTLN("LR2021: TX fault, irq=0x%08lX", (unsigned long)irq);
    if (!(irq & RADIOLIB_LR2021_IRQ_TX_DONE)) MESH_DEBUG_PRINTLN("LR2021:   TX_DONE not set");
    for (auto& f : irqFaults) {
      if (irq & f.bit) MESH_DEBUG_PRINTLN("LR2021:   %s", f.name);
    }
    if (err) {
      MESH_DEBUG_PRINTLN("LR2021:   chip errors=0x%04X", err);
      for (int i = 0; i < 16; i++) {
        if (err & (1u << i)) MESH_DEBUG_PRINTLN("LR2021:     %s", errNames[i]);
      }
    }
  }
#endif

  static const int REPLY_MAX = 140;  // CLI replies go into a 166 byte buffer, after an optional prefix

  // eg. "> 3 since boot: 12s OCP; 95s ERR=0004; 300s NODONE,TIMEOUT"
  void formatTxFaults(char* reply) const {
    if (_tx_faults.total() == 0) {
      strcpy(reply, "> no TX faults since boot");
      return;
    }
    int n = sprintf(reply, "> %lu since boot:", (unsigned long)_tx_faults.total());
    uint32_t now = millis();
    for (int i = 0; i < _tx_faults.count(); i++) {
      const TxFault& f = _tx_faults.get(i);
      char entry[64];
      int e = sprintf(entry, "%s %lus ", i == 0 ? "" : ";", (unsigned long)((now - f.at_millis) / 1000));
      const char* sep = "";
      if (!(f.irq & RADIOLIB_LR2021_IRQ_TX_DONE)) { e += sprintf(&entry[e], "%sNODONE", sep); sep = ","; }
      if (f.irq & RADIOLIB_LR2021_IRQ_PA_OCP_OVP) { e += sprintf(&entry[e], "%sOCP", sep); sep = ","; }
      if (f.irq & RADIOLIB_LR2021_IRQ_ERROR)      { e += sprintf(&entry[e], "%sERR=%04X", sep, f.chip_errors); sep = ","; }
      if (f.irq & RADIOLIB_LR2021_IRQ_CMD_ERROR)  { e += sprintf(&entry[e], "%sCMD", sep); sep = ","; }
      if (f.irq & RADIOLIB_LR2021_IRQ_TIMEOUT)    { e += sprintf(&entry[e], "%sTIMEOUT", sep); sep = ","; }
      if (f.irq & RADIOLIB_LR2021_IRQ_EOL)        { e += sprintf(&entry[e], "%sEOL", sep); sep = ","; }
      if (n + e > REPLY_MAX) break;
      strcpy(&reply[n], entry);
      n += e;
    }
  }

  // eg. "> G13 -112dBm -6.5dB 4s; G9 -71dBm 9.2dB 31s"
  void formatRxGains(char* reply) const {
    if (_rx_gains.count() == 0) {
      strcpy(reply, "> no packets received yet");
      return;
    }
    strcpy(reply, ">");
    int n = 1;
    uint32_t now = millis();
    for (int i = 0; i < _rx_gains.count(); i++) {
      const RxGain& g = _rx_gains.get(i);
      char entry[64];
      int e = sprintf(entry, "%s G%u %ddBm %.1fdB %lus", i == 0 ? "" : ";", g.gain_step, g.rssi,
                      g.snr_x4 / 4.0f, (unsigned long)((now - g.at_millis) / 1000));
      if (n + e > REPLY_MAX) break;
      strcpy(&reply[n], entry);
      n += e;
    }
  }

public:
  CustomLR2021Wrapper(CustomLR2021& radio, mesh::MainBoard& board) : RadioLibWrapper(radio, board) { }

  void setParams(float freq, float bw, uint8_t sf, uint8_t cr) override {
    auto r = (CustomLR2021 *)_radio;
    // LR2021 only accepts RF/modulation config commands while in STANDBY mode.
    // Re-configuring while in continuous RX gets silently rejected (-706),
    // which broke hot frequency changes over BLE.
    int16_t status = r->standby();
    if (status != RADIOLIB_ERR_NONE) { MESH_DEBUG_PRINTLN("CustomLR2021Wrapper: standby() -> %d", status); }
    if ((status = r->setFrequency(freq)) != RADIOLIB_ERR_NONE) { MESH_DEBUG_PRINTLN("CustomLR2021Wrapper: setFrequency() -> %d", status); }
    if ((status = r->setSpreadingFactor(sf)) != RADIOLIB_ERR_NONE) { MESH_DEBUG_PRINTLN("CustomLR2021Wrapper: setSpreadingFactor() -> %d", status); }
    if ((status = r->setBandwidth(bw)) != RADIOLIB_ERR_NONE) { MESH_DEBUG_PRINTLN("CustomLR2021Wrapper: setBandwidth() -> %d", status); }
    if ((status = r->setCodingRate(cr)) != RADIOLIB_ERR_NONE) { MESH_DEBUG_PRINTLN("CustomLR2021Wrapper: setCodingRate() -> %d", status); }
    updatePreamble(sf);
    // internal idle() sets STATE_IDLE, which triggers a startReceive() on the next loop
    status = applySideDetectorConfig();
    if (status != RADIOLIB_ERR_NONE) { MESH_DEBUG_PRINTLN("CustomLR2021Wrapper: applySideDetectorConfig() -> %d", status); }
    PacketMillis pm = calcMaxPacketMillis(sf, bw, cr, preambleLengthForSF(sf));
    r->setPreambleMillis(pm.preambleMillis);      // pure in-memory setters, no standby needed
    r->setMaxPayloadMillis(pm.payloadMillis);

  }

  bool configSideDetectors(const uint8_t* sideDetSFs, uint8_t num, float bw) override {
    LR2021LoRaSideDetector_t tmp[3] = {};
    uint8_t sf = getSpreadingFactor();

    if (sf >= 10 && num > 1) { return false; }  // only 1 side detector allowed when primary SF >= 10
    for (int i = 0; i < num; i++) {
      if (sideDetSFs[i] > 12 || sideDetSFs[i] < 5) { return false; }  // must be valid SF
      if (sideDetSFs[i] <= sf) { return false; }  // must be < primary SF
      if (sideDetSFs[i] > sf + 4) { return false; }  // span must not be > 4

      tmp[i].sf = sideDetSFs[i];
      float tSym = calcTsym(tmp[i].sf, bw);
      if (tSym >= 16.0f) {
        tmp[i].ldro = true;
      } else {
        tmp[i].ldro = false; 
      }
      tmp[i].invertIQ = false;
      tmp[i].syncWord = 0x12;
    }
    int16_t status = ((CustomLR2021 *)_radio)->setSideDetector(tmp, num);
    RadioLibWrapper::idle(); // trigger startReceive()
    MESH_DEBUG_PRINTLN("setSideDetector() returned %d", status);

    if (status == RADIOLIB_ERR_NONE) {
      for (int i = 0; i < num; i++) { _sideDet[i] = tmp[i]; }
      _numSideDet = num;
    } else {
      return false;
    }
    
    return true;
  }

  int16_t applySideDetectorConfig() {
    int16_t status = ((CustomLR2021 *)_radio)->setSideDetector(_sideDet, _numSideDet);
    RadioLibWrapper::idle(); // trigger startReceive()
    return status;
  }

  float calcTsym(uint8_t sf, float bw) {
    float tSym = (float)(uint32_t(1) << sf) / (float)bw;
    return tSym;
  }

  bool lastRxHadCRC() override {
    bool crc = true;
    ((CustomLR2021 *)_radio)->getLoRaRxHeaderInfo(NULL, &crc);
    return crc;
  }
  bool isReceivingPacket() override {
    return ((CustomLR2021 *)_radio)->isReceiving();
  }

  // Before a transmit: is the mesh channel busy? During an FSK listen or the clone link the radio is
  // on another frequency and modem, where the IRQ flags and RSSI say nothing about the mesh, and a
  // noisy band held transmits back. Nothing of the mesh can be heard then: send (it ends the listen).
  bool isReceiving() override {
    if (_link_up || ((CustomLR2021 *)_radio)->isFskActive()) return false;
    return RadioLibWrapper::isReceiving();
  }

  float getCurrentRSSI() override {
    float rssi = -110;
    ((CustomLR2021 *)_radio)->getRssiInst(&rssi);
    return rssi;
  }

  bool startSendRaw(const uint8_t* bytes, int len) override {
    bool ok = RadioLibWrapper::startSendRaw(bytes, len);
    _last_tx_len = len;
    logEvent(ok ? 'X' : 'x', (uint16_t)((len > 0 ? bytes[0] : 0) << 8 | (len & 0xFF)));   // header byte, length
    return ok;
  }

  void onSendFinished() override {
    uint32_t irq;
    uint16_t err;
    if (checkTxFault(&irq, &err)) {  // must run before finishTransmit() clears all IRQ flags
      _tx_faults.add({ (uint32_t)millis(), irq, err });
    #ifdef MESH_DEBUG
      logTxFault(irq, err);
    #endif
    }
    RadioLibWrapper::onSendFinished();
    logEvent('T', 0);
    holdForRepeats(_last_tx_len, true);   // stay on the mesh for the repeats of what was sent
    _radio->setPreambleLength(preambleLengthForSF(getSpreadingFactor())); // overcomes weird issues with small and big pkts
    if (_fsk_side_pending) {   // the transmit ended an FSK listen
      _fsk_side_pending = false;
      applySideDetectorConfig();
    }
  }

  int recvRaw(uint8_t* bytes, int sz) override {
    CustomLR2021* r = (CustomLR2021 *)_radio;
    if (_link_up) return 0;   // the radio is on the clone link
    if (_fsk_state != FSK_IDLE) {   // the radio is away (or about to go) on an FSK listen
      fskTick();
      if (_fsk_state == FSK_LISTENING) return 0;
    }
    bool scan_pkt = r->isScanning() && isIrqPending();
    uint32_t errs = getPacketsRecvErrors();
    uint32_t prev_sum = _last_rx_sum;
    bool was_rx = isInRecvMode();
    bool had_irq = isIrqPending();
    int len = RadioLibWrapper::recvRaw(bytes, sz);
    if (had_irq) r->resetActivity();   // that packet is over: its flags were cleared with the read
    if (len > 0) logEvent('R', len);
    else if (getPacketsRecvErrors() != errs) logEvent('E', 0);
    if (!isInRecvMode() && !was_rx) logEvent('S', 0);
    _scan_cached = false;
    if (len > 0) holdForRepeats(len, false);   // more copies (repeats) may follow
    // a packet that failed its CRC, unless it's the last one's bytes left behind by a bad header
    bool bad = len == 0 && getPacketsRecvErrors() != errs && _last_rx_sum != prev_sum;
    if (len > 0 || scan_pkt || bad) {
      uint8_t step = 0, hlen = 0;
      int32_t ferr = 0;
      bool got = r->readLastStatus(&step, &ferr, &hlen) == RADIOLIB_ERR_NONE;
      if (len > 0 && got && step >= 1 && step <= 13) {
        _last_gain_step = step;
      } else {
        _last_gain_step = -1;
      }
      if (got && (len > 0 || bad)) noteFreq(bytes, len > 0 ? len : (hlen < sz ? hlen : sz), ferr, len > 0);
      _last_ferr = ferr;
      _last_ferr_ok = got && (len > 0 || bad);
      if (bad && got) { _dmg_ferr_new = ferr; _dmg_ferr_new_ok = true; }   // the packet kept as damaged
      if (scan_pkt) {
        // The scan parks after RxDone; read what belongs to this packet, then let it carry on.
        _scan_rssi = r->getRSSI();
        _scan_snr = r->getSNR();
        _scan_cached = true;
        uint8_t hit = 0;
        if (r->scanResume(&hit) != RADIOLIB_ERR_NONE) {
          _scan_restarts++;
          _scan_resume_fail++;
          idle();     // the next recvRaw() starts the scan again
        }
        if (hit != 0 && hit != 0xFF) {   // another network's packet: never give it to the mesh
          if (len > 0) {
            n_recv--;
            pushSide(bytes, len, _scan_rssi, _scan_snr);
          }
          _scan_cached = false;
          return 0;
        }
      }
      if (len > 0 && _last_gain_step > 0) {
        _rx_gains.add({ (uint32_t)millis(), (uint8_t)_last_gain_step, (int16_t)getLastRSSI(), (int8_t)(getLastSNR() * 4) });
        MESH_DEBUG_PRINTLN("LR2021: RX gain step G%u", _last_gain_step);
      }
    }
    return len;
  }

  // ---- Second network (on-chip scanner) ----
  bool setSideListen(float freq, float bw, uint8_t sf, uint8_t cr, uint8_t sync, uint8_t preamble) override {
    CustomLR2021* r = (CustomLR2021 *)_radio;
    CustomLR2021::ScanChannel ch = { freq, bw, sf, cr, preamble, sync };
    if (!r->setScanChannels(&ch, 1)) return false;
    if (!r->isScanLoaded()) {
      // the scanner replaces Semtech's patch in PRAM, which only a chip reset clears
      r->setScanBlob(true);
      reinitRadio();
      if (!r->isScanLoaded()) {
        r->setScanChannels(NULL, 0);
        r->setScanBlob(false);
        reinitRadio();
        return false;
      }
    }
    idle();   // restart receive as a scan
    return true;
  }

  void stopSideListen() override {
    CustomLR2021* r = (CustomLR2021 *)_radio;
    r->setScanChannels(NULL, 0);
    if (r->wantsScanBlob()) {
      r->setScanBlob(false);   // put Semtech's patch back
      reinitRadio();
    }
    _side_head = _side_count = 0;
  }

  bool isSideListening() const override {
    CustomLR2021* r = (CustomLR2021 *)_radio;
    return r->isScanLoaded() && r->getScanChannelCount() > 0;
  }

  int recvSide(uint8_t* bytes, int sz, float* rssi, float* snr) override {
    if (_side_count == 0) return 0;
    const SidePacket& p = _side[_side_head];
    int len = p.len < sz ? p.len : sz;
    memcpy(bytes, p.data, len);
    if (rssi) *rssi = p.rssi;
    if (snr) *snr = p.snr_x4 / 4.0f;
    _side_head = (_side_head + 1) % SIDE_QUEUE;
    _side_count--;
    return len;
  }

  // ---- FSK listen (weather sensors) ----
  bool startFskListen(const FskListen& cfg, uint32_t ms) override {
    if (cfg.pkt_len == 0 || (cfg.pkt_len > FSK_MAX_LEN && cfg.pkt_len != FSK_BIG_LEN)) return false;
    if (cfg.modem == MODEM_GFSK && (cfg.sync_len == 0 || cfg.sync_len > 8)) return false;
    if (cfg.modem > MODEM_OOK) return false;
    if (cfg.modem == MODEM_OOK && (cfg.sync_len > 4 || cfg.ook_pattern_bits < 2 || cfg.ook_pattern_bits > 16)) return false;
    if (_fsk_state == FSK_LISTENING) endFskListen();
#if defined(CLOCK_CAL) && defined(NRF52_PLATFORM)
    _cc_listen = false;   // a clock window sets it again after this returns
#endif
    _fsk_cfg = cfg;
    _fsk_end = millis() + ms;
    _fsk_ran = 0;
    _fsk_state = FSK_WAITING;
    return true;
  }

  void stopFskListen() override {
    if (_fsk_state == FSK_LISTENING) endFskListen();
    _fsk_state = FSK_IDLE;
  }

#ifdef FISB_BENCH_TX
  // Bench only: one GFSK packet (CustomLR2021::benchFskTx), then mesh receive again
  int16_t benchFskTx(float freq, float kbps, float dev, const uint8_t* sync, uint8_t syncLen, uint8_t syncBits,
                     const uint8_t* data, uint16_t len) {
    stopFskListen();
    int16_t st = ((CustomLR2021 *)_radio)->benchFskTx(freq, kbps, dev, sync, syncLen, syncBits, data, len);
    clearIrqPending();
    applySideDetectorConfig();
    idle();
    return st;
  }
  int16_t benchOokTx(float freq, uint32_t bps, const uint8_t* chips, uint16_t len) {
    stopFskListen();
    int16_t st = ((CustomLR2021 *)_radio)->benchOokTx(freq, bps, chips, len);
    clearIrqPending();
    applySideDetectorConfig();
    idle();
    return st;
  }
#endif

  int fskListenState() const override { return _fsk_state; }
  uint32_t lastFskListenMillis() const override { return _fsk_ran; }

  int recvFsk(uint8_t* bytes, int sz, float* rssi) override {
    if (_fsk_big_len) {   // a long frame (cut to sz if bytes is shorter)
      int len = _fsk_big_len < sz ? _fsk_big_len : sz;
      memcpy(bytes, _fsk_big, len);
      if (rssi) *rssi = _fsk_big_rssi;
      _fsk_big_len = 0;
      return len;
    }
    if (_fsk_count == 0) return 0;
    const FskPacket& p = _fsk_q[_fsk_head];
    int len = p.len < sz ? p.len : sz;
    memcpy(bytes, p.data, len);
    if (rssi) *rssi = p.rssi;
    _fsk_head = (_fsk_head + 1) % FSK_QUEUE;
    _fsk_count--;
    return len;
  }

  // ---- link (copying a radio): GFSK, then FLRC if the other end is an LR2021 too ----
  uint8_t linkModes() const override { return (1 << LINK_GFSK) | (1 << LINK_FLRC); }
  bool linkSetMode(uint8_t mode) override {
    if (!_link_up) return false;
    return ((CustomLR2021 *)_radio)->linkSetMode(mode) == RADIOLIB_ERR_NONE;
  }
  bool linkStart(float freq, int8_t dbm) override {
    stopFskListen();
    CustomLR2021* r = (CustomLR2021 *)_radio;
    if (r->linkStart(freq, dbm) != RADIOLIB_ERR_NONE) {
      idle();
      return false;
    }
    clearIrqPending();
    _link_up = true;
    return true;
  }

  // the link's frames other than data go in the radio log too: K sent, k heard (arg: type << 8 | length)
  bool linkSend(const uint8_t* bytes, int len) override {
    if (!_link_up || len < 6 || len > 255) return false;
    bool ok = ((CustomLR2021 *)_radio)->linkSend(bytes, (uint8_t)len, 20) == RADIOLIB_ERR_NONE;
    if (bytes[2] != 3 || !ok) logEvent(ok ? 'K' : 'F', (uint16_t)(bytes[2] << 8 | (len & 0xFF)));
    return ok;
  }

  int linkRecv(uint8_t* bytes, int sz, float* rssi) override {
    if (!_link_up) return 0;
    int n = ((CustomLR2021 *)_radio)->linkRead(bytes, (uint8_t)(sz > 255 ? 255 : sz), rssi);
    if (n > 2 && bytes[2] != 3) logEvent('k', (uint16_t)(bytes[2] << 8 | (n & 0xFF)));
    else if (n < 0) logEvent('E', 0);
    return n > 0 ? n : 0;
  }

  void linkStats(uint32_t* ok, uint32_t* bad, uint32_t* restarts) const override {
    ((CustomLR2021 *)_radio)->linkStats(ok, bad);
    *restarts = ((CustomLR2021 *)_radio)->linkRearms();
  }
  void linkStop() override {
    if (!_link_up) return;
    _link_up = false;
    ((CustomLR2021 *)_radio)->fskStop();   // LoRa with MeshCore's settings again
    clearIrqPending();
    applySideDetectorConfig();             // side detectors, then receive (via idle())
  }

  void loop() override {
#if defined(CLOCK_CAL) && defined(NRF52_PLATFORM)
    ccLoop();
#endif
    if (_link_up) return;
    if (_fsk_state != FSK_IDLE) {
      fskTick();
      if (_fsk_state == FSK_LISTENING) return;   // no noise floor sampling or scan checks meanwhile
    }
    if (isSideListening()) {
      // no noise floor sampling while the radio hops between networks
      if (millis() - _scan_check_at >= 1000) {
        _scan_check_at = millis();
        checkScan();
      }
      return;
    }
    RadioLibWrapper::loop();
  }

  int getLastGainStep() const override { return _last_gain_step; }

  bool getLastFreqError(int32_t* hz) const override { if (_last_ferr_ok) *hz = _last_ferr; return _last_ferr_ok; }
  int takeDamaged(float* snr, float* rssi) override {
    int n = RadioLibWrapper::takeDamaged(snr, rssi);
    if (n > 0) { _dmg_ferr = _dmg_ferr_new; _dmg_ferr_ok = _dmg_ferr_new_ok; _dmg_ferr_new_ok = false; }
    return n;
  }
  bool getDamagedFreqError(int32_t* hz) const override { if (_dmg_ferr_ok) *hz = _dmg_ferr; return _dmg_ferr_ok; }

#if defined(CLOCK_CAL) && defined(NRF52_PLATFORM)
  // Clock correction: every 10 s the clock's rate trim = -(device clock vs truth)
  void clockTick(mesh::RTCClock& rtc) override {
    _cc_rtc = &rtc;
    uint32_t now = millis();
    if (now - _cc_trim_at < 10000) return;
    _cc_trim_at = now;
    int32_t err;
    if (ccError(&err)) rtc.setRateTrim(-err);
  }
#endif

  // Companion/remote CLI: recent TX faults and AGC gain steps. Replies list the newest entries
  // first, as many as fit in REPLY_MAX characters.
  bool handleCommand(const char* command, uint32_t sender_timestamp, char* reply) override {
#if defined(CLOCK_CAL) && defined(NRF52_PLATFORM)
    if (ccCommand(command, reply)) return true;
#endif
#if defined(CLOCK_CAL_TEST) && defined(NRF52_PLATFORM)
    // Clock calibration bench test: '> pre mode_before mode_after | rtc ts lat | rtc ts lat' for
    // timestamp index 0 (TX done) and 1 (RX done). rtc = RTC1 COUNTER (24 bit, the FreeRTOS tick that
    // millis() counts) at the moment it ticked; ts = radio crystal ticks from the event to the request;
    // lat = CPU cycles (64 MHz) from seeing the tick to the read returning, best of 4.
    // 'set clk.ts init' sets the sources again.
    if (strncmp(command, "set clk.src ", 12) == 0) {   // 'set clk.src <index> <source>': one timestamp source
      int idx = 0, src = 0;
      if (sscanf(&command[12], "%d %d", &idx, &src) != 2 || idx < 0 || idx > 2 || src < 0 || src > 4) {
        strcpy(reply, "Error: set clk.src <0-2> <0-4>");
        return true;
      }
      if (!_clk_init) clkInit();
      int16_t st = ((CustomLR2021 *)_radio)->setTimestampSrc((uint8_t)idx, (uint8_t)src);
      sprintf(reply, "> %d", st);
      return true;
    }
    if (strcmp(command, "get clk.ts") == 0 || strcmp(command, "set clk.ts init") == 0) {
      CustomLR2021* r = (CustomLR2021 *)_radio;
      if (!_clk_init || command[0] == 's') clkInit();
      uint8_t m0 = 0, m1 = 0;
      r->chipStatus(&m0, NULL);
      int n = sprintf(reply, "> %lu %u", (unsigned long)NRF_RTC1->PRESCALER, m0);
      uint32_t best_rtc[2], best_ts[2], best_lat[2];
      for (int idx = 0; idx < 2; idx++) {
        best_lat[idx] = 0xFFFFFFFF;
        for (int k = 0; k < 4; k++) {
          uint32_t ts = 0, lat = 0;
          uint32_t c = clkSample(idx, &ts, &lat);
          if (lat < best_lat[idx]) { best_lat[idx] = lat; best_rtc[idx] = c; best_ts[idx] = ts; }
        }
      }
      r->chipStatus(&m1, NULL);
      n += sprintf(&reply[n], " %u", m1);
      for (int idx = 0; idx < 2; idx++) {
        n += sprintf(&reply[n], " | %lu %lu %lu", (unsigned long)best_rtc[idx], (unsigned long)best_ts[idx],
                     (unsigned long)best_lat[idx]);
      }
      return true;
    }
    // FLEX pager test: 'set flex <MHz> <sync hex> <minutes> [rxbw kHz] [np|lp] [big]' (big: 48 bytes, read with 'get flex.big <n>'; (np: no preamble detection, lp: long preamble mode) listens at 1600 bit/s, +/-4.8 kHz,
    // 8 bytes after the sync word; 'set flex off'; 'get flex.log [since]': '> total;seq rtc ts_sync
    // ts_free rssi hex'; 'get flex.stat'
    if (strncmp(command, "set flex ", 9) == 0) {
      if (strcmp(&command[9], "off") == 0) {
        stopFskListen();
        _flex_on = false;
        strcpy(reply, "OK");
        return true;
      }
      char* e;
      FskListen cfg;
      memset(&cfg, 0, sizeof(cfg));
      cfg.freq = strtod(&command[9], &e);
      while (*e == ' ') e++;
      int sl = 0;
      while (sl < 8 && isxdigit((unsigned char)e[0]) && isxdigit((unsigned char)e[1])) {
        char h[3] = { e[0], e[1], 0 };
        cfg.sync[sl++] = (uint8_t)strtoul(h, NULL, 16);
        e += 2;
      }
      uint32_t mins = strtoul(e, &e, 10);
      float bw = strtod(e, &e);
      while (*e == ' ') e++;
      cfg.no_preamble = strncmp(e, "np", 2) == 0;   // 'np': no preamble detection, the sync word alone
      bool lp = strncmp(e, "lp", 2) == 0;          // 'lp': long preamble mode, preamble then sync detection
      ((CustomLR2021 *)_radio)->fsk_long_preamble = lp;
      if (cfg.freq < 150 || sl == 0 || mins == 0) { strcpy(reply, "Error: set flex <MHz> <sync hex> <minutes> [rxbw]"); return true; }
      cfg.modem = MODEM_GFSK;
      cfg.kbps = 1.6f;
      cfg.dev_khz = 4.8f;
      cfg.rxbw_khz = bw > 0 ? bw : 19.2f;
      cfg.sync_len = sl;
      cfg.pkt_len = strstr(e, "big") ? 48 : 8;   // 'big': 48 bytes, through the frame's first data block
      _flex_len = (uint8_t)cfg.pkt_len;
      if (!_clk_init) clkInit();
      _flex_on = true;
      bool ok = startFskListen(cfg, mins * 60000UL);
      sprintf(reply, ok ? "OK, %d sync bytes, rxbw %.1f%s" : "Error: listen refused", sl, cfg.rxbw_khz, cfg.no_preamble ? ", no preamble" : lp ? ", long preamble" : "");
      return true;
    }
    // GPS pulses: 'get pps [since]' -> '> total;seq rtc;...' (starts capturing on first use)
    if (strncmp(command, "get pps", 7) == 0) {
      PpsLog& l = ppsLog();
      if (!_pps_on) {
        pinMode(31, INPUT);
        attachInterrupt(digitalPinToInterrupt(31), ppsIsr, RISING);
        _pps_on = true;
      }
      uint32_t total = l.total;
      uint32_t since = command[7] == ' ' ? strtoul(&command[8], NULL, 10) : 0;
      uint32_t first = total > 32 ? total - 32 : 0;
      int n = sprintf(reply, "> %lu", (unsigned long)total);
      for (uint32_t s = since > first ? since : first; s < total; s++) {
        char entry[24];
        int k = sprintf(entry, ";%lu %lu", (unsigned long)s, (unsigned long)l.rtc[s % 32]);
        if (n + k > REPLY_MAX) break;
        strcpy(&reply[n], entry);
        n += k;
      }
      return true;
    }
    if (strcmp(command, "get flex.stat") == 0) {
      sprintf(reply, "> on %d state %u frames %lu fsk packets %lu listens %lu fail %lu cut %lu",
              _flex_on, _fsk_state, (unsigned long)_flex_total, (unsigned long)_fsk_packets,
              (unsigned long)_fsk_listens, (unsigned long)_fsk_fail, (unsigned long)_fsk_cut);
      return true;
    }
    if (strncmp(command, "get flex.big ", 13) == 0) {   // one frame's 48 bytes: '> total;seq rssi hex' (the oldest kept from <seq> on)
      uint32_t since = strtoul(&command[13], NULL, 10);
      uint32_t first = _flex_total > FLEX_LOG ? _flex_total - FLEX_LOG : 0;
      uint32_t s = since > first ? since : first;
      int n = sprintf(reply, "> %lu", (unsigned long)_flex_total);
      if (s < _flex_total) {
        const FlexRec& f = _flex_log[s % FLEX_LOG];
        n += sprintf(&reply[n], ";%lu %d ", (unsigned long)s, f.rssi);
        for (int i = 0; i < 48; i++) n += sprintf(&reply[n], "%02x", f.d[i]);
      }
      return true;
    }
    if (strncmp(command, "get flex.log", 12) == 0) {
      uint32_t since = command[12] == ' ' ? strtoul(&command[13], NULL, 10) : 0;
      int n = sprintf(reply, "> %lu", (unsigned long)_flex_total);
      uint32_t first = _flex_total > FLEX_LOG ? _flex_total - FLEX_LOG : 0;
      for (uint32_t s = since > first ? since : first; s < _flex_total; s++) {
        const FlexRec& f = _flex_log[s % FLEX_LOG];
        char entry[72];
        int k = snprintf(entry, sizeof(entry), ";%lu %lu %lu %lu %d %02x%02x%02x%02x%02x%02x%02x%02x", (unsigned long)s,
                         (unsigned long)f.rtc, (unsigned long)f.ts_sync, (unsigned long)f.ts_free, f.rssi,
                         f.d[0], f.d[1], f.d[2], f.d[3], f.d[4], f.d[5], f.d[6], f.d[7]);
        if (n + k > REPLY_MAX) break;
        strcpy(&reply[n], entry);
        n += k;
      }
      return true;
    }
#endif
    if (strcmp(command, "get radio.faults") == 0) {
      formatTxFaults(reply);
      return true;
    }
    if (strncmp(command, "get radio.freq", 14) == 0) {   // [since]: entries after that number, oldest first
      formatRxFreqs(reply, command[14] == ' ' ? strtoul(&command[15], NULL, 10) : 0);
      return true;
    }
    if (strcmp(command, "get radio.agc") == 0) {
      formatRxGains(reply);
      return true;
    }
    if (strcmp(command, "get radio.log") == 0) {   // newest first, ms before now
      uint32_t now = millis();
      int n = sprintf(reply, ">");
      for (int i = 0; i < _radio_log.count(); i++) {
        const RadioEvent& e = _radio_log.get(i);
        char entry[24];
        int k = e.arg ? sprintf(entry, " %lu%c%u", (unsigned long)(now - e.at_millis), e.what, (unsigned)e.arg)
                      : sprintf(entry, " %lu%c", (unsigned long)(now - e.at_millis), e.what);
        if (n + k > REPLY_MAX) break;
        strcpy(&reply[n], entry);
        n += k;
      }
      return true;
    }
    if (strcmp(command, "get radio.chip") == 0) {
      uint8_t mode = 0, pkt = 0xFF;
      uint32_t irq = ((CustomLR2021 *)_radio)->chipStatus(&mode, &pkt);
      static const char* modes[] = { "sleep", "standby RC", "standby XOSC", "FS", "Rx", "Tx", "?", "?" };
      int32_t hold = (int32_t)(_fsk_hold_until - millis());
      float rssi = 0;
      ((CustomLR2021 *)_radio)->getRssiInst(&rssi);
      sprintf(reply, "> chip %s, packet type %u, irq %08lx, %d dBm; wrapper %s%s, listen %u, hold %ld ms",
              modes[mode & 7], pkt, (unsigned long)irq, (int)rssi, isInRecvMode() ? "rx" : "not rx", isIrqPending() ? " +irq" : "",
              _fsk_state, (long)(hold > 0 ? hold : 0));
      return true;
    }
    if (strcmp(command, "get radio.counts") == 0) {
      sprintf(reply, "> rx %lu ok %lu errors, tx %lu, other network %lu",
              (unsigned long)getPacketsRecv(), (unsigned long)getPacketsRecvErrors(), (unsigned long)getPacketsSent(),
              (unsigned long)_side_heard);
      return true;
    }
    if (strcmp(command, "get radio.scan.restarts") == 0) {
      sprintf(reply, "> %lu restarts: %lu lost hook, %lu stuck, %lu resume failed; %lu packets read without IRQ",
              (unsigned long)_scan_restarts, (unsigned long)_scan_unhooked, (unsigned long)_scan_stuck,
              (unsigned long)_scan_resume_fail, (unsigned long)_scan_missed_irq);
      return true;
    }
    if (strcmp(command, "get radio.scan") == 0) {
      formatScan(reply);
      return true;
    }
    if (strcmp(command, "get radio.fsk.rx") == 0) {
      CustomLR2021::FskStats f = ((CustomLR2021 *)_radio)->fskStats();
      sprintf(reply, "> receiver: %lu packets, %lu length errors, %lu preambles, %lu sync ok, %lu sync fail",
              (unsigned long)f.packets, (unsigned long)f.len_err, (unsigned long)f.preambles,
              (unsigned long)f.sync_ok, (unsigned long)f.sync_fail);
      return true;
    }
    if (strcmp(command, "get radio.ook.rx") == 0) {
      CustomLR2021::OokStats o = ((CustomLR2021 *)_radio)->ookStats();
      sprintf(reply, "> ADS-B receiver: %lu packets, %lu parity errors, %lu length errors, noise %d dBm; %lu bad ones read",
              (unsigned long)o.packets, (unsigned long)o.crc_err, (unsigned long)o.len_err,
              (int)((CustomLR2021 *)_radio)->adsbNoise(), (unsigned long)_fsk_bad);
      return true;
    }
    if (strcmp(command, "get radio.fsk") == 0) {
      sprintf(reply, "> FSK listens %lu (%lu ms, %lu cut short by a transmit, %lu failed to start, %lu skipped for mesh traffic), %lu packets, %lu dropped",
              (unsigned long)_fsk_listens, (unsigned long)_fsk_total_ms, (unsigned long)_fsk_cut,
              (unsigned long)_fsk_fail, (unsigned long)_fsk_held, (unsigned long)_fsk_packets, (unsigned long)_fsk_dropped);
      return true;
    }
    return false;
  }

  // the most recent TX faults since boot (newest first via get(0))
  const RecentHistory<TxFault, TX_FAULT_HISTORY>& getTxFaults() const { return _tx_faults; }

  // gain step, RSSI and SNR of the most recent received packets (newest first via get(0))
  const RecentHistory<RxGain, RX_GAIN_HISTORY>& getRxGains() const { return _rx_gains; }

  float getLastRSSI() const override { return _scan_cached ? _scan_rssi : ((CustomLR2021 *)_radio)->getRSSI(); }
  float getLastSNR() const override { return _scan_cached ? _scan_snr : ((CustomLR2021 *)_radio)->getSNR(); }

  uint8_t getSpreadingFactor() const override { return ((CustomLR2021 *)_radio)->getSpreadingFactor(); }
  
  bool supportsRxBoostedGain() const override { return true; }
  bool setRxBoostedGainMode(bool en) override {
    ((CustomLR2021 *)_radio)->standby(); // LR2021 must be in standby to accept setRxBoostedGainMode
    int16_t status = ((CustomLR2021 *)_radio)->setRxBoostedGainMode(en ? LR2021_RX_BOOST_LEVEL: 0);
    RadioLibWrapper::idle(); // trigger startReceive()
    return status == RADIOLIB_ERR_NONE;
  }

  // The generic doResetAGC() only calls sleep(), and nothing wakes the LR2021 again,
  // so every later command times out (-705) until reboot.
  void doResetAGC() override {
    int16_t state = ((CustomLR2021 *)_radio)->resetAGC();
    if (state != RADIOLIB_ERR_NONE) {
      MESH_DEBUG_PRINTLN("LR2021: AGC reset failed (%d)", state);
    }
  }

  bool getRxBoostedGainMode() const override {
    return ((CustomLR2021 *)_radio)->getRxBoostedGainMode();
  }

  protected:
    enum { FSK_IDLE = 0, FSK_WAITING = 1, FSK_LISTENING = 2 };
    static const int FSK_MAX_LEN = 48;   // the longest: a UAT long message
    static const int FSK_QUEUE = 4;
    static const int FSK_BIG_LEN = 552;  // or one FIS-B ground station frame, held on its own
    uint8_t _fsk_big[FSK_BIG_LEN];
    uint16_t _fsk_big_len = 0;
    int16_t _fsk_big_rssi = 0;
    // After a transmit, repeaters echo it, and repeaters further away echo those; after a packet is
    // heard, other copies follow. FSK listens wait (a listen whose time runs out meanwhile is skipped).
    // A repeater forwards within about 1 s + 8 airtimes (as flood retry waits for an echo,
    // Mesh::getFloodRetryWait): after a transmit, wait for two hops of that, at least 5 s; after a
    // packet, half a hop, at least 1.5 s. A hold only ever grows: a repeat heard right after a
    // transmit used to cut the transmit's hold short, so the farther repeats were missed.
    static const uint32_t FSK_TX_HOLD_MS = 5000, FSK_RX_HOLD_MS = 1500;
    uint32_t _fsk_hold_until = 0, _fsk_held = 0;
    int _last_tx_len = 0;
    void holdForRepeats(int len, bool sent) {
      uint32_t hop = 1000 + 8 * getEstAirtimeFor(len + 1);
      uint32_t ms = sent ? 2 * hop : hop / 2;
      uint32_t least = sent ? FSK_TX_HOLD_MS : FSK_RX_HOLD_MS;
      if (ms < least) ms = least;
      if (ms > 30000) ms = 30000;
      uint32_t until = millis() + ms;
      if ((int32_t)(until - _fsk_hold_until) > 0) _fsk_hold_until = until;
    }
    struct FskPacket {
      uint8_t len;
      int16_t rssi;
      uint8_t data[FSK_MAX_LEN];
    };
    FskListen _fsk_cfg;
    uint8_t _fsk_state = FSK_IDLE;
    uint32_t _fsk_end = 0, _fsk_started = 0, _fsk_ran = 0;
    FskPacket _fsk_q[FSK_QUEUE];
    uint8_t _fsk_head = 0, _fsk_count = 0;
    uint32_t _fsk_listens = 0, _fsk_total_ms = 0, _fsk_cut = 0, _fsk_fail = 0, _fsk_packets = 0, _fsk_dropped = 0;
    uint32_t _fsk_bad = 0;   // packets the radio flagged as failing their CRC (ADS-B parity)

    // Runs the FSK listen: starts it when the radio is free, reads packets, ends it on time.
    void fskTick() {
      CustomLR2021* r = (CustomLR2021 *)_radio;
      uint32_t now = millis();
      if (_fsk_state == FSK_WAITING) {
        if ((int32_t)(_fsk_end - now) <= 20) {   // never got the radio: too late now
          _fsk_held++;
          logEvent('H', 0);
          _fsk_state = FSK_IDLE;
          _fsk_ran = 0;
          return;
        }
        // don't step away from a mesh packet on its way in, or before the last one has been read, or
        // while repeats of a packet just sent or heard are still due
        if (!isInRecvMode() || isIrqPending() || r->isReceiving()) return;
        if ((int32_t)(_fsk_hold_until - now) > 0) return;
        int16_t st = _fsk_cfg.modem == MODEM_ADSB
          ? r->adsbStart(_fsk_cfg.freq, _fsk_cfg.rxbw_khz, _fsk_cfg.thresh_db, _fsk_cfg.gain, _fsk_cfg.thresh_dbm)
          : _fsk_cfg.modem == MODEM_OOK
          ? r->ookRawStart(_fsk_cfg.freq, (uint32_t)(_fsk_cfg.kbps * 1000.0f + 0.5f), _fsk_cfg.rxbw_khz, _fsk_cfg.ook_pattern,
                           _fsk_cfg.ook_pattern_bits, _fsk_cfg.sync, _fsk_cfg.sync_len, (uint8_t) _fsk_cfg.pkt_len,
                           _fsk_cfg.thresh_db, _fsk_cfg.gain, _fsk_cfg.thresh_dbm,
                           _fsk_cfg.pre_det_bits ? _fsk_cfg.pre_det_bits - 1 : 31)
          : r->fskStart(_fsk_cfg.freq, _fsk_cfg.kbps, _fsk_cfg.dev_khz, _fsk_cfg.rxbw_khz,
                        _fsk_cfg.sync, _fsk_cfg.sync_len, _fsk_cfg.pkt_len, _fsk_cfg.sync_bits,
                        _fsk_cfg.no_preamble, _fsk_cfg.pre_det_bits);
        if (st != RADIOLIB_ERR_NONE) {
          MESH_DEBUG_PRINTLN("LR2021: FSK listen failed to start (%d)", st);
          _fsk_fail++;
          _fsk_state = FSK_IDLE;
          _fsk_ran = 0;
          idle();   // LoRa receive again on the next recvRaw()
          return;
        }
        clearIrqPending();
#if defined(CLOCK_CAL_TEST) && defined(NRF52_PLATFORM)
        if (_flex_on) r->setTimestampSrc(2, 3);   // index 2: FSK sync word detected
#endif
#if defined(CLOCK_CAL) && defined(NRF52_PLATFORM)
        if (_cc_listen) { r->setTimestampSrc(2, 3); _cc_listen_ms = now; }
#endif
        _fsk_state = FSK_LISTENING;
        _fsk_started = now;
        _fsk_listens++;
        logEvent('L', _fsk_cfg.modem + 1);
        return;
      }
      if (_fsk_state != FSK_LISTENING) return;
      if (!r->isFskActive()) {   // a transmit (or a reset) took the radio back: leave it alone
        _fsk_cut++;
        logEvent('C', 0);
        finishFsk(now, false);
        _fsk_side_pending = true;   // side detectors again once the transmit is over
        return;
      }
      if (isIrqPending()) {
        clearIrqPending();
        FskPacket p;
        float rssi = 0;
        p.len = _fsk_cfg.pkt_len;
        int16_t rs;
        if (_fsk_cfg.pkt_len > FSK_MAX_LEN) {   // a long frame: its own slot, the newest kept
          rs = r->fskRead(_fsk_big, _fsk_cfg.pkt_len, &rssi);
          if (rs == RADIOLIB_ERR_NONE) {
            if (_fsk_big_len) _fsk_dropped++;
            _fsk_big_len = _fsk_cfg.pkt_len;
            _fsk_big_rssi = (int16_t) rssi;
            _fsk_packets++;
          }
          r->fskRearm();
          if ((int32_t)(now - _fsk_end) >= 0) endFskListen();
          return;
        }
#if defined(CLOCK_CAL) && defined(NRF52_PLATFORM)
        if (_cc_listen) {   // a FLEX frame for the clock: never the app's
          ccCatch(r, &rssi);
          r->fskRearm();
          if (!_cc_listen || (int32_t)(now - _fsk_end) >= 0) endFskListen();
          return;
        }
#endif
#if defined(CLOCK_CAL_TEST) && defined(NRF52_PLATFORM)
        FlexRec fr;
        if (_flex_on) {
          fr.rtc = clkSample(2, &fr.ts_sync);   // ticks since this packet's sync word, at an RTC1 tick
          r->readTimestamp(0, &fr.ts_free);     // the count since 'clk.ts init', just after
        }
#endif
        rs = r->fskRead(p.data, p.len, &rssi);
#if defined(CLOCK_CAL_TEST) && defined(NRF52_PLATFORM)
        if (_flex_on && rs == RADIOLIB_ERR_NONE) {
          memset(fr.d, 0, sizeof(fr.d));
          memcpy(fr.d, p.data, p.len < sizeof(fr.d) ? p.len : sizeof(fr.d));
          fr.rssi = (int8_t)rssi;
          _flex_log[_flex_total % FLEX_LOG] = fr;
          _flex_total++;
        }
#endif
        if (rs == RADIOLIB_ERR_CRC_MISMATCH) _fsk_bad++;
        if (rs == RADIOLIB_ERR_NONE) {
          p.rssi = (int16_t)rssi;
          _fsk_packets++;
          if (_fsk_count == FSK_QUEUE) {   // full: drop the oldest
            _fsk_head = (_fsk_head + 1) % FSK_QUEUE;
            _fsk_count--;
            _fsk_dropped++;
          }
          _fsk_q[(_fsk_head + _fsk_count) % FSK_QUEUE] = p;
          _fsk_count++;
        }
        r->fskRearm();
      }
      if ((int32_t)(now - _fsk_end) >= 0) endFskListen();
    }

    void endFskListen() {
      ((CustomLR2021 *)_radio)->fskStop();
      finishFsk(millis(), true);
    }

    void finishFsk(uint32_t now, bool restart) {
#if defined(CLOCK_CAL) && defined(NRF52_PLATFORM)
      _cc_listen = false;
#endif
      _fsk_ran = now - _fsk_started;
      if (restart) logEvent('l', (uint16_t)(_fsk_ran > 60000 ? 60000 : _fsk_ran));
      if (_fsk_ran == 0) _fsk_ran = 1;
      _fsk_total_ms += _fsk_ran;
      _fsk_state = FSK_IDLE;
      if (restart) {   // back in LoRa: side detectors again, then receive (via idle())
        clearIrqPending();
        applySideDetectorConfig();
      }
      // cut short by a transmit: leave the IRQ flag alone. It may be the transmit's own TX_DONE, and
      // clearing it could leave the Dispatcher waiting for a transmit that had ended. A stale RX_DONE
      // from the listen was already cleared when the transmit started (startSendRaw)
    }
    bool _fsk_side_pending = false;
    bool _link_up = false;

    struct SidePacket {
      uint8_t len;
      int8_t snr_x4;
      int16_t rssi;
      uint8_t data[255];
    };
    static const int SIDE_QUEUE = 4;
    SidePacket _side[SIDE_QUEUE];
    uint8_t _side_head = 0, _side_count = 0;
    uint32_t _side_dropped = 0, _side_heard = 0;
    bool _scan_cached = false;
    float _scan_rssi = 0, _scan_snr = 0;
    uint32_t _scan_check_at = 0;
    uint32_t _scan_restarts = 0;
    uint32_t _scan_unhooked = 0, _scan_stuck = 0, _scan_resume_fail = 0;   // why
    uint32_t _scan_missed_irq = 0;   // packets read without their IRQ edge
    uint8_t _scan_still_checks = 0;
    uint32_t _scan_last_progress = 0;

    void pushSide(const uint8_t* bytes, int len, float rssi, float snr) {
      _side_heard++;
      if (len > (int)sizeof(_side[0].data)) len = sizeof(_side[0].data);
      if (_side_count == SIDE_QUEUE) {          // full: drop the oldest
        _side_head = (_side_head + 1) % SIDE_QUEUE;
        _side_count--;
        _side_dropped++;
      }
      SidePacket& p = _side[(_side_head + _side_count) % SIDE_QUEUE];
      p.len = len;
      p.rssi = (int16_t)rssi;
      p.snr_x4 = (int8_t)(snr * 4);
      memcpy(p.data, bytes, len);
      _side_count++;
    }

    // Resets and configures the chip again (std_init), eg. to swap what's in PRAM. The caller
    // applies the MeshCore radio settings again afterwards.
    void reinitRadio() {
      CustomLR2021* r = (CustomLR2021 *)_radio;
      r->std_init(NULL);
      updatePreamble(getSpreadingFactor());
      idle();
    }

    // Once a second while scanning: restart the scan if a host command took it over, and
    // resume it if a packet's IRQ was missed.
    void checkScan() {
      CustomLR2021* r = (CustomLR2021 *)_radio;
      if (!r->isScanning() || !isInRecvMode() || isIrqPending()) {
        _scan_still_checks = 0;
        return;
      }
      CustomLR2021::ScanStatus st;
      if (r->scanGetStatus(&st) != RADIOLIB_ERR_NONE || !st.hooked || st.state == CustomLR2021::SCAN_OFF) {
        _scan_restarts++;
        _scan_unhooked++;
        idle();
        return;
      }
      // The chip counts CADs and packets as it goes. If they stand still, it's stuck: parked on a
      // packet whose IRQ edge never reached us (about 1 in 1000), or somewhere else.
      uint32_t progress = st.cads + st.packets;
      bool moved = progress != _scan_last_progress;
      _scan_last_progress = progress;
      _scan_still_checks = moved ? 0 : _scan_still_checks + 1;
      if (st.state == CustomLR2021::SCAN_PARK && _scan_still_checks >= 1) {   // waiting > 1 s: read it
        _scan_missed_irq++;
        _scan_still_checks = 0;
        markIrqPending();
      } else if (_scan_still_checks >= 12) {   // longer than any packet takes on the air
        _scan_restarts++;
        _scan_stuck++;
        _scan_still_checks = 0;
        idle();
      }
    }

    // eg. "> scan: 1203 CADs 0 false 1 lost, 12 mesh 5 side (5 queued 0 dropped), 0 restarts"
    void formatScan(char* reply) {
      CustomLR2021* r = (CustomLR2021 *)_radio;
      if (!isSideListening()) {
        strcpy(reply, r->isScanLoaded() ? "> scan: loaded, no channels" : "> scan: off");
        return;
      }
      CustomLR2021::ScanStatus st;
      memset(&st, 0, sizeof(st));
      r->scanGetStatus(&st);
      snprintf(reply, REPLY_MAX, "> scan %s: %lu CADs %lu false %lu lost, %lu mesh %lu side (%lu heard, %lu dropped), %lu restarts",
               r->isScanning() ? "on" : "paused", (unsigned long)st.cads, (unsigned long)st.falses,
               (unsigned long)st.lost, (unsigned long)st.packets_main, (unsigned long)st.packets_other,
               (unsigned long)_side_heard, (unsigned long)_side_dropped, (unsigned long)_scan_restarts);
    }

    int _last_gain_step = -1;
    RecentHistory<RadioEvent, RADIO_LOG> _radio_log;
    void logEvent(char what, uint16_t arg) { _radio_log.add({ (uint32_t)millis(), what, arg }); }
    RecentHistory<TxFault, TX_FAULT_HISTORY> _tx_faults;
    RecentHistory<RxGain, RX_GAIN_HISTORY> _rx_gains;
    RecentHistory<RxFreq, RX_FREQ_LOG> _rx_freqs;
    int32_t _last_ferr = 0, _dmg_ferr_new = 0, _dmg_ferr = 0;
    bool _last_ferr_ok = false, _dmg_ferr_new_ok = false, _dmg_ferr_ok = false;
    bool _clk_init = false;   // CLOCK_CAL_TEST
#if defined(CLOCK_CAL) && defined(NRF52_PLATFORM)
    // ---- Clock correction (helpers/ClockCal.h, docs/clock_calibration.md)
    // Timestamp index 0 has no event source: it counts the radio crystal from when it was set, through TX,
    // RX and retunes (bench 1 Dec: no breaks in 100+ transmits and FSK listens), as long as index 1 has a
    // source (ccSources). Read right at a device tick every 30 s, it is the flywheel. Index 2 times FLEX
    // frames' sync words.
    clockcal::Flywheel _cc_fly;
    clockcal::MeshMedian _cc_mesh;
    clockcal::FlexFit _cc_flex;
    clockcal::SlowOffset _cc_slow;
    mesh::RTCClock* _cc_rtc = NULL;
    bool _cc_started = false, _cc_listen = false;
    uint8_t _cc_cap = clockcal::SRC_MESH;   // the highest reference allowed (FLEX only with a channel)
    uint8_t _cc_every = 20;                 // minutes between FLEX windows once locked
    float _cc_flex_mhz = 0, _cc_mesh_mhz = 0;
    uint32_t _cc_read_at = 0, _cc_min_at = 0, _cc_trim_at = 0, _cc_saved_at = 0;
    uint32_t _cc_win_at = 0, _cc_win_due = 0, _cc_listen_ms = 0;
    int32_t _cc_mesh_ppb = 0, _cc_flex_ppb = 0, _cc_saved_val = 0;
    int _cc_mesh_n = 0;
    bool _cc_flex_ok = false;
    uint32_t _cc_windows = 0, _cc_catches = 0, _cc_rejects = 0, _cc_acq = 0;
    int8_t _cc_last_rssi = 0;
    uint32_t _cc_irqs = 0, _cc_read_err = 0, _cc_acq_catches = 0;
    uint8_t _cc_acq_miss = 0;
    int16_t _cc_last_err = 0;
    // FLEX speed codes (ccCode, as decoded; on air each is sent inverted, ahead of the inverted A6C6AAAA). The sync
    // word must include it: with A6C6AAAA alone (4 bytes) the chip caught nothing on 1 Dec while the
    // 6-byte word caught ~50 frames in 5 minutes and an SDR saw the frames. Lock-on tries each in turn.
    static uint16_t ccCode(uint8_t i) { static const uint16_t c[5] = { 0xB068, 0x870C, 0x7B18, 0xDEA0, 0x4C7C }; return c[i % 5]; }
    uint8_t _cc_code = 0;            // index of the speed code of the code listened for
    int8_t _cc_win_phase = -1;       // the first frame (of 32) the open window covers; -1: not an aimed window
    bool _cc_win_hit = false;
    uint32_t _cc_win_listens = 0, _cc_win_cut = 0;   // the listen counters when the window was asked for
    // frames an aimed window covers: on 1 Dec 3 single-frame windows in a row found empty slots
    static constexpr int CC_SPAN = 3;

    struct CcSaved { uint32_t magic; uint8_t cap, every, src, rfu; float flex_mhz; int32_t slow; };
    static const uint32_t CC_MAGIC = 0x434C4B31;   // "CLK1"

    void ccLoad() {
      using namespace Adafruit_LittleFS_Namespace;
      File f = InternalFS.open("/clkcal", FILE_O_READ);
      if (!f) return;
      CcSaved v;
      if (f.read((uint8_t*)&v, sizeof(v)) == (int)sizeof(v) && v.magic == CC_MAGIC) {
        _cc_cap = v.cap <= clockcal::SRC_FLEX ? v.cap : clockcal::SRC_MESH;
        _cc_every = v.every >= 2 ? v.every : 20;
        _cc_flex_mhz = v.flex_mhz;
        if (v.src >= clockcal::SRC_MESH && v.slow > -clockcal::MAX_SLOW_PPB && v.slow < clockcal::MAX_SLOW_PPB) {
          _cc_slow.set(v.slow, v.src);   // the last offset, until this boot measures its own
          _cc_saved_val = v.slow;
        }
      }
      f.close();
    }
    void ccSave() {
      using namespace Adafruit_LittleFS_Namespace;
      CcSaved v = { CC_MAGIC, _cc_cap, _cc_every, _cc_slow.have() ? _cc_slow.source() : (uint8_t)0, 0, _cc_flex_mhz,
                    _cc_slow.value() };
      InternalFS.remove("/clkcal");
      File f = InternalFS.open("/clkcal", FILE_O_WRITE);
      if (!f) return;
      f.write((const uint8_t*)&v, sizeof(v));
      f.close();
      _cc_saved_at = millis();
      _cc_saved_val = v.slow;
    }

    // Index 0 without a source counts the crystal from when it was set, but only while another index has a
    // source (bench 1 Dec: index 0 alone read the same value 30 s apart). Index 1 is TX done: transmits
    // don't disturb index 0.
    void ccSources(CustomLR2021* r) {
      r->setTimestampSrc(0, 0);
      r->setTimestampSrc(1, 1);
    }

    // reads index idx right after a device tick (RTC1, 1024 Hz); returns that tick's count
    uint32_t ccSample(uint8_t idx, uint32_t* ts) {
      uint32_t c0 = NRF_RTC1->COUNTER, c;
      while ((c = NRF_RTC1->COUNTER) == c0) { }
      ((CustomLR2021 *)_radio)->readTimestamp(idx, ts);
      return c;
    }

    // device clock vs truth (ppb): the flywheel plus the slow offset in use (0 when it's the radio alone)
    bool ccError(int32_t* err) const {
      if (_cc_cap == clockcal::SRC_NONE || !_cc_fly.valid()) return false;
      int32_t slow = _cc_cap >= clockcal::SRC_MESH && _cc_slow.have() ? _cc_slow.value() : 0;
      *err = _cc_fly.ppb() + slow;
      return true;
    }

    void ccLoop() {
      CustomLR2021* r = (CustomLR2021 *)_radio;
      uint32_t now = millis();
      if (!_cc_started) {
        _cc_started = true;
        ccLoad();
        ccSources(r);
        _cc_read_at = now - 30000;
        _cc_min_at = now;
      }
      if (!r->isFskActive() && !_link_up) _cc_mesh_mhz = r->getFreqMHz();
      if (now - _cc_read_at >= 30000) {
        _cc_read_at = now;
        uint32_t ts;
        uint32_t ticks = ccSample(0, &ts);
        uint32_t breaks = _cc_fly.breaks();
        _cc_fly.add(ticks, ts);
        if (_cc_fly.breaks() != breaks) {
          // a chip reset may have changed the source: set it again (that restarts the count), then a new base
          ccSources(r);
          ticks = ccSample(0, &ts);
          _cc_fly.anchor(ticks, ts);
        }
      }
      if (now - _cc_min_at >= 60000) {
        _cc_min_at = now;
        ccMinute(now);
      }
      ccFlexWindow(now);
    }

    // once a minute: the references, the slow offset
    void ccMinute(uint32_t now) {
      _cc_mesh_n = _cc_mesh.median(now, 3600000UL, _cc_mesh_mhz, &_cc_mesh_ppb);
      _cc_flex.expire(now, 4 * 3600000UL);
      int32_t f = 0;
      _cc_flex_ok = _cc_flex.ppb(&f) && f > -clockcal::MAX_SLOW_PPB && f < clockcal::MAX_SLOW_PPB;
      if (_cc_flex_ok) _cc_flex_ppb = f;
      bool mesh_ok = _cc_mesh_n >= 5 && _cc_mesh_ppb > -clockcal::MAX_SLOW_PPB && _cc_mesh_ppb < clockcal::MAX_SLOW_PPB;
      if (_cc_cap >= clockcal::SRC_FLEX && _cc_flex_ok) _cc_slow.update(_cc_flex_ppb, clockcal::SRC_FLEX);
      else if (_cc_cap >= clockcal::SRC_MESH && mesh_ok) _cc_slow.update(_cc_mesh_ppb, clockcal::SRC_MESH);
      // keep the offset across reboots: when it moved 20 ppb from the saved one, at most every 6 hours
      int32_t d = _cc_slow.value() - _cc_saved_val;
      if ((_cc_slow.have() && (d > 20 || d < -20) && (_cc_saved_at == 0 || now - _cc_saved_at > 6 * 3600000UL)))
        ccSave();
    }

    // FLEX windows: while not locked, a 15 s listen every 10 minutes (backing off to 160 when they hear nothing); once locked, ~4 s around three
    // predicted frame every _cc_every minutes. Only when nothing else uses the FSK listen; the mesh comes
    // first (the listen waits for a quiet radio, a transmit ends it).
    void ccFlexWindow(uint32_t now) {
      if (_fsk_state == FSK_IDLE) _cc_listen = false;   // a window that never got the radio, or failed to start
      if (_cc_cap < clockcal::SRC_FLEX || _cc_flex_mhz <= 0 || _link_up || !_cc_fly.valid()) return;
      if (_fsk_state != FSK_IDLE) return;
      bool locked = _cc_flex.count() > 0 && now - _cc_flex.lastMillis() < 2 * 3600000UL;
      if (_cc_win_due == 0) {   // plan the next window
        if (!locked) {
          // 10 minutes between tries, doubling after each one that heard nothing (to 160): a channel that
          // has gone quiet costs little
          if (_cc_catches != _cc_acq_catches) { _cc_acq_catches = _cc_catches; _cc_acq_miss = 0; }
          // a miss tries the next speed code a minute later; once all have missed, the wait doubles
          // (a code that has caught frames here is kept: the channel's kind of frame doesn't change)
          bool known = _cc_catches > 0;
          bool cycling = !known && _cc_win_at && _cc_catches == _cc_acq_catches && _cc_code != 0;
          uint32_t wait = cycling ? 60000UL : 600000UL << (_cc_acq_miss < 4 ? _cc_acq_miss : 4);
          if (_cc_win_at && now - _cc_win_at < wait) return;
          if (_cc_win_at && _cc_catches == _cc_acq_catches) {   // the last lock-on heard nothing
            if (known) _cc_acq_miss++;
            else {
              _cc_code = (_cc_code + 1) % 5;
              if (_cc_code == 0) _cc_acq_miss++;
            }
          }
          ccOpen(15000);   // ~8 frames: one is heard nearly always where frames come in at all
          _cc_acq++;
          return;
        }
        if (_cc_win_phase >= 0) {   // the last aimed window heard nothing: all its frames were empty
          // (a window that never got the radio, or was cut short by a transmit, says nothing about them)
          if (!_cc_win_hit && _fsk_listens != _cc_win_listens && _fsk_cut == _cc_win_cut)
            for (int j = 0; j < CC_SPAN; j++) _cc_flex.score((_cc_win_phase + j) % clockcal::FlexFit::PHASES, false);
          _cc_win_phase = -1;
        }
        if (now - _cc_win_at < (uint32_t)_cc_every * 60000UL) return;
        uint32_t ts;
        ccSample(0, &ts);
        int64_t rnow = _cc_fly.unwrap(ts);
        int64_t next;
        int phase;
        // the soonest of the frames that have carried traffic most often (up to a minute ahead)
        if (!_cc_flex.nextBest(rnow + 3 * 32000000LL, &next, &phase, CC_SPAN)) return;
        _cc_win_phase = (int8_t)phase;
        _cc_win_hit = false;
        uint32_t in_ms = (uint32_t)((next - rnow) / 32000);   // radio ticks to ms (ppm don't matter here)
        _cc_win_due = millis() + in_ms - 100;                 // open 100 ms before the sync is due
        if (_cc_win_due == 0) _cc_win_due = 1;
        return;
      }
      if ((int32_t)(now - _cc_win_due) < 0) return;
      _cc_win_due = 0;
      ccOpen((CC_SPAN - 1) * 1875 + 250);
    }

    void ccOpen(uint32_t ms) {
      FskListen cfg;
      memset(&cfg, 0, sizeof(cfg));
      cfg.freq = _cc_flex_mhz;
      cfg.modem = MODEM_GFSK;
      cfg.kbps = 1.6f;
      cfg.dev_khz = 4.8f;
      cfg.rxbw_khz = 19.2f;
      // every FLEX frame's first sync (1600 bit/s 2FSK whatever the frame's speed): the speed code then
      // A6C6AAAA, sent inverted (high tone = 1 on air is the inverse); after it the code and A6C6 again
      uint16_t code = (uint16_t)~ccCode(_cc_code);
      uint8_t sync[6] = { (uint8_t)(code >> 8), (uint8_t)code, 0x59, 0x39, 0x55, 0x55 };
      memcpy(cfg.sync, sync, 6);
      cfg.sync_len = 6;
      cfg.pkt_len = 8;
      _cc_win_listens = _fsk_listens;
      _cc_win_cut = _fsk_cut;
      if (!startFskListen(cfg, ms)) return;
      _cc_listen = true;
      _cc_win_at = millis();
      _cc_windows++;
    }

    // a frame heard: the radio count at its sync word, on the flywheel's time base
    void ccCatch(CustomLR2021* r, float* rssi) {
      uint32_t since = 0, free = 0;
      r->readTimestamp(2, &since);   // ticks since the sync word
      r->readTimestamp(0, &free);    // the flywheel count now (a few us later: 1 SPI command)
      uint8_t d[8];
      _cc_irqs++;
      int16_t rs = r->fskRead(d, sizeof(d), rssi);
      if (rs != RADIOLIB_ERR_NONE) { _cc_read_err++; _cc_last_err = rs; return; }
      _cc_last_rssi = (int8_t)*rssi;
      if (!ccFrameLooksRight(d, ccCode(_cc_code))) { _cc_rejects++; return; }
      int64_t t = _cc_fly.unwrap(free) - (int64_t)since;
      if (_cc_flex.add(t, _cc_fly.segment(), millis())) {
        _cc_catches++;
        int ph = _cc_flex.phaseOf(t);
        if (_cc_win_phase >= 0 && !_cc_win_hit)   // the window's frames before this one were empty
          for (int j = _cc_win_phase; j % clockcal::FlexFit::PHASES != ph && j < _cc_win_phase + CC_SPAN; j++)
            _cc_flex.score(j % clockcal::FlexFit::PHASES, false);
        _cc_flex.score(ph, true);
        _cc_win_hit = true;
        _cc_listen = false;   // one catch per window is all it needs
      } else {
        _cc_rejects++;
      }
    }

    // the bytes after the sync: the speed code again (on air inverted back: as written)
    static bool ccFrameLooksRight(const uint8_t* d, uint16_t code) {
      return (uint16_t)(d[0] << 8 | d[1]) == code;
    }

    bool ccCommand(const char* command, char* reply) {
      if (strcmp(command, "get clk.cal") == 0) {
        // e.g. "> flex: -15.509 ppm, mesh | radio -15.513 (20/0) | off +0.004 | mesh +0.066 (10) | flex -" (kept to REPLY_MAX)
        char b[200];
        int32_t err = 0;
        bool have = ccError(&err);
        int n = snprintf(b, sizeof(b), "> %s: ", clockcal::sourceName(_cc_cap));
        if (!have) n += snprintf(&b[n], sizeof(b) - n, "no estimate yet");
        else n += snprintf(&b[n], sizeof(b) - n, "%+.3f ppm, %s", err / 1000.0,
                           _cc_slow.have() && _cc_cap >= clockcal::SRC_MESH ? clockcal::sourceName(_cc_slow.source()) : "radio");
        n += snprintf(&b[n], sizeof(b) - n, " | radio %+.3f (%lu/%lu)", _cc_fly.valid() ? _cc_fly.ppb() / 1000.0 : 0.0,
                      (unsigned long)_cc_fly.pairs(), (unsigned long)_cc_fly.breaks());
        if (_cc_slow.have()) n += snprintf(&b[n], sizeof(b) - n, " | off %+.3f", _cc_slow.value() / 1000.0);
        n += snprintf(&b[n], sizeof(b) - n, " | mesh %+.3f (%d)", _cc_mesh_ppb / 1000.0, _cc_mesh_n);
        if (_cc_flex_mhz > 0) {
          if (_cc_flex_ok) snprintf(&b[n], sizeof(b) - n, " | flex %+.3f", _cc_flex_ppb / 1000.0);
          else snprintf(&b[n], sizeof(b) - n, " | flex -");
        }
        b[REPLY_MAX] = 0;
        strcpy(reply, b);
        return true;
      }
      if (strcmp(command, "get clk.cal.break") == 0) {   // the last pair that broke the flywheel: device ticks / radio ticks
        snprintf(reply, REPLY_MAX, "> %lu breaks, last %lu/%lu", (unsigned long)_cc_fly.breaks(),
                 (unsigned long)_cc_fly.bad_dt, (unsigned long)_cc_fly.bad_dr);
        return true;
      }
      if (strcmp(command, "get clk.flex") == 0) {
        if (_cc_flex_mhz <= 0) { strcpy(reply, "> off"); return true; }
        snprintf(reply, REPLY_MAX, "> %.4f MHz %04X /%u min: %lu windows (%lu acq), %lu catches (%d kept), %lu refused, rssi %d, last %lus ago",
                 _cc_flex_mhz, ccCode(_cc_code), _cc_every, (unsigned long)_cc_windows, (unsigned long)_cc_acq, (unsigned long)_cc_catches,
                 _cc_flex.count(), (unsigned long)_cc_rejects, _cc_last_rssi,
                 (unsigned long)(_cc_flex.count() ? (millis() - _cc_flex.lastMillis()) / 1000 : 0));
        return true;
      }
      if (strcmp(command, "get clk.flex.frames") == 0) {   // each frame of 32: hits/tries
        int n = sprintf(reply, ">");
        for (int i = 0; i < clockcal::FlexFit::PHASES && n < REPLY_MAX - 8; i++)
          if (_cc_flex.tries(i)) n += sprintf(&reply[n], " %d:%u/%u", i, _cc_flex.hits(i), _cc_flex.tries(i));
        return true;
      }
      if (strcmp(command, "get clk.flex.dbg") == 0) {   // the FSK listens behind the windows
        snprintf(reply, REPLY_MAX, "> listens %lu held %lu cut %lu fail %lu, %lu ms | irq %lu readerr %lu (%d)",
                 (unsigned long)_fsk_listens, (unsigned long)_fsk_held, (unsigned long)_fsk_cut, (unsigned long)_fsk_fail,
                 (unsigned long)_fsk_total_ms, (unsigned long)_cc_irqs, (unsigned long)_cc_read_err, _cc_last_err);
        return true;
      }
      // the corrected clock for checking against GPS: device tick count, ms since boot at it, the trim's total (us)
      if (strcmp(command, "get clk.cal.t") == 0) {
        uint32_t ts;
        uint32_t ticks = ccSample(0, &ts);
        uint32_t ms = millis();
        int64_t trim_us = _cc_rtc ? _cc_rtc->getTrimPs() / 1000000 : 0;
        sprintf(reply, "> %lu %lu %ld %d", (unsigned long)ticks, (unsigned long)ms, (long)trim_us,
                _cc_rtc && _cc_rtc->takesRateTrim() ? 1 : 0);
        return true;
      }
      if (strncmp(command, "set clk.cal ", 12) == 0) {
        const char* v = &command[12];
        uint8_t cap = 0xFF;
        for (uint8_t k = clockcal::SRC_NONE; k <= clockcal::SRC_FLEX; k++) if (strcmp(v, clockcal::sourceName(k)) == 0) cap = k;
        if (cap == 0xFF) { strcpy(reply, "Error: set clk.cal off|radio|mesh|flex"); return true; }
        _cc_cap = cap;
        if (cap == clockcal::SRC_NONE && _cc_rtc) _cc_rtc->setRateTrim(0);
        ccSave();
        sprintf(reply, "OK - up to %s%s", clockcal::sourceName(cap),
                cap == clockcal::SRC_FLEX && _cc_flex_mhz <= 0 ? " (set clk.flex <MHz> too)" : "");
        return true;
      }
      if (strncmp(command, "set clk.flex ", 13) == 0) {
        const char* v = &command[13];
        if (strcmp(v, "off") == 0) {
          _cc_flex_mhz = 0;
        } else {
          float f = strtof(v, NULL);
          if (f < 900 || f > 960) { strcpy(reply, "Error: set clk.flex <MHz>|off (a FLEX pager channel, 929-932 in the US)"); return true; }
          _cc_flex_mhz = f;
          _cc_flex.clear();
          _cc_win_at = 0;
          _cc_code = 0;
          _cc_win_phase = -1;
        }
        ccSave();
        strcpy(reply, "OK");
        return true;
      }
      if (strncmp(command, "set clk.flex.listen ", 20) == 0) {   // bench: one listen of n seconds now
        int sec = atoi(&command[20]);
        if (_cc_flex_mhz <= 0 || sec < 1 || sec > 600 || _fsk_state != FSK_IDLE) { strcpy(reply, "Error: needs clk.flex set, 1-600 s, no listen on"); return true; }
        ccOpen((uint32_t)sec * 1000);
        _cc_acq++;
        strcpy(reply, "OK");
        return true;
      }
      if (strncmp(command, "set clk.flex.every ", 19) == 0) {
        int m = atoi(&command[19]);
        if (m < 2 || m > 240) { strcpy(reply, "Error: 2-240 minutes"); return true; }
        _cc_every = (uint8_t)m;
        ccSave();
        strcpy(reply, "OK");
        return true;
      }
      return false;
    }
#endif
#if defined(CLOCK_CAL_TEST) && defined(NRF52_PLATFORM)
    // FLEX pager frames heard: the RTC1 tick, radio ticks since the frame's sync word, the free-running
    // radio count (index 0), and the 8 bytes after the sync word
    struct FlexRec { uint32_t rtc, ts_sync, ts_free; uint8_t d[48]; int8_t rssi; };
    static const int FLEX_LOG = 12;
    FlexRec _flex_log[FLEX_LOG];
    uint32_t _flex_total = 0;
    uint8_t _flex_len = 8;
    bool _flex_on = false;
    void clkInit() {
      CustomLR2021* r = (CustomLR2021 *)_radio;
      r->setTimestampSrc(0, 0);   // index 0: no event, counts through TX, RX and retunes (the flywheel)
      r->setTimestampSrc(1, 1);   // index 1: TX done
      CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
      DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
      _clk_init = true;
    }
    // GPS pulse per second on pin 31 (the NiceRF carrier's AIN1, as the MLAT build): the RTC1 COUNTER at
    // each rising edge. 1 ms steps, but the clock's drift slides the pulse across ticks, so a line fit
    // over an hour averages the steps away.
    struct PpsLog { volatile uint32_t total; uint32_t rtc[32]; };
    static PpsLog& ppsLog() { static PpsLog l = { 0, { 0 } }; return l; }
    static void ppsIsr() {
      PpsLog& l = ppsLog();
      l.rtc[l.total % 32] = NRF_RTC1->COUNTER;
      l.total = l.total + 1;
    }
    bool _pps_on = false;
    // reads timestamp index idx right after an RTC1 tick; returns that tick's COUNTER
    uint32_t clkSample(uint8_t idx, uint32_t* ts, uint32_t* lat = NULL) {
      uint32_t c0 = NRF_RTC1->COUNTER, c;
      while ((c = NRF_RTC1->COUNTER) == c0) { }
      uint32_t t0 = DWT->CYCCNT;
      ((CustomLR2021 *)_radio)->readTimestamp(idx, ts);
      if (lat) *lat = DWT->CYCCNT - t0;
      return c;
    }
#endif

    void noteFreq(const uint8_t* raw, int len, int32_t err_hz, bool ok) {
      RxFreq f = { (uint32_t)millis(), err_hz, (int8_t)(getLastSNR() * 4), len > 0 ? raw[0] : (uint8_t)0,
                   (int16_t)damaged::sender(raw, len), { 0 }, ok };
      damaged::Layout l = damaged::parseHeader(raw, len);
      if (l.payload_off > 0 && l.payload_len > 0)   // the header and path add up (any type)
        memcpy(f.tag, &raw[l.payload_off], l.payload_len < 4 ? l.payload_len : 4);
      _rx_freqs.add(f);
#if defined(CLOCK_CAL) && defined(NRF52_PLATFORM)
      if (ok && f.snr_x4 >= -20) {   // a good packet at SNR -5 dB or better
        damaged::RadioId who;
        damaged::senderId(raw, len, who);
        _cc_mesh.add(who.b, who.n, err_hz, millis());
      }
#endif
    }

    // eg. "> 43;41 -1234 -21 11 7a c3d4e5f6;42 ..." packets logged, then per packet: its number, frequency
    // error (Hz), SNR x4, first byte, the radio heard from (hex, ? unknown), the payload's first bytes,
    // '!' when the CRC failed (docs/frequency_fingerprint.md).
    // Only packets numbered after 'since', oldest first, as many as fit.
    void formatRxFreqs(char* reply, uint32_t since) const {
      uint32_t total = _rx_freqs.total();
      int n = sprintf(reply, "> %lu", (unsigned long)total);
      for (int i = _rx_freqs.count() - 1; i >= 0; i--) {
        uint32_t seq = total - 1 - i;
        if (seq < since) continue;
        const RxFreq& f = _rx_freqs.get(i);
        char entry[48], from[4] = "?";
        if (f.from >= 0) snprintf(from, sizeof(from), "%02x", (unsigned)(uint8_t)f.from);
        int e = snprintf(entry, sizeof(entry), ";%lu %ld %d %02x %s %02x%02x%02x%02x%s", (unsigned long)seq,
                         (long)f.err_hz, f.snr_x4, f.hdr, from, f.tag[0], f.tag[1], f.tag[2], f.tag[3], f.ok ? "" : "!");
        if (n + e > REPLY_MAX) break;
        strcpy(&reply[n], entry);
        n += e;
      }
    }
    LR2021LoRaSideDetector_t _sideDet[3];
    size_t _numSideDet = 0;

};
