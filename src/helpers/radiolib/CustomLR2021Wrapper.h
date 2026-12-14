#pragma once

#include "CustomLR2021.h"
#include "RadioLibWrappers.h"
#include "../RecentHistory.h"
#include "../DamagedRx.h"
#if defined(NRF52_PLATFORM)
#include "../KeptRam.h"
#endif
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
  // cut it short, H it was skipped for mesh traffic, W the health check started receive again (arg: the
  // chip's mode; 4 = it was in Rx but hung), I it set the chip up again (arg: 1 worked, 0 failed)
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
    _hc_freq = freq; _hc_bw = bw; _hc_sf = sf; _hc_cr = cr;   // for the health check's set-up-again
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
#ifdef RXHEALTH_TEST
    txPairTick();
#endif
    if (_link_up) return 0;   // the radio is on the clone link
    if (_fsk_state != FSK_IDLE) {   // the radio is away (or about to go) on an FSK listen
      fskTick();
      if (_fsk_state == FSK_LISTENING) return 0;
    }
    // The chip says "packet done" by raising its interrupt line, and the processor hears only the
    // rising edge. The line stays high until the flag is cleared by a read, so a packet whose edge
    // went unanswered is never announced again, and neither is any packet after it: one such
    // packet and the radio is deaf until receive is restarted (bench, a NiceRF board, one interrupt
    // dropped: 3 of 3 deaf for good, flags 00440111; a MeshTracker X1 stood like that for 4 hours).
    // So the line's level is read on every pass: high with no interrupt noted means a packet waits.
    if (isInRecvMode() && r->rxLineHigh() && !isIrqPending()) {
      markIrqPending();
      _irq_by_level++;
      logEvent('L', 0);
    }
    bool scan_pkt = r->isScanning() && isIrqPending();
    uint32_t errs = getPacketsRecvErrors();
    uint32_t prev_sum = _last_rx_sum;
    bool was_rx = isInRecvMode();
    bool had_irq = isIrqPending();
    uint32_t emptied = r->rxResyncs();
#ifdef RXFIFO_TEST
    // Bench test of the receive FIFO: optionally leave a finished packet unread for a while (a late
    // main loop), then note what the chip holds just before the read and what the read returned.
    FifoNote fn = { 0, 0xFFFF, 0, 0, 0xFFFF, 0, 0, 0, 0, 0, 0, 0 };
    if (had_irq && !r->isScanning() && was_rx) {
      if (!_ft_holding) { _ft_holding = true; _ft_irq_at = millis(); }
      if (_ft_hold_ms && millis() - _ft_irq_at < _ft_hold_ms) return 0;
      _ft_holding = false;
      fn.held = (uint16_t)(millis() - _ft_irq_at);
      r->getRxFifoLevel(&fn.lvl_before);
      fn.plen = (uint16_t)r->LR2021::getPacketLength();
      fn.irq = r->getIrqStatus();
      uint16_t fs = 0;
      r->getLoRaRxStats(&fn.rx, &fn.crc, &fn.hdr, &fs);
      uint8_t tf = 0;
      r->getFifoIrqFlags(&fn.ff, &tf);
      _ft_reads++;
      if (fn.lvl_before != fn.plen) _ft_odd++;
    }
    int len = RadioLibWrapper::recvRaw(bytes, sz);
    if (had_irq && !r->isScanning() && was_rx) {
      r->getRxFifoLevel(&fn.lvl_after);
      fn.len = (int16_t)len;
      uint32_t sum = 2166136261u;
      for (int i = 0; i < len; i++) sum = (sum ^ bytes[i]) * 16777619u;
      fn.sum = (uint16_t)(sum ^ (sum >> 16));
      fn.at = millis();
      _ft_log.add(fn);
      if (fn.lvl_before != fn.plen || len <= 0) _ft_oddlog.add(fn);
    }
#else
#ifdef RXHEALTH_TEST
    // Bench. 1: every interrupt is dropped unread, until the health check starts receive again (one
    // lost edge alone heals at the next packet: the chip raises the line again); 2: once, a read
    // that found nothing with a chip count that says nothing new (see below).
    bool empty_read = false;
    if (_hc_drop_irq && had_irq && was_rx && !r->isScanning()) {
      clearIrqPending();
      if (_hc_drop_irq == 1) return 0;
      if (_hc_drop_irq == 3) { _hc_drop_irq = 0; return 0; }   // one interrupt only
      r->benchTakeCount();
      empty_read = true;
      _hc_drop_irq = 0;
    }
    int len = empty_read ? 0 : RadioLibWrapper::recvRaw(bytes, sz);
#else
    int len = RadioLibWrapper::recvRaw(bytes, sz);
#endif
#endif
    if (had_irq) _irq_served++;
    if (had_irq) r->resetActivity();   // that packet is over: its flags were cleared with the read
    // Another packet may have finished with no interrupt edge to say so (see CustomLR2021::readData)
    if (had_irq && was_rx && isInRecvMode() && r->rxPacketWaiting()) {
      if (len > 0 || getPacketsRecvErrors() != errs) {
        markIrqPending();
      } else {
        // Nothing was read (the chip gave no length), yet its count of finished packets isn't ours.
        // Marking the interrupt again would bring us straight back here, on every pass, for good:
        // seen after a chip reset, which zeroes the chip's count. Take the chip's count as it is.
        r->rxRecount();
      }
    }
#ifndef RX_STOCK_READ
    else if (had_irq && was_rx && isInRecvMode() && len <= 0 && getPacketsRecvErrors() == errs && r->rxDoneUnread()) {
      // The interrupt brought nothing to read (no length) and the chip's count says nothing new, yet
      // its RxDone flag is still set. Nothing would ever clear it: the interrupt line stays high, no
      // edge comes again and the radio is deaf until receive is restarted (a MeshTracker X1, 13 Dec
      // 2026: 4 hours, flags 00440111, cured by a transmit). Empty the FIFO and clear the flags.
#ifdef RXFIFO_WHY
      r->rxWhySet(12);
#endif
      r->rxRecount();
      _rx_unread_cleared++;
      logEvent('Z', 0);
    }
#endif
    // The FIFO was emptied (a read that couldn't be trusted). A packet arriving at that moment goes
    // on putting the rest of its bytes in, at the front, where the next read takes them for the
    // start of a packet: bench, 13 Dec 2026, a read 550 ms late landing in the third of four packets
    // sent close together, 30 of 30 times the last 94 bytes of that third packet were passed on as
    // a good packet. So leave receive and start it again (the next pass does): the chip drops what
    // it was receiving, and the FIFO starts empty at a packet's start.
    if (r->rxResyncs() != emptied && isInRecvMode() && !r->isScanning()) {
      idle();
      logEvent('Y', 0);
    }
#ifdef RXFIFO_TEST
    // Bench packets ('set dbg.txpair' on the sender) say what they are: A or B, their number, their
    // length, then bytes that follow from those. Is this exactly one of them?
    if (len >= 5 && bytes[0] == 0xFF && (bytes[1] == 'A' || bytes[1] == 'B')) {
      bool good = bytes[4] == (uint8_t)len;
      for (int i = 5; i < len && good; i++) good = bytes[i] == (uint8_t)(i * 37 + bytes[3]);
      if (!good) _tv_bad++; else if (bytes[1] == 'A') _tv_a++; else _tv_b++;
      if (!good) noteBad(bytes, len, r->rxKind());
    } else if (len > 0) {
      _tv_other++;
      noteBad(bytes, len, r->rxKind());
    }
#endif
    if (len > 0) { logEvent('R', len); _hc_heard_at = millis(); _hc_heard = true; }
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
    _fsk_no_hold = false;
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

#if defined(CLOCK_CAL) && defined(NRF52_PLATFORM)
  // keep the clock's saved files on this filesystem (an external flash chip), not the chip's own flash
  void clockStore(Adafruit_LittleFS* fs) { if (fs) _cc_fs = fs; }
#endif

  void loop() override {
#if defined(CLOCK_CAL) && defined(NRF52_PLATFORM)
    ccLoop();
#endif
    healthTick();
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
    if (!_cc_time_started) ccTimeStart(rtc);
    if (now - _cc_trim_at < 10000) return;
    _cc_trim_at = now;
    int32_t err;
    if (ccError(&err)) rtc.setRateTrim(-err);
    // the time, for the next start: in RAM every 10 s (a reset keeps it), in flash every 6 hours (a power cut)
    if (_cc_time_state >= clockcal::TIME_FLOOR) ccKeep().put(rtc.getCurrentTime(), _cc_time_state);
    if (_cc_time_state == clockcal::TIME_SET && (_cc_tsave_at == 0 || now - _cc_tsave_at > 6 * 3600000UL)) ccSaveTime(rtc.getCurrentTime());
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
    // FLEX pager test: 'set flex <MHz> <sync hex> <minutes> [rxbw kHz] [np|lp] [big]' listens at 1600 bit/s,
    // +/-4.8 kHz, 8 bytes after the sync word (np: no preamble detection, lp: long preamble mode, big: 48
    // bytes, read with 'get flex.big <n>'); 'set flex off'; 'get flex.log [since]': '> total;seq rtc ts_sync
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
#ifdef RXFIFO_TEST
    if (memcmp(command, "set dbg.rxhold ", 15) == 0) {   // ms to leave each finished packet unread
      _ft_hold_ms = (uint32_t)atoi(&command[15]);
      sprintf(reply, "OK - %lu", (unsigned long)_ft_hold_ms);
      return true;
    }
    if (strcmp(command, "get dbg.verify") == 0) {
      snprintf(reply, REPLY_MAX, "> whole A %lu, whole B %lu, mangled %lu, other %lu, retakes %lu", (unsigned long)_tv_a, (unsigned long)_tv_b,
               (unsigned long)_tv_bad, (unsigned long)_tv_other, (unsigned long)((CustomLR2021 *)_radio)->rxRetakes());
      return true;
    }
    if (strcmp(command, "get dbg.bad") == 0) {   // not whole, by read: alone/kept/first-of-two/RadioLib's; then the newest: len kind bytes
      int n = snprintf(reply, REPLY_MAX, "> %u/%u/%u/%u;", _tv_kind[0], _tv_kind[1], _tv_kind[2], _tv_kind[3]);
      for (int i = 0; i < _tv_badlog.count() && n < REPLY_MAX - 22; i++) {
        const BadNote& e = _tv_badlog.get(i);
        n += snprintf(&reply[n], REPLY_MAX - n, " %u k%u %02x%02x%02x%02x%02x%02x", e.len, e.kind, e.b[0], e.b[1], e.b[2], e.b[3], e.b[4], e.b[5]);
      }
      return true;
    }
    if (strcmp(command, "get dbg.fifon") == 0) {   // reads, and reads where the level wasn't the packet's length
      sprintf(reply, "> %lu reads, %lu odd, %lu resyncs, %lu kept", (unsigned long)_ft_reads, (unsigned long)_ft_odd,
              (unsigned long)((CustomLR2021 *)_radio)->rxResyncs(), (unsigned long)((CustomLR2021 *)_radio)->rxKept());
      return true;
    }
    if (strcmp(command, "get dbg.fifoodd") == 0) {   // the odd ones only, newest first
      uint32_t now = millis();
      int n = sprintf(reply, ">");
      for (int i = 0; i < _ft_oddlog.count(); i++) {
        const FifoNote& e = _ft_oddlog.get(i);
        char entry[64];
        int k = sprintf(entry, " %lu %u/%u>%d %lx %u,%u,%u f%x", (unsigned long)((now - e.at) / 1000), (unsigned)e.lvl_before,
                        (unsigned)e.plen, (int)e.len, (unsigned long)e.irq, (unsigned)e.rx, (unsigned)e.crc, (unsigned)e.hdr, (unsigned)e.ff);
        if (n + k > REPLY_MAX) break;
        strcpy(&reply[n], entry);
        n += k;
      }
      return true;
    }
    if (memcmp(command, "get dbg.fifo", 12) == 0) {   // newest first: age:held level/pktlen>read/level-after irq sum
      uint32_t now = millis();
      int skip = command[12] == ' ' ? atoi(&command[13]) : 0;
      int n = sprintf(reply, ">");
      for (int i = skip; i < _ft_log.count(); i++) {
        const FifoNote& e = _ft_log.get(i);
        char entry[64];
        int k = sprintf(entry, " %lu:%u %u/%u>%d/%u %lx %04x %u,%u,%u f%x", (unsigned long)(now - e.at), (unsigned)e.held, (unsigned)e.lvl_before,
                        (unsigned)e.plen, (int)e.len, (unsigned)e.lvl_after, (unsigned long)e.irq, (unsigned)e.sum,
                        (unsigned)e.rx, (unsigned)e.crc, (unsigned)e.hdr, (unsigned)e.ff);
        if (n + k > REPLY_MAX) break;
        strcpy(&reply[n], entry);
        n += k;
      }
      return true;
    }
#endif
    if (strcmp(command, "get radio.health") == 0) {
      formatHealth(reply);
      return true;
    }
    if (strcmp(command, "get radio.hang") == 0 || strcmp(command, "get radio.hang.reg") == 0 ||
        strcmp(command, "get radio.hang.log") == 0) {
      formatHang(reply, command[14] == 0 ? 1 : command[15] == 'r' ? 2 : 3);
      return true;
    }
    if (strcmp(command, "set radio.health hold") == 0 || strcmp(command, "set radio.health on") == 0) {
      _hc_hold = command[17] == 'h';
      if (!_hc_hold) _hc_held = false;
      strcpy(reply, _hc_hold ? "OK - a hang will be recorded and left hung" : "OK");
      return true;
    }
    if (strcmp(command, "get radio.health.before") == 0) {
      formatHealthBefore(reply);
      return true;
    }
#ifdef RXHEALTH_TEST
    if (memcmp(command, "set dbg.txpair ", 15) == 0) {   // pairs lenA lenB gap0_us gap1_us period_ms [off_every]; 0 stops
      long v[7] = { 0, 122, 30, 0, 0, 1500, 0 };
      const char* p = &command[15];
      for (int i = 0; i < 7 && *p; i++) {
        char* end;
        v[i] = strtol(p, &end, 10);
        if (end == p) break;
        p = end;
      }
      if (v[0] <= 0) { _tb.on = false; strcpy(reply, "> stopped"); return true; }
      if (!txPairFreqOk()) {
        snprintf(reply, REPLY_MAX, "> REFUSED: the chip is on %.4f MHz, the bench sender works only on %.1f", (double)((CustomLR2021 *)_radio)->getFreqMHz(), (double)TXPAIR_MHZ);
        return true;
      }
      if (v[1] < 4 || v[1] > 200 || v[2] < 0 || v[2] > 200 || v[5] < 200) { strcpy(reply, "> bad values"); return true; }
      _tb.n = (uint16_t)v[0]; _tb.len_a = (uint8_t)v[1]; _tb.len_b = (uint8_t)v[2];
      _tb.gap0_us = v[3]; _tb.gap1_us = v[4]; _tb.period_ms = (uint32_t)v[5]; _tb.off_every = (uint8_t)v[6];
      _tb.sent = _tb.fail = 0; _tb.next_at = millis() + 500; _tb.on = true;
      snprintf(reply, REPLY_MAX, "> %u pairs on %.4f MHz", (unsigned)_tb.n, (double)((CustomLR2021 *)_radio)->getFreqMHz());
      return true;
    }
    if (strcmp(command, "get dbg.txpair") == 0) {
      snprintf(reply, REPLY_MAX, "> %s: %u of %u pairs sent, %u failed, chip on %.4f MHz", _tb.on ? "sending" : "idle",
               (unsigned)_tb.sent, (unsigned)_tb.n, (unsigned)_tb.fail, (double)((CustomLR2021 *)_radio)->getFreqMHz());
      return true;
    }
    if (memcmp(command, "set dbg.rxkill ", 15) == 0) {   // bench: the fault the health check is for
      const char* how = &command[15];
      if (strcmp(how, "off") == 0 || strcmp(how, "on") == 0) {   // the check itself, to watch a fault unrepaired
        _hc_off = how[1] == 'f';
        strcpy(reply, "OK");
        return true;
      }
      if (strcmp(how, "nocal") == 0) {   // receive on a frequency the front end has no calibration for
        snprintf(reply, REPLY_MAX, "OK - %d", (int)((CustomLR2021 *)_radio)->benchNoCal());
        return true;
      }
      if (strcmp(how, "errs") == 0) {
        snprintf(reply, REPLY_MAX, "> %04X", (unsigned)((CustomLR2021 *)_radio)->chipErrors());
        return true;
      }
      if (strcmp(how, "irq") == 0 || strcmp(how, "irq0") == 0 || strcmp(how, "irq1") == 0) {   // see recvRaw
        _hc_drop_irq = how[3] == '1' ? 3 : how[3] ? 2 : 1;
        strcpy(reply, how[3] ? "> the next read will find nothing" : "> interrupts dropped until receive is restarted");
        return true;
      }
      if (strcmp(how, "freeze") == 0) {   // every signal reading the same, until the check acts on it
        _hc_fake_frozen = true;
        strcpy(reply, "OK");
        return true;
      }
      if (strcmp(how, "fifo") == 0) {   // empty the receive FIFO as a failed read does, whatever is arriving
        ((CustomLR2021 *)_radio)->rxRecount();
        strcpy(reply, "OK");
        return true;
      }
      if (strcmp(how, "rssi") == 0) {   // the last signal reading (half dB) and how many in a row were the same
        snprintf(reply, REPLY_MAX, "> %d x %u, G%u x %u", (int)(_hc_rssi * 2), (unsigned)_hc_run,
                 (unsigned)_hc_gain, (unsigned)_hc_gain_run);
        return true;
      }
      bool hard = strcmp(how, "reset") == 0;
      if (!hard && strcmp(how, "standby") != 0) { strcpy(reply, "Error: standby, reset, fifo, rssi, off or on"); return true; }
      snprintf(reply, REPLY_MAX, "OK - %d", (int)((CustomLR2021 *)_radio)->benchKill(hard));
      return true;
    }
#endif
#ifdef RXFIFO_WHY
    if (strcmp(command, "get radio.fifo.why") == 0) {   // emptyings by reason 1..13 (see CustomLR2021::RxWhy)
      CustomLR2021* r = (CustomLR2021 *)_radio;
      int n = snprintf(reply, REPLY_MAX, ">");
      for (int i = 1; i < 14 && n < REPLY_MAX - 8; i++) n += snprintf(&reply[n], REPLY_MAX - n, " %d:%u", i, r->_why_count[i]);
      if (n < REPLY_MAX - 40) snprintf(&reply[n], REPLY_MAX - n, "; after no bytes: %u exact, %u more, %u refused", r->_nb_next[0], r->_nb_next[1], r->_nb_next[2]);
      return true;
    }
    if (memcmp(command, "get radio.fifo.last", 19) == 0) {   // [n]: the n-th newest emptying, with the chip's packet status then and at the last whole packet
      CustomLR2021* r = (CustomLR2021 *)_radio;
      int i = atoi(&command[19]);
      int have = r->_why_n < CustomLR2021::RX_WHY_LOG ? r->_why_n : CustomLR2021::RX_WHY_LOG;
      if (i < 0 || i >= have) { snprintf(reply, REPLY_MAX, "> %u: none", r->_why_n); return true; }
      const CustomLR2021::RxWhy& e = r->_why_log[(r->_why_n - 1 - i) % CustomLR2021::RX_WHY_LOG];
      snprintf(reply, REPLY_MAX, "> %u: %lus w%u/%u d%u a%u p%u l%u ah%u c%u h%u f%02x i%08lx st %02x%02x%02x%02x%02x%02x prev %u %lums st %02x%02x%02x%02x%02x%02x",
               r->_why_n, (unsigned long)((millis() - e.at) / 1000), e.why, e.split, e.done, e.len, e.plen, e.level, e.ahead, e.dcrc, e.dhdr, e.rf,
               (unsigned long)e.irq, e.st[0], e.st[1], e.st[2], e.st[3], e.st[4], e.st[5], e.prev_len, (unsigned long)e.prev_ms,
               e.prev_st[0], e.prev_st[1], e.prev_st[2], e.prev_st[3], e.prev_st[4], e.prev_st[5]);
      return true;
    }
#endif
    if (strcmp(command, "get radio.fifo") == 0) {   // see CustomLR2021::readData
      CustomLR2021* r = (CustomLR2021 *)_radio;
      snprintf(reply, REPLY_MAX, "> %lu kept, %lu emptied, %lu no bytes, %u unread flags cleared, %lu found by line level, %lu split%s", (unsigned long)r->rxKept(),
               (unsigned long)r->rxResyncs(), (unsigned long)r->rxNoBytes(), (unsigned)_rx_unread_cleared, (unsigned long)_irq_by_level, (unsigned long)r->rxSplit(),
#ifdef RX_STOCK_READ
               " (STOCK READ build)"
#else
               ""
#endif
               );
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
      // the frequency is the one last given to the chip, not the saved setting ('get radio')
      snprintf(reply, REPLY_MAX, "> chip %s, %.4f MHz, packet type %u, irq %08lx, %d dBm; wrapper %s%s, listen %u, hold %ld ms",
               modes[mode & 7], (double)((CustomLR2021 *)_radio)->getFreqMHz(), pkt, (unsigned long)irq, (int)rssi,
               isInRecvMode() ? "rx" : "not rx", isIrqPending() ? " +irq" : "", _fsk_state, (long)(hold > 0 ? hold : 0));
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
    bool _fsk_no_hold = false;   // this listen starts as soon as no packet is arriving, repeats due or not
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
#if defined(CLOCK_CAL) && defined(NRF52_PLATFORM)
          if (_cc_listen && _cc_tw_listen) { _cc_tw_held++; _cc_tw_plan_at = now; }
#endif
          logEvent('H', 0);
          _fsk_state = FSK_IDLE;
          _fsk_ran = 0;
          return;
        }
        // don't step away from a mesh packet on its way in, or before the last one has been read, or
        // while repeats of a packet just sent or heard are still due
        if (!isInRecvMode() || isIrqPending() || r->isReceiving()) return;
        if (!_fsk_no_hold && (int32_t)(_fsk_hold_until - now) > 0) return;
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
        _cc_tw_stats_open = false;
        _cc_rx_open = _cc_listen;
        if (_cc_rx_open) _cc_rx0 = r->fskStats();
        if (_cc_listen && _cc_tw_listen) {   // a frame-0 listen: how late it started, and how long before the sync
          uint32_t up = millis();
          _cc_tw_delay = now - _cc_tw_q_ms;
          if (_cc_tw_delay > _cc_tw_delay_max) _cc_tw_delay_max = _cc_tw_delay;
          _cc_tw_setup = up - now;
          _cc_tw_lead = (int32_t)(_cc_tw_sync_ms - up);
          if (_cc_tw_lead < 60) _cc_tw_tight++;
          _cc_tw_stats0 = r->fskStats();
          _cc_tw_stats_open = true;
        }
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
#if defined(CLOCK_CAL) && defined(NRF52_PLATFORM)
      if (_cc_rx_open) {   // what the chip saw during this clock listen
        CustomLR2021::FskStats f = ((CustomLR2021 *)_radio)->fskStats();
        _cc_rx_pre = f.preambles - _cc_rx0.preambles; _cc_rx_sok = f.sync_ok - _cc_rx0.sync_ok;
        _cc_rx_sf = f.sync_fail - _cc_rx0.sync_fail;
        _cc_rx_ms = millis() - _fsk_started;
        _cc_rx_err = ((CustomLR2021 *)_radio)->chipErrors();
        _cc_rx_n++;
        if (_cc_rx_sok == 0 && _cc_rx_pre >= 20) _cc_rx_nosync++;   // signal there, the sync word never matched
        _cc_rx_open = false;
      }
      if (_cc_tw_stats_open) {   // what the chip saw during a frame-0 listen
        CustomLR2021::FskStats f = ((CustomLR2021 *)_radio)->fskStats();
        _cc_tw_l_pre = f.preambles - _cc_tw_stats0.preambles; _cc_tw_l_sok = f.sync_ok - _cc_tw_stats0.sync_ok;
        _cc_tw_l_sfail = f.sync_fail - _cc_tw_stats0.sync_fail;
        _cc_tw_pre += _cc_tw_l_pre; _cc_tw_sok += _cc_tw_l_sok; _cc_tw_sfail += _cc_tw_l_sfail;
        if (_cc_tw_l_pre) _cc_tw_with_pre++;
        if (_cc_tw_l_sok) _cc_tw_with_sok++;
        _cc_tw_stats_open = false;
      }
#endif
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

    // ---- Receive health check ----
    // Mesh receive is started once and then trusted: after a packet is read the chip is taken to be
    // still receiving (RadioLibWrapper::recvRaw), and only a transmit or the end of a listen starts it
    // again. If the chip drops out of receive on its own, nothing noticed: the radio heard nothing
    // until it next sent. And if the chip is reset by a dip in its supply it loses its whole setup
    // (datasheet 4.2), which nothing put back: a listen's end or a transmit start receive again with
    // the mesh frequency and modulation, but without the patch, the calibration or the gain, until a
    // reboot.
    //
    // So every few seconds, when the radio should be in mesh receive with nothing in hand:
    //  - is Semtech's patch still in the chip (one register read)? Gone on two checks in a row: the
    //    chip was reset, so set it up from scratch with the settings in use. This is asked in any
    //    mode, since a reset chip may well be back in receive. (The status word's own reset flag is no
    //    use: RadioLib's GetStatus after every command clears it, datasheet 6.7.1.)
    //  - in plain receive, which mode is the chip in (the status word, datasheet table 6-38: one
    //    6-byte read, no command)? Not receiving on two checks in a row: start receive again; if
    //    that hasn't held by the fourth, set the chip up from scratch.
    //  - still in receive: is the receiver alive? Seen on a NiceRF board, 12 Dec 2026: the chip said
    //    Rx for 43 hours on a busy channel and gave no packet; its signal reading stood at exactly
    //    -115 dBm on 40 samples in a row, where a live receiver's moves by a dB or more between any
    //    few. Starting receive again cured it at once. So the signal is read twice a second
    //    (the chip's own reading changes only every millisecond or so: readings taken back to back
    //    agree and prove nothing), and 60 identical readings in a row, 30 s, mean hung: start
    //    receive again. A live receiver never holds one value that long, least of all with a packet
    //    arriving.
    //    The AGC's gain step is read alongside, and its run of identical readings counted the same
    //    way: at a hang, 'get radio.health' says what step it was on and for how many readings.
    //    And before the restart the AGC is prodded (healthProdAgc, about 40 ms, once per hang):
    //    forced to a manual step, does the chip take it, and does the reading move again; back to
    //    automatic, does it move then.
    // The scan has its own check (checkScan); a receive that can't be started (state idle) is caught
    // here for both.
    static const uint32_t HC_EVERY_MS = 3000;
    static const uint8_t HC_MODE_RX = 4;
    static const uint16_t HC_ERR_NO_FE_CAL = 1 << 9;   // GetErrors (datasheet 6.7.4): no front-end calibration for this Rx frequency
    static const uint8_t HC_CAL_FIXES_MAX = 5;         // per boot: a board that can't calibrate isn't set up for ever
    static const uint32_t HC_SAMPLE_MS = 500;
    static const uint16_t HC_FROZEN_RUN = 60;
    static const uint32_t HC_MAGIC = 0x52484332;   // "RHC2"
    struct HealthKept {       // what the next start can still read (KeptRam.h), written at every check
      uint32_t magic;
      uint32_t up_s;          // how long this run had been up
      uint32_t heard_s;       // how long before that the chip last gave a good packet (up_s: never)
      uint32_t checks;        // checks that judged the chip (not away on a listen, a scan, a copy)
      uint16_t restarts, reinits;
      uint8_t mode;           // the chip's mode at the last check that asked
      uint8_t pad[3];
    };
    uint32_t _hc_at = 0, _hc_heard_at = 0;
    uint32_t _hc_checks = 0, _hc_restarts = 0, _hc_reinits = 0, _hc_reinit_fails = 0;
    uint8_t _hc_nocal = 0, _hc_cal_fixes = 0;
    uint32_t _irq_by_level = 0;      // packets found by the interrupt line's level, their edge having gone unanswered
    uint32_t _irq_served = 0;        // interrupts recvRaw() has acted on
    uint32_t _hc_done_served = 0;    // that count when RxDone was last seen set
    bool _hc_done_seen = false;      // RxDone was set at the last check
    uint16_t _hc_unread = 0;         // times a finished packet sat unread from one check to the next
    uint16_t _rx_unread_cleared = 0; // times a read found nothing and RxDone was still set (see recvRaw)
    uint16_t _hc_err = 0;     // the chip's error flags when it was last found out of receive
    uint8_t _hc_bad = 0, _hc_lost = 0, _hc_mode = 0xFF;
    uint32_t _hc_sample_at = 0;
    uint16_t _hc_run = 0;     // signal readings in a row that were the same
    float _hc_rssi = 0;       // the last signal reading
    uint32_t _hc_frozen = 0;  // restarts that were for a receiver hung in receive
    // The record of the last hang, taken before anything is done about it: 'get radio.hang'
    struct HangSnap {
      uint32_t at_ms, heard_before_ms, irq, reg[3], resyncs;
      uint16_t err, fifo, st[4], seen;
      uint8_t mode, pkt, flags, nev;   // flags: 1 an interrupt was waiting to be read, 2 heard_before_ms is real
      uint8_t ps[10];
      struct { uint32_t before_ms; char what; uint16_t arg; } ev[5];   // the log's newest events then
    } _hang = {};
    bool _hang_any = false;
    bool _hc_hold = false;    // 'set radio.health hold': a hang is recorded and left alone, to be looked at
    bool _hc_held = false;    // hung now, recorded, left alone
    uint8_t _hc_frozen_gain = 0;   // the AGC's gain step at the last of those, before the restart (0: unread)
    uint16_t _hc_frozen_gain_run = 0;   // and for how many readings in a row it had been on that step
    uint8_t _hc_gain = 0;          // the AGC's gain step at the last reading
    uint8_t _hc_prod = 0;          // what prodding the AGC showed at the last hang: HC_PROD_* bits
    enum { HC_PROD_TOOK = 1, HC_PROD_MOVED_MANUAL = 2, HC_PROD_MOVED_AUTO = 4 };
    uint16_t _hc_gain_run = 0;     // readings in a row with the AGC on the same step
    int16_t _hc_frozen_rssi = 0;   // and the signal reading it was stuck on, dBm
#ifdef RXHEALTH_TEST
    bool _hc_off = false, _hc_fake_frozen = false;
    // Bench sender ('set dbg.txpair'): pairs of raw LoRa packets, B a set gap behind A, the gap swept
    // from one value to another over the run. Only on the bench frequency: it refuses anywhere else.
    static constexpr float TXPAIR_MHZ = 908.0f;
    struct { bool on; uint16_t n, sent, fail; uint8_t len_a, len_b, off_every; int32_t gap0_us, gap1_us; uint32_t period_ms, next_at; } _tb = {};
    bool txPairFreqOk() { return fabsf(((CustomLR2021 *)_radio)->getFreqMHz() - TXPAIR_MHZ) < 0.05f; }
    void txPairTick() {
      if (!_tb.on || (int32_t)(millis() - _tb.next_at) < 0) return;
      CustomLR2021* r = (CustomLR2021 *)_radio;
      if (!txPairFreqOk() || _link_up || _fsk_state != FSK_IDLE || r->isScanning() || !(isInRecvMode() || isIdleState())) {
        _tb.on = false;   // not on the bench frequency (or busy): nothing is sent
        return;
      }
      uint8_t buf[200];
      for (unsigned i = 0; i < sizeof(buf); i++) buf[i] = (uint8_t)(i * 37 + _tb.sent);
      buf[0] = 0xFF;   // payload version 3: the mesh drops it unread
      buf[2] = (uint8_t)(_tb.sent >> 8); buf[3] = (uint8_t)_tb.sent;   // buf[4]: the packet's length, set below
      int32_t gap = _tb.gap0_us;
      if (_tb.n > 1) gap += (int32_t)(((int64_t)(_tb.gap1_us - _tb.gap0_us) * _tb.sent) / (_tb.n - 1));
      bool off = _tb.off_every && (_tb.sent % _tb.off_every) == 0;   // A sent 18 kHz off: fails its CRC at the receiver
      _board->onBeforeTransmit();
      if (off) r->setFrequency(TXPAIR_MHZ + 0.018f);
      buf[1] = 'A'; buf[4] = _tb.len_a;
      int16_t a = r->transmit(buf, _tb.len_a);
      if (off) r->setFrequency(TXPAIR_MHZ);
      if (gap > 0) { delay(gap / 1000); delayMicroseconds(gap % 1000); }
      buf[1] = 'B'; buf[4] = _tb.len_b;
      int16_t b = _tb.len_b ? r->transmit(buf, _tb.len_b) : 0;
      _board->onAfterTransmit();
      if (a != RADIOLIB_ERR_NONE || b != RADIOLIB_ERR_NONE) _tb.fail++;
      if (++_tb.sent >= _tb.n) _tb.on = false;
      _tb.next_at = millis() + _tb.period_ms;
      idle();   // the next recvRaw() starts receive
    }
    uint8_t _hc_drop_irq = 0;
#endif
    bool _hc_heard = false, _hc_started = false, _hc_prev_ok = false;
    float _hc_freq = 0, _hc_bw = 0;
    uint8_t _hc_sf = 0, _hc_cr = 0;
    HealthKept _hc_prev = { 0, 0, 0, 0, 0, 0, 0, { 0, 0, 0 } };   // the run before this one

    static uint16_t hcCap(uint32_t v) { return v > 0xFFFF ? 0xFFFF : (uint16_t)v; }

    void healthKeep(uint32_t now) {
#if defined(NRF52_PLATFORM)
      HealthKept& k = KEPT_RAM(HealthKept, RADIO_HEALTH);
      if (!_hc_started) {
        _hc_started = true;
        if (k.magic == HC_MAGIC) { _hc_prev = k; _hc_prev_ok = true; }
      }
      k.magic = HC_MAGIC;
      k.up_s = now / 1000;
      k.heard_s = _hc_heard ? (now - _hc_heard_at) / 1000 : k.up_s;
      k.checks = _hc_checks;
      k.restarts = hcCap(_hc_restarts);
      k.reinits = hcCap(_hc_reinits);
      k.mode = _hc_mode;
#else
      (void)now;
#endif
    }

    void healthTick() {
      uint32_t now = millis();
      CustomLR2021* r = (CustomLR2021 *)_radio;
      if (now - _hc_sample_at >= HC_SAMPLE_MS) {   // the signal reading, for "hung in receive"
        _hc_sample_at = now;
        if (isInRecvMode() && !_link_up && _fsk_state != FSK_LISTENING && !r->isFskActive() && !r->isScanning()) {
          float v = getCurrentRSSI();
#ifdef RXHEALTH_TEST
          if (_hc_fake_frozen) v = -115;
#endif
          if (_hc_run && v == _hc_rssi) {
            if (_hc_run < 0xFFFF) _hc_run++;
          } else {
            _hc_rssi = v;
            _hc_run = 1;
          }
          uint8_t g = r->agcStepNow();
          if (_hc_gain_run && g == _hc_gain) {
            if (_hc_gain_run < 0xFFFF) _hc_gain_run++;
          } else {
            _hc_gain = g;
            _hc_gain_run = 1;
          }
        } else {
          _hc_run = _hc_gain_run = 0;
        }
      }
      if (now - _hc_at < HC_EVERY_MS) return;
      _hc_at = now;
      healthKeep(now);
#ifdef RXHEALTH_TEST
      if (_hc_off) return;
#endif
      // away on purpose (copy link, a listen) or sending: nothing to judge. A packet waiting to be read
      // is no reason to stand aside: the chip stays in receive then, and a flag that is never
      // cleared must not switch the check off.
      if (_link_up || _fsk_state == FSK_LISTENING || r->isFskActive() || (!isInRecvMode() && !isIdleState())) {
        _hc_bad = _hc_lost = 0;
        return;
      }
      if (r->lostSetup()) {          // the chip was reset
        r->chipStatus(&_hc_mode, NULL);
        _hc_bad = 0;
        if (++_hc_lost >= 2) {       // twice in a row: not one bad read
          _hc_lost = 0;
          healthReinit();
        }
        return;
      }
      _hc_lost = 0;
      uint8_t mode = 0xFF;
      if (isInRecvMode()) {
        if (r->isScanning()) { _hc_bad = 0; return; }   // the chip hops between modes: checkScan() watches it
        r->chipStatus(&mode, NULL);
        _hc_mode = mode;
        _hc_checks++;
        if (mode == HC_MODE_RX) {
          _hc_bad = 0;
          // In receive, but without a front-end calibration for this frequency? Seen on a NiceRF
          // board, 13 Dec 2026: after one boot the chip's error flags read 4200, the noise floor
          // stood 20 dB high and nothing was heard, with no other sign; the next boot was fine.
          uint16_t e = r->chipErrors();
          if (e != 0xFFFF && (e & HC_ERR_NO_FE_CAL)) {
            if (++_hc_nocal >= 2 && _hc_cal_fixes < HC_CAL_FIXES_MAX) {
              _hc_nocal = 0;
              _hc_cal_fixes++;
              _hc_err = e;
              healthReinit();
              return;
            }
          } else {
            _hc_nocal = 0;
          }
          // A finished packet nobody is coming for? The chip says a packet by raising a line; if that
          // edge is lost, or the read leaves the flag set, the line stays high, no edge follows and
          // nothing is read again, while the chip stays in Rx with a live signal reading. Seen on a
          // MeshTracker X1, 13 Dec 2026 (4 hours deaf, flags 00440111). RxDone set at two checks
          // running with no interrupt acted on in between: record it, start receive again.
          if (r->rxDoneUnread()) {
            if (_hc_done_seen && _hc_done_served == _irq_served && !_hc_hold) {
              _hc_done_seen = false;
              hangRecord(now, mode);
              _hang.flags |= 4;
              _hc_unread++;
              _hc_restarts++;
#ifdef RXHEALTH_TEST
              _hc_drop_irq = 0;
#endif
              logEvent('W', 0xFE);
              idle();
              return;
            }
            _hc_done_seen = true;
            _hc_done_served = _irq_served;
          } else {
            _hc_done_seen = false;
          }
          if (_hc_run < HC_FROZEN_RUN) _hc_held = false;
          if (_hc_run >= HC_FROZEN_RUN && !_hc_held) hangRecord(now, mode);
          if (_hc_run >= HC_FROZEN_RUN && _hc_hold) {
            if (!_hc_held) logEvent('W', 0xFF);   // hung, and left that way
            _hc_held = true;
            return;
          }
          if (_hc_run >= HC_FROZEN_RUN) {   // hung in receive
            _hc_frozen_gain = _hc_gain;
            _hc_frozen_gain_run = _hc_gain_run;
            _hc_frozen_rssi = (int16_t)_hc_rssi;
            _hc_prod = healthProdAgc(_hc_rssi);
            _hc_run = 0;
            _hc_restarts++;
            _hc_frozen++;
#ifdef RXHEALTH_TEST
            _hc_fake_frozen = false;
#endif
            logEvent('W', mode);
            idle();
          }
          return;
        }
      }                              // else idle: receive should have started on the last pass
      if (++_hc_bad < 2) return;     // twice in a row: not one bad read, or a moment between two commands
      _hc_err = r->chipErrors();
      if (_hc_bad >= 4) {            // starting again didn't hold
        _hc_bad = 0;
        healthReinit();
      } else {
        _hc_restarts++;
        logEvent('W', mode);
        idle();   // the next recvRaw() starts receive
      }
    }

    // The receiver is hung in receive: write down what the chip and the wrapper say, before the
    // AGC is prodded and receive started again (both would wipe it)
    void hangRecord(uint32_t now, uint8_t mode) {
      CustomLR2021* r = (CustomLR2021 *)_radio;
      HangSnap& h = _hang;
      h.at_ms = now;
      h.flags = (isIrqPending() ? 1 : 0) | (_hc_heard ? 2 : 0);
      h.heard_before_ms = _hc_heard ? now - _hc_heard_at : 0;
      h.mode = mode;
      h.pkt = 0xFF;
      h.irq = r->chipStatus(NULL, &h.pkt);
      r->hangRead(h.reg, &h.err, &h.fifo, h.st, h.ps);
      h.seen = r->rxSeen();
      h.resyncs = r->rxResyncs();
      h.nev = 0;
      for (int i = 0; i < _radio_log.count() && h.nev < 5; i++) {
        const RadioEvent& e = _radio_log.get(i);
        h.ev[h.nev].before_ms = now - e.at_millis;
        h.ev[h.nev].what = e.what;
        h.ev[h.nev].arg = e.arg;
        h.nev++;
      }
      _hang_any = true;
    }

    // 'get radio.hang' part 1 (state), 2 (.reg: registers and packet status), 3 (.log: counts, and the log before it)
    void formatHang(char* reply, int part) {
      if (!_hang_any) {
        strcpy(reply, "> no hang recorded");
        return;
      }
      const HangSnap& h = _hang;
      if (part == 1) {
        int n = snprintf(reply, REPLY_MAX, "> %lu s ago, heard %ld s before: mode %u pkt %u irq %08lx err %04x fifo %u",
                         (unsigned long)((millis() - h.at_ms) / 1000), (h.flags & 2) ? (long)(h.heard_before_ms / 1000) : -1L,
                         h.mode, h.pkt, (unsigned long)h.irq, h.err, h.fifo);
        if (n < REPLY_MAX) snprintf(&reply[n], REPLY_MAX - n, "%s%s%s", (h.flags & 4) ? ", packet unread" : "",
                                  (h.flags & 1) ? ", irq waiting" : "", _hc_held ? ", HELD" : "");
      } else if (part == 2) {
        int n = snprintf(reply, REPLY_MAX, "> agc %08lx gains %08lx rssi %08lx, status", (unsigned long)h.reg[0],
                         (unsigned long)h.reg[1], (unsigned long)h.reg[2]);
        for (int i = 0; i < 10 && n < REPLY_MAX; i++) n += snprintf(&reply[n], REPLY_MAX - n, " %02x", h.ps[i]);
      } else {
        int n = snprintf(reply, REPLY_MAX, "> chip count %u/%u/%u/%u ours %u, resyncs %lu; before it, ms:", h.st[0], h.st[1],
                         h.st[2], h.st[3], h.seen, (unsigned long)h.resyncs);
        for (int i = 0; i < h.nev && n < REPLY_MAX; i++) {
          n += snprintf(&reply[n], REPLY_MAX - n, " %lu%c%u", (unsigned long)h.ev[i].before_ms, h.ev[i].what, (unsigned)h.ev[i].arg);
        }
      }
    }

    // The receiver is hung in receive, its reading fixed at 'stuck'. Is it the AGC? Force a manual gain
    // step well away from the one it is on: did the chip take it (HC_PROD_TOOK), and does the
    // reading move now (HC_PROD_MOVED_MANUAL)? Then automatic again: does it move (HC_PROD_MOVED_AUTO)?
    // A reading that comes alive when only the gain was touched points at the AGC; one that stays
    // fixed through both points at the receiver behind it. Receive is started again either way.
    uint8_t healthProdAgc(float stuck) {
      CustomLR2021* r = (CustomLR2021 *)_radio;
      uint8_t res = 0;
      uint8_t to = _hc_gain > 7 ? 4 : 11;
      if (r->setGain(to) == RADIOLIB_ERR_NONE) {
        delay(3);
        if (r->agcStepNow() == to) res |= HC_PROD_TOOK;
        for (int i = 0; i < 6; i++) {
          if (getCurrentRSSI() != stuck) res |= HC_PROD_MOVED_MANUAL;
          delay(2);
        }
      }
      r->setGain(0);   // automatic
      delay(3);
      float first = getCurrentRSSI();
      for (int i = 0; i < 8; i++) {
        delay(2);
        if (getCurrentRSSI() != first) res |= HC_PROD_MOVED_AUTO;   // alive: not one value, old or new
      }
      return res;
    }

    // The chip from scratch (reset, patch, calibration), then the settings that were in use
    void healthReinit() {
      CustomLR2021* r = (CustomLR2021 *)_radio;
      uint8_t gain = r->rxGainLevel();
      bool ok = r->std_init(NULL);
      if (ok) {
        if (_hc_sf) {
          setParams(_hc_freq, _hc_bw, _hc_sf, _hc_cr);
        } else {   // never set: the build's own, which std_init() just applied
          updatePreamble(getSpreadingFactor());
          applySideDetectorConfig();
        }
        if (_tx_dbm != 127) _radio->setOutputPower(_tx_dbm);
        r->setRxBoostedGainMode(gain);
        _hc_reinits++;
      } else {
        _hc_reinit_fails++;   // tried again at the next checks
      }
      idle();
      logEvent('I', ok ? 1 : 0);
    }

    // eg. "> Rx, heard 12 s ago, 1 restarts, 0 setups (1 hung in Rx, last -115 dBm, gain G13 for 60 readings, AGC took/fixed/fixed)"
    void formatHealth(char* reply) {
      static const char* modes[] = { "sleep", "standby", "standby", "FS", "Rx", "Tx" };
      uint32_t now = millis();
      int n = snprintf(reply, REPLY_MAX, "> %s, ", _hc_mode < 6 ? modes[_hc_mode] : "?");
      if (n < REPLY_MAX) {
        n += _hc_heard ? snprintf(&reply[n], REPLY_MAX - n, "heard %lu s ago", (unsigned long)((now - _hc_heard_at) / 1000))
                       : snprintf(&reply[n], REPLY_MAX - n, "nothing heard");
      }
      if (n < REPLY_MAX) {
        n += snprintf(&reply[n], REPLY_MAX - n, ", %lu restarts, %lu setups", (unsigned long)_hc_restarts,
                      (unsigned long)_hc_reinits);
      }
      if (_hc_reinit_fails && n < REPLY_MAX) n += snprintf(&reply[n], REPLY_MAX - n, " (%lu failed)", (unsigned long)_hc_reinit_fails);
      if (_hc_frozen && n < REPLY_MAX) {
        // AGC prodded: manual step taken or not, reading moved under it or not, moved once automatic again or not
        n += snprintf(&reply[n], REPLY_MAX - n, " (%lu hung in Rx, last %d dBm, gain G%u for %u readings, AGC %s/%s/%s)",
                      (unsigned long)_hc_frozen, (int)_hc_frozen_rssi, (unsigned)_hc_frozen_gain, (unsigned)_hc_frozen_gain_run,
                      (_hc_prod & HC_PROD_TOOK) ? "took" : "refused", (_hc_prod & HC_PROD_MOVED_MANUAL) ? "moved" : "fixed",
                      (_hc_prod & HC_PROD_MOVED_AUTO) ? "moved" : "fixed");
      }
      if (_hc_cal_fixes && n < REPLY_MAX) n += snprintf(&reply[n], REPLY_MAX - n, " (%u uncalibrated)", (unsigned)_hc_cal_fixes);
      if (_hc_unread && n < REPLY_MAX) n += snprintf(&reply[n], REPLY_MAX - n, " (%u unread packet)", (unsigned)_hc_unread);
      if (_hc_err && n < REPLY_MAX) n += snprintf(&reply[n], REPLY_MAX - n, ", errors %04X", (unsigned)_hc_err);
      if (_hc_hold && n < REPLY_MAX) snprintf(&reply[n], REPLY_MAX - n, _hc_held ? "; HUNG NOW, held" : "; hold on");
    }

    // The run before this one, as it stood at its last check (nRF52: kept through the restart)
    // eg. "> up 18034 s, heard 14980 s before the end, Rx, 6011 checks, 0 restarts, 0 setups"
    void formatHealthBefore(char* reply) {
      static const char* modes[] = { "sleep", "standby", "standby", "FS", "Rx", "Tx" };
      if (!_hc_prev_ok) {
        strcpy(reply, "> nothing kept from the run before");
        return;
      }
      snprintf(reply, REPLY_MAX, "> up %lu s, heard %lu s before the end, %s, %lu checks, %u restarts, %u setups",
               (unsigned long)_hc_prev.up_s, (unsigned long)_hc_prev.heard_s,
               _hc_prev.mode < 6 ? modes[_hc_prev.mode] : "?", (unsigned long)_hc_prev.checks,
               (unsigned)_hc_prev.restarts, (unsigned)_hc_prev.reinits);
    }

    int _last_gain_step = -1;
    RecentHistory<RadioEvent, RADIO_LOG> _radio_log;
#ifdef RXFIFO_TEST
    struct FifoNote { uint32_t at; uint16_t lvl_before, plen; int16_t len; uint16_t lvl_after; uint32_t irq; uint16_t sum; uint16_t held; uint16_t rx, crc, hdr; uint8_t ff; };
    RecentHistory<FifoNote, 12> _ft_log;
    RecentHistory<FifoNote, 12> _ft_oddlog;
    uint32_t _ft_reads = 0, _ft_odd = 0;
    uint16_t _tv_kind[4] = { 0, 0, 0, 0 };   // packets that weren't a whole bench packet, by how they were read (CustomLR2021::rxKind)
    struct BadNote { uint8_t len, kind, b[6]; };
    RecentHistory<BadNote, 8> _tv_badlog;
    void noteBad(const uint8_t* bytes, int len, uint8_t kind) {
      _tv_kind[kind & 3]++;
      BadNote n = { (uint8_t)len, kind, { 0, 0, 0, 0, 0, 0 } };
      for (int i = 0; i < 6 && i < len; i++) n.b[i] = bytes[i];
      _tv_badlog.add(n);
    }
    uint32_t _tv_a = 0, _tv_b = 0, _tv_bad = 0, _tv_other = 0;   // bench packets passed on whole (A, B), mangled, and anything else
    uint32_t _ft_hold_ms = 0, _ft_irq_at = 0;
    bool _ft_holding = false;
#endif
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
    bool _cc_code_known = false;     // it caught frames on this channel before this boot (saved)
    uint8_t _cc_code_saved = 0xFF;
    int8_t _cc_win_phase = -1;       // the first frame (of 32) the open window covers; -1: not an aimed window
    bool _cc_win_hit = false;
    uint32_t _cc_win_listens = 0, _cc_win_cut = 0;   // the listen counters when the window was asked for
    // frames an aimed window covers: on 1 Dec 3 single-frame windows in a row found empty slots
    static constexpr int CC_SPAN = 3;
    // The time from FLEX (docs/clock_calibration.md). Each kept catch's cycle and frame say when in the hour
    // it was sent; frame 0 of a cycle can also carry the date, time and zone. What the frame number may do
    // depends on what is known of the clock (clockcal::TimeState). A move of more than CC_TIME_DEAD_US is
    // made; one frame is enough for a move forward of up to CC_TIME_ONE_FWD_S or back of up to
    // CC_TIME_HOLD_S, anything bigger waits for a second frame that agrees.
    static constexpr int CC_WORDS_LEN = 48;          // bytes after the sync word, through block 0
    static constexpr int32_t CC_TIME_DEAD_US = 3000;
    static constexpr int32_t CC_TIME_ONE_FWD_S = 300;
    static constexpr int32_t CC_TIME_HOLD_S = 5;     // back by up to this: the clock stands still; more: it steps back
    uint8_t _cc_time_state = clockcal::TIME_UNSET;
    bool _cc_time_started = false, _cc_time_restoring = false;
    bool _cc_time_hour_ok = false;   // the hour came from outside or from time words (not only carried over a reset)
    uint32_t _cc_tsave_at = 0;
    uint32_t _cc_tw_plan_at = 0;
    uint32_t _cc_tw_due = 0;         // a listen for frame 0 of a cycle (time words) is planned for then
    bool _cc_tw_listen = false, _cc_tw_ok = false, _cc_more = false;
    uint32_t _cc_tw_listens = 0, _cc_tw_frames = 0, _cc_tw_read = 0, _cc_tw_sets = 0, _cc_tw_wait = 0, _cc_tw_bad = 0;
    int64_t _cc_tw_prev_us = 0, _cc_tw_prev_t = 0;   // the last frame's time words, waiting for one that agrees
    bool _cc_tw_prev = false;
    int64_t _cc_tw_last_us = 0;      // the last time words read (UTC at their frame's start)
    uint32_t _cc_tw_last_ms = 0;
    int64_t _cc_tw_err_us = 0;
    clockcal::FlexTimeWords _cc_tw_w = {};   // the last frame's words, as read
    uint8_t _cc_tw_w_cyc = 0;
    uint32_t _cc_tw_part = 0;
    // frame-0 listens, for finding out why they miss
    static constexpr uint32_t CC_TW_LEAD_MS = 400;   // queued this long before the frame's sync stamp
    static constexpr uint32_t CC_TW_LEN_MS = 900;
    static constexpr uint32_t CC_NEED_WIN_MS = 120000UL;
    static constexpr uint32_t CC_GIVE_UP_MS = 24UL * 3600000UL;
    uint32_t _cc_quiet_from = 0;   // lock-on has been trying since then (millis)
    static constexpr uint32_t CC_TW_RELAXED_MS = 64UL * 60000UL;   // 16 cycles: the next listen falls one cycle later in the hour
    uint32_t _cc_tw_urgent = 0;
    uint32_t _cc_tw_q_ms = 0, _cc_tw_sync_ms = 0, _cc_tw_delay = 0, _cc_tw_delay_max = 0, _cc_tw_setup = 0;
    int32_t _cc_tw_lead = 0;
    uint32_t _cc_tw_tight = 0, _cc_tw_held = 0, _cc_tw_irq = 0, _cc_tw_rej = 0, _cc_tw_skip = 0;
    uint32_t _cc_tw_pre = 0, _cc_tw_sok = 0, _cc_tw_sfail = 0, _cc_tw_l_pre = 0, _cc_tw_l_sok = 0, _cc_tw_l_sfail = 0;
    uint32_t _cc_tw_with_pre = 0, _cc_tw_with_sok = 0;
    CustomLR2021::FskStats _cc_tw_stats0 = {};
    bool _cc_tw_stats_open = false;
    // every clock listen: what the chip counted, and its error flags after
    CustomLR2021::FskStats _cc_rx0 = {};
    bool _cc_rx_open = false;
    uint32_t _cc_rx_pre = 0, _cc_rx_sok = 0, _cc_rx_sf = 0, _cc_rx_ms = 0, _cc_rx_n = 0, _cc_rx_nosync = 0;
    uint16_t _cc_rx_err = 0;
    bool _cc_tw_all = false;   // bench: keep listening for frame 0 every cycle (not saved)
    uint8_t _cc_zone = 0xFF;         // the last zone word (table A-19 code), 0xFF: none
    bool _cc_zone_std = true;
    bool _cc_time_on = false;
    int8_t _cc_time_net = 18;        // the network's clock minus UTC, seconds (GPS time: 18)
    bool _cc_num_have = false, _cc_time_have = false;
    int64_t _cc_num_t = 0;           // the last numbered frame: its radio count, number in the hour, segment
    int32_t _cc_num = 0;
    uint32_t _cc_num_seg = 0;
    uint8_t _cc_time_cycle = 0, _cc_time_frame = 0;
    int64_t _cc_time_ahead_us = 0;   // the clock against the last frame's number, before any move
    uint32_t _cc_time_ms = 0;
    uint32_t _cc_time_sets = 0, _cc_time_far = 0, _cc_time_odd = 0, _cc_time_bad = 0, _cc_time_wait = 0;
    int64_t _cc_time_moved_ms = 0;

    struct CcSaved { uint32_t magic; uint8_t cap, every, src, time; float flex_mhz; int32_t slow; };
    static const uint32_t CC_MAGIC = 0x434C4B31;   // "CLK1"

    // Where the clock's two small files are kept: the chip's own flash, or an external flash chip where the
    // build has one (ccSetStore; it takes far more erase cycles). A file not on the external chip yet is read
    // from the chip's own flash, and removed from there once it has been written outside.
    Adafruit_LittleFS* _cc_fs = &InternalFS;
    Adafruit_LittleFS_Namespace::File ccOpenRead(const char* name) {
      using namespace Adafruit_LittleFS_Namespace;
      File f = _cc_fs->open(name, FILE_O_READ);
      if (!f && _cc_fs != &InternalFS) f = InternalFS.open(name, FILE_O_READ);
      return f;
    }
    Adafruit_LittleFS_Namespace::File ccOpenWrite(const char* name) {
      using namespace Adafruit_LittleFS_Namespace;
      _cc_fs->remove(name);
      File f = _cc_fs->open(name, FILE_O_WRITE);
      if (f && _cc_fs != &InternalFS && InternalFS.exists(name)) InternalFS.remove(name);
      return f;
    }

    void ccLoad() {
      using namespace Adafruit_LittleFS_Namespace;
      File f = ccOpenRead("/clkcal");
      if (!f) return;
      CcSaved v;
      if (f.read((uint8_t*)&v, sizeof(v)) == (int)sizeof(v) && v.magic == CC_MAGIC) {
        _cc_cap = v.cap <= clockcal::SRC_FLEX ? v.cap : clockcal::SRC_MESH;
        _cc_every = v.every >= 2 ? v.every : 20;
        _cc_flex_mhz = v.flex_mhz;
        _cc_time_on = (v.time & 0x80) != 0;                       // 0 from an older build: off, 18 s
        _cc_time_net = (v.time & 0x7F) ? (int8_t)((v.time & 0x7F) - 64) : 18;
        if ((v.src >> 4) >= 1 && (v.src >> 4) <= 5) {   // the speed code that caught frames here (none from an older build)
          _cc_code = _cc_code_saved = (v.src >> 4) - 1;
          _cc_code_known = true;
        }
        v.src &= 0x0F;
        if (v.src >= clockcal::SRC_MESH && v.slow > -clockcal::MAX_SLOW_PPB && v.slow < clockcal::MAX_SLOW_PPB) {
          _cc_slow.set(v.slow, v.src);   // the last offset, until this boot measures its own
          _cc_saved_val = v.slow;
        }
      }
      f.close();
    }
    void ccSave() {
      using namespace Adafruit_LittleFS_Namespace;
      bool code = _cc_catches > 0 || _cc_code_known;
      _cc_code_saved = code ? _cc_code : 0xFF;
      CcSaved v = { CC_MAGIC, _cc_cap, _cc_every,
                    (uint8_t)((_cc_slow.have() ? _cc_slow.source() : 0) | (code ? (_cc_code + 1) << 4 : 0)),
                    (uint8_t)((_cc_time_on ? 0x80 : 0) | ((_cc_time_net + 64) & 0x7F)), _cc_flex_mhz,
                    _cc_slow.value() };
      File f = ccOpenWrite("/clkcal");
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
      if (_cc_catches > 0 && _cc_code != _cc_code_saved) ccSave();   // the speed code that works here, for the next boot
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
      if (locked) {
        _cc_quiet_from = now ? now : 1;
        ccWordsWindow(now);
        if (_fsk_state != FSK_IDLE) return;
      }
      if (_cc_win_due == 0) {   // plan the next window
        if (!locked) {
          if (_cc_catches != _cc_acq_catches) { _cc_acq_catches = _cc_catches; _cc_acq_miss = 0; }
          // A repeater doesn't move. A channel that has never given a frame here and gives none in a day
          // of tries has nothing on it: FLEX switches itself off (the channel is kept, 'get clk.flex' says
          // so, 'set clk.flex' starts again). One that has worked here is tried once a day after that.
          if (_cc_quiet_from == 0) _cc_quiet_from = now ? now : 1;
          bool day = now - _cc_quiet_from > CC_GIVE_UP_MS;
          if (day && _cc_catches == 0 && !_cc_code_known) {
            _cc_flex_mhz = -_cc_flex_mhz;
            ccSave();
            return;
          }
          // A channel's traffic repeats each minute (32 frames), and on a quiet one most of it sits in a few
          // frames of the 32, so a lock-on listen lasts a minute (it ends at the first frame caught). 15 s
          // listens missed often on 2 Dec, and a speed code got one try per round.
          // The speed code isn't known: each listen is the next code; after all five the wait is 10 minutes,
          // doubling after each round that heard nothing (to 160): a channel that has gone quiet costs little.
          // Known (it has caught frames here, this boot or before: a channel's kind of frame doesn't
          // change): the same waits with that code alone.
          bool known = _cc_catches > 0 || _cc_code_known;
          uint8_t m = _cc_acq_miss;
          uint32_t wait = (!known && _cc_code != 4) ? 75000UL : (600000UL << (m < 4 ? m : 4)) + 15000UL;
          if (day) wait = CC_GIVE_UP_MS;
          if (_cc_win_at && now - _cc_win_at < wait) return;
          if (_cc_win_at && _cc_catches == _cc_acq_catches) {   // the last lock-on heard nothing
            if (known) { if (_cc_acq_miss < 200) _cc_acq_miss++; }
            else {
              _cc_code = (_cc_code + 1) % 5;
              if (_cc_code == 0) _cc_acq_miss++;
            }
          }
          ccOpen(60000);   // all 32 frames of the minute
          _cc_acq++;
          return;
        }
        if (_cc_win_phase >= 0) {   // the last aimed window heard nothing: all its frames were empty
          // (a window that never got the radio, or was cut short by a transmit, says nothing about them)
          if (!_cc_win_hit && _fsk_listens != _cc_win_listens && _fsk_cut == _cc_win_cut)
            for (int j = 0; j < CC_SPAN; j++) _cc_flex.score((_cc_win_phase + j) % clockcal::FlexFit::PHASES, false);
          _cc_win_phase = -1;
        }
        // a clock that needs the time can't aim at frame 0 until a frame has given its number: until then
        // a window every 2 minutes (a caught frame's number can be unreadable)
        bool numbered = _cc_num_have && _cc_num_seg == _cc_fly.segment();
        uint32_t every_ms = (ccNeedTime() && !numbered) ? CC_NEED_WIN_MS : (uint32_t)_cc_every * 60000UL;
        if (now - _cc_win_at < every_ms) return;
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

    void ccOpen(uint32_t ms, bool words = false) {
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
      cfg.pkt_len = words ? CC_WORDS_LEN : 8;   // words: on through the frame's first data block
      if (!words) { _cc_win_listens = _fsk_listens; _cc_win_cut = _fsk_cut; }
      if (!startFskListen(cfg, ms)) return;
      _cc_listen = true;
      _cc_tw_listen = words;
      _cc_more = false;
      if (words) { _cc_tw_listens++; return; }   // not one of the clock's windows: their timing stays as it was
      _cc_win_at = millis();
      _cc_windows++;
    }

    // a frame heard: the radio count at its sync word, on the flywheel's time base
    void ccCatch(CustomLR2021* r, float* rssi) {
      uint32_t since = 0, free = 0;
      r->readTimestamp(2, &since);   // ticks since the sync word
      r->readTimestamp(0, &free);    // the flywheel count now (a few us later: 1 SPI command)
      uint8_t d[CC_WORDS_LEN];
      uint8_t len = _fsk_cfg.pkt_len <= sizeof(d) ? (uint8_t)_fsk_cfg.pkt_len : (uint8_t)sizeof(d);
      _cc_irqs++;
      if (_cc_tw_listen) _cc_tw_irq++;
      int16_t rs = r->fskRead(d, len, rssi);
      if (rs != RADIOLIB_ERR_NONE) { _cc_read_err++; _cc_last_err = rs; return; }
      _cc_last_rssi = (int8_t)*rssi;
      if (!ccFrameLooksRight(d, ccCode(_cc_code))) { _cc_rejects++; if (_cc_tw_listen) _cc_tw_rej++; return; }
      int64_t t = _cc_fly.unwrap(free) - (int64_t)since;
      if (_cc_flex.add(t, _cc_fly.segment(), millis())) {
        _cc_catches++;
        int ph = _cc_flex.phaseOf(t);
        if (!_cc_tw_listen) {
          if (_cc_win_phase >= 0 && !_cc_win_hit)   // the window's frames before this one were empty
            for (int j = _cc_win_phase; j % clockcal::FlexFit::PHASES != ph && j < _cc_win_phase + CC_SPAN; j++)
              _cc_flex.score(j % clockcal::FlexFit::PHASES, false);
          _cc_flex.score(ph, true);
          _cc_win_hit = true;
        }
        uint8_t cyc = 0, frm = 0;
        bool numbered = ccTime(&d[4], t, &cyc, &frm);
        if (numbered && len >= CC_WORDS_LEN && frm == 0) ccWords(d, t, cyc);
        // one catch per window is all it needs, unless a move of the clock waits for a second frame
        if (!_cc_more) _cc_listen = false;
        else if (!_cc_tw_listen && _cc_every > 1)   // and the next window comes soon, not in 20 minutes
          _cc_win_at = millis() - (uint32_t)_cc_every * 60000UL + 20000UL;
      } else {
        _cc_rejects++;
      }
    }

    static clockcal::TimeKeep& ccKeep() { return clockcal::timeKeep(); }
    static CustomLR2021Wrapper*& ccSelf() { static CustomLR2021Wrapper* w = NULL; return w; }
    // something set the clock (the console, GPS, a companion): it is as good as what set it
    static void ccClockSet(uint32_t unix_s) {
      CustomLR2021Wrapper* w = ccSelf();
      if (!w || w->_cc_time_restoring) return;
      if (unix_s >= clockcal::TIME_MIN_SANE) {
        w->_cc_time_state = clockcal::TIME_SET;
        w->_cc_time_hour_ok = true;
        ccKeep().put(unix_s, clockcal::TIME_SET);
      } else {   // set to nothing (clkreboot): forget what was kept, too
        w->_cc_time_state = clockcal::TIME_UNSET;
        w->_cc_time_hour_ok = false;
        ccKeep().clear();
        w->_cc_fs->remove("/clktime");
        if (w->_cc_fs != &InternalFS) InternalFS.remove("/clktime");
      }
      w->_cc_tw_prev = false;
    }
    // At start: a clock that starts from nothing takes the time kept in RAM through the reset (then it is
    // behind by the reset: TIME_FLOOR), or else the last time saved to flash (then it is behind by nobody
    // knows what: the clock won't read earlier than it has, but the hour is unknown).
    void ccTimeStart(mesh::RTCClock& rtc) {
      using namespace Adafruit_LittleFS_Namespace;
      _cc_time_started = true;
      ccSelf() = this;
      clockcal::onClockSet = &ccClockSet;
      int64_t ms;
      if (!rtc.getTimeMs(&ms)) return;   // not a clock that counts time itself
      uint32_t now_s = rtc.getCurrentTime();
      if (now_s >= clockcal::TIME_MIN_SANE) { _cc_time_state = clockcal::TIME_SET; _cc_time_hour_ok = true; return; }
      _cc_time_restoring = true;
      clockcal::TimeKeep& k = ccKeep();
      if (k.good() && k.unix_s >= clockcal::TIME_MIN_SANE) {
        rtc.setCurrentTime(k.unix_s);
        _cc_time_state = clockcal::TIME_FLOOR;
      } else {
        uint32_t saved[2] = { 0, 0 };
        File f = ccOpenRead("/clktime");
        if (f) {
          if (f.read((uint8_t*)saved, sizeof(saved)) == (int)sizeof(saved) && saved[0] == clockcal::TimeKeep::MAGIC &&
              saved[1] >= clockcal::TIME_MIN_SANE) rtc.setCurrentTime(saved[1]);
          f.close();
        }
      }
      _cc_time_restoring = false;
    }
    void ccSaveTime(uint32_t unix_s) {
      using namespace Adafruit_LittleFS_Namespace;
      _cc_tsave_at = millis();
      if (_cc_tsave_at == 0) _cc_tsave_at = 1;
      uint32_t v[2] = { clockcal::TimeKeep::MAGIC, unix_s };
      File f = ccOpenWrite("/clktime");
      if (!f) return;
      f.write((const uint8_t*)v, sizeof(v));
      f.close();
    }

    // the clock (unix us) at radio count t (a sync word's stamp), read at a device tick
    bool ccClockAt(int64_t t, int64_t* at_us) {
      int64_t ms;
      uint32_t ts;
      if (!_cc_rtc) return false;
      ccSample(0, &ts);
      if (!_cc_rtc->getTimeMs(&ms)) return false;
      *at_us = ms * 1000 - (_cc_fly.unwrap(ts) - t) / 32;
      return true;
    }
    // moves the clock by us: a little back by standing still, anything else at once
    bool ccMove(int64_t us) {
      int64_t ms = (us + (us < 0 ? -500 : 500)) / 1000;
      bool ok = (ms >= -(int64_t)CC_TIME_HOLD_S * 1000 && ms <= 60000) ? _cc_rtc->adjustMs((int32_t)ms) : _cc_rtc->stepMs(ms);
      if (ok) _cc_time_moved_ms += ms;
      return ok;
    }

    // A kept catch's frame info word (cycle, frame): the clock against the time the number says, and the
    // clock moved to it when asked. t = the radio count at the sync word. False when the word can't be read.
    bool ccTime(const uint8_t* word, int64_t t, uint8_t* cyc_out, uint8_t* frm_out) {
      uint8_t cyc, frm;
      if (!clockcal::flexFrameInfo(word, &cyc, &frm)) { _cc_time_bad++; return false; }
      *cyc_out = cyc;
      *frm_out = frm;
      int32_t num = cyc * 128 + frm;
      // the frames counted since the last numbered frame must match the numbers
      bool agrees = true, second = false;
      if (_cc_num_have && _cc_num_seg == _cc_fly.segment()) {
        const int32_t H = clockcal::FLEX_HOUR_FRAMES;
        int64_t n = llround((double)(t - _cc_num_t) / clockcal::FlexFit::PERIOD);
        agrees = (int32_t)(((_cc_num + n) % H + H) % H) == num;
        second = agrees && n != 0;
      }
      _cc_num_have = true;
      _cc_num_t = t;
      _cc_num = num;
      _cc_num_seg = _cc_fly.segment();
      if (!agrees) { _cc_time_odd++; return false; }   // one of the two was wrong: this one stands for the next
      int64_t at_us;
      if (!ccClockAt(t, &at_us)) return true;
      int64_t ahead = clockcal::flexClockAhead(at_us, cyc, frm, _cc_time_net);
      _cc_time_cycle = cyc;
      _cc_time_frame = frm;
      _cc_time_ahead_us = ahead;
      _cc_time_ms = millis();
      _cc_time_have = true;
      if (!_cc_time_on) return true;
      bool refused;
      int64_t move = clockcal::flexFrameMove(_cc_time_state, ahead, &refused);
      if (refused) { _cc_time_far++; return true; }
      if (move < CC_TIME_DEAD_US && move > -CC_TIME_DEAD_US) return true;
      bool one = move > 0 ? move <= (int64_t)CC_TIME_ONE_FWD_S * 1000000LL : move >= -(int64_t)CC_TIME_HOLD_S * 1000000LL;
      if (!one && !second) { _cc_time_wait++; _cc_more = true; return true; }   // a big move: wants a second frame
      if (ccMove(move)) {
        _cc_time_sets++;
        _cc_time_state = clockcal::TIME_SET;   // (carried over a reset: right now if it was down under an hour)
        _cc_more = false;
      }
      return true;
    }

    // Frame 0 of a cycle, caught with its first data block: the date, time and zone words if it has them.
    // They give the whole time, so they may move the clock any distance, either way. One frame is enough
    // when no word needed 2 bits corrected and the clock isn't set; otherwise a second frame has to agree.
    void ccWords(const uint8_t* d, int64_t t, uint8_t cyc) {
      clockcal::FlexTimeWords w;
      _cc_tw_frames++;
      if (!clockcal::flexTimeWords(d, &w)) return;
      _cc_tw_w = w;   // as read (reports)
      _cc_tw_w_cyc = cyc;
      if (w.have_zone) { _cc_zone = w.zone; _cc_zone_std = w.standard; }
      else if (_cc_zone != 0xFF) { w.zone = _cc_zone; w.standard = _cc_zone_std; w.have_zone = true; }
      int64_t utc_us, at_us;
      // the time is the frame's own start: on the network's clock minute 4 x cycle (local time adds the
      // zone's odd minutes, if it has any) and no seconds
      int32_t east = 0;
      if (!w.have_date || !w.have_time || !w.have_zone) { _cc_tw_part++; return; }   // a word missing or unreadable
      if (!clockcal::flexWordsUnix(w, _cc_time_net, &utc_us) || !clockcal::flexZoneSeconds(w.zone, &east) ||
          w.minute != (cyc * 4 + ((east / 60) % 60 + 60) % 60) % 60 || w.sec8 != 0 || w.sec64 != 0) { _cc_tw_bad++; return; }
      _cc_tw_read++;
      _cc_tw_last_us = utc_us;
      _cc_tw_last_ms = millis();
      bool second = _cc_tw_prev && _cc_num_seg == _cc_fly.segment();
      if (second) {
        int64_t gap = (utc_us - _cc_tw_prev_us) - (t - _cc_tw_prev_t) / 32;
        second = gap > -50000 && gap < 50000 && t != _cc_tw_prev_t;
      }
      _cc_tw_prev = true;
      _cc_tw_prev_us = utc_us;
      _cc_tw_prev_t = t;
      if (!ccClockAt(t, &at_us)) return;
      int64_t err = at_us - (utc_us + clockcal::FLEX_STAMP_US);   // the clock ahead of the words
      _cc_tw_err_us = err;
      int64_t a = err < 0 ? -err : err;
      bool small = a <= (int64_t)CC_TIME_HOLD_S * 1000000LL;
      if (!small && !second && (w.fixed > 1 || _cc_time_state == clockcal::TIME_SET)) { _cc_tw_wait++; return; }
      if (!_cc_time_on) return;
      if (a >= CC_TIME_DEAD_US && !ccMove(-err)) return;
      if (a >= CC_TIME_DEAD_US) _cc_tw_sets++;
      _cc_time_state = clockcal::TIME_SET;
      _cc_time_hour_ok = true;
      _cc_tw_ok = true;
    }

    // Time words come in frame 0 of a cycle (every 4 minutes; a carrier that sends them has to in cycle 0,
    // and may in others). Once frames are numbered, a listen is aimed at each cycle's frame 0 while the
    // clock needs the time, then at one every 64 minutes. Only frame kinds whose data a 2-level listen
    // can read: 1600 symbols a second (B068, 870C).
    // the clock isn't set, or its hour is only what was carried over a reset: FLEX's time comes first
    bool ccNeedTime() const { return _cc_time_on && (_cc_time_state != clockcal::TIME_SET || !_cc_time_hour_ok); }

    void ccWordsWindow(uint32_t now) {
      if (!_cc_time_on || _cc_code > 1 || !_cc_num_have || _cc_num_seg != _cc_fly.segment()) { _cc_tw_due = 0; return; }
      if (_cc_tw_due == 0) {
        if ((int32_t)(now - _cc_tw_plan_at) < 0) return;
        uint32_t ts;
        ccSample(0, &ts);
        int64_t rnow = _cc_fly.unwrap(ts);
        const int32_t H = clockcal::FLEX_HOUR_FRAMES;
        int64_t j = (int64_t)ceil((double)(rnow + 3 * 32000000LL - _cc_num_t) / clockcal::FlexFit::PERIOD);
        int32_t num = (int32_t)(((_cc_num + j) % H + H) % H);
        j += (128 - num % 128) % 128;   // the next frame 0
        int64_t at = _cc_num_t + (int64_t)llround(j * clockcal::FlexFit::PERIOD);   // that frame's sync stamp
        if (at - rnow > 300 * 32000000LL) { _cc_tw_plan_at = now + 60000; return; }   // far off: plan it nearer the time
        _cc_tw_sync_ms = millis() + (uint32_t)((at - rnow) / 32000);
        _cc_tw_due = _cc_tw_sync_ms - CC_TW_LEAD_MS;   // well before the frame: the radio may not be free at once
        if (_cc_tw_due == 0) _cc_tw_due = 1;
        return;
      }
      if ((int32_t)(now - _cc_tw_due) < 0) return;
      bool late = now - _cc_tw_due > 250;   // something else had the radio
      _cc_tw_due = 0;
      if (late) { _cc_tw_skip++; return; }
      if (_cc_win_due && (int32_t)(_cc_win_due - now) < 1500) { _cc_tw_skip++; return; }   // one of the clock's windows is about to open
      _cc_tw_q_ms = now;
      // While the clock needs the time (not set, or its hour not confirmed) every cycle's frame 0 is tried and
      // the listen doesn't wait for the mesh's repeats: it has one moment to start. Once the clock is right it
      // listens about once an hour, a cycle later each time (the carrier sends the words in no fixed cycle),
      // and waits its turn like any other listen; one that never got the radio tries the next cycle.
      bool need = ccNeedTime();
      ccOpen(CC_TW_LEN_MS, true);   // through the frame's start, its sync, then 48 bytes (240 ms)
      _fsk_no_hold = need;
      if (need) _cc_tw_urgent++;
      if (!need && !_cc_tw_all) _cc_tw_plan_at = now + CC_TW_RELAXED_MS;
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
        if (_cc_flex_mhz < 0) {   // it switched itself off
          snprintf(reply, REPLY_MAX, "> off: no frame on %.4f MHz in a day ('set clk.flex %.4f' tries again)", -_cc_flex_mhz, -_cc_flex_mhz);
          return true;
        }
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
      // bench: 'get clk.sweep <MHz> <n> [dwell us] [step kHz]': signal strength on n channels (25 kHz steps), then
      // the six strongest as index:avg/max dBm, and the lowest average (the floor)
      if (strncmp(command, "get clk.sweep ", 14) == 0) {
        char* e;
        float f0 = strtof(&command[14], &e);
        long n = strtol(e, &e, 10), dwell = strtol(e, &e, 10);
        float step = strtof(e, NULL);
        if (dwell <= 0) dwell = 2000;
        if (step <= 0) step = 25.0f;
        static int8_t av[128], mx[128];
        if (f0 < 150 || n < 1 || n > 128 || dwell > 100000 || _fsk_state != FSK_IDLE) { strcpy(reply, "Error: get clk.sweep <MHz> <n 1-128> [dwell us] [step kHz]"); return true; }
        uint32_t took = 0;
        int16_t st = ((CustomLR2021 *)_radio)->rssiSweep(f0, step, (uint8_t)n, (uint32_t)dwell, av, mx, &took);
        clearIrqPending();
        applySideDetectorConfig();
        idle();
        if (st != RADIOLIB_ERR_NONE) { snprintf(reply, REPLY_MAX, "Error: %d", st); return true; }
        int lo = 0;
        for (int i = 0; i < n; i++) if (av[i] < lo) lo = av[i];
        int k = snprintf(reply, REPLY_MAX, "> %lu us, floor %d |", (unsigned long)took, lo);
        bool used[128] = { false };
        for (int j = 0; j < 6 && j < n; j++) {
          int b = -1;
          for (int i = 0; i < n; i++) if (!used[i] && (b < 0 || mx[i] > mx[b])) b = i;
          used[b] = true;
          k += snprintf(&reply[k], REPLY_MAX - k, " %d:%d/%d", b, av[b], mx[b]);
        }
        return true;
      }
      if (strcmp(command, "get clk.flex.rx") == 0) {   // the last clock listen as the chip saw it; chip error flags now
        snprintf(reply, REPLY_MAX, "> last %lu ms: pre %lu sok %lu sf %lu err %04x | %lu listens, %lu no sync | fail %lu held %lu cut %lu | err now %04x",
                 (unsigned long)_cc_rx_ms, (unsigned long)_cc_rx_pre, (unsigned long)_cc_rx_sok, (unsigned long)_cc_rx_sf, _cc_rx_err,
                 (unsigned long)_cc_rx_n, (unsigned long)_cc_rx_nosync, (unsigned long)_fsk_fail, (unsigned long)_fsk_held,
                 (unsigned long)_fsk_cut, ((CustomLR2021 *)_radio)->chipErrors());
        return true;
      }
      if (strcmp(command, "get clk.time.dbg") == 0) {   // the frame-0 listens: timing and what the chip saw
        // start delay last/max, radio setup, ms from listening to the sync (last), listens with under 60 ms;
        // never started / skipped; packets in / wrong code; chip totals: preambles, syncs, sync fails; listens with each
        snprintf(reply, REPLY_MAX, "> dly %lu/%lu set %lu lead %ld tight %lu | urg %lu held %lu skip %lu | irq %lu rej %lu | pre %lu sok %lu sf %lu | lis pre %lu sok %lu",
                 (unsigned long)_cc_tw_delay, (unsigned long)_cc_tw_delay_max, (unsigned long)_cc_tw_setup, (long)_cc_tw_lead,
                 (unsigned long)_cc_tw_tight, (unsigned long)_cc_tw_urgent, (unsigned long)_cc_tw_held, (unsigned long)_cc_tw_skip, (unsigned long)_cc_tw_irq,
                 (unsigned long)_cc_tw_rej, (unsigned long)_cc_tw_pre, (unsigned long)_cc_tw_sok, (unsigned long)_cc_tw_sfail,
                 (unsigned long)_cc_tw_with_pre, (unsigned long)_cc_tw_with_sok);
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
        int64_t unix_ms = 0;
        if (_cc_rtc) _cc_rtc->getTimeMs(&unix_ms);   // the clock at that tick (0: not a clock that counts)
        int64_t trim_us = _cc_rtc ? _cc_rtc->getTrimPs() / 1000000 : 0;
        sprintf(reply, "> %lu %lu %ld %d %lu.%03lu", (unsigned long)ticks, (unsigned long)ms, (long)trim_us,
                _cc_rtc && _cc_rtc->takesRateTrim() ? 1 : 0, (unsigned long)(unix_ms / 1000), (unsigned long)(unix_ms % 1000));
        return true;
      }
      if (strcmp(command, "get clk.time") == 0) {
        // e.g. "> on, net +18 s, set: cycle 6 frame 52 41s ago, clock +0.4 ms | moved 2 (+1234 ms), 0 refused, 0 odd, 1 unread, 0 waiting"
        // the clock: not set / kept (carried through a reset in RAM) / set; "(hour?)": set from a kept clock and a frame
        // number, right if it was down under an hour
        static const char* const ST[3] = { "not set", "kept", "set" };
        int n = snprintf(reply, REPLY_MAX, "> %s, net %+d s, %s%s: ", _cc_time_on ? "on" : "off", _cc_time_net, ST[_cc_time_state],
                         _cc_time_state == clockcal::TIME_SET && !_cc_time_hour_ok ? " (hour?)" : "");
        if (!_cc_time_have) n += snprintf(&reply[n], REPLY_MAX - n, "no frame yet");
        else n += snprintf(&reply[n], REPLY_MAX - n, "cycle %u frame %u %lus ago, clock %+.1f ms", _cc_time_cycle, _cc_time_frame,
                           (unsigned long)((millis() - _cc_time_ms) / 1000), _cc_time_ahead_us / 1000.0);
        snprintf(&reply[n], REPLY_MAX - n, " | moved %lu (%+.0f ms), %lu refused, %lu odd, %lu unread, %lu waiting", (unsigned long)_cc_time_sets,
                 (double)_cc_time_moved_ms, (unsigned long)_cc_time_far, (unsigned long)_cc_time_odd, (unsigned long)_cc_time_bad,
                 (unsigned long)_cc_time_wait);
        return true;
      }
      if (strcmp(command, "get clk.time.words") == 0) {
        // e.g. "> 12/5/1 read (0 part, 0 bad, 0 wait), set 1 | 1796186142 310s ago, clock -2.1 ms | c9 12-01-00 21:36+0 z25s+0 fix 0"
        // listens / frame 0s caught / read: all three words and they fit the frame; part: a word missing or
        // unreadable; bad: they don't fit. Then the last frame with any word, as read: its cycle, month-day-year,
        // hour:minute, zone code (s standard, d daylight), bits corrected ('-' for a word not there).
        int n = snprintf(reply, REPLY_MAX, "> %lu/%lu/%lu read (%lu part, %lu bad, %lu wait), set %lu", (unsigned long)_cc_tw_listens,
                         (unsigned long)_cc_tw_frames, (unsigned long)_cc_tw_read, (unsigned long)_cc_tw_part, (unsigned long)_cc_tw_bad,
                         (unsigned long)_cc_tw_wait, (unsigned long)_cc_tw_sets);
        if (_cc_tw_read) n += snprintf(&reply[n], REPLY_MAX - n, " | %lu %lus ago, clock %+.1f ms", (unsigned long)(_cc_tw_last_us / 1000000LL),
                                       (unsigned long)((millis() - _cc_tw_last_ms) / 1000), _cc_tw_err_us / 1000.0);
        const clockcal::FlexTimeWords& w = _cc_tw_w;
        if (w.have_date || w.have_time || w.have_zone) {
          n += snprintf(&reply[n], REPLY_MAX - n, " | c%u ", _cc_tw_w_cyc);
          if (w.have_date) n += snprintf(&reply[n], REPLY_MAX - n, "%02u-%02u-%02u ", w.month, w.day, w.year); else n += snprintf(&reply[n], REPLY_MAX - n, "- ");
          if (w.have_time) n += snprintf(&reply[n], REPLY_MAX - n, "%02u:%02u+%u ", w.hour, w.minute, w.sec8); else n += snprintf(&reply[n], REPLY_MAX - n, "- ");
          if (w.have_zone) n += snprintf(&reply[n], REPLY_MAX - n, "z%u%c+%u ", w.zone, w.standard ? 's' : 'd', w.sec64); else n += snprintf(&reply[n], REPLY_MAX - n, "- ");
          snprintf(&reply[n], REPLY_MAX - n, "fix %u", w.fixed);
        }
        return true;
      }
      if (strncmp(command, "set clk.time.all ", 17) == 0) {   // bench: frame 0 of every cycle, also once the words are read
        _cc_tw_all = strcmp(&command[17], "on") == 0;
        _cc_tw_due = 0;
        strcpy(reply, _cc_tw_all ? "OK - every cycle" : "OK - hourly once read");
        return true;
      }
      if (strncmp(command, "set clk.time.net ", 17) == 0) {
        int v = atoi(&command[17]);
        if (v < -60 || v > 60) { strcpy(reply, "Error: -60 to 60 s (the paging network's clock minus UTC; GPS time is 18)"); return true; }
        _cc_time_net = (int8_t)v;
        ccSave();
        strcpy(reply, "OK");
        return true;
      }
      if (strncmp(command, "set clk.time ", 13) == 0) {
        const char* v = &command[13];
        if (strcmp(v, "on") != 0 && strcmp(v, "off") != 0) { strcpy(reply, "Error: set clk.time on|off"); return true; }
        _cc_time_on = v[1] == 'n';
        ccSave();
        strcpy(reply, "OK");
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
          _cc_quiet_from = 0;
          _cc_flex.clear();
          _cc_win_at = 0;
          _cc_code = 0;
          _cc_code_known = false;
          _cc_catches = _cc_acq_catches = 0;
          _cc_acq_miss = 0;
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
