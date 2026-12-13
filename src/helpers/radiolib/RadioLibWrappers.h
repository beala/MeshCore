#pragma once

#include <Mesh.h>
#include <RadioLib.h>
#include <helpers/EntropyPool.h>

#ifdef USE_CC310_HW_CRYPTO
#include <Adafruit_nRFCrypto.h>
#endif
struct PacketMillis {
  uint32_t preambleMillis;  // preamble-detect -> header-valid deadline
  uint32_t payloadMillis;   // header-valid   -> rx-done deadline
};

class RadioLibWrapper : public mesh::Radio {
protected:
  PhysicalLayer* _radio;
  mesh::MainBoard* _board;
  uint32_t n_recv, n_sent, n_recv_errors;
  bool _tx_led_enabled = true;
  int16_t _noise_floor, _threshold;
  bool _cad_enabled;
  uint16_t _num_floor_samples;
  int32_t _floor_sample_sum;
  uint8_t _preamble_sf;
  uint8_t* _dmg_buf = nullptr;   // keepDamaged(): where a packet that failed its CRC goes
  int _dmg_sz = 0, _dmg_len = 0;
  float _dmg_snr = 0, _dmg_rssi = 0;
  uint32_t _last_rx_sum = 0;     // of the last packet read, good or not
  int8_t _tx_dbm = 127;          // the last setTxPower(); 127: never set (the build's default applies)

  void idle();
  void startRecv();
  bool isIrqPending() const;   // the radio raised its IRQ pin and recvRaw() hasn't handled it yet
  bool isIdleState() const;    // standby, nothing pending: not sending, not receiving
  void markIrqPending();       // as if the IRQ pin had been raised: the next recvRaw() reads the radio
  void clearIrqPending();      // the IRQ has been handled elsewhere
  float packetScoreInt(float snr, int sf, int packet_len);
  virtual bool isReceivingPacket() =0;
  virtual bool lastRxHadCRC() { return true; }
  virtual void doResetAGC();

public:
  RadioLibWrapper(PhysicalLayer& radio, mesh::MainBoard& board)
    : _radio(&radio), _board(&board), _preamble_sf(0) {
    n_recv = n_sent = n_recv_errors = 0;
  }

  void begin() override;
  virtual void powerOff() { _radio->sleep(); }
  int recvRaw(uint8_t* bytes, int sz) override;
  void keepDamaged(uint8_t* buf, int sz) override { _dmg_buf = buf; _dmg_sz = buf ? sz : 0; _dmg_len = 0; }
  int takeDamaged(float* snr, float* rssi) override {
    int n = _dmg_len;
    _dmg_len = 0;
    if (n > 0) { *snr = _dmg_snr; *rssi = _dmg_rssi; }
    return n;
  }
  uint32_t getEstAirtimeFor(int len_bytes) override;
  bool startSendRaw(const uint8_t* bytes, int len) override;
  bool isSendComplete() override;
  void onSendFinished() override;
  bool isInRecvMode() const override;
  bool isChannelActive();

  bool isReceiving() override {
    if (isReceivingPacket()) return true;

    return isChannelActive();
  }

  virtual void setParams(float freq, float bw, uint8_t sf, uint8_t cr) = 0;
  uint32_t getRngSeed();
  void setTxPower(int8_t dbm);

  virtual float getCurrentRSSI() =0;
  virtual uint8_t getSpreadingFactor() const { return LORA_SF; }
  static uint16_t preambleLengthForSF(uint8_t sf) { return sf <= 8 ? 32 : 16; }
  void updatePreamble(uint8_t sf) { _preamble_sf = sf; _radio->setPreambleLength(preambleLengthForSF(sf)); }
  PacketMillis calcMaxPacketMillis(uint8_t sf, float bw, uint8_t cr, uint8_t preambleSymbols);
  virtual int16_t performChannelScan();

  int getNoiseFloor() const override { return _noise_floor; }
  void triggerNoiseFloorCalibrate(int threshold) override;
  void setCADEnabled(bool enable) override { _cad_enabled = enable; }
  void resetAGC() override;

  void loop() override;

  uint32_t getPacketsRecv() const { return n_recv; }
  uint32_t getPacketsRecvErrors() const { return n_recv_errors; }
  uint32_t getPacketsSent() const { return n_sent; }
  void resetStats() { n_recv = n_sent = n_recv_errors = 0; }

  virtual float getLastRSSI() const override;
  virtual float getLastSNR() const override;

  float packetScore(float snr, int packet_len) override { return packetScoreInt(snr, 10, packet_len); }  // assume sf=10

  virtual bool supportsRxBoostedGain() const { return false; }
  virtual bool setRxBoostedGainMode(bool) { return false; }

  /**
   * \brief  turns the flash of the board's TX LED (P_LORA_TX_LED) on transmit on or off.
   */
  void setTxLedEnabled(bool en) { _tx_led_enabled = en; }
  bool isTxLedEnabled() const { return _tx_led_enabled; }
  virtual bool getRxBoostedGainMode() const { return false; }
  
  virtual bool configSideDetectors(const uint8_t sideDetSFs[], uint8_t num, float bw) { return false; }
};

/**
 * \brief  an RNG for keys: hardware RNG and radio noise, through EntropyPool (see EntropyPool.h).
 *         NOTE: this is SLOW (it samples the radio up to 1536 times) and leaves the radio in standby.
 *         Use only for things like creating a new LocalIdentity, before the radio starts receiving,
 *         and only keep the key if EntropyPool::readyForKeys() afterwards.
*/
class RadioNoiseListener : public mesh::RNG {
  PhysicalLayer* _radio;
public:
  RadioNoiseListener(PhysicalLayer& radio): _radio(&radio) { }

  void random(uint8_t* dest, size_t sz) override;
};
