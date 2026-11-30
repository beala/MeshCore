#pragma once
// The few CayenneLPP calls the companion makes, writing real LPP bytes so telemetry replies have a size

#include <cstddef>
#include <cstdint>
#include <vector>

class CayenneLPP {
  std::vector<uint8_t> _buf;
  size_t _max;
  bool put(uint8_t ch, uint8_t type, int32_t v, int n) {
    if (_buf.size() + 2 + n > _max) return false;
    _buf.push_back(ch); _buf.push_back(type);
    for (int i = n - 1; i >= 0; i--) _buf.push_back((uint8_t) (v >> (8 * i)));
    return true;
  }
public:
  explicit CayenneLPP(size_t max) : _max(max) { }
  void reset() { _buf.clear(); }
  const uint8_t* getBuffer() const { return _buf.data(); }
  uint16_t getSize() const { return (uint16_t) _buf.size(); }
  uint8_t addVoltage(uint8_t ch, float v) { return put(ch, 116, (int32_t) (v * 100), 2) ? getSize() : 0; }
  uint8_t addTemperature(uint8_t ch, float c) { return put(ch, 103, (int32_t) (c * 10), 2) ? getSize() : 0; }
};
