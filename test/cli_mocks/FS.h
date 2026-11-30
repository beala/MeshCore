#pragma once
// An in-memory filesystem with the parts of the ESP32 fs::FS API that MeshCore uses

#include <map>
#include <memory>
#include <string>
#include <vector>
#include "Stream.h"

namespace fs {

class File : public Stream {
  std::shared_ptr<std::vector<uint8_t>> _data;
  size_t _pos = 0;
  std::string _name;
  std::vector<File> _entries;   // a directory's files, handed out by openNextFile()
  size_t _next = 0;
  bool _dir = false;
public:
  File() { }
  explicit File(std::shared_ptr<std::vector<uint8_t>> data, std::string name = "") : _data(data), _name(name) { }
  static File directory(std::string name, std::vector<File> entries) {
    File d; d._dir = true; d._name = name; d._entries = entries; return d;
  }
  bool isDirectory() const { return _dir; }
  const char* name() const { return _name.c_str(); }
  File openNextFile() { return _next < _entries.size() ? _entries[_next++] : File(); }
  bool seek(size_t pos) {   // writes then go at pos (overwriting), as on the boards
    if (!_data || pos > _data->size()) return false;
    _pos = pos;
    return true;
  }
  explicit operator bool() const { return (bool) _data || _dir; }
  int available() override { return _data ? (int) (_data->size() - _pos) : 0; }
  int read() override { return available() > 0 ? (*_data)[_pos++] : -1; }
  int peek() override { return available() > 0 ? (*_data)[_pos] : -1; }
  size_t read(uint8_t* buf, size_t len) {
    size_t n = 0;
    while (n < len && available() > 0) buf[n++] = (*_data)[_pos++];
    return n;
  }
  size_t write(uint8_t b) override { return write(&b, 1); }
  size_t write(const uint8_t* buf, size_t len) override {
    if (!_data) return 0;
    for (size_t i = 0; i < len; i++) {
      if (_pos < _data->size()) (*_data)[_pos] = buf[i]; else _data->push_back(buf[i]);
      _pos++;
    }
    return len;
  }
  size_t size() const { return _data ? _data->size() : 0; }
  void close() { _data.reset(); _dir = false; _entries.clear(); }
};

class FS {
  std::map<std::string, std::shared_ptr<std::vector<uint8_t>>> _files;
public:
  bool exists(const char* path) { return _files.count(path) > 0; }
  bool remove(const char* path) { return _files.erase(path) > 0; }
  bool mkdir(const char*) { return true; }
  bool rename(const char* from, const char* to) {
    auto it = _files.find(from);
    if (it == _files.end()) return false;
    auto data = it->second;
    _files.erase(it);
    _files[to] = data;
    return true;
  }
  bool format() { _files.clear(); return true; }
  void clear() { _files.clear(); }
  File open(const char* path, const char* mode = "r", bool create = false) {
    if (mode[0] == 'w') {
      auto data = std::make_shared<std::vector<uint8_t>>();
      _files[path] = data;
      return File(data);
    }
    if (mode[0] == 'a') {   // append: created if missing, writes go at the end
      auto& data = _files[path];
      if (!data) data = std::make_shared<std::vector<uint8_t>>();
      File f(data, path);
      f.seek(data->size());
      return f;
    }
    (void) create;
    auto it = _files.find(path);
    if (it != _files.end()) return File(it->second, path);
    std::string dir = path;   // a directory: the files under it
    if (dir.empty() || dir.back() != '/') dir += '/';
    std::vector<File> entries;
    for (auto& f : _files) {
      if (f.first.compare(0, dir.size(), dir) == 0 || dir == "/") entries.push_back(File(f.second, f.first.substr(dir == "/" ? 1 : dir.size())));
    }
    return entries.empty() && dir != "/" ? File() : File::directory(path, entries);
  }
};

}  // namespace fs

using fs::File;
