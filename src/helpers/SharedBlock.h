#pragma once
// One fixed block of RAM that several features take turns using, for features that never run together
// (the companion's listens and its clone copy: only one at a time). No heap: the block is reserved at
// build time, sized for the biggest tenant.
//
// claim<T>(who) hands the block to one tenant: whatever held it is destroyed, the bytes are zeroed and a
// fresh T is built there. get<T>(who) returns it only while `who` still holds it, else NULL, so a feature
// that lost the block to another sees NULL instead of the other's bytes. release(who) gives it back
// (zeroed). Keep no pointer into the block across a call that can change who holds it.
//
// Host builds with AddressSanitizer poison the block while nobody holds it, so a stale read is caught.

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <new>

#if defined(__has_feature)
  #if __has_feature(address_sanitizer)
    #define SHARED_BLOCK_ASAN 1
  #endif
#elif defined(__SANITIZE_ADDRESS__)
  #define SHARED_BLOCK_ASAN 1
#endif
#ifdef SHARED_BLOCK_ASAN
  #include <sanitizer/asan_interface.h>
#endif

template <size_t N>
class SharedBlock {
public:
  static constexpr uint8_t NOBODY = 0;
  static constexpr size_t SIZE = N;
  static constexpr size_t ALIGN = 8;

  SharedBlock() { poison(); }
  ~SharedBlock() { release(_owner); }

  template <class T> T* claim(uint8_t who) {
    static_assert(sizeof(T) <= N, "tenant bigger than the shared block");
    static_assert(alignof(T) <= ALIGN, "tenant needs more alignment than the shared block gives");
    if (who == NOBODY) return NULL;
    release(_owner);
    unpoison();
    memset(_buf, 0, N);
    T* t = new (_buf) T();
    _owner = who;
    _destroy = [](void* p) { static_cast<T*>(p)->~T(); };
    return t;
  }

  template <class T> T* get(uint8_t who) {
    static_assert(sizeof(T) <= N, "tenant bigger than the shared block");
    return (who != NOBODY && _owner == who) ? reinterpret_cast<T*>(_buf) : NULL;
  }
  template <class T> const T* get(uint8_t who) const {
    static_assert(sizeof(T) <= N, "tenant bigger than the shared block");
    return (who != NOBODY && _owner == who) ? reinterpret_cast<const T*>(_buf) : NULL;
  }

  // Gives the block back if `who` holds it; otherwise nothing changes
  void release(uint8_t who) {
    if (who == NOBODY || _owner != who) return;
    if (_destroy) _destroy(_buf);
    _destroy = NULL;
    memset(_buf, 0, N);
    _owner = NOBODY;
    poison();
  }

  uint8_t owner() const { return _owner; }

private:
  void poison() {
#ifdef SHARED_BLOCK_ASAN
    ASAN_POISON_MEMORY_REGION(_buf, N);
#endif
  }
  void unpoison() {
#ifdef SHARED_BLOCK_ASAN
    ASAN_UNPOISON_MEMORY_REGION(_buf, N);
#endif
  }

  alignas(ALIGN) uint8_t _buf[N];
  uint8_t _owner = NOBODY;
  void (*_destroy)(void*) = NULL;
};

// The size of the biggest of the types: SharedBlock<MaxSize<A, B, C>::value>
template <class... Ts> struct MaxSize;
template <class T> struct MaxSize<T> { static const size_t value = sizeof(T); };
template <class T, class... Ts> struct MaxSize<T, Ts...> {
  static const size_t value = sizeof(T) > MaxSize<Ts...>::value ? sizeof(T) : MaxSize<Ts...>::value;
};
