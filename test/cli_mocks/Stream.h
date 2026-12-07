#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>

// Mock Stream class for the CLI tests (test/mocks/Stream.h plus println)
// Provides minimal interface needed by Utils.h

#define DEC 10
#define HEX 16
#define OCT 8
#define BIN 2

class Print
{
public:
    virtual size_t write(uint8_t b) { return 1; }
    size_t write(const char *str)
    {
        if(str == NULL) {
            return 0;
        }
        return write((const uint8_t *) str, strlen(str));
    }
    virtual size_t write(const uint8_t *buffer, size_t size) { 
        size_t t = 0;
        for (int i = 0; i < size; i++) { t += write(buffer[i]); }
        return t;
    }
    size_t write(const char *buffer, size_t size)
    {
        return write((const uint8_t *) buffer, size);
    }

    // numbers as Arduino's Print writes them (a settings file written here must read back)
    size_t printNum(long long v, bool is_signed, int r) {
        char buf[72];
        int n;
        if (r == 16) n = snprintf(buf, sizeof(buf), "%llX", (unsigned long long) v);
        else if (is_signed) n = snprintf(buf, sizeof(buf), "%lld", v);
        else n = snprintf(buf, sizeof(buf), "%llu", (unsigned long long) v);
        return write((const uint8_t *) buf, n);
    }
    virtual size_t print(unsigned char b, int r = DEC) { return printNum(b, false, r); }
    virtual size_t print(int v, int r = DEC) { return printNum(v, true, r); }
    virtual size_t print(unsigned int v, int r = DEC) { return printNum(v, false, r); }
    virtual size_t print(long v, int r = DEC) { return printNum(v, true, r); }
    virtual size_t print(unsigned long v, int r = DEC) { return printNum((long long) v, false, r); }
    virtual size_t print(long long v, int r = DEC) { return printNum(v, true, r); }
    virtual size_t print(unsigned long long v, int r = DEC) { return printNum((long long) v, false, r); }
    virtual size_t print(double v, int p = 2) {
        char buf[64];
        int n = snprintf(buf, sizeof(buf), "%.*f", p, v);
        return write((const uint8_t *) buf, n);
    }

    size_t print(char c) { return write(c); }
    size_t print(const char* str) { return write(str); }

    template<typename... T> int printf(const char* fmt, T... args) {
        char buf[256];
        int n = snprintf(buf, sizeof(buf), fmt, args...);
        if (n > 0) write((const uint8_t*) buf, (size_t) n < sizeof(buf) ? n : sizeof(buf) - 1);
        return n;
    }
    size_t println(void) { return write((const uint8_t*) "\r\n", 2); }
    size_t println(const char* str) { return print(str) + println(); }
    
    virtual void flush() { /* Empty implementation for backward compatibility */ }    
};

class Stream: public Print
{
public:
    virtual ~Stream() = default;
    virtual int available() { return 0; }
    virtual int availableForWrite() { return 0; }
    virtual int read() { return -1; }
    virtual int peek() { return 0; }

    virtual size_t readBytes(char *buffer, size_t length) { 
        size_t i = 0;
        while (i < length && available()) {
            buffer[i++] = read();
        }
        return i;
    }
    virtual size_t readBytes(uint8_t *buffer, size_t length)
    {
        return readBytes((char *) buffer, length);
    }
};