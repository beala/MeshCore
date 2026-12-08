/* 
 * The MIT License (MIT)
 *
 * Copyright (c) 2019 hathach for Adafruit Industries
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#include "InternalFileSystem.h"

#ifdef NRF52840_XXAA
  #define LFS_FLASH_ADDR        0xED000
#else
  #define LFS_FLASH_ADDR        0x6D000
#endif

extern "C" __attribute__((weak)) const uint32_t internalfs_location[2] = { LFS_FLASH_ADDR, 7 * FLASH_NRF52_PAGE_SIZE };

__attribute__((weak)) void internalfs_before_mount(InternalFileSystem& fs) { (void) fs; }

InternalFileSystem InternalFS;

InternalFileSystem::InternalFileSystem(void)
  : CustomLFS2(internalfs_location[0], internalfs_location[1], FLASH_NRF52_PAGE_SIZE)
{
}

bool InternalFileSystem::begin(bool autoFormat)
{
  static bool prepared = false;
  if (_mounted) return true;
  if (!prepared) {
    prepared = true;
    internalfs_before_mount(*this);
    if (_mounted) return true;
  }
  return CustomLFS2::begin(autoFormat);
}
