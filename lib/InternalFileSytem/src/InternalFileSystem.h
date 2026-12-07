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

#ifndef INTERNALFILESYSTEM_H_
#define INTERNALFILESYSTEM_H_

// fluxcore: littlefs 2 with 4 KB blocks, one block per flash page, written straight to flash.
//
// The core's version used 128-byte blocks behind a 4 KB page cache, which changes one block by erasing
// its whole page and programming it back: a reset in between left the filesystem unmountable, and it
// was formatted (docs/littlefs2_plan.md). Here a block is a page, littlefs erases only blocks it is
// about to write, and a block is never erased under data it still uses.
//
// Where it lives is chosen when the firmware is linked (internalfs_location below): companions keep
// the core's 0xED000, 28 KB, next to their contacts filesystem; the others use 0xD4000, 100 KB.
// Before the first mount, internalfs_before_mount() gets a chance to bring a littlefs 1 filesystem
// over (MeshCore's FsSwitch.cpp).

#include "CustomLFS2.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Woverloaded-virtual"

class InternalFileSystem : public CustomLFS2
{
  public:
    InternalFileSystem(void);

    // mounts, and formats when that fails
    bool begin(bool autoFormat = true) override;
};

#pragma GCC diagnostic pop

// { flash address, size } of InternalFS. The library's default is the core's place; a firmware that
// wants another defines its own (non-weak) copy.
extern "C" const uint32_t internalfs_location[2];

// Called once, before InternalFS is first mounted. The library's version does nothing.
void internalfs_before_mount(InternalFileSystem& fs);

extern InternalFileSystem InternalFS;

#endif /* INTERNALFILESYSTEM_H_ */
