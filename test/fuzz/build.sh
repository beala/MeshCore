#!/bin/bash
# Builds the libFuzzer harnesses with clang, AddressSanitizer and UBSan, into .pio/fuzz/.
# Needs the Crypto library that `pio test -e native_cli` fetches, so run that once first.
#
#   test/fuzz/build.sh
#   .pio/fuzz/fuzz_cli -dict=test/fuzz/cli.dict -max_len=600 -max_total_time=60 .pio/fuzz/corpus_cli
#   .pio/fuzz/fuzz_mesh -max_len=1200 -max_total_time=60 .pio/fuzz/corpus_mesh
#   .pio/fuzz/fuzz_meshtastic -max_len=1200 -max_total_time=60 .pio/fuzz/corpus_meshtastic
#   .pio/fuzz/fuzz_wxsensor -max_len=400 -max_total_time=60 .pio/fuzz/corpus_wxsensor
#   .pio/fuzz/fuzz_clone -max_len=2000 -max_total_time=60 .pio/fuzz/corpus_clone
#   .pio/fuzz/fuzz_damaged -max_len=300 -max_total_time=60 .pio/fuzz/corpus_damaged
#   .pio/fuzz/fuzz_geo -max_len=400 -max_total_time=60 .pio/fuzz/corpus_geo
#   .pio/fuzz/fuzz_lfs1 -max_len=28672 -max_total_time=60 .pio/fuzz/corpus_lfs1 .pio/fuzz/seeds_lfs1
#   .pio/fuzz/fuzz_chunks -max_len=5000 -max_total_time=60 .pio/fuzz/corpus_chunks .pio/fuzz/seeds_chunks
#   .pio/fuzz/fuzz_block -dict=test/fuzz/cli.dict -max_len=600 -max_total_time=60 .pio/fuzz/corpus_block
#   .pio/fuzz/fuzz_companion -dict=test/fuzz/cli.dict -max_len=2000 -max_total_time=60 .pio/fuzz/corpus_companion .pio/fuzz/seeds_companion
set -e
cd "$(dirname "$0")/../.."
CRYPTO=.pio/libdeps/native_cli/Crypto
[ -d $CRYPTO ] || { echo "run 'pio test -e native_cli' first, for $CRYPTO"; exit 1; }
mkdir -p .pio/fuzz
FLAGS="-std=c++17 -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize=shift-base -fno-sanitize-recover=all
  -I test/cli_mocks -I src -I $CRYPTO -I test/mocks -I lib/ed25519"

CLI_SRC="src/helpers/CommonCLI.cpp src/helpers/CommonRadioPrefs.cpp src/helpers/CommonGpsPrefs.cpp src/helpers/RegionMap.cpp
  src/helpers/ClientACL.cpp src/helpers/TransportKeyStore.cpp src/helpers/TxtDataHelpers.cpp
  src/helpers/AdvertDataHelpers.cpp src/helpers/ConfigSerializer.cpp src/helpers/DynamicConfigSerializer.cpp
  src/Identity.cpp src/Utils.cpp src/Packet.cpp
  $CRYPTO/AES128.cpp $CRYPTO/AESCommon.cpp $CRYPTO/BlockCipher.cpp $CRYPTO/Crypto.cpp $CRYPTO/Hash.cpp
  $CRYPTO/SHA256.cpp $CRYPTO/SHA512.cpp $CRYPTO/Ed25519.cpp $CRYPTO/Curve25519.cpp $CRYPTO/BigNumberUtil.cpp"

# ed25519 is C: build it as C, then link
mkdir -p .pio/fuzz/obj
for c in lib/ed25519/*.c; do
  clang -g -O1 -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize=shift-base -I lib/ed25519 \
    -c $c -o .pio/fuzz/obj/$(basename $c .c).o
done

clang++ $FLAGS test/fuzz/fuzz_cli.cpp $CLI_SRC .pio/fuzz/obj/*.o -o .pio/fuzz/fuzz_cli
echo "built .pio/fuzz/fuzz_cli"

# the radio receive path, with pass-through crypto (test/fuzz/mocks) and no ed25519
BASE64=.pio/libdeps/native_cli/base64/src
MESH_SRC="src/Dispatcher.cpp src/Mesh.cpp src/Packet.cpp src/Utils.cpp src/CryptoV2.cpp src/AesSiv.cpp
  src/helpers/BaseChatMesh.cpp src/helpers/AdvertDataHelpers.cpp src/helpers/TxtDataHelpers.cpp
  src/helpers/StaticPoolPacketManager.cpp"
clang++ -std=c++17 -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize=shift-base -fno-sanitize-recover=all \
  -DMAX_GROUP_CHANNELS=4 -DMAX_CONTACTS=8 \
  -I test/fuzz/mocks -I test/cli_mocks -I src -I $BASE64 -I test/mocks \
  test/fuzz/fuzz_mesh.cpp $MESH_SRC -o .pio/fuzz/fuzz_mesh
echo "built .pio/fuzz/fuzz_mesh"

# Meshtastic decoding, with the real AES
clang++ -std=c++17 -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
  -I src -I $CRYPTO \
  test/fuzz/fuzz_meshtastic.cpp src/helpers/meshtastic/MeshtasticRx.cpp \
  $CRYPTO/AES128.cpp $CRYPTO/AES256.cpp $CRYPTO/AESCommon.cpp $CRYPTO/BlockCipher.cpp $CRYPTO/Crypto.cpp \
  -o .pio/fuzz/fuzz_meshtastic
echo "built .pio/fuzz/fuzz_meshtastic"

# weather sensor decoding and listen scheduling
clang++ -std=c++17 -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
  -I src test/fuzz/fuzz_wxsensor.cpp src/helpers/weather/FineOffset.cpp src/helpers/weather/LaCrosse.cpp src/helpers/weather/SensorTracker.cpp \
  -o .pio/fuzz/fuzz_wxsensor
echo "built .pio/fuzz/fuzz_wxsensor"

# Aircraft messages: UAT (978 MHz) and ADS-B (1090 MHz)
clang++ -std=c++17 -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
  -I src test/fuzz/fuzz_uat.cpp src/helpers/aircraft/Uat.cpp src/helpers/aircraft/AdsB.cpp -o .pio/fuzz/fuzz_uat
echo "built .pio/fuzz/fuzz_uat"

# Airport weather: FIS-B ground station frames (978 MHz)
clang++ -std=c++17 -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
  -I src test/fuzz/fuzz_fisb.cpp src/helpers/weather/Fisb.cpp src/helpers/weather/Metar.cpp src/helpers/aircraft/Uat.cpp -o .pio/fuzz/fuzz_fisb
echo "built .pio/fuzz/fuzz_fisb"

# Utility meters: R900 and Itron ERT frames (915 MHz)
clang++ -std=c++17 -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
  -I src test/fuzz/fuzz_meters.cpp src/helpers/meters/Meters.cpp -o .pio/fuzz/fuzz_meters
echo "built .pio/fuzz/fuzz_meters"

# Damaged packets: what's left of packets that failed their CRC, with the real AES and SHA-256
clang++ $FLAGS test/fuzz/fuzz_damaged.cpp src/helpers/DamagedRx.cpp src/Utils.cpp src/Packet.cpp \
  $CRYPTO/AES128.cpp $CRYPTO/AESCommon.cpp $CRYPTO/BlockCipher.cpp $CRYPTO/Crypto.cpp $CRYPTO/Hash.cpp \
  $CRYPTO/SHA256.cpp -o .pio/fuzz/fuzz_damaged
echo "built .pio/fuzz/fuzz_damaged"

# car geofence state machine and its CLI (header only)
clang++ -std=c++17 -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
  -I src test/fuzz/fuzz_geo.cpp -o .pio/fuzz/fuzz_geo
echo "built .pio/fuzz/fuzz_geo"

# the littlefs 1 reader the switch to littlefs 2 reads old filesystems with; littlefs 1.7 (C) makes seeds
# (its objects stay out of obj/, which other harnesses link whole)
mkdir -p .pio/fuzz/obj_lfs1
for c in test/test_lfs1reader/lfs1/lfs.c test/test_lfs1reader/lfs1/lfs_util.c; do
  clang -g -O1 -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize=shift-base -w \
    -DLFS_NO_DEBUG -DLFS_NO_WARN -DLFS_NO_ERROR -DLFS_NO_ASSERT -c $c -o .pio/fuzz/obj_lfs1/$(basename $c .c).o
done
clang++ $FLAGS test/fuzz/fuzz_lfs1.cpp .pio/fuzz/obj_lfs1/lfs.o .pio/fuzz/obj_lfs1/lfs_util.o -o .pio/fuzz/fuzz_lfs1
echo "built .pio/fuzz/fuzz_lfs1"

# the contact chunk reader and the staged-record packing (ContactChunks.cpp)
clang++ $FLAGS test/fuzz/fuzz_chunks.cpp src/helpers/ContactChunks.cpp src/Identity.cpp src/Utils.cpp \
  $CRYPTO/Crypto.cpp $CRYPTO/Hash.cpp $CRYPTO/SHA256.cpp $CRYPTO/SHA512.cpp $CRYPTO/Ed25519.cpp $CRYPTO/Curve25519.cpp \
  $CRYPTO/BigNumberUtil.cpp $CRYPTO/AES128.cpp $CRYPTO/AESCommon.cpp $CRYPTO/BlockCipher.cpp .pio/fuzz/obj/*.o \
  -o .pio/fuzz/fuzz_chunks
echo "built .pio/fuzz/fuzz_chunks"

# Blocking: the wildcard matcher, the rule store and its load check, the checks on received texts
clang++ -std=c++17 -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
  -I src test/fuzz/fuzz_block.cpp src/helpers/BlockList.cpp -o .pio/fuzz/fuzz_block
echo "built .pio/fuzz/fuzz_block"

# Copying a radio: the clone transfer and CPace, with the real ChaCha20-Poly1305, SHA-2 and HKDF
clang++ -std=c++17 -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize=shift-base -fno-sanitize-recover=all \
  -I src -I $CRYPTO -I lib/ed25519 test/fuzz/fuzz_clone.cpp src/helpers/CloneTransfer.cpp src/helpers/CPace.cpp \
  $CRYPTO/ChaCha.cpp $CRYPTO/ChaChaPoly.cpp $CRYPTO/Poly1305.cpp $CRYPTO/AuthenticatedCipher.cpp $CRYPTO/Cipher.cpp \
  $CRYPTO/SHA256.cpp $CRYPTO/SHA512.cpp $CRYPTO/HKDF.cpp $CRYPTO/Hash.cpp $CRYPTO/Crypto.cpp \
  .pio/fuzz/obj/fe.o -o .pio/fuzz/fuzz_clone
echo "built .pio/fuzz/fuzz_clone"

# The whole companion firmware (examples/companion_radio) fed frames from the phone app, with the
# board, radio and clock from test/companion_mocks and real crypto. Its ~60 sources are compiled in
# parallel; the clock-chip drivers need I2C and aren't used, so they're left out.
COMPANION_FLAGS="-std=c++17 -g -O1 -fsanitize=address,undefined -fno-sanitize=shift-base -fno-sanitize-recover=all
  -DMESHCORE_HOST_TEST -DMOCK_MILLIS_TICK=1 -DMAX_GROUP_CHANNELS=8 -DMAX_CONTACTS=100
  -I test/companion_mocks -I test/cli_mocks -I src -I $CRYPTO -I test/mocks -I lib/ed25519 -I $BASE64 -I examples/companion_radio"
COMPANION_FLAGS=$(echo $COMPANION_FLAGS)   # one line: it goes into a sh -c string
COMPANION_OBJ=.pio/fuzz/obj_companion
rm -rf $COMPANION_OBJ && mkdir -p $COMPANION_OBJ
ls examples/companion_radio/MyMesh*.cpp examples/companion_radio/DataStore.cpp src/*.cpp src/helpers/*.cpp \
   src/helpers/meshtastic/*.cpp src/helpers/weather/*.cpp src/helpers/aircraft/*.cpp src/helpers/meters/*.cpp \
  | grep -v -E "AutoDiscoverRTCClock|RTC_RX8130CE" \
  | xargs -P "$(nproc)" -I{} sh -c "clang++ -fsanitize=fuzzer-no-link $COMPANION_FLAGS -c {} -o $COMPANION_OBJ/\$(echo {} | tr / _).o || exit 255"
clang++ -fsanitize=fuzzer $COMPANION_FLAGS test/fuzz/fuzz_companion.cpp $COMPANION_OBJ/*.o .pio/fuzz/obj/*.o \
  $CRYPTO/AES128.cpp $CRYPTO/AES256.cpp $CRYPTO/AESCommon.cpp $CRYPTO/BlockCipher.cpp $CRYPTO/Crypto.cpp $CRYPTO/Hash.cpp \
  $CRYPTO/SHA256.cpp $CRYPTO/SHA512.cpp $CRYPTO/Ed25519.cpp $CRYPTO/Curve25519.cpp $CRYPTO/BigNumberUtil.cpp \
  $CRYPTO/ChaChaPoly.cpp $CRYPTO/ChaCha.cpp $CRYPTO/Poly1305.cpp $CRYPTO/HKDF.cpp $CRYPTO/AuthenticatedCipher.cpp $CRYPTO/Cipher.cpp \
  -o .pio/fuzz/fuzz_companion
echo "built .pio/fuzz/fuzz_companion"

# Blocking end to end: two companions joined through the radio mock (a pass/fail check, not a fuzzer)
clang++ -fsanitize=fuzzer-no-link $COMPANION_FLAGS test/fuzz/check_companion_block.cpp $COMPANION_OBJ/*.o .pio/fuzz/obj/*.o \
  $CRYPTO/AES128.cpp $CRYPTO/AES256.cpp $CRYPTO/AESCommon.cpp $CRYPTO/BlockCipher.cpp $CRYPTO/Crypto.cpp $CRYPTO/Hash.cpp \
  $CRYPTO/SHA256.cpp $CRYPTO/SHA512.cpp $CRYPTO/Ed25519.cpp $CRYPTO/Curve25519.cpp $CRYPTO/BigNumberUtil.cpp \
  $CRYPTO/ChaChaPoly.cpp $CRYPTO/ChaCha.cpp $CRYPTO/Poly1305.cpp $CRYPTO/HKDF.cpp $CRYPTO/AuthenticatedCipher.cpp $CRYPTO/Cipher.cpp \
  -o .pio/fuzz/check_companion_block
echo "built .pio/fuzz/check_companion_block"

# Quiet channels end to end, the same way
clang++ -fsanitize=fuzzer-no-link $COMPANION_FLAGS test/fuzz/check_companion_quiet.cpp $COMPANION_OBJ/*.o .pio/fuzz/obj/*.o \
  $CRYPTO/AES128.cpp $CRYPTO/AES256.cpp $CRYPTO/AESCommon.cpp $CRYPTO/BlockCipher.cpp $CRYPTO/Crypto.cpp $CRYPTO/Hash.cpp \
  $CRYPTO/SHA256.cpp $CRYPTO/SHA512.cpp $CRYPTO/Ed25519.cpp $CRYPTO/Curve25519.cpp $CRYPTO/BigNumberUtil.cpp \
  $CRYPTO/ChaChaPoly.cpp $CRYPTO/ChaCha.cpp $CRYPTO/Poly1305.cpp $CRYPTO/HKDF.cpp $CRYPTO/AuthenticatedCipher.cpp $CRYPTO/Cipher.cpp \
  -o .pio/fuzz/check_companion_quiet
echo "built .pio/fuzz/check_companion_quiet"
