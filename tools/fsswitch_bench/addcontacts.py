# addcontacts.py <port> <n>: adds n made-up contacts through CMD_ADD_UPDATE_CONTACT (companion protocol)
import serial, sys, time, struct, random
p = serial.Serial(sys.argv[1], 115200, timeout=0.2)
def send(payload): p.write(b"<" + struct.pack("<H", len(payload)) + payload)
def drain(t):
    end = time.time() + t; n = 0
    while time.time() < end: n += len(p.read(4096))
send(bytes([22, 3])); drain(1.0)
rng = random.Random(77)
for i in range(int(sys.argv[2])):
    key = bytes(rng.randrange(256) for _ in range(32))
    plen = 0xFF if i % 4 == 0 else rng.randrange(8)
    path = bytes(rng.randrange(256) for _ in range(plen if plen != 0xFF else 0)).ljust(64, b"\0")
    name = ("qspi contact %03d" % i).encode().ljust(32, b"\0")
    f = bytes([9]) + key + bytes([1 + i % 3, 1 if i % 5 == 0 else 0, plen]) + path + name + struct.pack("<IiiI", 1765000000 + i, 40000000 + i, -105000000 - i, 1765000000 + i)
    send(f); drain(0.05)
drain(1.0); print("sent", sys.argv[2])
