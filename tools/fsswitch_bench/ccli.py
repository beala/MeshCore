import serial, sys, time, struct
p = serial.Serial(sys.argv[1], 115200, timeout=0.2)
def send(payload):
    p.write(b"<" + struct.pack("<H", len(payload)) + payload)
def frames(wait):
    buf = b""; t = time.time(); out = []
    while time.time() - t < wait:
        buf += p.read(4096)
        while len(buf) >= 3 and buf[0:1] == b">":
            n = struct.unpack("<H", buf[1:3])[0]
            if len(buf) < 3 + n: break
            out.append(buf[3:3+n]); buf = buf[3+n:]
        if buf and buf[0:1] != b">": buf = buf[1:]
    return out
send(bytes([22, 3])); frames(1.0)
for cmd in sys.argv[2:]:
    send(bytes([66]) + cmd.encode())
    for f in frames(2.0):
        if f[0] == 29: print(cmd, "=>", f[1:].decode(errors="replace"))
