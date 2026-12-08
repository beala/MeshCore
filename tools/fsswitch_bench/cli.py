import serial, sys, time
p = serial.Serial("/dev/serial/by-id/usb-Seeed_Studio_XIAO_nRF52840_1AE2A6FD3E022354-if00", 115200, timeout=0.3)
time.sleep(0.3); p.read(4096)
for cmd in sys.argv[1:]:
    p.write((cmd + "\r").encode()); t = time.time(); out = b""
    while time.time() - t < 2.0:
        out += p.read(4096)
    print(cmd, "=>", out.decode(errors="replace").strip().replace("\r\n", " | "))
