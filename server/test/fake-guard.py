"""Stands in for Windows Guard inside an xrdp session: sends each line that the test
puts in SAY, and writes what Keyridian answers to HEARD."""
import ctypes
import os
import time

SAY, HEARD = '/tmp/keyridian-guard-say', '/tmp/keyridian-guard-heard'
api = ctypes.CDLL('/usr/lib/x86_64-linux-gnu/xrdp/libxrdpapi.so.0')
api.WTSVirtualChannelOpen.restype = ctypes.c_void_p
api.WTSVirtualChannelOpen.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_char_p]
api.WTSVirtualChannelWrite.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint, ctypes.POINTER(ctypes.c_uint)]
api.WTSVirtualChannelRead.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_char_p, ctypes.c_uint, ctypes.POINTER(ctypes.c_uint)]
channel = api.WTSVirtualChannelOpen(None, 0xFFFFFFFF, b'KRGUARD')
if not channel:
    raise SystemExit('The channel did not open.')
count = ctypes.c_uint()


def send(line):
    data = line.encode() + b'\n'
    api.WTSVirtualChannelWrite(channel, data, len(data), ctypes.byref(count))


send('{"t":"hello","version":1}')
sent = 0
buffer = ctypes.create_string_buffer(8192)
deadline = time.monotonic() + 90
while time.monotonic() < deadline:
    lines = open(SAY).read().split('\n')[:-1] if os.path.exists(SAY) else []
    for line in lines[sent:]:
        send(line)
    sent = len(lines)
    if api.WTSVirtualChannelRead(channel, 100, buffer, len(buffer), ctypes.byref(count)) and count.value:
        with open(HEARD, 'a') as heard:
            heard.write(buffer.raw[: count.value].decode() + '\n')
    time.sleep(0.05)
