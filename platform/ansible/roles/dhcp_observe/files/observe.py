"""Passively correlate DHCP ACKs from the observed server with sealed guest MACs."""
from datetime import datetime, timezone
import ipaddress
import json
import socket
import sys
import time


def ack(frame, server, network, macs):
    if len(frame) < 42:
        return None
    offset = 14
    if int.from_bytes(frame[12:14], "big") in {0x8100, 0x88a8}:
        offset += 4
    if (frame[offset - 2:offset] != b"\x08\x00" or len(frame) < offset + 28
            or frame[offset] >> 4 != 4 or frame[offset + 9] != 17
            or socket.inet_ntoa(frame[offset + 12:offset + 16]) != server):
        return None
    udp = offset + (frame[offset] & 15) * 4
    if frame[udp:udp + 4] != b"\0\x43\0\x44":
        return None
    data = frame[udp + 8:]
    if len(data) < 241 or data[:3] != b"\2\1\6" or data[236:240] != b"\x63\x82\x53\x63":
        return None
    mac = data[28:34].hex(":")
    if mac not in macs:
        return None
    opts = {}
    pos = 240
    while pos < len(data):
        code = data[pos]
        pos += 1
        if code == 255:
            break
        if code == 0:
            continue
        if pos >= len(data):
            return None
        n = data[pos]
        pos += 1
        if pos + n > len(data):
            return None
        opts[code] = data[pos:pos + n]
        pos += n
    if opts.get(53) != b"\5" or opts.get(54) != socket.inet_aton(server):
        return None
    ip = ipaddress.IPv4Address(data[16:20])
    if ip not in network or ip in (network.network_address, network.broadcast_address):
        return None
    return {"name": macs[mac], "mac": mac, "address": str(ip), "provider": server,
            "lease_seconds": int.from_bytes(opts.get(51, b""), "big"),
            "observed_at": datetime.now(timezone.utc).isoformat()}


if __name__ == "__main__":
    guests, server, cidr, uplink, seconds = sys.argv[1:]
    macs = json.loads(guests)
    network = ipaddress.IPv4Network(cidr)
    deadline = time.monotonic() + int(seconds)
    observed = {}
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003)) as frames:
        frames.bind((uplink, 0))
        frames.settimeout(1)
        while time.monotonic() < deadline and len(observed) < len(macs):
            try:
                observation = ack(frames.recv(4096), server, network, macs)
            except TimeoutError:
                continue
            if observation:
                observed[observation["mac"]] = observation
    print(json.dumps(observed))
