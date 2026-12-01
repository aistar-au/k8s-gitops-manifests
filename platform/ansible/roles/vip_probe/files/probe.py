"""Send IPv4 duplicate-address probes on the admitted Linux bridge."""
from ipaddress import IPv4Address
from pathlib import Path
import socket
import struct
import sys
import time


interface = "br-lan"
ethernet_arp = 0x0806
blank_ipv4 = bytes(4)
addresses = {IPv4Address(value).packed for value in sys.argv[1:]}
mac = bytes.fromhex(str.replace(Path(f"/sys/class/net/{interface}/address").read_text().strip(), ":", ""))
ethernet = bytes([255]) * 6 + mac + struct.pack("!H", ethernet_arp)
arp_request = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
claimed = set()
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ethernet_arp)) as channel:
    channel.bind((interface, ethernet_arp))
    for _ in range(3):
        for address in addresses - claimed:
            channel.send(ethernet + arp_request + mac + blank_ipv4 + bytes(6) + address)
        deadline = time.monotonic() + 1
        while (remaining := deadline - time.monotonic()) > 0 and claimed != addresses:
            channel.settimeout(remaining)
            try:
                packet = channel.recv(2048)
            except TimeoutError:
                break
            if len(packet) < 42 or packet[12:14] != ethernet[-2:] or packet[22:28] == mac:
                continue
            source, target = packet[28:32], packet[38:42]
            if source in addresses:
                claimed.add(source)
            if source == blank_ipv4 and target in addresses:
                claimed.add(target)
for address in sorted(claimed):
    print(IPv4Address(address))
