"""Build small packet captures with nothing but the standard library.

Each helper returns a list of (seconds, frame) pairs. write_pcap() saves them so that
Suricata can replay them with "suricata -r".
"""

import socket
import struct

FIN, SYN, PSH, ACK = 0x01, 0x02, 0x08, 0x10

ATTACKER = "192.168.58.10"  # DFIR01, Kali Linux
LX01 = "192.168.58.30"
DC01 = "192.168.58.40"
WS01 = "192.168.58.50"


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def mac(ip):
    return b"\x02\x00" + socket.inet_aton(ip)


def tcp(src, dst, sport, dport, flags, seq=0, ack=0, data=b""):
    """One Ethernet frame holding one TCP packet with correct checksums."""
    source, target = socket.inet_aton(src), socket.inet_aton(dst)
    segment = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0) + data
    pseudo = source + target + struct.pack("!BBH", 0, 6, len(segment))
    segment = segment[:16] + struct.pack("!H", checksum(pseudo + segment)) + segment[18:]
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), sport, 0x4000, 64, 6, 0, source, target)
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return mac(dst) + mac(src) + b"\x08\x00" + header + segment


def syn_scan(src, dst, ports, start=0.0, gap=0.01):
    """What "nmap -sS" looks like on the wire: one SYN per port, no handshake."""
    return [(start + i * gap, tcp(src, dst, 40000, port, SYN, seq=1000)) for i, port in enumerate(ports)]


def session(src, dst, sport, dport, start=0.0, messages=4, gap=0.2):
    """A normal connection: handshake, some data each way, clean close."""
    now, packets = start, []
    here, there = 1000, 5000

    def add(outgoing, flags, data=b""):
        nonlocal now, here, there
        if outgoing:
            packets.append((now, tcp(src, dst, sport, dport, flags, here, there if flags & ACK else 0, data)))
            here += len(data) + bool(flags & (SYN | FIN))
        else:
            packets.append((now, tcp(dst, src, dport, sport, flags, there, here if flags & ACK else 0, data)))
            there += len(data) + bool(flags & (SYN | FIN))
        now += gap / 4

    add(True, SYN)
    add(False, SYN | ACK)
    add(True, ACK)
    for _ in range(messages):
        add(True, PSH | ACK, b"x" * 80)
        add(False, PSH | ACK, b"y" * 400)
        now += gap
    add(True, FIN | ACK)
    add(False, FIN | ACK)
    add(True, ACK)
    return packets


def write_pcap(path, packets, epoch=1_780_000_000):
    with open(path, "wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for when, frame in sorted(packets, key=lambda p: p[0]):
            micro = round((epoch + when) * 1_000_000)
            handle.write(struct.pack("<IIII", micro // 1_000_000, micro % 1_000_000, len(frame), len(frame)))
            handle.write(frame)
