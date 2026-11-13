#!/usr/bin/env python3
"""Сверка дампа посредника M с захватом трафика (задание 2).

    mitm/wireshark_match.py <capture.pcap> <m.log> [--server-port 47501] [--mitm-port 47502]

Разбирает pcap так же, как Wireshark: нумерует пакеты с 1 (`frame.number`),
TCP-соединения — в порядке появления (`tcp.stream`), собирает поток каждого
направления и режет его на кадры протокола (тип 1 байт + длина 4 байта BE).
Затем берёт из вывода M каждый кадр (режим relay) или сообщение (режим decrypt)
и находит его в захвате:

- relay: байты кадра из hex-дампа M совпадают с кадром, пришедшим на M, и с
  кадром, который M отправил дальше (если M его не правил);
- decrypt: открытый текст длины n соответствует записи Data длины n + 78 на
  каждом плече, шифртексты плеч разные (у плеч разные сессионные ключи).

Только стандартная библиотека; формат pcap — классический libpcap (tcpdump -w).
"""

import argparse
import hashlib
import re
import struct
import sys
from dataclasses import dataclass, field

FRAME_KINDS = {0x01: "ClientHello", 0x02: "ServerHello", 0x10: "Record", 0x7F: "Alert"}
RECORD_TYPES = {1: "Auth", 2: "Data", 3: "Close"}
FRAME_HEADER = 5
# Запись: тип (1) + номер (8) + шифртекст + HMAC-SHA-512 (64).
RECORD_OVERHEAD = FRAME_HEADER + 1 + 8 + 64


# ---------------------------------------------------------------- pcap и TCP


@dataclass
class Packet:
    number: int  # frame.number в Wireshark
    src: tuple
    dst: tuple
    flags: int
    seq: int
    payload: bytes
    payload_at: int  # смещение полезной нагрузки TCP от начала пакета


def read_pcap(path):
    with open(path, "rb") as f:
        data = f.read()
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        sys.exit(f"{path}: not a libpcap file (pcapng is not supported, save as pcap)")
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    link_len = {1: 14, 113: 16, 101: 0, 0: 4}.get(linktype)
    if link_len is None:
        sys.exit(f"{path}: unsupported link type {linktype}")
    pos, number, packets = 24, 0, []
    while pos + 16 <= len(data):
        incl = struct.unpack(endian + "I", data[pos + 8 : pos + 12])[0]
        raw = data[pos + 16 : pos + 16 + incl]
        pos += 16 + incl
        number += 1
        ip = link_len
        if len(raw) < ip + 20 or raw[ip] >> 4 != 4 or raw[ip + 9] != 6:
            continue  # только IPv4 + TCP
        ihl = (raw[ip] & 0x0F) * 4
        total = struct.unpack(">H", raw[ip + 2 : ip + 4])[0]
        tcp = ip + ihl
        sport, dport, seq = struct.unpack(">HHI", raw[tcp : tcp + 8])
        doff = (raw[tcp + 12] >> 4) * 4
        flags = raw[tcp + 13]
        start, end = tcp + doff, ip + total
        src = (".".join(map(str, raw[ip + 12 : ip + 16])), sport)
        dst = (".".join(map(str, raw[ip + 16 : ip + 20])), dport)
        packets.append(Packet(number, src, dst, flags, seq, raw[start:end], start))
    return packets


SYN, ACK = 0x02, 0x10


@dataclass
class Frame:
    stream: int
    way: str  # c2s или s2c относительно этого TCP-соединения
    index: int  # номер кадра в этом направлении, с 1
    data: bytes
    packets: list  # [(frame.number, смещение в полезной нагрузке, смещение в пакете)]

    @property
    def kind(self):
        return FRAME_KINDS.get(self.data[0], f"0x{self.data[0]:02x}")

    @property
    def record_type(self):
        return RECORD_TYPES.get(self.data[5]) if self.data[0] == 0x10 else None

    def describe(self):
        if self.data[0] == 0x10:
            seq = struct.unpack(">Q", self.data[6:14])[0]
            return f"Record {self.record_type} seq {seq}"
        if self.data[0] in (0x01, 0x02):
            name, key = hello_fields(self.data)
            return f"{self.kind} '{name}' key {fingerprint(key)}"
        return self.kind

    def where(self):
        first = self.packets[0]
        text = f"No. {first[0]} (payload +{first[1]}, packet byte 0x{first[2]:02x})"
        if len(self.packets) > 1:
            text += f" .. No. {self.packets[-1][0]}"
        return text


@dataclass
class Connection:
    stream: int
    client: tuple
    server: tuple
    syn_packet: int
    frames: dict = field(default_factory=lambda: {"c2s": [], "s2c": []})


def hello_fields(frame):
    pos = FRAME_HEADER + 2  # версия, набор
    fields = []
    for _ in range(2):
        n = struct.unpack(">H", frame[pos : pos + 2])[0]
        fields.append(frame[pos + 2 : pos + 2 + n])
        pos += 2 + n
    return fields[0].decode(errors="replace"), fields[1]


def fingerprint(key):
    return "SHA512:" + ":".join(f"{b:02x}" for b in hashlib.sha512(key).digest()[:16])


def connections(packets, ports):
    """TCP-соединения с портами из `ports`, кадры каждого направления."""
    conns, by_tuple, dirs = [], {}, {}
    for p in packets:
        key = (p.src, p.dst) if p.dst[1] in ports else (p.dst, p.src)
        if key[1][1] not in ports:
            continue
        # Новое соединение начинается с SYN без ACK (порт клиента мог повториться).
        if key not in by_tuple or (p.flags & SYN and not p.flags & ACK):
            by_tuple[key] = Connection(len(conns), key[0], key[1], p.number)
            conns.append(by_tuple[key])
        conn = by_tuple[key]
        way = "c2s" if p.src == conn.client else "s2c"
        d = dirs.setdefault((conn.stream, way), Direction())
        if p.flags & SYN:
            d.next_seq = (p.seq + 1) & 0xFFFFFFFF
            continue
        if not p.payload or d.next_seq is None:
            continue
        # Повторы и перекрытия: берём только новые байты (на loopback их нет).
        skip = (d.next_seq - p.seq) & 0xFFFFFFFF
        if skip >= len(p.payload):
            continue
        payload = p.payload[skip:]
        d.next_seq = (d.next_seq + len(payload)) & 0xFFFFFFFF
        end = d.base + len(d.buf)
        d.marks.append((p.number, end, end + len(payload), p.payload_at + skip))
        d.buf += payload
        # Нарезка на кадры; d.base — смещение d.buf[0] от начала потока.
        while len(d.buf) >= FRAME_HEADER:
            size = FRAME_HEADER + struct.unpack(">I", d.buf[1:5])[0]
            if len(d.buf) < size:
                break
            fs, fe = d.base, d.base + size
            spans = [(n, fs - a if a <= fs else 0, at + (fs - a if a <= fs else 0))
                     for n, a, b, at in d.marks if a < fe and b > fs]
            frames = conn.frames[way]
            frames.append(Frame(conn.stream, way, len(frames) + 1, d.buf[:size], spans))
            d.buf, d.base = d.buf[size:], fe
            d.marks = [m for m in d.marks if m[2] > fe]
    return conns


@dataclass
class Direction:
    next_seq: int = None
    buf: bytes = b""
    base: int = 0
    marks: list = field(default_factory=list)  # (номер пакета, начало, конец, смещение в пакете)


# ---------------------------------------------------------------- вывод M


@dataclass
class MItem:
    session: str  # адрес клиента из строки "connected"
    way: str
    index: int
    title: str
    data: bytes = b""
    action: str = ""
    edits: list = field(default_factory=list)
    plaintext_len: int = 0


HEX_LINE = re.compile(r"^    ([0-9a-f]{4})  ((?:[0-9a-f]{2} {1,2}){1,16})")
RELAY_HEAD = re.compile(r"^\[relay\] #(\d+) .*\((c2s|s2c)\): (.*), (\d+) bytes$")
DECRYPT_HEAD = re.compile(r"^\[decrypt\] #(\d+) .*\((c2s|s2c)\): (\d+) bytes plaintext: (.*)$")
CONNECTED = re.compile(r"^\[(relay|decrypt)\] (\S+) connected")


def read_m_log(path):
    mode, session, items, cur = None, None, [], None
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if m := CONNECTED.match(line):
                mode, session = m.group(1), m.group(2)
            elif m := RELAY_HEAD.match(line):
                cur = MItem(session, m.group(2), int(m.group(1)), m.group(3))
                items.append(cur)
            elif m := DECRYPT_HEAD.match(line):
                cur = MItem(session, m.group(2), int(m.group(1)), m.group(4))
                cur.plaintext_len = int(m.group(3))
                items.append(cur)
            elif cur and (m := HEX_LINE.match(line)):
                cur.data += bytes.fromhex(m.group(2).replace(" ", ""))
            elif cur and line.startswith("    edited: "):
                cur.edits.append(line.strip())
            elif cur and re.match(r"^    (forwarded|dropped)", line):
                cur.action = line.strip()
    return mode, items


# ---------------------------------------------------------------- сверка


def pair_legs(conns, server_port, mitm_port):
    """Каждому соединению A -> M — первое следующее за ним соединение M -> B."""
    legs, used = [], set()
    for a in (c for c in conns if c.server[1] == mitm_port):
        b = next(
            (c for c in conns
             if c.server[1] == server_port and c.syn_packet > a.syn_packet and c.stream not in used),
            None,
        )
        if b:
            used.add(b.stream)
        legs.append((a, b))
    return legs


def diff(a, b):
    if len(a) != len(b):
        return [f"length {len(a)} -> {len(b)}"]
    return [f"offset {i}: {x:02x} -> {y:02x}" for i, (x, y) in enumerate(zip(a, b)) if x != y]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("pcap")
    ap.add_argument("mlog")
    ap.add_argument("--server-port", type=int, default=47501)
    ap.add_argument("--mitm-port", type=int, default=47502)
    args = ap.parse_args()

    conns = connections(read_pcap(args.pcap), {args.server_port, args.mitm_port})
    mode, items = read_m_log(args.mlog)

    def role(c):
        return "A -> M" if c.server[1] == args.mitm_port else "-> B"

    print(f"TCP connections in {args.pcap} (tcp.stream as in Wireshark):")
    for c in conns:
        print(f"  tcp.stream {c.stream}: {c.client[0]}:{c.client[1]} -> "
              f"{c.server[0]}:{c.server[1]} ({role(c)}), SYN in No. {c.syn_packet}")
    print("\nProtocol frames (packet byte = offset in Wireshark 'Packet Bytes'):")
    for c in conns:
        for way in ("c2s", "s2c"):
            for fr in c.frames[way]:
                print(f"  stream {c.stream} {way} #{fr.index:<2} {len(fr.data):>4} B  "
                      f"{fr.describe():<60} {fr.where()}")

    legs = {a.client: (a, b) for a, b in pair_legs(conns, args.server_port, args.mitm_port)}
    print(f"\nM log: mode {mode}, {len(items)} items")
    problems = 0
    for it in items:
        host, _, port = it.session.rpartition(":")
        a, b = legs.get((host, int(port)), (None, None))
        if a is None or b is None:
            print(f"  M #{it.index} {it.way}: session {it.session} not found in the capture")
            problems += 1
            continue
        # Откуда M принял и куда отправил.
        src, dst = (a, b) if it.way == "c2s" else (b, a)
        head = f"M #{it.index} {it.way} {it.title}"
        if mode == "relay":
            got = src.frames[it.way][it.index - 1] if it.index <= len(src.frames[it.way]) else None
            if got is None or got.data != it.data:
                print(f"  {head}: NOT FOUND in tcp.stream {src.stream}")
                problems += 1
                continue
            line = f"  {head}, {len(it.data)} B\n      received: tcp.stream {src.stream} {got.where()}, bytes identical"
            sent = [f for f in dst.frames[it.way]]
            # Кадр, отправленный дальше, ищем по порядку среди ещё не сопоставленных.
            out = next((f for f in sent if not getattr(f, "matched", False)), None)
            if it.action.startswith("dropped") or out is None:
                line += f"\n      not forwarded ({it.action or 'connection closed'})"
            else:
                out.matched = True
                changes = diff(it.data, out.data)
                if changes:
                    line += (f"\n      sent:     tcp.stream {dst.stream} {out.where()}, "
                             f"differs: {', '.join(changes)}  (M: {'; '.join(it.edits)})")
                else:
                    line += f"\n      sent:     tcp.stream {dst.stream} {out.where()}, bytes identical"
                if it.action.startswith("forwarded") and "times" in it.action:
                    extra = next((f for f in sent if not getattr(f, "matched", False)), None)
                    if extra:
                        extra.matched = True
                        line += f"\n      replay:   tcp.stream {dst.stream} {extra.where()}"
            print(line)
        else:
            want = it.plaintext_len + RECORD_OVERHEAD
            got = [f for f in src.frames[it.way] if f.record_type == "Data"][it.index - 1:it.index]
            out = [f for f in dst.frames[it.way] if f.record_type == "Data"][it.index - 1:it.index]
            print(f"  {head}, {it.plaintext_len} B plaintext -> record {want} B")
            for label, leg, fr in (("received", src, got), ("sent    ", dst, out)):
                if fr and len(fr[0].data) == want:
                    print(f"      {label}: tcp.stream {leg.stream} {fr[0].where()}, "
                          f"{fr[0].describe()}, ciphertext {fr[0].data[14:22].hex()}...")
                else:
                    print(f"      {label}: no Data record of {want} B in tcp.stream {leg.stream}")
                    problems += 1

    if mode == "decrypt":
        print("\nKeys presented in the hellos (decrypt mode: A sees M's key under the name of B):")
        for c in conns:
            for way in ("c2s", "s2c"):
                for fr in c.frames[way]:
                    if fr.data[0] in (0x01, 0x02):
                        print(f"  tcp.stream {c.stream} ({role(c)}) {fr.describe()}")

    print(f"\n{'OK' if not problems else f'{problems} problem(s)'}: "
          f"every item of the M log {'was' if not problems else 'was not'} found in the capture")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
