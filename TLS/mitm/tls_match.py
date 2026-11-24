#!/usr/bin/env python3
"""Сверка дампа посредника M с захватом TLS и расшифровка захвата (задание 2, TLS).

    mitm/tls_match.py <capture.pcap> <m.log> [--keylog file] [--server-port N] [--mitm-port N]

Разбирает pcap так же, как Wireshark: нумерует пакеты с 1, TCP-соединения — в
порядке появления (tcp.stream), собирает поток каждого направления и режет его
на записи TLS (тип 1 байт, версия 2, длина 2). Затем:

- relay: байты каждой записи из hex-дампа M совпадают с записью, пришедшей на M,
  и с записью, отправленной дальше (с учётом правки);
- decrypt: по файлу секретов (SSLKEYLOGFILE) расшифровывает обе половины
  A <-> M и M <-> B. Из рукопожатия достаётся сертификат (CN и отпечаток ключа),
  из данных — кадры протокола. Видно, что на плече к A стоит сертификат bob с
  ключом M, а открытый текст совпадает с тем, что M записал в лог.

Набор TLS фиксирован проектом: TLS_AES_256_GCM_SHA384 (хеш SHA-384, ключ 32,
nonce 12). Только стандартная библиотека и cryptography; pcap — классический
libpcap (tcpdump -w).
"""

import argparse
import hashlib
import re
import struct
import sys
from dataclasses import dataclass, field

CONTENT = {20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake", 23: "ApplicationData"}
HS_TYPES = {1: "ClientHello", 2: "ServerHello", 8: "EncryptedExtensions", 11: "Certificate",
            13: "CertificateRequest", 15: "CertificateVerify", 20: "Finished"}
# Наши кадры внутри TLS: [тип 1][длина 4 BE][данные].
FRAME_KINDS = {0x01: "Ready", 0x10: "Data", 0x7f: "Abort"}
TLS_HEADER = 5


# ------------------------------------------------------------ pcap и TCP

@dataclass
class Packet:
    number: int
    src: tuple
    dst: tuple
    flags: int
    seq: int
    payload: bytes
    payload_at: int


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
        incl = struct.unpack(endian + "I", data[pos + 8:pos + 12])[0]
        raw = data[pos + 16:pos + 16 + incl]
        pos += 16 + incl
        number += 1
        ip = link_len
        if len(raw) < ip + 20 or raw[ip] >> 4 != 4 or raw[ip + 9] != 6:
            continue
        ihl = (raw[ip] & 0x0F) * 4
        total = struct.unpack(">H", raw[ip + 2:ip + 4])[0]
        tcp = ip + ihl
        sport, dport, seq = struct.unpack(">HHI", raw[tcp:tcp + 8])
        doff = (raw[tcp + 12] >> 4) * 4
        flags = raw[tcp + 13]
        start, end = tcp + doff, ip + total
        src = (".".join(map(str, raw[ip + 12:ip + 16])), sport)
        dst = (".".join(map(str, raw[ip + 16:ip + 20])), dport)
        packets.append(Packet(number, src, dst, flags, seq, raw[start:end], start))
    return packets


SYN, ACK = 0x02, 0x10


@dataclass
class Record:
    stream: int
    way: str
    index: int
    data: bytes
    packets: list  # [(номер пакета, смещение байта записи в пакете)]

    @property
    def ctype(self):
        return self.data[0]

    def title(self):
        name = CONTENT.get(self.ctype, f"0x{self.ctype:02x}")
        if self.ctype == 22 and len(self.data) > TLS_HEADER:
            name += " " + HS_TYPES.get(self.data[TLS_HEADER], "?")
        return name

    def where(self):
        n, at = self.packets[0]
        text = f"No. {n} (packet byte 0x{at:02x})"
        if len(self.packets) > 1:
            text += f" .. No. {self.packets[-1][0]}"
        return text


@dataclass
class Connection:
    stream: int
    client: tuple
    server: tuple
    syn_packet: int
    records: dict = field(default_factory=lambda: {"c2s": [], "s2c": []})

    def client_random(self):
        for r in self.records["c2s"]:
            if r.ctype == 22 and len(r.data) >= TLS_HEADER + 6 + 32 and r.data[TLS_HEADER] == 1:
                return r.data[TLS_HEADER + 6:TLS_HEADER + 6 + 32]
        return None


@dataclass
class Stream:
    next_seq: int = None
    buf: bytes = b""
    base: int = 0
    marks: list = field(default_factory=list)  # (абс. начало, номер пакета, смещение в пакете)


def connections(packets, ports):
    conns, by_tuple, dirs = [], {}, {}
    for p in packets:
        key = (p.src, p.dst) if p.dst[1] in ports else (p.dst, p.src)
        if key[1][1] not in ports:
            continue
        if key not in by_tuple or (p.flags & SYN and not p.flags & ACK):
            by_tuple[key] = Connection(len(conns), key[0], key[1], p.number)
            conns.append(by_tuple[key])
        conn = by_tuple[key]
        way = "c2s" if p.src == conn.client else "s2c"
        d = dirs.setdefault((conn.stream, way), Stream())
        if p.flags & SYN:
            d.next_seq = (p.seq + 1) & 0xFFFFFFFF
            continue
        if not p.payload or d.next_seq is None:
            continue
        skip = (d.next_seq - p.seq) & 0xFFFFFFFF
        if skip >= len(p.payload):
            continue
        payload = p.payload[skip:]
        d.next_seq = (d.next_seq + len(payload)) & 0xFFFFFFFF
        d.marks.append((d.base + len(d.buf), p.number, p.payload_at + skip))
        d.buf += payload
        while len(d.buf) >= TLS_HEADER:
            size = TLS_HEADER + struct.unpack(">H", d.buf[3:5])[0]
            if len(d.buf) < size:
                break
            start = d.base
            spans = [(n, at + (start - a)) for a, n, at in d.marks if a <= start]
            recs = conn.records[way]
            recs.append(Record(conn.stream, way, len(recs) + 1, d.buf[:size], spans[-1:] or [(0, 0)]))
            d.buf, d.base = d.buf[size:], d.base + size
    return conns


# ------------------------------------------------------------ дамп M

HEX_LINE = re.compile(r"^    ([0-9a-f]{4})  ((?:[0-9a-f]{2} {1,2}){1,16})")
RELAY_HEAD = re.compile(r"^\[relay\] #(\d+) .*\((c2s|s2c)\): TLS (.+?), (\d+) bytes")
DECRYPT_HEAD = re.compile(r"^\[decrypt\] #(\d+) .*\((c2s|s2c)\): (\d+) bytes plaintext: (.*)$")
CONNECTED = re.compile(r"^\[(relay|decrypt)\] (\S+) connected")


@dataclass
class MItem:
    way: str
    index: int
    title: str
    data: bytes = b""
    text: str = ""
    action: str = ""
    edits: list = field(default_factory=list)


def read_m_log(path):
    mode, items, cur = None, [], None
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if m := CONNECTED.match(line):
                mode = m.group(1)
            elif m := RELAY_HEAD.match(line):
                cur = MItem(m.group(2), int(m.group(1)), m.group(3))
                items.append(cur)
            elif m := DECRYPT_HEAD.match(line):
                cur = MItem(m.group(2), int(m.group(1)), "plaintext", text=m.group(4))
                items.append(cur)
            elif cur and (m := HEX_LINE.match(line)):
                cur.data += bytes.fromhex(m.group(2).replace(" ", ""))
            elif cur and line.startswith("    edited: "):
                cur.edits.append(line.strip())
            elif cur and re.match(r"^    (forwarded|dropped)", line):
                cur.action = line.strip()
    return mode, items


# ------------------------------------------------------------ расшифровка TLS 1.3

def load_keylog(path):
    secrets = {}
    try:
        with open(path) as f:
            for line in f:
                parts = line.split()
                if len(parts) == 3:
                    secrets.setdefault(parts[1].lower(), {})[parts[0].lower()] = bytes.fromhex(parts[2])
    except OSError:
        pass
    return secrets


def expand_label(secret, label, length):
    from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
    from cryptography.hazmat.primitives import hashes
    full = b"tls13 " + label
    info = struct.pack(">H", length) + bytes([len(full)]) + full + b"\x00"
    return HKDFExpand(hashes.SHA384(), length, info).derive(secret)


def traffic_keys(secret):
    return expand_label(secret, b"key", 32), expand_label(secret, b"iv", 12)


def decrypt_direction(records, secrets_for_way):
    """Открытый текст записей одного направления: (content_type, message)."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    out = []
    stages = [traffic_keys(s) for s in secrets_for_way if s]
    stage, seq = 0, 0
    for r in records:
        if r.ctype != 23:  # шифруются только ApplicationData
            continue
        aad, body = r.data[:TLS_HEADER], r.data[TLS_HEADER:]
        while stage < len(stages):
            key, iv = stages[stage]
            nonce = bytes(a ^ b for a, b in zip(iv, seq.to_bytes(12, "big")))
            try:
                inner = AESGCM(key).decrypt(nonce, body, aad)
            except Exception:
                stage, seq = stage + 1, 0  # ключи рукопожатия кончились — берём ключи данных
                continue
            inner = inner.rstrip(b"\x00")
            out.append((inner[-1], inner[:-1]))
            seq += 1
            break
    return out


def cert_identity(msg):
    """CN и отпечаток ключа из сообщения Certificate (handshake type 11)."""
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from cryptography.x509.oid import NameOID
    p = 4  # тип (1) + длина (3)
    ctx_len = msg[p]; p += 1 + ctx_len
    p += 3  # длина списка сертификатов
    cert_len = int.from_bytes(msg[p:p + 3], "big"); p += 3
    cert = x509.load_der_x509_certificate(msg[p:p + cert_len])
    cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    raw = cert.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    fp = "SHA512:" + ":".join(f"{b:02x}" for b in hashlib.sha512(raw).digest()[:16])
    return cn, fp


def decrypt_leg(conn, secrets):
    cr = conn.client_random()
    entry = secrets.get(cr.hex().lower()) if cr else None
    if not entry:
        return None
    result = {}
    for way, (hs, app) in (("c2s", ("client_handshake_traffic_secret", "client_traffic_secret_0")),
                           ("s2c", ("server_handshake_traffic_secret", "server_traffic_secret_0"))):
        result[way] = decrypt_direction(conn.records[way], [entry.get(hs), entry.get(app)])
    return result


# ------------------------------------------------------------ сверка

def pair_legs(conns, server_port, mitm_port):
    legs, used = [], set()
    for a in (c for c in conns if c.server[1] == mitm_port):
        b = next((c for c in conns if c.server[1] == server_port
                  and c.syn_packet > a.syn_packet and c.stream not in used), None)
        if b:
            used.add(b.stream)
        legs.append((a, b))
    return legs


def diff(a, b):
    if len(a) != len(b):
        return [f"length {len(a)} -> {len(b)}"]
    return [f"offset {i}: {x:02x} -> {y:02x}" for i, (x, y) in enumerate(zip(a, b)) if x != y]


def frames_of(records):
    """Кадры протокола из расшифрованных ApplicationData (тип 23 внутри)."""
    frames = []
    for ctype, msg in records:
        if ctype == 23 and len(msg) >= 5:
            kind = FRAME_KINDS.get(msg[0], f"0x{msg[0]:02x}")
            frames.append((kind, msg[5:]))
    return frames


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("pcap")
    ap.add_argument("mlog")
    ap.add_argument("--keylog")
    ap.add_argument("--server-port", type=int, default=47501)
    ap.add_argument("--mitm-port", type=int, default=47502)
    args = ap.parse_args()

    conns = connections(read_pcap(args.pcap), {args.server_port, args.mitm_port})
    mode, items = read_m_log(args.mlog)
    secrets = load_keylog(args.keylog) if args.keylog else {}

    def role(c):
        return "A <-> M" if c.server[1] == args.mitm_port else "M <-> B"

    print(f"TCP connections in {args.pcap} (tcp.stream as in Wireshark):")
    for c in conns:
        print(f"  tcp.stream {c.stream}: {c.client[0]}:{c.client[1]} -> "
              f"{c.server[0]}:{c.server[1]} ({role(c)}), SYN in No. {c.syn_packet}")
    print("\nTLS records (packet byte = offset in Wireshark 'Packet Bytes'):")
    for c in conns:
        for way in ("c2s", "s2c"):
            for r in c.records[way]:
                print(f"  stream {c.stream} {way} #{r.index:<2} {len(r.data):>4} B  "
                      f"{r.title():<28} {r.where()}")

    legs = {a.client: (a, b) for a, b in pair_legs(conns, args.server_port, args.mitm_port)}
    print(f"\nM log: mode {mode}, {len(items)} items")
    problems = 0

    if mode == "relay":
        a, b = next(iter(legs.values()))
        for it in items:
            src, dst = (a, b) if it.way == "c2s" else (b, a)
            got = src.records[it.way][it.index - 1] if it.index <= len(src.records[it.way]) else None
            head = f"M #{it.index} {it.way} TLS {it.title}"
            if got is None or got.data != it.data:
                print(f"  {head}: NOT FOUND in tcp.stream {src.stream}")
                problems += 1
                continue
            line = (f"  {head}, {len(it.data)} B\n"
                    f"      received: tcp.stream {src.stream} {got.where()}, bytes identical")
            out = dst.records[it.way][it.index - 1] if it.index <= len(dst.records[it.way]) else None
            if it.action.startswith("dropped") or out is None:
                line += f"\n      not forwarded ({it.action or 'connection closed'})"
            else:
                changes = diff(it.data, out.data)
                if changes:
                    line += (f"\n      sent:     tcp.stream {dst.stream} {out.where()}, "
                             f"differs: {', '.join(changes)}  (M: {'; '.join(it.edits)})")
                else:
                    line += f"\n      sent:     tcp.stream {dst.stream} {out.where()}, bytes identical"
            print(line)
    else:
        if not secrets:
            print("  no keylog given (--keylog), cannot decrypt")
            problems += 1
        for a, b in legs.values():
            for leg, tag in ((a, "A <-> M"), (b, "M <-> B")):
                dec = decrypt_leg(leg, secrets)
                print(f"\n  leg {tag} (tcp.stream {leg.stream}):")
                if not dec:
                    print("    no session keys for this connection in the keylog")
                    problems += 1
                    continue
                for way in ("c2s", "s2c"):
                    for ctype, msg in dec[way]:
                        if ctype == 22 and msg and msg[0] == 11:
                            cn, fp = cert_identity(msg)
                            print(f"    {way} Certificate: CN={cn}, key {fp}")
                    for kind, data in frames_of(dec[way]):
                        if kind == "Data":
                            print(f"    {way} Data frame: {data.decode('utf-8', 'replace')!r}")
                        else:
                            print(f"    {way} {kind} frame")
        # Открытый текст M должен встретиться в расшифрованных кадрах.
        texts = {"c2s": [], "s2c": []}
        for a, b in legs.values():
            for leg in (a, b):
                dec = decrypt_leg(leg, secrets) or {}
                for way in ("c2s", "s2c"):
                    texts[way] += [d.decode("utf-8", "replace") for k, d in frames_of(dec.get(way, [])) if k == "Data"]
        print()
        for it in items:
            ok = it.text.strip('"') in texts[it.way]
            print(f"  M #{it.index} {it.way} plaintext {it.text}: "
                  f"{'found in the decrypted capture' if ok else 'NOT found'}")
            problems += 0 if ok else 1

    print(f"\n{'OK' if not problems else f'{problems} problem(s)'}: "
          f"M log {'matches' if not problems else 'does not match'} the capture")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
