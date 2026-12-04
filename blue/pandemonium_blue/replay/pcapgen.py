"""Write small, deterministic pcap files with no third-party packages.

The replay tests and the stack smoke check need a capture that is known to
trigger Blue's smoke rules and one that must not. Building it here, byte by
byte, keeps the repo free of binary blobs and means the same command always
produces the same file (same bytes, same SHA-256).

Only what the tests need is implemented: Ethernet II, IPv4, TCP with a full
handshake and teardown, and UDP. Checksums are correct, so Suricata and Zeek
accept every packet even with checksum validation on.
"""
from __future__ import annotations

import hashlib
import ipaddress
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

PCAP_MAGIC = 0xA1B2C3D4
LINKTYPE_ETHERNET = 1

# Lab addresses, from lab/eve-ng/README.md.
RED_01 = "198.51.100.10"
WEB_01 = "172.16.10.10"
WS_01 = "10.10.20.21"
DC_01 = "10.10.30.10"

DEFAULT_START = datetime(2026, 1, 1, tzinfo=timezone.utc)
DEFAULT_RUN_ID = "run-0001"


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _mac_for(ip: str) -> bytes:
    """A stable, locally administered MAC derived from the IP."""
    return b"\x02\x00" + ipaddress.IPv4Address(ip).packed


def _ipv4(src: str, dst: str, proto: int, payload: bytes, ident: int) -> bytes:
    total_len = 20 + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, ident & 0xFFFF, 0x4000, 64, proto, 0,
        ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed,
    )
    header = header[:10] + struct.pack("!H", _checksum(header)) + header[12:]
    return header + payload


def _pseudo(src: str, dst: str, proto: int, length: int) -> bytes:
    return (
        ipaddress.IPv4Address(src).packed
        + ipaddress.IPv4Address(dst).packed
        + struct.pack("!BBH", 0, proto, length)
    )


def _tcp(src: str, dst: str, sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes) -> bytes:
    header = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, flags, 64240, 0, 0)
    csum = _checksum(_pseudo(src, dst, 6, len(header) + len(payload)) + header + payload)
    return header[:16] + struct.pack("!H", csum) + header[18:] + payload


def _udp(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    header = struct.pack("!HHHH", sport, dport, length, 0)
    csum = _checksum(_pseudo(src, dst, 17, length) + header + payload) or 0xFFFF
    return header[:6] + struct.pack("!H", csum) + payload


FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


@dataclass
class PcapBuilder:
    """Collects frames with timestamps and writes a classic pcap file."""

    start: datetime = DEFAULT_START
    step_us: int = 1000
    frames: list[tuple[int, bytes]] = field(default_factory=list)
    _clock_us: int = 0
    _ident: int = 1

    def _emit(self, src: str, dst: str, proto: int, l4: bytes) -> None:
        frame = _mac_for(dst) + _mac_for(src) + b"\x08\x00" + _ipv4(src, dst, proto, l4, self._ident)
        self._ident += 1
        self.frames.append((self._clock_us, frame))
        self._clock_us += self.step_us

    def gap(self, seconds: float) -> None:
        self._clock_us += int(seconds * 1_000_000)

    def tcp_session(self, client: str, cport: int, server: str, sport: int,
                    request: bytes, response: bytes) -> None:
        """Handshake, one request and response, then a clean FIN teardown."""
        c_seq, s_seq = 1000, 5000
        self._emit(client, server, 6, _tcp(client, server, cport, sport, c_seq, 0, SYN, b""))
        self._emit(server, client, 6, _tcp(server, client, sport, cport, s_seq, c_seq + 1, SYN | ACK, b""))
        c_seq += 1
        s_seq += 1
        self._emit(client, server, 6, _tcp(client, server, cport, sport, c_seq, s_seq, ACK, b""))
        self._emit(client, server, 6, _tcp(client, server, cport, sport, c_seq, s_seq, PSH | ACK, request))
        c_seq += len(request)
        self._emit(server, client, 6, _tcp(server, client, sport, cport, s_seq, c_seq, ACK, b""))
        self._emit(server, client, 6, _tcp(server, client, sport, cport, s_seq, c_seq, PSH | ACK, response))
        s_seq += len(response)
        self._emit(client, server, 6, _tcp(client, server, cport, sport, c_seq, s_seq, ACK, b""))
        self._emit(client, server, 6, _tcp(client, server, cport, sport, c_seq, s_seq, FIN | ACK, b""))
        c_seq += 1
        self._emit(server, client, 6, _tcp(server, client, sport, cport, s_seq, c_seq, FIN | ACK, b""))
        s_seq += 1
        self._emit(client, server, 6, _tcp(client, server, cport, sport, c_seq, s_seq, ACK, b""))

    def udp_exchange(self, client: str, cport: int, server: str, sport: int,
                     request: bytes, response: bytes) -> None:
        self._emit(client, server, 17, _udp(client, server, cport, sport, request))
        self._emit(server, client, 17, _udp(server, client, sport, cport, response))

    def to_bytes(self) -> bytes:
        base = int(self.start.timestamp() * 1_000_000)
        out = [struct.pack("<IHHiIII", PCAP_MAGIC, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET)]
        for offset, frame in self.frames:
            ts = base + offset
            out.append(struct.pack("<IIII", ts // 1_000_000, ts % 1_000_000, len(frame), len(frame)))
            out.append(frame)
        return b"".join(out)

    def write(self, path: str | Path) -> str:
        """Write the pcap and return its SHA-256."""
        data = self.to_bytes()
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_bytes(data)
        return hashlib.sha256(data).hexdigest()


def _http_request(path: str, host: str, user_agent: str, extra: dict[str, str] | None = None) -> bytes:
    lines = [f"GET {path} HTTP/1.1", f"Host: {host}", f"User-Agent: {user_agent}", "Accept: */*"]
    lines += [f"{k}: {v}" for k, v in (extra or {}).items()]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")


def _http_response(body: str) -> bytes:
    payload = body.encode("utf-8")
    head = (
        "HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: application/json\r\n"
        f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n"
    )
    return head.encode("ascii") + payload


def _dns_query(txid: int, name: str) -> bytes:
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


def _dns_answer(txid: int, name: str, ip: str) -> bytes:
    query = _dns_query(txid, name)
    header = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + ipaddress.IPv4Address(ip).packed
    return header + query[12:] + answer


def build_smoke(run_id: str = DEFAULT_RUN_ID, start: datetime = DEFAULT_START) -> PcapBuilder:
    """Attack traffic: what an S1 web step from RED-01 looks like on the wire.

    Must trigger Suricata sids 9000001 and 9000002, and Zeek must log the
    run id in http.log.
    """
    b = PcapBuilder(start=start)
    b.tcp_session(
        RED_01, 41000, WEB_01, 80,
        _http_request(
            "/rest/products/search?q=apple%27%20OR%201=1--",
            "web-01.dmz.lab",
            f"pandemonium-red/0.1 ({run_id})",
            {"X-Exercise-Run-Id": run_id},
        ),
        _http_response('{"status":"success","data":[]}'),
    )
    b.gap(0.5)
    b.udp_exchange(WS_01, 53001, DC_01, 53,
                   _dns_query(0x1A2B, "web-01.dmz.lab"), _dns_answer(0x1A2B, "web-01.dmz.lab", WEB_01))
    return b


def build_benign(start: datetime = DEFAULT_START) -> PcapBuilder:
    """Normal user traffic that must not trigger any Blue rule."""
    b = PcapBuilder(start=start)
    b.udp_exchange(WS_01, 53002, DC_01, 53,
                   _dns_query(0x2B3C, "web-01.dmz.lab"), _dns_answer(0x2B3C, "web-01.dmz.lab", WEB_01))
    b.gap(0.2)
    b.tcp_session(
        WS_01, 50100, WEB_01, 80,
        _http_request("/rest/products/search?q=apple", "web-01.dmz.lab",
                      "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"),
        _http_response('{"status":"success","data":[{"id":1,"name":"Apple Juice"}]}'),
    )
    return b


SAMPLES = {"smoke": build_smoke, "benign": build_benign}
