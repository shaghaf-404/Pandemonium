"""The generated pcaps are deterministic and well formed."""
import struct

from pandemonium_blue.replay import pcapgen


def _packets(data: bytes):
    magic, major, minor, _, _, snaplen, linktype = struct.unpack("<IHHiIII", data[:24])
    assert (magic, major, minor, linktype) == (0xA1B2C3D4, 2, 4, 1)
    offset, out = 24, []
    while offset < len(data):
        sec, usec, incl, orig = struct.unpack("<IIII", data[offset:offset + 16])
        assert incl == orig <= snaplen
        out.append((sec, usec, data[offset + 16:offset + 16 + incl]))
        offset += 16 + incl
    assert offset == len(data)
    return out


def test_smoke_is_byte_for_byte_stable():
    assert pcapgen.build_smoke().to_bytes() == pcapgen.build_smoke().to_bytes()


def test_run_id_changes_the_capture():
    assert pcapgen.build_smoke("run-0001").to_bytes() != pcapgen.build_smoke("run-0002").to_bytes()


def test_ip_and_l4_checksums_are_valid():
    for sec, usec, frame in _packets(pcapgen.build_smoke().to_bytes()):
        ip = frame[14:]
        ihl = (ip[0] & 0x0F) * 4
        assert pcapgen._checksum(ip[:ihl]) == 0
        proto, total = ip[9], struct.unpack("!H", ip[2:4])[0]
        l4 = ip[ihl:total]
        pseudo = ip[12:16] + ip[16:20] + struct.pack("!BBH", 0, proto, len(l4))
        assert pcapgen._checksum(pseudo + l4) == 0


def test_timestamps_increase_from_start():
    pkts = _packets(pcapgen.build_smoke().to_bytes())
    stamps = [s * 1_000_000 + u for s, u, _ in pkts]
    assert stamps == sorted(stamps)
    assert pkts[0][0] == int(pcapgen.DEFAULT_START.timestamp())


def test_smoke_carries_attack_and_run_id_but_benign_does_not():
    smoke = pcapgen.build_smoke("run-0042").to_bytes()
    benign = pcapgen.build_benign().to_bytes()
    assert b"OR%201=1" in smoke and b"X-Exercise-Run-Id: run-0042" in smoke
    assert b"pandemonium-red/" in smoke
    assert b"OR" not in benign.split(b"GET ", 1)[1].split(b"\r\n", 1)[0]
    assert b"pandemonium-red/" not in benign


def test_write_returns_sha256(tmp_path):
    import hashlib

    path = tmp_path / "x.pcap"
    digest = pcapgen.build_benign().write(path)
    assert digest == hashlib.sha256(path.read_bytes()).hexdigest()
