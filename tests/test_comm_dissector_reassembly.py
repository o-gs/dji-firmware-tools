# -*- coding: utf-8 -*-
"""Dissect DUML packets split between USB transfers or TCP segments, with tshark.

Three packets are sent in three chunks: the first chunk ends within the
header of packet A, the second one carries rest of A, whole B and two
bytes of C, the third one carries rest of C.
"""

import shutil
import struct
import subprocess
from pathlib import Path

import pytest
from comm_dat2pcap import calc_pkt55_checksum, calc_pkt55_hdr_checksum


LUA = Path(__file__).resolve().parents[1] / "comm_dissector/wireshark/dji-dumlv1-proto.lua"


def packet(cmd, payload):
    length = 13 + len(payload)
    header = b"\x55" + struct.pack("<H", length | 0x0400)
    header += bytes((calc_pkt55_hdr_checksum(0x77, header, 3),))
    # Simulator (type 11) to PC; commands without payload dissectors
    body = header + b"\x0b\x0a\x34\x12" + bytes((0x00, 0x0b, cmd)) + payload
    return body + struct.pack("<H", calc_pkt55_checksum(body, len(body)))


PCKT_A = packet(0x02, bytes(range(20)))
PCKT_B = packet(0x04, b"\x00\x11\x22")
PCKT_C = packet(0x05, b"\x02")
CHUNKS = [PCKT_A[:9], PCKT_A[9:] + PCKT_B + PCKT_C[:2], PCKT_C[2:]]


def usbpcap_frame(data, irp_id):
    # USBPcap header: bulk transfer completion from endpoint 0x81
    return struct.pack("<HQIHBHHBBI", 27, irp_id, 0, 0x0009, 1, 1, 2, 0x81, 3, len(data)) + data


def tcp_frame(data, seq):
    tcp = struct.pack("!HHIIBBHHH", 50001, 50002, seq, 1, 0x50, 0x18, 65535, 0, 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp) + len(data), 1, 0, 64, 6, 0,
                     b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")
    return b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00" + ip + tcp + data


def write_pcap(path, linktype, frames):
    with path.open("wb") as out:
        out.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
        for i, data in enumerate(frames):
            out.write(struct.pack("<IIII", i, 0, len(data), len(data)))
            out.write(data)


def dissector_loaded(name):
    """ The test environment may already contain tsharks init.lua which
        automatically loads dissector. Check whether tshark already
        supports a protocol, even without spacial command options.
    """
    protocols = subprocess.run(
        ["tshark", "-G", "protocols"],
        capture_output=True, text=True, check=True
    ).stdout

    return any(
        line.split("\t")[2] == name
        for line in protocols.splitlines()
        if len(line.split("\t")) >= 3
    )


def tshark_cmds(tmp_path, capture):
    """ Returns list of DUML commands dissected in each frame.
    """
    if shutil.which("tshark") is None:
        pytest.skip("tshark is required")

    command = ["tshark", "-r", str(capture)]

    # Wireshark 4.6 loads dofile() in a fresh environment. Keep the upstream
    # dissector's child Lua files in the same environment for this test.
    if not dissector_loaded("dji_dumlv1"):
        bootstrap = tmp_path / "load-duml.lua"
        bootstrap.write_text(
            "local shared = _ENV\n"
            "dofile = function(path) return assert(loadfile(path, 't', shared))() end\n"
            f"assert(loadfile('{LUA.as_posix()}', 't', shared))()\n"
        )
        command += ["-X", f"lua_script:{bootstrap}"]
    command += ["-T", "fields", "-E", "separator=|", "-e", "frame.number", "-e", "dji_dumlv1.cmd"]
    result = subprocess.run(command, capture_output=True, text=True, check=True)
    assert "Lua: Error" not in result.stderr
    # Only change into rows the lines which have proper amount of fields
    # (skip info/debug/error messages)
    rows = [
        columns
        for line in result.stdout.splitlines()
        if len(columns := line.split("|")) == 2 and columns[0].isdigit()
    ]
    return [[int(cmd, 16) for cmd in columns[1].split(",") if cmd] for columns in rows]


@pytest.mark.comm
def test_dissector_usb_bulk_reassembly(tmp_path):
    capture = tmp_path / "synthetic-usb-split.pcap"
    write_pcap(capture, 249, [usbpcap_frame(data, 0x1000 + i) for i, data in enumerate(CHUNKS)])
    assert tshark_cmds(tmp_path, capture) == [[], [0x02, 0x04], [0x05]]


@pytest.mark.comm
def test_dissector_tcp_reassembly(tmp_path):
    frames = []
    seq = 1000
    for data in CHUNKS:
        frames.append(tcp_frame(data, seq))
        seq += len(data)
    capture = tmp_path / "synthetic-tcp-split.pcap"
    write_pcap(capture, 1, frames)
    assert tshark_cmds(tmp_path, capture) == [[], [0x02, 0x04], [0x05]]


@pytest.mark.comm
def test_dissector_tcp_not_duml(tmp_path):
    # A segment starting with 0x55 and a plausible length, but wrong header
    # checksum, must not be held for reassembly
    chunk = bytearray(PCKT_A[:9])
    chunk[3] ^= 0xff
    capture = tmp_path / "synthetic-tcp-not-duml.pcap"
    write_pcap(capture, 1, [tcp_frame(bytes(chunk), 1000), tcp_frame(PCKT_B, 1000 + len(chunk))])
    assert tshark_cmds(tmp_path, capture) == [[], [0x04]]


@pytest.mark.comm
def test_dissector_tcp_reassembly_short_tail(tmp_path):
    # Segment ends three bytes into the header of the next packet, before
    # the header checksum
    chunks = [PCKT_B + PCKT_C[:3], PCKT_C[3:]]
    frames = [tcp_frame(chunks[0], 1000), tcp_frame(chunks[1], 1000 + len(chunks[0]))]
    capture = tmp_path / "synthetic-tcp-short-tail.pcap"
    write_pcap(capture, 1, frames)
    assert tshark_cmds(tmp_path, capture) == [[0x04], [0x05]]
