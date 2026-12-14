# -*- coding: utf-8 -*-
"""Decode General FileTrans General Trans (0x00/0x2a) packets with tshark.

Packets are synthetic, with layout of a firmware package transfer from
DJI Assistant: Begin transfer with extra bytes after the file name, a longer
reply to it, and data parts sent as phase 4.
"""

import shutil
import struct
import subprocess
from pathlib import Path

import pytest
from comm_dat2pcap import calc_pkt55_checksum, calc_pkt55_hdr_checksum


LUA = Path(__file__).resolve().parents[1] / "comm_dissector/wireshark/dji-dumlv1-proto.lua"


def packet(payload, *, response=False):
    length = 13 + len(payload)
    header = b"\x55" + struct.pack("<H", length | 0x0400)
    header += bytes((calc_pkt55_hdr_checksum(0x77, header, 3),))
    # PC (type 10, index 1) and upgrade target (type 13, index 2)
    addr = b"\x2d\x4a" if response else b"\x4a\x2d"
    body = (header + addr + b"\x34\x12"
            + bytes((0x80 if response else 0x40, 0x00, 0x2a)) + payload)
    return body + struct.pack("<H", calc_pkt55_checksum(body, len(body)))


def write_pcap(path, packets):
    with path.open("wb") as out:
        out.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 150))
        for i, data in enumerate(packets):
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


def tshark_show(tmp_path, frames):
    if shutil.which("tshark") is None:
        pytest.skip("tshark is required")

    capture = tmp_path / "synthetic-filetrans.pcap"
    write_pcap(capture, frames)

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
    command += ["-o", 'uat:user_dlts:"User 3 (DLT=150)","dji_dumlv1","","","",""', "-V"]
    result = subprocess.run(command, capture_output=True, text=True, check=True)
    assert "Lua: Error" not in result.stderr
    assert "Lua Error" not in result.stdout
    return result.stdout


@pytest.mark.comm
def test_filetrans_begin_with_extra_bytes(tmp_path):
    fname = b"test.cfg.sig\x00"
    out = tshark_show(tmp_path, [
        packet(b"\x01" + struct.pack("<I", 5696) + bytes((len(fname),)) + fname + b"\x00\x01\x01"),
        packet(bytes.fromhex("00" "d403" "8813" "0101"), response=True),
    ])
    assert "Transfer Phase: Begin transfer (1)" in out
    assert "File Name: test.cfg.sig" in out
    assert "Unknown2: 00 01 01" in out
    assert "RespUnknown0: d4 03 88 13 01 01" in out
    assert "Payload size different" not in out
    assert "Offset does not match" not in out


@pytest.mark.comm
def test_filetrans_data_part_alternate(tmp_path):
    out = tshark_show(tmp_path, [
        packet(b"\x04" + struct.pack("<I", 7) + bytes(range(16))),
        packet(b"\x00" + struct.pack("<I", 7), response=True),
    ])
    assert "Transfer Phase: Data part (alternate) (4)" in out
    assert "Part No: 7" in out
    assert "Data: 00 01 02 03" in out
    assert "Payload size different" not in out


@pytest.mark.comm
def test_filetrans_begin_reply_legacy(tmp_path):
    # Reply length known before: status and 5 more bytes
    out = tshark_show(tmp_path, [packet(bytes.fromhex("00" "0102030405"), response=True)])
    assert "RespUnknown0: 01 02 03 04 05" in out
    assert "Payload size different" not in out
    assert "Offset does not match" not in out
