# -*- coding: utf-8 -*-
"""Decode Camera White Balance Env Set/Get (0x02/0x2c, 0x02/0x2d) with tshark.

Packets are synthetic. A reply starts with status, so the mode is at
a different offset than in a request.
"""

import shutil
import struct
import subprocess
from pathlib import Path

import pytest
from comm_dat2pcap import calc_pkt55_checksum, calc_pkt55_hdr_checksum


LUA = Path(__file__).resolve().parents[1] / "comm_dissector/wireshark/dji-dumlv1-proto.lua"


def packet(cmd, payload, *, response=False):
    length = 13 + len(payload)
    header = b"\x55" + struct.pack("<H", length | 0x0400)
    header += bytes((calc_pkt55_hdr_checksum(0x77, header, 3),))
    # App (type 2) and camera (type 1)
    addr = b"\x01\x02" if response else b"\x02\x01"
    body = (header + addr + b"\x34\x12"
            + bytes((0x80 if response else 0x40, 0x02, cmd)) + payload)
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

    capture = tmp_path / "synthetic-white-balance.pcap"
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
def test_white_balance_set(tmp_path):
    out = tshark_show(tmp_path, [
        packet(0x2c, struct.pack("<BHh", 0x05, 5600, -10)),
        packet(0x2c, b"\x00", response=True),
    ])
    assert "Mode: 0x05" in out
    assert "Color Temperature (K): 5600" in out
    assert "Tint: -10" in out
    assert "Status: 0x00" in out
    assert "Payload size different" not in out


@pytest.mark.comm
def test_white_balance_get_reply(tmp_path):
    out = tshark_show(tmp_path, [packet(0x2d, struct.pack("<BBHh", 0x00, 0x05, 5600, 12), response=True)])
    assert "Status: 0x00" in out
    assert "Mode: 0x05" in out
    assert "Color Temperature (K): 5600" in out
    assert "Tint: 12" in out
    assert "Payload size different" not in out


@pytest.mark.comm
def test_white_balance_get_reply_without_tint(tmp_path):
    out = tshark_show(tmp_path, [packet(0x2d, struct.pack("<BBH", 0x00, 0x01, 6500), response=True)])
    assert "Mode: 0x01" in out
    assert "Color Temperature (K): 6500" in out
    assert "Tint:" not in out
    assert "Payload size different" not in out
