# -*- coding: utf-8 -*-
"""Dissect packets which the payload dissectors cannot handle, with tshark.

Neither an unknown command set nor a truncated payload should end in a Lua
error; the rest of the packet, including CRC, has to stay dissected.
"""

import shutil
import struct
import subprocess
from pathlib import Path

import pytest
from comm_dat2pcap import calc_pkt55_checksum, calc_pkt55_hdr_checksum


LUA = Path(__file__).resolve().parents[1] / "comm_dissector/wireshark/dji-dumlv1-proto.lua"


def packet(cmdset, cmd, payload, *, response=False):
    length = 13 + len(payload)
    header = b"\x55" + struct.pack("<H", length | 0x0400)
    header += bytes((calc_pkt55_hdr_checksum(0x77, header, 3),))
    body = (header + b"\x03\x0a\x34\x12"
            + bytes((0x80 if response else 0x00, cmdset, cmd)) + payload)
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

    capture = tmp_path / "synthetic-malformed.pcap"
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
    return result.stdout


@pytest.mark.comm
def test_dissector_unknown_cmdset(tmp_path):
    # Command set 0x33 has no table of command names
    pkt = packet(0x33, 0x01, b"\x00")
    out = tshark_show(tmp_path, [pkt])
    assert "Lua Error" not in out
    assert "Cmd: Unknown (0x01)" in out
    assert "CRC: 0x{:04x}".format(struct.unpack("<H", pkt[-2:])[0]) in out


@pytest.mark.comm
def test_dissector_truncated_payload(tmp_path):
    # FlyC OSD General with one byte of payload, instead of the expected 50+
    pkt = packet(0x03, 0x43, b"\x00")
    out = tshark_show(tmp_path, [pkt])
    assert "Lua Error" not in out
    assert "Payload dissection failed" in out
    assert "CRC: 0x{:04x}".format(struct.unpack("<H", pkt[-2:])[0]) in out
