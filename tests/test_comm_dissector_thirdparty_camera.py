# -*- coding: utf-8 -*-
"""Decode Third-party Camera (cmd set 0x1c) packets with tshark.

The Param Push packet was captured from a DJI RS 4 Pro (gimbal FW 4.7) with
no camera on the control port; the Set Action packets are synthetic.
"""

import shutil
import struct
import subprocess
from pathlib import Path

import pytest
from comm_dat2pcap import calc_pkt55_checksum, calc_pkt55_hdr_checksum


LUA = Path(__file__).resolve().parents[1] / "comm_dissector/wireshark/dji-dumlv1-proto.lua"

# RS 4 Pro gimbal (type 4, index 7) to App: no camera attached.
PCKT_PARAM_PUSH = bytes.fromhex(
    "553304c2e4020000001c01"
    "07"
    "0100" "01" "00"
    "0200" "01" "ff"
    "0300" "01" "00"
    "0210" "04" "ffffffff"
    "0310" "04" "ffffffff"
    "0410" "04" "ffffffff"
    "0120" "01" "ff"
    "c253")


def packet(cmd, payload, *, response=False, sender=0x02, receiver=0xe4):
    length = 13 + len(payload)
    header = b"\x55" + struct.pack("<H", length | 0x0400)
    header += bytes((calc_pkt55_hdr_checksum(0x77, header, 3),))
    body = (header + bytes((sender, receiver)) + b"\x34\x12"
            + bytes((0x80 if response else 0x40, 0x1c, cmd)) + payload)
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

    capture = tmp_path / "synthetic-thirdparty-camera.pcap"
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
def test_thirdparty_camera_param_push(tmp_path):
    out = tshark_show(tmp_path, [PCKT_PARAM_PUSH])
    assert "Cmd Set: Third-party Camera (28)" in out
    assert "Cmd: Param Push (0x01)" in out
    assert "Param Count: 7" in out
    assert "Line Type: None (0xff)" in out
    assert "Capture Status: Not recording (0)" in out
    for name in ("Camera Type (0x0001)", "Aperture (0x1002)", "Shutter (0x1003)",
                 "ISO (0x1004)", "Focus Rank (0x2001)"):
        assert "Param: " + name in out
    assert "Value: 0xffffffff" in out
    assert "Payload size different" not in out


@pytest.mark.comm
def test_thirdparty_camera_param_push_truncated(tmp_path):
    out = tshark_show(tmp_path, [packet(0x01, bytes.fromhex("01" "0300" "04" "00"),
                                        sender=0xe4, receiver=0x02)])
    assert "Parameter runs past the payload" in out


@pytest.mark.comm
def test_thirdparty_camera_set_action(tmp_path):
    out = tshark_show(tmp_path, [
        packet(0xa2, bytes.fromhex("0300")),
        packet(0xa2, bytes.fromhex("0400")),
        packet(0xa2, bytes.fromhex("00"), response=True, sender=0xe4, receiver=0x02),
    ])
    assert "Cmd: Set Action (0xA2)" in out
    assert "Action: Start Record (3)" in out
    assert "Action: Stop Record (4)" in out
    assert "Status: 0x00" in out
    assert "Payload size different" not in out
