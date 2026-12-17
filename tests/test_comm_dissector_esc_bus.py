# -*- coding: utf-8 -*-
"""Decode an Inspire 2 ESC bus throttle request (DUML v0 0xA0) with tshark.

The Inspire 2 FC polls four ESCs, so its request carries four throttle
words. The frames are synthetic.
"""

import shutil
import struct
import subprocess
from pathlib import Path

import pytest
from comm_dat2pcap import calc_pkt55_checksum, calc_pkt55_hdr_checksum


LUA = Path(__file__).resolve().parents[1] / "comm_dissector/wireshark/dji-dumlv1-proto.lua"


def packet_v0(cmd, direction, payload):
    header = b"\x55" + struct.pack("<H", 8 + len(payload))
    header += bytes((calc_pkt55_hdr_checksum(0x77, header, 3),))
    body = header + bytes((cmd, direction)) + payload
    return body + struct.pack("<H", calc_pkt55_checksum(body, len(body)))


# FC polls ESC 1; all four motors stopped
THROTTLE_WORDS = struct.pack("<4H", 940, 940, 940, 940)
PCKT_THROTTLE_REQ = packet_v0(0xa0, 0x00, bytes((0x00, 0x01)) + THROTTLE_WORDS)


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

    capture = tmp_path / "synthetic-esc-bus.pcap"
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
def test_esc_throttle_request_four_motors(tmp_path):
    out = tshark_show(tmp_path, [PCKT_THROTTLE_REQ])
    assert "Cmd: ESC Throttle and Telemetry (0xA0)" in out
    assert "Direction: Request (0x00)" in out
    assert "Mode: Normal (0x0)" in out
    assert "Poll Index: 1" in out
    assert [f"Motor {i}: 940 us" in out for i in range(1, 5)] == [True] * 4
    assert "Motor 5" not in out
    assert "Payload size different" not in out
    assert "Payload dissection failed" not in out


@pytest.mark.comm
def test_esc_throttle_request_odd_length(tmp_path):
    out = tshark_show(tmp_path, [packet_v0(0xa0, 0x00, bytes((0x00, 0x01)) + THROTTLE_WORDS + b"\x00")])
    assert "Motor 4: 940 us" in out
    assert "ESC Throttle and Telemetry: Payload size different than expected" in out
