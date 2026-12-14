# -*- coding: utf-8 -*-
"""Decode General Upgrade Child Device Register (0x00/0x81) and Query Device
Info (0x00/0xff) with tshark.

The 0x81 packets have layout of an exchange captured between an upgrade
module and DJI Assistant; the 0xff replies are synthetic.
"""

import shutil
import struct
import subprocess
from pathlib import Path

import pytest
from comm_dat2pcap import calc_pkt55_checksum, calc_pkt55_hdr_checksum


LUA = Path(__file__).resolve().parents[1] / "comm_dissector/wireshark/dji-dumlv1-proto.lua"


def packet(cmd, payload, *, sender, receiver, response=False):
    length = 13 + len(payload)
    header = b"\x55" + struct.pack("<H", length | 0x0400)
    header += bytes((calc_pkt55_hdr_checksum(0x77, header, 3),))
    body = (header + bytes((sender, receiver)) + b"\x34\x12"
            + bytes((0x80 if response else 0x00, 0x00, cmd)) + payload)
    return body + struct.pack("<H", calc_pkt55_checksum(body, len(body)))


def addr_record(dev_type, index):
    return bytes((index, dev_type)) + bytes(6)


# Upgrade module 13:2 registers with PC 10:1
ADDR_UPGRADE = (2 << 5) | 13
ADDR_PC = (1 << 5) | 10
PCKT_REGISTER_REQ = packet(0x81, b"hg330ds".ljust(32, b"\x00") + addr_record(13, 2) + addr_record(13, 2) + bytes(16),
                           sender=ADDR_UPGRADE, receiver=ADDR_PC)
PCKT_REGISTER_RPL = packet(0x81, b"\x00" + b"Pc".ljust(32, b"\x00") + addr_record(10, 1) + addr_record(13, 2) + bytes(15),
                           sender=ADDR_PC, receiver=ADDR_UPGRADE, response=True)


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

    capture = tmp_path / "synthetic-general-identity.pcap"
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
def test_general_upgrade_child_device_register(tmp_path):
    out = tshark_show(tmp_path, [PCKT_REGISTER_REQ, PCKT_REGISTER_RPL])
    assert "Cmd: Upgrade Child Device Register (0x81)" in out
    assert "Name: hg330ds" in out
    assert "Name: Pc" in out
    assert "Address 1: 02 0d 00 00 00 00 00 00" in out
    assert "Address 1: 01 0a 00 00 00 00 00 00" in out
    assert "Type: PC (10)" in out
    assert "Index: 2" in out
    assert "Status: 0x00" in out
    assert "Payload size different" not in out


@pytest.mark.comm
def test_general_upgrade_child_device_register_short(tmp_path):
    out = tshark_show(tmp_path, [packet(0x81, b"hg330ds\x00", sender=ADDR_UPGRADE, receiver=ADDR_PC)])
    assert "Upgrade Child Device Register: Payload size different than expected" in out


@pytest.mark.comm
def test_general_query_device_info_reply(tmp_path):
    info = b"NAVI wm000 20210101|120000"
    out = tshark_show(tmp_path, [
        packet(0xff, info, sender=0x03, receiver=ADDR_PC, response=True),
        packet(0xff, b"\x00" + info, sender=0x03, receiver=ADDR_PC, response=True),
        packet(0xff, b"\xe0", sender=0x03, receiver=ADDR_PC, response=True),
    ])
    assert out.count("Device Info: NAVI wm000 20210101|120000") == 2
    assert "Status: 0x00" in out
    assert "Status: 0xe0" in out
    assert "Payload size different" not in out
