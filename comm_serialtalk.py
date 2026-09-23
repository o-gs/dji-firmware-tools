#!/usr/bin/env python3
# -*- coding: utf-8 -*-

""" Utility to talk to DJI product via DUPC packets on serial interface.

 This script takes header fields and payload, and builds a proper DUPC
 packet from them. Then it sends it via given serial port and waits for an answer.
"""

# Copyright (C) 2018 Mefistotelis <mefistotelis@gmail.com>
# Copyright (C) 2018 Original Gangsters <https://dji-rev.slack.com/>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

__version__ = "0.6.0"
__author__ = "Mefistotelis @ Original Gangsters"
__license__ = "GPL"

import argparse
import io
import os
import sys
import time
from collections import deque
from ctypes import sizeof, c_void_p

sys.path.insert(0, './')
from comm_dat2pcap import (
  do_packetise_byte, store_packet, drop_packet,
  is_packet_ready, is_packet_damaged, is_packet_at_finish,
  Formatter, PktInfo, PktState,
  eprint,
)
from comm_mkdupc import (
  parse_module_ident, parse_module_type, parse_ack_type,
  parse_encrypt_type, parse_packet_type, parse_cmd_set,
  encode_command_packet_en, get_known_payload,
  DJICmdV1Header, PACKET_TYPE, COMM_DEV_TYPE,
)

class ListFormatter():
    def __init__(self):
        self.pktlist = []

    def write_header(self):
        pass

    def write_packet(self, data, dtime=None):
        self.pktlist.append(data)

class SerialMock(io.RawIOBase):
    def __init__( self, port='COM1', baudrate = 19200, timeout=1,
                  bytesize = 8, parity = 'N', stopbits = 1, xonxoff=0,
                  rtscts = 0):
        self.name     = port
        self.port     = port
        self.timeout  = timeout
        self.parity   = parity
        self.baudrate = baudrate
        self.bytesize = bytesize
        self.stopbits = stopbits
        self.xonxoff  = xonxoff
        self.rtscts   = rtscts
        self.is_open  = True
        self._rxData = []
        self._txData = []
        self._wait_time = time.time()

    def write( self, btarr ):
        self._txData.append(btarr)

    def read( self, n=1 ):
        if time.time() < self._wait_time: return b""
        self._wait_time = time.time() + 0.05
        if len(self._rxData) < 1: return b""
        btarr = self._rxData[0][0:n]
        if len(btarr) >= len(self._rxData[0]):
            del self._rxData[0]
        else:
            self._rxData[0] = self._rxData[0][n:]
        return btarr

    def mock_data_for_read( self, btarr ):
        self._rxData.append(btarr)

    def reset_input_buffer(self):
        pass

    @property
    def in_waiting(self):
        if time.time() < self._wait_time: return 0
        if len(self._rxData) < 1: return 0
        return len(self._rxData[0])


class SerialBulkWrap():
    def __init__( self, dev, ep_in, ep_out, timeout=100):
        self.name = 'BULK'
        self.dev = dev
        self.ep_in = ep_in
        self.ep_out = ep_out
        self.timeout = timeout
        self.port = None
        self.baudrate = None
        self.port_open = False

    def write( self, btarr ):
        self.ep_out.write(btarr)

    def read( self, n=1):
        import usb.core
        try:
            return self.ep_in.read(self.ep_in.wMaxPacketSize, self.timeout)
        except usb.core.USBTimeoutError:
            # An idle read is not a disconnected device. Let the receive and
            # calibration deadlines decide when to stop waiting.
            return b''

    def close(self):
        import usb.util
        usb.util.dispose_resources(self.dev)

    def reset_input_buffer(self):
        pass

    @property
    def in_waiting(self):
        return 1


def find_correct_device(dev):
    # Ugly way of finding the correct bulk device.
    # I truly wish this would be simpler.
    import usb.core
    import usb.util

    def has_bulk_pair(intf):
        has_in = False
        has_out = False
        for ep in intf:
            if usb.util.endpoint_type(ep.bmAttributes) != usb.util.ENDPOINT_TYPE_BULK:
                continue
            direction = usb.util.endpoint_direction(ep.bEndpointAddress)
            if direction == usb.util.ENDPOINT_IN:
                has_in = True
            elif direction == usb.util.ENDPOINT_OUT:
                has_out = True
        return has_in and has_out

    for d in dev:
        for cfg in d:
            # Older DJI layouts expose a configuration string that names each
            # composite function. Some modern devices can be enumerated through
            # libusb-1.0 but do not expose string descriptors through the active
            # Windows driver stack, so descriptor-based discovery is optional.
            interface_description = None
            try:
                if cfg.iConfiguration:
                    interface_description = usb.util.get_string(
                      d, cfg.iConfiguration)
            except (usb.core.USBError, ValueError):
                interface_description = None

            if interface_description and "," in interface_description:
                # UAVs
                # They may have multiple "bulk" interfaces (all with the same
                # bInterfaceSubClass), so we need to look for the "ACM" one
                # (which is the DUML BULK interface).
                interface_descriptions = interface_description.split(",")
                try:
                    interface_for_acm = interface_descriptions.index("acm") + 1
                except ValueError:
                    print("no ACM (bulk) interface here.")
                    continue
                print("using bInterfaceNumber %d" % interface_for_acm)
                for intf in cfg:
                    if intf.bInterfaceNumber == interface_for_acm:
                        assert intf.bInterfaceSubClass == 0x43, (
                          "we expect the ACM interface to be of the right "
                          "bInterfaceSubclass")
                        return intf

            elif interface_description and "_" in interface_description:
                # RM330: "mtp_bulk_adb"
                #   Interface 0: mtp
                #   Interface 1: bulk
                #   Interface 2: adb
                #
                # RM510 uses the same description but a different ordering, so
                # this family is selected by subclass instead of position.
                interface_descriptions = interface_description.split("_")
                if "bulk" in interface_descriptions:
                    for intf in cfg:
                        if intf.bInterfaceSubClass == 0x43 and has_bulk_pair(intf):
                            return intf
                else:
                    print("no BULK interface here.")
                    continue

            elif d.idVendor == 0x2ca3 and d.idProduct == 0x0020:
                # Air 3 (observed VID:PID 2ca3:0020): libusb-1.0 can enumerate
                # the composite interfaces even when Windows does not expose
                # configuration strings. DUML traffic is carried by interface 4,
                # which has the expected DJI subclass and a bulk IN/OUT pair.
                for intf in cfg:
                    if (intf.bInterfaceNumber == 4
                            and intf.bInterfaceSubClass == 0x43
                            and has_bulk_pair(intf)):
                        print("using bInterfaceNumber 4 (Air 3 DUML bulk)")
                        return intf

            elif interface_description:
                print("can't parse", interface_description)

    return None


LIBUSB_WIN32_DOWNLOAD_URL = (
  "https://sourceforge.net/projects/libusb-win32/files/"
  "libusb-win32-releases/1.4.0.2/"
)


def find_usb_devices(libusb_path=None):
    """Preserve system backend selection, with an optional local Windows DLL."""
    import usb.core
    import usb.backend.libusb0 as myusb

    attempted_path = None
    if libusb_path:
        attempted_path = os.path.abspath(libusb_path)
        mybackend = myusb.get_backend(
          find_library=lambda _: attempted_path)
        if mybackend is not None:
            return usb.core.find(idVendor=0x2ca3, find_all=True, backend=mybackend)
    else:
        # Upstream prefers libusb0, but backend=None lets PyUSB select another
        # available backend. Do not turn a missing libusb0 into a fatal error.
        mybackend = myusb.get_backend()
        try:
            return usb.core.find(idVendor=0x2ca3, find_all=True, backend=mybackend)
        except usb.core.NoBackendError:
            pass

        if sys.platform == 'win32':
            attempted_path = os.path.join(
              os.path.dirname(os.path.abspath(__file__)), 'libusb0.dll')
            if os.path.isfile(attempted_path):
                mybackend = myusb.get_backend(
                  find_library=lambda _: attempted_path)
                if mybackend is not None:
                    return usb.core.find(
                      idVendor=0x2ca3, find_all=True, backend=mybackend)

    message = "No backend available for USB bulk mode."
    if attempted_path:
        message += "\nCould not load '{}'; Python is {}-bit.".format(
          attempted_path, sizeof(c_void_p) * 8)
    if sys.platform == 'win32':
        message += (
          "\nInstall a compatible USB backend, or place libusb0.dll matching "
          "Python's architecture beside comm_serialtalk.py (project root). "
          "Use --libusb-path to select a libusb-0.1 library explicitly."
          "\nTested Windows binaries: {}".format(LIBUSB_WIN32_DOWNLOAD_URL))
    else:
        message += (
          "\nInstall a PyUSB-compatible native libusb library using your "
          "system package manager, or select a libusb-0.1 library with "
          "--libusb-path.")
    raise usb.core.NoBackendError(message)


def open_usb(po):
    import usb.core
    import usb.util
    devices = find_usb_devices(getattr(po, 'libusb_path', None))
    intf = find_correct_device(devices)

    assert intf is not None, "Could not find any DJI BULK device"

    ep_out = usb.util.find_descriptor(
        intf,
        # match the first OUT endpoint
        custom_match = \
        lambda e: \
            usb.util.endpoint_direction(e.bEndpointAddress) == \
            usb.util.ENDPOINT_OUT)

    ep_in = usb.util.find_descriptor(
        intf,
        # match the first OUT endpoint
        custom_match = \
        lambda e: \
            usb.util.endpoint_direction(e.bEndpointAddress) == \
            usb.util.ENDPOINT_IN)

    if intf.device and ep_in and ep_out:
        return SerialBulkWrap(intf.device, ep_in, ep_out, po.timeout)
    else:
        assert False, "Could not find endpoints for bulk interface"


def do_read_packets(ser, state, info):
    out = ListFormatter()
    num_bytes = ser.in_waiting
    while (num_bytes > 0):
        # The read() function in Python is ridiculously slow; instead of using it
        # many times to read one byte, let's call it once for considerable buffer
        btarr = ser.read(min(num_bytes,4096))
        for bt in btarr:
            state, info = do_packetise_byte(bt, state, info)
            if (is_packet_ready(state)):
                state = store_packet(out, state)
            elif (is_packet_damaged(state)):
                state = drop_packet(state)
        if (is_packet_at_finish(state)):
            break
        num_bytes = ser.in_waiting
        if ser.name == 'BULK':
            num_bytes = 0
    return state, out.pktlist, info


def packet_header_is_reply_for_request(rplhdr, reqhdr, responsebit_check=False,
                                       seqnum_check=True, extra_cmd_ids=()):
    if (rplhdr.version != 1):
        return False
    if (rplhdr.cmd_set != reqhdr.cmd_set):
        return False
    if (rplhdr.cmd_id != reqhdr.cmd_id) and (rplhdr.cmd_id not in extra_cmd_ids):
        return False
    if (rplhdr.sender_info != reqhdr.receiver_info):
        return False
    if (rplhdr.receiver_info != reqhdr.sender_info):
        return False
    if (rplhdr.seq_num != reqhdr.seq_num) and seqnum_check:
        return False
    # Many responses don't have the RESPONSE bit set
    if (rplhdr.packet_type != PACKET_TYPE.RESPONSE) and responsebit_check:
        return False
    # Ack types should be different - respone should have NO_ACK; but in practice this varies
    #if (rplhdr.ack_type != reqhdr.ack_type):
    #    return False
    return True


def find_reply_for_request(po, pktlist, pktreq, seqnum_check=True, extra_cmd_ids=()):
    if len(pktlist) == 0:
        return None
    reqhdr = DJICmdV1Header.from_buffer_copy(pktreq)
    for pktrpl in pktlist:
        rplhdr = DJICmdV1Header.from_buffer_copy(pktrpl)
        if packet_header_is_reply_for_request(rplhdr, reqhdr,
          seqnum_check=seqnum_check, extra_cmd_ids=extra_cmd_ids):
            return pktrpl
        if (po.verbose > 2):
            print("Received unrelated packet:")
            print(' '.join('{:02x}'.format(x) for x in pktrpl))
    return None


def do_send_request(po, ser, pktprop):
    pktreq = encode_command_packet_en(pktprop.sender_type, pktprop.sender_index,
      pktprop.receiver_type, pktprop.receiver_index, pktprop.seq_num,
      pktprop.pack_type, pktprop.ack_type, pktprop.encrypt_type, pktprop.cmd_set,
      pktprop.cmd_id, pktprop.payload)
    if (po.verbose > 1):
        print("Prepared binary packet:")
        print(' '.join('{:02x}'.format(x) for x in pktreq))

    if (po.verbose > 0):
        print("Sending packet...")

    # Start a new transaction before writing: flushing after the write can
    # discard an immediate ACK. Subsequent progress receives must not flush.
    ser.reset_input_buffer()
    ser._dupc_receiver = ReplyReceiver(po, ser)
    ser.write(pktreq)

    return pktreq


class ReplyReceiver:
    """Parser state and unread packets for one connection's current request."""

    def __init__(self, po, ser):
        self.info = PktInfo()
        self.state = PktState()
        self.state.packet = bytearray()
        self.state.verbose = po.verbose
        self.state.pname = ser.port
        self.pending = deque()


def do_receive_reply(po, ser, pktreq, seqnum_check=True, extra_cmd_ids=()):
    """ Receive reply after sending packet pktreq to interface ser.
    """
    if (po.verbose > 1):
        print("Waiting for reply...")

    receiver = getattr(ser, '_dupc_receiver', None)
    if receiver is None:
        receiver = ReplyReceiver(po, ser)
        ser._dupc_receiver = receiver
    pktrpl = None
    timeout_time = time.monotonic() + po.timeout / 1000

    while True:
        # Consume complete packets before reading again. Preserve everything
        # after the matched packet, including any partially parsed next frame.
        while receiver.pending:
            packet = receiver.pending.popleft()
            pktrpl = find_reply_for_request(po, [packet], pktreq,
              seqnum_check=seqnum_check, extra_cmd_ids=extra_cmd_ids)
            if pktrpl is not None:
                break
        if pktrpl is not None:
            break
        if time.monotonic() >= timeout_time:
            if (po.verbose > 0):
                print("Timeout while waiting for reply.")
            break
        receiver.state, pktlist, receiver.info = do_read_packets(
          ser, receiver.state, receiver.info)
        receiver.pending.extend(pktlist)

    if (po.verbose > 0):
        info = receiver.info
        print("Retrieved {:d} packets ({:d}b), dropped {:d} fragments ({:d}b) since request".format(
          info.count_ok, info.bytes_ok, info.count_bad, info.bytes_bad))

    return pktrpl


def do_send_request_receive_reply(po):
    if not po.bulk:
        # Open serial port
        import serial
        ser = serial.Serial(po.port, baudrate=po.baudrate, timeout=0)
    else:
        ser = open_usb(po)
    if (po.verbose > 0):
        print("Opened {} at {}".format(ser.port, ser.baudrate))

    pktreq = do_send_request(po, ser, po)

    pktrpl = do_receive_reply(po, ser, pktreq, seqnum_check=(not po.loose_response))

    if (po.verbose > 0):
        if pktrpl is not None:
            print("Received response packet:")
        else:
            print("No response received.")
    if pktrpl is not None:
        print(' '.join('{:02x}'.format(x) for x in pktrpl))

        if (po.verbose > 0):
            rplhdr = DJICmdV1Header.from_buffer_copy(pktrpl)
            rplpayload = get_known_payload(rplhdr, pktrpl[sizeof(DJICmdV1Header):-2])
            if (rplpayload is not None):
                print("Parsed response  - {:s}:".format(type(rplpayload).__name__))
                print(rplpayload)

    ser.close()


def main():
    """ Main executable function.

      Its task is to parse command line options and call a function which performs serial communication.
    """
    parser = argparse.ArgumentParser(description=__doc__.split('.')[0])

    subparser = parser.add_mutually_exclusive_group(required=True)

    subparser.add_argument('--port', type=str,
            help="the serial port to write to and read from")

    subparser.add_argument('--bulk', action='store_true',
            help="use usb bulk instead of serial connection")

    parser.add_argument('--libusb-path', type=str,
            help="path to a libusb-0.1 compatible library for USB bulk mode")

    parser.add_argument('-b', '--baudrate', default=9600, type=int,
            help="the baudrate to use for the serial port (default is %(default)s)")

    parser.add_argument('-n', '--seq_num', default=0, type=int,
            help="sequence number of the packet (default is %(default)s)")

    parser.add_argument('-u', '--pack_type', default="Request", type=parse_packet_type,
            help="packet Type, either name or number (default is %(default)s)")

    parser.add_argument('-a', '--ack_type', default="No_ACK_Needed", type=parse_ack_type,
            help="acknowledgement type, either name or number (default is %(default)s)")

    parser.add_argument('-e', '--encrypt_type', default="NO_ENC", type=parse_encrypt_type,
            help="encryption type, either name or number (default is %(default)s)")

    parser.add_argument('-s', '--cmd_set', default="GENERAL", type=parse_cmd_set,
            help="command Set, either name or number (default is %(default)s)")

    parser.add_argument('-i', '--cmd_id', default=0, type=int,
            help="command ID (default is %(default)s)")

    parser.add_argument('-w', '--timeout', default=2000, type=int,
            help="how long to wait for answer, in miliseconds (default is %(default)s)")

    parser.add_argument('--loose-response', action="store_true",
            help="use loosen criteria when searching for response to the packet")

    parser.add_argument('-v', '--verbose', action='count', default=0,
            help="increases verbosity level; max level is set by -vvv")

    parser.add_argument('--version', action='version', version="%(prog)s {version} by {author}"
              .format(version=__version__, author=__author__),
            help="display version information and exit")

    subparser = parser.add_mutually_exclusive_group()

    subparser.add_argument('-t', '--sender', type=parse_module_ident,
            help="sender Type and Index, in TTII form")

    subparser.add_argument('-tt', '--sender_type', default="PC", type=parse_module_type,
            help="sender(transmitter) Type, either name or number (default is %(default)s)")

    parser.add_argument('-ti', '--sender_index', default=0, type=int,
            help="sender(transmitter) Index (default is %(default)s)")

    subparser = parser.add_mutually_exclusive_group()

    subparser.add_argument('-r', '--receiver', type=parse_module_ident,
            help="receiver Type and Index, in TTII form (ie. 0300)")

    subparser.add_argument('-rt', '--receiver_type', default="ANY", type=parse_module_type,
            help="receiver Type, either name or number (default is %(default)s)")

    parser.add_argument('-ri', '--receiver_index', default=0, type=int,
            help="receiver index (default is %(default)s)")

    subparser = parser.add_mutually_exclusive_group()

    subparser.add_argument('-x', '--payload_hex', type=str,
            help="provide payload as hex string")

    subparser.add_argument('-p', '--payload_bin', default="", type=str,
            help="provide binary payload directly (default payload is empty)")

    po = parser.parse_args()

    if (po.payload_hex is not None):
        po.payload = bytes.fromhex(po.payload_hex)
    else:
        po.payload = bytes(po.payload_bin, 'utf-8')

    if (po.sender is not None):
        po.sender_type = COMM_DEV_TYPE(int(po.sender.group(1), 10))
        po.sender_index = int(po.sender.group(2), 10)

    if (po.receiver is not None):
        po.receiver_type = COMM_DEV_TYPE(int(po.receiver.group(1), 10))
        po.receiver_index = int(po.receiver.group(2), 10)

    do_send_request_receive_reply(po)


if __name__ == '__main__':
    try:
        main()
    except Exception as ex:
        eprint("Error: "+str(ex))
        if 0: raise
        sys.exit(10)
