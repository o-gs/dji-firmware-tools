#!/usr/bin/env python3
# -*- coding: utf-8 -*-

""" DJI Firmware IMaH Un-signer and Decryptor tool.

Allows to decrypt and un-sign module from `.sig` file which starts with
`IM*H`. Use this tool after untarring single modules from a firmware package,
to decrypt its content.

"""

# Copyright (C) 2017  Freek van Tienen <freek.v.tienen@gmail.com>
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

__version__ = "0.3.2"
__author__ = "Freek van Tienen, Jan Dumon, Mefistotelis @ Original Gangsters"
__license__ = "GPL"

import sys
import re
import os
import argparse
import configparser
import itertools
from Crypto.Cipher import AES
from Crypto.Util import Counter
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import PKCS1_v1_5
from Crypto.Signature import pss
from ctypes import c_char, c_int, c_ubyte, c_uint, c_ulonglong
from ctypes import memmove, sizeof, addressof, Array, LittleEndianStructure
from collections import OrderedDict
from time import gmtime, strftime, strptime
from copy import copy

# All found keys
keys = {
    # Encryption keys
    "RREK-2017-01":  bytes([ # RR Encryption Key v1; published 2017-06-27 by Freek van Tienen
        # This key is used for protecting storage of development keys, it typically encrypts a container
        # with plaintext RIEK key inside.
        # used for: WM330 FW V00.01.0000-V01.02.0499, WM220 FW V00.01.0000-V01.03.0600
        0x37, 0xD6, 0xD9, 0x13, 0xE5, 0xD0, 0x80, 0x17, 0xE5, 0x12, 0x15, 0x45, 0x0C, 0x1E, 0x16, 0xE7
    ]),
    "RIEK-2017-01":  bytes([ # R&D Image Encryption Key v1; published 2017-06-27 by Freek van Tienen
        # This key is used on many platforms, for pre-production development and engineering images;
        # it is used as pre-production version of IAEK key
        # used for: WM330 FW V00.01.0000-V01.02.0499, WM220 FW V00.01.0000-V01.03.0600
        0xF1, 0x69, 0xC0, 0xF3, 0x8B, 0x2D, 0x9A, 0xDC, 0x65, 0xEE, 0x0C, 0x57, 0x83, 0x32, 0x94, 0xE9
    ]),
    "IAEK":  bytes([ # Inner Image encryption key; published 2022-11-29 by M4xw & adinbied
        # This key is used on WM330/WM220's inner image encryption (normal.img of m0801 f.e.)
        # and is referenced on some other platforms
        0x89, 0x9D, 0x1B, 0x90, 0xB1, 0xAE, 0x9D, 0x92, 0xB6, 0x0D, 0xC1, 0xE1, 0x1A, 0xD4, 0x79, 0xA0
    ]),
    "RUEK":  bytes([ # RU Encryption Key v1; published 2017-06-27 by Freek van Tienen
        0x9C, 0xDA, 0xF6, 0x27, 0x4E, 0xCB, 0x78, 0xF3, 0xED, 0xDC, 0xE5, 0x26, 0xBC, 0xEC, 0x66, 0xF8
    ]),
    "DRAK":  bytes([ # DR Auth Key v1; published 2017-06-27 by Freek van Tienen
        0x6f, 0x70, 0x7f, 0x29, 0x62, 0x35, 0x1d, 0x75, 0xbc, 0x08, 0x9a, 0xc3, 0x4d, 0xa1, 0x19, 0xfa
    ]),
    "SAAK":  bytes([ # SDR_Auth Auth Key v1; published 2017-06-27 by Freek van Tienen
        0x6f, 0x40, 0x2f, 0xb8, 0x62, 0x52, 0x05, 0xce, 0x9b, 0xdd, 0x58, 0x02, 0x17, 0xd2, 0x18, 0xd8
    ]),
    # There are multiple PUEK keys, as DJI tried changing them as soon as they are published,
    # without fixing vulnerabilities which allowed to read them
    "PUEK-2017-09":  bytes([ # Programming Update Enc Key whitebox AES v2; first discovered 2018-02-12 by Jan Dumon
        # discovered and published 2025-11-04 by joint efforts DF&C Lab. at Kookmin University (South Korea) and the Cyber Security Team at Korea Atomic Energy Research Institute (KAERI)
        # first use on 2017-09-20; used for:
        # WM100 FW V01.00.0700-V01.00.1000, WM620 FW V01.02.0100-V01.02.0500
        0x52, 0x52, 0x36, 0x47, 0x0b, 0x80, 0x5a, 0x16, 0x19, 0x9e, 0x66, 0x35, 0x70, 0x4a, 0x89, 0x63
    ]),
    "PUEK-2017-07":  bytes([ # Programming Update Enc Key whitebox AES v1; published 2017-10-25 by Freek van Tienen
        # first use on 2017-07-28; used for: WM335 FW V01.00.1000-V01.00.5200,
        # WM220 FW V01.04.0000-V01.04.0500, PM420 FW V01.01.0450-V01.01.0590,
        0x63, 0xc4, 0x8e, 0x83, 0x26, 0x7e, 0xee, 0xc0, 0x3f, 0x33, 0x30, 0xad, 0xb2, 0x38, 0xdd, 0x6b
    ]),
    "PUEK-2017-01": bytes([ # Programming Update Enc Key Old Non-whitebox v1; published 2017-06-27 by Freek van Tienen
        # used for: WM330 FW V00.01.0000-V01.02.0499, WM220 FW V00.01.0000-V01.03.0600
        0x70, 0xe0, 0x03, 0x08, 0xe0, 0x4b, 0x0a, 0xe2, 0xce, 0x8e, 0x07, 0xd4, 0xd6, 0x21, 0x4b, 0xb6
    ]),
    "TRIE-2021-06":  bytes([ # TR Image Encryption key; published 2021-08-26 by OGs
        # first use on 2021-06-15; used for: WM1605 FW
        0xcb, 0x14, 0x0c, 0x12, 0x71, 0x03, 0x88, 0x34, 0xec, 0x0c, 0x0c, 0x3c, 0x2b, 0x69, 0x9d, 0xc2
    ]),
    "TRIE-2019-11":  bytes([ # TR Image Encryption key; published 2021-03-26 by Felix Domke
        # first use on 2019-11-07; used for: WM160 FW, WM161 FW
        0xf1, 0xe6, 0x30, 0x6d, 0x6c, 0x84, 0xf0, 0x9e, 0xd5, 0x59, 0x0f, 0x94, 0x73, 0xb1, 0x55, 0x26
    ]),
    "TKIE-2021-06":  bytes([ # Trusted Kernel Image Encryption key; published 2021-08-26 by OGs
        # This key is used for images within m0100 module which store kernel and device tree
        # first use on 2021-06-15; used for: WM1605 FW V01.00.0000-V01.01.0000,
        0xf8, 0xb4, 0x3c, 0x6b, 0x0d, 0xcd, 0x3f, 0x5e, 0x90, 0xfc, 0x08, 0xd4, 0xdd, 0xea, 0xf3, 0x58
    ]),
    "TKIE-2019-11":  bytes([ # Trusted Kernel Image Encryption key; published 2021-03-26 by Felix Domke
        # This key is used for images within m0100 module which store kernel and device tree
        # first use on 2019-11-07; used for:
        # WM160 FW V01.00.0200-V01.00.0500, WM161 FW V01.00.0000-V01.02.0300
        0xb6, 0x28, 0x6a, 0x05, 0xfc, 0x3a, 0x02, 0xf0, 0x36, 0x51, 0x11, 0xf0, 0x20, 0x45, 0x03, 0xa3
    ]),
    "TBIE-2021-08":  bytes([ # Trusted Boot Image Encryption key; published 2022-04-01 by Felix Domke
        # first use on 2021-08-28; used for: WM260 FW V00.20.0101-V90.04.1050,
        0xff, 0xb7, 0xac, 0x5a, 0x03, 0x5b, 0x0e, 0xf2, 0xf4, 0x1d, 0xcd, 0xb1, 0xfc, 0x66, 0xfb, 0x6b
    ]),
    "TBIE-2021-06":  bytes([ # Trusted Boot Image Encryption key; published 2021-06-25 by OGs
        # first use on 2021-06-15; used for: WM1605 FW V01.00.0000-V01.01.0000,
        0x06, 0xdc, 0x7b, 0x70, 0x7f, 0xc1, 0xdb, 0x86, 0x49, 0x8c, 0xaa, 0xda, 0xde, 0xdf, 0x56, 0xa1
    ]),
    "TBIE-2020-04":  bytes([ # Trusted Boot Image Encryption key; published 2021-06-25 by OGs
        # first use on 2020-04-23; used for:
        # RCS231 FW V01.00.0108-V02.00.1200,
        # RC-N1-WM161B FW V04.11.0016,
        # RCJS170 FW V01.01.0000,
        # RCSS170 FW V01.01.0000,
        0x48, 0xd6, 0xe8, 0xff, 0x1b, 0x7f, 0x20, 0x6e, 0x2d, 0xa7, 0x99, 0xc2, 0x7e, 0x5a, 0xd7, 0x0d
    ]),
    "TBIE-2020-02":  bytes([ # Trusted Kernel Image Encryption key; published 2021-11-19 by OGs
        # first use on 2021-06-15; used for:
        # WM230 FW (versions untested), WM232 (untested), PM430 (untested)
        0x7b, 0xca, 0x59, 0x6f, 0x22, 0x73, 0xc5, 0x19, 0x5e, 0x41, 0x42, 0xaa, 0x3d, 0x20, 0x1e, 0x25
    ]),
    "TBIE-2019-11":  bytes([ # Trusted Boot Image Encryption key; published 2021-03-26 by Felix Domke
        # first use on 2019-11-07; used for:
        # WM160 FW V01.00.0200-V01.00.0500, WM161 FW V01.00.0000-V01.02.0300
        0x54, 0xb8, 0xb9, 0xd7, 0x4c, 0x2b, 0x41, 0x46, 0x9c, 0x4d, 0xac, 0x3d, 0x16, 0xcc, 0x6f, 0x47
    ]),
    "TBIE-2018-07":  bytes([ # Trusted Boot Image Encryption key; published 2021-06-23 by fpv.wtf team
        # first use on 2018-07-13; used for:
        # WM240 FW V00.06.0000-V01.00.0670,
        # WM245 FW V01.01.0000-V01.01.0800,
        # WM246 FW V01.00.0000-V01.01.0800,
        # GL150 FW V01.00.0600, LT150 FW V01.00.0600,
        0xff, 0x94, 0x76, 0xf7, 0x8a, 0x89, 0xb9, 0x44, 0x9b, 0x6a, 0x90, 0x55, 0x64, 0x13, 0xb9, 0xc3
    ]),
    "UFIE-2021-08":  bytes([ # Update Firmware Image Encryption key; published 2022-04-01 by Felix Domke
        # first use on 2021-08-28; used for: WM260 FW V00.20.0101-V90.04.1050, WM2605,
        # WM265e FW V00.01.0101 (only),
        0x56, 0xcf, 0x6d, 0x75, 0x7a, 0x45, 0x32, 0x4c, 0x6e, 0x1d, 0x97, 0x85, 0x41, 0x5f, 0x44, 0x85
    ]),
    "UFIE-2021-06":  bytes([ # Update Firmware Image Encryption key; published 2021-08-26 by OGs
        # first use on 2021-06-15; used for: WM1605 FW V01.00.0000-V01.01.0000,
        0x84, 0x63, 0xf7, 0xb1, 0xa6, 0xaa, 0xa5, 0xec, 0xa3, 0x8a, 0x9a, 0xbc, 0x7b, 0x3d, 0x4b, 0xe2
    ]),
    "UFIE-2020-04":  bytes([ # UFI Encryption key; published 2021-06-20 by OGs
        # first use on 2020-04-24; used for:
        # WM170 FW V00.04.1009-V01.01.0000,
        # GL170 FW V01.01.0000,
        # WM231 FW V01.00.0113-V09.09.0902,
        # WM232 FW V02.04.1640,
        # PM430 FW, AG500 FW
        # WM260 FW V01.00.0600
        0xba, 0xb3, 0xcd, 0x72, 0x36, 0xb2, 0xe1, 0xd8, 0x66, 0x49, 0x35, 0xc9, 0xc2, 0x58, 0x8f, 0x3c
    ]),
    "UFIE-2019-11":  bytes([ # Update Firmware Image Encryption key; published 2021-03-26 by Felix Domke
        # first use on 2019-11-07; used for:
        # WM160 FW V01.00.0200-V01.00.0500, WM161 FW V01.00.0000-V01.02.0300,
        # WM1615 FW V01.00.0360 
        0xad, 0x45, 0xcd, 0x82, 0x13, 0xfb, 0x7e, 0x25, 0x5d, 0xbe, 0x45, 0x41, 0x70, 0xbc, 0x11, 0xa0
    ]),
    "UFIE-2018-07":  bytes([ # Update Firmware Image Encryption key; published 2021-06-20 by OGs
        # first use on 2018-07-13; used for:
        # WM240 FW V00.06.0000-V01.00.0670, RC240 FW V01.00.0640, WM241 FW,
        # WM150 FW V01.01.0000, GL150 FW V01.00.0600, LT150 FW,
        0x78, 0x09, 0x39, 0xe1, 0xbe, 0x11, 0x7a, 0x66, 0xd3, 0x58, 0x41, 0xe9, 0x5b, 0x06, 0xaa, 0xc0
    ]),
    "UFIE-2018-01":  bytes([ # Update Firmware Image Encryption key; published 2021-06-19 by OGs
        # first use on 2018-01-26; used for: WM230 FW V00.02.0026-V01.00.0500,
        # RC230 FW V01.00.0000-V01.00.0200,
        0xcd, 0x3a, 0xa5, 0x72, 0x2a, 0x41, 0x0b, 0x6d, 0xba, 0x3d, 0xaf, 0x2e, 0x99, 0xf3, 0xd9, 0x6d
    ]),
    "SLEK":  bytes([ # Slack community Encryption Key; generated 2018-01-19 by Jan Dumon
        0x56, 0x79, 0x6C, 0x0E, 0xEE, 0x0F, 0x38, 0x05, 0x20, 0xE0, 0xBE, 0x70, 0xF2, 0x77, 0xD9, 0x0B
    ]),

    # RSA authentication keys
    "PRAK-2021-09":  bytes.fromhex(( # Provisioning RSA Auth Key v10; published 2024-02-07 by Mefistotelis
        # first use on 2021-09-27; used for:
        # WM260 FW V00.20.0101-V90.04.1050, for m0802
        "6000000009cdeff2c72ec07a6444709871e86dfd546ec7208c9c28a87a2e0fc9"
        "c0f255e3dd4ea0928b15e4499a57dc1f3ca88cfae396418604989117dca6ee36"
        "04c70a3f0d5b738ac02d253bc8d08e539b453a5843d982ca4bbd4e455745b87a"
        "7aa9b37fdd5d015c7b9f9424bcbdb8bc084029e49183c0ad295b48d83c079952"
        "9b8468dd9b5ea0988378371168c069e1fe8580152ac84ba5b5ab4a854b03f865"
        "2a7308c87c41fac262cbc84a6d31c4ee8ebc91d2eb58322339b5bfa5269be741"
        "f6a7ae894a90b017353ea1f6267fc1dbaa50f72ce5bb23a377f9316b1b6c35a3"
        "97564c718a9048aa138e6f76f74d8a26edd003fb32961976628275b6ccc987e4"
        "6f4a34776c088cc71900bf1a14587d34f9295ceeafba1eedcbdda7337d41dc45"
        "a111671e8e47a94bc56a1c258db0a74147ca89ce156a10bf8adec67745e345fc"
        "37a0099be618fcd0e73cdc25d260e812573fe996f35bf68502db4e6fa0d15d76"
        "36cba2884399fdce27aa3e398fd4f812a01b3bef5eb2de229e5cbbffd1e60ee0"
        "654c9fb552b2f5deafee5316457f757c14765b6faee11a8c0ba45c1a53699cc5"
        "e6f44de888886acfa58539a0c6798bbce1b0221795dbfa5e6b7d02b8ea4a680b"
        "ac794299fae7722ada184daaf1956883d0011fb602ea7c407ec3d03aaab4f1b4"
        "4587ce7eaaa2c3915b33e577dda367e159c58df82461ed2572128058aec4edde"
        "22c7885960d42f3db570678468ccd6c4ef6d4ec0459bd8b1dd535bc585d11c7e"
        "3f3d2d20377da0bc05c393c747c8fa2754bbe11d3eed7f9a97c1e186a10f58e1"
        "c6bc961466e270f7305fc5c4afd3ab2dc6dba6fbb1bd96ddc4ed7d3580756038"
        "9b828d46d2c4d197b4c977cf2b81c96d623944ebd37cb223056bb28372baad7d"
        "33d75cea3534b000dd0d6deb9fc0290e81636ca7ed808fd99924435a74c6b682"
        "729c43bbc4c8fac6d8ab68da0e65213b3f589f46ce91387ceb050f893bb46a57"
        "2b24cacb2e05b393f2ecbf1a6a0b87bade39490e640ecb598d49130b8cd6e49b"
        "95d113acb04b92b05be38732af3195351ba0d7cd0f4aae0af5d8706f1dc5f60a"
        "80bd53d537c0796a01000100"
    )),
    "PRAK-2020-04":  bytes.fromhex(( # Provisioning RSA Auth Key v9; published 2025-08-11 by Mefistotelis
        # first use on 2020-04-13; used for:
        # WM265e FW V00.01.0101, for adsb fw within m1502
        "40000000af76b6e3b15f4307e07c4a3f652fd59a64846cf91168793c6b431590"
        "fb1dd60fbe1c3f8fa0abf47852edef1b56a2bf7b890d9f5f914021679aa0c282"
        "0f56240c486e2ad2bfea6e7df3073e1aad3521564a6ce26a033eebdd492a605d"
        "c862e4ed948a77d0807a2ed8c993a83e7ddb9abf01dc647137fc7b6cdb683b18"
        "840148ca42b9ea363d1aad5498a0fbcb1f29706b1093dba55182d86dde055f3b"
        "e0942898118b6efa516206020d55480e0f07aebebccfbce1be6ea21e88510034"
        "38c76a56c046d18ae3d69a7c44baabd70aa4dc15495708799a47d55aba3c9df8"
        "71ce9b0f6bc05f48e90eb8aa0d3b17db4ffb8f20b738265a0501d566ebf186ad"
        "69aaf10c53065bec5cb2f2bdf1c06221d15f7f7b4eabf0f4795c2e62ede8711a"
        "4b2869ffd636c1708b8ba0ec7ef2fb922e7de1afd166e9c27a02d877c585a3c0"
        "0e0b4af346ad3f08853f345e902fcb0a81e68f65db6baae08eb622fc5269a9b3"
        "4b67337b988cc89067d988d160d85054170c8c07e3c02498d502bbf2112bf221"
        "fb24be6b2b67e1455776992e4a6392303084476f9a5ef383748d0bfef5c3bdf2"
        "1803010b0b45c4fd24c12261d79c253066780d583f383735d5b960d23025a6f3"
        "68a747d718672a7851d4e57e78eb13cfca6acb1dfb99d20981ce98d107678ae4"
        "bed8ca2a4e46051169bcf61f6d7a81842e54d48f8dd4460f84fd7f72f4a28dce"
        "d4659deaf929c13001000100"
    )),
    "PRAK-2018-01":  bytes.fromhex(( # Provisioning RSA Auth Key v8; published 2021-09-30 by Mefistotelis
        # first use on 2020-04-23; used for:
        # RCS231 FW V01.00.0000-V04.13.0200
        # RC-N1-WM161b FW V01.00.0000-V04.11.0016
        # RCJS170 FW V01.00.0000-V01.01.0000
        # RCSS170 FW V00.05.1505-V02.00.0407
        "400000008f73897091b44b1eeef365bc3b7bcca12798f87d0c1523cdca37eee2"
        "5b83ef4750bc04025aeb0a929b9ed5e228242a866a7b5cfa3c0a9f2681553026"
        "476976f9a31d72752b58a41ad4553bd007504dfa7247688140e130774d2d5952"
        "48923396f571b2f7623d75dfa2901d18156e075f2fa176bb41dbeb2806600057"
        "0f6f683e26c1afbe9b6f2d0e9928197d898665d318e21ab311e4fba035f65ed1"
        "509ee505e0aa40a35e343ab5889113b03bfc2e5c4b6fefbe0445904e4c8a3cab"
        "4379d45f24cefd7e05200a3e89c3fe5bfe7b13f4ef19f4ea747074cf2376e2f7"
        "9b291b78e8840ee79fca2fd8f86bc41bedbbf8bd912c34aeb9168530f72aa54e"
        "9f8d1c3bf5393d9de93e07ee517744ce5c94fc417ba10b462c653fe09fc656c3"
        "5001af6ab59517f344899be9c1298688931c89d8eb941687bf6e11039ef93033"
        "61c5ff4bad025f9dd6492c0b9fc61ec2b08bd3cfeb600f7cfb722911b15068a6"
        "ae8cbeebcda57cebf2d6fc330528ca5bd14e8b70fb0d662d76470adb7fff076d"
        "f3367534f3afd0604fc4714f730b3c63a59f995bef2df005f656be887d6369ca"
        "b1614d66763b10ef50a7f6e3c6f55bd381d7c23924ecd6d3453902f8fbfb7ca5"
        "2f63e44e6a3cb6193ec495527566387caaf3bb217725033b94352d925f5e94d4"
        "d5005c48dda0e26a36a5a77efceef3eb2f3e55a996870c177f4d4d26163f04ba"
        "c9d54d60bb162b5e03000000"
    )),
    "PRAK-2020-01":  bytes.fromhex(( # Provisioning RSA Auth Key v7; published 2021-09-30 by Mefistotelis
        # first use on 2020-01-08; used for:
        # WM170 FW V00.04.1009-V01.01.0000,
        # GL170 FW V01.01.0000,
        # WM231 FW V01.00.0113-V09.09.0902,
        # WM232 FW V02.04.1640
        # WM260 FW V01.00.0600
        "40000000c73fb7ba092e1fef4344b95a4ed80566b2a3aaaca69e3f7847a7e6d5"
        "896cf3b9f64e771b6c44f32e3fab2e91ab5834e48bbf8e8ad38038e810ab3dd5"
        "1f8b54f677eb5917e9df95fb0fd97445b2c40beedbb4256ac5a381c8ae16a99f"
        "bcfcb66cb2a350e0e137e7cd77d069bf2c7567a2e292bdda3071376b4695a77e"
        "4e6910b15f7a11edf48c1b4a3122f7ac623574864e292f0c16403d30322dfe32"
        "7cef7c35b0c76a4947c50f67a7ad4b4afc64a02eada67325d6d278eb3ab6b7a3"
        "3caea718f66b730d3f263b9395884910fe3567f7a0e149673634f49b6abea872"
        "7fad4066a548a836f431326ec8cc1e682d697cc958cf4872be3343007c31d9e4"
        "a3878d6cfa3987c96ce786073abcca064f5c6657ffd5701b5d0748f5b6c1863e"
        "b620ad7ded26509e4e23cd9afac0e049f3ad2a066dd9bbf0293bb22e2859964f"
        "292ce6ba206628aa50a0bc7422541540b7efb9433c94c865b322f8a7aebe91e5"
        "d212da29e4f434a35173b0999a7f792cce3e7ef7c51274b8776ef1a743b77983"
        "aeee0b3701814b8ee640e7ec18fa9c15a3bb59de1086517bec5c4f8940b1001e"
        "b4dccdefc113d4db345c7c2e129c867794cb9c32a06255dfb8be68763b0a0940"
        "71df74e113d24e749a4008b6372fc5c87fcd781319a71f6ac60f5fa5dc2b2ce9"
        "71318b45ac83ee882a0dbf22d09ab1da28bc5e828a0080f35279dc3fb5a83d16"
        "5a981f8574e41e2d01000100"
    )),
    "PRAK-2019-09":  bytes.fromhex(( # Provisioning RSA Auth Key v5; published 2021-04-02 by Felix Domke
        # first use on 2020-06-09; used for:
        # WM161 FW V01.00.0000
        # WM1615 FW V01.00.0360
        "40000000a1f987bf9fd539732277b64b32f178d7a62106d20336f2888292ee28"
        "3790524565232831d245919a3a88d92a754cafbb1b8ccaed67dec3a29e0f425b"
        "28cda10838a170227343eec744f78f3b5d19e9823a08fe6ee539fa7c0538e498"
        "5e5d7a281f6854a2f511541649f190defcc3c7cf614a45c798076306c0f5ae34"
        "d9f54da1adfc8d1585e47d4ba363b8289e48c8337fc4e9e1749d84a86ca5139b"
        "552a89657a4844d2b8c497989608746a95252479dd468298671e6c42dfbf5828"
        "bde4f669b9553ee86e5189df3f3bc86ef7277bffc71cb824fd705e86296a671f"
        "959ed1add22a1ad22818fdfbf3cc4ffc1547f29da481c9472805896456aeac5f"
        "eaf6113e34ec07b8a297b1278aaf546a24ecc42479b6284eebc7b6450bc0c979"
        "b0ed4a5d13dd035a4464125c838a8f0b34c53978dbc4e7280b6bc41d5f4f3d86"
        "8f585fc161113460de573421469fdfd112e1890dd2aae587c3204022f2fbeda4"
        "1dc324a125ae15adc5c14ff2c39d98e7e3b114d4c75474437732dde3cbdb7b02"
        "20320a9fd46e2284d2dadf2b53b10cf1644bb470cdab38863601e80566960679"
        "a4c4402454b3d7d97f6ee15bf7caea26f36888150485d38e598e21ac2e164e1b"
        "5d27e62d254ffa520e6cc0ff61a7ac756f597a82474881578ffa47b8ce579d22"
        "ce0b43a199f27a59f8a80b7cb9c0f9c3cf168f9095b5f5d862f2e174e30ed61e"
        "4992e6594045d58001000100"
    )),
    "PRAK-2017-12":  bytes.fromhex(( # Provisioning RSA Auth Key v3; published 2021-09-30 by Mefistotelis
        # first use on 2017-12-14; used for:
        # RC230 FW V01.00.0000,
        # RC240 FW V01.00.0640,
        # WM240 FW V00.06.0000-V01.00.0670 inside m090?,
        # WM245 FW V01.01.0000-V01.01.0800 inside m090?,
        # WM246 FW V01.00.0000-V01.01.0800 inside m090?,
        "40000000c3151641157d30448fee8958d684332e8b28213cdb05c923e06afe2d"
        "13371b4887c2872f7fd674490e250017183a9fcfb4109fddd86a555fc874b08d"
        "6419c4b7fa7e03b8f106a08f571e8c26a532fc23e1dd0d7fe4d496523b08bc50"
        "d9238a6baab57d37a13f3afd91284c8b98e2b45ecb87bdcbe691d8764f907729"
        "0b236c0d8df4b2eb3ba2f36671967aeefb4ec263c9e4d75006d97f60a5eb8848"
        "4b42707d0a28b9a116526acf8bc98e7e97aaa09aa5e2c8b6aaab7a2c21283c73"
        "d668ecd7f024b8ebbaf278a587b6a064525d0703c5b62e8df7b6565913cb87ff"
        "b96ee578d8a5329c93831cc1857104a4f2ba9d5b0055a50305c46f469ad4641a"
        "1fa98f9492bdfd94e094cbfcd95ab04bd7f3400010deed20cfcd361ddb2f5fda"
        "87ada7285afb9cd7521953dadb73b288edfb00ecdd769e78d2ca4294646590c1"
        "8d5954b846d00bfd682e30f970e10d1fe960e724023a05474ea68cd9738d582f"
        "cb3918563ac85ba6417964fffaf1710a3d2f5d870b5024764812c2ab6ff24cf8"
        "0ee6d220c716a337a4bcd9c904e17b5e9f226ef6994a350635ee8c7a6f13d820"
        "f9b87c1ef8ba206e7856e17e1d9a7ed6b7b23c7c14009d9622a775de575fdc1d"
        "d19e57df90c65c81a80cb05fa7318080a61dff9b0d852267d6e8c6fd531e2787"
        "bab7ff29818a38f2e6c2b41698f11c3b2a0c4ac66a966a42ce3bce7c8d5f1ecc"
        "9543ff55f309df3b01000100"
    )),
    "PRAK-2017-08":  bytes.fromhex(( # Provisioning RSA Auth Key v2; published 2021-04-02 by Mefistotelis
        # first use on 2017-08-24; used for:
        # WM230 FW V00.02.0032-V01.00.0620,
        # WM240 FW V00.06.0000-V01.00.0670 m0801,
        # WM245 FW V01.01.0000-V01.01.0800 m0801,
        # WM246 FW V01.00.0000-V01.01.0800 m0801,
        # WM150 FW V01.00.0100,
        # GL150 V01.00.0100-V01.00.0600,
        # LT150 V01.00.0600
        "40000000dbe15b5badcde418e2dbd9e253d2b9aded7f187824b5677f0ee6a6c3"
        "fcd2ea329421a5b0252c63af6df81ac0c6416ec926e2558f4f4460a4b3af3ecb"
        "7fd4db4741c3602b900c495acff5f8651da895f4a60030b3be640f8382222793"
        "a17c510a34a25f7ddb371a45f6bfce5b74e1d1fc63213e13190b515cde9066de"
        "4253ced7bf8ff9d10bf63235d8717eda922e17e60cc61d652a05d84f0c04e61b"
        "8b2098275c1bc4a571b7fc957dd6da62696b64ac0c2060566df583df5838bd4a"
        "bb1acc762f53f23efbda511e38d47e212e875bbddc183b479d0322cb9d604399"
        "f88c72a95365af728e783d1721750d8774b1752d65be4d2c4d2aa4c1e94f10c2"
        "98890cf780c322c93a57b3e94512de8fdb48e0c0eeeb1bb0f2aa47a322471f19"
        "41f1ba93daceac32d28134e7697c9913db1dbb9c021f7a72d6f361c235cca6d8"
        "e6551300256958bc1ae469d6560acdcbf396b2a3de5b9c9c3098650795274119"
        "23dc5eaa4e07882bf44deb8148cf0166999fae7d3dbb44a48e7d60405f8fc5c8"
        "a16ffc979007dcbf6a8438b3e91d57602bffe994138bb34c8a0363fcb873556f"
        "bbd17ffda86650c7dc4d7dc567a3c97ac1c3bdd6e803761352e2722e0da477c0"
        "41782ef66cec1d8277ee0bc8e868b8a243b1ddee4409880d7e02ede5f1247d52"
        "1820917aba93369e96f326c65fba2370ffc9db17aa3aefa062cc45e93e81d9cb"
        "36748cd95224988901000100"
    )),
    "PRAK-2017-01":  bytes.fromhex(( # Provisioning RSA Auth Key v1; published 2017-06-27 by Freek van Tienen
        # first use on 2017-04-22; used for:
        # WM335 FW V01.00.1000-V01.00.5200,
        # WM220 FW V01.04.0000-V01.04.0500,
        # PM420 FW V01.01.0450-V01.01.0590,
        # WM100 FW V01.00.0000-V01.00.1000,
        # WM620 FW V01.00.0000-V01.02.0500,
        "40000000c3151641157d30448fee8958d684332e8b28213cdb05c923e06afe2d"
        "13371b4887c2872f7fd674490e250017183a9fcfb4109fddd86a555fc874b08d"
        "6419c4b7fa7e03b8f106a08f571e8c26a532fc23e1dd0d7fe4d496523b08bc50"
        "d9238a6baab57d37a13f3afd91284c8b98e2b45ecb87bdcbe691d8764f907729"
        "0b236c0d8df4b2eb3ba2f36671967aeefb4ec263c9e4d75006d97f60a5eb8848"
        "4b42707d0a28b9a116526acf8bc98e7e97aaa09aa5e2c8b6aaab7a2c21283c73"
        "d668ecd7f024b8ebbaf278a587b6a064525d0703c5b62e8df7b6565913cb87ff"
        "b96ee578d8a5329c93831cc1857104a4f2ba9d5b0055a50305c46f469ad4641a"
        "1fa98f9492bdfd94e094cbfcd95ab04bd7f3400010deed20cfcd361ddb2f5fda"
        "87ada7285afb9cd7521953dadb73b288edfb00ecdd769e78d2ca4294646590c1"
        "8d5954b846d00bfd682e30f970e10d1fe960e724023a05474ea68cd9738d582f"
        "cb3918563ac85ba6417964fffaf1710a3d2f5d870b5024764812c2ab6ff24cf8"
        "0ee6d220c716a337a4bcd9c904e17b5e9f226ef6994a350635ee8c7a6f13d820"
        "f9b87c1ef8ba206e7856e17e1d9a7ed6b7b23c7c14009d9622a775de575fdc1d"
        "d19e57df90c65c81a80cb05fa7318080a61dff9b0d852267d6e8c6fd531e2787"
        "bab7ff29818a38f2e6c2b41698f11c3b2a0c4ac66a966a42ce3bce7c8d5f1ecc"
        "9543ff55f309df3b01000100"
    )),
    "PRAK-ZV901":  bytes.fromhex(( # Provisioning RSA Auth Key, 3072-bit; added 2026-12-24
        # used for:
        # ZV901 FW V01.01.0000
        "600000008b42da61dd6af568686b6a48feccf39f7c73d5e3940d52ccd70dafcf"
        "64c0e1b3a40041d1727384e3f21836f258bad3ac8ba54a47671bceeeab89e47c"
        "d3fbff2ef053be9f11c5529928574ef321590a49001b2d132f97f6ae788f1a68"
        "24d732bee3e93fded2642a9705dad113f78a97b6bfb21128e5fbc2e7a08d664c"
        "c7428b7c72945a0c5ab4844592d45db67b772fb3f7c4a44b9d05cdc6b59ec7e5"
        "9bc7a38d9156139703899cdf3006aabda19caaf6ba2f7a45adf1ab3f710cbb5a"
        "f1425152709d82c784f81780458137d1de35747ee95c367d676c5189a5461e7a"
        "614f5f47b1a06a85e43e4d0bf535b72740a851373dc0ca9a08f442dfe01a18e0"
        "6f5ac430818b8d41df9a0f37a9f0a98a795cab750fe7394cc8b9ea12074dc177"
        "5ae94f0d9ce4962d5afc33a4e84600e95148756d93df40b00e26823e11206ddd"
        "441eeb7d9efdc36986f17f699e344171e7425d5a166f269ec108226f7eef0e40"
        "08dafbd62eb77775f9466135e4701c98f52db1e43da8beaaa2c2dc11c4f22f0f"
        "c5fe797a2ce97ba295d64cb85355d4dcce4d880036602cdef64a596705526e55"
        "3b9fa3be338ae467d80fe789a0a2585c5ff7c877e54963195194e04e61974dc9"
        "43c783d62a36bed378b877fd35de816db30e8aeaac2e12dd74773d379856007b"
        "9de432c0bdfcee3a1387d5eddcd163d2c61adc76d2c2b3dc38021df28fa43880"
        "9ac179e882872720d1a25280447190471aa74c76a167f3d7968ba54aad575c0c"
        "d532705ecd5699e8accb4452f8de7428b0af4f78d71f438719019c5424db4c88"
        "65a63b4ac9b4d9162137319559cfaeda37a88028de4fbef0e1b7b25467f2fb88"
        "80761478a810f764af46e32f8b0f90ce61d6887fcd2cddd614ba15b2fb41e8ca"
        "0209ae63a4ed10bd9f8d959b3b5a323f6aa3907f5a7dba91d52a2dbd965ced4d"
        "bebd9a63c5ebb4dd39a468c8aa55478bc76c76ebd2bbd330a3b8c3ddff355188"
        "b3dea5bb630073bbd0a1641fd247abc3c52d3572a8c5df58fac7750d9c08fa91"
        "1617456452140f36c844a58420a3a7a908b86ebb80879627fbdb5568975bd89b"
        "7365c0b3a25e243c01000100"
    )),
    "PRAK-ZV902":  bytes.fromhex(( # Provisioning RSA Auth Key, 3072-bit; added 2026-12-24
        # used for:
        # ZV902 FW V01.00.0029
        "60000000a56da224d34d817757a6d42e063733542ee8ff82fbbdfdb27b8db712"
        "4a665b773c363bc81f71bb232620817a8df5b9485b5c41be8a52acd049305ed4"
        "7941e2fed2166165ecb1143fcf2db1b298c5620e431433d0ee699696af61abb5"
        "b3cee20d28db9c2c73fd7c24010bfb08f96932abce38fff7ebb33bb0f91e901a"
        "23037d9f7bc52b563ee93689051d80c80c82f1cc87f1951dc498d5a41cf537a4"
        "544018bc43b667d188c0bd8cc376e7912a1012196cd7877fd2d878f76a0adbe5"
        "dd70f02a0243dda5098648a22dd3d983a7a2287db5e0f2041e18be5bbd0d3d91"
        "4c4c490fb6ed8d8f658680533a84791cf34e2c087fdd07731f3f5348a773e34d"
        "80c2180853912ff7f022fd21452b1d4dd061fcba6f100c0ab985288665d3eac3"
        "f698cfa871d9ffe1ce9f85cee4815a9270f420b6d287124cb1168b2be54b3f7f"
        "89ef9a452e23c13146f6fcbbfff7886b994f276c080d87d8bfaec00b062dc64d"
        "18f6f3870fc09bfcda5f504c8974c3a25bbd5446d9d1ffcb33d481e9f38a9d48"
        "807385f31746abc8becff2d10d46aa192b6974765c3e643c3acc9131648288d3"
        "53df7af2a0e86cdf3105e6203a6890a83a08f949e802c2db7561e1b826307d09"
        "046b0c22f23d64904f9473a8478f0b81692131300bad2572d5aac1cefd3000cd"
        "9952e1e79d10d1ef30741a3c635e423d434f7c9db82298b2bd0a6a5bdc0f1e04"
        "2d8cf42fce72e98fbcd442ec07d401b26876b65c0ebc0f7a76c671d5c0fda553"
        "8db4cddaba606f359cbb6a5bd45336879dd420a55d4c3efa404f9ea4c3fa64cd"
        "9f640761457bc9767152401f58e6db227287d71145d0ffbc49b392b091a98087"
        "e3abb9def39d33c939ac3a41bee152ae781adc7bd491f247db30efd927d85b49"
        "f4619b156f80bae2ff4009a81aafb1808de7d547b8b11fcf5e6071b82ab97760"
        "6d12d176efec1ccc4bdcaab7e81553283eeba109217ae300f95e9f39947f29c7"
        "bfa10ce0ac7c4a007d2db15da64cd618d1e1d232bf202661cdc7c3551d6e1f56"
        "b671c6ef751668810d04ae89de8312b97f21f2e0adb2a7355dc2de00586bfff4"
        "8eec341f0bd671c701000100"
    )),
    "PRAK-ZV300":  bytes.fromhex(( # Provisioning RSA Auth Key, 3072-bit; added 2026-12-24
        # used for:
        # ZV300 FW V01.00.0112
        "600000000b0b4f105d17c1b247ce49b5eb13508a516061054bf139d79df9ba8f"
        "7dade0c097cfb41bd12609eede0c6fea0dd0342610f6787d9a4fe3987a4553cc"
        "1f7acabaed4115ba6ab13988fcd667dcde69f7f6304f6106dbbf4d3b1898e744"
        "1d6e44c53c4b83abeb605016ca724401364f29d280855fba0c5137b56eaf7024"
        "ba6e278d50a18157c3622830c1c5f7fed4ca81cbccf1dc6a07690c0752824236"
        "b25f6d3d69445fafa0c7a90434329fcce599e48ad1968aac38403fc0a6fe0e2c"
        "5cdd46e3260b0cf12749c3a7f6ef46185826bfdc70141bccb632673be88d7086"
        "bd03743f541c0046ff975633f26be597da0777f27d561901b6a2b895234b0ad8"
        "8526bfb608f214fc7d4ba9f54ec60698fb3ead31521e439a19d9050681fd9f58"
        "bf616ac80bec62c213905245f43937afd7c0f94a2b54a40375d09efd41e248c3"
        "19a601f9adbcac029a50b28da1447489f618a478974e9b6e301d36802f05baab"
        "36fb6848589a386812f0e24fa78fdb9a3f597d3d7f46239f45a359b160a8d9c0"
        "700f929c3fbeade5da60d58a524b17c7925e254cf849674c6b74d3672499bd8f"
        "c1c1f70904c2eeae1ca2e738c6ce921c1c10f93df9ef74b7a7854a35d41a8fa9"
        "986d2e9fe446f39952557c95f0c6304aa5f6cc4023d5ac6cc6d058ac658c1426"
        "88377c4298d9cf1d0610eea647fef6acaad775bbfadc0b8d24200c101a0a5d03"
        "8686144ed626e736f1b0e355362247d3ccf51ef209c18d8e3f61ea7eb0601d40"
        "1b48ae001888cd88053a9c0d9acda5779714f7c426e548de0d5c001a85cfdfe7"
        "4cce4a6c4c165dbf9f60ad1ec8c6a2ddc1a028a5f47b3f2ea32595dbe7ff74b4"
        "15984cde2805f86eedd2a1ba608273871e2f3a034f5e5729cacd008fe289780f"
        "62f95460b84e1a1d21986baac549e62c079efdeb36fca52e0d72727ae05e80a9"
        "420e127ac6056ef2c01dad6141eb10b45ecfcd3d8a454195c0781f08be85c6f7"
        "cf9cb216bb569ce355d3894e63220d3b8a612d7821482af1808214a046b589a1"
        "3d87760758d9046e2f677617c7fa8d012de2ac63dfc398d381b698811dd864c4"
        "e6026e69fdd1a1af01000100"
    )),
    "PRAK-WA530":  bytes.fromhex(( # Provisioning RSA Auth Key, 3072-bit; added 2026-12-24
        # used for:
        # WA530 FW V01.00.0100
        "60000000b34a55d9858bdba07c281b3cc3d9a63ca3cb2ebcd3d6d5530a347ee1"
        "938f47ef5069fc6c1fd135272ce3e7572ccf00318ed303e3f7507badbc6eccb5"
        "afa2517a52800773db41a45b8b2c48edbe1aa7a8c6cb80b634b97b93463fb68c"
        "0a618657a9c84e3958f466a7a5f5a5113a52c6776d7dc57e5cfc5ba2bb852f92"
        "9ed1874a9e3da381e2c64b4c60f570bba2135e70855b64fc910db24e69f0619c"
        "55422d12373bed23dfe64d17af40dee386ed78eb0d692b16fdc4745addbe6352"
        "d0b9e4da9bbae2ba07e4171b4b9013ed10cfdec14ca6af685d3dcd809d9e3532"
        "3b7352dedf30a3d6acf8ccf64a1d709833574e8a26e4bb182a65daccd3aaeb15"
        "d7a364b639ae5d87502374a172809bd4837bed60b2c62cb325fd612b6b1d2cca"
        "7591675f0a46be4068dd767e9547cd8c7f661b4ef07b47595934da3ac13db4a6"
        "fef4b346563b6720303f9170e194a5d65e3d002414b9284b4ffd7a89bd67efac"
        "379539d764ef416905e0c578b0fa03b9ca835f1f0f2b60a5f460009e1d1ed418"
        "67cec67e3f577eaa52c723e53ae71078d8ce5a28b3334c112f3ce3cf59f50376"
        "645461461dd12ea464dfdfdf7715762dc3eb999d299770cf33ef4d615af537b4"
        "69573985201d7a6bd0c06e05a059fee8f3c367686f95eefc582248af5718d878"
        "a7f323e2fd325d042f98d8b2e76dc795ea2fc1e8c1d85c948717f2330ed05225"
        "1e096baed0741eaf4536351bff458552183924953c664c8083916c82ced7d015"
        "7016770257869b52cfadbac9aa61cb51eda4ec48b5456ac502b38ff9b7b97025"
        "0d439d18bf8a9c442aa7a844b919d6669b25f68b1c3667a2f722ef5e770723b3"
        "800dc1a7f1a31fd77df6f33aaf71b10f4d798223d34982d1b1ba4de0d25d0c02"
        "38581946168c42848dbd5220dff7c13269355b8f7fab7fd75a58632ea9469047"
        "c65acfffd76431a77389c01d4c73c3b1b2b29db0e931fcf71302457e4240ae3e"
        "509a0785d3acf8932ebc5bd2468925b055cdadbfd6853346b591ffaebc8717b9"
        "68f0d4b68a47d3af0da2215c6b807cdb2520a97f88e61f68b63d0716a83a0213"
        "36d81c7a83c66b5201000100"
    )),
    "PRAK-WA151":  bytes.fromhex(( # Provisioning RSA Auth Key, 3072-bit; added 2026-12-24
        # used for:
        # WA151 FW V01.00.0500
        "60000000d7a1ca2c191ed99e35713731f9472f13b6364fd506a34f3acfe5632f"
        "28f2736a88981fbe4299ca47491876d048fff4284d1af0590765ff424e265406"
        "c355ef2fd7e2e48c1f7b8ecc1751658adc0ae014e8b54d44bfbc82014ff9646a"
        "7bd4aad62b42da0ac1eb81616f5f4f70da36448ea3f3e0649d63ed5ffad8e7e6"
        "e0f91797ef1fbb88a98ae38f5f4fb37c72c0d254dbb98d36dcb101b989e2264f"
        "0198e7adc98b6f05e14fba798fcee984d2396beb5d2a3cd21355d13d7b8ca14b"
        "692fc72b4b214c892769400c7e5ec16e2d5913e47cdc410eaf0edd63de516eaf"
        "057cfd31822791ef7a07314022961e43c85fb4da51140e0730a8d4affc3bcfc7"
        "631d862883f1e3375bf543128b494f7a550f08c37ea8e9d961453c03809b79c0"
        "45a8af25dec3d37624e55ce84a06de15e39df416c4a0bf81e805b39fc53103c6"
        "f8ddcbee3d37a248326984583fecb891db3251884b52ecb6301bbd82f8295afa"
        "6904e86f233f7cbd6b7dc9b6d338e079b44d3b032f86c03bb8e1508a9ba08ab5"
        "940015510052b6ae732d24725cc9d17a3663b035bb3d2d2a26b2f2c09e8cc8ed"
        "948e308dad3244b1b08bf3758c3673f1f551500e0b67633ee4e3e1f91bce8ec0"
        "2e9a46e12f6dcad8527eb7c13f7e21605794c872085f83165a069cc6b269c827"
        "1b1bb3c676da64d1e3cd01a8ad7c8b6b03a9e6b68628c728ae0a84d4e948aa4b"
        "2e8ef359937cd0fe481085c8ace72894d2da1a9df6204847884b84bde21ba19a"
        "03cd02017fc486e764af34f86d75367d8d0703dd58a547fb0f342c0116d69316"
        "ab2207b753c4f0e6cef097a90d316234a9272737e5c4d648be6e930a16e6eaaf"
        "757aff2ea620d930a1ed1eeae0ff9974ab27a8e93be8ec5ff6e8bfacd55959ce"
        "b16702b39a7c5c8cd44ad4ac2dbbe18419b223430d8fd1dcba886314086d6da0"
        "fb947b4302a4102514c8b1a61ec2f235db15bb8dd5729bc14ffb1e4eea40a6c2"
        "0442c7f6730dba441a11668bf2ffa28d5dd5ee5b3ea610aa70ca81b7b37a95cb"
        "d5353454f1f6f697ab4cf770110fee8bb745f49e60938b8d1dbb22f948d53c89"
        "11b779da45a8988901000100"
    )),
    "PRAK-OSMO-2024":  bytes.fromhex(( # Provisioning RSA Auth Key, 2048-bit; added 2026-12-24
        # used for:
        # AC204 FW V01.00.0730,
        # AC206 FW V01.01.0230,
        # OQ101 FW V01.01.0620,
        # OW001 FW V01.01.0840
        "400000007391ae7445045f83ad6d6735cf689be4fa7e97f5c59e2ae080768b00"
        "4b7ff2fd415380394a2ecc7e7f60339daaeff30a319c9922ca12013618e5746c"
        "5c36ae205290d16bfed37dc042f3808ef8738a0916f0ebd2fc1417b2c5b5ab1d"
        "3ed4f8cde79f389de7581e3aeab6153a0b633cfcae69335ac1c32a3fabf3189d"
        "f8518fe05925710097de0ed3feca0128d25ab85e551125198ebffab72a0dcc4d"
        "92575fed2f2a85ff7596c82cadbefbe129e59f7867730590600257f10b628ca9"
        "6c8c9b12c60c19bcd0e810553712bc58baebfe7bb052045548a1d39c388f4897"
        "9c3ec1462a167aa78520a14a3096a6ee273808c5f4cbe129ec7d1a27644ca285"
        "357ce11308c447b5f10dce467fb5a608ab0c7cf6fc532e6ad8d9cef7e3dbf6a3"
        "3c869c75c93b4b9eeb74106073b561357ddd3f05d7f6a1e10c72e388f79f68cb"
        "df818832c4ab0bb78fa57f5a8c51c3572e6876f8fe77cf9e963300c456963d3e"
        "df4f0820d168880d222ac8a2b9f0e17ddab78731345b8087b5f6b690efb1652d"
        "97a0920607844ff0a112ddd5a9b047e9e72fa8ea5c3710f4f45214d78f9915e7"
        "c0feae89b029acb6cec2a48c280d0449374efee44757c8c5e818d025da480094"
        "b057e2c703e2fbb36b8d41488c300e22f57d296510910be5ae1c6a80c267e2f7"
        "e6cc879152db33e9ddbd43ac3d431c4b3be7bd3ac6269e4d8adb4b01b5216a54"
        "7a7fc6a4b545b45d01000100"
    )),
    "RRAK":  bytes.fromhex(( # R RSA Auth Key v1; published 2017-06-27 by Freek van Tienen
        "400000000f636a5011d4a936eb0347a6c5bfde3664f79bb8a59850da53b411ba"
        "244cdb21d23db498f560acdeb8143bed386b52f78aa7b5f384da5cf233ad2ae4"
        "6ba4c9f2ba5b348ea1b9b93e380e6e03c627be7ea5e11e5b257d15437a15d41e"
        "c39a74fbab06412b8f87991d4f168d8f292c253a3e5c97304d625be35dfd8a14"
        "79e7dea40b46e4c370df365a25ea159c7190d989c990abb86691c814eed2d45c"
        "d9ed2f4e69383ab7a054ccde6a7845bcd7a386b1cf3d8cdbf7ce86989b30b11f"
        "2d382435528cc7d3e5293e2afeacd910bc593b3aab2baabf87808b81c934f877"
        "08557e3710e2674013d5eb590c83f4628580d27114d1b61c5e6e6a335389d456"
        "e247f4b81a8658d0a5dcf23ac8bd867a1f25297154abf06ce9954b4db5bfc063"
        "0473d985f5059cd909516ad6897739f3611fece7a6c2ddce9c8f418614ff2c64"
        "1143e6e238ae15e953b081d31a35b985521d3e9651d7b3722dccfb0478dcda36"
        "93a7b8be0d69757591415188c12a1dd99c53c71afa752594b5edb3c5cc64bd6f"
        "4daf681afe17d4c1c48c82ef5b1c7106972503e9def3fe93f2df77bec5b580a6"
        "19ff16b53609c3e0fc74719db7604d3d5766b14a08be33543c86e219dd09832e"
        "ebeb4b8a13f78fe34a1c51222935cc4bcf05717a36621b432174c70977f7188a"
        "cb2e373dcdffcc719019fd148ef263fc2172d1002b800cc5c2395224ef23baf4"
        "4ad51bd6474071ab01000100"
    )),
    "GFAK":  bytes.fromhex(( # Geofence Auth Key v1; published 2017-06-27 by Freek van Tienen
        "400000009b57a8886dc93e041e14808e38d810376d976948e8784b4ac0464881"
        "fcc3ab99c61275391ec963ebd58e3d6a4ec460fc1ae1db270d9cf870fc879e63"
        "3b7199e6a2f4872efafc1df27374b30219353f21d8972e75feb5040a50b2482f"
        "256591df63c6aa56a63306b296ce118fb43a2e1592a35a4579044913a47fa1c6"
        "843ffa057fb41b7d09e4a95d218abc39c66ce2968625e8a84265fef951bab8aa"
        "23b2859fdffc26426ace8dc93fdd4c6384f5687440dd3bc8c7189ed6d463a9b5"
        "468f4d70d54dfd76e680adc8ff84c394416e7d1f3a2378f993efc48a29995acd"
        "1758300674a270c30ceacc1df68a3f52ca6712e8eabacf44f10519b9e3203190"
        "c4e8e8a9bf87f1c9492838f0e7a42c665173144d03d475f1d94794937bb2da80"
        "97b6ced0f9d370aa578aa92c297a19cd5a0854e97cf5a9d35f6645819a160718"
        "f6c20702d35d4240ae9b0d2484065973890eddb4a8b4be19a8cdd7cc52557107"
        "a65d2fc1bfe3c87a165d68ad2f5901390141c0fbf1aef7b2a89edd7507579b64"
        "8387b94ebae2f15c96fe1e5ecff8cc85ce73a6f67cd7260bc7389807ecbaedba"
        "0593168a03eebb4805fcc2b5b72b16e3fd8e9762fc7be10b7485d98d0986a813"
        "d777fea808246d7e1a2a598717ddddc251013d68785e308e36d462139fd3a06a"
        "d0c7493b1a1a9582ded7965588fd395556ea9113a8147c47edafe45a30a8b7da"
        "ce0ded9e4732938001000100"
    )),
    "SLAK-2025-08": # Slack / Drone Security community 3072-bit Auth Key; generated 2025-08-12 by Mefistotelis
"""-----BEGIN PRIVATE KEY-----
MIIG/AIBADANBgkqhkiG9w0BAQEFAASCBuYwggbiAgEAAoIBgQDEd5Q3hTUj/kUt
491/UnZjqy97IGRP1z7gNFLgEtJcSHWT04mwVR4vPb+Qu9FV2WRSOBKZK5bwMVBZ
d0lqahyUm4mWYk7peAFOjRvGXuOkdGdapNBorqB0F+xLEcvrZRzAxjW7+ucJ3Mdd
YxwmH1swl7fArt1ChLC9rzamEM9VGH26vQ59JJvg/La0EtCqSwLmWnnuGUHnZdwp
6uLd58SGg3F8aEs4Msd5jfqA7GUpEonxiHj0nnW/csnOlV2jISdxZ3ObVyU3cM3H
yOsmFgyunE7Cm6wTXFl1bfPHt78fgM1aR1CdQEYbXxr8Ag0iK6Vu0UPD2PcLQslN
C5Z2TyGGv/v8sYh4aiiFdweqmoPvc3Nw7isSpQhUogAmlSFBjJC0ammFnoPPzI1U
H+ZuftZBTHqB5kVZMObeUxkh1yDxlaFSwbMCXFThuhejvD5ltQfhPnXdXAleaqxe
C1KPNQB0KLC+tA52LEPJNrd5F6aE7ck2vNfTsUjItCnMugnMBhkCAwEAAQKCAYAP
M619SkpdWZxiu6H06x2MAr/uyAfbAa20zXeoLOyoBVdLs++QfFWUlDORcGb3PJX9
oqcVwQCx3y73bTp6CHHjsdFImJzAhe+b82E1zTvSCsvAgMY7g1+Y/Azllh/wO+eo
pu2beQONiM7IVBXmgUCeFu858o3eSsQeOUOCQAS68eUwoNZRKpcBJqzAbEBHHPzB
dDjBCqVF0WTivXEGeJuFSQBr/unrFErJBgpfFWuSbQPNc6DgVK6JvMkOuhH/wF3Z
PLWHT3f9q4ipsljMVtFHUF8CtVoGdLFVc0g1SpavCzFqerse2BByvrGPH08/IHW5
5t8y0WMm4v7kMEj6YRPBLvGHmu/Su9yZZS80eaflyq7MZWItr0imkZVDpHf7j80C
SgaperKSrt0XJO4v/yTtGpVfp5MZI450f0JqSPiYNHLMWUXoBS64rHhtOfPibVmB
h8fx5/YDLa2XFdG/peA0AFvHFteWooDAXMUz/HFiR9B4XMpB4/X49VPLVmf3+90C
gcEA4ERKSSB1c2VzIGVuY3J5cHRpb24gdG8gaGlkZSBHUEwgdmlvbGF0aW9ucyDS
wu3cyLPtEnltbyXEg8svcpVZKPbhxUvVB98KaQXsGEinPmDyWf7q1vJUBZRCb95X
toZ8UVB7Ywx68j+IXklRENemwZim+ihLRHeePNReZLgIzTaAKwA0YBO6AVV3DcO8
70ofWMrpptrV/5IVx1SnPLPhgxdPVI6c75aCKqyxazgPT3Boyg7FleORzii1uhtV
1zkzAoHBAOBESkkgdXNlcyBlbmNyeXB0aW9uIHRvIGhpZGUgR1BMIHZpb2xhdGlv
bnMg0XIv9XWrzAgF7nYXk+WDYpbHwn9FaAigVzk61SZl3sGuE3F8Fc8Wf29EvDEO
DWpLyC2w/JriJhhnuiSb7F/m+UaQxmFjB3ciwPLRCAJ80MW8DW5G2NK9Fvorlxj5
mRRCqOvUXvj2urlCwdOt/f15/zOgrislSDNxFV6y3ZgAICqQ0Xr+uh/H8BSZKzHo
3BW9YZk7gwKBwFC/pfOwkTmMhKhcfSOnexxHfhMWFu91d7jAgdp7hdHepy2bhvgC
GvU/nwgrAFgZZw6I4kptmD6V3a0KgroCFklOoznztO+RmmD4NesEddta8sf+pjXg
qOodWNKIvxJEWAy7KsIeI0KIJ6SzR1IGI8+/FBgsW/V6EGqcmKQxM1IYVoulFjal
w6ppSGWXXbbW/HRvEzP1xWmxAtBzpYeQyRj3UqQCeXU2vwV4iqUtWS3kLobaTMBM
YRpWxCAPaZgFywKBwFpaqSM1NJy9btjKhOMEJ/EqtZ/zWpgOfZwTeiNUEedEBIAw
knez+9bO0k0IF9pNgDNcd+NzoFNrxGZfvMTKzo3ARN3U289u6JmDyW921taOC6tX
gRgvNTL+WmFNDuV5vQwZuQd0IwbE20L4J85KXeK2pzdUhTBPD08RQnun/DFF0e11
yWAZV9L0HLyQ7sW01l6v6SLixnymSQJquGrwfbtcVe6DzPxOTAEFa/A6UGuhXROY
1h02aLS/AIyxtDSsSQKBwHT1sGvf+v/sia2YHNsldhh/Ns/gl9m/IMKddAtoZrVX
lNooE2/t87AmlHf4LeWkpKJPpKD5EvS7gWt/26+6sWxA/i6dr2CBEIka2GpjkWTt
jmhDCfzkYu3mqNZ18y7l3aVl2CawHldAarIVgrG3EbhFbSyl+02Y2VBlijXMGwH1
39U0Wxb3wHBoEWDF4sY8+EjxjPsBfJ3w7ihs4f0xJVakIyftW0MLSWybVcu48d2/
fRjYGfo9Qf7ehajLfx2tyA==
-----END PRIVATE KEY-----""",
    "SLAK-2018-01": # Slack / Drone Security community 2048-bit Auth Key; generated 2018-01-19 by Jan Dumon
"""-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7AF5tZo4gtcUG
n//Vmk8XnDn2LadzEjZhTbs9h0X674aBqsri+EXPU+oBvpNvoyeisfX0Sckcg2xI
D6CUQJeUD4PijT9tyhis2PRU40xEK7snEecAK25PMo12eHtFYZN8eZVeySmnlNyU
bytlUrXEfRXXKzYq+cHVlOS2IQo2OXptWB4Ovd05C4fgi4DFblIBVjE/HzW6WJCP
IDf53bnzxXW0ZTH2QGdnQVe0uYT5Bvjp8IU3HRSy1pLZ35u9f+kVLnLpRRhlHOmt
xipIl1kxSGGkBkJJB76HdtcoOJC/O95Fl/qxSKzHjlg7Ku/gcUxmMZfvBi6Qih78
krJW0A+zAgMBAAECggEBALYZbtqj8qWBvGJuLkiIYprARGUpIhXZV2E7u6j38Lqi
w13Dvpx1Xi2+LnMSbSpaO/+fwr3nmFMO28P0i8+ycqj4ztov5+N22L6A6rU7Popn
93DdaxBsOpgex0jlnEz87w1YrI9H3ytUt9RHyX96ooy7rigA6VfCLPJacrm0xOf1
OIoJeMnGTeMSQlAFR+JzU5qdHHTcWi1WFNekzBgmxIXp6zZUkep/9+mxD7V8kGT2
MsJ/6IICe4euHA9lCpctYOPEs48yZBDljQfKD5FxVMUWBbXOhoCff99HeuW/4uVj
AO2mFp293nnGIV0Ya5PyDtGd+w/n8kcehFcfbfTvzZkCgYEA4woDn+WBXCdAfxzP
yUnMXEHB6189R9FTzoDwv7q3K48gH7ptJo9gq0+eycrMjlIGRiIkgyuukXD4FHvk
kkYoQ51Xgvo6eTpADu1CffwvyTi/WBuaYqIBH/HMUvFOLZu/jmSEsusXMTDmZxb+
Wpox17h1qMtNlyIqOBLyHcmTsy8CgYEA0trrk6kwmZC2IjMLswX9uSc5t3CYuN6V
g8OsES/68jmJxPYZTj0UidXms5P+V1LauFZelBcLaQjUSSmh1S95qYwM5ooi5bjJ
HnVH/aaIJlKH2MBqMAkBx6EtXqzo/yqyyfEZvt8naM8OnqrKrvxUCfdVx0yf7M7v
wECxxcgOGr0CgYBo198En781BwtJp8xsb5/nmpYqUzjBSXEiE3kZkOe1Pcrf2/87
p0pE0efJ19TOhCJRkMK7sBhVIY3uJ6hNxAgj8SzQVy1ZfgTG39msxCBtE7+IuHZ6
xcUvM0Hfq38moJ286747wURcevBq+rtKq5oIvC3ZXMjf2e8VJeqYxtVmEQKBgAhf
75lmz+pZiBJlqqJKq6AuAanajAZTuOaJ4AyytinmxSUQjULBRE6RM1+QkjqPrOZD
b/A71hUu55ecUrQv9YoZaO3DMM2lAD/4coqNkbzL7F9cjRspUGvIaA/pmDuCS6Wf
sOEW5e7QwojkybYXiZL3wu1uiq+SLI2bRDRR1NWVAoGANAp7zUGZXc1TppEAXhdx
jlzAas7J21vSgjyyY0lM3wHLwXlQLjzl3PgIAcHEyFGH1Vo0w9d1dPRSz81VSlBJ
vzP8A7eBQVSGj/N5GXvARxUswtD0vQrJ3Ys0bDSVoiG4uLoEFihIN0y5Ln+6LZJQ
RwjPBAdCSsU/99luMlK77z0=
-----END PRIVATE KEY-----""",

}


def eprint(*args, **kwargs):
    print(*args, file=sys.stderr, **kwargs)


class PlainCopyCipher:
    def encrypt(self, plaintext):
        return plaintext

    def decrypt(self, ciphertext):
        return ciphertext


class ImgPkgHeader(LittleEndianStructure):
    _pack_ = 1
    _fields_ = [
        ('magic', c_char * 4),              # 0 'IM*H'
        ('header_version', c_uint),         # 4
        ('size', c_uint),                   # 8
        ('reserved', c_ubyte * 4),          # 12
        ('header_size', c_uint),            # 16 Length of this header and following chunk headers
        ('signature_size', c_uint),         # 20 Length of RSA signature located after chunk headers
        ('payload_size', c_uint),           # 24 Length of the area after signature which contains data of all chunks
        ('target_size', c_uint),            # 28
        ('os', c_ubyte),                    # 32
        ('arch', c_ubyte),                  # 33
        ('compression', c_ubyte),           # 34
        ('anti_version', c_ubyte),          # 35
        ('auth_alg', c_uint),               # 36
        ('auth_key', c_char * 4),           # 40 Auth key identifier
        ('enc_key', c_char * 4),            # 44 Encryption key identifier
        ('scram_key', c_ubyte * 16),        # 48 Encrypted Scramble key; used in versions > 0
        ('name', c_char * 32),              # 64 Target Module name
        ('type', c_char * 4),               # 96 Target Module type identifier; used in versions > 1
        ('version', c_uint),                # 100
        ('date', c_uint),                   # 104
        ('encr_cksum', c_uint),             # 108 Checksum of encrypted data; used in versions > 1
        ('reserved2', c_ubyte * 16),        # 112
        ('userdata', c_char * 16),          # 128
        ('entry', c_ubyte * 8),             # 144
        ('plain_cksum', c_uint),            # 152 Checksum of decrypted (plaintext) data; used in versions > 1
        ('chunk_num', c_uint),              # 156 Amount of chunks
        ('payload_digest', c_ubyte * 32),   # 160 SHA256 of the payload
    ]                                       # 192 is the end; chunk headers start after that

    def get_format_version(self):
        if self.magic != bytes("IM*H", "utf-8"):
            return 0
        if self.header_version == 0x0000:
            return 2016
        elif self.header_version == 0x0001:
            return 2017
        elif self.header_version == 0x0002:
            return 2018
        else:
            return 0

    def set_format_version(self, ver):
        if ver == 2016:
            self.magic = bytes("IM*H", "utf-8")
            self.header_version = 0x0000
        elif ver == 2017:
            self.magic = bytes("IM*H", "utf-8")
            self.header_version = 0x0001
        elif ver == 2018:
            self.magic = bytes("IM*H", "utf-8")
            self.header_version = 0x0002
        else:
            raise ValueError("Unsupported image format version.")

    def update_payload_size(self, payload_size):
        self.payload_size = payload_size
        self.target_size = self.header_size + self.signature_size + self.payload_size
        self.size = self.target_size

    def dict_export(self):
        d = OrderedDict()
        for (varkey, vartype) in self._fields_:
            if varkey.startswith('unk'):
                continue
            v = getattr(self, varkey)
            if isinstance(v, Array) and v._type_ == c_ubyte:
                d[varkey] = bytes(v)
            else:
                d[varkey] = v
        varkey = 'name'
        d[varkey] = d[varkey].decode("utf-8")
        varkey = 'auth_key'
        d[varkey] = d[varkey].decode("utf-8")
        varkey = 'enc_key'
        d[varkey] = d[varkey].decode("utf-8")
        varkey = 'type'
        d[varkey] = d[varkey].decode("utf-8")
        return d

    def ini_export(self, fp):
        d = self.dict_export()
        fp.write("# DJI Firmware Signer main header file.\n")
        fp.write(strftime("# Generated on %Y-%m-%d %H:%M:%S\n", gmtime()))
        varkey = 'name'
        fp.write("{:s}={:s}\n".format(varkey, d[varkey]))
        varkey = 'pkg_format'
        fp.write("{:s}={:d}\n".format(varkey, self.get_format_version()))
        varkey = 'version'
        fp.write("{:s}={:02d}.{:02d}.{:02d}.{:02d}\n".format(varkey,
          (d[varkey] >> 24) & 255, (d[varkey] >> 16) & 255, (d[varkey] >> 8) & 255, (d[varkey]) & 255))
        varkey = 'anti_version'
        fp.write("{:s}={:02d}.{:02d}.{:02d}.{:02d}\n".format(varkey,
          (d[varkey] >> 24) & 255, (d[varkey] >> 16) & 255, (d[varkey] >> 8) & 255, (d[varkey]) & 255))
        varkey = 'date'
        fp.write("{:s}={:s}\n".format(varkey, strftime("%Y-%m-%d", strptime("{:x}".format(d[varkey]), '%Y%m%d'))))
        varkey = 'enc_key'
        fp.write("{:s}={:s}\n".format(varkey, d[varkey]))
        varkey = 'auth_alg'
        fp.write("{:s}={:d}\n".format(varkey, d[varkey]))
        varkey = 'auth_key'
        fp.write("{:s}={:s}\n".format(varkey, d[varkey]))
        varkey = 'os'
        fp.write("{:s}={:d}\n".format(varkey, d[varkey]))
        varkey = 'arch'
        fp.write("{:s}={:d}\n".format(varkey, d[varkey]))
        varkey = 'compression'
        fp.write("{:s}={:d}\n".format(varkey, d[varkey]))
        varkey = 'type'
        fp.write("{:s}={:s}\n".format(varkey, d[varkey]))
        varkey = 'userdata'
        fp.write("{:s}={:s}\n".format(varkey, d[varkey].decode("utf-8"))) # not sure if string or binary
        varkey = 'entry'
        fp.write("{:s}={:s}\n".format(varkey, ''.join("{:02X}".format(x) for x in d[varkey])))
        #varkey = 'scram_key' # we will add the key later, as this one is encrypted
        #fp.write("{:s}={:s}\n".format(varkey,"".join("{:02X}".format(x) for x in d[varkey])))

    def __repr__(self):
        d = self.dict_export()
        from pprint import pformat
        return pformat(d, indent=0, width=160)


class ImgChunkHeader(LittleEndianStructure):
    _pack_ = 1
    _fields_ = [
        ('id', c_char * 4),          # 0
        ('offset', c_uint),          # 4
        ('size', c_uint),            # 8
        ('attrib', c_uint),          # 12
        ('address', c_ulonglong),    # 16
        ('reserved', c_ubyte * 8),   # 24
    ]                                # 32 is the end

    def dict_export(self):
        d = OrderedDict()
        for (varkey, vartype) in self._fields_:
            if varkey.startswith('unk'):
                continue
            v = getattr(self, varkey)
            if isinstance(v, Array) and v._type_ == c_ubyte:
                d[varkey] = bytes(v)
            else:
                d[varkey] = v
        varkey = 'id'
        d[varkey] = d[varkey].decode("utf-8")
        return d

    def ini_export(self, fp):
        d = self.dict_export()
        fp.write("# DJI Firmware Signer chunk header file.\n")
        fp.write(strftime("# Generated on %Y-%m-%d %H:%M:%S\n", gmtime()))
        varkey = 'id'
        fp.write("{:s}={:s}\n".format(varkey,d[varkey]))
        varkey = 'attrib'
        fp.write("{:s}={:04X}\n".format(varkey,d[varkey]))
        #varkey = 'offset'
        #fp.write("{:s}={:04X}\n".format(varkey,d[varkey]))
        varkey = 'address'
        fp.write("{:s}={:08X}\n".format(varkey,d[varkey]))

    def __repr__(self):
        d = self.dict_export()
        from pprint import pformat
        return pformat(d, indent=0, width=160)


class ImgRSAPublicKey64(LittleEndianStructure):
    _pack_ = 1
    _fields_ = [
        ('len', c_int),      # 0: Length of n[] in number of uint32_t
        ('n0inv', c_uint),   # 4: -1 / n[0] mod 2^32
        ('n', c_uint * 64),  # 8: modulus as little endian array
        ('rr', c_uint * 64), # 264: R^2 as little endian array
        ('exponent', c_int), # 520: 3 or 65537
    ]

class ImgRSAPublicKey96(LittleEndianStructure):
    _pack_ = 1
    _fields_ = [
        ('len', c_int),      # 0: Length of n[] in number of uint32_t
        ('n0inv', c_uint),   # 4: -1 / n[0] mod 2^32
        ('n', c_uint * 96),  # 8: modulus as little endian array
        ('rr', c_uint * 96), # 264: R^2 as little endian array
        ('exponent', c_int), # 520: 3 or 65537
    ]

def raise_or_warn(po, ex):
    """ Raise exception, unless force-continue parameter was used.
    """
    if (po.force_continue):
        eprint("{:s}: Warning: {:s} Continuing anyway.".format(po.sigfile,str(ex)))
    else:
        raise ex


def combine_int_array(int_arr, bits_per_entry):
    """ Makes one big numer out of an array of numbers.

    Allows to make pythonic big number out of little endian number stored in parts
    as a list.
    """
    ans = 0
    for i, val in enumerate(int_arr):
        ans += (val << i*bits_per_entry)
    return ans


def get_key_data(po, pkghead, enc_k_fourcc):
    """ Returns encryption/authentication key array for given FourCC.

    Accepts both string and variants of bytes.
    """
    if hasattr(enc_k_fourcc, 'decode'):
        enc_k_str = enc_k_fourcc.decode("utf-8")
    else:
        enc_k_str = str(enc_k_fourcc)
    enc_k_select = None

    for kstr in po.key_select:
        if enc_k_str == kstr[:4]:
            enc_k_select = kstr
            break

    key_list = []
    if enc_k_select is None:
        if enc_k_str in keys:
            enc_k_select = enc_k_str
        else:
            for kstr in keys:
                if enc_k_str == kstr[:4]:
                    key_list.append(kstr)

    if enc_k_select is not None:
        # Key selection was already made
        pass
    elif len(key_list) == 1:
        # There is only one key to choose from
        enc_k_select = key_list[0]
    elif len(key_list) > 1:
        # We have multiple matching keys; we do not have enough information to auto-choose correct one
        # (the key needs to be selected based of FW package version, we only have FW module version)
        enc_k_select = key_list[0]
        if (po.show_multiple_keys_warn):
            eprint("{}: Warning: '{:s}' matches multiple keys; using first, '{:s}'"
              .format(po.sigfile, enc_k_str, enc_k_select))
            eprint("{}: Key choices: {:s}".format(po.sigfile,", ".join(key_list)))
            po.show_multiple_keys_warn = False

    if enc_k_select in keys.keys():
        enc_key = keys[enc_k_select]
    else:
        enc_key = None
    return enc_key


def imah_get_crypto_params(po, pkghead):
    # Get the encryption key
    enc_k_str = pkghead.enc_key.decode("utf-8")
    if enc_k_str != '':
        enc_key = get_key_data(po, pkghead, enc_k_str)
    else:
        enc_key = bytes()
    if enc_key is None:
        eprint("{}: Warning: Cannot find enc_key '{:s}'".format(po.sigfile,enc_k_str))
        return (None, None, None)
    # Prepare initial values for AES
    if len(enc_key) == 0:
        crypt_mode = AES.MODE_CBC
        crypt_key = enc_key
        crypt_iv = bytes(pkghead.scram_key)
    elif pkghead.header_version == 2:
        if (po.verbose > 3):
            print("Key encryption key:\n{:s}".format(' '.join("{:02X}".format(x) for x in enc_key)))
        crypt_mode = AES.MODE_CTR
        cipher = AES.new(enc_key, AES.MODE_ECB)
        if (po.verbose > 3):
            print("Encrypted Scramble key:\n{:s}".format(' '.join("{:02X}".format(x) for x in pkghead.scram_key)))
        crypt_key = cipher.decrypt(bytes(pkghead.scram_key))
        # For CTR mode, 12 bytes of crypt_iv will be interpreted as nonce, and remaining 4 will be initial value of counter
        crypt_iv = bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    elif pkghead.header_version == 1:
        if (po.verbose > 3):
            print("Key encryption key:\n{:s}".format(' '.join("{:02X}".format(x) for x in enc_key)))
        crypt_mode = AES.MODE_CBC
        cipher = AES.new(enc_key, AES.MODE_CBC, bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]))
        if (po.verbose > 3):
            print("Encrypted Scramble key:\n{:s}".format(' '.join("{:02X}".format(x) for x in pkghead.scram_key)))
        crypt_key = cipher.decrypt(bytes(pkghead.scram_key))
        crypt_iv = bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
    else:
        crypt_mode = AES.MODE_CBC
        crypt_key = enc_key
        crypt_iv = bytes(pkghead.scram_key)
    return (crypt_key, crypt_mode, crypt_iv)


def imah_get_auth_params(po, pkghead):
    # Get the key
    auth_k_str = pkghead.auth_key.decode("utf-8")
    auth_key_data = get_key_data(po, pkghead, auth_k_str)
    if auth_key_data is None:
        eprint("{}: Warning: Cannot find auth_key '{:s}'".format(po.sigfile,auth_k_str))
        return (None)
    if isinstance(auth_key_data, str):
        auth_key = RSA.importKey(auth_key_data)
    elif len(auth_key_data) == sizeof(ImgRSAPublicKey64):
        auth_key_struct = ImgRSAPublicKey64()
        memmove(addressof(auth_key_struct), auth_key_data, sizeof(auth_key_struct))
        auth_key_n = combine_int_array(auth_key_struct.n, 32)
        auth_key = RSA.construct( (auth_key_n, auth_key_struct.exponent, ) )
    elif len(auth_key_data) == sizeof(ImgRSAPublicKey96):
        auth_key_struct = ImgRSAPublicKey96()
        memmove(addressof(auth_key_struct), auth_key_data, sizeof(auth_key_struct))
        auth_key_n = combine_int_array(auth_key_struct.n, 32)
        auth_key = RSA.construct( (auth_key_n, auth_key_struct.exponent, ) )
    else:
        eprint("{}: Warning: Unrecognized format of auth_key '{:s}'".format(po.sigfile,auth_k_str))
        return (None)
    return (auth_key)


def imah_compute_checksum(po, buf, start = 0):
    cksum = start
    for i in range(0, len(buf) // 4):
        v = int.from_bytes(buf[i*4:i*4+4], byteorder='little')
        cksum += v
    # last dword
    i = len(buf) // 4
    if i*4 < len(buf):
        last_buf = buf[i*4:i*4+4] + bytes(3 * [0])
        v = int.from_bytes(last_buf[:4], byteorder='little')
        cksum += v
    return (cksum) & ((2 ** 32) - 1)


def imah_write_fwsig_head(po, pkghead, minames):
    fname = "{:s}_head.ini".format(po.mdprefix)
    fwheadfile = open(fname, "w")
    pkghead.ini_export(fwheadfile)
    # Prepare initial values for AES
    if pkghead.header_version == 0: # Scramble key is used as initial vector
        fwheadfile.write("{:s}={:s}\n".format('scramble_iv',' '.join("{:02X}".format(x) for x in pkghead.scram_key)))
    else:
        crypt_key, _, _ = imah_get_crypto_params(po, pkghead)
        if crypt_key is None: # Scramble key is used, but we cannot decrypt it
            eprint("{}: Warning: Storing encrypted scramble key due to missing crypto config.".format(po.sigfile))
            fwheadfile.write("{:s}={:s}\n".format('scramble_key_encrypted',' '.join("{:02X}".format(x) for x in pkghead.scram_key)))
        else: # Store the decrypted scrable key
            fwheadfile.write("{:s}={:s}\n".format('scramble_key',' '.join("{:02X}".format(x) for x in crypt_key)))
    # Store list of modules/chunks to include
    fwheadfile.write("{:s}={:s}\n".format('modules',' '.join(minames)))
    fwheadfile.close()


def imah_read_fwsig_head(po):
    pkghead = ImgPkgHeader()
    fname = "{:s}_head.ini".format(po.mdprefix)
    parser = configparser.ConfigParser()

    with open(fname, "r") as lines:
        lines = itertools.chain(("[asection]",), lines)  # This line adds section header to ini
        parser.read_file(lines)
    # Set magic fields properly
    pkgformat = int(parser.get("asection", "pkg_format"))
    pkghead.set_format_version(pkgformat)
    # Set the rest of the fields
    pkghead.name = bytes(parser.get("asection", "name"), "utf-8")
    pkghead.userdata = bytes(parser.get("asection", "userdata"), "utf-8")
    # The only person at Dji who knew how to store dates must have been fired
    date_val = strptime(parser.get("asection", "date"),"%Y-%m-%d")
    pkghead.date = (
        ((date_val.tm_year // 1000) << 28) |
        (((date_val.tm_year % 1000) // 100) << 24) |
        (((date_val.tm_year % 100) // 10) << 20) |
        ((date_val.tm_year % 10) << 16) |
        ((date_val.tm_mon // 10) << 12) |
        ((date_val.tm_mon % 10) << 8) |
        ((date_val.tm_mday // 10) << 4) |
        (date_val.tm_mday % 10)
    )
    version_s = parser.get("asection", "version")
    version_m = re.search('(?P<major>[0-9]+)[.](?P<minor>[0-9]+)[.](?P<build>[0-9]+)[.](?P<rev>[0-9]+)', version_s)
    pkghead.version = (
        ((int(version_m.group("major"), 10) & 0xff) << 24) +
        ((int(version_m.group("minor"), 10) & 0xff) << 16) +
        ((int(version_m.group("build"), 10) & 0xff) << 8) +
        ((int(version_m.group("rev"), 10) & 0xff))
    )
    anti_version_s = parser.get("asection", "anti_version")
    anti_version_m = re.search('(?P<major>[0-9]+)[.](?P<minor>[0-9]+)[.](?P<build>[0-9]+)[.](?P<rev>[0-9]+)', anti_version_s)
    pkghead.anti_version = (
        ((int(anti_version_m.group("major"), 10) & 0xff) << 24) +
        ((int(anti_version_m.group("minor"), 10) & 0xff) << 16) +
        ((int(anti_version_m.group("build"), 10) & 0xff) << 8) +
        ((int(anti_version_m.group("rev"), 10) & 0xff))
    )
    pkghead.enc_key = bytes(parser.get("asection", "enc_key"), "utf-8")
    pkghead.auth_key = bytes(parser.get("asection", "auth_key"), "utf-8")
    pkghead.auth_alg = int(parser.get("asection", "auth_alg"))
    pkghead.os = int(parser.get("asection", "os"))
    pkghead.arch = int(parser.get("asection", "arch"))
    pkghead.compression = int(parser.get("asection", "compression"))
    pkghead.type = bytes(parser.get("asection", "type"), "utf-8")
    entry_bt = bytes.fromhex(parser.get("asection", "entry"))
    pkghead.entry = (c_ubyte * len(entry_bt)).from_buffer_copy(entry_bt)

    if po.random_scramble:
        scramble_needs_encrypt = (pkghead.header_version != 0)
        scramble_key = os.urandom(16)
        pkghead.scram_key = (c_ubyte * len(scramble_key)).from_buffer_copy(scramble_key)

    elif pkghead.header_version == 0: # Scramble key is used as initial vector
        scramble_needs_encrypt = False
        scramble_iv = bytes.fromhex(parser.get("asection", "scramble_iv"))
        pkghead.scram_key = (c_ubyte * len(scramble_iv)).from_buffer_copy(scramble_iv)

    else: # Scrable key should be encrypted
        if parser.has_option("asection", "scramble_key"):
            scramble_needs_encrypt = True
            scramble_key = bytes.fromhex(parser.get("asection", "scramble_key"))
        else: # Maybe we have pre-encrypted version?
            scramble_needs_encrypt = False
            scramble_key = bytes.fromhex(parser.get("asection", "scramble_key_encrypted"))

        if scramble_key is not None:
            if len(scramble_key) > 0:
                pkghead.scram_key = (c_ubyte * len(scramble_key)).from_buffer_copy(scramble_key)
        else:
            eprint("{}: Warning: Scramble key not found in header and not set to ramdom; zeros will be used."
              .format(po.sigfile))

    minames_s = parser.get("asection", "modules")
    minames = minames_s.split(' ')
    pkghead.chunk_num = len(minames)
    pkghead.header_size = sizeof(pkghead) + sizeof(ImgChunkHeader)*pkghead.chunk_num
    pkghead.signature_size = 384 # Depends on auth key length - just storing plausible value now
    pkghead.update_payload_size(0)

    del parser

    if scramble_needs_encrypt:
        # Get the encryption key
        enc_k_str = pkghead.enc_key.decode("utf-8")
        enc_key = get_key_data(po, pkghead, enc_k_str)
        if enc_key is None:
            eprint("{}: Warning: Cannot find enc_key '{:s}'; scramble key left unencrypted."
              .format(po.sigfile,enc_k_str))
        else:
            cipher = AES.new(enc_key, AES.MODE_CBC, bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]))
            crypt_key_enc = cipher.encrypt(bytes(pkghead.scram_key))
            pkghead.scram_key = (c_ubyte * 16)(*list(crypt_key_enc))

    return (pkghead, minames, pkgformat)


def imah_write_fwentry_head(po, i, e, miname, can_decrypt):
    fname = "{:s}_{:s}.ini".format(po.mdprefix,miname)
    fwheadfile = open(fname, "w")
    e.ini_export(fwheadfile)
    if not can_decrypt: # If we're exporting without decryption, we must retain decrypted size
        fwheadfile.write("{:s}={:s}\n".format('size',"{:d}".format(e.size)))
    fwheadfile.close()


def imah_read_fwentry_head(po, i, miname):
    chunk = ImgChunkHeader()
    fname = "{:s}_{:s}.ini".format(po.mdprefix,miname)
    parser = configparser.ConfigParser()
    with open(fname, "r") as lines:
        lines = itertools.chain(("[asection]",), lines)  # This line adds section header to ini
        parser.read_file(lines)
    id_s = parser.get("asection", 'id')
    chunk.id = bytes(id_s, "utf-8")
    attrib_s = parser.get("asection", 'attrib')
    chunk.attrib = int(attrib_s, 16)
    size_s = parser.get("asection", 'size',fallback="0")
    chunk.size = int(size_s,0)
    #offset_s = parser.get("asection", 'offset')
    #chunk.offset = int(offset_s, 16)
    address_s = parser.get("asection", 'address')
    chunk.address = int(address_s, 16)
    del parser
    return (chunk)


def imah_unsign(po, fwsigfile):

    # Decode the image header
    pkghead = ImgPkgHeader()
    if fwsigfile.readinto(pkghead) != sizeof(pkghead):
        raise EOFError("Could not read signed image file header.")

    # Check the magic
    pkgformat = pkghead.get_format_version()
    if pkgformat == 0:
        raise_or_warn(po, ValueError("Unexpected magic value in main header; input file is not a signed image."))

    if pkghead.size != pkghead.target_size:
        eprint("{}: Warning: Header field 'size' is different that 'target_size'; the tool is not designed to handle this."
          .format(fwsigfile.name))

    if not all(v == 0 for v in pkghead.reserved):
        eprint("{}: Warning: Header field 'reserved' is non-zero; the tool is not designed to handle this."
          .format(fwsigfile.name))

    if not all(v == 0 for v in pkghead.reserved2):
        eprint("{}: Warning: Header field 'reserved2' is non-zero; the tool is not designed to handle this."
          .format(fwsigfile.name))

    if pkgformat < 2018:
        if pkghead.encr_cksum != 0:
            eprint("{}: Warning: Header field 'encr_cksum' is non-zero; this is only allowed in newer formats."
              .format(fwsigfile.name))

        if pkghead.plain_cksum != 0:
            eprint("{}: Warning: Header field 'plain_cksum' is non-zero; this is only allowed in newer formats."
              .format(fwsigfile.name))

    if (po.verbose > 0):
        print("{}: Unpacking image...".format(fwsigfile.name))
    if (po.verbose > 1):
        print(pkghead)

    # Read chunk headers of the image
    chunks = []
    for i in range(0, pkghead.chunk_num):
        chunk = ImgChunkHeader()
        if fwsigfile.readinto(chunk) != sizeof(chunk):
            raise EOFError("Could not read signed image chunk {:d} header.".format(i))
        chunks.append(chunk)

    # Compute header hash and checksum; for checksum, we need a header without checksum stored
    pkghead_nosum = copy(pkghead)
    pkghead_nosum.encr_cksum = 0
    checksum_enc = imah_compute_checksum(po, bytes(pkghead_nosum))
    header_digest = SHA256.new()
    header_digest.update(bytes(pkghead))
    for i, chunk in enumerate(chunks):
        header_digest.update(bytes(chunk))
        checksum_enc = imah_compute_checksum(po, bytes(chunk), checksum_enc)
    if (po.verbose > 2):
        print("Computed header checksum 0x{:08X} and digest:\n{:s}"
          .format(checksum_enc, ' '.join("{:02X}".format(x) for x in header_digest.digest())))

    # 2048 bit key (and therefore signature) length - used since introduction of IMaH until 2022 (header_ver=1,2)
    # 3072 bit key (and therefore signature) length - used since wm260,zv900 in 2022 (header_ver=2)
    if pkghead.signature_size != 256 and pkghead.signature_size != 384:
        raise_or_warn(po, ValueError("Signed image file head signature has unexpected size."))
    head_signature = fwsigfile.read(pkghead.signature_size)
    if len(head_signature) != pkghead.signature_size:
        raise EOFError("Could not read signature of signed image file head.")

    auth_key = imah_get_auth_params(po, pkghead)

    if auth_key is None:
        raise_or_warn(po, ValueError("Image file head signature verification will fail due to no auth key."))
    elif auth_key.size_in_bytes() != len(head_signature):
        raise_or_warn(po, ValueError("Image file head signature does not match the length of auth key."))

    try:
        if pkgformat >= 2018:
            mgf = lambda x, y: pss.MGF1(x, y, SHA256)
            salt_bytes = header_digest.digest_size
            header_signer = pss.new(auth_key, mask_func=mgf, salt_bytes=salt_bytes)
            # The PSS signer does not return value, just throws exception of a fail
            header_signer.verify(header_digest, head_signature)
            signature_match = True
        else:
            header_signer = PKCS1_v1_5.new(auth_key)
            signature_match = header_signer.verify(header_digest, head_signature)
    except Exception as ex:
        print("{}: Warning: Image file head signature verification caused cryptographic exception: {}"
          .format(fwsigfile.name, str(ex)))
        signature_match = False
    if signature_match:
        if (po.verbose > 1):
            print("{}: Image file head signature verification passed.".format(fwsigfile.name))
    else:
        raise_or_warn(po, ValueError("Image file head signature verification failed."))

    # Finish computing encrypted data checksum; cannot do that during decryption as we would
    # likely miss some padding, which is also included in the checksum
    remain_enc_n = pkghead.payload_size
    while remain_enc_n > 0:
        copy_buffer = fwsigfile.read(min(1024 * 1024, remain_enc_n))
        checksum_enc = imah_compute_checksum(po, copy_buffer, checksum_enc)
        remain_enc_n -= 1024 * 1024
    checksum_enc = (2 ** 32) - checksum_enc

    if pkgformat < 2018:
        pass # No checksums are used in these formats
    elif pkghead.encr_cksum == checksum_enc:
        if (po.verbose > 1):
            print("{}: Encrypted data checksum 0x{:08X} matches.".format(fwsigfile.name, checksum_enc))
    else:
        if (po.verbose > 1):
            print("{}: Encrypted data checksum 0x{:08X}, expected 0x{:08X}."
              .format(fwsigfile.name, checksum_enc, pkghead.encr_cksum))
        raise_or_warn(po, ValueError("Encrypted data checksum verification failed."))

    # Prepare array of names; "0" will mean empty index
    minames = ["0"]*len(chunks)
    # Name the modules after target component
    for i, chunk in enumerate(chunks):
        if chunk.size > 0:
            d = chunk.dict_export()
            minames[i] = "{:s}".format(d['id'])
    # Rename targets in case of duplicates
    minames_seen = set()
    for i in range(len(minames)):
        miname = minames[i]
        if miname in minames_seen:
            # Add suffix a..z to multiple uses of the same module
            for miname_suffix in range(97,110):
                if miname+chr(miname_suffix) not in minames_seen:
                    break
            # Show warning the first time duplicate is found
            if (miname_suffix == 97):
                eprint("{}: Warning: Found multiple chunks '{:s}'; invalid signed image."
                  .format(fwsigfile.name, miname))
            minames[i] = miname+chr(miname_suffix)
        minames_seen.add(minames[i])
    minames_seen = None

    imah_write_fwsig_head(po, pkghead, minames)

    crypt_key, crypt_mode, crypt_iv = imah_get_crypto_params(po, pkghead)
    if (crypt_key is not None) and (po.verbose > 2):
        print("Scramble key:\n{:s}".format(' '.join("{:02X}".format(x) for x in crypt_key)))

    # Output the chunks
    checksum_dec = 0
    num_skipped = 0
    single_cipher = None # IMaH v1 creates a new cipher for each chunk, IMaH v2 reuses a single cipher
    for i, chunk in enumerate(chunks):

        chunk_fname = "{:s}_{:s}.bin".format(po.mdprefix, minames[i])

        if (chunk.attrib & 0x01) or (pkghead.enc_key == b''): # Not encrypted chunk
            cipher = PlainCopyCipher()
            pad_cnt = 0
            if (po.verbose > 0):
                print("{}: Unpacking plaintext chunk '{:s}'...".format(fwsigfile.name, minames[i]))
            can_decrypt = True

        elif crypt_key is not None: # Encrypted chunk (have key as well)
            if crypt_mode == AES.MODE_CTR:
                if single_cipher is None:
                    init_cf = int.from_bytes(crypt_iv[12:16], byteorder='big')
                    countf = Counter.new(32, crypt_iv[:12], initial_value=init_cf)
                    cipher = AES.new(crypt_key, crypt_mode, counter=countf)
                    single_cipher = cipher
                else:
                    cipher = single_cipher
                dji_block_size = 32
            else:
                cipher = AES.new(crypt_key, crypt_mode, iv=crypt_iv)
                # the data is really padded to 32, but we do not care as we reset state for every chunk
                dji_block_size = AES.block_size
            pad_cnt = (dji_block_size - chunk.size % dji_block_size) % dji_block_size
            if (po.verbose > 0):
                print("{}: Unpacking encrypted chunk '{:s}'...".format(fwsigfile.name, minames[i]))
            can_decrypt = True

        else: # Missing encryption key
            eprint("{}: Warning: Cannot decrypt chunk '{:s}'; crypto config missing."
              .format(fwsigfile.name, minames[i]))
            if (not po.force_continue):
                num_skipped += 1
                continue
            if (po.verbose > 0):
                print("{}: Copying still encrypted chunk '{:s}'...".format(fwsigfile.name, minames[i]))
            cipher = PlainCopyCipher()
            pad_cnt = (AES.block_size - chunk.size % AES.block_size) % AES.block_size
            can_decrypt = False

        imah_write_fwentry_head(po, i, chunk, minames[i], can_decrypt)

        if (po.verbose > 1):
            print(str(chunk))

        # Decrypt and write the data
        fwsigfile.seek(pkghead.header_size + pkghead.signature_size + chunk.offset, 0)
        fwitmfile = open(chunk_fname, "wb")
        remain_enc_n = chunk.size + pad_cnt
        remain_dec_n = chunk.size
        if not can_decrypt: # If storing encrypted, include padding
            remain_dec_n += pad_cnt
        while remain_enc_n > 0:
            # read block limit must be a multiplication of encryption block size
            # ie AES.block_size is fixed at 16 bytes
            copy_buffer = fwsigfile.read(min(1024 * 1024, remain_enc_n))
            if not copy_buffer:
                eprint("{}: Warning: Chunk '{:s}' truncated.".format(fwsigfile.name, minames[i]))
                num_skipped += 1
                break
            remain_enc_n -= len(copy_buffer)
            copy_buffer = cipher.decrypt(copy_buffer)
            checksum_dec = imah_compute_checksum(po, copy_buffer, checksum_dec)
            if remain_dec_n >= len(copy_buffer):
                fwitmfile.write(copy_buffer)
                remain_dec_n -= len(copy_buffer)
            else:
                if (po.verbose > 2):
                    print("Chunk padding: {:s}".format(str(copy_buffer[-len(copy_buffer)+remain_dec_n:])))
                fwitmfile.write(copy_buffer[:remain_dec_n])
                remain_dec_n = 0
        fwitmfile.close()

    print("{}: Un-signed {:d} chunks, skipped/truncated {:d} chunks."
      .format(fwsigfile.name,len(chunks)-num_skipped, num_skipped))
    if pkgformat < 2018:
        pass  # No checksums are used in these formats
    elif pkghead.plain_cksum == checksum_dec:
        if (po.verbose > 1):
            print("{}: Decrypted chunks checksum 0x{:08X} matches.".format(fwsigfile.name, checksum_dec))
    else:
        if (po.verbose > 1):
            print("{}: Decrypted chunks checksum 0x{:08X}, expected 0x{:08X}."
              .format(fwsigfile.name, checksum_dec, pkghead.plain_cksum))
        raise_or_warn(po, ValueError("Decrypted chunks checksum verification failed."))
    if num_skipped > 0:
        raise_or_warn(po, ValueError("Some chunks were not extracted correctly."))


def imah_sign(po, fwsigfile):
    # Read headers from INI files
    (pkghead, minames, pkgformat) = imah_read_fwsig_head(po)
    chunks = []
    # Create header entry for each chunk
    for i, miname in enumerate(minames):
        if miname == "0":
            chunk = ImgChunkHeader()
        else:
            chunk = imah_read_fwentry_head(po, i, miname)
        chunks.append(chunk)
    # Figure out signature length
    auth_key = imah_get_auth_params(po, pkghead)
    if auth_key is None:
        eprint("{}: Warning: Signed file layout may be incorrect due to unknown auth key length."
          .format(fwsigfile.name))
    else:
        pkghead.signature_size = auth_key.size_in_bytes()
    # Write the unfinished headers
    fwsigfile.write(bytes(pkghead))
    for chunk in chunks:
        fwsigfile.write(bytes(chunk))
    fwsigfile.write(b"\0" * pkghead.signature_size)
    # prepare encryption
    crypt_key, crypt_mode, crypt_iv = imah_get_crypto_params(po, pkghead)
    # Write module data
    checksum_dec = 0
    single_cipher = None  # IMaH v1 creates a new cipher for each chunk, IMaH v2 reuses a single cipher
    payload_digest = SHA256.new()
    for i, miname in enumerate(minames):
        chunk = chunks[i]
        chunk.offset = fwsigfile.tell() - pkghead.header_size - pkghead.signature_size
        if miname == "0":
            if (po.verbose > 0):
                print("{}: Empty chunk index {:d}".format(fwsigfile.name, i))
            continue

        if (chunk.attrib & 0x01) or (pkghead.enc_key == b''): # Not encrypted chunk
            cipher = PlainCopyCipher()
            if (po.verbose > 0):
                print("{}: Packing plaintext chunk '{:s}'...".format(fwsigfile.name, minames[i]))
            can_decrypt = True

        elif crypt_key is not None: # Encrypted chunk (have key as well)
            if crypt_mode == AES.MODE_CTR:
                if single_cipher is None:
                    init_cf = int.from_bytes(crypt_iv[12:16], byteorder='big')
                    countf = Counter.new(32, crypt_iv[:12], initial_value=init_cf)
                    cipher = AES.new(crypt_key, crypt_mode, counter=countf)
                    single_cipher = cipher
                else:
                    cipher = single_cipher
            else:
                cipher = AES.new(crypt_key, crypt_mode, iv=crypt_iv)
            if (po.verbose > 0):
                print("{}: Packing and encrypting chunk '{:s}'...".format(fwsigfile.name, minames[i]))
            can_decrypt = True

        else: # Missing encryption key
            eprint("{}: Warning: Cannot encrypt chunk '{:s}'; crypto config missing."
              .format(fwsigfile.name, minames[i]))
            raise_or_warn(po, ValueError("Unsupported encryption configuration."))
            if (po.verbose > 0):
                print("{}: Copying already encrypted chunk '{:s}'...".format(fwsigfile.name, minames[i]))
            cipher = PlainCopyCipher()
            can_decrypt = False

        if (po.verbose > 1):
            print(str(chunk))

        chunk_fname = "{:s}_{:s}.bin".format(po.mdprefix, miname)
        # Copy chunk data and compute digest
        fwitmfile = open(chunk_fname, "rb")
        # Chunks in new formats are padded with zeros and then encrypted; for older formats,
        # the padding rules are more convoluted, and also change slightly between platforms
        if pkgformat >= 2018:
            dji_block_size = 32
        else:
            dji_block_size = AES.block_size
        decrypted_n = 0
        while True:
            # read block limit must be a multiplication of encryption block size
            # ie AES.block_size is fixed at 16 bytes
            copy_buffer = fwitmfile.read(1024 * 1024)
            if not copy_buffer:
                break
            decrypted_n += len(copy_buffer)
            # Pad the payload to AES.block_size = 16
            if (len(copy_buffer) % dji_block_size) != 0:
                pad_cnt = dji_block_size - (len(copy_buffer) % dji_block_size)
                pad_buffer = b"\0" * pad_cnt
                copy_buffer += pad_buffer
            checksum_dec = imah_compute_checksum(po, copy_buffer, checksum_dec)
            copy_buffer = cipher.encrypt(copy_buffer)
            payload_digest.update(copy_buffer)
            fwsigfile.write(copy_buffer)
        fwitmfile.close()
        # Pad with zeros at end, for no real reason
        dji_block_size = 32
        if (fwsigfile.tell() - chunk.offset) % dji_block_size != 0:
            pad_cnt = dji_block_size - ((fwsigfile.tell() - chunk.offset) % dji_block_size)
            pad_buffer = b"\0" * pad_cnt
            payload_digest.update(pad_buffer) # why Dji includes padding in digest?
            fwsigfile.write(pad_buffer)
        # Update size of the chunk in header; skip that if the chunk was pre-encrypted and correct size was stored in INI
        if can_decrypt or chunk.size == 0:
            chunk.size = decrypted_n
        elif (decrypted_n <= chunk.size) or (decrypted_n >= chunk.size + dji_block_size):
            eprint("{}: Warning: Chunk '{:s}' size from INI is incorrect, ignoring".format(fwsigfile.name,minames[i]))
            chunk.size = decrypted_n
        chunks[i] = chunk

    pkghead.update_payload_size(fwsigfile.tell() - pkghead.header_size - pkghead.signature_size)
    if pkgformat >= 2018:
        pkghead.plain_cksum = checksum_dec
        if (po.verbose > 1):
            print("{}: Decrypted chunks checksum 0x{:08X} stored".format(fwsigfile.name, checksum_dec))
    pkghead.payload_digest = (c_ubyte * 32)(*list(payload_digest.digest()))
    if (po.verbose > 2):
        print("{}: Computed payload digest:\n{:s}".format(fwsigfile.name,
          ' '.join("{:02X}".format(x) for x in pkghead.payload_digest)))

    # Compute encrypted data checksum; cannot do that during encryption as we
    # need header with all fields filled, except of the checksum ofc.
    checksum_enc = imah_compute_checksum(po, bytes(pkghead))
    for i, chunk in enumerate(chunks):
        checksum_enc = imah_compute_checksum(po, bytes(chunk), checksum_enc)
    if (po.verbose > 2):
        print("{}: Computed header checksum 0x{:08X}".format(fwsigfile.name, checksum_enc))

    if pkgformat >= 2018:
        fwsigfile.seek(pkghead.header_size + pkghead.signature_size, os.SEEK_SET)
        remain_enc_n = pkghead.payload_size
        while remain_enc_n > 0:
            copy_buffer = fwsigfile.read(min(1024 * 1024, remain_enc_n))
            checksum_enc = imah_compute_checksum(po, copy_buffer, checksum_enc)
            remain_enc_n -= 1024 * 1024
        checksum_enc = (2 ** 32) - checksum_enc
        pkghead.encr_cksum = checksum_enc
        if (po.verbose > 1):
            print("{}: Encrypted data checksum 0x{:08X} stored".format(fwsigfile.name, checksum_enc))

    # Write all headers again
    fwsigfile.seek(0, os.SEEK_SET)
    fwsigfile.write(bytes(pkghead))
    if (po.verbose > 1):
        print(str(pkghead))
    for chunk in chunks:
        fwsigfile.write(bytes(chunk))
        if (po.verbose > 1):
            print(str(chunk))

    # Compute header hash, and use it to sign the header
    header_digest = SHA256.new()
    header_digest.update(bytes(pkghead))
    for i, chunk in enumerate(chunks):
        header_digest.update(bytes(chunk))
    if (po.verbose > 2):
        print("{}: Computed header digest:\n{:s}".format(fwsigfile.name,
          ' '.join("{:02X}".format(x) for x in header_digest.digest())))

    if not hasattr(auth_key, 'd'):
        raise ValueError("Cannot compute image file head signature, auth key '{:s}' has no private part."
          .format(pkghead.auth_key.decode("utf-8")))

    if pkgformat >= 2018:
        mgf = lambda x, y: pss.MGF1(x, y, SHA256)
        salt_bytes = header_digest.digest_size
        header_signer = pss.new(auth_key, mask_func=mgf, salt_bytes=salt_bytes)
    else:
        header_signer = PKCS1_v1_5.new(auth_key)
    head_signature = header_signer.sign(header_digest)
    fwsigfile.write(head_signature)

def main():
    """ Main executable function.

    Its task is to parse command line options and call a function which performs requested command.
    """
    parser = argparse.ArgumentParser(description=__doc__.split('.')[0])

    parser.add_argument('-i', '--sigfile', default="", type=str,
          help=("directory and file name of signed and encrypted IM*H firmware module "
            "(default is base name of mdprefix with extension sig appended, in working dir)"))

    parser.add_argument('-m', '--mdprefix', default="", type=str,
          help=("directory and file name prefix for the single un-signed and unencrypted firmware module "
            "(default is base name of sigfile with extension stripped, in working dir)"))

    parser.add_argument('-f', '--force-continue', action='store_true',
          help="force continuing execution despite warning signs of issues")

    parser.add_argument('-r', '--random-scramble', action='store_true',
          help="while signing, use random scramble vector instead of from INI")

    parser.add_argument('-k', '--key-select', default=[], action='append',
          help=("select a specific key to be used for given four character code, "
            "if multiple keys match this fourcc"))

    parser.add_argument('-v', '--verbose', action='count', default=0,
          help="increases verbosity level; max level is set by -vvv")

    subparser = parser.add_mutually_exclusive_group(required=True)

    subparser.add_argument('-u', '--unsign', action='store_true',
          help="un-sign and decrypt the firmware module")

    subparser.add_argument('-s', '--sign', action='store_true',
          help="sign and encrypt the firmware module")

    subparser.add_argument('--version', action='version', version="%(prog)s {version} by {author}"
            .format(version=__version__, author=__author__),
          help="display version information and exit")

    po = parser.parse_args()

    if len(po.sigfile) > 0 and len(po.mdprefix) == 0:
        po.mdprefix = os.path.splitext(os.path.basename(po.sigfile))[0]
    elif len(po.mdprefix) > 0 and len(po.sigfile) == 0:
        po.sigfile = po.mdprefix + ".sig"
    po.show_multiple_keys_warn = True

    if po.unsign:
        if (po.verbose > 0):
            print("{}: Opening for extraction and un-signing".format(po.sigfile))
        with open(po.sigfile, 'rb') as fwsigfile:
            imah_unsign(po, fwsigfile)

    elif po.sign:
        if (po.verbose > 0):
            print("{}: Opening for creation and signing".format(po.sigfile))
        with open(po.sigfile, 'w+b') as fwsigfile:
            imah_sign(po, fwsigfile)

    else:
        raise NotImplementedError("Unsupported command.")


if __name__ == '__main__':
    try:
        main()
    except Exception as ex:
        eprint("Error: "+str(ex))
        if 0: raise
        sys.exit(10)
