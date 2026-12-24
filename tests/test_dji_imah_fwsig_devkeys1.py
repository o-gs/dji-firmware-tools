# -*- coding: utf-8 -*-

""" Test for dji-firmware-tools, dji_imah_fwsig script, development keys.

    Development images use lowercase key identifiers, `tbie` and `rrak`.
    The image used here is synthetic, so no firmware download is needed.
"""

# Copyright (C) 2026 Original Gangsters <https://dji-rev.slack.com/>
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

import hashlib
import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from Crypto.Cipher import AES
from Crypto.Util import Counter

# Import the functions to be tested
sys.path.insert(0, './')
from dji_imah_fwsig import (ImgChunkHeader, ImgPkgHeader, ImgRSAPublicKey96, combine_int_array,
  get_key_data, imah_compute_checksum, keys, main as dji_imah_fwsig_main)


pytestmark = pytest.mark.fw_imah_v2


def make_development_image(payload, enc_key):
    """ Prepare IM*H v2 image with one encrypted chunk and a dummy signature.
    """
    content_key = bytes(range(16))
    padded = payload + bytes(-len(payload) % 32)
    encrypted = AES.new(content_key, AES.MODE_CTR, counter=Counter.new(128, initial_value=0)).encrypt(padded)
    chunk = ImgChunkHeader(id=b"TEST", offset=0, size=len(payload))
    head = ImgPkgHeader(magic=b"IM*H", header_version=2, signature_size=384, payload_size=len(encrypted),
      auth_alg=3, auth_key=b"rrak", enc_key=b"tbie", name=b"test", type=b"TEST", date=0x20261224, chunk_num=1)
    head.header_size = len(bytes(head)) + len(bytes(chunk))
    head.size = head.target_size = head.header_size + head.signature_size + head.payload_size
    head.scram_key[:] = AES.new(enc_key, AES.MODE_ECB).encrypt(content_key)
    head.payload_digest[:] = hashlib.sha256(encrypted).digest()
    head.plain_cksum = imah_compute_checksum(None, padded)
    checksum = imah_compute_checksum(None, bytes(head) + bytes(chunk) + encrypted)
    head.encr_cksum = -checksum % 2 ** 32
    return bytes(head) + bytes(chunk) + bytes(head.signature_size) + encrypted


def test_dji_imah_fwsig_rrak_structure():
    """ Test that fields of the public key are consistent with each other.
    """
    key_name = "rrak-3072"
    key = ImgRSAPublicKey96.from_buffer_copy(keys[key_name])
    n = combine_int_array(key.n, 32)
    assert n.bit_length() == 3072
    assert key.exponent == 65537
    # Montgomery parameters are derived from the modulus, so any typo in the key breaks these
    assert key.n0inv == -pow(n, -1, 2 ** 32) % 2 ** 32
    assert combine_int_array(key.rr, 32) == pow(2, 2 * 3072, n)


def test_dji_imah_fwsig_development_key_selection():
    """ Test that lowercase identifiers select development keys, and uppercase ones do not.
    """
    po = SimpleNamespace(sigfile="test", key_select=[], show_multiple_keys_warn=False)
    assert get_key_data(po, None, "tbie") == keys["tbie"]
    assert get_key_data(po, None, "rrak") == keys["rrak-3072"]
    assert get_key_data(po, None, "TBIE") == keys["TBIE-2021-08"]
    assert get_key_data(po, None, "RRAK") == keys["RRAK"]


@pytest.mark.parametrize("enc_key_name,accepted", [("tbie", True), ("TBIE-2021-08", False), ])
def test_dji_imah_fwsig_development_image_decrypt(capsys, tmp_path, enc_key_name, accepted):
    """ Test decrypting development image without selecting keys in command line.
    """
    payload = b"Development image payload, not aligned to block size."
    image_fn = tmp_path / "devimage.img"
    image_fn.write_bytes(make_development_image(payload, keys[enc_key_name]))
    # The dummy signature cannot be verified, so forcing continuation
    command = ["dji_imah_fwsig.py", "-vv", "-f", "-u", "-i", str(image_fn), "-m", str(tmp_path / "devimage")]
    with patch.object(sys, 'argv', command):
        dji_imah_fwsig_main()
    capstdout, _ = capsys.readouterr()
    assert ((tmp_path / "devimage_TEST.bin").read_bytes() == payload) == accepted
    assert ("Encrypted data checksum" in capstdout) and ("Decrypted chunks checksum" in capstdout)
    assert (", expected 0x" not in capstdout) == accepted
