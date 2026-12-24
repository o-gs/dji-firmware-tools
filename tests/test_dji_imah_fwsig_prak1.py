# -*- coding: utf-8 -*-

""" Test for dji-firmware-tools, dji_imah_fwsig script, per-product auth keys.

    Verifies signatures of module headers from official firmware packages.
    Only the headers and signatures are included, so no firmware download
    is needed.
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

import base64
import sys
from types import SimpleNamespace

import pytest
from Crypto.Hash import SHA256
from Crypto.Signature import pss

# Import the functions to be tested
sys.path.insert(0, './')
from dji_imah_fwsig import (ImgPkgHeader, ImgRSAPublicKey64, ImgRSAPublicKey96,
  combine_int_array, imah_get_auth_params, keys)


pytestmark = pytest.mark.fw_imah_v2

PRODUCT_KEYS = {
    "PRAK-ZV901": 3072,
    "PRAK-ZV902": 3072,
    "PRAK-ZV300": 3072,
    "PRAK-WA530": 3072,
    "PRAK-WA151": 3072,
    "PRAK-OSMO-2024": 2048,
}

# Module header with chunk headers, followed by RSA signature
SIGNED_HEADERS = [
    pytest.param("PRAK-ZV901",
        "SU0qSAIAAACADAAAAAAAAOAAAACAAQAAIAoAAIAMAAAAAAAAAwAAAFBSQUsAAAAAAAAAAAAAAAAAAAAAAAAAADAwMDAAAAAAAAAA"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAQ05GRwAAAQEnAyMgK4AxUAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "AABhO8+/AQAAALwebKkAmfoToI2AvnT4VUnjJeXZzWmXKtsRNJXOqAt1MDAwMAAAAAABCgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAW"
        "s6mnsTTm2XXz2RRSud8Qsu7vE7LhL2O5hGCTfdeiOn8ev9oqOpnd66sR8XyTk9UWfueoeYTb0PuB1eW2BQiJdsG0TfwhovMYFdPh"
        "ewSbJ6PJZSqDqkls7qdZC7DrcDu1C9XfIDoZ9Qsd4jETybbIgijXMRXgCxzmjp9PMlT/NGMn/McI8Z8LyJDqF59aRw4Zymjq8cTm"
        "ZPKoesMqnABUCWoQICgTnqN5BgkDsgc3wbPxrVxW0DJRtffbRCop7zLfbq06PjimgB9tfaeJsgg6LQTxxJQw4B6OUde0r3nNLwbg"
        "RVSkOLgXcFy3IZu1KiIH35PSlmQOX3bk2AC1LfXw8pVmzRd3iv/JpasddovleWfiuZyy5bZ1dT+dgiddR/76IiujAiesMnPdSEcJ"
        "yMS8mS/0Svg7mU6UIKZgw7zdMZUKRXYZVE7dJEfK409Xdz4p1a7VcIXN0GgM9CgytkOg/xBD7fE+w8oo5qZX32RtJx/5DILwbCoF"
        "JPIWEvzjUN0=",
        id="V01.01.0000_zv901.cfg.sig"),
    pytest.param("PRAK-ZV902",
        "SU0qSAIAAABAFgAAAAAAAOAAAACAAQAA4BMAAEAWAAAAAAAAAwAAAFBSQUsAAAAAAAAAAAAAAAAAAAAAAAAAADAwMDAAAAAAAAAA"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAQ05GRx0AAAEmAyQgUFYWoQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "AABT/hmwAQAAAHS2tgIbCGjAM4kKjlgdv8Zik9N5Z4YSUJ24quB0zQXgMDAwMAAAAADREwAAAAAAAAAAAAAAAAAAAAAAAAAAAACw"
        "SSJ9A/WJ5C3fIlE5jiB2Xbwxx3hqiCeisAQaRDCs7A2EZIgKQo48RnGvoMjNa5vh0bCuWuM0MONYLlyCmS2nvOJ4VTU6fEjIf4tN"
        "gsZg8pQJSiSWjf6BMrpHpuGIKbxrLhGJwYpOzK2v+Vw7hBkj7GbAFfdq0lkUpkPu5KDOLK8x5xS/aOehOo67NV4/k+UveIuy2Yo6"
        "fMdn9x6GM2m5o7x+3NZ1sd/eMME010E3ftrED10TUlPVzXnNuoOQdjUBuYSTZUM9302rBVlHxnQLd7fuvUV/qcjBqXhQrrI9ZKIu"
        "3gBKawr0El5+K4Oi3XcKX8p/uuoPlMQ3Dj4aKQBqRD5BvQgEw58Zx8V4eRHkvssX2i73aISqkvfzZpaxqkoNuI3mMdtpS4FDyS9b"
        "JHNDoco1p9WVuq6IiK+feueF6A2cKZ0xDRlAOrwvXqZ2I7+NY1r1PN0RTs3APFIAbOuCfPdIRX8SFNE92alo5/W0q2cqCJxkcsKY"
        "p5gWgNH01SE=",
        id="V01.00.0029_zv902.cfg.sig"),
    pytest.param("PRAK-ZV300",
        "SU0qSAIAAAAgDQAAAACVAOAAAACAAQAAwAoAACANAAAAAAAAAwAAAFBSQUsAAAAAAAAAAAAAAAAAAAAAAAAAADAwMDAAAAAAAAAA"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAQ05GRwwBAAEkECQgQXgnJAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "AACcqFo9AQAAAAA3h3lesyp1sGLisyjJLZhCspOdeD+CwUm8cdS84A2WMDAwMAAAAADACgAAAAAAAAAAAAAAAAAAAAAAAAAAAADT"
        "utpLZ2e6yd2BvssTRMCnftump09gD864/ow5706Lrcwe50F0w5JsAsqvvYkVMlzNK+vGXEg/9t3BnxBkEaFjsb+U0lp7sn8efrY1"
        "8zQBpk1EVpOeOEIOfvbqRa1ZaRIQjahuu2/wkFyVFVhEGsfctKIQZYqLpmBKlkXc4Uo9xktaNALDcX+QL9+rRmwwvodh7ZDbuH61"
        "hYI2sHyjmP+fU8NSUDnagCpqs64tY6pZv/ldMwjIOqA5Xs/LeNwQK3n8LZVyKCsn3PHATf6/AcoUYfGvazq4/+sIY1/VVrkNuVWs"
        "iIK7DF6F5HTiyQBDtzfNBNPCqKcOfcJRaX6EoxJ9hvqESfGtDjPekBH/Q5gbQJSCkNu0xgX3Pz0+QRjvmCzhNAAcvpj1edW4ZBUJ"
        "iJeqiHOE1gRx/QYl14vhKd2AlxRv9xns5jgZYHvr99aEUJjCITyD2jOfM7DJ+CQS9sxIYmyePlkltFEoLfjSOCyXTs0poGga9QWk"
        "Sne3t45wlAY=",
        id="V01.00.0112_zv300.cfg.sig"),
    pytest.param("PRAK-WA530",
        "SU0qSAIAAADgIgAAAADWAOAAAACAAQAAgCAAAOAiAAAAAAAAAwAAAFBSQUsAAAAAAAAAAAAAAAAAAAAAAAAAADAwMDAAAAAAAAAA"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAQ05GRwABAAEmAyYgll1SvwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "AAAGyLwEAQAAANanmNksa2d6f0yZSrZx6ZR6KJsKSaFqcx7owPDXs9s3MDAwMAAAAABnIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAo"
        "iv6v5QIkv5tzhzeTpV04yjok+srFaSO+lAsoRAa4ZCHc0zeLNrKo1i1AYg+g8IhovbxvrOI0ZCyv1AzdRLGoFCwlVJghngq/DEUf"
        "rFNR5Af0Ml2l3mjpqpn9ehASwkBEbU5y6D0s77wHt5bSctOhah2U8bIY2V7GyxzlNCEM5R9pt/K8dX9q1k7gU21QoLrn3zAQE97J"
        "T8P3KPe6ZKHL5d83gzTaiN/1cssslvQJCiSuErwkT3BVKJxGdzNBFIuaFC77FbWUNeybT+hUVl+H0nPwVn8b9aXpTRkWU/i/13jU"
        "q4O3jiucUcfgjtPEeCgNZRMVLQofGxECzMjuLXJaBtHzfGBOjD9bWeNRaKyIMtNO79UfYlh1QkTqASOqhqyWCQ73n55izSY6rY0I"
        "5XBzuF3xkgsqeTQJlobk3wI7Ekk3wP41jMjIhXqobxgUMK4DWhJCOXLtfugylCMjuS5X2pw4FWBT+Lc8MyRIVNpjytpvgUNoUj2E"
        "XSqVbeD8JQU=",
        id="V01.00.0100_wa530.cfg.sig"),
    pytest.param("PRAK-WA151",
        "SU0qSAIAAABgMwAAAADgAOAAAACAAQAAADEAAGAzAAAAAAAAAwAAAFBSQUsAAAAAAAAAAAAAAAAAAAAAAAAAADAwMDAAAAAAAAAA"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAQ05GRwAFAAEZECYg9gwSQQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "AACXpb4uAQAAADoVLfAfLGu+09qLWMWykBbcKCT475It9Kf4bw4V9uDrMDAwMAAAAADpMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAd"
        "PYuBIBngoBnoqmSHkwYXItUIwO7xi+wnSTmeq34JHeveMF73T9zf9nl6CUApZpXvMTcH2wxjb9lcoPatqvzD9MqZpGxdJbfG1Msz"
        "uHUSfqE0dJIfSJTFqx9om8Y3WxaDyRXwWXW0/zAOtWIWrEKw0l8QUiLTlrpRSA8gf5Dlt0pEay14+kGAAKNffSHGHmzbDtcxpUct"
        "XpcDNtw/yiGj5TP+j7/t/MnEPf+S+RAa/0HSqSV6k+GX0t+/9BJXVJGQ6GoSSosddSln60Z93waiHeZ3+SZZxUvdIoUVC0lUgMa2"
        "ig2VQ3501aRsFm4Pl1AeCWudPZoIKNLWHBbrbeSQ6zUzMqzMaFxK4yWfIrmnjKdS6rQGzT2PG+tgL80gGep2eV3e6Iz0Dlaf7KZ3"
        "jckSuuvYkJL9027/sVXFSCo6k8p/jbxOdN3KHTC3VTi11jV74lWDVHrrhDjC9WPQJQ7X/nbFrNV99eiQ6mZKORgTim8hWyR9wk2y"
        "8U7iSp6lr4Q=",
        id="V01.00.0500_wa151.cfg.sig"),
    pytest.param("PRAK-OSMO-2024",
        "SU0qSAIAAADAFQAAAAAAAOAAAAAAAQAA4BMAAMAVAAAAAAAAAgAAAFBSQUsAAAAAAAAAAAAAAAAAAAAAAAAAADAwMDAAAAAAAAAA"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAQ05GRx4HAAEZCSQg3yQaagAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "AAA7PJ7OAQAAABjgNUC7E6Nmg2rlfSfOFDXp0cAVYvdlMkefoawZGtdNMDAwMAAAAADLEwAAAAAAAAAAAAAAAAAAAAAAAAAAAABI"
        "mmCoANum2Mvi4mk/u4r4lmGbMIEuVqDEAAuIH+aWGCsmInN+t2Xijz/nWyQExTZsCedxiE9lw1M851m8rdGGcIvekCrcjuVenAob"
        "NHzlDLQPgLZ8McrGi4wP9RYxsRs79AEVW9nXrv2B/PLKM+K7aXrQTCQrytRViSiKhlRPgKFfIz+SXV4+zBE0Tsqv+8/LjIF6yPY7"
        "qRaDuvWGDnuZPLouHSdE0pGsFc/AZlr9AcAo10dsfL0+5MvPPzHn5yZbK2fvusaWUkOKhAfqm4nMMIFaqguWbiV6jO24Nuyo8Twm"
        "79NvF088uliNdGLF/GYU9gdqw8KnnQffR5choCcU",
        id="V01.00.0730_ac204.cfg.sig"),
    pytest.param("PRAK-OSMO-2024",
        "SU0qSAIAAABAFQAAAAAAAOAAAAAAAQAAYBMAAEAVAAAAAAAAAgAAAFBSQUsAAAAAAAAAAAAAAAAAAAAAAAAAADAwMDAAAAAAAAAA"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAQ05GRx4CAQETESUgOvIftwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "AACRhF0bAQAAAOfkZMSyyKUs1Uqa+GA2Vf1wDcVOZgKj8dsbt8Sq9dLJMDAwMAAAAABJEwAAAAAAAAAAAAAAAAAAAAAAAAAAAABA"
        "L3rwNQbJNOhiYpUYLbUcaonP1+BXXGiHEEtb4uVHmj5wJH4yTVf4gAvd5fKcu7EgBIfyvWK5QAAakbCDqr9yUx45xjl8U+7iFE2+"
        "48L7xuoXxMshOE9xKW9AEj+cWAoZljcSWDUb/uRseL/3yaM/ApsGPycKdwFh7xIJ/sEADmwkpR0l4MGcSZos6R8TbCP4vK4dFucM"
        "XyNVcs9fIimX+y32zUgzEzkCNauX1XjiaEu2B1+7vkIUyggUtWtRFd+JpsBLl3Ld2vCLuoLRY/xuU3NHy/NFkJorwut0bYRwEPEK"
        "6WKdFwvc4aiRANXbp+gYV4cQtP2jzRFVfdY7Rb4b",
        id="V01.01.0230_ac206.cfg.sig"),
    pytest.param("PRAK-OSMO-2024",
        "SU0qSAIAAACgDAAAAAAAAOAAAAAAAQAAwAoAAKAMAAAAAAAAAgAAAFBSQUsAAAAAAAAAAAAAAAAAAAAAAAAAADAwMDAAAAAAAAAA"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAQ05GRxQGAQExByUgmQuSbQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "AAC9FbTUAQAAANG9/kzxLmH5jw0nMwTweGjVk7GGcuH+3Ixs8DGocCwVMDAwMAAAAAC3CgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAi"
        "l73o1zIfbTAY66PqOhwo5z2uKxFv9DQVkA312Ki3Q+bwqbD/xdvfnFIDxQdZ93yZo4Jd0Np/G5p/Tgi+xiJekoke4z3W7naB0G1y"
        "Oo3OnM79vQTSs3IoqspMnhNIqSfe2zL6bjYpxbw8C0SxjasgeMtSTRllDSokcoQbt9P0p1IDWAJ4VwN/Rc/KyXnomenLR8zCEXc3"
        "ppWoFVIoNVPZHKZ/P79k9ff4/Z7GM1Y0q9F4ZXAxsaQIPth3mKZoKyMFvKAoMrJF4t2JWOvqrWHn0RTGdtnA6BQezQ6YMNiZ8hsz"
        "lG2+Z1rW9o4+O/0mbNwEsgukrzIYC/8GNK6N3b5S",
        id="V01.01.0620_oq101.cfg.sig"),
    pytest.param("PRAK-OSMO-2024",
        "SU0qSAIAAACgDAAAAAAAAOAAAAAAAQAAwAoAAKAMAAAAAAAAAgAAAFBSQUsAAAAAAAAAAAAAAAAAAAAAAAAAADAwMDAAAAAAAAAA"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAQ05GRygIAQEjCSUgpzI7YAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "AACirnx0AQAAAGbpes4VmUR+G6SmpW6ZLxmtf0Pekb8Yv5KehF4aQhxTMDAwMAAAAAC7CgAAAAAAAAAAAAAAAAAAAAAAAAAAAAA+"
        "n/jPOXDjXsxVdZJFm1hrgVwxHdAD7wz5q6vXVz7BTVgdCgebSmVi/i0RjQdKGXozLzV0Lx5/U63Psh9/R0Y+CsPLbi3pTsEeI11o"
        "77RhIx2IitgTeaM+xWZ06q67w94ME9y+e+dyVvNQfr4i3U1/IXBkT5xnM888VHIxpL0Xgt0BwbjHznxAuLNc3qoyWQghCxNw8Utj"
        "hk2hWbDY9Yhrto6CZped5O9QTThK8C1LZ/w/R48rYi1gUu9hSOXtcJgeA7TG7sOOFtYGE8zzm6/51GWDdmKIkRkrxIG+mPYuvqAb"
        "KD1RA/AwzB2nCLwljA9ak4bVEQSNp9grv3mrVhby",
        id="V01.01.0840_ow001.cfg.sig"),
]


def is_signature_valid(key_name, signed_header):
    """ Verify header signature, using auth key selected the way the tool does it.
    """
    pkghead = ImgPkgHeader.from_buffer_copy(signed_header)
    assert pkghead.auth_key == b"PRAK"
    po = SimpleNamespace(sigfile="test", key_select=[key_name], show_multiple_keys_warn=True, verbose=0)
    auth_key = imah_get_auth_params(po, pkghead)
    signature = signed_header[pkghead.header_size:]
    assert len(signature) == pkghead.signature_size
    if auth_key.size_in_bytes() != len(signature):
        return False
    try:
        pss.new(auth_key).verify(SHA256.new(signed_header[:pkghead.header_size]), signature)
    except ValueError:
        return False
    return True


@pytest.mark.parametrize("key_name,bits", PRODUCT_KEYS.items())
def test_dji_imah_fwsig_prak_structure(key_name, bits):
    """ Test that fields of the public key are consistent with each other.
    """
    key_struct = {2048: ImgRSAPublicKey64, 3072: ImgRSAPublicKey96}[bits]
    key = key_struct.from_buffer_copy(keys[key_name])
    n = combine_int_array(key.n, 32)
    assert n.bit_length() == bits
    assert key.exponent == 65537
    # Montgomery parameters are derived from the modulus, so any typo in the key breaks these
    assert key.n0inv == -pow(n, -1, 2 ** 32) % 2 ** 32
    assert combine_int_array(key.rr, 32) == pow(2, 2 * bits, n)


@pytest.mark.parametrize("key_name,signed_header_b64", SIGNED_HEADERS)
def test_dji_imah_fwsig_prak_official_signature(key_name, signed_header_b64):
    """ Test that signature from an official package is accepted only with the proper key and data.
    """
    signed_header = base64.b64decode(signed_header_b64)
    assert [k for k in PRODUCT_KEYS if is_signature_valid(k, signed_header)] == [key_name]
    # Modify the module version
    tampered = bytearray(signed_header)
    tampered[ImgPkgHeader.version.offset] ^= 0x01
    assert not is_signature_valid(key_name, bytes(tampered))


def test_dji_imah_fwsig_prak_default_unchanged():
    """ Test that per-product keys are used only when selected.
    """
    default_name = next(k for k in keys if k.startswith("PRAK-"))
    assert default_name not in PRODUCT_KEYS
