#!/usr/bin/env python3
"""Deterministic NTLM AV-pair fixtures; all credentials are public test vectors.

MS-NLMP 2.2.2.1 and 3.1.5.1.2 define AV layout, timestamp selection,
zero LM response with a server timestamp, MIC flag insertion/preservation and
the name of the server that the client wants. What the challenge says about
that name must not reach the answer.
Python HMAC/MD5 produces the complete expected Type 3 and SPNEGO token.
"""

from __future__ import annotations

import hashlib
import hmac
import itertools
import pathlib
import struct
import subprocess
import sys

from adversarial_proxy import md4


ROOT = pathlib.Path(__file__).resolve().parents[1]
NONCE = bytes.fromhex("ffffff0011223344")
CHALLENGE = bytes.fromhex("0123456789abcdef")
DOMAIN = "Domain".encode("utf-16le")
COMPUTER = "Server".encode("utf-16le")
HOST = "files.example"
FLAGS = 0x20888215
EOL = b"\0" * 4
TYPE1 = b"NTLMSSP\0" + struct.pack("<II", 1, FLAGS) + b"\0" * 16
MECHANISM = bytes.fromhex("a10c060a2b06010401823702020a")


def mac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.md5).digest()


def tlv(tag: int, data: bytes) -> bytes:
    size = len(data)
    length = (bytes((size,)) if size < 128 else
              b"\x81" + bytes((size,)) if size < 256 else
              b"\x82" + struct.pack(">H", size))
    return bytes((tag,)) + length + data


def av(kind: int, value: bytes) -> bytes:
    return struct.pack("<HH", kind, len(value)) + value


def challenge_token(info: bytes) -> tuple[bytes, bytes]:
    raw = (b"NTLMSSP\0" + struct.pack("<IHHII", 2, len(DOMAIN), len(DOMAIN), 48, FLAGS)
           + CHALLENGE + b"\0" * 8 + struct.pack("<HHI", len(info), len(info), 60)
           + DOMAIN + info)
    return wrap_challenge(raw), raw


def wrap_challenge(raw: bytes) -> bytes:
    return tlv(0xA1, tlv(0x30, bytes.fromhex("a0030a0101") + MECHANISM
                        + tlv(0xA2, tlv(4, raw))))


def mechanism_mic(key: bytes, direction: str) -> bytes:
    """The mechListMIC for a list with only NTLM (MS-NLMP 3.4.5.2 and 3.4.4.2)"""
    signing_key = hashlib.md5(key + f"session key to {direction} signing key magic constant\0".encode()).digest()
    return b"\x01\0\0\0" + mac(signing_key, EOL + bytes.fromhex("300c060a2b06010401823702020a"))[:8] + EOL


def expected_auth(raw: bytes, pairs: list[tuple[int, bytes]], clock: int,
                  server_flags: int = FLAGS, host: str | None = HOST,
                  nonce: bytes = NONCE) -> tuple[bytes, bytes]:
    response_key = mac(md4("Password".encode("utf-16le")), "USERDomain".encode("utf-16le"))
    if response_key.hex() != "0c868a403bfd7a93a3001ef22ef02e3f":
        raise AssertionError("NTLMv2 reference key known-answer mismatch")
    values = dict(pairs)
    timestamp = values.get(7, struct.pack("<Q", clock))
    normalized = [(kind, struct.pack("<I", struct.unpack("<I", value)[0] & ~4 | 2)
                   if kind == 6 else value) for kind, value in pairs if kind != 9]
    if 6 not in values:
        normalized.append((6, struct.pack("<I", 2)))
    if host is not None:
        normalized.append((9, f"cifs/{host}".encode("utf-16le")))
    target_info = b"".join(av(kind, value) for kind, value in normalized) + EOL
    blob = b"\x01\x01" + b"\0" * 6 + timestamp + nonce + b"\0" * 4 + target_info + EOL
    proof = mac(response_key, CHALLENGE + blob)
    key = mac(response_key, proof)
    lm = b"\0" * 24 if 7 in values else mac(response_key, CHALLENGE + nonce) + nonce
    fields = [lm, proof + blob, DOMAIN, "USER".encode("utf-16le"), b"", b""]
    type3 = bytearray(88)
    type3[:12] = b"NTLMSSP\0" + struct.pack("<I", 3)
    struct.pack_into("<I", type3, 60, FLAGS & server_flags)
    for position, field in zip((12, 20, 28, 36, 44, 52), fields):
        struct.pack_into("<HHI", type3, position, len(field), len(field), len(type3))
        type3.extend(field)
    type3[72:88] = mac(key, TYPE1 + raw + type3)
    mic = mechanism_mic(key, "client-to-server")
    return key, tlv(0xA1, tlv(0x30, tlv(0xA2, tlv(4, type3)) + tlv(0xA3, tlv(4, mic))))


def fixture(token: bytes, clock: int, key: str, answer: str, host: str | bytes = HOST) -> str:
    """One line for the probe. A rejection has the status in place of the key and "-" as
    the answer."""
    name = host.encode() if isinstance(host, str) else host
    return f"{token.hex()} {clock} {name.hex() or '-'} {key} {answer}"


def fixtures() -> list[tuple[str, str]]:
    cases: list[tuple[str, str]] = []
    names = [(1, COMPUTER), (2, DOMAIN)]

    def good(label: str, pairs: list[tuple[int, bytes]], clock: int = 0x1122334455667788,
             host: str = HOST) -> None:
        token, raw = challenge_token(b"".join(av(k, v) for k, v in pairs) + EOL)
        key, expected = expected_auth(raw, pairs, clock, host=host)
        cases.append((label, fixture(token, clock, key.hex(), expected.hex(), host)))

    def bad(label: str, info: bytes, status: str = "-", host: str | bytes = HOST) -> None:
        token, _ = challenge_token(info)
        cases.append((label, fixture(token, 0, status, "-", host)))

    baseline = names + [(7, bytes.fromhex("0807060504030201")), (6, struct.pack("<I", 2))]
    good("known names", baseline)
    _, raw = challenge_token(b"".join(av(k, v) for k, v in baseline) + EOL)
    if expected_auth(raw, baseline, 0, host=None)[0].hex() != "e711de05352dfa50de477e818cffec55":
        raise AssertionError("session base key differs from the known answer, which names no server")
    for order in itertools.permutations(baseline):
        good("permuted AV order", list(order))
    for value in (0, 1, 0x0102030405060708, 0xFFFFFFFFFFFFFFFF):
        good("server timestamp overrides clock", names + [(7, struct.pack("<Q", value))])
        good("absent timestamp uses clock and LMv2", names, value)
    for value in (0, 3, 0xFFFFFFFF, *(1 << bit for bit in range(32))):
        good("preserve flags, set MIC bit, clear the bit of an untrusted target name",
             names + [(6, struct.pack("<I", value))])
    for kind in (3, 4, 5, 9):
        good("optional Unicode name", names + [(kind, "名前😀".encode("utf-16le"))])
        good("empty optional name", names + [(kind, b"")])
    # Only the client says for which server the logon is.
    for name in (f"cifs/{HOST}", "cifs/other.example", "x" * 300):
        for order in itertools.permutations(baseline[2:] + [(9, name.encode("utf-16le"))]):
            good("the challenge's target name does not come back", names + list(order))
            good("the challenge's target name does not come back", list(order) + names)
    for host in ("x", "FILES", "127.0.0.1", "::1", "fe80::1%7", "名前😀", "a" * 255,
                 "é" * 127, "名" * 85, "😀" * 63):
        good("the client's target name", baseline, host=host)
        good("the client's target name, flags added", names, host=host)
    # Samba 4.11 and 4.13 send an empty DNS name as one NUL. It goes back as
    # it came.
    for kind in (3, 4, 5):
        good("empty DNS name sent as one NUL", names + [(kind, b"\0\0")])
    good("Samba 4.11's and 4.13's names on a host without a DNS domain",
         [(2, DOMAIN), (1, COMPUTER), (4, b"\0\0"), (3, COMPUTER),
          (7, bytes.fromhex("0807060504030201"))])
    good("zero channel binding", names + [(10, b"\0" * 16)])
    good("zero channel binding before the names", [(10, b"\0" * 16)] + names)
    good("zero channel binding after the flags", baseline + [(10, b"\0" * 16)])
    for kind, value in ((8, b"\x11" * 48), (11, b"ab"), (0xFFFF, b"")):
        good("other AV passed through", names + [(kind, value)])
    # AUTHENTICATE tokens whose DER lengths run through 255 and 256.
    for size in range(64):
        good("DER length boundaries", [(1, b"S\0"), (2, b"D\0"), (8, b"\x11" * size)], host="x")
    encoded_names = b"".join(av(k, v) for k, v in names)
    for kind in (1, 2, 3, 4, 5, 9):
        others = b"".join(av(k, v) for k, v in names if k != kind)
        for value in (b"x", b"\0\xd8", b"\0\xdc", b"x\0\0\0", b"\0\0x\0", b"\0" * 4):
            bad("invalid Unicode name", others + av(kind, value) + EOL, "Invalid_Encoding")
        if kind not in (3, 4, 5):
            bad("NUL as a name other than a DNS name", others + av(kind, b"\0\0") + EOL,
                "Invalid_Encoding")
        if kind in (1, 2):
            bad("empty mandatory name", others + av(kind, b"") + EOL, "Invalid_Encoding")
    for kind, width in ((6, 4), (7, 8), (10, 16)):
        for length in (0, 1, width - 1, width + 1, 32):
            bad("fixed-width AV length", encoded_names + av(kind, b"\0" * length) + EOL, "Invalid_Length")
    for position in range(16):
        value = bytearray(16)
        value[position] = 1
        bad("unsupported nonzero channel binding", encoded_names + av(10, value) + EOL, "Invalid_Protocol")
    for kind, value in baseline + [(3, b"a\0"), (4, b"a\0"), (5, b"a\0"), (9, b"a\0"), (10, b"\0" * 16)]:
        others = b"".join(av(k, v) for k, v in names if k != kind)
        bad("duplicate known AV", others + av(kind, value) * 2 + EOL, "Invalid_Encoding")
    bad("missing computer", av(2, DOMAIN) + EOL, "Invalid_Encoding")
    bad("missing domain", av(1, COMPUTER) + EOL, "Invalid_Encoding")
    bad("missing terminator", encoded_names, "Invalid_Encoding")
    bad("nonempty terminator", encoded_names + av(0, b"x"), "Invalid_Encoding")
    bad("bytes after terminator", encoded_names + EOL + EOL, "Invalid_Encoding")
    bad("entry exceeds remaining bytes", encoded_names + struct.pack("<HH", 7, 65535) + EOL, "Invalid_Length")
    # A TargetInfo that fits the challenge but not the AUTHENTICATE message, where it comes
    # with the name of the wanted server. With the longest name it is over the limit alone.
    for host in ("x", HOST, "a" * 255):
        size = 65257 - 2 * len(host)
        good("AUTHENTICATE message of 65,535 bytes", names + [(8, b"\x11" * size)], host=host)
        for size in (size + 1, 65400):
            bad("AUTHENTICATE message over 65,535 bytes",
                encoded_names + av(8, b"\x11" * size) + EOL, "Resource_Limit", host)
    valid_info = b"".join(av(k, v) for k, v in baseline) + EOL
    for cut in range(len(valid_info)):
        bad("truncated AV list", valid_info[:cut])
    for host in (b"", b"\0", b"a\0", b"\xff", b"a\x80", b"\xe5\x90", b"\xed\xa0\x80"):
        bad("unusable host", valid_info, "Unsupported_Feature", host)
    return cases


def run_cases(cases: list[tuple[str, str]], label: str) -> None:
    probe = ROOT / "build" / "bin" / ("ntlm_av_probe.exe" if sys.platform == "win32" else "ntlm_av_probe")
    result = subprocess.run([str(probe)], input="\n".join(line for _, line in cases) + "\n",
                            text=True, capture_output=True, timeout=600)
    if result.returncode != 0 or result.stdout.strip() != f"PASS {len(cases)}":
        print(result.stdout + result.stderr, file=sys.stderr)
        raise RuntimeError(f"NTLM {label} conformance failed; fixture ordering is deterministic")
    first = cases[0][1].split()
    changed = bytearray.fromhex(first[4])
    changed[-1] ^= 1
    wrong = " ".join(first[:4] + [changed.hex()])
    other_host = " ".join(first[:2] + [HOST.upper().encode().hex()] + first[3:])
    false_reject = " ".join(first[:3] + ["-", "-"])
    for corrupt_fixture in (wrong, other_host, false_reject):
        check = subprocess.run([str(probe)], input=corrupt_fixture + "\n", text=True,
                               capture_output=True, timeout=30)
        if check.returncode == 0 or "raised PROGRAM_ERROR" not in check.stderr:
            raise RuntimeError("probe sensitivity check failed or could not execute")
    print(f"PASS: {len(cases)} {label} fixtures, {2 * len(cases)} rebased cases; core/public agreement; three sensitivity checks")


if __name__ == "__main__":
    run_cases(fixtures(), "AV")
