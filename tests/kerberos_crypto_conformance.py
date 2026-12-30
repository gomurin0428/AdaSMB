#!/usr/bin/env python3
"""Kerberos AES encryption differential tests against Python's cryptography.

SMB.Kerberos_Crypto implements the encryption types 17 and 18 (RFC 3961 and
RFC 3962). The reference here takes AES in CBC mode from cryptography, a
test-only dependency, and HMAC-SHA1 and PBKDF2 from Python's standard library.
What those do not have, n-fold, the derived keys and ciphertext stealing, is
written out below in another way than in Ada, and the RFCs' vectors check it
first. They have none for the keys of a usage, a whole message or a checksum.
There this shares the client's reading of RFC 3961 5.3, and the evidence is
the vectors of MIT krb5 in Kerberos_Crypto_Tests.

The fixtures cover every key usage in both encryption types; every length of
plain text up to 100 bytes, the lengths around larger block boundaries and the
largest; seeded random keys, passwords and salts; and n-fold for every pair of
lengths up to 24 bytes and the largest. crypto_probe also checks that a changed
message is rejected and leaves only zeros (see Check_Kerberos).
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import math
import pathlib
import random
import subprocess
import sys

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError as error:
    raise RuntimeError(
        "Python's cryptography package is required for kerberos-crypto-test and mutation testing"
    ) from error

ROOT = pathlib.Path(__file__).resolve().parents[1]
MAXIMUM = 1_048_576
OVERHEAD = 28

RFC_3961_FOLDS = (
    (b"012345", "be072631276b1955"),
    (b"password", "78a07b6caf85fa"),
    (b"Rough Consensus, and Running Code", "bb6ed30870b7f0e0"),
    (b"password", "59e4a8ca7c0385c3c37b3f6d2000247cb6e6bd5b3e"),
    (b"MASSACHVSETTS INSTITVTE OF TECHNOLOGY",
     "db3b0d8f0b061e603282b308a50841229ad798fab9540c1b"),
    (b"Q", "518a54a215a8452a518a54a215a8452a518a54a215"),
    (b"ba", "fb25d531ae8974499f52fd92ea9857c4ba24cf297e"),
    (b"kerberos", "6b65726265726f737b9b5b2b93132b93"),
)
RFC_3962_KEYS = (
    (b"password", b"ATHENA.MIT.EDUraeburn", 1200,
     "55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a"),
    (b"password", b"ATHENA.MIT.EDUraeburn", 1200,
     "4c01cd46d632d01e6dbe230a01ed642a"),
)
RFC_3962_CTS = (
    (17, "c6353568f2bf8cb4d8a580362da7ff7f97"),
    (31, "fc00783e0efdb2c1d445d4c8eff7ed2297687268d6ecccc0c07b25e25ecfe5"),
    (48, "97687268d6ecccc0c07b25e25ecfe5849dad8bbb96c4cdc03bc103e1a194bbd8"
         "39312523a78662d5be7fcbcc98ebf5a8"),
)


def n_fold(data: bytes, length: int) -> bytes:
    """RFC 3961 5.1, on whole numbers."""
    bits = 8 * len(data)
    value = int.from_bytes(data, "big")
    copies = b"".join(
        ((value >> turn | value << bits - turn) % 2 ** bits).to_bytes(len(data), "big")
        for turn in (13 * copy % bits
                     for copy in range(math.lcm(len(data), length) // len(data))))
    total = sum(int.from_bytes(copies[at:at + length], "big")
                for at in range(0, len(copies), length))
    # Adding the carry back in makes this the remainder modulo 2 ** n - 1,
    # except that a multiple of it stays all ones instead of becoming zero.
    ones = 2 ** (8 * length) - 1
    return (total and (total - 1) % ones + 1).to_bytes(length, "big")


def cbc(key: bytes, data: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.CBC(bytes(16))).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def encrypt_cts(key: bytes, data: bytes) -> bytes:
    """RFC 3962 5: CBC, the last two blocks swapped, cut to the length."""
    padded = cbc(key, data + bytes(-len(data) % 16))
    if len(padded) == 16:
        return padded
    return (padded[:-32] + padded[-16:] + padded[-32:-16])[:len(data)]


def derive(key: bytes, purpose: bytes) -> bytes:
    """RFC 3961 5.1 and 5.3: K1 = E(n-fold), K2 = E(K1), which is CBC over
    the folded constant and a block of zeros."""
    return cbc(key, n_fold(purpose, 16) + bytes(16))[:len(key)]


def usage_key(key: bytes, usage: int, purpose: int) -> bytes:
    return derive(key, usage.to_bytes(4, "big") + bytes([purpose]))


def checksum(key: bytes, usage: int, data: bytes, purpose: int = 0x99) -> bytes:
    return hmac.digest(usage_key(key, usage, purpose), data, "sha1")[:12]


def seal(key: bytes, usage: int, confounder: bytes, plain: bytes) -> bytes:
    data = confounder + plain
    return (encrypt_cts(usage_key(key, usage, 0xAA), data)
            + checksum(key, usage, data, 0x55))


@functools.cache
def string_to_key(password: bytes, salt: bytes, iterations: int, length: int) -> bytes:
    return derive(hashlib.pbkdf2_hmac("sha1", password, salt, iterations, length),
                  b"kerberos")


def check_reference() -> None:
    for data, known in RFC_3961_FOLDS:
        if n_fold(data, len(known) // 2).hex() != known:
            raise AssertionError("n-fold differs from an RFC 3961 vector")
    for password, salt, iterations, known in RFC_3962_KEYS:
        if string_to_key(password, salt, iterations, len(known) // 2).hex() != known:
            raise AssertionError("string-to-key differs from an RFC 3962 vector")
    text = b"I would like the General Gau's Chicken, please, and wonton soup."
    for length, known in RFC_3962_CTS:
        if encrypt_cts(b"chicken teriyaki", text[:length]).hex() != known:
            raise AssertionError("ciphertext stealing differs from an RFC 3962 vector")


def fixtures() -> list[str]:
    cases: list[str] = []
    generator = random.Random(3961)

    def field(data: bytes) -> str:
        return data.hex() or "-"

    def message(key: bytes, usage: int, plain: bytes) -> None:
        confounder = generator.randbytes(16)
        cases.append(f"KE {key.hex()} {usage:02x}{confounder.hex()} {field(plain)} "
                     f"{seal(key, usage, confounder, plain).hex()}")
        cases.append(f"KC {key.hex()} {usage:02x} {field(plain)} "
                     f"{checksum(key, usage, plain).hex()}")

    for length in (16, 32):
        for usage in range(1, 256):
            message(generator.randbytes(length), usage, generator.randbytes(40))
        for size in range(101):
            message(generator.randbytes(length), 7, generator.randbytes(size))
        for size in (255, 256, 257, 1023, 1024, 1025, 4095, 4096, 4097,
                     65_535, 65_536, 65_537):
            message(generator.randbytes(length), 3, generator.randbytes(size))
        for key in (bytes(length), b"\xff" * length):
            message(key, 1, bytes(32))
            message(key, 1, b"\xff" * 32)
        for _ in range(30):
            password = generator.randbytes(generator.randrange(0, 80))
            salt = generator.randbytes(generator.randrange(0, 80))
            iterations = generator.randrange(1, 40)
            cases.append(f"KS {field(password)} {field(salt)} {iterations} "
                         f"{string_to_key(password, salt, iterations, length).hex()}")
    message(generator.randbytes(16), 8, generator.randbytes(MAXIMUM - OVERHEAD))
    for data_length in (*range(1, 25), 37, 63, 64):
        for length in (*range(1, 25), 32, 63, 64):
            data = generator.randbytes(data_length)
            cases.append(f"KF {data.hex()} {n_fold(data, length).hex()} - -")
    for data_length, length in ((4, 2), (6, 4), (16, 8), (5, 16)):
        for data in (b"\xff" * data_length, bytes(data_length)):
            cases.append(f"KF {data.hex()} {n_fold(data, length).hex()} - -")
    return cases


def main() -> None:
    check_reference()
    cases = fixtures()
    probe = ROOT / "build" / "bin" / ("crypto_probe.exe" if sys.platform == "win32" else "crypto_probe")
    result = subprocess.run([str(probe)], input="\n".join(cases) + "\n",
                            text=True, capture_output=True, timeout=600)
    if result.returncode != 0 or result.stdout.strip() != f"PASS {len(cases)}":
        print(result.stdout + result.stderr, file=sys.stderr)
        raise RuntimeError("Kerberos encryption conformance failed")
    # A change of any input or result must fail.
    variants = 0
    for mode, columns in (("KE", (1, 2, 3, 4)), ("KC", (1, 2, 3, 4)),
                          ("KS", (1, 2, 4)), ("KF", (1, 2))):
        example = next(case for case in cases
                       if case.startswith(mode + " ") and " - " not in case.replace(" - -", ""))
        for column in columns:
            fields = example.split()
            corrupted = bytearray.fromhex(fields[column])
            corrupted[-1] ^= 0x02
            fields[column] = corrupted.hex()
            check = subprocess.run([str(probe)], input=" ".join(fields) + "\n",
                                   text=True, capture_output=True, timeout=30)
            if check.returncode == 0 or "raised PROGRAM_ERROR" not in check.stderr:
                raise RuntimeError(
                    f"{mode} probe sensitivity check failed or could not execute")
            variants += 1
    print(f"PASS: {len(cases)} Kerberos encryption fixtures; {variants} sensitivity checks")


if __name__ == "__main__":
    main()
