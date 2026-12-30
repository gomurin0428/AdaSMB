#!/usr/bin/env python3
"""SHA-1, HMAC-SHA1 and PBKDF2 differential tests against Python's hashlib.

SMB.SHA1 is what Kerberos' AES encryption types are made of (RFC 3962). The
fixtures are the vectors of RFC 2202 and RFC 6070 (without its case of
16,777,216 iterations); every message length up to 200 bytes and the lengths
around larger block boundaries, up to the frame limit, under keys shorter
than, as long as and longer than a block; and PBKDF2 with every output length
from 1 to 64 bytes, salts up to the 1,024 bytes SMB.SHA1 takes and seeded
random passwords. crypto_probe computes each of them at two or three array
bounds (see Check_SHA1 and Check_PBKDF2).
"""

from __future__ import annotations

import hashlib
import hmac
import pathlib
import random
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
FRAME = 1_048_576
MAXIMUM_SALT = 1_024
MAXIMUM_KEY = 64

RFC_2202 = (
    (b"\x0b" * 20, b"Hi There", "b617318655057264e28bc0b6fb378c8ef146be00"),
    (b"Jefe", b"what do ya want for nothing?",
     "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"),
    (b"\xaa" * 20, b"\xdd" * 50, "125d7342b9ac11cd91a39af48aa17b4f63f175d3"),
    (bytes(range(1, 26)), b"\xcd" * 50,
     "4c9007f4026250c6bc8414f9bf50c86c2d7235da"),
    (b"\x0c" * 20, b"Test With Truncation",
     "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04"),
    (b"\xaa" * 80, b"Test Using Larger Than Block-Size Key - Hash Key First",
     "aa4ae5e15272d00e95705637ce8a3b55ed402112"),
    (b"\xaa" * 80, b"Test Using Larger Than Block-Size Key and Larger Than One "
     b"Block-Size Data", "e8e99d0f45237d786d6bbaa7965c7808bbff1a91"),
)
RFC_6070 = (
    (b"password", b"salt", 1, "0c60c80f961f0e71f3a9b524af6012062fe037a6"),
    (b"password", b"salt", 2, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"),
    (b"password", b"salt", 4096, "4b007901b765489abead49d926f721d065a429c1"),
    (b"passwordPASSWORDpassword", b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
     4096, "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038"),
    (b"pass\0word", b"sa\0lt", 4096, "56fa6aa75548099dcc37d7f03425e0c3"),
)


def patterned(size: int, seed: int) -> bytes:
    cycle = bytes((37 * index + seed) % 256 for index in range(256))
    return cycle * (size // 256) + cycle[:size % 256]


def field(data: bytes) -> str:
    return data.hex() or "-"


def fixtures() -> list[str]:
    cases: list[str] = []

    def mac(key: bytes, data: bytes, known: str | None = None) -> None:
        result = hmac.digest(key, data, "sha1").hex()
        if known is not None and result != known:
            raise AssertionError("HMAC-SHA1 differs from an RFC 2202 vector")
        cases.append(f"H1 {field(key)} {field(data)} "
                     f"{hashlib.sha1(data).hexdigest()} {result}")

    def derive(password: bytes, salt: bytes, iterations: int, length: int,
               known: str | None = None) -> None:
        result = hashlib.pbkdf2_hmac("sha1", password, salt, iterations, length).hex()
        if known is not None and result != known:
            raise AssertionError("PBKDF2 differs from an RFC 6070 vector")
        cases.append(f"P {field(password)} {field(salt)} {iterations} {result}")

    for key, data, known in RFC_2202:
        mac(key, data, known)
    for key_size in (0, 1, 16, 32, 63, 64, 65, 128, 129):
        for size in range(200):
            mac(patterned(key_size, 197), patterned(size, 11))
    for size in (255, 256, 257, 1023, 1024, 1025, 65_535, 65_536, 65_537,
                 FRAME - 65, FRAME - 9, FRAME - 1, FRAME):
        for data in (b"\0" * size, b"\xff" * size, patterned(size, 11)):
            mac(patterned(32, 197), data)
    mac(patterned(FRAME, 197), patterned(FRAME, 11))

    for password, salt, iterations, known in RFC_6070:
        derive(password, salt, iterations, len(known) // 2, known)
    for length in range(1, MAXIMUM_KEY + 1):
        derive(b"password", b"ATHENA.MIT.EDUraeburn", 3, length)
    for size in (0, 1, 51, 52, 53, 59, 60, 61, 115, 116, 117,
                 MAXIMUM_SALT - 1, MAXIMUM_SALT):
        derive(patterned(size, 5), patterned(size, 7), 2, 32)
    generator = random.Random(3962)
    for _ in range(100):
        derive(generator.randbytes(generator.randrange(0, 80)),
               generator.randbytes(generator.randrange(0, 80)),
               generator.randrange(1, 60), generator.choice((16, 32)))
    # Kerberos' default number of iterations, for both key lengths.
    derive("パスワード".encode(), "ADASMB.TEST山田".encode(), 4096, 16)
    derive("パスワード".encode(), "ADASMB.TEST山田".encode(), 4096, 32)
    return cases


def main() -> None:
    cases = fixtures()
    probe = ROOT / "build" / "bin" / ("crypto_probe.exe" if sys.platform == "win32" else "crypto_probe")
    result = subprocess.run([str(probe)], input="\n".join(cases) + "\n",
                            text=True, capture_output=True, timeout=600)
    if result.returncode != 0 or result.stdout.strip() != f"PASS {len(cases)}":
        print(result.stdout + result.stderr, file=sys.stderr)
        raise RuntimeError("SHA-1 conformance failed")
    # A change of any input or result must fail.
    variants = []
    mac_case = next(case for case in cases if case.startswith("H1 ")).split()
    for column in (1, 2, 3, 4):
        variants.append((mac_case, column))
    key_case = next(case for case in cases if case.startswith("P ")).split()
    for column in (1, 2, 4):
        variants.append((key_case, column))
    lines = []
    for original, column in variants:
        fields = list(original)
        corrupted = bytearray.fromhex(fields[column])
        corrupted[-1] ^= 0x80
        fields[column] = corrupted.hex()
        lines.append(" ".join(fields))
    lines.append(" ".join(key_case[:3] + [str(int(key_case[3]) + 1), key_case[4]]))
    for line in lines:
        check = subprocess.run([str(probe)], input=line + "\n",
                               text=True, capture_output=True, timeout=30)
        if check.returncode == 0 or "raised PROGRAM_ERROR" not in check.stderr:
            raise RuntimeError("SHA-1 probe sensitivity check failed or could not execute")
    print(f"PASS: {len(cases)} SHA-1, HMAC-SHA1 and PBKDF2 fixtures; "
          f"{len(lines)} sensitivity checks")


if __name__ == "__main__":
    main()
