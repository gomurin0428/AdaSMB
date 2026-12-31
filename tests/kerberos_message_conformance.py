#!/usr/bin/env python3
"""Kerberos message differential tests against kerberos_reference.py.

What SMB.Core_Kerberos writes must be, byte for byte, what the reference
writes for the same names, keys, tickets and random bytes. What it reads, from
sound messages and from damaged ones, must be what the reference reads:
kerberos_probe takes the message and every value found in it.

The fixtures cover names, tickets and tokens up to the sizes at which the
length of an element takes another byte; every truncation, every missing byte
and several changes of every byte of one message of each kind; lengths written
in more bytes than necessary; and seeded random messages and damage.
kerberos_probe also writes each message into a buffer that is one byte short
and into one that is larger.
"""

from __future__ import annotations

import datetime
import pathlib
import random
import subprocess
import sys

import kerberos_reference as reference
from kerberos_reference import (
    BIT_STRING, ENUMERATED, INTEGER, OCTET_STRING, SEQUENCE, STRING, TIME, Drawn,
    application, context, element, encrypted, encryption_key, field, filetime,
    find, integer, number, octets, principal, secret, sequence, string, time_text)

ROOT = pathlib.Path(__file__).resolve().parents[1]
SECOND = 10_000_000
END = 2_650_467_744_000_000_000
NOW = 134_431_140_450_000_000  # 2026-12-30

generator = random.Random(4120)
drawn_bytes = generator.randbytes


def drawn() -> Drawn:
    return Drawn(drawn_bytes(Drawn.SIZE))


def text(data: bytes | None) -> str:
    return "-" if data is None else data.hex() or "."


def secret_text(part: tuple[int, bytes] | None) -> str:
    return f"{part[0]} {text(part[1])}" if part else "- -"


# Reading: the record for each kind of message

def error_record(data: bytes) -> str:
    message = find(data, 0x7E, SEQUENCE)
    details = field(message, 12, OCTET_STRING, SEQUENCE)
    description = reference.key_description(details)
    found = "-"
    if description:
        kind, salt, iterations = description
        found = f"{kind} {text(salt)} {iterations}"
    return (f"E {text(data)} {number(field(message, 6, INTEGER))} {reference.explained(details)} "
            f"{filetime(field(message, 4, TIME))} {text(field(message, 7, STRING))} {found}")


def reply_record(data: bytes, mode: str) -> str:
    message = find(data, 0x6B if mode == "RR" else 0x6D, SEQUENCE)
    return (f"{mode} {text(data)} {text(field(message, 2, SEQUENCE))} "
            f"{text(field(message, 3))} {text(field(message, 4))} "
            f"{text(field(message, 5))} {secret_text(secret(message, 6))}")


def details_record(data: bytes) -> str:
    part = find(data, 0x79, SEQUENCE)
    if part is None:
        part = find(data, 0x7A, SEQUENCE)
    names = reference.strings(field(part, 10, SEQUENCE, 0xA1, SEQUENCE))
    confirms, confirmation = reference.confirmation(part)
    return " ".join(
        [f"RD {text(data)} {text(reference.read_key(part, 0))} "
         f"{number(field(part, 2, INTEGER))} {filetime(field(part, 5, TIME))} "
         f"{confirms} {text(confirmation)} {text(field(part, 9, STRING))}", *map(text, names)])


def answer_record(data: bytes) -> str:
    response = field(data, 1, SEQUENCE)
    message = reference.server_message(field(response, 2, OCTET_STRING))
    code = number(field(find(message, 0x7E, SEQUENCE), 6, INTEGER))
    return (f"LA {text(data)} {number(field(response, 0, ENUMERATED))} {code} "
            f"{secret_text(secret(find(message, 0x6F, SEQUENCE), 2))}")


def logon_record(data: bytes) -> str:
    part = find(data, 0x7B, SEQUENCE)
    return (f"LD {text(data)} {text(field(part, 0, TIME))} "
            f"{number(field(part, 1, INTEGER))} {field(part, 2) is not None} "
            f"{text(reference.read_key(part, 2))}")


# Sound messages. With "some", a field may be missing.

def some(item: bytes) -> bytes:
    return item if generator.random() < 0.85 else b""


def moment() -> int:
    return generator.randrange(END // SECOND) * SECOND


def name_bytes(limit: int = 30) -> bytes:
    return drawn_bytes(generator.randrange(limit))


def any_number() -> int:
    return generator.choice((0, 1, 5, 25, 127, 128, 255, 256, 65_535, 2 ** 23, 2 ** 31 - 257,
                             2 ** 31 - 256, 2 ** 31 - 1, 2 ** 31, 2 ** 32, -1, -129,
                             generator.randrange(2 ** 31)))


def any_kind() -> int:
    """An encryption type, at times one that is not for AES"""
    return generator.choice((17, 17, 17, 18, 18, 18, 16, 19, 23, any_number()))


def any_key() -> bytes:
    """An EncryptionKey, at times one that is not for AES or of a wrong length"""
    if generator.random() < 0.7:
        return encryption_key(drawn_bytes(generator.choice((16, 32))))
    return sequence(some(context(0, integer(generator.choice((16, 17, 18, 19, 23))))),
                    some(context(1, octets(drawn_bytes(generator.choice((0, 8, 16, 24, 32, 33)))))))


def description_entry(kind: int) -> bytes:
    count = generator.choice((b"\0\0\x10\0", b"\0\0\x0f\xff", b"\0\1\x86\xa0", b"\x7f\xff\xff\xff",
                              b"\x80\0\0\0", b"\xff\xff\xff\xff", b"", b"\0\x10\0",
                              b"\0\0\0\x10\0", drawn_bytes(4)))
    return sequence(some(context(0, integer(kind))),
                    some(context(1, string(name_bytes()))),
                    some(context(2, octets(count))))


def methods() -> bytes:
    """A list of PA-DATA, most with an ETYPE-INFO2"""
    entries = [description_entry(generator.choice((17, 18, 18, 23, 3)))
               for _ in range(generator.randrange(4))]
    items = [reference.method(kind, name_bytes()) for kind in generator.sample((2, 11, 16, 136), 2)]
    items.insert(generator.randrange(3), some(reference.method(19, sequence(*entries))))
    if generator.random() < 0.1:
        items.append(reference.method(19, sequence(description_entry(18))))
    return b"".join(items)


def explanation() -> bytes:
    """The reason for an error as Windows gives it, at times of another type or
    length"""
    return sequence(some(context(1, integer(3))) or context(1, integer(any_number())),
                    some(context(2, octets(drawn_bytes(12)))) or context(2, octets(name_bytes())))


def error_message(details: bytes) -> bytes:
    return application(30, sequence(
        some(context(0, integer(5))), some(context(1, integer(30))),
        some(context(2, element(TIME, time_text(moment())))), some(context(3, integer(1))),
        some(context(4, element(TIME, time_text(moment())))), some(context(5, integer(999_999))),
        some(context(6, integer(any_number()))), some(context(7, string(name_bytes()))),
        some(context(8, principal(1, name_bytes()))), some(context(9, string(name_bytes()))),
        some(context(10, principal(2, b"krbtgt", name_bytes()))),
        some(context(12, octets(details)))))


def reply(kind: int, realm: bytes, user: bytes, ticket: bytes) -> bytes:
    return application(kind, sequence(
        context(0, integer(5)), context(1, integer(kind)),
        some(context(2, sequence(methods()))),
        context(3, string(realm)), context(4, principal(1, user)), context(5, ticket),
        context(6, encrypted(drawn_bytes(32), 3, drawn_bytes(16), drawn_bytes(50)))))


def loose_reply(kind: int) -> bytes:
    return application(kind, sequence(
        some(context(0, integer(5))), some(context(1, integer(kind))),
        some(context(2, sequence(methods()))), some(context(3, string(name_bytes()))),
        some(context(4, principal(1, name_bytes()))),
        some(context(5, application(1, sequence(name_bytes())))),
        some(context(6, sequence(some(context(0, integer(any_kind()))),
                                 some(context(1, integer(3))),
                                 some(context(2, octets(name_bytes()))))))))


def details() -> bytes:
    names = [name_bytes() for _ in range(generator.randrange(4))]
    return application(generator.choice((25, 25, 26, 26, 27)), sequence(
        some(context(0, any_key())), some(context(1, sequence())),
        some(context(2, integer(any_number()))),
        some(context(4, element(BIT_STRING, generator.choice(
            (b"\0\x40\xe1\0\0", b"\0\x40\xe0\0\0", b"\0\xff\xfe\xff\xff", b"\0\xe1", b"\0\0\1", b""))))),
        some(context(5, element(TIME, time_text(moment())))),
        some(context(7, element(TIME, time_text(moment())))),
        some(context(9, string(name_bytes()))), some(context(10, principal(2, *names))),
        some(context(12, sequence(
            some(reference.method(165, drawn_bytes(4))),
            some(reference.method(generator.choice((149, 149, 148)), sequence(
                some(context(0, integer(16))), some(context(1, octets(drawn_bytes(12))))))),
            some(reference.method(149, sequence(context(1, octets(b"second"))))))))))


def answer() -> bytes:
    if generator.random() < 0.6:
        message = b"\2\0" + some(application(15, sequence(
            context(0, integer(5)), context(1, integer(15)),
            some(context(2, sequence(some(context(0, integer(any_kind()))),
                                     some(context(2, octets(name_bytes(200))))))))))
    else:
        message = b"\3\0" + some(error_message(explanation()))
    return context(1, sequence(
        some(context(0, integer(generator.choice((0, 1, 2, 3)), ENUMERATED))),
        some(context(1, reference.MICROSOFT_KERBEROS)),
        some(context(2, octets(application(0, some(reference.KERBEROS), message)))),
        some(context(3, octets(drawn_bytes(28))))))


def logon_details() -> bytes:
    return application(27, sequence(
        some(context(0, element(TIME, time_text(moment())))),
        some(context(1, integer(generator.randrange(1_000_000)))),
        some(context(2, any_key())), some(context(3, integer(any_number())))))


READERS = (
    (lambda: error_message(sequence(methods())), error_record),
    (lambda: error_message(explanation()), error_record),
    (lambda: loose_reply(11), lambda data: reply_record(data, "RR")),
    (lambda: loose_reply(13), lambda data: reply_record(data, "RS")),
    (details, details_record),
    (answer, answer_record),
    (logon_details, logon_record),
)


# Damage

def rewritten(data: bytes) -> bytes:
    """The same message with some lengths in more bytes than necessary"""
    out = b""
    for tag, content in reference.elements(data):
        if tag >= 0x60 or tag == SEQUENCE:
            content = rewritten(content)
        count = generator.choice((0, 0, 1, 2, 3, 5))
        count = max(count, (len(content).bit_length() + 7) // 8 if len(content) >= 128 else 0)
        size = (bytes([128 + count]) + len(content).to_bytes(count, "big") if count
                else bytes([len(content)]))
        out += bytes([tag]) + size + content
    return out


def damaged(data: bytes) -> bytes:
    at = generator.randrange(len(data))
    return generator.choice((
        lambda: data[:at],
        lambda: data[:at] + data[at + 1:],
        lambda: data[:at] + drawn_bytes(1) + data[at:],
        lambda: data[:at] + drawn_bytes(1) + data[at + 1:],
        lambda: data[:at] + bytes([data[at] ^ 1 << generator.randrange(8)]) + data[at + 1:],
        lambda: data[:at] + data[at:][::-1]))()


def every_damage(data: bytes):
    for at, value in enumerate(data):
        yield data[:at]
        yield data[:at] + data[at + 1:]
        for other in {0, 0x80, 0x81, 0xFF, value ^ 1, (value + 1) % 256, value ^ 0x20}:
            yield data[:at] + bytes([other]) + data[at + 1:]


def complete(make) -> bytes:
    """A message of this kind with every field"""
    global some
    keep, some = some, lambda item: item
    try:
        return min((make() for _ in range(40)), key=lambda data: abs(len(data) - 230))
    finally:
        some = keep


def reading_fixtures():
    for make, record in READERS:
        for data in every_damage(complete(make)):
            yield record(data)
        for _ in range(1_000):
            data = make()
            yield record(data)
            yield record(rewritten(data))
            yield record(damaged(data))


# Writing

def writing_fixtures():
    lengths = ((1, 1, 1), (8, 11, 15), (100, 100, 100), (127, 127, 127), (128, 128, 128),
               (255, 255, 255), (256, 200, 250), (768, 255, 255))
    tickets = (0, 1, 90, 127, 128, 255, 256, 1_500, 65_000)
    for size in (16, 32):
        for user, realm, host in lengths:
            names = [drawn_bytes(count) for count in (user, realm, host)]
            for ticket in tickets if user == 8 else (300,):
                yield from written(*names, drawn_bytes(ticket), drawn_bytes(size), drawn())
        for _ in range(60):
            names = [drawn_bytes(generator.randrange(1, 60)) for _ in range(3)]
            yield from written(*names, drawn_bytes(generator.randrange(400)), drawn_bytes(size),
                               drawn())
        for number_bytes in ("00000000", "0000007f", "00000080", "000000ff", "00000100",
                             "00007fff", "00008000", "007fffff", "00800000", "7fffffff",
                             "80000000", "ffffffff"):
            # The nonce, and with its last bytes the microseconds
            data = drawn_bytes(16) + bytes.fromhex(number_bytes + number_bytes[2:]) + drawn_bytes(32)
            yield from written(b"user", b"REALM", b"host", b"ticket", drawn_bytes(size), Drawn(data))
    # Lengths of three bytes
    yield from written(b"user", b"REALM", b"host", drawn_bytes(70_000), drawn_bytes(32), drawn())
    # User principal names, and an @ where it means nothing
    for user in (b"alice@mail.test", b"@", b"@alice", b"alice@", b"alice?mail.test"):
        yield from written(user, b"RE@LM", b"ho@st", b"ticket", drawn_bytes(32), drawn())


def written(user: bytes, realm: bytes, host: bytes, ticket: bytes, key: bytes, random_part: Drawn):
    time = generator.randrange(NOW, 2 * NOW)
    start = f"WR {user.hex()} {realm.hex()}"
    data = random_part.data.hex()
    yield (f"{start} - {data} {time} {reference.realm_request(user, realm, random_part).hex()}")
    yield (f"{start} {key.hex()} {data} {time} "
           f"{reference.realm_request(user, realm, random_part, key, time).hex()}")
    client = string(realm), principal(1, user)
    message = reference.service_request(*client, ticket, realm, host, key, random_part, time)
    yield (f"WS {reply(11, realm, user, ticket).hex()} {realm.hex()} {host.hex()} {key.hex()} "
           f"{data} {time} {message.hex()}")
    message = reference.logon_token(*client, ticket, key, random_part, time)
    yield f"WL {reply(13, realm, user, ticket).hex()} {key.hex()} {data} {time} {message.hex()}"


def time_fixtures():
    times = {0, 1, SECOND - 1, SECOND, 59 * SECOND, 60 * SECOND, 3_599 * SECOND, 3_600 * SECOND,
             86_399 * SECOND, 86_400 * SECOND, END - 1, END - SECOND, NOW}
    for year in (1601, 1604, 1700, 1899, 1900, 1970, 1999, 2000, 2026, 2027, 2028, 2100, 9999):
        for month in range(1, 13):
            first = (datetime.datetime(year, month, 1) - reference.EPOCH).days * 86_400 * SECOND
            times.update((max(first - 1, 0), first))
    times.update(generator.randrange(END) for _ in range(500))
    for time in sorted(times):
        yield f"T {time} {time_text(time).hex()}"


def run(cases: list[str]) -> subprocess.CompletedProcess:
    probe = ROOT / "build" / "bin" / ("kerberos_probe.exe" if sys.platform == "win32" else "kerberos_probe")
    return subprocess.run([str(probe)], input="\n".join(cases) + "\n",
                          text=True, capture_output=True, timeout=600)


# What each field of a record is: bytes, a number, a time, a Boolean or an
# encryption type
FORMATS = {
    "T": "tx", "E": "xnntxkxn", "RR": "xxxxxkx", "RS": "xxxxxkx", "RD": "xxntbxxxx",
    "LA": "xnnkx", "LD": "xxnbx", "WR": "xxxxtx", "WS": "xxxxxtx", "WL": "xxxtx",
}


def sensitivity_checks(cases: list[str]) -> int:
    """A change of any one field of a record must fail."""
    checks = 0
    for kind, formats in FORMATS.items():
        # The shortest record with every field and nothing missing or empty
        example = min((case for case in cases
                       if case.startswith(kind + " ") and case.count(" ") == len(formats)
                       and not {"-", "."} & set(case.split())), key=len)
        for column, format in enumerate(formats, 1):
            fields = example.split()
            if format == "n":
                fields[column] = str(abs(int(fields[column]) - 1))
            elif format == "t":
                fields[column] = str(int(fields[column]) + SECOND)
            elif format == "b":
                fields[column] = str(fields[column] != "True")
            elif format == "k":
                fields[column] = {"17": "18", "18": "17"}[fields[column]]
            else:
                # In a message, the first byte is the tag of all of it.
                data = bytearray.fromhex(fields[column])
                data[0] ^= 1
                fields[column] = data.hex()
            result = run([" ".join(fields)])
            if result.returncode == 0 or "raised PROGRAM_ERROR" not in result.stderr:
                raise RuntimeError(f"{kind} probe sensitivity check {column} failed or could not "
                                   "execute: " + result.stderr)
            checks += 1
    return checks


def main() -> None:
    cases = [*time_fixtures(), *reading_fixtures(), *writing_fixtures()]
    result = run(cases)
    if result.returncode != 0 or result.stdout.strip() != f"PASS {len(cases)}":
        print(result.stdout[-2000:] + result.stderr[-2000:], file=sys.stderr)
        raise RuntimeError("Kerberos message conformance failed")
    checks = sensitivity_checks(cases)
    print(f"PASS: {len(cases)} Kerberos message fixtures; {checks} sensitivity checks")


if __name__ == "__main__":
    main()
