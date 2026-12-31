#!/usr/bin/env python3
"""Kerberos exchange differential tests.

SMB.Core_KDC says which request comes next and whether an answer will do. Here
`client` follows the same rules, those of docs/kerberos-design.md, written in
another way: one function from the first request to the session key. The test
KDC and the test server (kerberos_kdc.py) check its requests and answer them.
kerberos_probe then goes through each logon with SMB.Core_KDC, which must
write the same requests, byte for byte, and end in the same way.

* FAULTS is a table of answers in which one thing is wrong, with the outcome
  that the design wants for it.
* NAMES has logons in which the KDC corrects the user or the realm, or
  somebody changes them on the way to it.
* Random logons vary the names, the encryption types, the salt, the iteration
  count, the clocks and what the KDC leaves out.
* In others a random part of an answer is wrong or missing, or a random byte
  of it is damaged.
* What Start takes for a name is compared with Python's UTF-8 decoder.
"""

from __future__ import annotations

import concurrent.futures
import dataclasses
import os
import pathlib
import random
import subprocess
import sys
import typing

import kerberos_reference as reference
from kerberos_crypto_conformance import checksum, string_to_key
from kerberos_kdc import (
    HOUR, KDC, SECOND, Account, Refusal, Server, key_methods, new_user, unseal, write_error)
from kerberos_message_conformance import damaged
from kerberos_reference import (
    ENUMERATED, INTEGER, OCTET_STRING, SEQUENCE, STRING, TIME, Drawn, field, filetime, find,
    key_description, key_type, number, read_key, secret, strings, time_text)

ROOT = pathlib.Path(__file__).resolve().parents[1]
END = 2_650_467_744_000_000_000
NOW = 134_431_140_450_000_000  # 2026-12-30
DAY = 24 * HOUR

generator = random.Random(4120)
draw = generator.randbytes


class Outcome(typing.NamedTuple):
    """How a logon ends: the stage, the Failure of SMB.Core_KDC, and the error's
    code, the realm that it names and the NTSTATUS that explains it"""
    stage: str
    failure: str = "None"
    code: int = 0
    realm: bytes = b""
    status: int = 0

    def fields(self) -> list[str]:
        return [self.stage, self.failure, str(self.code), str(self.status), text(self.realm)]


FINISHED = Outcome("Finished")


class Failed(Exception):
    """The logon ends with this Failure of SMB.Core_KDC. The realm is as a
    message shows it."""

    def __init__(self, failure: str, code: int = 0, realm: bytes | None = None, status: int = 0):
        super().__init__(failure)
        shown = bytes(value if 0x21 <= value <= 0x7E else ord("?") for value in (realm or b"")[:255])
        self.outcome = failure, code, shown, status


def client(user: bytes, password: bytes, realm: bytes, host: bytes, moments):
    """The client's part of a logon. It yields the stage and the request, and is
    sent the answer and the client's time when that arrives. moments has the
    random bytes and the client's time for each request."""
    difference = 0

    def corrected(time: int) -> int:
        other = (time + difference) % 2 ** 64
        return other if other < END else time

    def password_key(description) -> bytes:
        if description is None:
            raise Failed("No_AES_Key")
        kind, salt, iterations = description
        if not 4_096 <= iterations <= 100_000:
            raise Failed("Iterations")
        salt = realm + user if salt is None else salt
        if len(salt) > 1_024:
            raise Failed("Malformed")
        return string_to_key(password, salt, iterations, {17: 16, 18: 32}[kind])

    def reply(answer: bytes, tag: int):
        error = find(answer, 0x7E, SEQUENCE)
        code = number(field(error, 6, INTEGER))
        if code >= 0:
            raise Failed("Refused", code, field(error, 7, STRING) if code == 68 else None,
                         reference.explained(field(error, 12, OCTET_STRING, SEQUENCE)))
        message = find(answer, tag, SEQUENCE)
        granted, sealed = tuple(field(message, at) for at in (3, 4, 5)), secret(message, 6)
        if None in granted:
            raise Failed("Malformed")
        if sealed is None:
            raise Failed("No_AES_Key" if tag == 0x6B else "Malformed")
        return field(message, 2, SEQUENCE), granted, sealed

    def opened(sealed, key: bytes, usage: int, *tags: int) -> bytes | None:
        plain = unseal(key, usage, sealed[1]) if sealed[0] == key_type(key) else None
        if plain is None:
            raise Failed("Not_Decrypted")
        return next((part for tag in tags if (part := find(plain, tag, SEQUENCE)) is not None),
                    None)

    def reply_details(sealed, key: bytes, usage: int, nonce: int):
        part = opened(sealed, key, usage, 0x79, 0x7A)
        if number(field(part, 2, INTEGER)) != nonce:
            raise Failed("Mismatched")
        session = read_key(part, 0)
        if session is None:
            raise Failed("Malformed")
        return session, part, strings(field(part, 10, SEQUENCE, 0xA1, SEQUENCE))

    def same(names: list[bytes], *expected: bytes) -> bool:
        return [name.lower() for name in names] == [name.lower() for name in expected]

    def check_names(request: bytes, part: bytes, key: bytes, client_realm: bytes,
                    client_name: bytes) -> bytes:
        """The realm of an AS-REP, which must be for the names in the request
        unless the KDC confirms that it has received just that request"""
        named = field(part, 9, STRING) or b""
        if not 1 <= len(named) <= 255 or not same(names, b"krbtgt", named):
            raise Failed("Mismatched")
        confirms, confirmation = reference.confirmation(part)
        if confirms or confirmation is not None:
            if confirmation != checksum(key, 56, request):
                raise Failed("Mismatched")
        elif not same([named], realm):
            raise Failed("Other_Realm", 0, named)
        elif not same([find(client_realm, STRING) or b"",
                       *strings(field(find(client_name, SEQUENCE), 1, SEQUENCE))], realm, user):
            raise Failed("Other_User")
        return named

    # The realm's ticket, after an error that describes the password's key or
    # without one
    random_part, time = next(moments)
    request = reference.realm_request(user, realm, random_part)
    answer, arrived = yield "First_Request", request
    key = None
    error = find(answer, 0x7E, SEQUENCE)
    if number(field(error, 6, INTEGER)) == 25:
        server_time = filetime(field(error, 4, TIME))
        if server_time == 0:
            raise Failed("Malformed")
        key = password_key(key_description(field(error, 12, OCTET_STRING, SEQUENCE)))
        difference = server_time - arrived
        random_part, time = next(moments)
        request = reference.realm_request(user, realm, random_part, key, corrected(time))
        answer, arrived = yield "Timed_Request", request
    methods, granted, sealed = reply(answer, 0x6B)
    description = key_description(methods)
    if description or key is None:
        key = password_key(description or (sealed[0], None, 4_096))
    session, part, names = reply_details(sealed, key, 3, random_part.number)
    realm = check_names(request, part, key, *granted[:2])
    key = session
    server_time = filetime(field(part, 5, TIME))
    if server_time == 0:
        raise Failed("Malformed")
    difference = server_time - arrived

    # The server's ticket
    random_part, time = next(moments)
    answer, _ = yield "Service_Request", reference.service_request(
        *granted, realm, host, key, random_part, corrected(time))
    _, granted, sealed = reply(answer, 0x6D)
    key, part, names = reply_details(sealed, key, 8, random_part.number)
    if same(names[:1], b"krbtgt"):
        raise Failed("Other_Realm", 0, names[1] if len(names) > 1 else None)
    if not same(names, b"cifs", host) or not same([field(part, 9, STRING) or b""], realm):
        raise Failed("Mismatched")

    # The logon
    random_part, time = next(moments)
    time = corrected(time)
    answer, _ = yield "Logon", reference.logon_token(*granted, key, random_part, time)
    response = field(answer, 1, SEQUENCE)
    message = reference.server_message(field(response, 2, OCTET_STRING))
    code = number(field(find(message, 0x7E, SEQUENCE), 6, INTEGER))
    if code >= 0:
        raise Failed("Refused", code)
    state = number(field(response, 0, ENUMERATED))
    if state != 0:
        raise Failed({1: "Another_Round", 2: "Refused", 3: "Another_Round"}.get(state, "Malformed"))
    sealed = secret(find(message, 0x6F, SEQUENCE), 2)
    if sealed is None:
        raise Failed("Malformed")
    part = opened(sealed, key, 12, 0x7B)
    if ((field(part, 0, TIME), number(field(part, 1, INTEGER)))
            != (time_text(time), random_part.microseconds)):
        raise Failed("Mismatched")
    if field(part, 2) is None:
        return random_part.subkey(key)
    subkey = read_key(part, 2)
    if subkey is None:
        raise Failed("Malformed")
    return subkey


class Clock:
    """The KDC's time, which the servers have as well, and what the client's
    clock differs from it. Without a step, any time passes between two events."""

    def __init__(self, difference: int, step: int | None = None):
        self.now = NOW + generator.randrange(DAY)
        self.difference, self.step = difference, step

    def pass_time(self) -> None:
        self.now += generator.randrange(2 * SECOND) if self.step is None else self.step

    def servers(self) -> int:
        return self.now

    def clients(self) -> int:
        return self.now + self.difference


@dataclasses.dataclass
class Logon:
    """What the caller gives and who answers. on_the_way changes an AS-REQ, and
    disturb an answer after it is written. Whoever then no longer understands a
    request says error 60."""
    user: bytes
    password: bytes
    realm: bytes
    host: bytes
    kdc: KDC
    server: Server
    clock: Clock
    on_the_way: object = None
    disturb: object = None

    def answer(self, stage: str, request: bytes) -> bytes:
        if self.on_the_way and stage in ("First_Request", "Timed_Request"):
            request = self.on_the_way(request)
        try:
            answer = (self.server if stage == "Logon" else self.kdc).answer(request)
        except (AttributeError, IndexError, KeyError, TypeError, ValueError):
            if not self.disturb:
                raise
            answer = write_error({"code": 60, "time": self.clock.now, "realm": self.kdc.realm})
        return self.disturb(stage, answer) if self.disturb else answer


def text(data: bytes) -> str:
    return data.hex() or "."


def play(logon: Logon) -> tuple[str, Outcome]:
    """The record of a logon for kerberos_probe, and its outcome"""
    fields = ["X", *map(text, (logon.user, logon.password, logon.realm, logon.host))]
    clock = logon.clock
    inputs: list[str] = []

    def moments():
        while True:
            clock.pass_time()
            random_part, time = Drawn(draw(Drawn.SIZE)), clock.clients()
            inputs[:] = random_part.data.hex(), str(time)
            yield random_part, time

    exchange = client(logon.user, logon.password, logon.realm, logon.host, moments())
    stage, request = next(exchange)
    while True:
        clock.pass_time()
        answer = logon.answer(stage, request)
        clock.pass_time()
        arrived = clock.clients()
        fields += [*inputs, request.hex(), text(answer), str(arrived)]
        try:
            stage, request = exchange.send((answer, arrived))
            fields += Outcome(stage).fields()
        except Failed as failure:
            outcome = Outcome(stage, *failure.outcome)
            return " ".join([*fields, *outcome.fields()]), outcome
        except StopIteration as end:
            if end.value != logon.server.session_key:
                raise RuntimeError("the client and the server have different keys")
            return " ".join([*fields, *FINISHED.fields(), end.value.hex()]), FINISHED


USERS = (b"alice", b"Administrator", "加藤".encode(), "Jörg Größe".encode(), b"a")
OFFSETS = (0, 0, SECOND, -90 * 60 * SECOND, DAY, 3_650 * DAY, -3_650 * DAY, -NOW + DAY,
           END - NOW - 3 * DAY)


def new_logon(size: int = 32, session_size: int = 32, service_size: int = 32,
              confirms: bool = True, **account) -> Logon:
    """A logon that nothing disturbs. The caller's names may have another
    letter case than the KDC's, or if it confirms the request, name the realm
    in another way."""
    realm = generator.choice((b"ADASMB.TEST", b"EXAMPLE.COM", b"X"))
    name = generator.choice(USERS)
    password = generator.choice((b"secret", "パスワード".encode(), b"", draw(20).hex().encode()))
    clock = Clock(generator.choice(OFFSETS))
    kdc = KDC(realm, clock.servers, draw)
    kdc.session_size = session_size
    kdc.confirms = confirms
    kdc.aliases.add(b"nt4name")
    default_salt = account.get("salt") is None
    known = new_user(name, password, realm, size, **account)
    kdc.users[name.lower()] = kdc.users[b"first.last@mail.test"] = known
    host = generator.choice((b"server", b"dc1.adasmb.test", b"files.example.com"))
    service = Account(b"cifs/" + host, draw(service_size))
    kdc.services[service.name] = service
    logon = Logon(name, password, realm, host, kdc, Server(realm, service.key, clock.servers, draw),
                  clock)
    logon.host = generator.choice((host, host.upper()))
    if not default_salt:
        logon.realm = generator.choice((realm, realm.lower(), *[b"NT4NAME"][:confirms]))
        logon.user = generator.choice((name, name.upper(), *[b"First.Last@mail.test"][:confirms]))
    return logon


def set_parts(**parts):
    return lambda known: known.update(parts)


def unconfirmed(**parts):
    """An answer from a KDC that knows nothing of RFC 6806 11"""
    return set_parts(flags=0x40E00000, confirmed=None, **parts)


def add(name: str, value: int):
    return lambda known: known.update({name: known[name] + value})


def refuse(code: int, **parts):
    def change(_):
        raise Refusal(code, **parts)
    return change


def entries(*items: bytes):
    """The methods of an answer with these ETYPE-INFO2 entries"""
    content = reference.sequence(*items)
    return set_parts(methods=reference.sequence(reference.method(19, content)))


def entry(kind: int = 18, salt: bytes = b"salt", iterations: int = 4_096) -> bytes:
    return reference.sequence(
        reference.context(0, reference.integer(kind)),
        reference.context(1, reference.string(salt)),
        reference.context(2, reference.octets(iterations.to_bytes(4, "big"))))


RC4_SECRET = reference.sequence(
    reference.context(0, reference.integer(23)), reference.context(2, reference.octets(bytes(200))))

# The answer that is wrong, what is wrong, and what the logon at that stage
# ends with: the failure, the code, the realm and the status if there is one
FAULTS = (
    ("error", set_parts(code=6), "Refused", 6, b""),
    ("error", set_parts(code=18), "Refused", 18, b""),
    ("error", set_parts(code=18, methods=reference.explanation(0xC0000234)), "Refused", 18, b"",
     0xC0000234),
    ("error", set_parts(code=0), "Refused", 0, b""),
    ("error", set_parts(code=0, methods=reference.explanation(1)), "Refused", 0, b"", 1),
    ("error", set_parts(code=68, client_realm=b"OTHER.TEST"), "Refused", 68, b"OTHER.TEST"),
    ("error", set_parts(code=68, client_realm=b"R" * 255), "Refused", 68, b"R" * 255),
    ("error", set_parts(code=68, client_realm=b"R" * 256), "Refused", 68, b"R" * 255),
    ("error", set_parts(code=68, client_realm="東京".encode()), "Refused", 68, b"?" * 6),
    ("error", set_parts(code=68, client_realm=b"A\nB"), "Refused", 68, b"A?B"),
    ("error", set_parts(code=68, client_realm=b"!~"), "Refused", 68, b"!~"),
    ("error", set_parts(code=68, client_realm=b" "), "Refused", 68, b"?"),
    ("error", set_parts(code=68, client_realm=b"\x7f"), "Refused", 68, b"?"),
    ("error", set_parts(code=68), "Refused", 68, b""),
    ("error", set_parts(code=6, client_realm=b"OTHER.TEST"), "Refused", 6, b""),
    ("error", set_parts(code=None), "Malformed", 0, b""),
    ("error", set_parts(time=None), "Malformed", 0, b""),
    ("error", set_parts(methods=None), "No_AES_Key", 0, b""),
    ("error", set_parts(methods=reference.explanation(0xC0000234)), "No_AES_Key", 0, b""),
    ("error", entries(), "No_AES_Key", 0, b""),
    ("error", entries(entry(23), entry(3)), "No_AES_Key", 0, b""),
    ("error", entries(entry(iterations=4_095)), "Iterations", 0, b""),
    ("error", entries(entry(iterations=100_001)), "Iterations", 0, b""),
    ("error", entries(entry(iterations=0)), "Iterations", 0, b""),
    ("error", entries(entry(iterations=2 ** 32 - 1)), "Iterations", 0, b""),
    ("error", entries(entry(iterations=1), entry(17)), "Iterations", 0, b""),
    ("error", entries(entry(salt=bytes(1_025))), "Malformed", 0, b""),

    ("realm reply", refuse(23, methods=reference.explanation(0xC0000071)), "Refused", 23, b"",
     0xC0000071),
    ("realm reply", refuse(24), "Refused", 24, b""),
    ("realm reply", refuse(25), "Refused", 25, b""),
    ("realm reply", refuse(37), "Refused", 37, b""),
    ("realm reply", refuse(68, client_realm=b"OTHER.TEST"), "Refused", 68, b"OTHER.TEST"),
    ("realm reply", set_parts(usage=8), "Not_Decrypted", 0, b""),
    ("realm reply", set_parts(key=bytes(32)), "Not_Decrypted", 0, b""),
    ("realm reply", set_parts(key=bytes(16)), "Not_Decrypted", 0, b""),
    ("realm reply", entries(entry(salt=b"another")), "Not_Decrypted", 0, b""),
    ("realm reply", entries(entry(iterations=1)), "Iterations", 0, b""),
    ("realm reply", entries(entry(iterations=100_001)), "Iterations", 0, b""),
    ("realm reply", entries(entry(salt=bytes(1_025))), "Malformed", 0, b""),
    ("realm reply", add("nonce", 1), "Mismatched", 0, b""),
    ("realm reply", set_parts(nonce=None), "Mismatched", 0, b""),
    ("realm reply", set_parts(session=None), "Malformed", 0, b""),
    ("realm reply", set_parts(time=None), "Malformed", 0, b""),
    ("realm reply", set_parts(realm=None), "Mismatched", 0, b""),
    ("realm reply", set_parts(realm=b""), "Mismatched", 0, b""),
    ("realm reply", set_parts(realm=b"", service=[b"krbtgt", b""]), "Mismatched", 0, b""),
    ("realm reply", set_parts(realm=b"OTHER.TEST"), "Mismatched", 0, b""),
    ("realm reply", set_parts(service=None), "Mismatched", 0, b""),
    ("realm reply", set_parts(service=[b"krbtgt"]), "Mismatched", 0, b""),
    ("realm reply", set_parts(service=[b"krbtgt", b"OTHER.TEST"]), "Mismatched", 0, b""),
    ("realm reply", lambda known: known["service"].append(b"x"), "Mismatched", 0, b""),
    ("realm reply", lambda known: known["service"].__setitem__(0, b"cifs"), "Mismatched", 0, b""),
    ("realm reply", set_parts(realm=b"R" * 256, service=[b"krbtgt", b"R" * 256]), "Mismatched", 0,
     b""),
    ("realm reply", set_parts(confirmed=None), "Mismatched", 0, b""),
    ("realm reply", set_parts(confirmed=b"another request"), "Mismatched", 0, b""),
    ("realm reply", set_parts(confirmed=b"another request", flags=None), "Mismatched", 0, b""),
    ("realm reply", unconfirmed(client=[b"someone"]), "Other_User", 0, b""),
    ("realm reply", unconfirmed(client=[]), "Other_User", 0, b""),
    ("realm reply", lambda parts: unconfirmed(client=[*parts["client"], b"admin"])(parts),
     "Other_User", 0, b""),
    ("realm reply", unconfirmed(client_realm=b"OTHER.TEST"), "Other_User", 0, b""),
    ("realm reply", unconfirmed(realm=b"OTHER.TEST", service=[b"krbtgt", b"OTHER.TEST"]),
     "Other_Realm", 0, b"OTHER.TEST"),
    ("realm reply", set_parts(client_realm=None), "Malformed", 0, b""),
    ("realm reply", set_parts(client=None), "Malformed", 0, b""),
    ("realm reply", set_parts(ticket=None), "Malformed", 0, b""),
    ("realm reply", set_parts(ticket=None, secret=RC4_SECRET), "Malformed", 0, b""),
    ("realm reply", set_parts(secret=RC4_SECRET), "No_AES_Key", 0, b""),
    ("realm reply", set_parts(secret=None), "No_AES_Key", 0, b""),

    ("service reply", refuse(7), "Refused", 7, b""),
    ("service reply", refuse(12, methods=reference.explanation(0xC0000413)), "Refused", 12, b"",
     0xC0000413),
    ("service reply", refuse(14), "Refused", 14, b""),
    ("service reply", refuse(25, methods=reference.sequence()), "Refused", 25, b""),
    ("service reply", set_parts(usage=9), "Not_Decrypted", 0, b""),
    ("service reply", set_parts(usage=3), "Not_Decrypted", 0, b""),
    ("service reply", set_parts(key=bytes(32)), "Not_Decrypted", 0, b""),
    ("service reply", add("nonce", -1), "Mismatched", 0, b""),
    ("service reply", set_parts(session=None), "Malformed", 0, b""),
    ("service reply", set_parts(service=[b"krbtgt", b"SALES.TEST"]), "Other_Realm", 0,
     b"SALES.TEST"),
    ("service reply", set_parts(service=[b"KRBTGT", b"B", b"C"]), "Other_Realm", 0, b"B"),
    ("service reply", set_parts(service=[b"krbtgt", b"\x7f"]), "Other_Realm", 0, b"?"),
    ("service reply", set_parts(service=[b"krbtgt"]), "Other_Realm", 0, b""),
    ("service reply", set_parts(service=[b"cifs", b"other"]), "Mismatched", 0, b""),
    ("service reply", set_parts(service=[b"cifs"]), "Mismatched", 0, b""),
    ("service reply", set_parts(service=None), "Mismatched", 0, b""),
    ("service reply", set_parts(realm=b"OTHER.TEST"), "Mismatched", 0, b""),
    ("service reply", set_parts(realm=None), "Mismatched", 0, b""),
    ("service reply", lambda known: known["service"].append(b""), "Mismatched", 0, b""),
    ("service reply", lambda known: known["service"].__setitem__(0, b"host"), "Mismatched", 0,
     b""),
    ("service reply", set_parts(client_realm=None), "Malformed", 0, b""),
    ("service reply", set_parts(client=None), "Malformed", 0, b""),
    ("service reply", set_parts(ticket=None), "Malformed", 0, b""),
    ("service reply", set_parts(secret=RC4_SECRET), "Malformed", 0, b""),
    ("service reply", set_parts(secret=None), "Malformed", 0, b""),

    ("logon answer", set_parts(code=37, state=1), "Refused", 37, b""),
    ("logon answer", set_parts(code=41, state=None), "Refused", 41, b""),
    ("logon answer", set_parts(code=41, state=2), "Refused", 41, b""),
    ("logon answer", set_parts(code=0, state=1), "Refused", 0, b""),
    ("logon answer", set_parts(code=68, client_realm=b"OTHER.TEST"), "Refused", 68, b""),
    ("logon answer", set_parts(state=2, token=None), "Refused", 0, b""),
    ("logon answer", set_parts(state=1), "Another_Round", 0, b""),
    ("logon answer", set_parts(state=3), "Another_Round", 0, b""),
    ("logon answer", set_parts(state=4), "Malformed", 0, b""),
    ("logon answer", set_parts(state=None), "Malformed", 0, b""),
    ("logon answer", set_parts(token=None), "Malformed", 0, b""),
    ("logon answer", set_parts(usage=11), "Not_Decrypted", 0, b""),
    ("logon answer", set_parts(key=bytes(32)), "Not_Decrypted", 0, b""),
    ("logon answer", add("time", SECOND), "Mismatched", 0, b""),
    ("logon answer", set_parts(time=None), "Mismatched", 0, b""),
    ("logon answer", lambda known: known.update(microseconds=(known["microseconds"] + 1) % 10 ** 6),
     "Mismatched", 0, b""),
    ("logon answer", set_parts(microseconds=None), "Mismatched", 0, b""),
)

STAGES = {"error": "First_Request", "realm reply": "Timed_Request",
          "service reply": "Service_Request", "logon answer": "Logon"}


def with_change(logon: Logon, where: str, change) -> Logon:
    """The logon with this change of the first answer of that kind"""
    done = False

    def once(kind: str, parts: dict) -> None:
        nonlocal done
        if kind == where and not done:
            done = True
            change(parts)

    logon.kdc.change = logon.server.change = once
    return logon


def fault_records():
    for where, change, *outcome in FAULTS:
        stages = [STAGES[where]]
        if where == "realm reply" and outcome[0] != "Refused":
            stages.append("First_Request")  # of an account without preauthentication
        for stage in stages:
            for sizes in ((32, 32, 32), (16, 16, 16)):
                account = {"preauthentication": stage == STAGES[where]}
                record, found = play(with_change(new_logon(*sizes, **account), where, change))
                if found != Outcome(stage, *outcome):
                    raise RuntimeError(
                        f"a fault in the {where} should lead to {outcome}, not {found}")
                yield record


def changed(old: bytes, new: bytes):
    return lambda request: request.replace(old, new)


# What the caller gives, the change of the AS-REQ on its way, that of the
# AS-REP, and how the logon ends if the KDC confirms the request and if it
# does not. alice and admin have the same password, which alice also has in the
# realm OTHERS.TEST. There somebody else holds the key of cifs/server.
NAMES = (
    (dict(user=b"ALICE", realm=b"adasmb.test"), None, {}, FINISHED, FINISHED),
    (dict(realm=b"NT4NAME"), None, {}, FINISHED,
     ("Timed_Request", "Other_Realm", 0, b"ADASMB.TEST")),
    *((dict(user=name), None, {}, FINISHED, ("Timed_Request", "Other_User", 0, b""))
      for name in (b"alice.miller", b"alice@mail.test")),
    ({}, changed(b"alice", b"admin"), {}, ("Timed_Request", "Mismatched", 0, b""),
     ("Timed_Request", "Other_User", 0, b"")),
    ({}, changed(b"alice", b"admin"), dict(client=[b"alice"]),
     ("Timed_Request", "Mismatched", 0, b""), ("Service_Request", "Refused", 36, b"")),
    ({}, changed(b"ADASMB.TEST", b"OTHERS.TEST"), {}, ("Timed_Request", "Mismatched", 0, b""),
     ("Timed_Request", "Other_Realm", 0, b"OTHERS.TEST")),
    ({}, changed(b"ADASMB.TEST", b"OTHERS.TEST"), dict(client_realm=b"ADASMB.TEST"),
     ("Timed_Request", "Mismatched", 0, b""), ("Timed_Request", "Other_Realm", 0, b"OTHERS.TEST")),
    # Only a KDC that confirms the request shows that it was sent without the
    # number of AES-256, or without the wish to have it confirmed.
    ({}, changed(bytes.fromhex("020112020111"), bytes.fromhex("020111020111")), {},
     ("Timed_Request", "Mismatched", 0, b""), FINISHED),
    ({}, changed(bytes.fromhex("a10402020095"), bytes.fromhex("a10402020096")), {},
     ("Timed_Request", "Mismatched", 0, b""), FINISHED),
)


def name_change_records():
    for given, on_the_way, reply, *outcomes in NAMES:
        for confirms, wanted in zip((True, False), outcomes):
            clock = Clock(0)
            asked = {"user": b"alice", "realm": b"ADASMB.TEST", **given}
            realm = (on_the_way or bytes)(b"ADASMB.TEST")
            kdc = KDC(realm, clock.servers, draw)
            kdc.confirms = confirms
            kdc.aliases.add(b"nt4name")
            for name in (b"alice", b"admin"):
                kdc.users[name] = new_user(name, b"the same", realm, 16, realm + name)
            kdc.users[b"alice.miller"] = kdc.users[b"alice@mail.test"] = kdc.users[b"alice"]
            service = Account(b"cifs/server", draw(32))
            kdc.services[service.name] = service
            logon = Logon(asked["user"], b"the same", asked["realm"], b"server", kdc,
                          Server(realm, service.key, clock.servers, draw), clock, on_the_way)
            record, outcome = play(with_change(logon, "realm reply", set_parts(**reply)))
            if outcome != Outcome(*wanted):
                raise RuntimeError(f"{given} with {reply} should lead to {wanted}, not {outcome}")
            yield record


def limit_records():
    """What is just within the limits"""
    yield finished(new_logon(iterations=100_000))
    logon = new_logon()
    logon.disturb = lambda stage, answer: answer.ljust(131_072, b"\0")
    yield finished(logon)
    # The client takes over a realm of 255 bytes, but no KDC knows it.
    longest = b"R" * 255
    record, outcome = play(with_change(new_logon(), "realm reply", set_parts(
        realm=longest, service=[b"krbtgt", longest])))
    if outcome != Outcome("Service_Request", "Refused", 68):
        raise RuntimeError(f"a realm of 255 bytes leads to {outcome}")
    yield record


def finished(logon: Logon) -> str:
    record, outcome = play(logon)
    if outcome != FINISHED:
        raise RuntimeError(f"a logon that nothing disturbs ends with {outcome}")
    return record


def random_account() -> dict:
    return {
        "confirms": generator.random() < 0.7,
        "size": generator.choice((16, 32)), "session_size": generator.choice((16, 32)),
        "service_size": generator.choice((16, 32)),
        "salt": generator.choice((None, b"", b"salt", draw(1_024), draw(40))),
        "iterations": generator.choice((4_096, 4_096, 4_096, 4_097, 10_000)),
        "preauthentication": generator.random() < 0.7,
    }


def loose_change(kind: str, parts: dict) -> None:
    """Now and then a part that is missing or another"""
    others = {
        "time": lambda: generator.choice((None, 0, SECOND, NOW, END - SECOND)),
        "code": lambda: generator.choice((None, 6, 24, 25, 68)),
        "client_realm": lambda: generator.choice((None, b"", b"OTHER", draw(3))),
        "client": lambda: generator.choice((None, [], [b"someone"], [b"alice", b"admin"])),
        "ticket": lambda: generator.choice((None, b"", draw(200))),
        "nonce": lambda: generator.choice((None, 0, 2 ** 31 - 1)),
        "session": lambda: generator.choice((None, draw(16), draw(32))),
        "flags": lambda: generator.choice((None, 0, 0x10000)),
        "confirmed": lambda: generator.choice((None, b"", draw(150))),
        "realm": lambda: generator.choice((b"", b"OTHER", b"krbtgt")),
        "service": lambda: generator.choice(([], [b"krbtgt", b"OTHER"], [b"cifs", b"server"])),
        "methods": lambda: generator.choice((None, reference.sequence(), draw(30),
                                             reference.explanation(0xC0000234))),
        "tag": lambda: generator.choice((25, 26, 27)),
        "usage": lambda: generator.choice((3, 8, 9, 12)),
        "state": lambda: generator.choice((None, 0, 0, 0, 1, 2, 3, 100)),
        "microseconds": lambda: generator.choice((None, 0)),
        "subkey": lambda: generator.choice((None, None, draw(16), draw(32))),
    }
    for name in list(parts):
        if name in others and generator.random() < 0.04:
            parts[name] = others[name]()


def random_records():
    """Logons that go well, in whatever form the answers come"""
    for _ in range(400):
        account = random_account()
        logon = new_logon(**account)
        # An AS-REP need not describe a key that the client knows already, and
        # it may describe another one than the error did.
        known = account["preauthentication"] or (
            account["salt"] is None and account["iterations"] == 4_096)
        # The default salt is right only while the client uses the account's own names.
        other = new_user(logon.user, logon.password, logon.realm, generator.choice((16, 32)),
                         generator.choice((account["salt"], draw(9))), 4_100)

        def change(kind: str, parts: dict) -> None:
            if kind == "realm reply":
                parts["tag"] = generator.choice((25, 26))
                if generator.random() < 0.2:
                    parts["key"], parts["methods"] = other.key, key_methods(other)
                elif known and generator.random() < 0.5:
                    parts["methods"] = None
            if "service" in parts:
                case = generator.choice((bytes.lower, bytes.upper))
                parts["service"] = [case(name) for name in parts["service"]]
            if kind == "logon answer":
                parts["subkey"] = generator.choice((None, draw(16), draw(32)))

        logon.kdc.change = logon.server.change = change
        yield finished(logon)


def disturbed_records():
    for _ in range(1_000):
        logon = new_logon(**random_account())
        if generator.random() < 0.5:
            logon.kdc.change = logon.server.change = loose_change
            logon.disturb = lambda stage, answer: answer
        else:
            where = generator.choice(list(STAGES.values()))
            logon.disturb = lambda stage, answer, where=where: (
                damaged(answer) if stage == where else answer)
        yield play(logon)[0]


def clock_records():
    """The first answer says that it is the last second of the year 9999. The
    KDC refuses the time that follows from it; a second later there is none,
    and the client sends its own, which is right."""
    for step, wanted in ((SECOND - 1, Outcome("Timed_Request", "Refused", 37)), (SECOND, FINISHED)):
        logon = new_logon()
        logon.clock.difference, logon.clock.step = 0, step
        record, outcome = play(with_change(logon, "error", set_parts(time=END - SECOND)))
        if outcome != wanted:
            raise RuntimeError(f"{step} ticks after the last second of the calendar: {outcome}")
        yield record


def usable(name: bytes, longest: int, shortest: int = 1) -> bool:
    try:
        return "\0" not in name.decode() and shortest <= len(name) <= longest
    except UnicodeDecodeError:
        return False


def name_records():
    """N user password realm host and whether they will do"""
    limits = (768, 4_096, 255, 255)
    for at, longest in enumerate(limits):
        for name in (b"", b"\0", b"a\0", b"a" * longest, b"a" * (longest + 1), b"\xc3", b"\x80",
                     b"\xc0\xaf", b"\xe0\x80\xaf", b"\xed\xa0\x80", b"\xed\x9f\xbf",
                     b"\xf4\x8f\xbf\xbf", b"\xf4\x90\x80\x80", "字".encode() * (longest // 3),
                     *(draw(generator.randrange(1, 5)) for _ in range(30))):
            names = [b"user", b"password", b"REALM", b"host"]
            names[at] = name
            yield " ".join(["N", *map(text, names), str(usable(name, longest, at != 1))])


def run(cases: list[str]) -> subprocess.CompletedProcess:
    probe = ROOT / "build" / "bin" / ("kerberos_probe.exe" if sys.platform == "win32" else "kerberos_probe")
    return subprocess.run([str(probe)], input="\n".join(cases) + "\n",
                          text=True, capture_output=True, timeout=600)


def altered(record: str):
    """The record of a whole logon with one change of what it expects, and the
    check that this must fail"""
    fields = record.split()
    others = {"request": lambda value: "00" + value[2:], "stage": lambda _: "Not_Started",
              "failure": lambda _: "Too_Long", "error code": lambda _: "1",
              "error's NTSTATUS": lambda _: "1", "named realm": lambda _: "41"}
    for step in range(5, len(fields) - 1, 10):
        for at, name in zip((2, 5, 6, 7, 8, 9), others):
            yield fields[:step + at] + [others[name](fields[step + at])] + fields[step + at + 1:], name
    yield fields[:-1] + ["00" * (len(fields[-1]) // 2)], "session key"


def main() -> None:
    whole = play(new_logon())[0]
    changes = list(altered(whole))
    cases = [*fault_records(), *name_change_records(), *limit_records(), *clock_records(),
             *name_records(), *random_records(), *disturbed_records()]
    count = os.cpu_count() or 1
    with concurrent.futures.ThreadPoolExecutor(count) as pool:
        for part, result in [(cases[at::count], pool.submit(run, cases[at::count]))
                             for at in range(count)]:
            if result.result().returncode != 0 or result.result().stdout.strip() != f"PASS {len(part)}":
                print(result.result().stdout[-2000:] + result.result().stderr[-2000:], file=sys.stderr)
                raise RuntimeError("Kerberos exchange conformance failed")
        for (_, name), result in zip(changes, pool.map(
                run, ([" ".join(fields)] for fields, _ in changes))):
            if result.returncode == 0 or f"{name} mismatch" not in result.stderr:
                raise RuntimeError(f"{name} sensitivity check failed or could not execute: "
                                   + result.stderr)
    print(f"PASS: {len(cases)} Kerberos exchange fixtures; {len(changes)} sensitivity checks")


if __name__ == "__main__":
    main()
