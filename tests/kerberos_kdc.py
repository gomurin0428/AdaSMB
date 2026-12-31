"""A small KDC and the Kerberos part of an SMB server, for the tests.

Each answers one message at a time, without a network. They check a request as
RFC 4120 and RFC 4121 want it. Where a real one would return an error, so do
they; what only a faulty client sends raises an exception.

An answer is first a dict of its parts, which the function in `change` may
alter before it is written and encrypted. A part that is None is left out.
"""

from __future__ import annotations

import dataclasses
import os

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

import kerberos_reference as reference
from kerberos_crypto_conformance import checksum, string_to_key, usage_key
from kerberos_reference import (
    ENUMERATED, INTEGER, OCTET_STRING, SEQUENCE, STRING, TIME, application, context, element,
    elements, encrypted, encryption_key, field, filetime, find, flags, integer, number, octets,
    principal, sequence, string, strings, time_text)

SECOND = 10_000_000
MINUTE = 60 * SECOND
HOUR = 60 * MINUTE

NOT_FOUND, SERVICE_NOT_FOUND, NO_KEY, WRONG_PASSWORD, PREAUTHENTICATION = 6, 7, 14, 24, 25
WRONG_CLIENT, CLOCK_SKEW, WRONG_TICKET = 36, 37, 41
ACCEPTED, UNFINISHED, REJECTED, MIC_WANTED = 0, 1, 2, 3


class Refusal(Exception):
    """The request gets a KRB-ERROR."""

    def __init__(self, code: int, **parts):
        super().__init__(f"KRB-ERROR {code}")
        self.parts = {"code": code, **parts}


@dataclasses.dataclass
class Account:
    """A user or a service"""
    name: bytes
    key: bytes
    salt: bytes | None = None
    iterations: int = 4_096
    preauthentication: bool = True
    error: int | None = None


def new_user(name: bytes, password: bytes, realm: bytes, size: int = 32, salt: bytes | None = None,
             iterations: int = 4_096, **rest) -> Account:
    """Without a salt it is the default one, which nothing sent then names."""
    key = string_to_key(password, realm + name if salt is None else salt, iterations, size)
    return Account(name, key, salt, iterations, **rest)


def unseal(key: bytes, usage: int, data: bytes) -> bytes | None:
    """The plain text without the confounder, if key and usage are right.
    This is RFC 3962 5 backwards, a block at a time."""
    encryption = Cipher(algorithms.AES(usage_key(key, usage, 0xAA)), modes.ECB()).decryptor()

    def block(cipher: bytes, before: bytes) -> bytes:
        return bytes(a ^ b for a, b in zip(encryption.update(cipher), before))

    cipher, mac = data[:-12], data[-12:]
    if len(cipher) < 16:
        return None
    blocks = [cipher[at:at + 16] for at in range(0, len(cipher), 16)]
    if len(blocks) > 1:
        # The last but one block sent is the last of the CBC chain. What the
        # other lacks was encrypted zeros.
        last, short = blocks[-2], blocks[-1]
        whole = short + block(last, bytes(16))[len(short):]
        blocks[-2:] = [whole, last]
    plain = b"".join(block(this, before) for this, before in zip(blocks, [bytes(16), *blocks]))
    plain = plain[:len(cipher)]
    return plain[16:] if checksum(key, usage, plain, 0x55) == mac else None


def optional(number_: int, value, make) -> bytes:
    return b"" if value is None else context(number_, make(value))


def clock_text(value: int) -> bytes:
    return element(TIME, time_text(value))


def ticket(realm: bytes, service: list[bytes], key: bytes, session: bytes, client_realm: bytes,
           client: bytes, start: int, end: int, confounder: bytes) -> bytes:
    part = application(3, sequence(
        context(0, flags(0x40E00000)),
        context(1, encryption_key(session)),
        context(2, string(client_realm)),
        context(3, principal(1, client)),
        context(4, sequence(context(0, integer(1)), context(1, octets(b"")))),
        context(5, clock_text(start)), context(6, clock_text(start)), context(7, clock_text(end))))
    return application(1, sequence(
        context(0, integer(5)), context(1, string(realm)), context(2, principal(2, *service)),
        context(3, encrypted(key, 2, confounder, part))))


def write_error(parts: dict) -> bytes:
    """KRB-ERROR"""
    return application(30, sequence(
        context(0, integer(5)), context(1, integer(30)),
        optional(4, parts["time"], clock_text), context(5, integer(0)),
        optional(6, parts["code"], integer),
        optional(7, parts.get("client_realm"), string),
        context(9, string(parts["realm"])),
        context(10, principal(2, b"krbtgt", parts["realm"])),
        optional(12, parts.get("methods"), octets)))


def write_reply(kind: int, parts: dict) -> bytes:
    """AS-REP (11) or TGS-REP (13)"""
    part = application(parts["tag"], sequence(
        optional(0, parts["session"], encryption_key),
        context(1, sequence(sequence(context(0, integer(0)),
                                     context(1, clock_text(parts["end"]))))),
        optional(2, parts["nonce"], integer),
        optional(4, parts["flags"], flags),
        optional(5, parts["time"], clock_text),
        context(7, clock_text(parts["end"])),
        optional(9, parts["realm"], string),
        optional(10, parts["service"], lambda names: principal(2, *names)),
        optional(12, parts["confirmed"], lambda request: sequence(
            reference.method(136, b""), reference.method(reference.CONFIRMATION, sequence(
                context(0, integer({16: 15, 32: 16}[len(parts["key"])])),
                context(1, octets(checksum(parts["key"], 56, request)))))))))
    secret = encrypted(parts["key"], parts["usage"], parts["confounder"], part)
    return application(kind, sequence(
        context(0, integer(5)), context(1, integer(kind)),
        b"" if parts["methods"] is None else context(2, parts["methods"]),
        optional(3, parts["client_realm"], string),
        optional(4, parts["client"], lambda names: principal(1, *names)),
        b"" if parts["ticket"] is None else context(5, parts["ticket"]),
        optional(6, parts.get("secret", secret), bytes)))


def write_logon_answer(parts: dict) -> bytes:
    """NegTokenResp with an AP-REP, or with a KRB-ERROR if there is a code"""
    if parts.get("code") is not None:
        message = b"\3\0" + write_error(parts)
    else:
        part = application(27, sequence(
            optional(0, parts["time"], clock_text),
            optional(1, parts["microseconds"], integer),
            optional(2, parts["subkey"], encryption_key),
            context(3, integer(parts["number"]))))
        message = b"\2\0" + application(15, sequence(
            context(0, integer(5)), context(1, integer(15)),
            context(2, encrypted(parts["key"], parts["usage"], parts["confounder"], part))))
    token = application(0, reference.KERBEROS, message)
    return context(1, sequence(
        optional(0, parts["state"], lambda state: integer(state, ENUMERATED)),
        context(1, reference.MICROSOFT_KERBEROS),
        optional(2, parts.get("token", token), octets)))


def key_methods(*accounts: Account) -> bytes:
    """PA-DATA with an ETYPE-INFO2 entry for each key, between two others"""
    entries = [sequence(
        context(0, integer(reference.key_type(account.key))),
        optional(1, account.salt, string),
        context(2, octets(account.iterations.to_bytes(4, "big")))) for account in accounts]
    return sequence(reference.method(16, b""), reference.method(19, sequence(*entries)),
                    reference.method(2, b""))


def unchanged(kind: str, parts: dict) -> None:
    pass


@dataclasses.dataclass
class Request:
    """The fields of an AS-REQ or a TGS-REQ that a KDC looks at"""
    client_type: int
    client: bytes | None
    realm: bytes
    service: list[bytes]
    nonce: int
    kinds: list[int]
    methods: dict[int, bytes]
    body: bytes
    data: bytes

    @classmethod
    def read(cls, data: bytes) -> Request:
        kind = data[0] - 0x60
        message = find(data, data[0], SEQUENCE)
        body = field(message, 4)
        inner = find(body, SEQUENCE)
        if (kind not in (10, 12) or number(field(message, 1, INTEGER)) != 5
                or number(field(message, 2, INTEGER)) != kind):
            raise ValueError("not a request")
        client = strings(field(inner, 1, SEQUENCE, 0xA1, SEQUENCE))
        return cls(
            number(field(inner, 1, SEQUENCE, 0xA0, INTEGER)),
            client[0] if client else None, field(inner, 2, STRING),
            strings(field(inner, 3, SEQUENCE, 0xA1, SEQUENCE)), number(field(inner, 7, INTEGER)),
            [number(content) for _, content in elements(field(inner, 8, SEQUENCE))],
            {number(field(item, 1, INTEGER)): field(item, 2, OCTET_STRING)
             for _, item in elements(field(message, 3, SEQUENCE))}, body, data)


@dataclasses.dataclass
class Authenticated:
    """What an AP-REQ says: the ticket's content and the authenticator's"""
    session: bytes
    client_realm: bytes
    client: bytes
    end: int
    time: int
    microseconds: int
    checksum_kind: int
    checksum: bytes
    subkey: bytes | None
    number: int
    options: int

    @classmethod
    def read(cls, data: bytes, key: bytes, usage: int, now: int) -> Authenticated:
        message = find(data, 0x6E, SEQUENCE)
        sealed = field(message, 3, 0x61, SEQUENCE)
        opened = unseal(key, 2, field(sealed, 3, SEQUENCE, 0xA2, OCTET_STRING))
        if opened is None:
            raise Refusal(WRONG_TICKET)
        part = find(opened, 0x63, SEQUENCE)
        session = reference.read_key(part, 1)
        opened = unseal(session, usage, field(message, 4, SEQUENCE, 0xA2, OCTET_STRING))
        if opened is None:
            raise ValueError("authenticator under another key")
        inner = find(opened, 0x62, SEQUENCE)
        found = cls(
            session, field(part, 2, STRING), field(part, 3, SEQUENCE, 0xA1, SEQUENCE, STRING),
            filetime(field(part, 7, TIME)), filetime(field(inner, 5, TIME)),
            number(field(inner, 4, INTEGER)),
            number(field(inner, 3, SEQUENCE, 0xA0, INTEGER)),
            field(inner, 3, SEQUENCE, 0xA1, OCTET_STRING), reference.read_key(inner, 6),
            number(field(inner, 7, INTEGER)),
            int.from_bytes(field(message, 2, reference.BIT_STRING)[1:], "big"))
        if (field(inner, 1, STRING), field(inner, 2, SEQUENCE, 0xA1, SEQUENCE, STRING)) != (
                found.client_realm, found.client):
            raise Refusal(WRONG_CLIENT)
        if abs(found.time - now) > 5 * MINUTE:
            raise Refusal(CLOCK_SKEW)
        return found


class KDC:
    """The accounts of one realm, the users' under each of their names. aliases are
    other names for the realm, session_size is the length of the keys that the KDC
    draws for a ticket, service_life how long the ticket for a service lasts, and
    confirms says whether it knows RFC 6806 11."""

    def __init__(self, realm: bytes, clock, draw=os.urandom, change=unchanged):
        self.realm, self.clock, self.draw, self.change = realm, clock, draw, change
        self.aliases = {realm.lower()}
        self.session_size = 32
        self.service_life = HOUR
        self.confirms = True
        self.users: dict[bytes, Account] = {}
        self.services: dict[bytes, Account] = {}
        self.key = draw(32)

    def answer(self, data: bytes) -> bytes:
        request = Request.read(data)
        try:
            if request.realm.lower() not in self.aliases:
                raise Refusal(68)
            return self.service_reply(request) if data[0] == 0x6C else self.realm_reply(request)
        except Refusal as refusal:
            parts = {"time": self.clock(), "realm": self.realm, **refusal.parts}
            self.change("error", parts)
            return write_error(parts)

    def realm_reply(self, request: Request) -> bytes:
        # A user principal name is an enterprise name (RFC 6806 5).
        if request.client_type != (10 if b"@" in request.client else 1):
            raise ValueError("a user's name of another type than expected")
        account = self.users.get(request.client.lower())
        if account is None:
            raise Refusal(NOT_FOUND)
        if account.error:
            raise Refusal(account.error)
        if reference.key_type(account.key) not in request.kinds:
            raise Refusal(NO_KEY)
        if [request.service[0], request.service[1].lower()] != [b"krbtgt", request.realm.lower()]:
            raise ValueError("a request for another service than the realm's")
        if account.preauthentication:
            stamp = request.methods.get(2)
            if stamp is None:
                raise Refusal(PREAUTHENTICATION, methods=key_methods(account))
            opened = unseal(account.key, 1, find(stamp, SEQUENCE, 0xA2, OCTET_STRING))
            if opened is None:
                raise Refusal(WRONG_PASSWORD, methods=key_methods(account))
            if abs(filetime(find(opened, SEQUENCE, 0xA0, TIME)) - self.clock()) > 5 * MINUTE:
                raise Refusal(CLOCK_SKEW)
        return self.reply(11, request, [b"krbtgt", self.realm], self.key, account.key, 3,
                          self.realm, account.name, key_methods(account), 10 * HOUR)

    def service_reply(self, request: Request) -> bytes:
        found = Authenticated.read(request.methods[1], self.key, 7, self.clock())
        kind = {16: 15, 32: 16}[len(found.session)]
        if (found.checksum_kind, found.checksum) != (kind, checksum(found.session, 6, request.body)):
            raise ValueError("a checksum that does not cover the request")
        account = self.services.get(b"/".join(request.service).lower())
        if account is None:
            raise Refusal(SERVICE_NOT_FOUND)
        return self.reply(13, request, request.service, account.key, found.session, 8,
                          found.client_realm, found.client, None, self.service_life)

    def reply(self, kind: int, request: Request, service: list[bytes], service_key: bytes,
              key: bytes, usage: int, client_realm: bytes, client: bytes, methods: bytes | None,
              life: int) -> bytes:
        now = self.clock()
        session = self.draw(self.session_size)
        parts = {
            "tag": 25 if kind == 11 else 26, "session": session, "nonce": request.nonce,
            "time": now, "end": now + life, "realm": self.realm, "service": service,
            "client_realm": client_realm, "client": [client], "methods": methods,
            "key": key, "usage": usage, "confounder": self.draw(16),
            # RFC 6806 11: the flag also without being asked for the checksum
            "flags": 0x40E10000 if self.confirms else 0x40E00000,
            "confirmed": (request.data if self.confirms
                          and reference.CONFIRMATION in request.methods else None),
            "ticket": ticket(self.realm, service, service_key, session, client_realm, client,
                             now, now + life, self.draw(16))}
        self.change("realm reply" if kind == 11 else "service reply", parts)
        return write_reply(kind, parts)


class Server:
    """What an SMB server does with the token of a SESSION_SETUP. session_key is
    the key of the last session, and client the user of it."""

    def __init__(self, realm: bytes, key: bytes, clock, draw=os.urandom, change=unchanged):
        self.realm, self.key = realm, key
        self.clock, self.draw, self.change = clock, draw, change
        self.session_key: bytes | None = None
        self.client: tuple[bytes, bytes] | None = None

    def answer(self, token: bytes) -> bytes:
        offer = find(token, 0x60, 0xA0, SEQUENCE)
        inner = field(offer, 2, OCTET_STRING, 0x60)
        if (not find(token, 0x60).startswith(reference.SPNEGO)
                or field(offer, 0, SEQUENCE) != reference.MICROSOFT_KERBEROS + reference.KERBEROS
                or not inner.startswith(reference.KERBEROS + b"\1\0")):
            raise ValueError("another token than expected")
        try:
            found = Authenticated.read(inner[len(reference.KERBEROS) + 2:], self.key, 11,
                                       self.clock())
        except Refusal as refusal:
            parts = {"state": UNFINISHED, "time": self.clock(), "realm": self.realm,
                     **refusal.parts}
        else:
            flags_ = int.from_bytes(found.checksum[20:24], "little")
            if (found.checksum_kind != 0x8003 or len(found.checksum) != 24
                    or found.checksum[:20] != b"\x10" + bytes(19) or flags_ != 0x3E
                    or found.options != reference.MUTUAL_REQUIRED or found.subkey is None):
                raise ValueError("another authenticator than expected")
            subkey = self.draw(len(found.session))
            parts = {"state": ACCEPTED, "time": found.time, "microseconds": found.microseconds,
                     "subkey": subkey, "number": found.number, "key": found.session, "usage": 12,
                     "confounder": self.draw(16), "realm": self.realm}
            self.client = found.client_realm, found.client
        self.change("logon answer", parts)
        if parts.get("code") is None and "subkey" in parts:
            self.session_key = found.subkey if parts["subkey"] is None else parts["subkey"]
        return write_logon_answer(parts)
