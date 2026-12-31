"""The messages of a Kerberos logon in Python, for the tests: a reader and a
writer of DER (X.690) and the messages of RFC 4120, RFC 4178 and RFC 4121 that
a logon with a password needs.

SMB.Core_DER and SMB.Core_Kerberos are compared with it
(kerberos_message_conformance.py). It is written from the RFCs in another way
than in Ada: a message is put together from the inside, and read by a
generator. The encryption is that of kerberos_crypto_conformance.py.
"""

from __future__ import annotations

import dataclasses
import datetime

from kerberos_crypto_conformance import checksum, seal

INTEGER, BIT_STRING, OCTET_STRING, IDENTIFIER, ENUMERATED = 2, 3, 4, 6, 10
TIME, STRING, SEQUENCE = 0x18, 0x1B, 0x30

EPOCH = datetime.datetime(1601, 1, 1)
CANONICALIZE, MUTUAL_REQUIRED = 1 << 16, 1 << 29
CONFIRMATION = 149  # PA-REQ-ENC-PA-REP (RFC 6806 11)
SPNEGO = bytes.fromhex("06062b0601050502")
MICROSOFT_KERBEROS = bytes.fromhex("06092a864882f712010202")
KERBEROS = bytes.fromhex("06092a864886f712010202")


# Writing

def element(tag: int, *contents: bytes) -> bytes:
    content = b"".join(contents)
    size = len(content)
    if size < 128:
        return bytes([tag, size]) + content
    count = (size.bit_length() + 7) // 8
    return bytes([tag, 128 + count]) + size.to_bytes(count, "big") + content


def sequence(*items: bytes) -> bytes:
    return element(SEQUENCE, *items)


def context(number: int, *items: bytes) -> bytes:
    return element(0xA0 + number, *items)


def application(number: int, *items: bytes) -> bytes:
    return element(0x60 + number, *items)


def integer(value: int, tag: int = INTEGER) -> bytes:
    return element(tag, value.to_bytes(value.bit_length() // 8 + 1, "big", signed=True))


def flags(value: int) -> bytes:
    return element(BIT_STRING, b"\0", value.to_bytes(4, "big"))


def octets(value: bytes) -> bytes:
    return element(OCTET_STRING, value)


def string(value: bytes) -> bytes:
    return element(STRING, value)


def time_text(filetime: int) -> bytes:
    moment = EPOCH + datetime.timedelta(seconds=filetime // 10_000_000)
    return (b"%04d%02d%02d%02d%02d%02dZ"
            % (moment.year, moment.month, moment.day, moment.hour, moment.minute, moment.second))


def principal(kind: int, *names: bytes) -> bytes:
    return sequence(context(0, integer(kind)), context(1, sequence(*map(string, names))))


def key_type(key: bytes) -> int:
    return {16: 17, 32: 18}[len(key)]


def encrypted(key: bytes, usage: int, confounder: bytes, plain: bytes) -> bytes:
    return sequence(context(0, integer(key_type(key))),
                    context(2, octets(seal(key, usage, confounder, plain))))


@dataclasses.dataclass(frozen=True)
class Drawn:
    """The random bytes of one request."""
    data: bytes

    SIZE = 55
    confounder = property(lambda self: self.data[:16])
    number = property(lambda self: int.from_bytes(self.data[16:20], "big") % 2 ** 31)
    microseconds = property(lambda self: int.from_bytes(self.data[20:23], "big") % 1_000_000)

    def subkey(self, key: bytes) -> bytes:
        return self.data[23:23 + len(key)]


def user_name(user: bytes) -> bytes:
    """NT-PRINCIPAL, or for a user principal name NT-ENTERPRISE"""
    return principal(10 if b"@" in user else 1, user)


def request_body(user: bytes, realm: bytes, service: tuple[bytes, bytes], drawn: Drawn) -> bytes:
    return sequence(
        context(0, flags(CANONICALIZE)),
        context(1, user_name(user)) if user else b"",
        context(2, string(realm)),
        context(3, principal(2, *service)),
        context(5, element(TIME, b"19700101000000Z")),
        context(7, integer(drawn.number)),
        context(8, sequence(integer(18), integer(17))))


def request(kind: int, methods: bytes, body: bytes) -> bytes:
    return application(kind, sequence(
        context(1, integer(5)),
        context(2, integer(kind)),
        context(3, sequence(methods)),
        context(4, body)))


def method(kind: int, value: bytes) -> bytes:
    """PA-DATA"""
    return sequence(context(1, integer(kind)), context(2, octets(value)))


def realm_request(user: bytes, realm: bytes, drawn: Drawn,
                  key: bytes | None = None, time: int = 0) -> bytes:
    """AS-REQ, with the encrypted time if there is a key. The KDC is to confirm it."""
    methods = method(CONFIRMATION, b"")
    if key:
        methods = method(2, encrypted(key, 1, drawn.confounder, sequence(
            context(0, element(TIME, time_text(time))),
            context(1, integer(drawn.microseconds))))) + methods
    return request(10, methods, request_body(user, realm, (b"krbtgt", realm), drawn))


def service_request(client_realm: bytes, client_name: bytes, ticket: bytes, realm: bytes,
                    host: bytes, key: bytes, drawn: Drawn, time: int) -> bytes:
    """TGS-REQ"""
    body = request_body(b"", realm, (b"cifs", host), drawn)
    kind = {17: 15, 18: 16}[key_type(key)]
    logon = logon_request(client_realm, client_name, ticket, key, 7, drawn, time,
                          kind, checksum(key, 6, body), b"")
    return request(12, method(1, logon), body)


def logon_request(client_realm: bytes, client_name: bytes, ticket: bytes, key: bytes,
                  usage: int, drawn: Drawn, time: int, checksum_kind: int,
                  checksum_value: bytes, subkey: bytes) -> bytes:
    """AP-REQ; with a subkey also a sequence number and mutual authentication"""
    authenticator = application(2, sequence(
        context(0, integer(5)),
        context(1, client_realm),
        context(2, client_name),
        context(3, sequence(context(0, integer(checksum_kind)),
                            context(1, octets(checksum_value)))),
        context(4, integer(drawn.microseconds)),
        context(5, element(TIME, time_text(time))),
        *([context(6, encryption_key(subkey)), context(7, integer(drawn.number))]
          if subkey else [])))
    return application(14, sequence(
        context(0, integer(5)),
        context(1, integer(14)),
        context(2, flags(MUTUAL_REQUIRED if subkey else 0)),
        context(3, ticket),
        context(4, encrypted(key, usage, drawn.confounder, authenticator))))


def encryption_key(key: bytes) -> bytes:
    return sequence(context(0, integer(key_type(key))), context(1, octets(key)))


def logon_token(client_realm: bytes, client_name: bytes, ticket: bytes, key: bytes,
                drawn: Drawn, time: int) -> bytes:
    """NegTokenInit with an AP-REQ"""
    channel = (16).to_bytes(4, "little") + bytes(16) + (0x3E).to_bytes(4, "little")
    logon = logon_request(client_realm, client_name, ticket, key, 11, drawn, time,
                          0x8003, channel, drawn.subkey(key))
    return application(0, SPNEGO, context(0, sequence(
        context(0, sequence(MICROSOFT_KERBEROS, KERBEROS)),
        context(2, octets(application(0, KERBEROS, b"\1\0", logon))))))


# Reading: None stands for what is missing or malformed.

def elements(data: bytes | None):
    """The elements in data up to the first malformed one, as (tag, content).
    Lengths may have more bytes than DER allows, but not the indefinite form."""
    return ((tag, content) for tag, content, _ in elements_and_rest(data))


def elements_and_rest(data: bytes | None):
    """The same with what follows each element"""
    at, end = 0, len(data or b"")
    while end - at >= 2:
        tag, size = data[at], data[at + 1]
        at += 2
        if size >= 128:
            count = size - 128
            if count == 0 or at + count > end:
                return
            size = int.from_bytes(data[at:at + count], "big")
            at += count
        if at + size > end:
            return
        yield tag, data[at:at + size], data[at + size:]
        at += size


def find(data: bytes | None, *tags: int) -> bytes | None:
    """The content of the first element with the first tag, and in it the same
    for the other tags."""
    for tag in tags:
        data = next((content for found, content in elements(data) if found == tag), None)
    return data


def field(data: bytes | None, number: int, *tags: int) -> bytes | None:
    return find(data, 0xA0 + number, *tags)


def number(content: bytes | None) -> int:
    value = int.from_bytes(content or b"\xff", "big", signed=True)
    return value if 0 <= value < 2 ** 31 else -1


def filetime(content: bytes | None) -> int:
    if content is None or len(content) != 15 or content[14:] != b"Z":
        return 0
    if not all(48 <= digit <= 57 for digit in content[:14]):
        return 0
    text = content.decode("ascii")
    try:
        moment = datetime.datetime(
            int(text[:4]), *(int(text[at:at + 2]) for at in range(4, 14, 2)))
    except ValueError:
        return 0
    return max(0, (moment - EPOCH) // datetime.timedelta(seconds=1) * 10_000_000)


def secret(data: bytes | None, field_number: int) -> tuple[int, bytes] | None:
    """The type and the cipher of an EncryptedData, if it is one for AES"""
    inner = field(data, field_number, SEQUENCE)
    kind, cipher = number(field(inner, 0, INTEGER)), field(inner, 2, OCTET_STRING)
    return (kind, cipher) if kind in (17, 18) and cipher is not None else None


def read_key(data: bytes | None, field_number: int) -> bytes | None:
    """An EncryptionKey, if it is one for AES"""
    inner = field(data, field_number, SEQUENCE)
    value = field(inner, 1, OCTET_STRING)
    size = {17: 16, 18: 32}.get(number(field(inner, 0, INTEGER)))
    return value if value is not None and len(value) == size else None


def explanation(status: int) -> bytes:
    """The e-data with which a Windows KDC explains an error: KERB-ERROR-DATA with
    a KERB-EXT-ERROR (MS-KILE 2.2.2, 2.2.1)"""
    return sequence(context(1, integer(3)),
                    context(2, octets(status.to_bytes(4, "little") + bytes(4) + b"\1\0\0\0")))


def explained(details: bytes | None) -> int:
    """The NTSTATUS in what such e-data contains, or 0"""
    value = field(details, 2, OCTET_STRING) or b""
    known = number(field(details, 1, INTEGER)) == 3 and len(value) == 12
    return int.from_bytes(value[:4], "little") if known else 0


def method_value(methods: bytes | None, kind: int) -> bytes | None:
    """The value of the first PA-DATA of this kind"""
    return next((field(item, 2, OCTET_STRING) for tag, item in elements(methods)
                 if tag == SEQUENCE and number(field(item, 1, INTEGER)) == kind), None)


def key_description(methods: bytes | None) -> tuple[int, bytes | None, int] | None:
    """The type, the salt and the iteration count for the password's key"""
    for tag, entry in elements(find(method_value(methods, 19), SEQUENCE)):
        kind = number(field(entry, 0, INTEGER))
        if tag == SEQUENCE and kind in (17, 18):
            count = field(entry, 2, OCTET_STRING)
            iterations = (4_096 if count is None else 0 if len(count) != 4
                          else min(int.from_bytes(count, "big"), 2 ** 31 - 1))
            return kind, field(entry, 1, STRING), iterations
    return None


def confirmation(part: bytes | None) -> tuple[bool, bytes | None]:
    """Whether a reply's encrypted part has the flag enc-pa-rep, and the checksum
    of the request in it"""
    bits = (field(part, 4, BIT_STRING) or b"\0")[1:]
    value = method_value(field(part, 12, SEQUENCE), CONFIRMATION)
    return len(bits) > 1 and bits[1] & 1 == 1, field(find(value, SEQUENCE), 1, OCTET_STRING)


def strings(names: bytes | None) -> list[bytes]:
    return [content for tag, content in elements(names) if tag == STRING]


def server_message(token: bytes | None) -> bytes:
    """What follows the mechanism and the two bytes for the kind of message in
    the token of a NegTokenResp (RFC 4121 4.1)"""
    rests = (rest for tag, _, rest in elements_and_rest(find(token, 0x60)) if tag == IDENTIFIER)
    return next(rests, b"")[2:]
