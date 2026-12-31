#!/usr/bin/env python3
"""Kerberos logon differential tests: the SESSION_SETUP.

SMB.Core_Logon puts the server's ticket into one SESSION_SETUP request and
takes the one response, which is signed with a key that its own token brings.
Here Python builds the request and the server's response: the tokens as in
kerberos_exchange_conformance.py, the keys and signatures with its
cryptography package. kerberos_probe goes through each logon with
SMB.Core_KDC, SMB.Core_Logon and SMB.Engine, which must write the same
request, byte for byte, and end with the same status and the same keys.

* Random logons with both dialects, every cipher and signing algorithm,
  session keys of both lengths, any number of credits, and more in the
  response than its token.
* FAULTS is a table of responses in which one thing is wrong, with the outcome
  that the design wants for it.
* In others a random byte of the response is damaged, which must never lead to
  a session.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import os
import random
import struct
import sys

import kerberos_exchange_conformance as exchanges
from kdf_conformance import derive
from kerberos_exchange_conformance import run, set_parts, text, with_change
from kerberos_reference import Drawn
from signing_conformance import cmac_signed, gmac_signed, signed as hmac_signed

SMB_210, SMB_311 = 0x0210, 0x0311
CIPHERS = ("No_Cipher", "AES_128_CCM", "AES_128_GCM", "AES_256_CCM", "AES_256_GCM")
SIGNERS = {"AES_CMAC": cmac_signed, "AES_GMAC": gmac_signed}
SUCCESS, MORE_PROCESSING, LOGON_FAILURE = 0, 0xC0000016, 0xC000006D
GUEST, NULL, ENCRYPT = 1, 2, 4  # SessionFlags
FROM_SERVER, ASYNC, SIGNED = 1, 2, 8  # Flags of the header

generator = random.Random(4178)
draw = generator.randbytes


def header(charge: int, credits_: int, status: int, flags: int, message_id: int,
           session_id: int) -> bytes:
    """MS-SMB2 2.2.1.2, for a SESSION_SETUP, with a signature of zeros"""
    return struct.pack("<4sHHIHHIIQIIQ16x", b"\xfeSMB", 64, charge, status, 1, credits_, flags, 0,
                       message_id, 0, 0, session_id)


def request_with(token: bytes) -> bytes:
    """MS-SMB2 2.2.5: the connection's second request, from a client that insists
    on signing. It spends the only credit and asks for 128 more than that."""
    return (header(1, 129, 0, 0, 1, 0)
            + struct.pack("<HBBIIHHQ", 25, 0, 3, 0, 0, 88, len(token), 0) + token)


def preauth_hash(connection: bytes, messages: list[bytes]) -> bytes:
    for message in messages:
        connection = hashlib.sha512(connection + message).digest()
    return connection


def response_with(parts: dict) -> bytes:
    """MS-SMB2 2.2.6, or 2.2.2 for an error. Other bytes may be before and after
    the token."""
    if parts["status"] in (SUCCESS, MORE_PROCESSING):
        before = parts.get("before", b"")
        content = struct.pack("<HHHH", 9, parts["session_flags"], 72 + len(before),
                              len(parts["token"])) + before + parts["token"]
        content += parts.get("after", b"")
    else:
        content = struct.pack("<HHIB", 9, 0, 0, 0)
    packet = header(0, parts.get("credits", 1), parts["status"], parts["flags"],
                    parts["message_id"], parts["session_id"]) + content
    if not parts["flags"] & SIGNED:
        return packet
    short = parts["key"][:16]
    if parts["dialect"] == SMB_210:
        return hmac_signed(short, packet)
    context = preauth_hash(parts["connection"], parts["messages"])
    return SIGNERS[parts["signing"]](derive(short, "signing", context), packet)


def session_keys(dialect: int, cipher: str, key: bytes, context: bytes) -> list[bytes]:
    """MS-SMB2 3.2.5.3.1 and 3.2.5.3.3: Session.SessionKey, SigningKey and the
    keys of the ciphers in 32 bytes. What the session does not have is empty."""
    short = key[:16]
    if dialect == SMB_210:
        return [short, b"", b"", b""]
    keys = [short, derive(short, "signing", context)]
    for purpose in ("encryption", "decryption"):
        if "256" in cipher:
            keys.append(derive(key, purpose, context, 32))
        else:
            keys.append(b"" if cipher == "No_Cipher" else
                        derive(short, purpose, context) + bytes(16))
    return keys


def play(logon: exchanges.Logon, dialect: int, cipher: str, signing: str, change=None,
         damage: bool = False) -> tuple[list[str], tuple, list[str]]:
    """The start of a logon's record for kerberos_probe, what the client makes of
    the server's token (the failure and the error's code), and the session: its
    id, its keys and the credits. change gets the parts of the response, and
    damage then changes one of its bytes."""
    connection = draw(64)
    fields = ["S", str(dialect), cipher, signing, connection.hex(),
              *map(text, (logon.user, logon.password, logon.realm, logon.host))]
    clock = logon.clock
    inputs: list[str] = []

    def moments():
        while True:
            clock.pass_time()
            random_part, time = Drawn(draw(Drawn.SIZE)), clock.clients()
            inputs[:] = random_part.data.hex(), str(time)
            yield random_part, time

    exchange = exchanges.client(logon.user, logon.password, logon.realm, logon.host, moments())
    stage, token = next(exchange)
    while stage != "Logon":
        answer, arrived = logon.answer(stage, token), clock.clients()
        fields += [*inputs, answer.hex(), str(arrived)]
        stage, token = exchange.send((answer, arrived))
    request = request_with(token)
    parts = {"status": SUCCESS, "flags": FROM_SERVER | SIGNED, "message_id": 1,
             "session_id": generator.randrange(1, 2 ** 64), "session_flags": 0,
             "token": logon.answer(stage, token), "key": logon.server.session_key or bytes(32),
             "dialect": dialect, "signing": signing, "connection": connection,
             "messages": [request]}
    keys = [str(parts["session_id"]), *map(text, session_keys(
        dialect, cipher, parts["key"], preauth_hash(connection, [request])))]
    if change:
        change(parts)
    # The request took the only credit, and the client never counts more than 8,192.
    keys.append(str(min(8_192, parts.get("credits", 1))))
    try:
        exchange.send((parts["token"], clock.clients()))
    except exchanges.Failed as failure:
        outcome = failure.outcome[:2]
    except StopIteration:
        outcome = "None", 0
    response = response_with(parts)
    if damage:
        at = generator.randrange(len(response))
        other = response[at] ^ generator.randrange(1, 256)
        response = response[:at] + bytes([other]) + response[at + 1:]
    return [*fields, *inputs, request.hex(), response.hex()], outcome, keys


def random_way() -> tuple[int, str, str]:
    return (generator.choice((SMB_210, SMB_311, SMB_311, SMB_311)), generator.choice(CIPHERS),
            generator.choice(list(SIGNERS)))


def random_logon() -> exchanges.Logon:
    logon = exchanges.new_logon(**exchanges.random_account())
    return with_change(logon, "logon answer", lambda parts: parts.update(
        subkey=generator.choice((None, draw(16), draw(32)))))


def whole_records():
    """Logons that go well"""
    ways = [(dialect, cipher, signing) for dialect in (SMB_210, SMB_311) for cipher in CIPHERS
            for signing in SIGNERS]
    for way in [*ways * 2, *(random_way() for _ in range(260))]:
        flags = 0 if way[0] == SMB_210 or way[1] == "No_Cipher" else generator.choice((0, ENCRYPT))
        fields, outcome, keys = play(random_logon(), *way, set_parts(
            session_flags=flags, credits=generator.choice((1, 31, 8_192, 8_193, 65_535)),
            before=draw(generator.choice((0, 0, 1, 8))), after=draw(generator.choice((0, 0, 7)))))
        if outcome != ("None", 0):
            raise RuntimeError(f"a logon that nothing disturbs ends with {outcome}")
        yield [*fields, "Ok", "0", "None", "0", *keys]


def damaged_records():
    for _ in range(500):
        yield [*play(random_logon(), *random_way(), damage=True)[0], "Failed"]


def unsigned(**parts):
    return set_parts(flags=FROM_SERVER, **parts)


def cut(parts: dict) -> None:
    """The token's last byte is there, but does not belong to it."""
    parts.update(token=parts["token"][:-1], after=parts["token"][-1:])


def other_dialect(parts: dict) -> None:
    parts["dialect"] = SMB_210 if parts["dialect"] == SMB_311 else SMB_311


BOTH, ONLY_311 = (SMB_210, SMB_311), (SMB_311,)

# What is wrong with the server's token and with the rest of the response, in
# which dialects, and what the logon ends with: the status, the NT status, the
# failure and the error's code. No cipher is negotiated.
FAULTS = (
    (None, unsigned(status=LOGON_FAILURE), BOTH, "Ok", LOGON_FAILURE, "None", 0),
    (None, set_parts(status=LOGON_FAILURE), BOTH, "Ok", LOGON_FAILURE, "None", 0),
    (set_parts(code=37, state=1), unsigned(status=MORE_PROCESSING), BOTH, "Ok", MORE_PROCESSING,
     "Refused", 37),
    (set_parts(code=41, state=None), unsigned(status=MORE_PROCESSING), BOTH, "Ok",
     MORE_PROCESSING, "Refused", 41),
    (set_parts(state=1), unsigned(status=MORE_PROCESSING), BOTH, "Ok", MORE_PROCESSING,
     "Another_Round", 0),
    (set_parts(state=3), unsigned(status=MORE_PROCESSING), BOTH, "Ok", MORE_PROCESSING,
     "Another_Round", 0),

    # The status and the token contradict each other.
    (None, unsigned(status=MORE_PROCESSING), BOTH, "Invalid_Protocol", 0, "None", 0),
    (None, set_parts(status=MORE_PROCESSING), BOTH, "Invalid_Protocol", 0, "None", 0),
    (set_parts(code=37, state=1), None, BOTH, "Invalid_Protocol", 0, "Refused", 37),
    (set_parts(state=1), None, BOTH, "Invalid_Protocol", 0, "Another_Round", 0),
    (set_parts(state=2, token=None), None, BOTH, "Invalid_Protocol", 0, "Refused", 0),

    # The server does not prove that it opened the ticket.
    (set_parts(usage=11), None, BOTH, "Invalid_Protocol", 0, "Not_Decrypted", 0),
    (set_parts(microseconds=None), None, BOTH, "Invalid_Protocol", 0, "Mismatched", 0),
    (set_parts(token=None), None, BOTH, "Invalid_Protocol", 0, "Malformed", 0),
    (None, set_parts(token=b""), BOTH, "Invalid_Protocol", 0, "Malformed", 0),
    (None, cut, BOTH, "Invalid_Protocol", 0, "Malformed", 0),

    # Not signed, or not as this session signs
    (None, unsigned(), BOTH, "Signature_Error", 0, "None", 0),
    (None, set_parts(key=bytes(32)), BOTH, "Signature_Error", 0, "None", 0),
    (None, other_dialect, BOTH, "Signature_Error", 0, "None", 0),
    (None, set_parts(signing="AES_GMAC"), ONLY_311, "Signature_Error", 0, "None", 0),
    (None, set_parts(messages=[]), ONLY_311, "Signature_Error", 0, "None", 0),
    (None, lambda parts: parts["messages"].append(b""), ONLY_311, "Signature_Error", 0, "None", 0),

    # A guest's session, or one that this client cannot have
    (None, set_parts(session_flags=GUEST), BOTH, "Invalid_Protocol", 0, "None", 0),
    (None, set_parts(session_flags=NULL), BOTH, "Invalid_Protocol", 0, "None", 0),
    (None, set_parts(session_flags=ENCRYPT), BOTH, "Unsupported_Feature", 0, "None", 0),
    (None, set_parts(session_id=0), BOTH, "Invalid_Protocol", 0, "None", 0),

    # Not the answer to this request
    (None, set_parts(message_id=0), BOTH, "Correlation_Error", 0, "None", 0),
    (None, set_parts(message_id=2), BOTH, "Correlation_Error", 0, "None", 0),
    (None, set_parts(credits=0), BOTH, "Invalid_Protocol", 0, "None", 0),
    (None, set_parts(flags=SIGNED), BOTH, "Unsupported_Feature", 0, "None", 0),
    (None, set_parts(flags=FROM_SERVER | ASYNC | SIGNED), BOTH, "Unsupported_Feature", 0, "None",
     0),
)


def fault_records():
    for at_token, change, dialects, status, nt_status, *outcome in FAULTS:
        for dialect in dialects:
            for sizes in ((32, 32, 32), (16, 16, 16)):
                logon = exchanges.new_logon(*sizes)
                if at_token:
                    with_change(logon, "logon answer", at_token)
                fields, found, _ = play(logon, dialect, "No_Cipher", "AES_CMAC", change)
                if found != tuple(outcome):
                    raise RuntimeError(f"a server's token should lead to {outcome}, not {found}")
                yield [*fields, status, str(nt_status), *map(str, outcome)]


def altered(record: list[str]):
    """A whole logon's record with one change of what it expects, and the check
    that this must fail"""
    names = ("request", None, "status", "nt status", "failure", "error code", "session id",
             "signing key", "SMB 3.1.1 signing key", "encryption key", "decryption key",
             "credits")
    others = {"status": "Invalid_Value", "failure": "Refused"}
    for at, name in enumerate(names, len(record) - len(names)):
        if name:
            value = record[at]
            other = others.get(name) or (str(int(value) ^ 1) if value.isdecimal() and len(value) < 21
                                         else f"{int(value[:2], 16) ^ 1:02x}" + value[2:])
            yield record[:at] + [other] + record[at + 1:], name


def main() -> None:
    whole = list(whole_records())
    changes = list(altered(next(record for record in whole if "." not in record[-5:])))
    cases = [" ".join(record) for record in [*whole, *fault_records(), *damaged_records()]]
    count = os.cpu_count() or 1
    with concurrent.futures.ThreadPoolExecutor(count) as pool:
        for part, result in [(cases[at::count], pool.submit(run, cases[at::count]))
                             for at in range(count)]:
            if (result.result().returncode != 0
                    or result.result().stdout.strip() != f"PASS {len(part)}"):
                print(result.result().stdout[-2000:] + result.result().stderr[-2000:],
                      file=sys.stderr)
                raise RuntimeError("Kerberos logon conformance failed")
        for (_, name), result in zip(changes, pool.map(
                run, ([" ".join(fields)] for fields, _ in changes))):
            if result.returncode == 0 or f": {name} mismatch" not in result.stderr:
                raise RuntimeError(f"{name} sensitivity check failed or could not execute: "
                                   + result.stderr)
    print(f"PASS: {len(cases)} Kerberos logon fixtures; {len(changes)} sensitivity checks")


if __name__ == "__main__":
    main()
