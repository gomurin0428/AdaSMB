#!/usr/bin/env python3
"""SMB.Client's Read and Write with several requests in flight, over sockets, on any system.

The server is made up. It has one file, in memory, and logs the client on with
NTLMv2. A case says how many requests the client must send before it waits, and
what the server makes of their answers: another order, a short one, one that
does not belong there. After that the server answers each request at once.
transfer_client makes the calls and prints how they ended.

Whenever a request arrives, the server checks its MessageId, its offset and its
length, and that the client has no more in flight than 32 requests, 7.5 MiB and
what its credits pay for. samba_integration.py and windows_integration.py run
the client against real servers.
"""

from __future__ import annotations

import concurrent.futures
import copy
import os
import select
import socket
import struct
import subprocess
import time

from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM

from kerberos_integration import HOST, ROOT, Port, client_environment, receive, send
from kerberos_logon_conformance import (
    ASYNC, FROM_SERVER, MORE_PROCESSING, SIGNED, SMB_210, SMB_311, SUCCESS, preauth_hash,
    response_with, session_keys)
from ntlm_integration import Logon
from signing_conformance import cmac_signed, signed as hmac_signed

CLIENT = ROOT / "build" / "bin" / ("transfer_client" + (".exe" if os.name == "nt" else ""))
(NEGOTIATE, SESSION_SETUP, LOGOFF, TREE_CONNECT, TREE_DISCONNECT, CREATE, CLOSE, _, READ,
 WRITE) = range(10)
PENDING, END_OF_FILE, LOCKED, FULL = 0x103, 0xC0000011, 0xC0000054, 0xC000007F
SESSION_ID, TREE_ID, FILE_ID = 0x1122334455667788, 1, bytes(range(1, 17))
LARGE_MTU = 4
CREDIT = 65_536  # what one credit pays for
LARGEST, MOST_REQUESTS, MOST_BYTES = 960 * 1024, 32, 7_680 * 1024
CYCLE = bytes(place * 7 % 253 for place in range(253))


def content(offset: int, length: int) -> bytes:
    """The file's bytes, as transfer_client knows them"""
    start = offset % 253
    return (CYCLE * (length // 253 + 2))[start:start + length]


class HangUp(Exception):
    """The server closes the connection."""


class Request:
    def __init__(self, packet: bytes):
        self.charge, self.command, self.asked, self.message_id = struct.unpack_from(
            "<H4xHH8xQ", packet, 6)
        self.packet = packet
        if self.command == READ:
            self.length, self.offset = struct.unpack_from("<IQ", packet, 68)
            self.file_id, self.data = packet[80:96], b""
        elif self.command == WRITE:
            self.length, self.offset = struct.unpack_from("<IQ", packet, 68)
            self.file_id, self.data = packet[80:96], packet[112:]


class Answer:
    """A final response to a READ or WRITE, and what a case changes in it"""

    def __init__(self, request: Request, server: Server):
        self.request = request
        self.message_id = request.message_id
        self.status = SUCCESS
        self.async_id = None
        self.credits = None  # what the server gives by itself
        if request.command == READ:
            self.data = bytes(server.file[request.offset:request.offset + request.length])
            self.count = len(self.data)
            if not self.data:
                self.status = END_OF_FILE
        else:
            self.data, self.count = b"", request.length

    def but(self, **changes) -> Answer:
        other = copy.copy(self)
        vars(other).update(changes)
        return other

    def short(self, count: int) -> Answer:
        return self.but(data=self.data[:count], count=count)

    def refused(self, status: int) -> Answer:
        return self.but(status=status, data=b"", count=0)

    def interim(self, async_id: int) -> Answer:
        return self.but(status=PENDING, async_id=async_id)

    def later(self, async_id: int) -> Answer:
        """The final response after an interim one, which has granted the credits"""
        return self.but(async_id=async_id, credits=0)

    def content(self) -> bytes:
        if self.status != SUCCESS:
            return struct.pack("<HHIB", 9, 0, 0, 0)
        if self.request.command == READ:
            return struct.pack("<HBBIII", 17, 80, 0, self.count, 0, 0) + self.data
        return struct.pack("<HHIIHH", 17, 0, self.count, 0, 0, 0)


class Server:
    """One connection. Of the credits that a client asks for it grants what keeps the
    client at or below most_credits."""

    def __init__(self, session: Session, case: Case):
        self.session, self.case = session, case
        self.file = bytearray(content(0, case.size))
        self.damages = False  # whether the next message is changed on its way
        self.keys: list[bytes] = []
        self.rounds = list(case.rounds)
        self.in_flight: list[Request] = []
        self.requests: list[tuple[int, int]] = []
        self.credits, self.next_id, self.nonces = 1, 0, 0
        self.closed = self.last_sent = 0.0

    # Messages

    def next(self) -> Request | None:
        """The client's next request, or None if it has closed the connection"""
        message = receive(self.connection)
        if message is None:
            self.closed = time.monotonic()
            return None
        request = Request(self.opened(message))
        if request.command not in (NEGOTIATE, SESSION_SETUP) and not self.session.cipher \
                and message != self.signed(message):
            raise RuntimeError("a request without the session's signature")
        charge = max(1, request.charge)
        if request.message_id != self.next_id:
            raise RuntimeError(f"MessageId {request.message_id}, not {self.next_id}")
        if charge > self.credits:
            raise RuntimeError(f"a request for {charge} of {self.credits} credits")
        self.next_id += charge
        self.credits -= charge
        return request

    def signed(self, message: bytes) -> bytes:
        return (hmac_signed(self.keys[0], message) if self.session.dialect == SMB_210
                else cmac_signed(self.keys[1], message))

    def cipher(self, key: bytes):
        if "CCM" in self.session.cipher:
            return AESCCM(key, tag_length=16), 11
        return AESGCM(key), 12

    def key(self, number: int) -> bytes:
        return self.keys[number][:32 if "256" in self.session.cipher else 16]

    def opened(self, message: bytes) -> bytes:
        """MS-SMB2 3.3.5.2.1.1: once there are keys, everything is encrypted."""
        if not (self.keys and self.session.cipher):
            return message
        aead, size = self.cipher(self.key(2))
        if message[:4] != b"\xfdSMB":
            raise RuntimeError("a request that is not encrypted")
        return aead.decrypt(message[20:20 + size], message[52:] + message[4:20], message[20:52])

    def sealed(self, message: bytes) -> bytes:
        aead, size = self.cipher(self.key(3))
        self.nonces += 1
        nonce = self.nonces.to_bytes(size, "little")
        rest = nonce + bytes(16 - size) + struct.pack("<IHHQ", len(message), 0, 1, SESSION_ID)
        whole = aead.encrypt(nonce, message, rest)
        return b"\xfdSMB" + whole[-16:] + rest + whole[:-16]

    def grant(self, request: Request) -> int:
        """What the client asks for, as far as the case lets it have that many"""
        return max(0, min(request.asked, self.case.most_credits - self.credits))

    def packet(self, request: Request, status: int, body: bytes, *, message_id: int | None = None,
               async_id: int | None = None, grants: int | None = None, tree: int = TREE_ID,
               following: int = 0) -> bytes:
        """MS-SMB2 2.2.1. An interim response is not signed."""
        if grants is None:
            grants = self.grant(request)
        self.credits += grants
        flags = FROM_SERVER
        if status != PENDING and not self.session.cipher:
            flags |= SIGNED
        where = struct.pack("<II", 0, tree)
        if async_id is not None:
            flags |= ASYNC
            where = struct.pack("<Q", async_id)
        packet = struct.pack(
            "<4sHHIHHIIQ8sQ16x", b"\xfeSMB", 64, request.charge, status, request.command, grants,
            flags, following, request.message_id if message_id is None else message_id, where,
            SESSION_ID) + body
        if following:
            packet += bytes(following - len(packet))
        return self.signed(packet) if flags & SIGNED else packet

    def send(self, message: bytes) -> None:
        self.last_sent = time.monotonic()
        if self.session.cipher:
            message = self.sealed(message)
        if self.damages:
            message = message[:-1] + bytes([message[-1] ^ 1])
        send(self.connection, message)

    # A session and its file

    def serve(self, connection: socket.socket) -> None:
        connection.settimeout(20)
        self.connection = connection
        try:
            self.log_on()
            while (request := self.next()) is not None:
                self.handle(request)
        except HangUp:
            self.closed = time.monotonic()
        if self.rounds:
            raise RuntimeError("the client has not come to every round")

    def handle(self, request: Request) -> None:
        """A request after the logon"""
        if request.command in (READ, WRITE):
            self.transfer(request)
            return
        self.send(self.packet(request, SUCCESS, self.simple(request),
                              tree=0 if request.command == LOGOFF else TREE_ID))
        if request.command == CREATE and self.case.resets:
            # Port closes the connection, and the system then resets it. A response that the
            # client has not read by then would be lost.
            time.sleep(0.5)
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack(
                "hh" if os.name == "nt" else "ii", 1, 0))
            raise HangUp

    def log_on(self) -> None:
        logon, messages = Logon(HOST), []
        request = self.next()
        response = struct.pack(
            "<4sHHIHHIIQ8sQ16x", b"\xfeSMB", 64, 0, SUCCESS, NEGOTIATE, 1, FROM_SERVER, 0, 0,
            bytes(8), 0) + self.negotiated()
        self.credits += 1
        messages += [request.packet, response]
        send(self.connection, response)
        for status in (MORE_PROCESSING, SUCCESS):
            request = self.next()
            offset, length = struct.unpack_from("<HH", request.packet, 76)
            messages.append(request.packet)
            grants = self.grant(request)
            token = logon.answer(request.packet[offset:offset + length])
            parts = {"status": status, "credits": grants, "session_flags": 0, "token": token,
                     "flags": FROM_SERVER | (0 if status else SIGNED), "signing": "AES_CMAC",
                     "message_id": request.message_id, "session_id": SESSION_ID,
                     "key": logon.session_key, "dialect": self.session.dialect,
                     "connection": bytes(64), "messages": messages}
            response = response_with(parts)
            if status == SUCCESS:
                self.keys = session_keys(self.session.dialect, self.session.cipher or "No_Cipher",
                                         logon.session_key, preauth_hash(bytes(64), messages))
            messages.append(response)
            self.credits += grants
            send(self.connection, response)

    def negotiated(self) -> bytes:
        """MS-SMB2 2.2.4: AES-CMAC and the session's cipher"""
        contexts = b""
        if self.session.dialect == SMB_311:
            found = [(1, struct.pack("<HHH", 1, 32, 1) + bytes(32)), (8, struct.pack("<HH", 1, 1))]
            if self.session.cipher:
                ciphers = ("AES_128_CCM", "AES_128_GCM", "AES_256_CCM", "AES_256_GCM")
                found.append((2, struct.pack("<HH", 1, 1 + ciphers.index(self.session.cipher))))
            for kind, data in found:
                contexts += bytes(-len(contexts) % 8)
                contexts += struct.pack("<HHI", kind, len(data), 0) + data
            count = len(found)
        # The limit that the calls must not look at is another one.
        largest, other = self.case.largest, CREDIT if self.case.largest != CREDIT else 2 * CREDIT
        limits = (other, largest) if "write" in self.case.calls else (largest, other)
        return struct.pack(
            "<HHHH16sIIIIQQHHI", 65, 3, self.session.dialect, count if contexts else 0,
            b"server's own guid", LARGE_MTU if self.case.large_mtu else 0, largest, *limits, 0, 0,
            128, 0, 128 if contexts else 0) + contexts

    def simple(self, request: Request) -> bytes:
        if self.in_flight:
            raise RuntimeError(f"command {request.command} while requests are in flight")
        if request.command == TREE_CONNECT:
            return struct.pack("<HBBIII", 16, 1, 0, 0, 0, 0x1F01FF)
        if request.command == CREATE:
            return struct.pack("<HBBI32xQQII16sII", 89, 0, 0, 1, len(self.file), len(self.file),
                               0x80, 0, FILE_ID, 0, 0)
        if request.command == CLOSE:
            return struct.pack("<H58x", 60)
        if request.command in (TREE_DISCONNECT, LOGOFF):
            return struct.pack("<HH", 4, 0)
        raise RuntimeError(f"unexpected command {request.command}")

    def transfer(self, request: Request) -> None:
        """The first request of a round, or one that is answered at once"""
        self.arrive(request)
        if not self.rounds:
            self.answer([Answer(request, self)])
            return
        count, make = self.rounds.pop(0)
        while len(self.in_flight) < count:
            request = self.next()
            if request is None or request.command not in (READ, WRITE):
                raise RuntimeError(f"only {len(self.in_flight)} requests in flight, not {count}")
            self.arrive(request)
        if select.select([self.connection], [], [], 0.05)[0]:
            raise RuntimeError(f"more than {count} requests in flight, or the client has gone")
        self.answer(make([Answer(request, self) for request in self.in_flight]))

    def arrive(self, request: Request) -> None:
        if request.file_id != FILE_ID:
            raise RuntimeError("another FileId")
        if request.command == WRITE and request.data != content(request.offset, request.length):
            raise RuntimeError(f"another part's bytes in the WRITE at {request.offset}")
        if self.case.large_mtu and request.charge != (request.length - 1) // CREDIT + 1:
            raise RuntimeError(f"CreditCharge {request.charge} for {request.length} bytes")
        self.in_flight.append(request)
        self.requests.append((request.offset, request.length))
        length = sum(one.length for one in self.in_flight)
        if len(self.in_flight) > MOST_REQUESTS or length > MOST_BYTES:
            raise RuntimeError(f"{len(self.in_flight)} requests in flight for {length} bytes")

    def answer(self, parts: list) -> None:
        """Sends an Answer, several in one frame, or a packet, and calls what can be called."""
        for part in parts:
            if callable(part):
                part(self)
            elif isinstance(part, bytes):
                self.send(part)
            elif isinstance(part, Answer):
                self.send(self.response(part))
            else:
                first, second = part
                size = 64 + len(first.content())
                self.send(self.response(first, following=size + -size % 8)
                          + self.response(second))

    def response(self, answer: Answer, **more) -> bytes:
        """It also does what the answer says: a WRITE changes the file only now."""
        request = answer.request
        if answer.status != PENDING:
            if request in self.in_flight:
                self.in_flight.remove(request)
            if request.command == WRITE and answer.status == SUCCESS:
                end = request.offset + answer.count
                self.file += bytes(max(0, end - len(self.file)))
                self.file[request.offset:end] = request.data[:answer.count]
        return self.packet(request, answer.status, answer.content(), message_id=answer.message_id,
                           async_id=answer.async_id, grants=answer.credits, **more)


class Session:
    def __init__(self, name: str, dialect: int, cipher: str = ""):
        self.name, self.dialect, self.cipher = name, dialect, cipher


SESSIONS = (
    Session("SMB 2.1", SMB_210),
    Session("SMB 3.1.1, signed", SMB_311),
    Session("SMB 3.1.1, AES-128-GCM", SMB_311, "AES_128_GCM"),
    Session("SMB 3.1.1, AES-256-CCM", SMB_311, "AES_256_CCM"),
)


class Case:
    """calls are the arguments of transfer_client and wanted the lines that it must print. A *
    in one of them stands for any text.
    rounds has pairs: how many requests must be in flight, and what the server sends then.
    requests are the offsets and lengths that must arrive, in their order. The file has size
    bytes at the start and, if the calls write, ends_at bytes at the end."""

    def __init__(self, name: str, calls: str, wanted: list[str], requests: list[tuple[int, int]],
                 *, rounds=(), size: int = 0, ends_at: int | None = None,
                 most_credits: int = 8_192, largest: int = CREDIT, large_mtu: bool = True,
                 timeout: str = "10.0", quiet: tuple[float, float] | None = None,
                 resets: bool = False, only: str = ""):
        self.name, self.calls, self.wanted, self.requests = name, calls, wanted, requests
        self.rounds, self.size, self.ends_at = rounds, size, ends_at
        self.most_credits, self.largest, self.large_mtu = most_credits, largest, large_mtu
        # How long the client waits before it closes the connection
        self.timeout, self.quiet = timeout, quiet
        self.resets = resets  # whether the server resets the connection after CREATE
        self.only = only  # "signed" or "encrypted" sessions

    def suits(self, session: Session) -> bool:
        return self.only in ("", "encrypted" if session.cipher else "signed")


def is_wanted(found: str, wanted: str) -> bool:
    first, star, last = wanted.partition("*")
    return found.startswith(first) and found.endswith(last) if star else found == wanted


def play(session: Session, case: Case) -> None:
    server = Server(session, case)
    port = Port(server.serve)
    with subprocess.Popen(
            [CLIENT, *case.calls.split()], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, env=client_environment(
                HOST=HOST, PORT=str(port.number), SHARE="share", USER="User", PASSWORD="Password",
                DOMAIN="Domain", TIMEOUT=case.timeout,
                DIALECTS="311" if session.dialect == SMB_311 else "any")) as client:
        # The program does not end before it gets a line.
        deadline = time.monotonic() + 40
        while not (server.closed or port.errors or client.poll() is not None
                   or time.monotonic() > deadline):
            time.sleep(0.005)
        is_closed = bool(server.closed)
        found = client.communicate("\n", timeout=60)[0].splitlines()
    port.close()
    where = f"{session.name}: {case.name}"
    if port.errors or not is_closed:
        raise RuntimeError(f"{where}: {port.errors or 'the connection is still open'}: {found}")
    if client.returncode or len(found) != len(case.wanted) \
            or not all(map(is_wanted, found, case.wanted)):
        raise RuntimeError(f"{where}: {found}, not {case.wanted}")
    if server.requests != case.requests:
        raise RuntimeError(f"{where}: requests {server.requests}, not {case.requests}")
    if case.quiet and not case.quiet[0] <= server.closed - server.last_sent <= case.quiet[1]:
        raise RuntimeError(f"{where}: closed after {server.closed - server.last_sent} seconds")
    if case.ends_at is not None and server.file != content(0, case.ends_at):
        raise RuntimeError(f"{where}: another file than the one written")


# What the server sends: functions that get the answers in the order of their requests

def same(answers: list) -> list:
    return answers


def wait(seconds: float):
    return lambda server: time.sleep(seconds)


def hang_up(server: Server) -> None:
    raise HangUp


def damaged(server: Server) -> None:
    server.damages = True


def grown(size: int):
    def grow(server: Server) -> None:
        server.file[:] = content(0, size)
    return grow


def exchanged(answers: list) -> list:
    """The first response has the second one's MessageId. Nobody has signed that."""
    def send_it(server: Server) -> None:
        first, second = map(server.response, answers[:2])
        server.send(first[:24] + second[24:32] + first[32:])
    return [send_it]


def change(answers: list, **changes) -> list:
    """answers with others in some places: change(answers, _2=...) is another third one."""
    return [changes.get(f"_{place}", answer) for place, answer in enumerate(answers)]


# What the client prints, and the requests that it sends

P = CREDIT
TOTAL = 8 * P  # eight parts, which are in flight together
REFUSED = LOCKED


def ended(outcome: str, status: int = 0, connection: str = "connected") -> str:
    return f"{outcome}, status {status}, {connection}"


def parts(first: int, last: int, size: int = P) -> list[tuple[int, int]]:
    return [(at, min(size, last - at)) for at in range(first, last, size)]


def both(name: str, *rounds, error: str = "", status: int = 0, more=(), **options) -> list[Case]:
    """A Read and a Write of eight parts, and then another call. With an error the connection
    is gone. more are the requests after the eight."""
    cases = []
    for kind in ("read", "write"):
        again = ended("70000 bytes" if kind == "read" else "written")
        if error:
            first = ended(error.replace("KIND", kind.upper()), status, "disconnected")
            again = ended(f"SMB.INVALID_STATE (SMB {kind.upper()} start: INVALID_HANDLE_STATUS)",
                          status, "disconnected")
        elif status:
            first = ended(f"SMB.NT_STATUS_ERROR (server returned NTSTATUS {status})", status)
        else:
            first = ended(f"{TOTAL} bytes" if kind == "read" else "written")
        cases.append(Case(
            f"{kind}, {name}", f"{kind} 0 {TOTAL} {kind} 1 70000", [first, again],
            [*parts(0, TOTAL), *more, *([] if error else parts(1, 70_001))],
            rounds=rounds, size=TOTAL + 100_000 if kind == "read" else 0,
            ends_at=TOTAL if kind == "write" and not (error or status) else None, **options))
    return cases


def one(name: str, call: str, outcome: str, requests: list[tuple[int, int]], *rounds,
        **options) -> Case:
    """One call. The outcome of a call that ends well is how many bytes it has read."""
    kind = call.split()[0]
    return Case(f"{kind}, {name}", call, [outcome], requests, rounds=rounds, **options)


def counted(name: str, length: int, size: int, *rounds, **options) -> list[Case]:
    """A Read and a Write in parts of this size. The rounds say how many are in flight."""
    every = [(count, same) for count in rounds]
    return [one(name, f"read 0 {length}", ended(f"{length} bytes"), parts(0, length, size),
                *every, size=length + 9, **options),
            one(name, f"write 0 {length}", ended("written"), parts(0, length, size),
                *every, ends_at=length, **options)]


PROTOCOL = "SMB.PROTOCOL_ERROR (SMB KIND response: {})".format
TRANSPORT = "SMB.TRANSPORT_ERROR ({})".format
AT_ONCE = (0.0, 2.0)
PLACE = 2 * P + 1_000  # where the answer to the third part ends, if it is short
END = 5 * P + 10  # where a file ends in the middle of a part
EIGHT = parts(0, TOTAL)
L, MANY = LARGEST, 8_192 * 1024  # the largest part, and a server that would take more


CASES = [
    *both("in order", (8, same)),
    *both("in reverse order", (8, lambda all_: all_[::-1])),
    *both("in another order", (8, lambda all_: [all_[at] for at in (3, 0, 7, 1, 6, 2, 5, 4)])),

    # Responses that do not belong there
    *both("an answer twice", (8, lambda all_: all_[:3] + [all_[2]]),
          error=PROTOCOL("INVALID_PROTOCOL"), quiet=AT_ONCE),
    *both("an answer that nobody waits for",
          (8, lambda all_: [all_[0].but(message_id=all_[0].message_id + 1_000)]),
          error=PROTOCOL("INVALID_PROTOCOL"), quiet=AT_ONCE),
    *both("exchanged MessageIds", (8, exchanged), only="signed",
          error=PROTOCOL("SIGNATURE_ERROR"), quiet=AT_ONCE),
    *both("changed on its way", (8, lambda all_: [all_[0], damaged, all_[1]]), only="signed",
          error=PROTOCOL("SIGNATURE_ERROR"), quiet=AT_ONCE),
    *both("changed on its way, encrypted", (8, lambda all_: [all_[0], damaged, all_[1]]),
          only="encrypted", error="SMB.PROTOCOL_ERROR (SMB encrypted response: SIGNATURE_ERROR)",
          quiet=AT_ONCE),
    *both("two answers in one frame", (8, lambda all_: [(all_[0], all_[1])]),
          error=PROTOCOL("INVALID_PROTOCOL"), quiet=AT_ONCE),

    # Interim responses
    *both("interim responses to all, and the final ones in reverse order",
          (8, lambda all_: [answer.interim(at) for at, answer in enumerate(all_, 1)]
           + [answer.later(at) for at, answer in enumerate(all_, 1)][::-1])),
    *both("another AsyncId", (8, lambda all_: [all_[0].interim(7), all_[0].later(8)]),
          error=PROTOCOL("CORRELATION_ERROR"), quiet=AT_ONCE),
    *both("another request's AsyncId",
          (8, lambda all_: [all_[0].interim(1), all_[1].interim(2), all_[0].later(2)]),
          error=PROTOCOL("CORRELATION_ERROR"), quiet=AT_ONCE),

    # Short answers and errors
    *both("a short answer", (8, lambda all_: change(all_, _2=all_[2].short(1_000))), (1, same),
          (5, same), more=parts(PLACE, TOTAL)),
    *both("a short answer at the end", (8, lambda all_: change(all_, _7=all_[7].short(1))),
          (1, same), more=parts(7 * P + 1, TOTAL)),
    *both("two short answers, the higher one first",
          (8, lambda all_: change(all_, _5=all_[5].short(9), _2=all_[2].short(1_000))[::-1]),
          (1, same), (5, same), more=parts(PLACE, TOTAL)),
    *both("the request that goes on gets a short answer as well",
          (8, lambda all_: change(all_, _2=all_[2].short(1_000))),
          (1, lambda all_: [all_[0].short(P - 1_000)]), (1, same), (4, same),
          more=[(PLACE, P), *parts(3 * P, TOTAL)]),
    *both("an error", (8, lambda all_: change(all_, _3=all_[3].refused(REFUSED))),
          status=REFUSED),
    *both("two errors, the higher one first",
          (8, lambda all_: change(all_, _3=all_[3].refused(REFUSED), _6=all_[6].refused(FULL))
           [::-1]), status=REFUSED),
    *both("an error before a short answer",
          (8, lambda all_: change(all_, _1=all_[1].refused(REFUSED), _4=all_[4].short(7))),
          status=REFUSED),
    *both("an error behind a short answer",
          (8, lambda all_: change(all_, _2=all_[2].short(1_000), _3=all_[3].refused(REFUSED))
           [::-1]), (1, same), (5, same), more=parts(PLACE, TOTAL)),

    # Credits
    *both("only the last answer grants credits",
          (8, lambda all_: [answer.but(credits=0) for answer in all_[:7]] + [all_[7]]),
          most_credits=8),
    *both("no answer grants credits", (8, lambda all_: [one.but(credits=0) for one in all_]),
          most_credits=8, error=PROTOCOL("INVALID_PROTOCOL"), quiet=AT_ONCE),

    # Connections and time
    *both("the connection breaks", (8, lambda all_: all_[:3] + [hang_up]),
          error=TRANSPORT("peer closed SMB connection")),
    *both("the connection breaks after an error",
          (8, lambda all_: [all_[5].refused(REFUSED), hang_up]),
          error=TRANSPORT("peer closed SMB connection"), status=REFUSED),
    *both("a request that is never answered", (8, lambda all_: all_[:4] + all_[5:]),
          timeout="1.0", error=TRANSPORT("SMB socket operation timed out"), quiet=(0.8, 3.0)),
    *(Case(f"{kind}, the connection is gone before the call",
           f"wait 0 1500 {kind} 0 {TOTAL} {kind} 0 1",
           [ended("SMB.TRANSPORT_ERROR (*)", 0, "disconnected"),
            ended(f"SMB.INVALID_STATE (SMB {kind.upper()} start: INVALID_HANDLE_STATUS)", 0,
                  "disconnected")], [], resets=True)
      for kind in ("read", "write")),
    *both("each answer has the whole time limit",
          (8, lambda all_: [wait(1.2), all_[0], wait(1.2), all_[1], wait(1.2), *all_[2:]]),
          timeout="2.0"),
    *both("interim responses do not extend the time limit",
          (8, lambda all_: [all_[0].interim(1), wait(1.2), all_[1].interim(2)]),
          timeout="2.0", error=TRANSPORT("SMB socket operation timed out"), quiet=(0.2, 1.6)),
    *(Case(f"{kind}, aborted", f"abort-{kind} 0 {TOTAL} {kind} 0 1",
           [ended("aborted", 0, "disconnected"),
            ended(f"SMB.INVALID_STATE (SMB {kind.upper()} start: INVALID_HANDLE_STATUS)", 0,
                  "disconnected")], EIGHT, size=TOTAL if kind == "read" else 0,
           rounds=[(8, lambda all_: [wait(1.5), all_[0]])], quiet=AT_ONCE)
      for kind in ("read", "write")),

    # How much is in flight
    *counted("960 KiB at a time", 10 * L + 5, L, 8, 3, largest=MANY),
    *counted("64 KiB at a time", 40 * P, P, 32, 8),
    *counted("100 KiB at a time", 40 * 102_400, 102_400, 32, 8, largest=102_400),
    *counted("no requests for more than one credit", 40 * P, P, 32, 8, largest=MANY,
             large_mtu=False),
    *counted("five credits", TOTAL, P, 5, 3, most_credits=5),
    *counted("sixteen credits", 3 * L, L, 1, 1, 1, most_credits=16, largest=MANY),
    *counted("three credits", L, 3 * P, 1, 1, 1, 1, 1, most_credits=3, largest=MANY),
    *counted("one credit", 3 * P, P, 1, 1, 1, most_credits=1),
    *counted("no data", 0, P),
    one("the next request after one answer", f"read 0 {33 * P}", ended(f"{33 * P} bytes"),
        parts(0, 33 * P), (32, lambda all_: [all_[5]]), (32, same), size=33 * P),
    one("the next request after one answer", f"write 0 {33 * P}", ended("written"),
        parts(0, 33 * P), (32, lambda all_: [all_[5]]), (32, same), ends_at=33 * P),

    # The file's end
    one("the file ends in a part", f"read 0 {TOTAL}", ended(f"{END} bytes", END_OF_FILE),
        [*EIGHT, (END, P)], (8, lambda all_: all_[::-1]), (1, same), size=END),
    one("the file ends between two parts", f"read 0 {TOTAL}",
        ended(f"{5 * P} bytes", END_OF_FILE), [*EIGHT, (5 * P, P)], (8, same), (1, same),
        size=5 * P),
    one("an error behind the file's end", f"read 0 {TOTAL}",
        ended(f"{5 * P} bytes", END_OF_FILE), [*EIGHT, (5 * P, P)],
        (8, lambda all_: change(all_, _6=all_[6].refused(REFUSED))), (1, same), size=5 * P),
    one("an empty file", f"read 0 {TOTAL}", ended("0 bytes", END_OF_FILE), EIGHT, (8, same)),
    one("one part behind the file's end", f"read {P} 10", ended("0 bytes", END_OF_FILE),
        [(P, 10)], size=P),
    one("a file that grows", f"read 0 {TOTAL}", ended(f"{TOTAL} bytes"),
        [*EIGHT, *parts(END, TOTAL)], (8, lambda all_: [grown(TOTAL), *all_]), (1, same),
        (2, same), size=END),
    one("a file that grows a little", f"read 0 {TOTAL}", ended(f"{6 * P + 5} bytes", END_OF_FILE),
        [*EIGHT, (END, P), (6 * P + 5, P)], (8, lambda all_: [grown(6 * P + 5), *all_]),
        (1, same), (1, same), size=END),
    one("an end that is none", f"read 0 {TOTAL}", ended(f"{TOTAL} bytes"),
        [*EIGHT, *parts(4 * P, TOTAL)],
        (8, lambda all_: change(all_, _4=all_[4].refused(END_OF_FILE))), (1, same), (3, same),
        size=TOTAL),
    one("an empty answer that is no end", f"read 0 {TOTAL}", ended(f"{TOTAL} bytes"),
        [*EIGHT, *parts(4 * P, TOTAL)], (8, lambda all_: change(all_, _4=all_[4].short(0))),
        (1, same), (3, same), size=TOTAL),

    # The function Read ends at the first short answer.
    one("in reverse order", f"function 0 {TOTAL}", ended(f"{TOTAL} bytes"), EIGHT,
        (8, lambda all_: all_[::-1]), size=TOTAL),
    one("1 MiB", "function 0 1048576", ended("1048576 bytes"), parts(0, 1_048_576, L), (2, same),
        size=MANY, largest=MANY),
    one("more than 1 MiB", "function 0 1048577",
        ended("SMB.PROTOCOL_ERROR (invalid SMB read request)"), [], size=MANY),
    one("a short answer", f"function 0 {TOTAL}", ended(f"{PLACE} bytes"), EIGHT,
        (8, lambda all_: change(all_, _2=all_[2].short(1_000), _3=all_[3].refused(REFUSED))),
        size=TOTAL),
    one("an empty answer", f"function 0 {TOTAL}", ended(f"{2 * P} bytes", END_OF_FILE), EIGHT,
        (8, lambda all_: change(all_, _2=all_[2].refused(END_OF_FILE))), size=TOTAL),
    one("the file ends in a part", f"function 0 {TOTAL}", ended(f"{END} bytes"), EIGHT,
        (8, same), size=END),
    one("an error", f"function 0 {TOTAL}",
        ended(f"SMB.NT_STATUS_ERROR (server returned NTSTATUS {REFUSED})", REFUSED), EIGHT,
        (8, lambda all_: change(all_, _3=all_[3].refused(REFUSED))), size=TOTAL),

    # Answers that bring too much or nothing
    one("a byte too many", f"read 0 {TOTAL}",
        ended(PROTOCOL("INVALID_VALUE").replace("KIND", "READ"), 0, "disconnected"), EIGHT,
        (8, lambda all_: [all_[7].but(data=bytes(P + 1), count=P + 1)]), size=TOTAL,
        quiet=AT_ONCE),
    one("a byte too many", f"write 0 {TOTAL}",
        ended(PROTOCOL("INVALID_VALUE").replace("KIND", "WRITE"), 0, "disconnected"), EIGHT,
        (8, lambda all_: [all_[7].but(count=P + 1)]), quiet=AT_ONCE),
    one("no byte", f"write 0 {TOTAL}",
        ended(PROTOCOL("INVALID_PROTOCOL").replace("KIND", "WRITE"), 0, "disconnected"), EIGHT,
        (8, lambda all_: [all_[7].short(0)]), quiet=AT_ONCE),
]


def main() -> None:
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        runs = [pool.submit(play, session, case) for session in SESSIONS for case in CASES
                if case.suits(session)]
        concurrent.futures.wait(runs)
        failures = [str(run.exception()) for run in runs if run.exception()]
        if failures:
            raise RuntimeError("\n".join(failures))
    print(f"PASS: {len(CASES)} cases of Read and Write over sockets, {len(runs)} runs")


if __name__ == "__main__":
    main()
