#!/usr/bin/env python3
"""SMB.Client.Authenticate_Kerberos over sockets, on any system.

The KDC and the SMB server's half of the logon are those of kerberos_kdc.py,
each behind a port of this machine. Around its half the server knows only what
a client needs to log on, connect to a share and leave. In every case
kerberos_client logs on once and prints how that ended: sound logons, and one
for each way in which the KDC, the server or the network can fail.
samba_dc_integration.py and windows_dc_integration.py run the client against
real ones.
"""

from __future__ import annotations

import concurrent.futures
import os
import pathlib
import socket
import struct
import subprocess
import threading
import time
import urllib.parse

from kerberos_exchange_conformance import RC4_SECRET, add, entries, entry, refuse, set_parts
from kerberos_kdc import HOUR, KDC, Account, Server, new_user
from kerberos_logon_conformance import (
    FROM_SERVER, GUEST, LOGON_FAILURE, MORE_PROCESSING, SIGNED, SMB_210, SMB_311, SUCCESS,
    preauth_hash, response_with, session_keys, unsigned)
from kerberos_reference import application, explanation
from signing_conformance import cmac_signed, signed as hmac_signed

ROOT = pathlib.Path(__file__).resolve().parents[1]
CLIENT = ROOT / "build" / "bin" / ("kerberos_client" + (".exe" if os.name == "nt" else ""))
NEGOTIATE, SESSION_SETUP, LOGOFF, TREE_CONNECT, TREE_DISCONNECT, CREATE = range(6)
SESSION_EXPIRED, ACCESS_DENIED = 0xC000035C, 0xC0000022
USER, PASSWORD, REALM, HOST = "alice", "test-only", "LOCALHOST", "127.0.0.1"
PRINCIPAL = "Alice.Miller@mail.test"


def now() -> int:
    """The time as a FILETIME"""
    return 116_444_736_000_000_000 + time.time_ns() // 100


def in_ten_years() -> int:
    return now() + 3_650 * 24 * HOUR


def read_exactly(connection: socket.socket, length: int) -> bytes:
    data = b""
    while len(data) < length:
        part = connection.recv(length - len(data))
        if not part:
            break
        data += part
    return data


def receive(connection: socket.socket) -> bytes | None:
    """The next message, or None if the other side has closed the connection"""
    head = read_exactly(connection, 4)
    return read_exactly(connection, int.from_bytes(head, "big")) if head else None


def send(connection: socket.socket, message: bytes) -> None:
    connection.sendall(len(message).to_bytes(4, "big") + message)


class Port:
    """A port of this machine, where serve gets one connection after another"""

    def __init__(self, serve):
        self.serve = serve
        self.connections = 0
        self.busy = False
        self.errors: list[Exception] = []
        self.listener = socket.create_server((HOST, 0))
        self.number = self.listener.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()

    def run(self) -> None:
        while True:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                return
            self.busy = True
            self.connections += 1
            with connection:
                connection.settimeout(20)
                try:
                    self.serve(connection)
                except Exception as error:  # the main thread reports it
                    self.errors.append(error)
            self.busy = False

    def close(self) -> None:
        """Nobody can connect any more."""
        try:
            self.listener.shutdown(socket.SHUT_RDWR)  # This ends accept on Linux,
        except OSError:
            pass
        self.listener.close()  # and this does elsewhere.


def answer_kdc_requests(kdc: KDC):
    """One request on each connection. The answer comes in pieces."""
    def serve(connection: socket.socket) -> None:
        answer = kdc.answer(receive(connection))
        answer = len(answer).to_bytes(4, "big") + answer
        for first, last in ((0, 1), (1, 5), (5, 100), (100, len(answer))):
            connection.sendall(answer[first:last])
            time.sleep(0.01)
        if receive(connection) is not None:
            raise RuntimeError("two requests on one connection to the KDC")
    return serve


class SMBServer:
    """change gets the parts of the SESSION_SETUP response. refusals has the
    status for each command that the server refuses."""

    def __init__(self, logon: Server, dialect: int, change, refusals: dict[int, int]):
        self.logon, self.dialect, self.change = logon, dialect, change
        self.refusals = refusals

    def serve(self, connection: socket.socket) -> None:
        keys, session_id, messages = None, 0, []
        while (request := receive(connection)) is not None:
            command, message_id = struct.unpack_from("<H10xQ", request, 12)
            if command == NEGOTIATE:
                response = self.response(request, SUCCESS, self.negotiated())
                messages = [request, response]
            elif command == SESSION_SETUP:
                offset, length = struct.unpack_from("<HH", request, 76)
                token = self.logon.answer(request[offset:offset + length])
                session_id = 0x1122334455667788
                parts = {"status": SUCCESS, "flags": FROM_SERVER | SIGNED,
                         "message_id": message_id, "session_id": session_id, "session_flags": 0,
                         "token": token, "key": self.logon.session_key or bytes(32),
                         "dialect": self.dialect, "signing": "AES_CMAC", "connection": bytes(64),
                         "messages": [*messages, request]}
                if self.change:
                    self.change(parts)
                if parts["token"] is None:
                    return
                response = response_with(parts)
                keys = session_keys(self.dialect, "No_Cipher", parts["key"],
                                    preauth_hash(bytes(64), parts["messages"]))
                messages += [request, response]
            else:
                if (request != self.signed(keys, request)
                        or int.from_bytes(request[40:48], "little") != session_id):
                    raise RuntimeError("a request that is not signed as the session's")
                response = self.signed(keys, self.rest(command, request))
            send(connection, response)

    def signed(self, keys: list[bytes], message: bytes) -> bytes:
        return (hmac_signed(keys[0], message) if self.dialect == SMB_210
                else cmac_signed(keys[1], message))

    @staticmethod
    def response(request: bytes, status: int, content: bytes) -> bytes:
        """The request's header, as that of its response"""
        flags = FROM_SERVER | request[16] & SIGNED
        return (request[:8] + struct.pack("<IHHI", status, *struct.unpack_from("<H", request, 12),
                                          1, flags) + request[20:48] + bytes(16) + content)

    def negotiated(self) -> bytes:
        """MS-SMB2 2.2.4: no cipher, AES-CMAC"""
        contexts = b""
        if self.dialect == SMB_311:
            contexts = (struct.pack("<HHIHHH", 1, 38, 0, 1, 32, 1) + bytes(32 + 2)
                        + struct.pack("<HHIHH", 8, 4, 0, 1, 1))
        return struct.pack("<HHHH16sIIIIQQHHI", 65, 3, self.dialect, 2 if contexts else 0,
                           b"server's own guid", 0, *[65_536] * 3, 0, 0, 128, 0,
                           128 if contexts else 0) + contexts

    def rest(self, command: int, request: bytes) -> bytes:
        if command == TREE_CONNECT:
            request = request[:36] + b"\1\0\0\0" + request[40:]
            return self.response(request, SUCCESS, struct.pack("<HBBIII", 16, 1, 0, 0, 0, 1))
        if command in self.refusals:
            return self.response(request, self.refusals[command],
                                 struct.pack("<HHIB", 9, 0, 0, 0))
        if command not in (LOGOFF, TREE_DISCONNECT):
            raise RuntimeError(f"unexpected command {command}")
        return self.response(request, SUCCESS, struct.pack("<HH", 4, 0))


def client_environment(**variables: str) -> dict[str, str]:
    """The environment of a test client, with only these SMB_TEST_ variables"""
    others = {name: value for name, value in os.environ.items()
              if not name.startswith("SMB_TEST_")}
    return others | {f"SMB_TEST_{name}": value for name, value in variables.items()}


def run_client(command: tuple = (CLIENT,), later=None, **variables: str) -> dict[str, str]:
    """What kerberos_client prints with these SMB_TEST_ variables. later is called
    when the client has connected to the share, and then it lists the share."""
    if later:
        variables["PAUSE"] = "1"
    # On Windows the client gets them in the system's code page.
    for name in ("USER", "PASSWORD"):
        variables[name] = urllib.parse.quote(variables[name], safe="")
    with subprocess.Popen(command, env=client_environment(**variables), stdin=subprocess.PIPE,
                          encoding="utf-8", stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as client:
        deadline = threading.Timer(60, client.kill)
        deadline.start()
        lines = []
        for line in client.stdout:
            lines.append(line.rstrip("\n"))
            if later and line.startswith("share: "):
                later()
                client.stdin.write("\n")
                client.stdin.flush()
        deadline.cancel()
    if client.returncode:
        raise RuntimeError(f"kerberos_client failed: {lines}")
    return dict(line.split(": ", 1) for line in lines)


def compare(name: str, found: dict[str, str], wanted: dict[str, str]) -> None:
    """A value that is wanted may be a function that checks the one found."""
    for key, value in wanted.items():
        if not (value(found.get(key, "")) if callable(value) else found.get(key) == value):
            raise RuntimeError(f"{name}: another {key} than {value}: {found}")
    for key in ("exception", "disconnect"):
        if (key in found) != (key in wanted):
            raise RuntimeError(f"{name}: {found}")


def play(name: str, wanted: dict[str, str], *, connections: int | None = None, at: str = "",
         change=None, response=None, account: Account | None = None, kdc_side=None,
         confirms: bool = True, refusals: dict[int, int] | None = None,
         dialect: int = SMB_311, clock=now, **variables: str) -> None:
    """One logon. change alters the answer `at` (see kerberos_kdc.py), and response
    the parts of the SESSION_SETUP response; without a token the server hangs
    up. kdc_side stands in for the KDC. If the server refuses CREATE, the
    client lists the share."""
    hooks = {at: change}

    def alter(kind: str, parts: dict) -> None:
        DRAWN.extend(parts[number] for number in ("nonce", "number") if number in parts)
        if hooks.get(kind):
            hooks[kind](parts)

    def serve(connection: socket.socket) -> None:
        """The client must have closed its connections to the KDC."""
        deadline = time.monotonic() + 5
        while smb_port.connections > 1 and kdc_port.busy:
            if time.monotonic() > deadline:
                raise RuntimeError("a connection to the KDC is still open")
            time.sleep(0.01)
        server.serve(connection)

    kdc = KDC(REALM.encode(), clock, change=alter)
    kdc.aliases.add(b"nt4name")
    kdc.confirms = confirms
    kdc.users[USER.encode()] = kdc.users[PRINCIPAL.lower().encode()] = account or user()
    for host in (HOST, "server.test"):
        service = Account(b"cifs/" + host.encode(), bytes(range(32)))
        kdc.services[service.name] = service
    kdc_port = Port(kdc_side or answer_kdc_requests(kdc))
    server = SMBServer(Server(REALM.encode(), service.key, clock, change=alter), dialect,
                       response, refusals or {})
    if CREATE in server.refusals:
        variables["later"] = lambda: None
    smb_port = Port(serve)
    started = time.monotonic()
    found = run_client(**{
        "HOST": HOST, "PORT": str(smb_port.number), "SHARE": "share", "USER": USER,
        "PASSWORD": PASSWORD, "REALM": REALM, "KDC": HOST, "KDC_PORT": str(kdc_port.number),
        "DIALECTS": "311" if dialect == SMB_311 else "any", **variables})
    seconds = time.monotonic() - started
    kdc_port.close()
    smb_port.close()
    if errors := kdc_port.errors + smb_port.errors:
        raise RuntimeError(f"{name}: {errors}")
    compare(name, found, wanted)
    if connections is not None and kdc_port.connections != connections:
        raise RuntimeError(f"{name}: {kdc_port.connections} connections to the KDC")
    if "TIMEOUT" in variables and not 0.9 < seconds < 10:
        raise RuntimeError(f"{name}: the client waited {seconds} seconds")


def failed(message: str, code: int = 0, refusal: int = 0,
           exception: str = "AUTHENTICATION_ERROR") -> dict[str, str]:
    return {"exception": f"SMB.{exception}", "message": message, "Kerberos error": f" {code}",
            "unverified status": f" {refusal}", "status": " 0", "connected": "FALSE"}


def malformed(message: str) -> dict[str, str]:
    return failed(message, exception="PROTOCOL_ERROR")


def unreachable(name: str, reason: str = "") -> dict[str, str]:
    """The reason is the system's own, unless it is given."""
    start = f"KDC {name}: "
    return failed(start + reason if reason else lambda text: text.startswith(start),
                  exception="TRANSPORT_ERROR")


def silent(connection: socket.socket) -> None:
    while receive(connection) is not None:
        pass


def says(message: bytes):
    def serve(connection: socket.socket) -> None:
        receive(connection)
        connection.sendall(message)
        silent(connection)
    return serve


def user(**options) -> Account:
    return new_user(USER.encode(), PASSWORD.encode(), REALM.encode(), **options)


SILENT = socket.socket()  # It keeps its port, but does not listen.
SILENT.bind((HOST, 0))
DRAWN: list[int] = []  # the random numbers of every client
SOUND = {"logged on": "signed", "share": "share"}
EXPIRED = {"exception": "SMB.NT_STATUS_ERROR", "connected": "TRUE",
           "status": f" {SESSION_EXPIRED}"}
KDC_ERROR, SERVER_ERROR = "Kerberos error {} from the KDC", "Kerberos error {} from the server"
FORBIDDEN = "a policy of the domain forbids it, such as one that requires FAST"
OTHER_USER = ("the KDC answers for another user and does not confirm the request; give the"
              " account's own name")
MORE = unsigned(status=MORE_PROCESSING)
# The errors that a Windows KDC explains with an NTSTATUS, as Windows Server
# 2025 sent them
REASONS = (
    (12, 0xC00002FA, "the account needs a smart card"),
    (12, 0xC00002FB, FORBIDDEN),
    (18, 0xC000006F, "the account may not log on at this time"),
    (18, 0xC0000072, "the account is disabled"),
    (18, 0xC0000193, "the account has expired"),
    (18, 0xC0000234, "the account is locked out"),
    (23, 0xC0000071, "the password has expired"),
    (23, 0xC0000224, "the password must be changed"),
)


def refused(code: int, meaning: str = "", by: str = KDC_ERROR,
            status: int = 0) -> dict[str, str]:
    return failed(by.format(code) + (": " + meaning if meaning else ""), code, status)


CASES = (
    ("sound", SOUND, {"connections": 3}),
    ("SMB 2.1", SOUND, {"connections": 3, "dialect": SMB_210}),
    ("no preauthentication", SOUND, {"connections": 2, "account": user(preauthentication=False)}),
    ("clocks ten years apart", SOUND, {"clock": in_ten_years}),
    ("the realm's name as the KDC", SOUND, {"KDC": ""}),
    ("the realm by another name", SOUND, {"REALM": "NT4NAME", "account": user(salt=b"salt")}),
    ("the user principal name", SOUND, {"USER": PRINCIPAL, "account": user(salt=b"salt")}),
    ("a KDC that does not confirm requests", SOUND, {"confirms": False}),
    ("the server's real name", SOUND, {"SERVICE_HOST": "SERVER.test"}),
    ("no subkey from the server", SOUND,
     {"at": "logon answer", "change": set_parts(subkey=None)}),
    ("the ticket has ended", EXPIRED | {"logged on again": "signed"},
     {"refusals": dict.fromkeys((CREATE, TREE_DISCONNECT, LOGOFF), SESSION_EXPIRED)}),
    ("the share is not disconnected", SOUND | {"disconnect": f" {ACCESS_DENIED}"},
     {"refusals": {TREE_DISCONNECT: ACCESS_DENIED}}),
    ("the session is not ended", SOUND | {"disconnect": f" {ACCESS_DENIED}"},
     {"refusals": {LOGOFF: ACCESS_DENIED}}),

    ("unknown user", refused(6, "unknown user or realm"), {"USER": "nobody"}),
    ("unknown server", refused(7, "no account has the name cifs/alias.test"),
     {"SERVICE_HOST": "alias.test"}),
    ("disabled server", refused(7, f"the account of cifs/{HOST} is disabled", status=0xC0000072),
     {"at": "service reply", "change": refuse(7, methods=explanation(0xC0000072))}),
    ("unknown server, another reason",
     refused(7, f"no account has the name cifs/{HOST}", status=0xC0000064),
     {"at": "service reply", "change": refuse(7, methods=explanation(0xC0000064))}),
    ("server forbidden by a policy", refused(12, "a policy of the domain forbids it"),
     {"at": "service reply", "change": refuse(12)}),
    ("no AES key of the user", refused(14, "the user's account has no AES key"),
     {"at": "error", "change": set_parts(code=14)}),
    ("no AES key of the server", refused(14, "the server's account has no AES key"),
     {"at": "service reply", "change": refuse(14)}),
    ("forbidden by a policy", refused(12, "a policy of the domain forbids it"),
     {"at": "error", "change": set_parts(code=12)}),
    ("account not in use",
     refused(18, "the account is disabled, locked, expired or outside its logon hours"),
     {"at": "error", "change": set_parts(code=18)}),
    ("expired password", refused(23, "the password has expired or must be changed"),
     {"at": "realm reply", "change": refuse(23)}),
    *((meaning, refused(code, meaning, status=status),
       {"at": "error", "change": set_parts(code=code, methods=explanation(status))})
      for code, status, meaning in REASONS),
    ("a reason that is not known", refused(24, "wrong password", status=0xC000006D),
     {"at": "realm reply", "change": refuse(24, methods=explanation(0xC000006D))}),
    ("wrong password", refused(24, "wrong password"), {"PASSWORD": "wrong"}),
    ("KDCs with different clocks", refused(37, "the domain controllers' clocks differ"),
     {"at": "realm reply", "change": refuse(37)}),
    ("KDCs with different clocks, later", refused(37, "the domain controllers' clocks differ"),
     {"at": "service reply", "change": refuse(37)}),
    ("user of another realm", refused(68, "the user belongs to another realm, OTHER.TEST"),
     {"at": "error", "change": set_parts(code=68, client_realm=b"OTHER.TEST")}),
    ("user of a realm that is not ASCII",
     refused(68, "the user belongs to another realm, M??NCHEN.TEST"),
     {"at": "error", "change": set_parts(code=68, client_realm="MÜNCHEN.TEST".encode())}),
    ("a KDC of another realm", refused(68, "it does not serve this realm"),
     {"REALM": "OTHER.TEST"}),
    ("another error", refused(60), {"at": "error", "change": set_parts(code=60)}),
    ("another error for the server", refused(60), {"at": "service reply", "change": refuse(60)}),
    ("error 0", failed("the KDC refused the logon"), {"at": "error", "change": set_parts(code=0)}),
    ("another realm that nobody has confirmed",
     failed("the KDC answers for another realm, LOCALHOST"),
     {"confirms": False, "REALM": "NT4NAME", "account": user(salt=b"salt")}),
    ("another user whom nobody has confirmed", failed(OTHER_USER),
     {"confirms": False, "at": "realm reply", "change": set_parts(client=[b"admin"])}),
    ("a user principal name that nobody has confirmed",
     failed(OTHER_USER),
     {"confirms": False, "USER": PRINCIPAL, "account": user(salt=b"salt")}),
    ("request changed on its way", failed("the KDC's answer is not for this request"),
     {"at": "realm reply", "change": set_parts(confirmed=b"another request")}),
    ("server of another realm", failed("the server belongs to another realm, SALES.TEST"),
     {"at": "service reply", "change": set_parts(service=[b"krbtgt", b"SALES.TEST"])}),
    ("server of an unknown realm", failed("the server belongs to another realm"),
     {"at": "service reply", "change": set_parts(service=[b"krbtgt"])}),
    ("RC4 only", failed("the KDC offers no AES encryption for the user's account"),
     {"at": "error", "change": entries(entry(23))}),
    ("an answer in RC4", failed("the KDC offers no AES encryption for the user's account"),
     {"at": "realm reply", "change": set_parts(secret=RC4_SECRET),
      "account": user(preauthentication=False)}),
    ("one iteration", failed("the KDC asks for too few or too many iterations of PBKDF2"),
     {"at": "error", "change": entries(entry(iterations=1))}),
    ("wrong password without preauthentication",
     failed("wrong password, or the answer is not from the KDC"),
     {"account": user(preauthentication=False), "PASSWORD": "wrong"}),
    ("forged ticket for the server", failed("the answer is not from the KDC"),
     {"at": "service reply", "change": set_parts(key=bytes(32))}),
    ("ticket for another server", failed("the KDC's answer is not for this request"),
     {"at": "service reply", "change": set_parts(service=[b"cifs", b"other"])}),
    ("ticket of 65,500 bytes", failed("the Kerberos ticket is too large"),
     {"at": "service reply", "change": set_parts(ticket=application(1, bytes(65_500)))}),
    ("error without the time", malformed("the KDC sent a malformed Kerberos answer"),
     {"at": "error", "change": set_parts(time=None)}),
    ("nothing of Kerberos", malformed("the KDC sent a malformed Kerberos answer"),
     {"kdc_side": says(b"\0\0\0\x64" + bytes(100))}),
    ("200,000 bytes", malformed("the KDC sent a malformed Kerberos answer"),
     {"kdc_side": says((200_000).to_bytes(4, "big") + bytes(200_000))}),
    ("2 MiB", malformed(f"KDC {HOST}: SMB response frame length is outside the limit"),
     {"kdc_side": says(b"\0\x20\0\0")}),
    ("no KDC", unreachable(HOST), {"KDC_PORT": str(SILENT.getsockname()[1])}),
    ("no such KDC", unreachable("kdc.invalid"), {"KDC": "kdc.invalid"}),
    ("the KDC hangs up", unreachable(HOST, "peer closed SMB connection"),
     {"kdc_side": receive}),
    ("the KDC is silent", unreachable(HOST, "SMB socket operation timed out"),
     {"kdc_side": silent, "TIMEOUT": "1.0"}),

    ("the server's clock is wrong",
     refused(37, "its clock differs from the KDC's by more than five minutes", SERVER_ERROR),
     {"at": "logon answer", "change": set_parts(code=37, state=1), "response": MORE}),
    ("ticket for another account",
     refused(41, f"it cannot open the ticket for cifs/{HOST}, which may belong to another account",
             SERVER_ERROR),
     {"at": "logon answer", "change": set_parts(code=41, state=None), "response": MORE}),
    ("another error of the server", refused(60, by=SERVER_ERROR),
     {"at": "logon answer", "change": set_parts(code=60, state=2), "response": MORE}),
    ("refused by the server", failed("the server refused the logon"),
     {"at": "logon answer", "change": set_parts(state=2, token=None), "response": MORE}),
    ("refused without a token",
     failed(f"the server refused the logon: unverified peer NTSTATUS {LOGON_FAILURE}", 0,
            LOGON_FAILURE), {"response": unsigned(status=LOGON_FAILURE)}),
    ("another round", failed("the server asks for another round of SPNEGO"),
     {"at": "logon answer", "change": set_parts(state=1), "response": MORE}),
    ("a server without the ticket's key", failed("the server did not prove its identity"),
     {"at": "logon answer", "change": set_parts(key=bytes(32))}),
    ("an old answer", failed("the server did not prove its identity"),
     {"at": "logon answer", "change": add("time", -HOUR)}),
    ("no Kerberos from the server", malformed("the server sent a malformed Kerberos answer"),
     {"response": set_parts(token=b"")}),
    ("signed with another key",
     failed("server did not complete signed SMB authentication: SIGNATURE_ERROR"),
     {"response": set_parts(key=bytes(32))}),
    ("a guest's session",
     failed("server did not complete signed SMB authentication: INVALID_PROTOCOL"),
     {"response": set_parts(session_flags=GUEST)}),
    ("the server hangs up", failed("peer closed SMB connection", exception="TRANSPORT_ERROR"),
     {"response": set_parts(token=None)}),

    ("no random bytes for the KDC", failed("injected entropy failure"), {"ENTROPY_CALL": "2"}),
    ("no random bytes for the server", failed("injected entropy failure"), {"ENTROPY_CALL": "5"}),
)


def main() -> None:
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for case in [pool.submit(play, name, wanted, **options)
                     for name, wanted, options in CASES]:
            case.result()
    if 0 in DRAWN or len(set(DRAWN)) < len(DRAWN):
        raise RuntimeError(f"random numbers that are not: {sorted(DRAWN)}")
    print(f"PASS: {len(CASES)} Kerberos logons over sockets")


if __name__ == "__main__":
    main()
