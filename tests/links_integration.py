#!/usr/bin/env python3
"""SMB.Client's calls with paths, when the server's answer is an unusual one: links, listings
that fail and files that the server does not close. Over sockets, on any system.

The server is the made-up one of transfer_integration.py. Here a case says for each call which
requests the client must send, in their order, and what the server answers. path_client makes
the calls and prints how they ended. windows_integration.py runs it with real links.
"""

from __future__ import annotations

import concurrent.futures
import os
import struct
import subprocess
import time

from kerberos_integration import HOST, ROOT, Port, client_environment
from transfer_integration import (
    CLOSE, CREATE, LOGOFF, READ, SESSIONS, SMB_311, SUCCESS, TREE_CONNECT, TREE_DISCONNECT, Case,
    Request, Server, Session, ended)

CLIENT = ROOT / "build" / "bin" / ("path_client" + (".exe" if os.name == "nt" else ""))
QUERY_DIRECTORY, SET_INFO = 14, 17

# NTSTATUS values
NO_MORE_FILES, STOPPED_ON_SYMLINK = 0x80000006, 0x8000002D
ACCESS_DENIED, NETWORK_NAME_DELETED, FILE_CLOSED = 0xC0000022, 0xC00000C9, 0xC0000128
DIRECTORY_NOT_EMPTY, NOT_A_DIRECTORY = 0xC0000101, 0xC0000103

# CreateOptions (MS-SMB2 2.2.13): a directory or another file, or such a link itself
DIRECTORY, FILE, ITSELF = 0x1, 0x40, 0x200000
# DesiredAccess (2.2.13.1): DELETE alone to remove or rename something, else to read, which
# has the attributes and SYNCHRONIZE in it, or to read and write
DELETE, TO_READ, TO_READ_AND_WRITE = 0x10000, 0x100081, 0x100087

# FileAttributes and reparse tags (MS-FSCC 2.6 and 2.1.2.1)
A_DIRECTORY, A_FILE, REPARSE_POINT = 0x10, 0x20, 0x400
JUNCTION, SYMLINK, FILE_SYNC = 0xA0000003, 0xA000000C, 0x90000027


class Step:
    """A request that must come next, and what the server answers"""

    def __init__(self, command: int, where: int, status: int = SUCCESS, body: bytes = b"",
                 wanted: dict[int, bytes] | None = None):
        # where is the offset of the FileId, and wanted are bytes at other offsets.
        self.command, self.where, self.status, self.body = command, where, status, body
        self.wanted = wanted or {}

    def answer(self, session: Session, file_id: bytes) -> bytes:
        if self.status == STOPPED_ON_SYMLINK:
            return stopped(session)
        if self.status != SUCCESS:
            return struct.pack("<HHIB", 9, 0, 0, 0)
        return self.body.replace(b"this file's own\0", file_id)

    def check(self, request: Request, file_id: bytes) -> None:
        wanted = self.wanted | ({self.where: file_id} if self.where else {})
        if request.command != self.command or any(
                request.packet[at:at + len(value)] != value for at, value in wanted.items()):
            raise RuntimeError(f"command {request.command} with {request.packet[64:].hex()}, "
                               f"not {self.command} with {wanted}")


def stopped(session: Session) -> bytes:
    """An error with the details of a symbolic link to "x" (MS-SMB2 2.2.2.2.1). SMB 3.1.1 has
    them in an error context (2.2.2.1)."""
    name = "x".encode("utf-16-le")
    link = struct.pack("<IIHHHHHHI", 0x4C4D5953, SYMLINK, 12 + 2 * len(name), 0, 0, len(name),
                       len(name), len(name), 1) + 2 * name
    link = struct.pack("<I", len(link)) + link
    contexts = session.dialect == SMB_311
    if contexts:
        link = struct.pack("<II", len(link), 0) + link
    return struct.pack("<HBBI", 9, contexts, 0, len(link)) + link


def create(path: str, options: int, status: int = SUCCESS, *, followed: bool = False,
           access: int = TO_READ) -> Step:
    """followed: whether the answer says that the path ended at a link and the server has
    followed it (2.2.14)"""
    name = path.encode("utf-16-le")
    return Step(CREATE, 0, status, struct.pack(
        "<HBBI32xQQII16sII", 89, 0, followed, 1, 4, 4, A_FILE, 0, b"this file's own\0", 0, 0),
        {88: struct.pack("<I", DELETE if options & ITSELF else access),
         104: struct.pack("<IHH", options, 120, len(name)), 120: name})


def read(text: str) -> Step:
    return Step(READ, 80, SUCCESS, struct.pack("<HBBIII", 17, 80, 0, len(text), 0, 0)
                + text.encode())


def query(page: bytes = b"", status: int = SUCCESS) -> Step:
    return Step(QUERY_DIRECTORY, 72, status, struct.pack("<HHI", 9, 72, len(page)) + page)


def close(status: int = SUCCESS) -> Step:
    return Step(CLOSE, 72, status, struct.pack("<H58x", 60))


def remove(status: int = SUCCESS) -> Step:
    """SET_INFO with FileDispositionInformation: delete the file when it is closed"""
    return Step(SET_INFO, 80, status, struct.pack("<H", 2), {66: b"\1\x0d", 96: b"\1"})


def rename(name: str) -> Step:
    """SET_INFO with FileRenameInformation"""
    return Step(SET_INFO, 80, SUCCESS, struct.pack("<H", 2),
                {66: b"\1\x0a", 116: name.encode("utf-16-le")})


def page(*entries: tuple[str | bytes, int, int]) -> bytes:
    """Entries of a listing (MS-FSCC 2.4.22): their names, attributes and tags"""
    result = b""
    for number, (name, attributes, tag) in enumerate(entries, 1):
        if isinstance(name, str):
            name = name.encode("utf-16-le")
        size = 104 + len(name)
        padding = -size % 8 if number < len(entries) else 0
        result += struct.pack(
            "<II4QQQIIIBB24sHQ", size + padding if number < len(entries) else 0, 0, 0, 0, 0, 0,
            0, 0, attributes, len(name), tag, 0, 0, b"", 0, number) + name + bytes(padding)
    return result


class Script(Server):
    """It gives the answers of the case to the requests that the case wants."""

    def __init__(self, session: Session, name: str, calls: list):
        super().__init__(session, Case(name, "", [], []))
        self.steps = [step for _, steps, _ in calls for step in steps]
        self.files = 0

    def handle(self, request: Request) -> None:
        if request.command in (TREE_CONNECT, TREE_DISCONNECT, LOGOFF):
            if request.command != TREE_CONNECT and self.steps:
                raise RuntimeError(f"{len(self.steps)} requests have not come")
            super().handle(request)
            return
        if not self.steps:
            raise RuntimeError(f"command {request.command} after the last one")
        step = self.steps.pop(0)
        self.files += request.command == CREATE
        file_id = self.files.to_bytes(16, "little")
        step.check(request, file_id)
        self.send(self.packet(request, step.status, step.answer(self.session, file_id)))


class NoFiles(Server):
    """No files can be opened on its share (MS-SMB2 2.2.10): it is one of named pipes (2) or a
    printer (3), or it must be encrypted (0x8000), and the session is not."""

    def __init__(self, session: Session, kind: int, flags: int):
        super().__init__(session, Case(f"a share of kind {kind}, flags {flags:#x}", "", [], []))
        self.share = struct.pack("<HBBIII", 16, kind, 0, flags, 0, 0x1F01FF)

    def handle(self, request: Request) -> None:
        if request.command != TREE_CONNECT:
            raise RuntimeError(f"command {request.command} after the TREE_CONNECT")
        self.send(self.packet(request, SUCCESS, self.share))


def run(server: Server, arguments: list[str]) -> tuple[Port, subprocess.CompletedProcess]:
    port = Port(server.serve)
    client = subprocess.run(
        [CLIENT, *arguments], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        timeout=60, env=client_environment(
            HOST=HOST, PORT=str(port.number), SHARE="share", USER="User", PASSWORD="Password",
            DOMAIN="Domain", DIALECTS="311" if server.session.dialect == SMB_311 else "any"))
    deadline = time.monotonic() + 20
    while port.busy and time.monotonic() < deadline:
        time.sleep(0.005)
    return port, client


def refuse(server: NoFiles) -> None:
    """Connect_Share ends the connection."""
    port, client = run(server, ["open", "file"])
    if port.errors or port.busy or not client.returncode or (
            "SMB.PROTOCOL_ERROR : SMB connection response was rejected" not in client.stdout):
        raise RuntimeError(f"{server.session.name}: {server.case.name}: {port.errors}: "
                           f"{client.stdout}")


def play(session: Session, name: str, calls: list) -> None:
    server = Script(session, name, calls)
    port, client = run(
        server, [argument for call, _, _ in calls for argument in call.split(" ", 1)])
    where, found = f"{session.name}: {name}", client.stdout.splitlines()
    if port.errors or port.busy or server.steps:
        raise RuntimeError(f"{where}: {port.errors or 'requests are missing'}: {found[-3:]}")
    for (call, _, wanted), line in zip(calls, [*found, *[""] * len(calls)]):
        if line != wanted:
            raise RuntimeError(f"{where}: {call}: {line}, not {wanted}")
    if client.returncode or len(found) != len(calls):
        raise RuntimeError(f"{where}: {found[len(calls):]}")


# How the calls end

def refused(status: int) -> str:
    return ended(f"SMB.NT_STATUS_ERROR (server returned NTSTATUS {status})", status)


def bad_entry(reason: str, *connection: int | str) -> str:
    return ended(f"SMB.PROTOCOL_ERROR (cannot extract SMB directory entry: {reason})",
                 *connection)


NOT_UTF_16 = bad_entry("INVALID_ENCODING")
A_PATH = ended("SMB.PROTOCOL_ERROR (a name in the SMB directory is a path)")
NO_PLACE = "SMB.INVALID_STATE (SMB CREATE cannot start: RESOURCE_LIMIT)"
LOST = ended("SMB.PROTOCOL_ERROR (SMB CREATE response was rejected)", 0, "disconnected")
GONE = ended("SMB.INVALID_STATE (SMB CREATE cannot start: INVALID_STATE_STATUS)", 0,
             "disconnected")
DONE = ended("done")

# A call with the requests that it sends, and how it ends
FILE_WORKS = ("open file", [create("file", FILE), read("text"), close()], ended("text"))
BAD_NAME = query(page(("good", A_FILE, 0), (b"a\0\0\xd8", A_FILE, 0), ("other", A_FILE, 0)))


def bad_listing(closed: int = SUCCESS) -> tuple:
    return "list names", [create("names", DIRECTORY), BAD_NAME, close(closed)], NOT_UTF_16


def long_listing(*pages: int, last: list, ending: str) -> tuple:
    """pages are the numbers of entries in the listing's pages. Only the last entry is not ".",
    which the client leaves out."""
    dots = (".", A_DIRECTORY, 0)
    return "list long", [
        create("long", DIRECTORY), *[query(page(*[dots] * number)) for number in pages[:-1]],
        query(page(*[dots] * (pages[-1] - 1), ("x", A_FILE, 0))), *last, close()], ending


CASES = {
    "symbolic links": [
        ("open link", [create("link", FILE, STOPPED_ON_SYMLINK)], refused(STOPPED_ON_SYMLINK)),
        ("list link", [create("link", DIRECTORY, STOPPED_ON_SYMLINK)],
         refused(STOPPED_ON_SYMLINK)),
        ("remove-file link\\x", [create("link\\x", FILE | ITSELF, STOPPED_ON_SYMLINK)],
         refused(STOPPED_ON_SYMLINK)),
        FILE_WORKS],
    "links that the server follows": [
        ("open link", [create("link", FILE, followed=True), read("text"), close()],
         ended("text")),
        ("list junction", [create("junction", DIRECTORY, followed=True),
                           query(page(("file", A_FILE, 0))), query(status=NO_MORE_FILES), close()],
         ended("file")),
        FILE_WORKS],
    "calls that work on links themselves": [
        ("remove-file link", [create("link", FILE | ITSELF), remove(), close()], DONE),
        ("remove-directory junction", [create("junction", DIRECTORY | ITSELF), remove(), close()],
         DONE),
        ("rename link>new", [create("link", FILE | ITSELF), rename("new"), close()], DONE),
        ("make-directory new",
         [create("new", DIRECTORY, access=TO_READ_AND_WRITE), close()], DONE)],
    "a link that is followed all the same, remove-file": [
        ("remove-file link", [create("link", FILE | ITSELF, followed=True)], LOST),
        ("open file", [], GONE)],
    "a link that is followed all the same, remove-directory": [
        ("remove-directory junction", [create("junction", DIRECTORY | ITSELF, followed=True)],
         LOST),
        ("open file", [], GONE)],
    "a link that is followed all the same, rename": [
        ("rename link>new", [create("link", FILE | ITSELF, followed=True)], LOST),
        ("open file", [], GONE)],
    "links in a listing": [
        ("list /", [create("", DIRECTORY), query(page(
            ("sync", REPARSE_POINT | A_DIRECTORY, FILE_SYNC), ("folder", A_DIRECTORY, 0),
            ("junction", REPARSE_POINT | A_DIRECTORY, JUNCTION),
            ("link", REPARSE_POINT | A_FILE, SYMLINK),
            ("attributes", A_FILE, JUNCTION),  # the size of its extended attributes
            (".", REPARSE_POINT | A_DIRECTORY, JUNCTION),
            ("dirlink", REPARSE_POINT | A_DIRECTORY, SYMLINK))),
            query(status=NO_MORE_FILES), close()],
         ended("attributes dirlink/@ folder/ junction/@ link@ sync/"))],
    "deletion of a tree with links in it": [
        ("delete-tree tree", [
            create("tree", DIRECTORY | ITSELF), remove(DIRECTORY_NOT_EMPTY), close(),
            create("tree", DIRECTORY), query(page(
                ("junction", REPARSE_POINT | A_DIRECTORY, JUNCTION),
                ("folder", A_DIRECTORY, 0), ("link", REPARSE_POINT | A_FILE, SYMLINK),
                ("samba", A_DIRECTORY, 0))),
            query(status=NO_MORE_FILES), close(),
            create("tree\\junction", DIRECTORY | ITSELF), remove(), close(),
            create("tree\\folder", DIRECTORY | ITSELF), remove(DIRECTORY_NOT_EMPTY), close(),
            create("tree\\folder", DIRECTORY), query(page(("file", A_FILE, 0))),
            query(status=NO_MORE_FILES), close(),
            create("tree\\folder\\file", FILE | ITSELF), remove(), close(),
            create("tree\\folder", DIRECTORY | ITSELF), remove(), close(),
            create("tree\\link", FILE | ITSELF), remove(), close(),
            # A link to a directory, of which Samba says only here that it is none
            create("tree\\samba", DIRECTORY | ITSELF, NOT_A_DIRECTORY),
            create("tree\\samba", FILE | ITSELF), remove(), close(),
            create("tree", DIRECTORY | ITSELF), remove(), close()], DONE)],
    "deletion of a tree that is a link": [
        ("delete-tree junction", [create("junction", DIRECTORY | ITSELF), remove(), close()],
         DONE)],

    # Listings that fail, and a CLOSE that fails, too
    "a name that is not UTF-16": [bad_listing(), FILE_WORKS],
    # A program that makes a path from the name would get to another place.
    "names that are paths": [
        *[("list names", [create("names", DIRECTORY), query(page(
            ("good", A_FILE, 0), (name, A_FILE, 0), ("other", A_FILE, 0))), close()], A_PATH)
          for name in ("..\\x", "../x", "C:\\x", "a/b", "\\", "x\\")],
        ("delete-tree tree", [
            create("tree", DIRECTORY | ITSELF), remove(DIRECTORY_NOT_EMPTY), close(),
            create("tree", DIRECTORY), query(page(("junction\\file", A_FILE, 0))), close()],
         A_PATH),
        ("list names", [create("names", DIRECTORY), query(page(
            ("...", A_FILE, 0), ("..a", A_FILE, 0), ("C:", A_FILE, 0))),
            query(status=NO_MORE_FILES), close()], ended("... ..a C:")),
        FILE_WORKS],
    "the longest listings": [
        long_listing(*[500] * 200, last=[query(status=NO_MORE_FILES)], ending=ended("x")),
        long_listing(*[1] * 4095, last=[query(status=NO_MORE_FILES)], ending=ended("x")),
        FILE_WORKS],
    "listings that are too long": [
        long_listing(*[500] * 200, 1, last=[], ending=bad_entry("RESOURCE_LIMIT")),
        long_listing(*[1] * 4096, last=[], ending=ended(
            "SMB.PROTOCOL_ERROR (cannot prepare SMB directory query: RESOURCE_LIMIT)")),
        FILE_WORKS],
    "a listing that is not valid": [
        ("list folder", [create("folder", DIRECTORY), query(
            b"\1" + page(("a", A_FILE, 0), ("b", A_FILE, 0))[1:])],
         bad_entry("INVALID_OFFSET", 0, "disconnected")),
        ("open file", [], GONE)],
    "a CLOSE after a failed call, with an answer that is not valid": [
        ("list names", [create("names", DIRECTORY), BAD_NAME, Step(CLOSE, 72, body=bytes(60))],
         bad_entry("INVALID_ENCODING", 0, "disconnected")),
        ("open file", [], GONE)],
    "a listing that the server refuses": [
        ("list folder", [create("folder", DIRECTORY), query(status=NETWORK_NAME_DELETED),
                         close(NETWORK_NAME_DELETED)], refused(NETWORK_NAME_DELETED)),
        FILE_WORKS],
    "files that cannot be closed after a failed call": [
        *[bad_listing(ACCESS_DENIED)] * 255,
        ("remove-file link", [create("link", FILE | ITSELF), remove(FILE_CLOSED),
                              close(ACCESS_DENIED)], refused(FILE_CLOSED)),
        ("open file", [], ended(NO_PLACE, FILE_CLOSED))],
    "files that are closed already after a failed call": [
        *[bad_listing(FILE_CLOSED)] * 129, *[bad_listing(NETWORK_NAME_DELETED)] * 129,
        FILE_WORKS],

    # The CLOSE of a call that has worked until then. If the file may still be open, the
    # client tries once more.
    **{f"calls that end with a CLOSE, {status:#x}": [
        ("list folder", [create("folder", DIRECTORY), query(status=NO_MORE_FILES), close(status),
                         *again], refused(status)),
        ("make-directory new",
         [create("new", DIRECTORY, access=TO_READ_AND_WRITE), close(status), *again],
         refused(status)),
        ("remove-file link", [create("link", FILE | ITSELF), remove(), close(status), *again],
         refused(status)),
        ("remove-directory junction", [create("junction", DIRECTORY | ITSELF), remove(),
                                       close(status), *again], refused(status)),
        ("rename link>new", [create("link", FILE | ITSELF), rename("new"), close(status),
                             *again], refused(status)),
        FILE_WORKS]
       for status, again in ((ACCESS_DENIED, [close()]), (FILE_CLOSED, []),
                             (NETWORK_NAME_DELETED, []))},

    # A CLOSE that the program asks for
    "files that the server does not close": [
        *[("open file", [create("file", FILE), read("text"), close(ACCESS_DENIED)],
           refused(ACCESS_DENIED))] * 256,
        ("open file", [], ended(NO_PLACE, ACCESS_DENIED))],
    "files that are closed already": [
        *[("open file", [create("file", FILE), read("text"), close(status)], refused(status))
          for status in (FILE_CLOSED, NETWORK_NAME_DELETED)] * 129,
        FILE_WORKS],
}


def main() -> None:
    sessions = [session for session in SESSIONS if "256" not in session.cipher]
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        runs = [pool.submit(play, session, name, calls) for session in sessions
                for name, calls in CASES.items()]
        runs += [pool.submit(refuse, NoFiles(session, kind, flags)) for session in sessions
                 for kind, flags in ((2, 0), (3, 0), (1, 0x8000))
                 if not (session.cipher and flags)]
        concurrent.futures.wait(runs)
        failures = [str(run.exception()) for run in runs if run.exception()]
        if failures:
            raise RuntimeError("\n".join(failures))
    print(f"PASS: {len(CASES)} cases of links, listings and files that do not close, and "
          f"shares without files, {len(runs)} runs")


if __name__ == "__main__":
    main()
