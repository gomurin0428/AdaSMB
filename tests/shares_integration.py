#!/usr/bin/env python3
"""SMB.Client with several shares on one connection, over sockets, on any system.

The server is the made-up one of links_integration.py. A case says for each call which requests
the client must send, in their order and with the right TreeIds, and what the server answers:
also what real servers do not do on demand. path_client makes the calls and prints how they
ended. samba_integration.py and windows_integration.py use the shares of real servers.
"""

from __future__ import annotations

import concurrent.futures
import copy
import os
import pathlib
import random
import re
import socket
import struct
import subprocess
import threading

from kerberos_integration import HOST, send
from kerberos_logon_conformance import SIGNED
from links_integration import (
    A_FILE, ACCESS_DENIED, ALL_DONE, BAD_NAME, CLIENT, DIRECTORY, DONE, FILE, FILE_CLOSED,
    ITSELF, NETWORK_NAME_DELETED, NO_MORE_FILES, NOT_CONNECTED, NOT_UTF_16, QUERY_DIRECTORY,
    SET_INFO, TO_READ_AND_WRITE, Script, Step, close, create, of, page, play, query, read,
    refused, remove, rename, run)
from transfer_integration import (
    CLOSE, CREDIT, CREATE, END_OF_FILE, LOGOFF, READ, SESSIONS, SUCCESS, TREE_CONNECT,
    TREE_DISCONNECT, WRITE, HangUp, Request, Session, ended)

QUERY_INFO = 16
BAD_NETWORK_NAME, SESSION_DELETED, SESSION_EXPIRED = 0xC00000CC, 0xC0000203, 0xC000035C
NAME_NOT_FOUND, NAME_COLLISION = 0xC0000034, 0xC0000035
BUSY = 0x80000011
# ShareType and ShareFlags (MS-SMB2 2.2.10)
DISK, PIPE, PRINTER = 1, 2, 3
ENCRYPT_DATA = 0x8000
MOST_SHARES = 64

# How calls end
OTHER_CONNECTION = "SMB.INVALID_STATE (SMB share is of another connection)"
TOO_MANY = "SMB.INVALID_STATE (too many SMB shares are connected)"
ONE_IS_THERE = "SMB.INVALID_STATE (there is a default SMB share already)"
UNUSABLE = "SMB.PROTOCOL_ERROR (SMB share has no files, or must be encrypted)"
NO_NAME = "SMB.PROTOCOL_ERROR (invalid SMB share name)"
REJECTED = "SMB.INVALID_STATE (session engine rejected tree connect)"
NO_TREE_DISCONNECT = "SMB.PROTOCOL_ERROR (cannot prepare tree disconnect request)"
CLOSED_FILE = "SMB.INVALID_STATE (SMB handle rejected by session engine: INVALID_HANDLE_STATUS)"
HUNG_UP = ended("SMB.TRANSPORT_ERROR (peer closed SMB connection)", 0, "disconnected")
TIMED_OUT = ended("SMB.TRANSPORT_ERROR (SMB socket operation timed out)", 0, "disconnected")
GONE = ended(NOT_CONNECTED, 0, "disconnected")


class Shares(Script):
    """All requests are steps here. How the server behaves at a step stands in its deed."""

    def __init__(self, session: Session, name: str, calls: list):
        super().__init__(session, name, calls)
        self.waiting: list[bytes] = []

    def serve(self, connection: socket.socket) -> None:
        # A new connection has a new session. Its first file gets the FileId of the old one's.
        self.keys, self.credits, self.next_id, self.nonces = [], 1, 0, 0
        self.files = 0
        super().serve(connection)

    def handle(self, request: Request) -> None:
        if not self.steps:
            raise RuntimeError(f"command {request.command} after the last one")
        step = self.steps.pop(0)
        self.files += request.command == CREATE
        file_id = (step.file or self.files).to_bytes(16, "little")
        step.check(request, file_id)
        deed = getattr(step, "deed", "answers")
        if deed == "hangs up":
            raise HangUp
        if deed == "is silent":
            return
        answer = self.packet(request, step.status, step.answer(self.session, file_id),
                             tree=step.new_tree)
        if deed == "forgets the session":
            # Without its keys it cannot sign or encrypt.
            flags = struct.unpack_from("<I", answer, 16)[0] & ~SIGNED
            send(self.connection, answer[:16] + struct.pack("<I", flags) + answer[20:48]
                 + bytes(16) + answer[64:])
            return
        self.waiting.append(answer)
        if deed == "waits":  # for more requests
            return
        self.damages = deed == "damages its answer"
        for answer in self.waiting:
            self.send(answer)
        self.waiting = []


def but(deed: str, step: Step) -> Step:
    step = copy.copy(step)
    step.deed = deed
    return step


# Requests

def at(tree: int, *steps: Step) -> list[Step]:
    """The steps for the share with this TreeId"""
    for step in steps:
        step.tree = step.new_tree = tree
    return list(steps)


def tree_connect(name: str, tree: int, status: int = SUCCESS, *, kind: int = DISK,
                 flags: int = 0) -> Step:
    path = f"\\\\{HOST}\\{name}".encode("utf-16-le")
    step = Step(TREE_CONNECT, 0, status,
                struct.pack("<HBBIII", 16, kind, 0, flags, 0, 0x1F01FF),
                {64: struct.pack("<HHHH", 9, 0, 72, len(path)), 72: path})
    step.tree, step.new_tree = 0, tree
    return step


def tree_disconnect(tree: int, status: int = SUCCESS) -> Step:
    return at(tree, Step(TREE_DISCONNECT, 0, status, struct.pack("<HH", 4, 0)))[0]


def log_off(status: int = SUCCESS) -> Step:
    return at(0, Step(LOGOFF, 0, status, struct.pack("<HH", 4, 0)))[0]


def open_file(name: str, status: int = SUCCESS) -> Step:
    return create(name, FILE, status, access=TO_READ_AND_WRITE)


def part(command: int, offset: int, length: int, status: int = SUCCESS) -> Step:
    """A READ or WRITE of a part of a file"""
    answer = (struct.pack("<HHIIHH", 17, 0, length, 0, 0, 0) if command == WRITE
              else struct.pack("<HBBIII", 17, 80, 0, length, 0, 0) + b"x" * length)
    return Step(command, 80, status, answer, {68: struct.pack("<IQ", length, offset)})


def query_size(size: int, status: int = SUCCESS) -> Step:
    """FileNetworkOpenInformation (MS-FSCC 2.4.29)"""
    return Step(QUERY_INFO, 88, status, struct.pack(
        "<HHI32xQQII", 9, 72, 56, size, size, A_FILE, 0), {66: b"\1\x22"})


def set_size(size: int, status: int = SUCCESS) -> Step:
    """FileEndOfFileInformation (MS-FSCC 2.4.14)"""
    return Step(SET_INFO, 80, status, struct.pack("<H", 2),
                {66: b"\1\x14", 96: struct.pack("<Q", size)})


# Calls

def connected(share: str, tree: int) -> tuple:
    """share is "a:name", or the name of the default share."""
    return f"connect-share {share}", [tree_connect(share.split(":")[-1], tree)], DONE


def used_again(share: str) -> tuple:
    return f"connect-share {share}", [], DONE


def disconnected(share: str, *steps: Step, ending: str = DONE) -> tuple:
    return f"disconnect-share {share}", list(steps), ending


def opened(file: str, tree: int) -> tuple:
    """file is "1:a:name"."""
    return f"open-file {file}", at(tree, open_file(file.split(":")[-1])), DONE


def works(share: str, tree: int) -> tuple:
    """A call with a path on a share, "a:", or on the default share, "" """
    return f"open {share}file", at(tree, create("file", FILE), read("text"), close()), ended("text")


def every_call(share: str, tree: int) -> list[tuple]:
    """Each call with a path"""
    listing = query(page(("x", A_FILE, 0))), query(status=NO_MORE_FILES)
    return [(f"{call} {share}{path}", at(tree, *steps), ending) for call, path, steps, ending in (
        ("open", "file", [create("file", FILE), read("text"), close()], ended("text")),
        ("list", "/", [create("", DIRECTORY), *listing, close()], ended("x")),
        ("list", "folder", [create("folder", DIRECTORY), query(status=NO_MORE_FILES), close()],
         ended("")),
        ("make-directory", "folder",
         [create("folder", DIRECTORY, access=TO_READ_AND_WRITE), close()], DONE),
        ("remove-file", "file", [create("file", FILE | ITSELF), remove(), close()], DONE),
        ("remove-directory", "folder", [create("folder", DIRECTORY | ITSELF), remove(), close()],
         DONE),
        ("rename", "file>new", [create("file", FILE | ITSELF), rename("new"), close()], DONE))]


def fails(calls: list[tuple], ending: str) -> list[tuple]:
    """The calls send nothing and end so."""
    return [(call, [], ending) for call, _, _ in calls]


def every_file_call(file: int) -> list[str]:
    return [f"{call} {file}:{value}" for call, value in (
        ("read-file", 4), ("fill-file", 4), ("file-size", ""), ("set-size", 7))]


def end(*trees: int) -> tuple:
    return "disconnect /", [*map(tree_disconnect, trees), log_off()], ALL_DONE


def ends_with(deed: str, what: str, session: Session) -> str:
    """How a call ends when the server hangs up, is silent or sends a damaged answer"""
    return {"hangs up": HUNG_UP, "is silent": TIMED_OUT}.get(deed, ended(
        "SMB.PROTOCOL_ERROR (SMB encrypted response: SIGNATURE_ERROR)" if session.cipher
        else f"SMB.PROTOCOL_ERROR (SMB {what} response was rejected)", 0, "disconnected"))


LOST = refused(NETWORK_NAME_DELETED)


def cases(session: Session) -> dict[str, list[tuple]]:
    encrypted = bool(session.cipher)
    return {
        "calls with a path on three shares": [
            connected("a:one", 11), connected("two", 12), connected("b:three", 13),
            *every_call("a:", 11), *every_call("", 12), *every_call("b:", 13),
            works("a:", 11), works("", 12), end(11, 12, 13)],
        "files on two shares": [
            connected("a:one", 11), opened("1:a:file", 11), connected("two", 12),
            opened("2:file", 12), opened("3:a:other", 11),
            ("read-file 1:4", at(11, of(1, read("one!"))), ended("one!")),
            ("read-file 2:4", at(12, of(2, read("two!"))), ended("two!")),
            ("fill-file 1:5", at(11, of(1, part(WRITE, 0, 5))), DONE),
            ("fill-file 2:6", at(12, of(2, part(WRITE, 0, 6))), DONE),
            ("file-size 3:", at(11, of(3, query_size(33))), ended(" 33")),
            ("file-size 2:", at(12, of(2, query_size(22))), ended(" 22")),
            ("set-size 1:7", at(11, of(1, set_size(7))), DONE),
            ("set-size 2:8", at(12, of(2, set_size(8))), DONE),
            works("a:", 11),
            ("close-file 2:", at(12, of(2, close())), DONE),
            ("close-file 1:", at(11, of(1, close())), DONE),
            works("", 12),
            ("close-file 3:", at(11, of(3, close())), DONE), end(11, 12)],

        # Uses
        "several uses of one share": [
            connected("a:one", 11), used_again("b:ONE"), used_again("c:One"),
            ("copy-share d:c", [], DONE),
            works("b:", 11), works("d:", 11),
            disconnected("b:"), *fails(every_call("b:", 11), ended(NOT_CONNECTED)),
            disconnected("b:"), works("a:", 11),
            disconnected("c:"), disconnected("d:"), ("list d:/", [], ended(NOT_CONNECTED)),
            works("a:", 11), disconnected("a:", tree_disconnect(11)),
            *fails(every_call("a:", 11), ended(NOT_CONNECTED)), disconnected("a:"),
            connected("b:one", 11), ("list a:/", [], ended(NOT_CONNECTED)), disconnected("a:"),
            works("b:", 11), end(11)],
        "shares that never were connected": [
            *fails([*every_call("a:", 0), *every_call("", 0)], ended(NOT_CONNECTED)),
            disconnected("a:"), disconnected("/"), end()],
        "the default share": [
            connected("one", 11), used_again("a:ONE"),
            ("connect-share two", [], ended(ONE_IS_THERE)),
            ("connect-share one", [], ended(ONE_IS_THERE)),
            works("", 11), disconnected("/"), ("list /", [], ended(NOT_CONNECTED)),
            works("a:", 11), used_again("one"), works("", 11), disconnected("a:"),
            works("", 11), disconnected("/", tree_disconnect(11)),
            ("list /", [], ended(NOT_CONNECTED)), disconnected("/"),
            connected("two", 12), works("", 12),
            disconnected("/", tree_disconnect(12, BUSY), ending=refused(BUSY)),
            connected("three", 13), works("", 13), end(13)],
        "names that are alike": [
            # These characters are as far from each other as A and a.
            connected("a:x[1]", 11), connected("b:x{1}", 12), connected("c:x@", 13),
            connected("d:x`", 14), connected("e:x", 15), connected("f:xy", 16),
            used_again("g:X[1]"), works("g:", 11), works("b:", 12), end(*range(11, 17))],
        "names that cannot be right": [
            connected("a:one", 11),
            *[(f"connect-share {name}", [], ended(NO_NAME))
              for name in (r"b:one\two", "b:one/two", "b:", "b:" + "x" * 256, r"one\two")],
            works("a:", 11), ("list b:/", [], ended(NOT_CONNECTED)),
            connected("b:" + "x" * 255, 12), connected("two", 13), end(11, 12, 13)],
        "as many shares as there is room for": [
            *[connected(f"s{tree}:share{tree}", tree) for tree in range(1, MOST_SHARES)],
            # These two take no place.
            ("connect-share b:two", [tree_connect("two", 0, BAD_NETWORK_NAME)],
             refused(BAD_NETWORK_NAME)),
            ("connect-share b:two", [tree_connect("two", 99, kind=PRINTER), tree_disconnect(99)],
             ended(UNUSABLE)),
            connected(f"s{MOST_SHARES}:share{MOST_SHARES}", MOST_SHARES),
            ("connect-share b:another", [], ended(TOO_MANY)),
            ("connect-share another", [], ended(TOO_MANY)),
            used_again("b:SHARE7"), used_again("SHARE64"), works("b:", 7), works("", 64),
            disconnected("s7:"), disconnected("b:", tree_disconnect(7)),
            connected("b:another", 65), works("b:", 65), works("s1:", 1), works("s64:", 64),
            # It has the place of the seventh.
            end(*range(1, 7), 65, *range(8, 65))],

        # Shares that the server does not connect, or that have no files
        "a share that the server refuses": [
            connected("a:one", 11),
            ("connect-share b:two", [tree_connect("two", 0, BAD_NETWORK_NAME)],
             refused(BAD_NETWORK_NAME)),
            ("connect-share two", [tree_connect("two", 0, ACCESS_DENIED)], refused(ACCESS_DENIED)),
            # Calls that send nothing leave the last status.
            ("list b:/", [], ended(NOT_CONNECTED, ACCESS_DENIED)),
            ("list /", [], ended(NOT_CONNECTED, ACCESS_DENIED)),
            disconnected("b:"), ("list b:/", [], ended(NOT_CONNECTED)), disconnected("/"),
            works("a:", 11), connected("two", 12), end(11, 12)],
        **{f"a share that cannot be used, {what}, disconnected with {status:#x}": [
            connected("a:one", 11), opened("1:a:file", 11),
            ("connect-share b:two", [tree_connect("two", 12, kind=kind, flags=flags),
                                     tree_disconnect(12, status)], ended(UNUSABLE)),
            ("list b:/", [], ended(NOT_CONNECTED)), disconnected("b:"), works("a:", 11),
            ("connect-share two", [tree_connect("two", 12, kind=kind, flags=flags),
                                   tree_disconnect(12, status)], ended(UNUSABLE)),
            ("list /", [], ended(NOT_CONNECTED)),
            ("read-file 1:4", at(11, of(1, read("one!"))), ended("one!")),
            connected("two", 12), disconnected("a:", *at(11, of(1, close())), tree_disconnect(11)),
            works("", 12), end(12)]
           for what, kind, flags in (
               ("a printer", PRINTER, 0), ("named pipes", PIPE, 0),
               *([] if encrypted else [("to be encrypted", DISK, ENCRYPT_DATA)]))
           for status in (SUCCESS, ACCESS_DENIED, NETWORK_NAME_DELETED)},
        **({"a share that must be encrypted": [
            ("connect-share a:one", [tree_connect("one", 11, flags=ENCRYPT_DATA)], DONE),
            works("a:", 11), end(11)]} if encrypted else {}),

        # Shares that the server ends
        "a share that the server ends": [
            connected("a:one", 11), connected("two", 12), used_again("b:one"),
            opened("1:a:file", 11),
            ("open a:file", at(11, create("file", FILE, NETWORK_NAME_DELETED)), LOST),
            works("", 12),
            # The client cannot know whether it has come back, and asks.
            ("open b:file", at(11, create("file", FILE, NETWORK_NAME_DELETED)), LOST),
            used_again("e:two"), disconnected("e:"),
            connected("c:one", 13), works("c:", 13), used_again("d:one"),
            ("read-file 1:4", at(11, of(1, part(READ, 0, 4, NETWORK_NAME_DELETED))), LOST),
            disconnected("a:"),
            disconnected("b:", *at(11, of(1, close(NETWORK_NAME_DELETED))),
                         tree_disconnect(11, NETWORK_NAME_DELETED)),
            ("read-file 1:4", [], ended(
                "SMB.INVALID_STATE (SMB READ start: INVALID_HANDLE_STATUS)")),
            works("d:", 13), works("", 12),
            # It has the first one's place, and has not ended.
            connected("f:four", 14), used_again("g:four"), works("g:", 14), end(14, 12, 13)],
        "a default share that the server ends": [
            connected("one", 11), connected("a:two", 12), opened("1:file", 11),
            ("open file", at(11, create("file", FILE, NETWORK_NAME_DELETED)), LOST),
            *[(f"connect-share {name}", [], ended(ONE_IS_THERE, NETWORK_NAME_DELETED))
              for name in ("one", "two", "three")],
            ("list /", at(11, create("", DIRECTORY, NETWORK_NAME_DELETED)), LOST), works("a:", 12),
            disconnected("/", *at(11, of(1, close(NETWORK_NAME_DELETED))),
                         tree_disconnect(11, NETWORK_NAME_DELETED)),
            connected("one", 13), works("", 13), end(13, 12)],
        **{f"a share that ends at the call {number}, {call}": [
            connected("a:one", 11), connected("two", 12), opened("1:a:file", 11),
            (call, at(11, *steps), LOST), works("", 12), connected("b:one", 13), works("b:", 13),
            disconnected("a:", *at(11, *[of(file, close()) for file in still_open]),
                         tree_disconnect(11)), end(12, 13)]
           for number, (call, still_open, *steps) in enumerate((
               ("read-file 1:4", [1], of(1, part(READ, 0, 4, NETWORK_NAME_DELETED))),
               ("fill-file 1:4", [1], of(1, part(WRITE, 0, 4, NETWORK_NAME_DELETED))),
               ("file-size 1:", [1], of(1, query_size(0, NETWORK_NAME_DELETED))),
               ("set-size 1:7", [1], of(1, set_size(7, NETWORK_NAME_DELETED))),
               ("close-file 1:", [], of(1, close(NETWORK_NAME_DELETED))),
               ("open a:x", [1], create("x", FILE, NETWORK_NAME_DELETED)),
               # path_client leaves the file open.
               ("open a:x", [1, 2], create("x", FILE), part(READ, 0, 64, NETWORK_NAME_DELETED)),
               ("open a:x", [1], create("x", FILE), read("text"), close(NETWORK_NAME_DELETED)),
               ("list a:/", [1], create("", DIRECTORY, NETWORK_NAME_DELETED)),
               ("list a:/", [1], create("", DIRECTORY), query(status=NETWORK_NAME_DELETED),
                close(NETWORK_NAME_DELETED)),
               ("make-directory a:x", [1],
                create("x", DIRECTORY, NETWORK_NAME_DELETED, access=TO_READ_AND_WRITE)),
               ("make-directory a:x", [1], create("x", DIRECTORY, access=TO_READ_AND_WRITE),
                close(NETWORK_NAME_DELETED)),
               ("remove-file a:x", [1], create("x", FILE | ITSELF, NETWORK_NAME_DELETED)),
               ("remove-file a:x", [1], create("x", FILE | ITSELF), remove(NETWORK_NAME_DELETED),
                close(NETWORK_NAME_DELETED)),
               ("remove-directory a:x", [1], create("x", DIRECTORY | ITSELF), remove(),
                close(NETWORK_NAME_DELETED)),
               ("rename a:x>y", [1], create("x", FILE | ITSELF), rename("y"),
                close(NETWORK_NAME_DELETED))), 1)},
        # In all the client has sent three READs before the first answer.
        **{f"a share that ends with {call}s in flight": [
            connected("a:one", 11), connected("two", 12), opened("1:a:file", 11),
            (f"{call}-file 1:{3 * size}", at(11, *[
                but("waits" if number < 2 else "answers",
                    of(1, part(command, number * size, size, NETWORK_NAME_DELETED)))
                for number in range(3)]), LOST),
            works("", 12), connected("b:one", 13), works("b:", 13),
            disconnected("a:", *at(11, of(1, close(NETWORK_NAME_DELETED))),
                         tree_disconnect(11, NETWORK_NAME_DELETED)), end(12, 13)]
           for call, command, size in (("read", READ, CREDIT), ("fill", WRITE, 2 * CREDIT))},
        # two gets the TreeId of one, which the server must have ended, and the files are gone.
        "a TreeId that comes again": [
            connected("a:one", 11), used_again("b:one"), connected("c:three", 13),
            opened("1:a:file", 11), opened("2:c:file", 13), opened("3:b:file", 11),
            connected("two", 11), opened("4:file", 11), works("", 11),
            *fails(every_call("a:", 11), LOST), *fails(every_call("b:", 11), LOST),
            *[(call, [], LOST) for call in every_file_call(1)],
            ("close-file 1:", [], LOST),
            *[(call, [], ended(f"SMB.INVALID_STATE ({reason})", NETWORK_NAME_DELETED))
              for call, reason in zip([*every_file_call(1), "close-file 1:"], (
                  "SMB READ start: INVALID_HANDLE_STATUS",
                  "SMB WRITE start: INVALID_HANDLE_STATUS",
                  "SMB QUERY_INFO preparation: INVALID_STATE_STATUS",
                  "SMB SET_INFO preparation: INVALID_STATE_STATUS",
                  "SMB handle rejected by session engine: INVALID_HANDLE_STATUS"))],
            works("", 11), works("c:", 13),
            ("read-file 2:4", at(13, of(2, read("two!"))), ended("two!")),
            ("read-file 4:4", at(11, of(4, read("four"))), ended("four")),
            connected("d:one", 14), works("d:", 14), used_again("e:one"),
            disconnected("a:"), ("close-file 3:", [], LOST), disconnected("b:"),
            ("close-file 3:", [], ended(CLOSED_FILE)),
            disconnected("/", *at(11, of(4, close())), tree_disconnect(11)),
            works("d:", 14), disconnected("c:", *at(13, of(2, close())), tree_disconnect(13)),
            works("e:", 14), end(14)],
        "a default share whose TreeId comes again": [
            connected("one", 11), opened("1:file", 11), connected("a:two", 11),
            *fails(every_call("", 11), LOST), ("connect-share one", [], ended(
                ONE_IS_THERE, NETWORK_NAME_DELETED)),
            works("a:", 11), disconnected("/"), connected("one", 12), works("", 12), end(12, 11)],
        "a share that gets the TreeId of one that has no files": [
            connected("a:one", 11), opened("1:a:file", 11),
            ("connect-share b:two", [tree_connect("two", 11, kind=PIPE), tree_disconnect(11)],
             ended(UNUSABLE)),
            *fails(every_call("a:", 11), LOST), ("read-file 1:4", [], LOST),
            connected("c:one", 12), works("c:", 12), disconnected("a:"), used_again("a:one"),
            works("a:", 12), end(12)],
        "a place that stays taken": [
            *[connected(f"s{tree}:share{tree}", tree) for tree in range(1, MOST_SHARES)],
            connected("s64:share64", 1), ("connect-share b:another", [], ended(TOO_MANY)),
            ("list s1:/", [], LOST), disconnected("s1:"), connected("b:another", 65),
            works("s64:", 1), works("b:", 65), end(65, *range(2, MOST_SHARES), 1)],

        # The end of a share
        "files that are still open": [
            connected("a:one", 11), opened("1:a:file", 11), connected("two", 12),
            opened("2:file", 12), opened("3:a:other", 11), used_again("b:one"), disconnected("a:"),
            ("read-file 1:4", at(11, of(1, read("one!"))), ended("one!")),
            disconnected("b:", *at(11, of(1, close()), of(3, close())), tree_disconnect(11)),
            ("close-file 1:", [], ended(CLOSED_FILE)), ("close-file 3:", [], ended(CLOSED_FILE)),
            ("read-file 2:4", at(12, of(2, read("two!"))), ended("two!")),
            ("disconnect /", [*at(12, of(2, close())), tree_disconnect(12), log_off()], ALL_DONE)],
        "a file that was not closed after a failed call": [
            connected("a:one", 11),
            *[("list a:x", at(11, create("x", DIRECTORY), BAD_NAME, close(status)), NOT_UTF_16)
              for status in (ACCESS_DENIED, FILE_CLOSED, NETWORK_NAME_DELETED, ACCESS_DENIED)],
            works("a:", 11),
            disconnected("a:", *at(11, of(1, close()), of(4, close())), tree_disconnect(11)),
            end()],
        **{f"answers at the end of a share, {first:#x}, {second:#x}, {third:#x}": [
            connected("a:one", 11), opened("1:a:file", 11), opened("2:a:file", 11),
            connected("two", 12),
            disconnected("a:", *at(11, of(1, close(first)), of(2, close(second))),
                         tree_disconnect(11, third), ending=refused(error) if error else DONE),
            disconnected("a:"), ("list a:/", [], ended(NOT_CONNECTED)),
            ("close-file 1:", [], ended(CLOSED_FILE)), ("close-file 2:", [], ended(CLOSED_FILE)),
            works("", 12), connected("a:one", 11), works("a:", 11),
            # The same for all shares at once
            opened("3:a:file", 11),
            ("disconnect /", [*at(11, of(5, close(first))), tree_disconnect(11, second),
                              tree_disconnect(12, third), log_off(fourth)],
             ended(refused(all_errors).split(",")[0], all_errors, "disconnected") if all_errors
             else ALL_DONE)]
           for first, second, third, fourth, error, all_errors in (
               (SUCCESS, NETWORK_NAME_DELETED, SUCCESS, SUCCESS, 0, 0),
               (FILE_CLOSED, SUCCESS, NETWORK_NAME_DELETED, SESSION_EXPIRED, 0, 0),
               (SESSION_EXPIRED, SESSION_EXPIRED, SESSION_EXPIRED, SUCCESS, 0, 0),
               (ACCESS_DENIED, SUCCESS, SUCCESS, SUCCESS, ACCESS_DENIED, ACCESS_DENIED),
               (FILE_CLOSED, ACCESS_DENIED, SUCCESS, SUCCESS, ACCESS_DENIED, ACCESS_DENIED),
               (ACCESS_DENIED, BUSY, NETWORK_NAME_DELETED, SUCCESS, ACCESS_DENIED, ACCESS_DENIED),
               (BUSY, ACCESS_DENIED, ACCESS_DENIED, ACCESS_DENIED, BUSY, BUSY),
               (SUCCESS, SUCCESS, BUSY, ACCESS_DENIED, BUSY, BUSY),
               # This is no answer to a TREE_DISCONNECT or a LOGOFF.
               (FILE_CLOSED, FILE_CLOSED, FILE_CLOSED, SUCCESS, FILE_CLOSED, FILE_CLOSED),
               (SUCCESS, SUCCESS, SUCCESS, NETWORK_NAME_DELETED, 0, NETWORK_NAME_DELETED))},

        # The end of the connection
        **{f"a connection that ends {where}, the server {deed}": [
            connected("a:one", 11), opened("1:a:file", 11), opened("2:a:file", 11),
            connected("two", 12), opened("3:file", 12), used_again("b:one"), disconnected("b:"),
            (call, [*before, but(deed, last)], ending or ends_with(deed, what, session)),
            ("list a:/", [], GONE), ("list /", [], GONE),
            ("read-file 3:4", [], ended(
                "SMB.INVALID_STATE (SMB READ start: INVALID_HANDLE_STATUS)", 0, "disconnected")),
            ("connect-share c:one", [], ended(REJECTED, 0, "disconnected")),
            ("disconnect-share a:", [], ALL_DONE), ("disconnect-share /", [], ALL_DONE),
            ("disconnect-share b:", [], ALL_DONE), ("disconnect /", [], ALL_DONE)]
           for where, what, ending, call, before, last in (
               ("with the first CLOSE", "CLOSE", "", "disconnect-share a:", [],
                *at(11, of(1, close()))),
               ("with the second CLOSE", "CLOSE", "", "disconnect-share a:",
                at(11, of(1, close(ACCESS_DENIED))), *at(11, of(2, close()))),
               ("with a TREE_DISCONNECT", "connection", "", "disconnect-share a:",
                at(11, of(1, close()), of(2, close(ACCESS_DENIED))), tree_disconnect(11)),
               ("with a TREE_CONNECT", "connection", "", "connect-share c:three", [],
                tree_connect("three", 13)),
               ("while all is disconnected", "CLOSE", "", "disconnect /",
                [*at(11, of(1, close()), of(2, close(ACCESS_DENIED))), tree_disconnect(11, BUSY)],
                *at(12, of(3, close()))),
               ("with the LOGOFF", "connection", "", "disconnect /",
                [*at(11, of(1, close()), of(2, close())), tree_disconnect(11),
                 *at(12, of(3, close())), tree_disconnect(12)], log_off()),
               # It was to end now, and the first error says more.
               ("with the LOGOFF, after an error", "",
                ended(refused(ACCESS_DENIED).split(",")[0], ACCESS_DENIED, "disconnected"),
                "disconnect /",
                [*at(11, of(1, close()), of(2, close(ACCESS_DENIED))), tree_disconnect(11, BUSY),
                 *at(12, of(3, close())), tree_disconnect(12)], log_off()))
           for deed in ("hangs up", "is silent", "damages its answer")},
        "a session that has expired": [
            connected("a:one", 11), opened("1:a:file", 11), connected("two", 12),
            ("list a:/", at(11, create("", DIRECTORY, SESSION_EXPIRED)), refused(SESSION_EXPIRED)),
            ("read-file 1:4", at(11, of(1, part(READ, 0, 4, SESSION_EXPIRED))),
             refused(SESSION_EXPIRED)),
            ("connect-share b:three", [tree_connect("three", 0, SESSION_EXPIRED)],
             refused(SESSION_EXPIRED)),
            used_again("b:one"), disconnected("b:"),
            disconnected("/", tree_disconnect(12, SESSION_EXPIRED)),
            ("disconnect /", [*at(11, of(1, close())), tree_disconnect(11, SESSION_EXPIRED),
                              log_off()], ALL_DONE)],
        "a session that has expired with READs in flight": [
            connected("a:one", 11), opened("1:a:file", 11),
            (f"read-file 1:{2 * CREDIT}", at(11, *[
                but(deed, of(1, part(READ, number * CREDIT, CREDIT, SESSION_EXPIRED)))
                for number, deed in enumerate(("waits", "answers"))]), refused(SESSION_EXPIRED)),
            used_again("b:one"), works("b:", 11),
            ("disconnect /", [*at(11, of(1, close())), tree_disconnect(11), log_off()], ALL_DONE)],
        **{f"a session that the server has forgotten, with {call}s in flight": [
            connected("a:one", 11), opened("1:a:file", 11), connected("two", 12),
            (f"{call}-file 1:{2 * size}", at(11, *[
                but(deed, of(1, part(command, number * size, size, SESSION_DELETED)))
                for number, deed in enumerate(("is silent", "forgets the session"))]), ended(
                "SMB.PROTOCOL_ERROR (SMB encrypted response: INVALID_PROTOCOL)" if encrypted
                else f"SMB.PROTOCOL_ERROR (SMB {command_name} response: SIGNATURE_ERROR)", 0,
                "disconnected")),
            ("list /", [], GONE), ("disconnect /", [], ALL_DONE)]
           for call, command_name, command, size in (
               ("read", "READ", READ, CREDIT), ("fill", "WRITE", WRITE, 2 * CREDIT))},
        **{f"an aborted call, {call}": [
            connected("a:one", 11), opened("1:a:file", 11), connected("two", 12),
            (f"abort {call}", [but("is silent", step)], ALL_DONE),
            *fails([works("a:", 11), works("", 12)], GONE),
            ("connect-share c:four", [], ended(REJECTED, 0, "disconnected")),
            ("disconnect-share a:", [], ALL_DONE), ("disconnect /", [], ALL_DONE)]
           for call, step in (
               ("connect-share b:three", tree_connect("three", 13)),
               ("disconnect-share a:", *at(11, of(1, close()))),
               ("list a:/", *at(11, create("", DIRECTORY))))},
        "a request that an aborted call has left": [
            connected("a:one", 11), opened("1:a:file", 11), connected("two", 12),
            connected("b:three", 13), ("leave-request /", [], DONE),
            *fails([works("a:", 11), works("", 12)], ended(
                "SMB.INVALID_STATE (SMB share cannot be used: INVALID_STATE_STATUS)")),
            ("close-file 1:", [], ended(CLOSED_FILE)),
            ("connect-share c:four", [], ended(REJECTED)), used_again("c:one"), disconnected("c:"),
            disconnected("a:", ending=ended(NO_TREE_DISCONNECT)), disconnected("a:"),
            ("list a:/", [], ended(NOT_CONNECTED)),
            ("disconnect /", [], ended(NO_TREE_DISCONNECT, 0, "disconnected")),
            ("disconnect /", [], ALL_DONE)],
        "a request that is there when a file is read": [
            connected("a:one", 11), opened("1:a:file", 11), ("leave-request /", [], DONE),
            ("read-file 1:4", [], ended(
                "SMB.INVALID_STATE (SMB READ start: INVALID_STATE_STATUS)", 0, "disconnected")),
            ("list a:/", [], GONE), ("disconnect-share a:", [], ALL_DONE)],

        # Several connections
        "shares and files of an old connection": [
            connected("a:one", 11), connected("two", 12), opened("1:a:file", 11),
            ("disconnect /", [*at(11, of(1, close())), tree_disconnect(11), tree_disconnect(12),
                              log_off()], ALL_DONE),
            *fails([works("a:", 11), works("", 12)], GONE),
            ("disconnect-share a:", [], ALL_DONE), ("disconnect-share /", [], ALL_DONE),
            ("disconnect /", [], ALL_DONE), ("connect /", [], DONE),
            # Everything has the numbers of before.
            connected("b:one", 11), opened("2:b:file", 11), connected("two", 12),
            *fails(every_call("a:", 11), ended(NOT_CONNECTED)),
            ("read-file 1:4", [], ended(
                "SMB.INVALID_STATE (SMB READ start: INVALID_HANDLE_STATUS)")),
            ("close-file 1:", [], ended(CLOSED_FILE)), disconnected("a:"),
            works("b:", 11), works("", 12),
            ("read-file 2:4", at(11, of(1, read("new!"))), ended("new!")),
            ("disconnect /", [*at(11, of(1, close())), tree_disconnect(11), tree_disconnect(12),
                              log_off()], ALL_DONE)],
        "the default share of an old connection": [
            connected("one", 11), end(11), ("connect /", [], DONE),
            ("list /", [], ended(NOT_CONNECTED)), connected("two", 12), works("", 12), end(12)],
        "a share of another connection": [
            connected("a:one", 11), ("use-connection 2", [], ALL_DONE),
            *fails(every_call("a:", 11), GONE),
            ("disconnect-share a:", [], ended(OTHER_CONNECTION, 0, "disconnected")),
            ("disconnect-share never-connected:", [], ALL_DONE),
            ("use-connection 1", [], DONE), works("a:", 11), end(11)],
        "a share of another connection that has one with its number": [
            connected("a:one", 11), end(11), ("use-connection 2", [], ALL_DONE),
            ("connect /", [], DONE), connected("b:two", 12),
            *fails(every_call("a:", 11), ended(NOT_CONNECTED)),
            ("disconnect-share a:", [], ended(OTHER_CONNECTION)), works("b:", 12), end(12)],
        **{f"a connection that is finalized, {status:#x}": [
            connected("a:one", 11), opened("1:a:file", 11), connected("two", 12),
            ("leave a:", [], DONE),
            # a is disconnected again only then.
            ("", [*at(11, of(1, close(status))), tree_disconnect(11, status), tree_disconnect(12),
                  log_off()], ALL_DONE)] for status in (SUCCESS, ACCESS_DENIED)},
    }


# Calls that are aborted

class Willing(Shares):
    """It answers every request well, until a file "end-two" is opened: then the share two is gone.
    A path must begin with the name of its share. No share or file may be left at the end, and
    none when the share "last" is connected."""

    def __init__(self, session: Session, name: str):
        super().__init__(session, name, [])

    def serve(self, connection: socket.socket) -> None:
        self.shares: dict[int, str] = {}  # their names
        self.trees: dict[int, int] = {}  # those of the files
        self.listed: set[int] = set()
        self.gone: set[int] = set()
        try:
            super().serve(connection)
        except OSError:  # The client has not read the last answer.
            pass

    def next(self) -> Request:
        request = super().next()
        if request is None:  # perhaps in the middle of the logon
            raise HangUp
        return request

    def handle(self, request: Request) -> None:
        self.steps = [self.step(request)]
        super().handle(request)

    def step(self, request: Request) -> Step:
        packet, command = request.packet, request.command
        tree = struct.unpack_from("<I", packet, 36)[0]
        if command == TREE_CONNECT:
            name = packet[72:].decode("utf-16-le").split("\\")[-1]
            if name == "last" and self.shares:
                raise RuntimeError(f"{self.shares} are still connected")
            self.last_tree = getattr(self, "last_tree", 10) + 1
            self.shares[self.last_tree] = name
            return tree_connect(name, self.last_tree)
        if command == LOGOFF:
            if self.shares:
                raise RuntimeError(f"{self.shares} are still connected")
            return log_off()
        if command == TREE_DISCONNECT:
            if tree in self.trees.values():
                raise RuntimeError(f"files are still open on {self.shares[tree]}")
            del self.shares[tree]
            return tree_disconnect(tree, NETWORK_NAME_DELETED if tree in self.gone else SUCCESS)
        if command == CREATE:
            access = struct.unpack_from("<I", packet, 88)[0]
            options, _, length = struct.unpack_from("<IHH", packet, 104)
            path = packet[120:120 + length].decode("utf-16-le")
            share, name = path.split("\\")
            if share != self.shares[tree]:
                raise RuntimeError(f"{path} on {self.shares[tree]}")
            if tree in self.gone:
                return at(tree, create(path, options, NETWORK_NAME_DELETED, access=access))[0]
            if name.startswith("end-"):
                self.gone.update(tree for tree in self.shares if self.shares[tree] == name[4:])
            self.trees[self.files + 1] = tree
            return at(tree, create(path, options, access=access))[0]
        step = {
            CLOSE: close(), READ: read("text"), WRITE: part(WRITE, 0, 4),
            QUERY_DIRECTORY: query(page(("x", A_FILE, 0), ("y", A_FILE, 0))),
            QUERY_INFO: query_size(4),
            SET_INFO: Step(SET_INFO, 80, SUCCESS, struct.pack("<H", 2))}[command]
        file = int.from_bytes(packet[step.where:step.where + 16], "little")
        if command == QUERY_DIRECTORY and file in self.listed:
            step = query(status=NO_MORE_FILES)
        self.listed.add(file)
        on = self.trees.pop(file) if command == CLOSE else self.trees[file]
        if on in self.gone:
            step.status = NETWORK_NAME_DELETED
        return at(on, of(file, step))[0]


TWO_SHARES = ["connect-share one", "connect-share a:two", r"open-file 1:one\file",
              r"open-file 2:a:two\file"]
# The client does not know yet that the share two is gone.
ONE_IS_GONE = [*TWO_SHARES, r"open one\end-two"]
# Each call to abort, and the calls before it
TO_ABORT = [
    *[(call, TWO_SHARES) for call in (
        "connect-share b:three", "connect-share b:two", "disconnect-share a:",
        "disconnect-share /", "disconnect /", r"open a:two\x", r"list a:two\x",
        r"make-directory a:two\x", r"remove-file a:two\x", r"remove-directory a:two\x",
        r"rename a:two\x>two\y", r"open-file 3:a:two\x", "read-file 1:4", "fill-file 1:4",
        "file-size 1:", "set-size 1:7", "close-file 1:")],
    *[(call, ONE_IS_GONE) for call in (
        "disconnect-share a:", "disconnect /", r"open a:two\x", "file-size 2:", "close-file 2:")],
    ("connect-share b:two", [*ONE_IS_GONE, r"open a:two\x"]),
    ("connect-share one", ["connect-share a:two", r"open-file 1:a:two\file",
                           r"open-file 2:a:two\file"]),
    ("connect /", [*TWO_SHARES, "disconnect /"])]


def abort_everywhere(session: Session, call: str, before: list[str]) -> int:
    """Aborts the call at each place where that is possible, and returns their number. Then all is
    as before the call or as after it, or else only Disconnect works. After Disconnect the same
    connection can be used again."""
    look = ["connect-share c:three", r"open c:three\file", r"open one\file", r"open a:two\file",
            "file-size 1:", "file-size 2:"]
    # If the program ends every use that it knows of, no share is left.
    look += ["disconnect-share a:", "disconnect-share b:", "disconnect-share c:",
             "disconnect-share /", "connect-share last"]
    again = ["disconnect /", "connect /", "connect-share one", "connect-share a:two",
             r"open one\file", r"open a:two\file", "disconnect /"]

    def play_with(*aborted: str) -> list[str]:
        server = Willing(session, " ".join(aborted) or f"without {call}")
        found = run(server, [*before, *aborted, *look, *again])[len(before):]
        end = found[-len(again):]
        if (not end[0].endswith(", disconnected")
                or end[1:] != [DONE, DONE, DONE, ended("text"), ended("text"), ALL_DONE]):
            raise RuntimeError(f"{server}: {found}")
        return found[:-len(again)]

    results = []
    while not results or results[-1][0].startswith("aborted"):
        results.append(play_with(f"abort-at {len(results) + 1} {call}"))
    *aborted, (_, *after) = results
    if not aborted:
        raise RuntimeError(f"{session.name}: {call} cannot be aborted")
    allowed = play_with(), after
    for place, (_, *found) in enumerate(aborted, 1):
        others = [line for name, line in zip(look, found)
                  if not name.startswith("disconnect-share")]
        if found not in allowed and not all(
                line.startswith("SMB.INVALID_STATE") for line in others):
            raise RuntimeError(f"{session.name}: {call}, aborted at {place}: {found}")
    return len(aborted)


# Real servers

def two_shares(one: str, two: str) -> list[tuple[str, str]]:
    """Calls for two shares of a real server, and how they end. Both have the files same.txt and
    other.txt, with the text "one" in one and "two" in the other. At "pause /" the server must
    end the share one, but only for those who have it then."""
    no_file = ended("SMB.INVALID_STATE (SMB READ start: INVALID_HANDLE_STATUS)")

    def whole(text: str) -> str:
        """After READs up to the end of the file"""
        return ended(text, END_OF_FILE)

    return [
        (f"connect-share a:{one}", DONE), (f"connect-share b:{two}", DONE),
        ("open a:same.txt", ended("one")), ("open b:same.txt", ended("two")),
        ("open-file 1:a:same.txt", DONE), ("open-file 2:b:same.txt", DONE),
        ("fill-file 1:3000000", DONE), ("fill-file 2:5", DONE),
        ("read-file 2:9", whole("xxxxx")), ("read-file 1:4000000", whole(" 3000000 bytes")),
        ("set-size 1:4", DONE), ("file-size 2:", ended(" 5")), ("file-size 1:", ended(" 4")),
        ("close-file 1:", DONE), ("close-file 2:", DONE),
        ("rename a:same.txt>new.txt", DONE), ("make-directory b:folder", DONE),
        ("list a:/", ended("new.txt other.txt")), ("list b:/", ended("folder/ other.txt same.txt")),
        ("remove-directory b:folder", DONE), ("remove-file b:same.txt", DONE),
        ("list b:/", ended("other.txt")), ("open a:new.txt", ended("xxxx")),

        # Several uses of one, also as the default share
        (f"connect-share {one.upper()}", DONE), (f"connect-share c:{one}", DONE),
        ("copy-share d:c", DONE), ("open-file 1:new.txt", DONE), ("open-file 2:a:other.txt", DONE),
        ("disconnect-share a:", DONE), ("list a:/", ended(NOT_CONNECTED)),
        ("disconnect-share a:", DONE), ("read-file 2:9", whole("one")),
        ("disconnect-share d:", DONE), ("list c:/", ended(NOT_CONNECTED)),
        ("disconnect-share c:", DONE), ("list /", ended("new.txt other.txt")),
        ("disconnect-share /", DONE), ("list /", ended(NOT_CONNECTED)),
        ("read-file 1:9", no_file), ("close-file 2:", ended(CLOSED_FILE)),
        ("open b:other.txt", ended("two")),

        # Shares that cannot be had
        (f"connect-share c:{one}-away", refused(BAD_NETWORK_NAME)),
        ("connect-share c:IPC$", ended(UNUSABLE)), ("open b:other.txt", ended("two")),

        # A new connection
        (f"connect-share a:{one}", DONE), ("open-file 1:a:other.txt", DONE),
        ("disconnect /", ALL_DONE), ("connect /", DONE), (f"connect-share c:{one}", DONE),
        ("open-file 2:c:new.txt", DONE), ("list a:/", ended(NOT_CONNECTED)),
        ("read-file 1:9", no_file), ("close-file 1:", ended(CLOSED_FILE)),
        ("disconnect-share a:", DONE),
        ("disconnect-share b:", DONE), ("read-file 2:9", whole("xxxx")),
        ("use-connection 2", ALL_DONE), ("connect /", DONE), ("list c:/", ended(NOT_CONNECTED)),
        ("disconnect-share c:", ended(OTHER_CONNECTION)), (f"connect-share b:{two}", DONE),
        ("open b:other.txt", ended("two")), ("use-connection 1", whole("done")),

        # The server ends the share one.
        (f"connect-share a:{one}", DONE), (f"connect-share b:{two}", DONE),
        ("open-file 3:b:other.txt", DONE), ("pause /", DONE),
        ("open c:other.txt", LOST), ("open b:other.txt", ended("two")), ("open a:other.txt", LOST),
        ("read-file 2:9", LOST), (f"connect-share d:{one}", DONE),
        ("open d:other.txt", ended("one")), ("disconnect-share a:", DONE),
        ("disconnect-share c:", DONE), ("read-file 2:9", no_file),
        ("open d:other.txt", ended("one")), ("read-file 3:9", whole("two")),
        ("leave d:", whole("done")), ("", ALL_DONE)]


def most_shares(names: list[str]) -> list[tuple[str, str]]:
    """Calls for one share more than a connection can have. Each has the file other.txt with the
    text "one"."""
    *names, another = names
    return [
        *[(f"connect-share {name}:{name}", DONE) for name in names],
        *[(f"open-file {name}:{name}:other.txt", DONE) for name in names],
        (f"connect-share a:{another}", ended(TOO_MANY)),
        *[(f"read-file {name}:9", ended("one", END_OF_FILE)) for name in names],
        (f"disconnect-share {names[6]}:", DONE), (f"connect-share a:{another}", DONE),
        ("open a:other.txt", ended("one")), (f"open {names[-1]}:other.txt", ended("one")),
        ("disconnect /", ALL_DONE)]


class Place:
    """A connected share"""

    def __init__(self, share: str):
        self.share = share
        self.uses = 0
        self.is_gone = False  # The server has ended it,
        self.is_known = False  # and the client knows that.


class Use:
    """A use of a share, without one when it has ended"""

    def __init__(self, place: Place | None = None):
        self.place = place


class OpenFile:
    def __init__(self, place: Place, name: str):
        self.place, self.name = place, name
        self.is_open = True


class Model:
    """What src/smb-client.ads and docs/shares-design.md say of a connection with several shares.
    Each method from connect_share to connect makes up a call and says how it has to end, or returns
    None if there is no such call now."""

    # The shares of the server with their folders, and what happens with other names
    FOLDERS = {"adasmb_one": "one", "adasmb_two": "two", "adasmb_1": "one", "adasmb_10": "one"}
    REFUSED = {"adasmb_away": refused(BAD_NETWORK_NAME), "IPC$": ended(UNUSABLE)}
    SHARES = "", "a:", "b:", "c:", "d:", "e:"  # "" is the default share.
    NAMES = "u.txt", "v.txt", "w.txt"
    SIZES = 1, 7, 40, 64, 65, 3_000, 70_000, 1_100_000

    def __init__(self, seed: int):
        self.random = random.Random(seed)
        self.disk: dict[str, dict[str, int]] = {"one": {}, "two": {}}
        self.places: list[Place] = []
        self.uses: dict[str, Use] = {}
        self.files: dict[str, OpenFile] = {}
        self.connection = "connected"
        self.pauses = 2

    def place(self, share: str) -> Place | None:
        return self.uses[share].place if share in self.uses else None

    def most_often(self, these: list[str], others) -> str:
        return self.random.choice(these if these and self.random.random() < 0.9 else list(others))

    def some_share(self) -> str:
        return self.most_often([share for share in self.SHARES if self.place(share)], self.SHARES)

    def files_in(self, place: Place) -> dict[str, int]:
        """The sizes of the files in the folder of a share"""
        return self.disk[self.FOLDERS[place.share]]

    def unsent(self, outcome: str = r"SMB\.INVALID_STATE \(.*\)") -> re.Pattern[str]:
        """The end of a call that sends nothing. What the last NTSTATUS is then does not matter."""
        return re.compile(rf"{outcome}, status \d+, {self.connection}")

    def missing(self, place: Place | None) -> str | re.Pattern[str] | None:
        """How each call for a share ends that is not there"""
        if place is None:
            return self.unsent()
        place.is_known = place.is_gone
        return LOST if place.is_gone else None

    def close_all(self, place: Place) -> None:
        for file in self.files.values():
            file.is_open = file.is_open and file.place is not place

    def connect_share(self):
        share = self.random.choice(self.SHARES)
        if share and self.place(share):
            return None  # Nobody could end its use any more.
        name = self.most_often(list(self.FOLDERS), self.REFUSED)
        call = f"connect-share {share}{self.random.choice((name, name, name.upper()))}"
        if self.place(share) or self.connection == "disconnected":
            return call, self.unsent()
        if name in self.REFUSED:
            return call, self.REFUSED[name]
        # A share that has ended without the client's knowledge is joined. The client would know of
        # it if another share had got the TreeId, but neither Samba nor Windows has done that yet.
        place = next((place for place in self.places
                      if place.share == name and place.uses and not place.is_known), None)
        if place is None:
            place = Place(name)
            self.places.append(place)
        place.uses += 1
        self.uses[share] = Use(place)
        return call, DONE

    def disconnect_share(self):
        share = self.random.choice(self.SHARES)
        place = self.place(share)
        if place:
            self.uses[share].place = None
            place.uses -= 1
            if not place.uses:
                self.close_all(place)
        return f"disconnect-share {share or '/'}", ended("done", 0, self.connection)

    def copy_share(self):
        share, other = self.random.sample(self.SHARES[1:], 2)
        if self.place(share):
            return None
        self.uses[share] = self.uses.get(other, Use())
        return f"copy-share {share}{other[0]}", self.unsent("done")

    def with_path(self):
        share = self.some_share()
        place = self.place(share)
        kind = self.random.choice(("list", "open", "rename", "remove-file", "make-directory",
                                   "remove-directory"))
        name, new = self.random.sample(self.NAMES, 2)
        if "directory" in kind:
            name = "folder"
        folder = self.files_in(place) if place else {}
        in_use = {file.name for file in self.files.values() if file.is_open
                  and not file.place.is_gone and self.files_in(file.place) is folder}
        if kind == "remove-file" and name in in_use or kind == "rename" and {name, new} & in_use:
            return None  # What happens to a file that is open depends on the server.
        path = {"list": "/", "rename": f"{name}>{new}"}.get(kind, name)
        call = f"{kind} {share}{path}"
        if missing := self.missing(place):
            return call, missing
        if kind == "list":
            return call, ended(" ".join(item + "/" * (item == "folder") for item in sorted(folder)))
        if kind == "make-directory":
            if name in folder:
                return call, refused(NAME_COLLISION)
            folder[name] = 0
        elif name not in folder:
            return call, refused(NAME_NOT_FOUND)
        elif kind == "open":
            return call, ended("x" * min(64, folder[name]))
        elif kind == "rename":
            if new in folder:
                return call, refused(NAME_COLLISION)
            folder[new] = folder.pop(name)
        else:
            del folder[name]
        return call, DONE

    def open_file(self):
        number = self.random.choice("12345")
        if number in self.files and self.files[number].is_open:
            return None
        share, name = self.some_share(), self.random.choice(self.NAMES)
        kind = self.random.choice(("open-file", "create-file"))
        call = f"{kind} {number}:{share}{name}"
        place = self.place(share)
        if missing := self.missing(place):
            return call, missing
        folder = self.files_in(place)
        if name not in folder:
            if kind == "open-file":
                return call, refused(NAME_NOT_FOUND)
            folder[name] = 0
        self.files[number] = OpenFile(place, name)
        return call, DONE

    def with_file(self):
        if not self.files:
            return None
        number = self.most_often([number for number in self.files if self.files[number].is_open],
                                 self.files)
        file = self.files[number]
        kind = self.random.choice(("read-file", "fill-file", "file-size", "set-size", "close-file"))
        folder = self.files_in(file.place)
        old = folder.get(file.name, 0)
        size = self.random.randint(0, old) if kind == "set-size" else self.random.choice(self.SIZES)
        call = f"{kind} {number}:{'' if kind in ('file-size', 'close-file') else size}"
        missing = self.missing(file.place if file.is_open else None)
        if kind == "close-file":
            file.is_open = False
        if missing:
            return call, missing
        if kind == "read-file":
            count = min(size, old)
            return call, ended("x" * count if count <= 64 else f" {count} bytes",
                               END_OF_FILE if size > old else SUCCESS)
        if kind == "file-size":
            return call, ended(f" {old}")
        if kind != "close-file":
            folder[file.name] = size if kind == "set-size" else max(old, size)
        return call, DONE

    def pause(self):
        """The server ends the share adasmb_one."""
        found = [place for place in self.places
                 if place.share == "adasmb_one" and place.uses and not place.is_gone]
        if not found or not self.pauses:
            return None
        self.pauses -= 1
        for place in found:
            place.is_gone = True
        return "pause /", self.unsent("done")

    def disconnect(self):
        for place in self.places:
            self.close_all(place)
        self.places, self.uses, self.connection = [], {}, "disconnected"
        return "disconnect /", ALL_DONE

    def connect(self):
        if self.connection == "connected":
            return "connect /", self.unsent()
        self.connection = "connected"
        return "connect /", DONE

    def calls(self, count: int) -> list[tuple[str, str | re.Pattern[str]]]:
        """At the end they remove all files."""
        kinds = {self.connect_share: 12, self.disconnect_share: 10, self.copy_share: 3,
                 self.with_path: 30, self.open_file: 15, self.with_file: 30, self.pause: 2,
                 self.disconnect: 1, self.connect: 1}
        result = []
        while len(result) < count:
            call = self.random.choices(list(kinds), list(kinds.values()))[0]()
            if call:
                result.append(call)
            if self.connection == "disconnected" and self.random.random() < 0.2:
                result.append(self.connect())
        result += [self.disconnect(), self.connect()]
        for folder, files in self.disk.items():
            result += [(f"connect-share {folder}:adasmb_{folder}", DONE)]
            result += [(f"open {folder}:{name}", ended("x" * min(64, files[name])))
                       for name in files if name != "folder"]
            result += [(f"remove-{'directory' if name == 'folder' else 'file'} {folder}:{name}",
                        DONE) for name in files]
            result += [(f"list {folder}:/", ended(""))]
        return result


def call_at_random(root: pathlib.Path, environment: dict[str, str], end_share) -> None:
    """Makes calls in a random order for the shares of a real server, with their folders in root.
    ADASMB_RANDOM_SEEDS has the first and the last seed, such as 9-17. Each has an order of its
    own, and an error names it."""
    for path in [*(root / "one").iterdir(), *(root / "two").iterdir()]:
        path.unlink()
    first, last = map(int, os.environ.get("ADASMB_RANDOM_SEEDS", "0-2").split("-"))
    for seed in range(first, last + 1):
        try:
            call_server(Model(seed).calls(400), environment, end_share)
        except Exception as error:
            raise RuntimeError(f"random calls, seed {seed}: {error}") from error


def call_server(calls: list[tuple[str, str | re.Pattern[str]]], environment: dict[str, str],
                end_share=None) -> None:
    """Makes the calls. end_share does on the server what "pause /" stands for."""
    arguments = [part for call, _ in calls if call for part in call.split(" ", 1)]
    is_late = threading.Event()

    def stop() -> None:
        is_late.set()
        client.kill()

    try:
        with subprocess.Popen([CLIENT, *arguments], env=environment, text=True,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as client:
            limit = threading.Timer(120, stop)
            limit.start()
            try:
                for number, (call, wanted) in enumerate(calls, 1):
                    found = client.stdout.readline().rstrip("\n")
                    if not (wanted.fullmatch(found) if isinstance(wanted, re.Pattern)
                            else found == wanted):
                        raise RuntimeError(f"call {number}, {call}: {found}, not {wanted}")
                    if call.startswith("pause"):
                        end_share()
                        client.stdin.write("\n")
                        client.stdin.flush()
                rest = client.stdout.read()
                if rest or client.wait():
                    raise RuntimeError(f"path_client ended with {client.returncode}: {rest}")
            finally:
                limit.cancel()
                client.kill()
    except Exception as error:
        # If the client is killed during end_share, the end of the "with" fails as well.
        if is_late.is_set():
            raise RuntimeError(f"path_client ran for more than 120 s: {error}") from error
        raise


def main() -> None:
    sessions = [session for session in SESSIONS if "256" not in session.cipher]
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        runs = [pool.submit(play, Shares(session, name, calls), calls, TIMEOUT="2.0")
                for session in sessions for name, calls in cases(session).items()]
        aborts = [pool.submit(abort_everywhere, session, call, before)
                  for session in sessions for call, before in TO_ABORT]
        concurrent.futures.wait([*runs, *aborts])
        failures = [str(task.exception()) for task in [*runs, *aborts] if task.exception()]
        if failures:
            raise RuntimeError("\n".join(failures))
    print(f"PASS: several shares on one connection, {len(runs)} runs, and "
          f"{sum(task.result() for task in aborts)} places where calls were aborted")


if __name__ == "__main__":
    main()
