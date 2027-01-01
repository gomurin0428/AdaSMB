#!/usr/bin/env python3
"""SMB.Client.Authenticate over sockets, on any system.

The server is that of kerberos_integration.py with another half of the logon.
It knows the password, so it can compare the client's whole answer with the
one that ntlm_av_conformance.py builds for the server that the logon is meant
for. samba_integration.py and windows_integration.py run the client against
real ones.
"""

from __future__ import annotations

import struct

from kerberos_integration import (
    ACCESS_DENIED, HOST, MORE, SOUND, Port, SMBServer, compare, failed, run_client)
from kerberos_logon_conformance import LOGON_FAILURE, SMB_210, SMB_311, unsigned
from ntlm_av_conformance import (
    COMPUTER, DOMAIN, EOL, av, challenge_token, expected_auth, mechanism_mic, tlv)

TIME = struct.pack("<Q", 134_431_140_450_000_000)
PAIRS = [(2, DOMAIN), (1, COMPUTER), (7, TIME)]


class Logon:
    """The server's half of an NTLMv2 logon that is meant for host"""

    def __init__(self, host: str):
        self.host = host
        self.challenge = self.session_key = None

    def answer(self, token: bytes) -> bytes:
        if self.challenge is None:
            token, self.challenge = challenge_token(b"".join(av(*pair) for pair in PAIRS) + EOL)
            return token
        # Before the client's nonce comes the time (MS-NLMP 2.2.2.7).
        nonce = token.index(b"\1\1" + bytes(6) + TIME) + 16
        self.session_key, expected = expected_auth(
            self.challenge, PAIRS, 0, host=self.host, nonce=token[nonce:nonce + 8])
        if token != expected:
            raise RuntimeError(f"another answer than Python's: {token.hex()}")
        mic = mechanism_mic(self.session_key, "server-to-client")
        return tlv(0xA1, tlv(0x30, bytes.fromhex("a0030a0100") + tlv(0xA3, tlv(4, mic))))


def play(name: str, wanted: dict[str, str], *, host: str = HOST, dialect: int = SMB_311,
         response=None, **variables: str) -> None:
    """One logon that is meant for host. response changes the parts of the
    server's last response to it."""
    logon = Logon(host)

    def change(parts: dict) -> None:
        if logon.session_key is None:
            MORE(parts)
        elif response:
            response(parts)

    port = Port(SMBServer(logon, dialect, change, {}).serve)
    found = run_client(**{
        "HOST": HOST, "PORT": str(port.number), "SHARE": "share", "USER": "User",
        "PASSWORD": "Password", "DOMAIN": "Domain",
        "DIALECTS": "311" if dialect == SMB_311 else "any", **variables})
    port.close()
    if port.errors:
        raise RuntimeError(f"{name}: {port.errors}")
    compare(name, found, wanted)


def refused(status: int, meaning: str = "") -> dict[str, str]:
    return failed(f"unsigned authentication failure: unverified peer NTSTATUS {status}{meaning}",
                  refusal=status)


def another_server(name: str) -> dict[str, str]:
    """What the client says when a server refuses a logon that is meant for this one"""
    return refused(ACCESS_DENIED,
                   f": access denied, perhaps because the server refuses the name {name}")


REAL_NAME = {"host": "server.test", "SERVICE_HOST": "server.test"}
CASES = (
    ("sound", SOUND, {}),
    ("SMB 2.1", SOUND, {"dialect": SMB_210}),
    ("the server's real name", SOUND, REAL_NAME),
    ("a server that refuses the name", another_server(HOST),
     {"response": unsigned(status=ACCESS_DENIED)}),
    ("a server that refuses the real name", another_server("server.test"),
     {"response": unsigned(status=ACCESS_DENIED), **REAL_NAME}),
    ("a server that refuses the user", refused(LOGON_FAILURE),
     {"response": unsigned(status=LOGON_FAILURE)}),
)


def main() -> None:
    for name, wanted, options in CASES:
        play(name, wanted, **options)
    print(f"PASS: {len(CASES)} NTLMv2 logons over sockets")


if __name__ == "__main__":
    main()
