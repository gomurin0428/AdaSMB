#!/usr/bin/env python3
"""Run the clients with Kerberos against a Samba domain controller.

Makes a throw-away Active Directory domain that refuses NTLM and runs its
domain controller, which is the KDC and the SMB server. Both need ports, names
and directories that belong to the system, so everything runs in network,
mount and process namespaces of its own (unshare): the machine keeps its own,
and nothing is left at the end. It needs root, and on Ubuntu the packages
samba, samba-ad-dc, samba-ad-provision, samba-dsdb-modules, samba-vfs-modules,
winbind, faketime and python3-cryptography.

The integration client logs on with Kerberos and goes through all its file
operations, encrypted, and over SMB 2.1 signed. kerberos_client logs on and
connects to the share with every cipher and without one, with other names of
the user and the server, with wrong clocks, and in the ways that the KDC
refuses. At last the domain controller's clock jumps ahead, so that the ticket
ends while the client is connected.
"""

from __future__ import annotations

import os
import pathlib
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

from kerberos_integration import (
    CLIENT, EXPIRED, client_environment, compare, failed, refused, run_client)
from windows_integration import populate

ROOT = pathlib.Path(__file__).resolve().parents[1]
REALM, DOMAIN, SERVER = "ADASMB.TEST", "ADASMB", "dc1.adasmb.test"
SHARE = "adasmb_test"
PRINCIPAL = "alice.miller@mail.test"
CONFIG = pathlib.Path("/etc/samba/smb.conf")
LOGS = pathlib.Path("/var/log/samba")
# What Samba and faketime write to is empty and in memory here.
PRIVATE = ("/dev/shm", "/etc/samba", "/run/samba", "/var/cache/samba", "/var/lib/samba",
           "/var/log/samba")
WORK = "ADASMB_DC_DIRECTORY"
NTLM_BLOCKED = 0xC0000418


def run(*command: str, **options) -> str:
    """The command's output, which only a failure shows"""
    done = subprocess.run(command, text=True, encoding="utf-8", stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, **options)
    if done.returncode:
        raise RuntimeError(f"{command[0]} {command[1]} failed:\n{done.stdout}")
    return done.stdout


def new_password() -> str:
    # The prefix meets the complexity rule.
    return "Aa1-" + secrets.token_urlsafe(18)


def make_domain(share: pathlib.Path, password: str) -> None:
    for directory in PRIVATE:
        pathlib.Path(directory).mkdir(exist_ok=True)
        run("mount", "-t", "tmpfs", "tmpfs", directory)
    run("samba-tool", "domain", "provision", f"--realm={REALM}", f"--domain={DOMAIN}",
        "--server-role=dc", "--dns-backend=NONE", "--host-name=dc1", "--host-ip=127.0.0.1",
        f"--adminpass={new_password()}", "--option=interfaces=lo",
        "--option=bind interfaces only=yes",
        "--option=server services=s3fs, rpc, ldap, cldap, kdc, winbindd")
    with CONFIG.open("a", encoding="utf-8") as config:
        config.write(f"\n[{SHARE}]\n    path = {share}\n    read only = no\n"
                     "\n[global]\n    ntlm auth = disabled\n")

    def user(name: str, *options: str) -> None:
        run("samba-tool", "user", "create", name, password, *options)

    user("alice")
    user("加藤")
    user("guarded")
    run("samba-tool", "group", "addmembers", "Protected Users", "guarded")
    user("disabled")
    run("samba-tool", "user", "disable", "disabled")
    user("newcomer", "--must-change-at-next-login")
    user("oldservice")
    run("samba-tool", "spn", "add", "cifs/old.adasmb.test", "oldservice")
    set_attribute("alice", "userPrincipalName", PRINCIPAL)
    set_attribute("oldservice", "msDS-SupportedEncryptionTypes", "4")  # RC4 only


def set_attribute(user: str, name: str, value: str) -> None:
    """What no samba-tool command does"""
    run(sys.executable, "-c", """
import sys
from samba.auth import system_session
from samba.param import LoadParm
from samba.samdb import SamDB
user, name, value = sys.argv[1:]
settings = LoadParm()
settings.load_default()
accounts = SamDB(session_info=system_session(), lp=settings)
account = accounts.search(expression=f"(sAMAccountName={user})")[0].dn
accounts.modify_ldif(f"dn: {account}\\nchangetype: modify\\nreplace: {name}\\n{name}: {value}\\n")
""", user, name, value)


class DomainController:
    """The running domain controller with these settings as well. before is what
    comes before its command."""

    def __init__(self, before: tuple[str, ...] = (), **settings: str):
        self.before = before
        self.config = CONFIG.read_text(encoding="utf-8")
        self.settings = "".join(f"    {name.replace('_', ' ')} = {value}\n"
                                for name, value in settings.items())

    def __enter__(self) -> None:
        CONFIG.write_text(self.config + self.settings, encoding="utf-8")
        # samba ends when its standard input does.
        self.process = subprocess.Popen(
            [*self.before, "samba", "--foreground", "--no-process-group"],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True)
        self.wait(lambda: listens(88) and listens(445) or self.process.poll() is not None)
        if self.process.poll() is not None:
            raise RuntimeError("samba has ended")

    def __exit__(self, *_) -> None:
        os.killpg(self.process.pid, signal.SIGTERM)
        self.process.wait(timeout=30)
        self.process.stdin.close()
        # This is process 1 here, so what samba leaves behind becomes its
        # child. As long as one of them runs, it can take a port that the next
        # samba needs.
        self.wait(has_no_children)
        CONFIG.write_text(self.config, encoding="utf-8")

    @staticmethod
    def wait(condition) -> None:
        deadline = time.monotonic() + 60
        while not condition():
            if time.monotonic() > deadline:
                raise RuntimeError("samba did not start or end within a minute")
            time.sleep(0.1)


def listens(port: int) -> bool:
    with socket.socket() as connection:
        return connection.connect_ex(("127.0.0.1", port)) == 0


def has_no_children() -> bool:
    try:
        while os.waitpid(-1, os.WNOHANG) != (0, 0):
            pass
    except ChildProcessError:
        return True
    return False


def run_file_operations(password: str, dialects: str, encryption: str) -> None:
    environment = client_environment(
        HOST=SERVER, PORT="445", SHARE=SHARE, USER="alice", PASSWORD=password,
        REALM=REALM.lower(), DIALECTS=dialects, ENCRYPTION=encryption)
    subprocess.run([ROOT / "build/bin/integration_client"], check=True, env=environment,
                   timeout=300)


def log_on(name: str, password: str, wanted: dict[str, str], **changes) -> None:
    found = run_client(**{
        "HOST": SERVER, "PORT": "445", "SHARE": SHARE, "USER": "alice", "PASSWORD": password,
        "REALM": REALM, "DIALECTS": "311", **changes})
    compare(name, found, wanted)
    print(f"Samba domain controller, {name}: passed", flush=True)


def check_names_and_errors(password: str) -> None:
    sound = {"logged on": "encrypted", "share": SHARE}
    cases = (
        ("another letter case", sound, {"USER": "ALICE"}),
        ("a Japanese name", sound, {"USER": "加藤"}),
        ("the user principal name", sound, {"USER": PRINCIPAL}),
        ("the user's name in the realm", sound, {"USER": f"Alice@{REALM}"}),
        ("a member of Protected Users", sound, {"USER": "guarded"}),
        ("the domain's NetBIOS name", sound, {"REALM": DOMAIN, "KDC": SERVER}),
        ("the server by its address", sound, {"HOST": "127.0.0.1", "SERVICE_HOST": "DC1"}),
        ("unknown user", refused(6, "unknown user or realm"), {"USER": "nobody"}),
        ("a user's name outside the realm", refused(6, "unknown user or realm"),
         {"USER": "guarded@mail.test"}),
        ("unknown server", refused(7, "no account has the name cifs/127.0.0.1"),
         {"HOST": "127.0.0.1"}),
        ("a server without AES", refused(14, "the server's account has no AES key"),
         {"SERVICE_HOST": "old.adasmb.test"}),
        ("disabled", refused(18, "the account is disabled", status=0xC0000072),
         {"USER": "disabled"}),
        ("a new password is due", refused(23, "the password must be changed", status=0xC0000224),
         {"USER": "newcomer"}),
        ("wrong password", refused(24, "wrong password"), {"PASSWORD": "wrong"}),
        ("NTLM", failed("unsigned authentication failure: unverified peer NTSTATUS "
                        f"{NTLM_BLOCKED}", 0, NTLM_BLOCKED), {"REALM": ""}),
        # The time of the KDC counts, not the client's.
        ("a slow clock", sound, {"command": ("faketime", "-f", "-3h", CLIENT)}),
        ("a fast clock", sound, {"command": ("faketime", "-f", "+400d", CLIENT)}),
    )
    for name, wanted, changes in cases:
        log_on(name, password, wanted, **changes)


def set_clock(clock: pathlib.Path, offset: str) -> None:
    """Samba reads the file at any time, so it changes all at once."""
    new = clock.with_suffix(".new")
    new.write_text(offset + "\n", encoding="utf-8")
    new.replace(clock)


def test(work: pathlib.Path) -> None:
    """All of it, in namespaces of its own"""
    run("ip", "link", "set", "lo", "up")
    work.chmod(0o755)
    hosts = work / "hosts"
    hosts.write_text(f"127.0.0.1 localhost\n127.0.0.1 {SERVER} dc1 {REALM.lower()}\n",
                     encoding="utf-8")
    run("mount", "--bind", str(hosts), "/etc/hosts")
    share = work / "share"
    share.mkdir()
    share.chmod(0o777)
    populate(share)
    password = new_password()
    make_domain(share, password)
    print(f"domain {REALM} made, {run('samba', '--version').strip()}", flush=True)
    try:
        with DomainController():
            run_file_operations(password, "311", "on")
            check_names_and_errors(password)
        with DomainController(server_max_protocol="SMB2_10"):
            run_file_operations(password, "any", "off")
        for cipher in ("AES-128-CCM", "AES-128-GCM", "AES-256-CCM", "AES-256-GCM"):
            with DomainController(server_smb3_encryption_algorithms=cipher,
                                  server_smb_encrypt="required"):
                log_on(cipher, password, {"logged on": "encrypted", "share": SHARE})
        with DomainController(server_smb_encrypt="off"):
            log_on("no cipher", password, {"logged on": "signed", "share": SHARE})
        clock = work / "clock"
        set_clock(clock, "+0")
        from_clock = ("faketime", "-f", "+0", "env", "-u", "FAKETIME", "FAKETIME_NO_CACHE=1",
                      f"FAKETIME_TIMESTAMP_FILE={clock}")
        with DomainController(from_clock, **{"kdc:service_ticket_lifetime": "1"}):
            log_on("the ticket ends", password, EXPIRED | {"logged on again": "encrypted"},
                   later=lambda: set_clock(clock, "+2h"))
    except (RuntimeError, subprocess.SubprocessError):
        for log in sorted(LOGS.glob("log.*")):
            text = log.read_text(encoding="utf-8", errors="replace").splitlines()
            print(f"--- {log.name} ---", *text[-40:], sep="\n", file=sys.stderr)
        raise
    print("Samba domain controller integration tests passed")


def main() -> int:
    if WORK in os.environ:
        test(pathlib.Path(os.environ[WORK]))
        return 0
    if (sys.platform != "linux" or os.geteuid() != 0
            or not all(map(shutil.which, ("samba", "samba-tool", "faketime")))):
        print("samba_dc_integration: needs root, Linux, faketime and Samba's domain controller"
              " packages", file=sys.stderr)
        return 2
    signal.signal(signal.SIGTERM, lambda *_: sys.exit("samba_dc_integration: ended"))
    # However this ends, the kernel ends all that runs in the namespaces.
    with tempfile.TemporaryDirectory(prefix="adasmb-dc-", ignore_cleanup_errors=True) as work:
        return subprocess.run(
            ["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc",
             sys.executable, __file__], env=os.environ | {WORK: work}).returncode


if __name__ == "__main__":
    sys.exit(main())
