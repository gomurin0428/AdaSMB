#!/usr/bin/env python3
"""Run the clients with Kerberos against a Windows domain controller.

    python tests/windows_dc_integration.py MACHINE --iso FILE --accept-license
    python tests/windows_dc_integration.py MACHINE

The first command makes a virtual machine in the new directory MACHINE, which
takes about ten minutes and 8 GB. FILE is Microsoft's evaluation ISO of Windows
Server 2025 (https://www.microsoft.com/en-us/evalcenter/), and with
--accept-license you accept its licence terms, because nobody sees the question
during the installation. The machine becomes the only domain controller of a new
domain, with the accounts and the share of windows_dc/domain.ps1.

Then, and whenever the second command runs, the tests use a copy of the machine
that is thrown away. The machine reaches neither the internet nor another
computer, and only programs on this one reach it. So it cannot activate itself,
and Microsoft lets it run for ten days. Delete MACHINE to be rid of it.

The integration client goes through all its file operations, with each cipher as
the only one that the server allows, and over SMB 2.1. kerberos_client logs on
with all kinds of accounts and names, in the ways that the domain controller
refuses, with NTLM for this server and for another one, while the server refuses
NTLM, and after its clock has jumped ahead, so that the ticket ends while the
client is connected.

It needs QEMU, a processor and a system that can run its machines (the Windows
Hypervisor Platform or KVM; only the first has been tried), OpenSSH's client and
Python's cryptography.
"""

from __future__ import annotations

import argparse
import base64
import os
import pathlib
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

from kerberos_integration import (
    CLIENT, EXPIRED, FORBIDDEN, SERVER_ERROR, client_environment, compare, failed, refused,
    run_client)
from ntlm_integration import another_server
from windows_integration import CIPHERS, NTLM_SETTINGS, new_password

INTEGRATION_CLIENT = CLIENT.with_name(CLIENT.name.replace("kerberos", "integration"))
SETUP = pathlib.Path(__file__).with_name("windows_dc")
HOST = "127.0.0.1"
REALM, DOMAIN, SERVER = "ad.adasmb.test", "ADASMB", "dc1.ad.adasmb.test"
SHARE = "adasmb_test"
DISK = "disk.qcow2"
SSH, KERBEROS, SMB = 22, 88, 445
KDC_POLICY = r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters"
NOT_SUPPORTED = 0xC00000BB
PROGRAMS = os.environ["PATH"]
if os.name == "nt":
    # Windows' ssh refuses a key file that Git's ssh-keygen has made, because
    # others could read it, and so its own programs come first. QEMU's installer
    # does not extend the path.
    PROGRAMS = os.pathsep.join(
        [r"C:\Windows\System32\OpenSSH", PROGRAMS, r"C:\Program Files\qemu"])
# Windows Server 2025 does not start on QEMU's default processor.
ACCELERATION = (["-accel", "whpx", "-cpu", "Skylake-Client-v4"] if os.name == "nt"
                else ["-accel", "kvm", "-cpu", "host"])


def program(name: str) -> str:
    found = shutil.which(name, path=PROGRAMS)
    if not found:
        sys.exit(f"windows_dc_integration: {name} is not installed")
    return found


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        return probe.getsockname()[1]


class Machine:
    """The virtual machine in directory with this disk. It runs as long as the
    context lasts.

    QEMU and ssh run in the directory, because a comma in its path would mean
    something to QEMU, and a % to ssh.

    A restart of Windows ends QEMU, because with the Windows Hypervisor Platform
    it does not survive one, and then it starts again."""

    def __init__(self, directory: pathlib.Path, disk: str, *options: str):
        self.directory = directory
        self.ports = {port: free_port() for port in (SSH, KERBEROS, SMB)}
        forwards = "".join(f",hostfwd=tcp:{HOST}:{here}-:{there}"
                           for there, here in self.ports.items())
        self.command = [
            program("qemu-system-x86_64"), "-machine", "q35", *ACCELERATION, "-smp", "4",
            "-m", "4096", "-rtc", "base=utc", "-display", "none", "-no-reboot",
            "-netdev", f"user,id=net,restrict=on{forwards}", "-device", "e1000e,netdev=net",
            # Windows clears an SSD's free blocks, and so the file stays small.
            "-drive", f"file={disk},format=qcow2,cache=unsafe,discard=unmap,if=none,id=disk",
            "-device", "ide-hd,drive=disk,rotation_rate=1", "-boot", "order=cd", *options]
        self.leaving = False
        self.process = None
        self.thread = threading.Thread(target=self.run)

    def run(self) -> None:
        with (self.directory / "qemu.log").open("a") as log:
            while not self.leaving:
                self.process = subprocess.Popen(self.command, cwd=self.directory,
                                                stdin=subprocess.DEVNULL, stdout=log, stderr=log)
                if self.process.wait():
                    return

    def __enter__(self) -> Machine:
        self.thread.start()
        return self

    def __exit__(self, failure, *_) -> None:
        if failure and not self.thread.is_alive():
            print(f"QEMU has ended, see {self.directory / 'qemu.log'}", file=sys.stderr)
        self.leaving = True
        while self.thread.is_alive():
            if self.process:
                self.process.kill()
            self.thread.join(1)

    def powershell(self, script: str, seconds: int = 120) -> str:
        """The output of this script in the machine"""
        # Without the trap an error arrives as XML.
        script = ("$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; "
                  "trap { $_ | Out-String; exit 1 }; " + script)
        done = subprocess.run(
            [program("ssh"), "-F", "none", "-i", "key", "-p", str(self.ports[SSH]),
             "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
             "-o", "StrictHostKeyChecking=accept-new", "-o", "HostKeyAlias=adasmb-dc",
             "-o", "UserKnownHostsFile=known_hosts", "-o", "LogLevel=ERROR",
             f"Administrator@{HOST}",
             "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand "
             + base64.b64encode(script.encode("utf-16-le")).decode()],
            cwd=self.directory, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, encoding="utf-8", errors="replace", timeout=seconds)
        if done.returncode:
            who = "ssh" if done.returncode == 255 else "the machine's PowerShell"
            raise RuntimeError(f"{who} failed:\n{done.stdout}")
        return done.stdout

    def wait(self, script: str, minutes: int) -> None:
        """Until this script succeeds in the machine"""
        deadline = time.monotonic() + 60 * minutes
        while self.thread.is_alive():
            try:
                self.powershell(script, 60)
                return
            except (RuntimeError, subprocess.TimeoutExpired):
                if time.monotonic() > deadline:
                    raise
                time.sleep(3)
        raise RuntimeError("the machine does not run")

    def shut_down(self) -> None:
        self.leaving = True
        self.powershell("shutdown /s /t 1")
        self.thread.join(300)
        if self.thread.is_alive():
            raise RuntimeError("the machine did not shut down")


def say(text: str) -> None:
    print(time.strftime("%H:%M:%S"), text, flush=True)


READY = "Get-ADUser alice; Get-SmbShare adasmb_test; (Get-Service kdc).WaitForStatus('Running')"


def make(directory: pathlib.Path, iso: pathlib.Path) -> None:
    directory.mkdir(mode=0o700)
    password = new_password()
    (directory / "password").write_text(password, encoding="ascii")
    subprocess.run([program("ssh-keygen"), "-q", "-t", "ed25519", "-N", "", "-f", "key"],
                   cwd=directory, check=True)
    subprocess.run([program("qemu-img"), "create", "-q", "-f", "qcow2", DISK, "40G"],
                   cwd=directory, check=True)
    with tempfile.TemporaryDirectory(dir=directory) as work:
        stick = pathlib.Path(work)
        for file in SETUP.iterdir():
            text = file.read_text(encoding="utf-8").replace("@PASSWORD@", password)
            # Without the mark Windows' PowerShell takes a script for ANSI.
            (stick / file.name).write_text(
                text, encoding="utf-8-sig" if file.suffix == ".ps1" else "utf-8")
        shutil.copy(directory / "key.pub", stick)
        with Machine(directory, DISK, "-cdrom", str(iso.resolve()),
                     "-drive", f"file=fat:{stick.name},format=raw,readonly=on,if=none,id=stick",
                     "-device", "qemu-xhci", "-device", "usb-storage,drive=stick,removable=on"
                     ) as machine:
            say("Windows is being installed")
            machine.wait("Get-Item C:\\setup", 30)
            say("the machine becomes a domain controller")
            machine.powershell("C:\\setup\\forest.ps1", 1_200)
            machine.wait("Get-ADUser krbtgt", 20)
            say("the domain gets its accounts")
            machine.powershell("C:\\setup\\domain.ps1", 600)
            machine.wait(READY, 1)
            machine.shut_down()
    (directory / "finished").touch()
    say("the machine is finished")


class Tests:
    def __init__(self, machine: Machine, password: str):
        self.machine, self.password = machine, password
        self.variables = {
            "HOST": HOST, "PORT": str(machine.ports[SMB]), "SHARE": SHARE, "USER": "alice",
            "PASSWORD": password, "REALM": REALM, "KDC": HOST,
            "KDC_PORT": str(machine.ports[KERBEROS]), "SERVICE_HOST": SERVER, "DIALECTS": "311"}

    def log_on(self, name: str, wanted: dict[str, str], **changes) -> None:
        compare(name, run_client(**{**self.variables, **changes}), wanted)
        print(f"Windows domain controller, {name}: passed", flush=True)

    def run_file_operations(self, **changes: str) -> None:
        subprocess.run([INTEGRATION_CLIENT], check=True, timeout=300,
                       env=client_environment(**{**self.variables, **changes}))

    def check_accounts(self) -> None:
        sound = {"logged on": "encrypted", "share": SHARE}
        no_aes = failed("the KDC offers no AES encryption for the user's account")
        cases = (
            ("another letter case", sound, {"USER": "ALICE", "REALM": REALM.upper()}),
            ("a Japanese name", sound, {"USER": "加藤"}),
            ("a German name and a Japanese password", sound,
             {"USER": "müller", "PASSWORD": self.password + "パスワード"}),
            ("the domain's NetBIOS name", sound, {"REALM": DOMAIN}),
            ("the server's short name", sound, {"SERVICE_HOST": "DC1"}),
            ("a member of Protected Users", sound, {"USER": "guarded"}),
            ("a member of 1,000 groups", sound, {"USER": "groups"}),
            ("a renamed account", sound, {"USER": "newname"}),
            ("the name in the user principal name", sound, {"USER": "first.last"}),
            ("the user principal name", sound, {"USER": f"first.last@{REALM}"}),
            ("a user principal name outside the realm", sound, {"USER": "alice.miller@mail.test"}),
            ("the user's name in the realm", sound, {"USER": f"alice@{REALM}"}),
            # By MS-ADTS 3.1.1.13.7. Samba refuses it.
            ("a user's name outside the realm", sound, {"USER": "guarded@mail.test"}),
            ("AES-128 only", sound, {"USER": "aes128"}),
            ("no preauthentication", sound, {"USER": "easyaes"}),
            ("no preauthentication, and Windows answers in RC4", no_aes, {"USER": "easy"}),
            ("RC4 only", no_aes, {"USER": "rc4only"}),
            ("unknown user", refused(6, "unknown user or realm"), {"USER": "nobody"}),
            ("a smart card is required",
             refused(12, "the account needs a smart card", status=0xC00002FA),
             {"USER": "smartcard"}),
            ("disabled", refused(18, "the account is disabled", status=0xC0000072),
             {"USER": "disabled"}),
            ("expired", refused(18, "the account has expired", status=0xC0000193),
             {"USER": "expired"}),
            ("outside the logon hours",
             refused(18, "the account may not log on at this time", status=0xC000006F),
             {"USER": "nightshift"}),
            ("an expired password", refused(23, "the password has expired", status=0xC0000071),
             {"USER": "aged"}),
            ("a new password is due",
             refused(23, "the password must be changed", status=0xC0000224), {"USER": "newcomer"}),
            *[("wrong password", refused(24, "wrong password"),
               {"USER": "locked", "PASSWORD": "wrong"})] * 3,
            ("locked out", refused(18, "the account is locked out", status=0xC0000234),
             {"USER": "locked"}),
            ("unknown realm", refused(68, "it does not serve this realm"), {"REALM": "OTHER.TEST"}),
            ("unknown server", refused(7, f"no account has the name cifs/{HOST}"),
             {"SERVICE_HOST": ""}),
            ("a disabled server", refused(
                7, "the account of cifs/offline.ad.adasmb.test is disabled", status=0xC0000072),
             {"SERVICE_HOST": "offline.ad.adasmb.test"}),
            ("a server without AES", refused(14, "the server's account has no AES key"),
             {"SERVICE_HOST": "old.ad.adasmb.test"}),
            ("a ticket for another server",
             refused(41, "it cannot open the ticket for cifs/other.ad.adasmb.test, which may belong"
                     " to another account", by=SERVER_ERROR),
             {"SERVICE_HOST": "other.ad.adasmb.test"}),
        )
        for name, wanted, changes in cases:
            self.log_on(name, wanted, **changes)

    def check_settings(self) -> None:
        sound = {"logged on": "encrypted", "share": SHARE}
        for cipher in CIPHERS:
            self.machine.powershell(
                f"Set-SmbServerConfiguration -EncryptData 1 -EncryptionCiphers '{cipher}' -Force")
            self.run_file_operations(ENCRYPTION="required", CIPHER=cipher)
        self.machine.powershell(
            "Set-SmbServerConfiguration -EncryptData 0 -Smb2DialectMax SMB210 -Force")
        self.run_file_operations(DIALECTS="any", ENCRYPTION="off")
        self.machine.powershell("Set-SmbServerConfiguration -Smb2DialectMax SMB311"
                                " -SmbServerNameHardeningLevel 2 -Force")
        for host in (SERVER, "DC1"):
            self.log_on(f"NTLM for {host}", sound, REALM="", SERVICE_HOST=host)
        other = "other.ad.adasmb.test"
        self.log_on("NTLM for another server", another_server(other), REALM="",
                    SERVICE_HOST=other)
        self.machine.powershell(
            f"Set-ItemProperty '{NTLM_SETTINGS}' RestrictReceivingNTLMTraffic 2")
        self.log_on("NTLM, which the server refuses",
                    {"exception": "SMB.NT_STATUS_ERROR", "status": f" {NOT_SUPPORTED}",
                     "connected": "FALSE"}, REALM="")
        self.log_on("Kerberos, while the server refuses NTLM", sound)
        self.log_on("the ticket ends", EXPIRED | {"logged on again": "encrypted"},
                    later=lambda: self.machine.powershell("Set-Date (Get-Date).AddHours(11)"))
        self.log_on("a clock that is eleven hours slow", sound)
        # It comes last, because the machine's SSH server cannot do FAST either.
        self.machine.powershell(
            f"New-Item '{KDC_POLICY}' -Force; Set-ItemProperty '{KDC_POLICY}' EnableCbacAndArmor 1;"
            f" Set-ItemProperty '{KDC_POLICY}' CbacAndArmorLevel 3; Restart-Service kdc -Force")
        self.log_on("FAST is required", refused(12, FORBIDDEN, status=0xC00002FB))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("machine", type=pathlib.Path)
    parser.add_argument("--iso", type=pathlib.Path)
    parser.add_argument("--accept-license", action="store_true")
    options = parser.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit("windows_dc_integration: ended"))
    for client in (CLIENT, INTEGRATION_CLIENT):
        if not client.exists():
            parser.error(f"build {client} first")
    for name in ("ssh-keygen", "ssh", "qemu-img", "qemu-system-x86_64"):
        program(name)
    for path in (options.machine, options.iso):
        if os.name == "nt" and path and not str(path.resolve()).isascii():
            parser.error(f"QEMU for Windows opens only paths in ASCII, and not {path.resolve()}")
    if options.iso:
        if not options.accept_license:
            parser.error("the installation accepts Microsoft's licence terms for you, so it needs"
                         " --accept-license")
        if options.machine.exists():
            parser.error(f"{options.machine} exists already")
        if not options.iso.is_file():
            parser.error(f"there is no file {options.iso}")
        make(options.machine, options.iso)
    finished = options.machine / "finished"
    if not finished.exists():
        parser.error(f"there is no finished machine in {options.machine}")
    if time.time() - finished.stat().st_mtime > 10 * 86_400:
        parser.error(f"the ten days of {options.machine} are over, make a new one")
    password = (options.machine / "password").read_text(encoding="ascii")
    # QEMU's own -snapshot leaves its file behind on Windows when QEMU is killed.
    with tempfile.TemporaryDirectory(dir=options.machine) as work:
        copy = f"{pathlib.Path(work).name}/copy.qcow2"
        subprocess.run([program("qemu-img"), "create", "-q", "-f", "qcow2", "-F", "qcow2",
                        "-b", f"../{DISK}", copy], cwd=options.machine, check=True)
        with Machine(options.machine, copy) as machine:
            machine.wait(READY, 10)
            tests = Tests(machine, password)
            tests.run_file_operations(ENCRYPTION="on")
            tests.check_accounts()
            tests.check_settings()
    print("Windows domain controller integration tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
