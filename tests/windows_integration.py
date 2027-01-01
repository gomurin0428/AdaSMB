#!/usr/bin/env python3
"""Run the integration client against this machine's Windows SMB server.

Meant for the Windows CI runner: a disposable virtual machine whose job runs
as an administrator. The harness creates a test-only local account, with a
random password generated here and never printed, and a share holding the
same fixture as the Samba test. It then runs the integration client over SMB
3.1.1 six times: with a cipher negotiated but not required, the same with
AES-GMAC signing allowed, then with the server requiring encryption and
allowing only one cipher, AES-128-GCM, AES-128-CCM, AES-256-GCM and
AES-256-CCM in turn, where the client must report that cipher. Every run
that does not allow AES-GMAC must report AES-CMAC signing. One more run is
over SMB 2.1. Two more, over SMB 2.1 and encrypted over 3.1.1, are with a server
that lets a client have at most 16 credits. For all but the first the server is
set to require NTLM signing, as Windows servers will by default from May 2027
(KB5135557), and SMB signing, whatever its default is. It has to take encrypted
requests, which are not signed as well, all the same.

Over SMB 3.1.1 and 2.1 path_client also works with junctions and symbolic
links, and with a name that is not UTF-16. It also uses several shares on one
connection: as many as a connection can have and one more, which the client
refuses, some that cannot be used, such as that of a printer, and one that the
server ends in between. Then it makes calls for a few shares in a random order.

After that the server checks for which server a logon is meant
(SmbServerNameHardeningLevel). kerberos_client logs on with NTLM for two of the
server's names and for another server, which this one refuses. The Kerberos
logons that follow have to pass the check, too.

For Kerberos the machine then gets a realm of its own, without a domain
(ksetup). The KDC of kerberos_kdc.py makes the tickets, under the key of the
computer's new password. With them the integration client runs once more, and
kerberos_client logs on under the other ciphers, over SMB 2.1 and in the ways
that the server refuses.

At the end the harness puts the server's settings back as they were and
removes the shares, the printer and the account. README.md lists what stays,
above all what ksetup has changed: the realm, the mapping of its users to local
accounts, the workgroup's name and the computer's password. So the harness
works only once on a machine, and after it NTLM logons there have to name a
domain.

It refuses to run anywhere but Windows, on a member of a domain, and without
ADASMB_WINDOWS_SERVER=1, so that it never changes a developer's own machine by
accident.
"""

from __future__ import annotations

import contextlib
import os
import pathlib
import secrets
import shutil
import subprocess
import sys
import tempfile

import kerberos_integration as kerberos
from kerberos_crypto_conformance import string_to_key
from kerberos_kdc import HOUR, KDC, MINUTE, Account, new_user
from links_integration import (
    ACCESS_DENIED, CLIENT as PATH_CLIENT, DONE, NOT_CONNECTED, NOT_UTF_16, STOPPED_ON_SYMLINK,
    ended, refused)
from ntlm_integration import another_server
from shares_integration import (
    MOST_SHARES, UNUSABLE, call_at_random, call_server, most_shares, two_shares)


ROOT = pathlib.Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"
REALM = "ADASMB.TEST"
USER = "adasmb_test_only"
SHARE = "adasmb_test"
CLIENT = ROOT / "build" / "bin" / "integration_client.exe"
NTLM_SETTINGS = r"HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0"
CIPHERS = ("AES_128_GCM", "AES_128_CCM", "AES_256_GCM", "AES_256_CCM")
REMOVE_PRINTER = ("Start-Service Spooler; "
                  "Get-Printer | Where-Object Name -EQ adasmb_printer | Remove-Printer")

# Calls with the tree of make_links, and how they end. The server follows a
# junction by itself. A symbolic link it leaves to the client, which reports
# it. Whoever removes or renames a link gets the link itself.
LINKS = (
    ("list links", ended("file.txt folder/ junction/@ link.txt@ linkdir/@ names/ outside/ "
                         "tree/")),
    ("open links\\link.txt", refused(STOPPED_ON_SYMLINK)),
    ("open links\\linkdir\\keep.txt", refused(STOPPED_ON_SYMLINK)),
    ("list links\\linkdir", refused(STOPPED_ON_SYMLINK)),
    ("open links\\junction\\keep.txt", ended("outside")),
    ("list links\\junction", ended("keep.txt")),
    ("rename links\\junction>links\\moved", refused(0xC00000BA)),  # FILE_IS_A_DIRECTORY
    ("rename links\\linkdir>links\\moved", refused(0xC00000BA)),
    ("rename links\\link.txt>links\\moved.txt", DONE),
    ("open links\\moved.txt", refused(STOPPED_ON_SYMLINK)),
    ("remove-file links\\moved.txt", DONE),
    ("remove-directory links\\linkdir", DONE),
    ("delete-tree links\\junction", DONE),  # begins with its removal, and ends with that
    ("delete-tree links\\tree", DONE),
    ("list links\\names", NOT_UTF_16),
    ("list links", ended("file.txt folder/ names/ outside/")),
)


def powershell(script: str, env: dict[str, str] | None = None) -> None:
    subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command",
         "$ErrorActionPreference = 'Stop'; " + script],
        check=True, env=env, timeout=300)


def powershell_output(script: str) -> str:
    return subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command",
         "$ErrorActionPreference = 'Stop'; " + script],
        check=True, capture_output=True, text=True, timeout=120).stdout.strip()


def diagnostics() -> None:
    subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command",
         "Get-SmbServerConfiguration | Format-List EnableSMB2Protocol,"
         " EncryptData, EncryptionCiphers, RejectUnencryptedAccess,"
         " RequireSecuritySignature, Smb2DialectMax;"
         " Get-SmbShare | Where-Object Name -NotMatch 'adasmb_[0-9]'"
         " | Format-Table -AutoSize Name, Path;"
         " Get-WinEvent -LogName Microsoft-Windows-SMBServer/Operational"
         " -MaxEvents 20 -ErrorAction SilentlyContinue | Format-List"
         " TimeCreated, Id, Message"],
        check=False, timeout=120)


def populate(share: pathlib.Path) -> None:
    (share / "fixture.txt").write_text(
        "AdaSMB integration fixture\n", encoding="utf-8", newline="\n")
    (share / "interrupted-read.bin").write_bytes(
        bytes(index % 251 for index in range(70_001)))
    readonly = share / "readonly.txt"
    readonly.write_text("read-only test fixture\n", encoding="utf-8", newline="\n")
    # On Windows this sets FILE_ATTRIBUTE_READONLY, so opening the file for
    # writing fails with STATUS_ACCESS_DENIED, as the client expects.
    readonly.chmod(0o444)
    for index in range(1_200):
        (share / f"pagination-{index:04}.txt").touch()


def new_password() -> str:
    # A fresh random password for a throwaway account on a throwaway
    # machine; the prefix meets the complexity rule.
    return "Aa1-" + secrets.token_urlsafe(24)


def run_client(password: str, encryption: str, label: str,
               cipher: str | None = None, allow_gmac: bool = False, **variables: str) -> None:
    """variables are more SMB_TEST_ variables for the client, without that prefix."""
    env = os.environ.copy()
    env.update(
        SMB_TEST_HOST=HOST,
        SMB_TEST_PORT="445",
        SMB_TEST_SHARE=SHARE,
        SMB_TEST_USER=USER,
        SMB_TEST_PASSWORD=password,
        SMB_TEST_DIALECTS="311",
        SMB_TEST_ENCRYPTION=encryption,
    )
    env.pop("SMB_TEST_CIPHER", None)
    env.pop("SMB_TEST_MAX_CREDITS", None)
    # What signs the final SESSION_SETUP response; encryption covers
    # everything after it. Windows supports both algorithms, so it signs
    # with AES-CMAC here because the client offers nothing else. With both
    # offered it may choose either, and the client prints which.
    env.pop("SMB_TEST_SIGNING", None)
    env.pop("SMB_TEST_ALLOW_GMAC", None)
    if allow_gmac:
        env["SMB_TEST_ALLOW_GMAC"] = "1"
    else:
        env["SMB_TEST_SIGNING"] = "AES_CMAC"
    if cipher is not None:
        # The client checks that it negotiated this cipher.
        env["SMB_TEST_CIPHER"] = cipher
    env.update({f"SMB_TEST_{name}": value for name, value in variables.items()})
    subprocess.run([str(CLIENT)], check=True, env=env, timeout=600)
    print(f"Windows SMB server, {label}: passed", flush=True)


def make_links(root: pathlib.Path) -> None:
    """Files, whose text is their directory's name, and links to them. tree also has two links
    that lead out of it."""
    for name in ("folder", "names", "outside", "tree/folder"):
        (root / name).mkdir(parents=True)
    for name in ("file.txt", "outside/keep.txt", "tree/own.txt", "tree/folder/own.txt",
                 "names/good.txt", "names/\ud800.txt"):
        (root / name).write_text((root / name).parent.name)
    for folder in (root, root / "tree"):
        subprocess.run(["cmd", "/c", "mklink", "/J", str(folder / "junction"),
                        str(root / "outside")], check=True, stdout=subprocess.DEVNULL, timeout=60)
        os.symlink(root / "outside", folder / "linkdir", target_is_directory=True)
        os.symlink(root / "file.txt", folder / "link.txt")


def check_links(share: pathlib.Path, password: str, dialects: str, label: str) -> None:
    root = share / "links"
    make_links(root)
    result = subprocess.run(
        [str(PATH_CLIENT), *(part for call, _ in LINKS for part in call.split(" ", 1))],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120,
        env=kerberos.client_environment(HOST=HOST, PORT="445", SHARE=SHARE, USER=USER,
                                        PASSWORD=password, DIALECTS=dialects))
    found = result.stdout.splitlines()
    if result.returncode or len(found) != len(LINKS):
        raise RuntimeError(f"{label}: exit status {result.returncode:#x} after {found}")
    for (call, wanted), line in zip(LINKS, found):
        if line != wanted:
            raise RuntimeError(f"{label}: {call}: {line}, not {wanted}")
    left = sorted(path.relative_to(root).as_posix() for path in root.rglob("*"))
    if left != ["file.txt", "folder", "names", "names/good.txt", "names/\ud800.txt", "outside",
                "outside/keep.txt"]:
        raise RuntimeError(f"{label}: the calls have left {left!a}")
    shutil.rmtree(root)
    print(f"Windows SMB server, {label}: passed", flush=True)


def new_share(name: str, folder: pathlib.Path, settings: str = f"-ChangeAccess {USER}") -> str:
    return f"New-SmbShare -Name {name} -Path '{folder}' {settings} | Out-Null; "


def make_shares(root: pathlib.Path) -> None:
    """Shares for check_shares: two, 65 more, a printer, one that must be encrypted and one
    that the user has no right to"""
    for folder in ("one", "two"):
        (root / folder).mkdir(parents=True)
    powershell(
        new_share("adasmb_one", root / "one") + new_share("adasmb_two", root / "two")
        + new_share("adasmb_encrypted", root / "two", f"-ChangeAccess {USER} -EncryptData $true")
        + new_share("adasmb_closed", root / "two", f"-NoAccess {USER}")
        + "".join(new_share(f"adasmb_{number}", root / "one") for number in range(MOST_SHARES + 1)))
    powershell("Add-PrinterDriver -Name 'Generic / Text Only'; "
               "Add-Printer -Name adasmb_printer -DriverName 'Generic / Text Only' "
               "-PortName 'FILE:' -Shared -ShareName adasmb_printer")


def check_shares(root: pathlib.Path, password: str, dialects: str, encrypted: bool,
                 label: str) -> None:
    """Several shares on one connection, with the calls of shares_integration.py"""
    def end_share() -> None:
        powershell("Remove-SmbShare -Name adasmb_one -Force; "
                   + new_share("adasmb_one", root / "one"))

    environment = kerberos.client_environment(
        HOST=HOST, PORT="445", USER=USER, PASSWORD=password, DIALECTS=dialects)
    for folder in ("one", "two"):
        for path in (root / folder).iterdir():
            path.unlink()
        for name in ("same.txt", "other.txt"):
            (root / folder / name).write_text(folder)
    call_server([
        ("connect-share a:adasmb_two", DONE),
        # Windows refuses the user only what is on the share.
        ("connect-share b:adasmb_closed", DONE), ("list b:/", refused(ACCESS_DENIED)),
        ("open b:other.txt", refused(ACCESS_DENIED)), ("open a:other.txt", ended("two")),
        ("connect-share c:adasmb_printer", ended(UNUSABLE)),
        ("connect-share c:adasmb_encrypted", DONE if encrypted else refused(ACCESS_DENIED)),
        ("open c:other.txt",
         ended("two") if encrypted else ended(NOT_CONNECTED, ACCESS_DENIED)),
        ("open a:same.txt", ended("two"))], environment)
    call_server(most_shares([f"adasmb_{number}" for number in range(MOST_SHARES + 1)]),
                environment)
    call_server(two_shares("adasmb_one", "adasmb_two"), environment, end_share)
    left = {folder: sorted(path.name for path in (root / folder).iterdir())
            for folder in ("one", "two")}
    if left != {"one": ["new.txt", "other.txt"], "two": ["other.txt"]}:
        raise RuntimeError(f"{label}: the calls have left {left}")
    call_at_random(root, environment, end_share)
    print(f"Windows SMB server, {label}: passed", flush=True)


def log_on(label: str, password: str, wanted: dict[str, str], **variables: str) -> None:
    """One logon with kerberos_client. Without a realm it is with NTLM."""
    found = kerberos.run_client(**{
        "HOST": HOST, "PORT": "445", "SHARE": SHARE, "USER": USER, "PASSWORD": password,
        "DIALECTS": "311", **variables})
    kerberos.compare(label, found, wanted)
    print(f"Windows SMB server, {label}: passed", flush=True)


def check_server_names(password: str) -> None:
    """Logons for this server and for another one. The server does not look for which one
    a logon is (0), refuses the other's (1) and refuses also one that names none (2)."""
    sound = {"logged on": "encrypted", "share": SHARE}
    other = "other.example"
    for level in range(3):
        configure(f"-SmbServerNameHardeningLevel {level}")
        for name in ("", os.environ["COMPUTERNAME"].lower()):
            log_on(f"name check {level}, a logon for {name or HOST}", password, sound,
                   SERVICE_HOST=name)
        log_on(f"name check {level}, a logon for another server", password,
               another_server(other) if level else sound, SERVICE_HOST=other)


def ksetup(command: str, *arguments: str) -> None:
    """A failure shows only the command, because an argument may be a password."""
    try:
        code = subprocess.run(["ksetup", command, *arguments], stdout=subprocess.DEVNULL,
                              timeout=120).returncode
    except subprocess.TimeoutExpired:
        code = "timeout"
    if code:
        raise RuntimeError(f"ksetup {command} failed: {code}")


def restart_server() -> None:
    """Restart-Service misses that the server has stopped if something else starts it
    again at once, and then fails. That happened in CI."""
    for last_try in (False, False, True):
        try:
            powershell("Restart-Service LanmanServer -Force")
            return
        except subprocess.CalledProcessError:
            if last_try:
                raise


class Tickets:
    """Tickets that the server takes from now on, without a domain.

    They are encrypted under a key that comes from the computer's password and
    name. The new realm counts only after a restart, so the salt has the
    workgroup in its place, whose name /setrealm changes."""

    def __init__(self, user_password: str):
        password = new_password()
        workgroup = powershell_output("(Get-CimInstance Win32_ComputerSystem).Workgroup")
        ksetup("/addkdc", REALM, HOST)
        ksetup("/setmachpassword", password)
        ksetup("/setrealm", REALM)
        ksetup("/mapuser", "*", "*")
        restart_server()
        name = os.environ["COMPUTERNAME"].lower()
        salt = f"{workgroup.upper()}host{name}.{workgroup.lower()}"
        self.key = string_to_key(password.encode(), salt.encode(), 4_096, 32)
        self.password = user_password

    @contextlib.contextmanager
    def kdc(self, clock=kerberos.now, key: bytes | None = None, life: int = HOUR):
        """A KDC that has this clock and makes tickets under this key, which last so
        long. It gives the variables with which a client logs on there."""
        kdc = KDC(REALM.encode(), clock)
        kdc.service_life = life
        kdc.users[USER.encode()] = new_user(USER.encode(), self.password.encode(), REALM.encode())
        service = Account(f"cifs/{HOST}".encode(), key or self.key)
        kdc.services[service.name] = service
        port = kerberos.Port(kerberos.answer_kdc_requests(kdc))
        try:
            yield {"REALM": REALM, "KDC": HOST, "KDC_PORT": str(port.number)}
        finally:
            if port.errors:
                raise RuntimeError(f"the KDC could not answer: {port.errors}")

    def log_on(self, label: str, wanted: dict[str, str], dialects: str = "311", **options) -> None:
        with self.kdc(**options) as variables:
            log_on(f"Kerberos, {label}", self.password, wanted, DIALECTS=dialects, **variables)

    def check_refusals(self) -> None:
        self.log_on("a ticket for another account", kerberos.refused(
            41, f"it cannot open the ticket for cifs/{HOST}, which may belong to another account",
            by=kerberos.SERVER_ERROR), key=bytes(32))
        self.log_on("the server's clock is wrong", kerberos.refused(
            37, "its clock differs from the KDC's by more than five minutes",
            by=kerberos.SERVER_ERROR), clock=lambda: kerberos.now() + 10 * MINUTE)
        # The server still lets the user in for five minutes, but no further.
        self.log_on("the ticket has ended", kerberos.EXPIRED | {"logged on again": "encrypted"},
                    life=-MINUTE)


def configure(settings: str) -> None:
    powershell(f"Set-SmbServerConfiguration {settings} -Force")


def credit_limits() -> tuple[int, int]:
    low, high = powershell_output(
        "$c = Get-SmbServerConfiguration; $c.Smb2CreditsMin; $c.Smb2CreditsMax").split()
    return int(low), int(high)


def limit_credits(low: int, high: int) -> None:
    """How many credits the server lets a client have. It follows a change only after
    a restart."""
    configure(f"-Smb2CreditsMin {low} -Smb2CreditsMax {high}")
    restart_server()
    if credit_limits() != (low, high):
        raise RuntimeError(f"the server's limits for credits are {credit_limits()}")
    print(f"credits: {low} to {high}", flush=True)


def cleanup(steps: list[str]) -> None:
    """Run every step, even after one fails, then report the failures."""
    failed = []
    for step in steps:
        try:
            powershell(step)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            failed.append(step)
    if failed:
        raise RuntimeError("windows_integration: cleanup failed: " + "; ".join(failed))


def main() -> int:
    if sys.platform != "win32" or os.environ.get("ADASMB_WINDOWS_SERVER") != "1":
        print("windows_integration: set ADASMB_WINDOWS_SERVER=1 on a disposable "
              "Windows machine; this test adds a local account, shares and a "
              "printer and changes the SMB server's settings while it runs, and it "
              "opens the firewall for file sharing and changes the machine's Kerberos "
              "realm, workgroup and password for good", file=sys.stderr)
        return 2
    clients = (CLIENT, kerberos.CLIENT, PATH_CLIENT)
    if not all(client.exists() for client in clients):
        print(f"windows_integration: build {', '.join(map(str, clients))} first", file=sys.stderr)
        return 2
    if powershell_output("(Get-CimInstance Win32_ComputerSystem).PartOfDomain") != "False":
        print("windows_integration: this machine belongs to a domain", file=sys.stderr)
        return 2
    # While these do not run, nobody can see what printers and shares there are.
    powershell("Start-Service LanmanServer, Spooler")
    if powershell_output(
            f"[bool](Get-LocalUser -Name {USER} -ErrorAction SilentlyContinue)"
            " -or [bool](Get-Printer | Where-Object Name -EQ adasmb_printer)"
            " -or [bool](Get-SmbShare | Where-Object Name -Like 'adasmb_*')") != "False":
        print(f"windows_integration: the account {USER}, a share adasmb_* or the printer "
              "adasmb_printer already exists", file=sys.stderr)
        return 2
    encrypt_data = powershell_output("(Get-SmbServerConfiguration).EncryptData")
    ciphers = powershell_output("(Get-SmbServerConfiguration).EncryptionCiphers")
    name_check = powershell_output("(Get-SmbServerConfiguration).SmbServerNameHardeningLevel")
    signing = powershell_output("(Get-SmbServerConfiguration).RequireSecuritySignature")
    if (encrypt_data not in ("True", "False") or not ciphers or signing not in ("True", "False")
            or powershell_output("(Get-SmbServerConfiguration).Smb2DialectMax") != "65535"):
        print("windows_integration: needs an SMB server with the Smb2DialectMax setting "
              "(Windows Server 2025, Windows 11 24H2 or later) at its default", file=sys.stderr)
        return 2
    credits = credit_limits()
    print(f"server ciphers: {ciphers}; SMB signing required: {signing}; "
          f"credits: {credits[0]} to {credits[1]}", flush=True)
    ntlm_signing = powershell_output(
        f"(Get-ItemProperty '{NTLM_SETTINGS}').ServerRequireNtlmSign")
    password = new_password()
    secret_env = os.environ.copy()
    secret_env["ADASMB_TEST_ACCOUNT_PASSWORD"] = password
    with tempfile.TemporaryDirectory(
            prefix="adasmb-windows-", ignore_cleanup_errors=True) as directory:
        share = pathlib.Path(directory) / "share"
        shares = pathlib.Path(directory) / "shares"
        share.mkdir()
        shares.mkdir()
        powershell(
            f"New-LocalUser -Name {USER} -AccountNeverExpires"
            " -PasswordNeverExpires -Password (ConvertTo-SecureString"
            " $env:ADASMB_TEST_ACCOUNT_PASSWORD -AsPlainText -Force) | Out-Null",
            env=secret_env)
        try:
            # Builtin Users, by SID so that a localized name does not matter.
            powershell(f"Add-LocalGroupMember -SID S-1-5-32-545 -Member {USER}")
            for folder in (share, shares):
                subprocess.run(
                    ["icacls", str(folder), "/grant", f"{USER}:(OI)(CI)M"],
                    check=True, stdout=subprocess.DEVNULL, timeout=120)
            populate(share)
            try:
                powershell(f"Set-ItemProperty '{NTLM_SETTINGS}' ServerRequireNtlmSign 0")
                powershell(new_share(SHARE, share))
                make_shares(shares)
                # The client encrypts, but the server does not ask for it.
                configure("-EncryptData $false")
                run_client(password, "on", "SMB 3.1.1, cipher negotiated, not required")
                check_links(share, password, "311", "SMB 3.1.1, links")
                check_shares(shares, password, "311", True, "SMB 3.1.1, several shares")
                powershell(f"Set-ItemProperty '{NTLM_SETTINGS}' ServerRequireNtlmSign 1")
                configure("-RequireSecuritySignature $true")
                if powershell_output(
                        "(Get-SmbServerConfiguration).RequireSecuritySignature") != "True":
                    raise RuntimeError("the server does not require SMB signing")
                run_client(password, "on", "SMB 3.1.1, cipher negotiated, AES-GMAC allowed",
                           allow_gmac=True)
                configure("-Smb2DialectMax SMB210")
                run_client(password, "off", "SMB 2.1", DIALECTS="any", SIGNING="HMAC_SHA256")
                check_links(share, password, "any", "SMB 2.1, links")
                check_shares(shares, password, "any", False, "SMB 2.1, several shares")
                # The spooler looks after the shares of printers. So that it does not
                # start the server by itself during a restart, it gets no reason to.
                powershell(REMOVE_PRINTER)
                try:
                    limit_credits(1, 16)
                    run_client(password, "off", "SMB 2.1, at most 16 credits",
                               DIALECTS="any", SIGNING="HMAC_SHA256", MAX_CREDITS="16")
                    # "None" would refuse SMB 3.1.1 too.
                    configure("-Smb2DialectMax SMB311 -EncryptData $true")
                    run_client(password, "required", "SMB 3.1.1, encrypted, at most 16 credits",
                               MAX_CREDITS="16")
                finally:
                    limit_credits(*credits)
                # With one cipher allowed, the client must negotiate it.
                for cipher in CIPHERS:
                    configure(f"-EncryptionCiphers '{cipher}'")
                    run_client(password, "required",
                               f"SMB 3.1.1, encryption required, {cipher} only", cipher)
                check_server_names(password)
                # Kerberos comes last: with a realm of its own, the server
                # looks for a domain controller when an NTLM logon names no
                # domain.
                tickets = Tickets(password)
                with tickets.kdc() as variables:
                    run_client(password, "required", f"SMB 3.1.1, Kerberos, {cipher} only",
                               cipher, **variables)
                tickets.check_refusals()
                for cipher in CIPHERS[:-1]:
                    configure(f"-EncryptionCiphers '{cipher}'")
                    tickets.log_on(cipher, {"logged on": "encrypted", "share": SHARE})
                configure("-Smb2DialectMax SMB210 -EncryptData $false")
                tickets.log_on("SMB 2.1", {"logged on": "signed", "share": SHARE}, "any")
            except Exception:
                diagnostics()
                raise
            finally:
                cleanup([
                    f"Set-ItemProperty '{NTLM_SETTINGS}' ServerRequireNtlmSign {ntlm_signing}"
                    if ntlm_signing else
                    f"Remove-ItemProperty '{NTLM_SETTINGS}' ServerRequireNtlmSign",
                    f"Set-SmbServerConfiguration -EncryptData ${encrypt_data}"
                    f" -EncryptionCiphers '{ciphers}' -RequireSecuritySignature ${signing}"
                    f" -SmbServerNameHardeningLevel {name_check} -Force",
                    "Reset-SmbServerConfiguration -Smb2DialectMax -Force | Out-Null",
                    REMOVE_PRINTER,
                    # If one of them cannot be removed, the others can.
                    "Get-SmbShare | Where-Object Name -Like 'adasmb_*'"
                    " | Remove-SmbShare -Force -ErrorAction Continue",
                ])
        finally:
            cleanup([f"Remove-LocalUser -Name {USER}"])
            readonly = share / "readonly.txt"
            if readonly.exists():
                readonly.chmod(0o644)
    print("Windows SMB server integration tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
