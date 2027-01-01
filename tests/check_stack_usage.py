#!/usr/bin/env python3
"""Bound the stack used by each public SMB.Client call.

Reads the GCC call-graph files written by `-fcallgraph-info=su` (see
`make stack-check`) and sums the largest static frame chain below every public
SMB.Client subprogram. GNAT runtime frames and indirect calls (the entropy
callback) are not in the graph and are not counted.

It then checks the frames of single subprograms, for which the build needs
`-fno-inline`: inlining puts the frame of one subprogram into another's.
`--budget` is for the library as it is built for its users. It asks only that
the subprograms of STATIC_REQUIRED that still have a frame have a static one.

`--caller` looks at the frames of a program that uses the library.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# --all-contracts: the build that checks every contract at run time
# (ADASMB_CONTRACT_CHECKS=all), whose postconditions keep 'Old copies.
ARGUMENTS = [argument for argument in sys.argv[1:] if not argument.startswith("--")]
ALL_CONTRACTS = "--all-contracts" in sys.argv[1:]
BUDGET_ONLY = "--budget" in sys.argv[1:]
CALLER = "--caller" in sys.argv[1:]
OBJ = Path(ARGUMENTS[0]) if ARGUMENTS else ROOT / "build/obj/stack-usage"
# Static stack budget per public call.
STATIC_BUDGET = 256 * 1024
# What one subprogram of tests/result_caller.adb may need: some 100 bytes.
CALLER_BUDGET = 4 * 1024
IO_UNITS = {"smb-client.adb", "smb-transport.adb"}
# Runtime-sized frames allowed in the non-SPARK I/O layer. Each one is sized by
# a host, path or name string or by an exception message, never by a frame,
# packet or transfer length.
DYNAMIC_ALLOWED = {
    ("smb-client.adb", "ANOTHER_REALM"),
    ("smb-client.adb", "AUTHENTICATE_KERBEROS"),
    ("smb-client.adb", "CHECK_HANDLE"),
    ("smb-client.adb", "CONNECT"),
    ("smb-client.adb", "CONNECT_NEW"),
    ("smb-client.adb", "CREATE_INTERNAL"),
    ("smb-client.adb", "DECODE_NAME"),
    ("smb-client.adb", "ENCODED_PATH"),
    ("smb-client.adb", "LOG_ON"),
    ("smb-client.adb", "MEANING"),
    ("smb-client.adb", "RENAME"),
    ("smb-client.adb", "REQUIRE_TRANSFER_STATUS"),
    ("smb-client.adb", "SHARE_PATH"),
    ("smb-client.adb", "UNSIGNED_FAILURE"),
    ("smb-client.adb", "USE_SHARE"),
    ("smb-client.adb", "VALIDATED_PATH"),
}
# Frames that write into a whole packet buffer and must not copy it in the
# library build. With every contract checked a postcondition's 'Old may copy
# the buffer, so --all-contracts does not check these. Write_U64 once kept a
# loop invariant with Data'Loop_Entry, which copied the packet even there.
LIBRARY_STATIC_REQUIRED = {
    ("smb-core_wire.adb", "WRITE_U64"),
}
# These frames handle peer-chosen lengths (response signatures before they are
# known to be valid, the NTLM challenge and its target information, Kerberos
# messages and salts), so they must not grow with that length.
STATIC_REQUIRED = {
    ("smb-core_wire.adb", "VERIFY_SIGNATURE"),
    ("smb-core_wire.adb", "VERIFY_SIGNATURE_SMB3"),
    ("smb-crypto.adb", "SHA256"),
    ("smb-crypto.adb", "SHA256_UPDATE"),
    ("smb-crypto.adb", "SHA512"),
    ("smb-crypto.adb", "SHA512_UPDATE"),
    ("smb-aes-cmac.adb", "MAC"),
    ("smb-aes-cmac.adb", "UPDATE"),
    ("smb-aes-ccm.adb", "SEAL"),
    ("smb-aes-ccm.adb", "OPEN"),
    ("smb-aes-gcm.adb", "SEAL"),
    ("smb-aes-gcm.adb", "OPEN"),
    ("smb-aes-gcm.adb", "MAC"),
    ("smb-aes-gcm.adb", "UPDATE"),
    ("smb-crypto.adb", "HMAC_SHA256"),
    ("smb-crypto.adb", "HMAC_SHA256_UPDATE"),
    ("smb-crypto.adb", "MD5"),
    ("smb-crypto.adb", "MD5_UPDATE"),
    ("smb-crypto.adb", "HMAC_MD5"),
    ("smb-crypto.adb", "HMAC_MD5_UPDATE"),
    ("smb-sha1.adb", "FINISH"),
    ("smb-sha1.adb", "HASH"),
    ("smb-sha1.adb", "HMAC"),
    ("smb-sha1.adb", "PBKDF2"),
    ("smb-kerberos_crypto.adb", "STRING_TO_KEY"),
    ("smb-kerberos_crypto.adb", "CHECKSUM"),
    ("smb-kerberos_crypto.adb", "ENCRYPT_CTS"),
    ("smb-kerberos_crypto.adb", "DECRYPT_CTS"),
    ("smb-kerberos_crypto.adb", "MAC"),
    ("smb-kerberos_crypto.adb", "SEAL"),
    ("smb-kerberos_crypto.adb", "OPEN"),
    ("smb-core_der.adb", "ELEMENT"),
    ("smb-core_der.adb", "PUT"),
    ("smb-core_kerberos.adb", "READ_REPLY"),
    ("smb-core_kerberos.adb", "READ_KEY_DESCRIPTION"),
    ("smb-core_kerberos.adb", "DECRYPT"),
    ("smb-core_kerberos.adb", "READ_LOGON_ANSWER"),
    ("smb-core_kerberos.adb", "PUT_AP_REQUEST"),
    ("smb-core_kerberos.adb", "PUT_SERVICE_REQUEST"),
    ("smb-core_kerberos.adb", "PUT_LOGON_TOKEN"),
    ("smb-core_kdc.adb", "START"),
    ("smb-core_kdc.adb", "PUT_REQUEST"),
    ("smb-core_kdc.adb", "TAKE_ANSWER"),
    ("smb-core_logon.adb", "PUT_REQUEST"),
    ("smb-core_logon.adb", "TAKE_RESPONSE"),
    ("smb-engine.adb", "READ_LOGON_RESPONSE"),
    ("smb-engine.adb", "ACCEPT_LOGON"),
    ("smb-core_auth.adb", "AUTHENTICATE"),
    ("smb-core_auth.adb", "PROCESS_TARGET_INFO"),
    ("smb-core_auth.adb", "BUILD_TYPE3"),
}

NODE = re.compile(r'node: \{ title: "([^"]+)" label: "([^"]*)"')
EDGE = re.compile(r'edge: \{ sourcename: "([^"]+)" targetname: "([^"]+)"')
LABEL = re.compile(
    r"^(?P<name>[^\\]+)\\n.*?(?P<file>[^\\/:]+\.ad[bs]):\d+:\d+"
    r"\\n(?P<size>\d+) bytes \((?P<kind>[a-z,]+)\)$"
)

files = sorted(OBJ.glob("*.ci"))
if not files:
    raise SystemExit(f"no call-graph files in {OBJ}; run make stack-check")
# The frames of a unit without a file would be missing from every sum.
if not CALLER and (missing := {
        path.stem for path in (ROOT / "src").rglob("*.adb")} - {
        path.stem for path in files}):
    raise SystemExit(f"no call-graph file in {OBJ} for " + ", ".join(sorted(missing)))

frames = {}
edges = {}
for path in files:
    text = path.read_text(encoding="utf-8", errors="replace")
    for title, label in NODE.findall(text):
        match = LABEL.match(label)
        if match:
            frames[title] = match
    for source, target in EDGE.findall(text):
        edges.setdefault(source, set()).add(target)


def runtime_sized(kind):
    # "dynamic,bounded" (e.g. stack realignment or probing on x86_64 Linux)
    # reports an upper bound, so the budget below already covers it.
    return "dynamic" in kind and "bounded" not in kind


if CALLER:
    # What a function of SMB.Client returns may have megabytes, so it must not
    # be in the frame of its caller. GNAT put it there when Connection had a
    # component whose type has an invariant.
    callers = [frame for frame in frames.values() if frame["file"] == "result_caller.adb"]
    names = {frame["name"].split(".")[0].upper() for frame in callers}
    if missing := {"KEPT_DATA", "CHANGED_DATA", "KEPT_LIST", "PASSED_ON"} - names:
        raise SystemExit("not in the call graph: " + ", ".join(sorted(missing)))
    if sized := sorted(frame["name"] for frame in callers if runtime_sized(frame["kind"])
                       or int(frame["size"]) > CALLER_BUDGET):
        raise SystemExit("the result of a function of SMB.Client is in the "
                         "caller's own frame: " + ", ".join(sized))
    print(f"fixed-size frames of at most {CALLER_BUDGET:,} bytes in all {len(callers)} "
          "subprograms of result_caller.adb")
    raise SystemExit(0)

worst = {}


def deepest(title, path):
    if title in path:
        raise SystemExit("recursive call chain: " + " -> ".join(path + (title,)))
    if title not in worst:
        best = (0, ())
        for callee in edges.get(title, ()):
            if callee in frames:
                best = max(best, deepest(callee, path + (title,)))
        worst[title] = (int(frames[title]["size"]) + best[0], (title,) + best[1])
    return worst[title]


spec = (ROOT / "src/smb-client.ads").read_text(encoding="utf-8")
public = {name.lower() for name in
          re.findall(r"^\s*(?:procedure|function)\s+(\w+)", spec, re.M)}
entries = {title: m.group(1) for title in sorted(frames)
           if (m := re.fullmatch(r"smb__client__([a-z_]+?)(?:__\d+)?", title))
           and m.group(1) in public}
if missing := public - set(entries.values()):
    raise SystemExit("not in the call graph: SMB.Client." + ", ".join(sorted(missing)))

failures = []
for title in entries:
    total, chain = deepest(title, ())
    print(f"{total:>9,} bytes  {title}")
    if total > STATIC_BUDGET:
        failures.append(
            f"{title} needs {total:,} bytes (budget {STATIC_BUDGET:,}): "
            + " -> ".join(frames[t]["name"] for t in chain))


seen = set()
for title, frame in sorted(frames.items()):
    # The optimizer's copies of a subprogram for certain callers have names
    # like CHECK_HANDLE.CONSTPROP.
    key = (frame["file"], frame["name"].split(".")[0])
    seen.add(key)
    if frame["file"] in IO_UNITS and runtime_sized(frame["kind"]) \
            and key not in DYNAMIC_ALLOWED and not BUDGET_ONLY:
        failures.append(
            f"runtime-sized stack frame in {key[0]}: {key[1]} ({frame['kind']})")
    if key in LIBRARY_STATIC_REQUIRED and not ALL_CONTRACTS \
            and runtime_sized(frame["kind"]):
        failures.append(
            f"packet-sized stack frame in {key[0]}: {key[1]} ({frame['kind']})")
    if key in STATIC_REQUIRED and runtime_sized(frame["kind"]):
        failures.append(
            f"packet-sized stack frame in {key[0]}: {key[1]} ({frame['kind']})")
if not BUDGET_ONLY:
    for key in sorted((STATIC_REQUIRED | LIBRARY_STATIC_REQUIRED) - seen):
        failures.append(f"expected subprogram not in call graph: {key[0]}: {key[1]}")

if failures:
    raise SystemExit("stack usage check failed:\n  " + "\n  ".join(failures))
print(f"stack usage within {STATIC_BUDGET:,} bytes per public call")
