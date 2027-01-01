# SPARK assurance

This is a **proved-core / trusted-adapter architecture**, not a proof of every
public Ada API statement or of the operating system. See the exact run results
in [proof-report.md](proof-report.md) and the intended properties in
[assurance-design.md](assurance-design.md). A green build or Samba test does not
replace a successful GNATprove run.

## Executable proof scope

`proof.gpr` explicitly includes thirty units (twenty-nine bodies plus
`SMB`'s types). These are the implementations called by `SMB.Client` and
`SMB.Transport`, not a parallel model.
It also includes the specification packages (`SMB.Spec` and its children,
ghost code; see "Complete functional specifications" below), proved free of
run-time errors like the rest.

| Unit | Runtime responsibility |
| --- | --- |
| `SMB` | Fixed-width integers, bytes, frame limit and statuses |
| `SMB.Crypto` | MD4, MD5, SHA-256, SHA-512, HMACs and digest comparison; the four hashes against RFC 1320, RFC 1321 and FIPS 180-4 (`SMB.Spec.MD4`, `SMB.Spec.MD5`, `SMB.Spec.SHA2`), the HMACs run-time safety; not cryptographic hardness |
| `SMB.AES` | AES-128 and AES-256 with a computed S-box, up to four blocks at once, for SMB 3.1.1 (encryption) and Kerberos (both directions); run-time safety, not cryptographic hardness or timing |
| `SMB.AES.CMAC` | AES-128-CMAC, one-shot and incremental, for SMB 3.1.1 signing; run-time safety, the `Ready`/`Length` contracts and a wiped context after `Finish`, not cryptographic hardness or timing |
| `SMB.AES.CCM` | AES-CCM with a 16- or 32-byte key and SMB's 11-byte nonce and 16-byte tag, in place, for SMB 3.x encryption; run-time safety and all-zero data after a rejected tag, not cryptographic hardness or timing |
| `SMB.AES.GCM` | AES-GCM with a 16- or 32-byte key and SMB's 12-byte nonce and 16-byte tag, in place, for SMB 3.1.1 encryption, and GMAC (GCM with no data), one-shot and incremental, for SMB 3.1.1 AES-GMAC signing; run-time safety, all-zero data after a rejected tag, and for GMAC the `Ready`/`Length` contracts and a wiped context after `Finish`, not cryptographic hardness or timing |
| `SMB.KDF` | SMB 3.1.1 signing, encryption and decryption key derivation (SP 800-108, HMAC-SHA256), 128- or 256-bit, with every length fixed by its types or, for the session key of a 256-bit key, by a precondition; run-time safety, not cryptographic hardness |
| `SMB.SHA1` | SHA-1, HMAC-SHA1 and PBKDF2 with it, for Kerberos' AES encryption types; run-time safety, not cryptographic hardness |
| `SMB.Kerberos_Crypto` | Kerberos' encryption types 17 and 18 (RFC 3961 and RFC 3962), in place: the password's key, encryption and checksums under the keys of a usage; run-time safety and all-zero data after a rejected checksum, not cryptographic hardness or timing |
| `SMB.Core_DER` | The part of DER that Kerberos and SPNEGO need: the elements of a received message as offsets into it, and a writer that fills a buffer from its end; run-time safety, parts that lie inside the message, and a mark that stays when something did not fit, not the values |
| `SMB.Core_Kerberos` | The messages of a Kerberos logon (RFC 4120, RFC 4178, RFC 4121): what an answer holds, as parts of it, decryption in place, and the requests; run-time safety, parts that lie inside the message, and a request marked when a part of it did not fit, not the values |
| `SMB.Core_KDC` | The state machine of a Kerberos logon, from the user name and the password to the session key, without input or output: which request is next, and the checks on each answer; run-time safety, one request at a time, an answer that only leads to a later stage without a failure, and a finished logon only after the server's answer; that the checks are the right ones is tested, not stated |
| `SMB.Core_Logon` | The SESSION_SETUP of a Kerberos logon: the whole request, every byte but the token's against `SMB.Spec.SMB2`, the session's preauth integrity hash, and the acceptance of its response, which is signed with the key that its own token brings; an authenticated session only after the token, the signature and the status agree, with every key of the session from the exchange's, and no state left in any other case |
| `SMB.Core_Text` | Strict UTF-8/UTF-16 conversion, NTLM ASCII username uppercase; exact lexical path/share acceptance, byte-preserving slash normalization, and zeroed invalid-path output |
| `SMB.Core_NTLM` | Strict DER/SPNEGO challenge extraction, directional mechanism-list MIC and final-token validation |
| `SMB.Core_Auth` | Bounded credential preflight, Type 2/security-buffer/AV validation, the wanted server's name, NTLMv2 proof, Type 3 and its MIC, session key and SPNEGO output |
| `SMB.Core_Wire` | Exact integer read/write success and rejection with zeroed read failures and unchanged write failures; header initialization, correlation validation, and HMAC-SHA256 (SMB 2.1) and AES-128-CMAC or AES-128-GMAC (SMB 3.1.1) signing, with the GMAC nonce taken from the header |
| `SMB.Core_Framing` | Exact 24-bit big-endian TCP frame length encoding/decoding, 64-byte through 1-MiB bounds, type/length status precedence, and zero outputs on failure |
| `SMB.Core_Transport` | Native stream frame construction, exact receive-prefix copying with prefix/tail preservation, bounded partial-read/write progress and unsent-slice selection |
| `SMB.Core_Clock` | Validated Gregorian date-to-FILETIME arithmetic and the way back, seconds-of-day/leap-second normalization, and exact 100-ns subsecond truncation |
| `SMB.Core_Negotiate` | The SMB 3.1.1 NEGOTIATE request body with its preauth integrity, signing and encryption contexts, and the checks on a 3.1.1 response's negotiate contexts; the request every byte against `SMB.Spec.SMB2.Negotiation`, and for the checks run-time safety, a cipher of `No_Cipher` and AES-CMAC signing on failure, and AES-GMAC signing only when the request offered it |
| `SMB.Core_Preauth` | The SMB 3.1.1 preauth integrity hash step: the new value is SHA-512 (`SMB.Spec.SHA2`) of the previous value and the message |
| `SMB.Core_Transform` | The SMB 3.x transform header: sealing a message with AES-CCM or AES-GCM under a 16-byte (AES-128) or 32-byte (AES-256) key of the cipher's length, and checking and opening a received one; the header fields and nonce field written (against `SMB.Spec.SMB2.Transform`) and the trailing zeros, the header and inner SMB2 header checks that hold on success (the tag itself is tested, not stated), and no message bytes left after any failure |
| `SMB.Core_Protocol` | Operation request builders and response-body parsers, directory entry/UTF validation, exact directory-link progress and termination, pagination limits |
| `SMB.Core_Client` | Typed SESSION_SETUP authentication lifecycle, with the SMB 3.1.1 preauth integrity hash over its messages and the signing key derived from it; CREATE/CLOSE lifecycle; bounded directory-query lifecycle, owned page snapshot, pagination and entry progress; bounded SET_INFO disposition/rename lifecycle; packet construction/signing, send acknowledgement, validated completion and handle identity/receipt updates |
| `SMB.Core_Query` | QUERY_INFO lifecycle for FileNetworkOpenInformation on an open handle: request construction/signing for a live handle only, send acknowledgement, response acceptance, a 56-byte information structure read from inside the packet on success, an error NTSTATUS returned with the connection kept; otherwise `Complete` either changes nothing (`Invalid_State_Status`) or fails the operation and invalidates the connection, as an abort does |
| `SMB.Core_Resize` | SET_INFO FileEndOfFileInformation lifecycle on an open handle that may write: a size no larger than 2**63 - 1, request construction/signing for a live writable handle only, send acknowledgement and response acceptance; as for `SMB.Core_Query`, `Complete` either succeeds, changes nothing (`Invalid_State_Status`), or fails the operation and invalidates the connection |
| `SMB.Core_Window` | The parts of one `Read` or `Write` that are in flight, the lowest place where an answer fell short, and what comes next: every part inside the call's data, no two in flight overlapping, "wait" only while one is in flight, "finish" only when none is, and then every byte before the call's end has come or been confirmed |
| `SMB.Core_Transfer` | The READ or WRITE for the next part and the answer to one, between `SMB.Core_Window`, `SMB.Engine` and the packets: each request names its part's offset and length, a WRITE carries that part's bytes of the caller's array, an answer is taken for the part whose request it answers, a READ's bytes go to that part's place and no other byte of the array changes, and after an answer that is not accepted nothing is pending or in flight; each request is for the call's file, which is open on the share whose TreeId the request has |
| `SMB.Core_Request` | The header and signature of a request whose body is in place, shared by `SMB.Core_Query`, `SMB.Core_Resize` and `SMB.Core_Transfer`: the header fields written from the engine's expectation, only the signature field changed by signing, and zeros there when the request is not signed |
| `SMB.Core_Connection` | Bounded NEGOTIATE, TREE_CONNECT, TREE_DISCONNECT, and LOGOFF lifecycle; request construction/signing, send acknowledgement, response correlation, receipt consumption, and phase-specific transitions; an SMB 3.1.1 NEGOTIATE with negotiate contexts, a negotiated dialect of 3.1.1, or 2.1 only when it was offered, and AES-GMAC signing only when it was offered; a TREE_CONNECT or TREE_DISCONNECT that leaves the other shares and their files as they were, and a share that is gone after its TREE_DISCONNECT, whatever the server answers |
| `SMB.Engine` | Phases, pending requests, signed final-response acceptance (HMAC-SHA256 for SMB 2.1, AES-128-CMAC or AES-128-GMAC, as negotiated, with the derived key for 3.1.1), the response to a logon in one round (Kerberos), read first and accepted when its signature is right under the key its own token brought, the negotiated dialect, cipher, signing algorithm and preauth hash, 3.1.1 encryption (cipher keys, a nonce counter that advances once per sealed request and never wraps, and acceptance of decrypted responses only), SMB 2.x async-interim correlation, single-use response receipts and handle identity/lifetime; the credit count (one on connection, each request's charge spent, each response's grant added up to 8,192), a READ's charge of one credit per 64 KiB, only with SMB2_GLOBAL_CAP_LARGE_MTU, no request that the credits on hand do not pay for, some left after every accepted response but a LOGOFF's, unless another request is in flight, and message ids that advance by the charge; up to 32 READs and WRITEs in flight, parked when they have been sent and recalled by the MessageId of a response: their MessageIds all differ, only a READ or WRITE begins beside them, and an answer is taken only for a request in flight, and only once; up to 64 shares, each with a TreeId of its own, and the share of each open file: every request for a share is for the current one and has its TreeId, a request for a file begins only while the file's share is the current one, and another share can become that only when nothing is under way |

Supported response bodies are parsed in the core after header/correlation and
required signature validation. The response to a Kerberos logon is the one
exception: its token brings the key for its signature, so the body and the
token are read first, and `Engine.Accept_Logon` reads the packet again once the
signature is verified. A successful final Session Setup of an NTLM logon also
needs the server-to-client SPNEGO MIC. (A Kerberos logon offers no other
mechanism whose choice a MIC would protect, and ignores one.) The first
unsigned challenge cannot authenticate a connection. CREATE and CLOSE state
updates are coupled to the matching receipt; malformed responses invalidate the
engine and its handles. A CLOSE frees the handle's place when it succeeds, and
when the server refuses it because the file is closed already or its share has
ended (`Core_Protocol.Means_Closed`). A TREE_DISCONNECT ends its share in the
engine, with the files on it, whatever the server answers. So does a new share
that gets the same TreeId, because the server must have ended the older one.
Core procedures return
status values for malformed input. Inputs must meet documented **resource/array
bounds**, not an assumption that a peer packet is well formed. The transport caps
received allocations before invoking the core. Public CREATE/CLOSE paths use
`SMB.Core_Client` for packet construction, signing and request lifecycles, and
`Read` and `Write` use `SMB.Core_Window` and `SMB.Core_Transfer`.
Authentication sequencing, challenge-token ownership, session-key installation,
and completion based on the Engine's signed response receipt are in the proved
core. The facade supplies entropy and clock input, pumps socket frames,
translates exceptions, and closes the transport when the engine is invalidated.

`SMB.Core_Window` owns the progress of one `Read` or `Write`. There is no copy
of the data: a WRITE's bytes go from the caller's array into the request, and a
READ's from the verified packet to their place in the caller's array. Each part
has at most 960 KiB, and the credits on hand pay for it. After a short or an
empty answer the call goes on from the first missing byte, unless the file ends
there; the function `Read` ends there in any case. What the parts behind that
place bring does not count. The facade is trusted to send each request before it
parks it, to pass on each packet as it came, to set the receive deadline again
after each final response, and to end the connection when a call is left with a
request under way, for example because its task is aborted (`Transfer_Guard`).

Reserved fields in NEGOTIATE, TREE_CONNECT, READ, ERROR, CLOSE, TREE_DISCONNECT
and LOGOFF are ignored as required for SMB 2.1. Except for the unsigned NEGOTIATE
response, their bytes remain covered by response MAC verification. No zero-value
property is claimed for these ignored fields. The details that an ERROR can have,
in the form of SMB 3.1.1's error contexts or not, are not looked at either.
Unsupported CLOSE and CREATE flags remain rejected. A CREATE's flag for a
reparse point says that the server has followed it. If the request was for the
link itself, as all requests with DELETE access are, that counts as a malformed
response, and nothing is removed or renamed. A server that follows the link and
does not say so, as Samba 4.20 and 4.21 do, goes unnoticed: that it opens what
it was asked for is trusted, as it is for every path. An uncertain send/receive
or malformed response aborts the Engine state without retry; the facade closes
its transport. The adapter still owns socket I/O, forwarding the
exact returned packet slice, allocation, exception translation and public
container lifetime. The directory coordinator owns the QUERY_DIRECTORY
sequence, restart flag, bounded 64-KiB validated page snapshot, entry cursor,
and page/entry limits. It validates and copies each page before parsing entries
from the owned snapshot. A listing over a limit, or with a name that is not
UTF-16, fails without invalidating the Engine. Every other failure to prepare
or complete a query, to take an entry, or to complete a CREATE or CLOSE leaves
the Engine disconnected. That is proved, except for calls in the wrong order
(`Invalid_State_Status`), and the facade relies on it. `List_Directory`
pumps socket frames and extracts owned UTF-16 names; decoding, dot-entry
filtering, the refusal of names with `/` or `\` in them, vector insertion,
folder lifetime, and cleanup remain trusted facade responsibilities.

`SMB.Client` disposition and rename paths now use the separate
`SMB.Core_Client.Metadata_Operation` lifecycle for SET_INFO request construction,
signing, response validation, and receipt consumption. `Execute_Metadata`
remains a trusted socket pump; path validation and UTF-16 conversion,
allocation, temporary-handle lifetime, cleanup, and exception/NTSTATUS
translation stay in the facade. Engine access flags do not prove DELETE
authorization, and no server-side effect, rollback, or exactly-once guarantee
is claimed. The public `Open_File`, `Close`, `Make_Directory`, `Remove_File`,
and `Remove_Directory` wrappers use typed CREATE/CLOSE/SET_INFO flows while
retaining trusted path and object-lifetime orchestration.

`Authenticate_Kerberos` alternates `SMB.Core_KDC.Put_Request` and
`Take_Answer`, each time over a new connection to the KDC, until the exchange
has a ticket for the server. `SMB.Core_Logon` then builds the one
SESSION_SETUP request and takes its response. The proof covers each of these
steps and the order that the exchange allows. That the facade sends every
request to the right peer, passes on the whole answer and stops at the first
failure is trusted and tested, as is what the exception's message says. That
the checks on the answers are the right ones is tested, not stated, against a
client in Python and against Samba.

`Query_Information` uses the `SMB.Core_Query.Query_Operation` lifecycle in
the same way. `Complete`'s postcondition proves that a successful query
leaves the share connected and the handle unchanged, and that on
STATUS_SUCCESS the result is the FileNetworkOpenInformation at the
response's OutputBufferOffset, whose OutputBufferLength is exactly 56 and
which lies inside the packet after the fixed part. Any other outcome either
changes nothing and reports `Invalid_State_Status` (the operation was not in
flight) or fails the operation with the connection invalidated, so no
response is taken without those checks. The socket pump, the copy
into the public record, and `To_Time`'s calendar arithmetic (in
`Ada.Calendar`) are trusted facade code.

The connection lifecycle uses the separate `SMB.Core_Connection` operation
coordinator for bounded NEGOTIATE, TREE_CONNECT, TREE_DISCONNECT, and LOGOFF
construction, signing, response validation, receipt handling, and Engine
transitions. `Execute_Connection` is the trusted socket pump. OS socket setup,
entropy, share-path validation/encoding, allocation, exception handling, and
public facade correctness remain outside the proof. TREE_DISCONNECT and a
successful LOGOFF use the Engine transitions performed by response acceptance.
A valid NTSTATUS error consumes one receipt and preserves the connection
context, but for the answer to a TREE_DISCONNECT, which always ends the share.
Malformed or uncertain responses invalidate local state. No remote rollback or
exactly-once behavior is claimed.

SMB 3.1.1 is negotiated by default. `Core_Connection.Prepare_Negotiate` sends
`SMB.Core_Negotiate.Request`, which offers 3.1.1 (and 2.1 only when the caller
allows it) with a preauth integrity context (SHA-512 and a fresh salt), a
signing context (AES-CMAC, and AES-GMAC after it only when the caller allows
it) and an encryption context (AES-128-GCM, AES-128-CCM, AES-256-GCM,
AES-256-CCM). `Complete`'s postcondition proves
that a successful NEGOTIATE leaves the Engine on 3.1.1, or on 2.1 only when 2.1
was offered, and that it signs with AES-GMAC only when AES-GMAC was offered;
a 3.1.1 response must pass `Check_Response_Contexts`. The
connection starts the preauth integrity hash with the request and response,
and `Core_Client` extends it with the SESSION_SETUP messages up to the final
request. After writing that request's header, `Core_Client` derives the
3.1.1 signing key with `SMB.KDF` through `Engine.Derive_SMB3_Keys`,
whose postcondition states the key and that nothing else in the Engine
changes. From then on requests that are not encrypted are signed with the
negotiated algorithm,
AES-128-CMAC or AES-128-GMAC (`Engine.Current_Signing`, HMAC-SHA256 unless
3.1.1 was negotiated), and the Engine accepts a signed response only if its
MAC under that key and algorithm verifies, including the final SESSION_SETUP
response. The proof does not show that the GMAC nonce follows MS-SMB2
3.1.4.1. The unit tests and the comparison with Python's `cryptography`
share the client's reading of it, so the evidence is the servers': a Samba
that still has AES-GMAC verifies the client's GMAC-signed requests and signs
its responses (run by hand, as CI's Samba no longer has it), and Windows
Server 2025, which chose AES-GMAC while the client offered it first, signed
the final SESSION_SETUP response, which the client verified (with encryption
on, it verifies none of the client's signatures). Nor does anything here
detect a server that signs two messages under one GMAC nonce
(CVE-2026-126983), which is why the caller must ask for AES-GMAC. The NTLM
session key still keys the SPNEGO mechanism-list MIC. The proof does not
show that the hash covers exactly the messages MS-SMB2 3.2.5.2 and 3.2.5.3
list, or that the derived key matches Windows'; the Microsoft test vectors
in the unit tests and the 3.1.1 runs against Samba and against Windows
Server 2025 supply that evidence.

With a cipher negotiated, `Derive_SMB3_Keys` also derives the encryption and
decryption keys and sets the nonce counter to 1, which its postcondition
states (`Engine.Cipher_Key`: 32 bytes with L = 256 under an AES-256 cipher,
16 bytes with L = 128 and 16 zero bytes otherwise; the signing key is
always L = 128), and `Mark_Authenticated` turns encryption on. For a Kerberos
logon, `Accept_Logon` does and states all of this in one step. From then on:

* `Engine.Seal_Request` seals each request with `SMB.Core_Transform.Seal`.
  Its postcondition proves that the request goes out under the nonce
  `Counter_Nonce (Next_Nonce'Old)`, that the counter advanced by exactly one
  and changed nothing else, and that a counter at `QWord'Last` fails with
  `Counter_Exhausted` instead of wrapping. The counter is written only by
  `Initialize`, `Invalidate` (which also clear the keys and stop
  encryption), `Derive_SMB3_Keys` and `Accept_Logon` (with new keys) and
  `Seal_Request`, and the engine refuses to derive keys twice. So no nonce
  repeats under a key; this whole-program step is reviewed, not proved.
* `Engine.Unwrap_Response` decrypts a received frame in place with
  `SMB.Core_Transform.Unwrap`. It needs a request that is pending or in
  flight, and it fails on a plaintext frame or any transform check,
  invalidating the engine and zeroing the bytes after the header.
* `Accept_Response` and `Inspect_Interim_Response` take only a response that
  `Unwrap_Response` decrypted while encryption is on, and consume that mark.
  Their postconditions state this, and that only a successful LOGOFF ends
  encryption or moves the nonce counter. No signature in a decrypted
  response is read, whatever its SIGNED flag says (Microsoft's examples
  clear the flag; Samba copies the request's): the AEAD tag authenticated
  it.
* `Initialize` and `Invalidate` state that the cipher keys are zero, the
  counter is 0 and encryption is off.

The "no nonce repeats" argument assumes that the engine state is not copied
and restored, which would replay a counter. `Engine_State` is a private,
non-limited type (the contracts compare states and use `'Old`), but the
public `SMB.Client.Connection` that holds it is limited.

The request inside a transform is not signed as well: the tag of the
transform header covers all of it. `Begin_Request` decides that, and the
contracts of the coordinators say that a request after the logon has the
signed flag exactly when the engine does not encrypt. The unit tests check it
for every command, and the proxy of the Samba tests for every encrypted
request it relays. MS-SMB2 (3.2.4.1.1 with 3.2.5.3.1) asks for a signature as
long as the server has not marked the session as encrypted; the Linux and
Samba clients leave it out whenever they encrypt, and so does this one. A
session the server marks encrypted is accepted only when a cipher was
negotiated. A share it marks so is connected without one, too, but then no
request for a file begins on it (`Engine.Can_Open_Files`).

Once the engine encrypts, the facade passes every frame to `Unwrap_Response`
before anything else reads it, and seals every request through `Seal_Request`.
Otherwise it sends a request after the logon only if it has the signed flag.
These are trusted adapter steps, as the forwarding of the exact packet slice
already is.

For authenticated LOGOFF, TREE_DISCONNECT, CREATE, CLOSE, READ, WRITE,
QUERY_DIRECTORY, QUERY_INFO, and SET_INFO commands, the Engine records a nonzero AsyncId
only after validating the correlated `STATUS_PENDING` header and bounded ERROR
body. The interim is intentionally not signature-verified as required by SMB2;
it does not create a receipt, expose its status, or advance transfer progress.
The matching async final is validated and signature-verified over the original
received bytes before parsing. A missing interim, changed AsyncId, mismatched
request/session correlation, or invalid final signature fails closed and
invalidates local handles. This behavior does not authenticate an unsigned
interim.

The facade remains synchronous. `Read` and `Write` have up to 32 requests in
flight, every other operation has one. One absolute receive deadline covers all
interim frames and the next final response; an interim does not renew it. The
engine counts credits: one on connection, each request's charge spent, each
response's grant added (an interim's too), up to 8,192. It begins a request
only if the count covers the charge, which is one credit, or up to fifteen for
a READ or WRITE with SMB2_GLOBAL_CAP_LARGE_MTU. A response, interim or final,
may grant none while some are left or another request is in flight. Otherwise it
ends the connection, because nothing could be sent after it. So the count is
positive after every response that the engine accepts, except a LOGOFF's and
those before the last one of a `Read` or `Write`. An async final must grant
none. Grants in responses that are not authenticated (an interim under signing
alone, the unsigned NEGOTIATE and first SESSION_SETUP responses of SMB 2.1) are
counted as they are, so an on-path attacker could inflate the count and get the
connection dropped: a denial of service, which it could cause anyway.
Async NEGOTIATE, SESSION_SETUP, and TREE_CONNECT, compounds, cancellation and
transport timing guarantees are outside this proof boundary.
Normative references and observed validation results are listed in the
[proof report](proof-report.md#smb-21-asynchronous-interim-responses).

The transport's real `Read_Exact`, `Write_Exact`, and `Send_Frame` paths use
`SMB.Core_Transport`. The core builds the native `Ada.Streams` array directly,
binding every payload byte and all four TCP prefix bytes to the input packet.
Receive copying accepts only a positive count within both the supplied native
chunk and the destination's remaining capacity. It preserves previous bytes
and the unused tail; rejected counts change neither the buffer nor progress.
Write progress accepts only a last index within the current unsent slice and
computes the cumulative offset without resending a confirmed prefix. Core
resource bounds allow the 1-MiB packet plus its four-byte prefix and nonzero
array lower bounds. This is not a proof of the socket result itself: the
adapter must supply the actual returned index and valid initialized bytes.
Socket pumps, retry decisions, deadlines and exception cleanup remain trusted.

Prefix-processing loop invariants in `Core_Transport` and `Core_Text`, and the
invariants of the loops over `SMB.Engine`'s tables, use runtime assertion
policy `Ignore`, so that no step reads a growing prefix or a whole table again.
So does the ghost code of `Core_Transfer.Prepare_Read` and `Prepare_Write`.
This does **not** remove any of it from GNATprove: the initialization and
preservation of the invariants are proved, as specified by
[AdaCore's assertion-policy documentation](https://docs.adacore.com/spark2014-docs/html/ug/en/source/assertion_pragmas.html).
Compiler run-time checks remain enabled in the project builds, and no proof
assumption or check-suppression pragma is introduced. The library build checks
the core's preconditions and the assertions in its code at run time, but not
its postconditions (from 0.5.0 on) and type invariants, which GNATprove proves
([`contracts.adc`](../contracts.adc)), nor the assertions that read a whole
text (`Core_Text`) or belong to a hash's specification (`Crypto`), which are
proved and never run in any build; the test programs compile the same sources
with every contract checked, but for two groups of postconditions, which are
proved and never run. The specifications of the first recurse: the whole-input
postconditions of `Core_Text`'s two converters (`test_suite` checks them on
every short input instead), and those of the `Crypto` body from
`SHA256_Compress` on, of `Crypto`'s hash declarations and of
`Core_Preauth.Update`, whose specifications recurse over a block's schedule
and rounds and over the message (the stack check rejects recursion reachable
from `SMB.Client` in every build). The others speak of every byte of a call
or of a whole packet, and would copy its data: those of the operations of
`Core_Window` and `Core_Transfer`, and of `Core_Request.Finish`.

`Validate_Path` now binds status to the executable `Lexically_Valid_Path`
predicate: empty input is allowed only on request; NUL, colon, leading/trailing
or repeated separators, and exact `..` components are rejected. Success changes
only forward slashes to backslashes, preserving every other byte and its
relative position even with different array lower bounds. Failure clears the
entire output rather than exposing a partial normalized name. Single-dot
components and names merely containing dots retain their existing acceptance.
`Validate_Share` similarly binds status to nonempty input without NUL, colon,
or separators. The path copy's prefix invariant is proved by GNATprove and
locally ignored at runtime to avoid quadratic scans; runtime bounds and
pre/postconditions remain enabled. These are lexical byte rules, not proof of
Unicode conversion semantics, server canonicalization, symlink/DFS behavior,
or filesystem containment.

Public path APIs now complete lexical validation and UTF-16 encoding in their
declaration preflight before entering communication/cleanup handlers.
`Create_Internal` accepts the resulting bounded encoded name instead of
encoding raw input inside an outer operation's handler. Thus local malformed
UTF-8 or encoded-length errors do not accidentally trigger the disconnect
policy for protocol/transport failures during enumeration or rename. Temporary
folder/file acquisition also follows buffer initialization. This is reviewed
and regression-tested native adapter ordering, not an extension of the SPARK
proof or a proof of allocation/exception behavior.

`Connect_Share` likewise validates the share name and encodes the UNC path in
declaration preflight. Local syntax, length or UTF errors preserve the
authenticated/share-connected session and last NTSTATUS; regression tests
also check that an existing handle remains usable. The post-send abort and
disconnect policy is unchanged. This remains native adapter testing, not a
formal proof of the facade's exception semantics.

What a program sees of several shares is native code as well: their names, the
uses that `Connect_Share` begins and `Disconnect_Share` ends, the default
share, and the share that `SMB.Client` selects in the engine before each call.
If it selected a wrong one, no request for an open file would go out, because
the engine knows the file's share. But a call with a path would work on the
wrong share. The tests look for that with files of the same name on two shares,
and `tests/shares_integration.py` compares the TreeId of every request with the
share that it has to be for.

If a task is aborted in such a call, its shares have to be as before the call
or as after it, or only `Disconnect` may work. That test aborts each call once
at every place where the run-time of GNAT 15 or later lets an abort take
effect. The run-time of GNAT 14.2 has more such places. At one of them an abort
can damage the heap: while a vector grows whose elements need finalization,
such as the entries in `List_Directory`.

`Authenticate` similarly invokes `Core_Auth.Validate_Credentials` before
SESSION_SETUP and outside its communication handler when the session is ready
for authentication. That stateless core helper proves run-time safety and
accepted credential size bounds; the existing text converters determine
supported encodings. A local credential rejection leaves the negotiated
connection available for corrected input. Other starting states retain
`Invalid_State` precedence. Server-dependent failures and post-send cleanup
are unchanged. Wrapper ordering, complete Unicode semantics and secure erasure
of credential scratch storage remain outside the proof.

UTF conversion checks capacity for each decoded scalar rather than requiring a
worst-case-size buffer before decoding. Both converters are proved against
`SMB.Spec.Unicode` (The Unicode Standard 16.0, section 3.9): the exact status
(the first failure of a scan from the front), and on success every output
byte; on failure they leave nothing (`Used` 0, the output zero). The public text adapters
check the 1-MiB input bound before allocating worst-case-sized result buffers;
these adapter guards are reviewed/tested rather than GNATprove-verified.

Proof covers language-defined run-time checks, initialization, flow analysis and
the contracts actually written in the source. It does not prove that every
encoded bit matches SMB, or that a hash has the mathematical/security properties
of its standard. Known-answer vectors and interoperation tests supply different
evidence.

## Complete functional specifications

The plan in [platinum-design.md](platinum-design.md) takes the core to SPARK's
Platinum level: every output of every proved subprogram determined by its
postcondition, in terms of ghost specification packages (`SMB.Spec.*`)
transcribed from the standards, which `tests/spec_test.adb` runs on published
vectors and known values and `tests/check_sources.py` keeps independent of the
implementation.

| Specification | Standard | Used by |
| --- | --- | --- |
| `SMB.Spec.Encoding` | MS-SMB2 1.3, MS-DTYP 2.2: little-endian 16-, 32- and 64-bit integers, as sums of bytes times powers of 256 | `Core_Wire`'s integer reads (`Encoded_U16`, `Encoded_U32`, `Encoded_U64` and so `Read_U*` and `Write_U*`), `Header_Nt_Status` |
| `SMB.Spec.SMB2` | MS-SMB2 2.2.1: the SYNC header as a record of its fields, `Is_Sync_Header` (bytes that encode one) and `Request_Header` (a client's own request, 3.2.4.1); 2.2.15, 2.2.19, 2.2.21: the CLOSE, READ and WRITE requests (`Is_Close_Request`, `Is_Read_Request`, `Is_Write_Request`) and this client's READ and WRITE (`Client_Read`, `Client_Write`); 2.2.5, 2.2.9, 2.2.7, 2.2.11: SESSION_SETUP, TREE_CONNECT, LOGOFF and TREE_DISCONNECT, and this client's (`Client_Session_Setup`, `Client_Tree_Connect`); 2.2.13, 2.2.33: CREATE and QUERY_DIRECTORY (`Is_Create_Fields`, `Is_Create_Request`, `Is_Query_Directory_Request`), and this client's (`Client_Create`, `Client_Query_Directory`); 2.2.37, 2.2.39: QUERY_INFO and SET_INFO (`Is_Query_Info_Request`, `Is_Set_Info_Request`, `Client_Query_Info`, `Client_Set_Info`) | `Core_Wire.Initialize_Header`, `Core_Request.Prepare_Header`; `Core_Protocol.Build_Close`, `Build_Read`, `Build_Write`, `Build_Session_Setup`, `Build_Tree_Connect`, `Build_Simple`, `Build_Create`, `Build_Query_Directory`, `Build_Query_Information`, `Build_Disposition`, `Build_End_Of_File`, `Build_Rename`; `Core_Query.Prepare`, `Core_Resize.Prepare` |
| `SMB.Spec.SMB2.Negotiation` | MS-SMB2 2.2.3, 2.2.3.1, 2.2.3.1.1, 2.2.3.1.2, 2.2.3.1.7: the NEGOTIATE request's fields and dialects (`Is_Negotiate_Request`), negotiate contexts and their alignment (`Is_Negotiate_Context`, `Context_Data`, `First_Context`, `Next_Context`), the preauth integrity, encryption and signing contexts; 3.2.4.2.2.2: this client's request (`Client_Negotiate`, `Client_Dialects`, `Is_Client_Negotiate_Request`) | `Core_Negotiate.Request` |
| `SMB.Spec.SMB2.Transform` | MS-SMB2 2.2.41: the TRANSFORM_HEADER's fields but the Signature (`Is_Transform_Header`), the nonce's length for each cipher (`Nonce_Size`); 3.1.4.3: the header a sender builds (`Client_Transform`) | `Core_Transform.Seal` |
| `SMB.Spec.Unicode` | The Unicode Standard 16.0, section 3.9: scalar values (D76), UTF-8 (D92, Tables 3-6 and 3-7), UTF-16 (D91, Table 3-5); a string's run of valid UTF-8 sequences and its UTF-16 (`Valid_UTF8_Run`, `UTF16_Run_Size`, `UTF16_Run_Byte`, `Is_UTF16_Run`), and the other way (`UTF16_Length`, `UTF16_Scalar`, `UTF8_Byte`, `Valid_UTF16_Run`, `UTF8_Run_Size`, `UTF8_Run_Byte`, `Is_UTF8_Run`) | `Core_Text.UTF8_To_UTF16`, `UTF16_To_UTF8`, `Validate_UTF16` |
| `SMB.Spec.SHA2` | FIPS 180-4: SHA-256's functions and constants (2.2.2, 4.1.2, 4.2.2, 5.3.3), the padded message and its blocks (5.1.1, 5.2.1), one block's hash computation (6.2.2: `Schedule_Prefix_256`, `Rounds_256`, `Compress_256`) and the digest (`Hash_Blocks_256`, `SHA256`); SHA-512's the same way (4.1.3, 4.2.3, 5.1.2, 5.2.2, 5.3.5, 6.4.2: `Compress_512`, `SHA512`); a model of a message hashed as it arrives for each (`State_256`, `Absorb_256`, `Finish_256`; `State_512`, `Absorb_512`, `Finish_512`), with `SMB.Spec.SHA2.Lemmas` proving that finishing it gives the digest of the message and that two pieces absorbed in turn are the two joined | `Crypto.SHA256`, `Crypto.SHA512` and their contexts (`SHA512_Start`, `SHA512_Update`, `SHA512_Finish` against the model in the public contract), `Core_Preauth.Update` |
| `SMB.Spec.MD5` | RFC 1321: the padding and length (3.1, 3.2), the buffer (3.3), the auxiliary functions, T table and 64 operations (3.4: `Operation`, `Operations`, `Compress`), the digest (3.5: `Digest_Of`, `MD5`); a model of a message hashed as it arrives (`State`, `Absorb`, `Finish`), with `SMB.Spec.MD5.Lemmas` as for SHA-256 | `Crypto.MD5` and its context (`MD5_Compress`, `MD5_Start`, `MD5_Update`, `MD5_Finish`) |
| `SMB.Spec.MD4` | RFC 1320: steps 1 to 3 as RFC 1321's (`SMB.Spec.MD5`), its three rounds of 48 operations (3.4: `Operation`, `Operations`, `Compress`), the digest (`MD4`) | `Crypto.MD4` |
| `SMB.Spec.FSCC` | MS-FSCC 2.4.11, 2.4.14, 2.4.42.2, 2.4.34: FileDispositionInformation, FileEndOfFileInformation, FILE_RENAME_INFORMATION_TYPE_2 and FileNetworkOpenInformation's size, with their classes; 2.1.2.1, 2.4.22, 2.6: which entry of a listing is a link (`Is_Link`) | `Core_Protocol.Build_Disposition`, `Build_End_Of_File`, `Build_Rename`, `Build_Query_Information`, `Rename_Information_Length`, `Parse_Directory_Entry`; `Core_Query.Prepare`, `Core_Resize.Prepare` |

Where each unit stands, from the survey at 0.4.0 and the phases since:

* **Complete already:** `Core_Framing`, `Core_Transport`, `Core_Clock`; the
  path and share validators of `Core_Text`; the integer readers and
  writers of `Core_Wire`.
* **Complete against a specification:** `Core_Text.UTF8_To_UTF16` and
  `UTF16_To_UTF8` (exact status, the first failure of a scan from the
  front; on success the whole output against `SMB.Spec.Unicode`, on
  failure nothing; their postconditions are proved and not run, and
  `test_suite` checks them on every short input, see phase 4 in the
  handover), and `Validate_UTF16` (its verdict against the same); the
  header writers,
  `Core_Wire.Initialize_Header` and `Core_Request.Prepare_Header` (exact
  status; on success the 64 bytes are the header `SMB.Spec.SMB2` gives, the
  rest of the packet unchanged; on failure nothing changed); the CLOSE, READ,
  WRITE, SESSION_SETUP, TREE_CONNECT, LOGOFF, TREE_DISCONNECT, CREATE,
  QUERY_DIRECTORY, QUERY_INFO and SET_INFO (disposition, end of file,
  rename) builders of
  `Core_Protocol` (exact status and `Used`; on success the request
  `SMB.Spec.SMB2` gives, with the SET_INFO information `SMB.Spec.FSCC`
  gives, and every byte after it zero, the bytes the standards leave open
  stated as this client's; on failure the whole buffer zero); the 3.1.1
  NEGOTIATE request, `Core_Negotiate.Request` (every byte, against
  `SMB.Spec.SMB2.Negotiation`); the transform header `Core_Transform.Seal`
  writes (every byte but the Signature, against `SMB.Spec.SMB2.Transform`;
  the Signature and the encrypted message are phase 6's); the requests
  of `Core_Query.Prepare` and `Core_Resize.Prepare` (every byte but the
  Signature), and the READ and WRITE of `Core_Transfer.Prepare_Read` and
  `Prepare_Write` (the same, with the WRITE's data from the caller's array).
* **Fields stated, gaps left:** `Core_Wire.Validate_Header` (phase 7), the
  header copies and packet matchers in `Core_Client` and
  `Core_Connection` (phase 9), `Parse_Response` of `Core_Protocol`, the
  header checks of `Core_Transform.Unwrap` and `Core_Negotiate`'s
  response checks (phase 7), and the failure statuses and responses of
  `Core_Query` and `Core_Resize` (phases 7 and 9).
* **Complete against a specification, with the digest:** `Crypto.MD4` and
  `Crypto.MD5` (the digest is `SMB.Spec.MD4`'s and `SMB.Spec.MD5`'s; the
  MD5 context and compression function against the model inside the
  unit; `test_suite` checks the digests on 606 calls), `Crypto.SHA256`
  and `Crypto.SHA512` (the digest is `SMB.Spec.SHA2`'s of the message),
  the public SHA-512 context (`SHA512_Start`, `SHA512_Update`,
  `SHA512_Finish`, against the model) and `Core_Preauth.Update` (the new
  value is `SHA512` of the previous one and the message); inside the unit
  the SHA-256 context against the model and the compression functions
  against `Compress_256` and `Compress_512`. These postconditions are
  proved and not run; `test_suite` checks the digests, the public
  context's states and the preauth step against the specification on
  604 and 34,793 calls.
* **Outputs not stated:** every MAC, cipher and derived key (`Crypto`'s
  HMACs, `AES` and its modes, `KDF`, `SHA1`,
  `Kerberos_Crypto`), what `Core_DER` and `Core_Kerberos` read and write, the
  signatures (`Core_Wire`'s `Sign`,
  `Compute_Signature` and `Verify_Signature` and their SMB 3.1.1 forms,
  `Core_Request.Finish`) and `Core_Wire.GMAC_Nonce`,
  and `Core_Auth`'s NTLMv2 response, Type 3 message
  and session key.
* **Partial frames over large state:** `Engine`, `Core_Connection`,
  `Core_Client`, `Core_KDC`, `Core_Logon`.

## Remaining non-SPARK code: complete subprogram inventory

These bodies are **not** GNATprove-verified. Their correct use of the core is a
trusted assumption checked by review and tests. The facade still owns operation
sequencing and buffer copying; calling it just an OS syscall shim would
understate this boundary.

`SMB.Clock.Current_Filetime` now calls `SMB.Core_Clock` for all calendar,
seconds-of-day and subsecond arithmetic. The core accepts Gregorian dates in
1601..9999, seconds in 0..86400 and ticks in 0..9999999, rejects invalid parts
before arithmetic, and binds successful output to the explicit signed-64-bit
FILETIME formula. The fractional contract proves the floor interval, including
the last nanoseconds before a new second; it never rounds up to 10000000 ticks.
The build explicitly requires `Duration'Small = 1ns`. A leap-second flag from
Ada.Calendar is normalized by adding one second, as before (86400 maps to the
next day). No validation of historical leap-second dates, OS clock correctness,
or monotonicity is claimed. Clock retrieval, UTC splitting and exception dispatch
remain trusted.

| Package | Subprograms | Trusted responsibility |
| --- | --- | --- |
| `SMB.Transport` | `Wait_For`, `Read_Exact`, `Write_Exact`, `Connect`, `Send_Frame`, `Receive_Frame`, `Close`, `Is_Open` | GNAT sockets/selectors, nonblocking I/O, deadlines, allocation/initialization, slice dispatch, retry and exception cleanup. Native frame copying and progress use `Core_Transport`; frame type/length use `Core_Framing`. DNS resolution is outside the deadline. |
| `SMB.Heap_Owner` | `Release`, `Finalize` | Frees the heap buffers and coordinators of `SMB.Client` and `SMB.Transport` when their subprogram is left, also by an exception, and the engine's state with its `Connection`. Erases authentication requests, the state of a Kerberos logon and the engine's state first. Ada finalization and deallocation are trusted. |
| `SMB.Clock` | `Current_Filetime` | OS calendar retrieval/UTC splitting, core dispatch and exception translation; date/seconds/subseconds arithmetic uses `Core_Clock` |
| `SMB.NTLM` | `Negotiate_Token`, `Authenticate` | Allocation, `Core_Auth` dispatch and exceptions |
| `SMB.Text` | `Check`, `Output_Capacity`, `To_UTF16LE`, `From_UTF16LE`, `NTLM_Username` | Public input-limit checks before multiplication/allocation, allocation/exception adapters to `Core_Text` |
| `SMB.Wire` | `Check`, `U16`, `U32`, `U64`, `Put_U16`, `Put_U32`, `Put_U64`, `Initialize_Header`, `Validate_Header`, `Sign`, `Verify_Signature` | Public exception adapters to `Core_Wire` |
| `SMB.Client` | `Slice`, `Encode_Name`, `Decode_Name` | Allocation, checked copying/slicing and text-container conversion |
| `SMB.Client` | `Last_NT_Status`, `Last_Unverified_Authentication_Status`, `Last_Kerberos_Error`, `Is_Connected` | Accessors to engine state or facade diagnostics |
| `SMB.Entropy`, `SMB.Client` | `Generate`, `Get_Entropy` | Unix `GNAT.OS_Lib` or Windows BCryptGenRandom OS binding, ABI and OS CSPRNG or caller-provided callback; no deterministic fallback |
| `SMB.Client` | `Clear_State`, `Clear_State_Preserving_Status`, `Require_Status`, `Require_Transfer_Status`, `Require_Authentication_Status`, `Cleanup_Close`, `Finalize` | Cleanup and exception/NTSTATUS translation; finalization cannot report exceptions |
| `SMB.Client` | `Check_Handle`, `Validated_Path`, `Require_Relative_Share` | Core dispatch for handle/path validation and error translation |
| `SMB.Client` | `Disposition_Value` | Public enum mapping |
| `SMB.Client` | `Create_Internal`, `Close_Internal` | Socket send/receive orchestration around the typed coordinator, exact returned packet slicing, status/exception translation and abort cleanup |
| `SMB.Client` | `Read`, `Write`, `Read_Data`, `Start_Transfer`, `Run_Transfer`, `Transfer_Guard`'s `Finalize` | The loop around `SMB.Core_Transfer`: it sends each request before it parks it and passes on each packet as it came; allocation, the receive deadline, exception/NTSTATUS translation, and the end of the connection when a call is left with a request under way |
| `SMB.Client` | `Authenticate` | I/O pump for `SMB.Core_Client` authentication steps; caller/OS entropy, clock input, exception/NTSTATUS translation and transport cleanup |
| `SMB.Client` | `Authenticate_Kerberos`, `Ask_KDC`, `Require_Progress`, `Meaning`, `Another_Realm` | I/O pump for `SMB.Core_KDC` and `SMB.Core_Logon`: a connection to the KDC for each request, under the connection's timeout; caller/OS entropy, clock input, the message for each failure, exception translation and transport cleanup |
| `SMB.Client` | `List_Directory` | Trusted folder lifetime and cleanup, UTF-16 decoding, dot-entry filtering, the refusal of names that are paths, the copy of each entry's fields, such as `Is_Link`, vector allocation/insertion, exception translation and socket pumping around the typed directory coordinator. |
| `SMB.Client` | `Open_File`, `Close`, `Make_Directory`, `Remove_File`, `Remove_Directory` | Public wrappers over typed CREATE/CLOSE/SET_INFO flows; path validation/conversion, local object and temporary-handle lifetime, cleanup, and exception/NTSTATUS translation remain trusted. |
| `SMB.Client` | `Connect`, `Connect_Share`, `Disconnect_Share`, `Disconnect`, `Execute_Connection` | Trusted OS socket/entropy setup, share path encoding, exact returned packet slicing and socket pumping, exception/NTSTATUS translation, the order of CLOSE, TREE_DISCONNECT and LOGOFF, which goes on after an error, and transport cleanup. |
| `SMB.Client` | `Begin_Use`, `Connect_New`, `End_Share`, `Log_Off`, `Place_Of`, `Same_Name`, `Is_Replaced`, `Use_Share`, `Use_Share_Of` | The names and the uses of the connected shares, the default share, and the choice of the current share before each call |
| `SMB.Client` | `Set_Size` | Trusted SET_INFO socket orchestration around `SMB.Core_Resize`, cleanup and exception/NTSTATUS translation. What the server does to the file, such as filling an extension with zeros, is outside the proof. |
| `SMB.Client` | `Query_Information`, `To_Time` | Trusted QUERY_INFO socket orchestration, the copy of the proved result into `File_Information`, cleanup, and exception/NTSTATUS translation; `To_Time`'s FILETIME arithmetic and range checks, and `Ada.Calendar` itself. The times and sizes are what the server reports. |
| `SMB.Client` | `Execute_Metadata`, `Set_Disposition`, `Rename` | Trusted SET_INFO socket orchestration, path validation and UTF-16 encoding, allocation, temporary-handle lifetime, cleanup, and exception/NTSTATUS translation. DELETE authorization and server-side disposition/rename effects are outside the proof. |

Tests and the example are outside the proof project. Their successful execution
does not make the above bodies formally verified.

## Preconditions and non-claims

* Calls allocating owner IDs (including `Client.Connect` for different
  connections) must be externally serialized. Each connection is single-task-at-
  a-time; connection/handle objects are limited and not copyable. No concurrency
  proof is claimed.
* GNAT/GNATprove, SMT solvers, Ada runtime, compiler translation, OS socket,
  clock and entropy behavior, available stack/heap, and adapter conformance are
  trusted. A finite resource bound does not guarantee allocation will succeed.
* Stack usage is outside GNATprove's scope. `make stack-check` sums the largest
  static frame chain below each public `SMB.Client` subprogram from GCC
  call-graph data (GNAT runtime frames and the indirect entropy callback are
  not counted) and enforces 256 KiB per call (the largest is `Authenticate` at
  about 225 KiB), both for the library build and for the build that checks
  every contract at run time (`-XADASMB_CONTRACT_CHECKS=all`), the latter
  without inlining. `Core_Auth` writes the SPNEGO wrapping and the NTLMv2 blob
  in place and computes HMAC-MD5 over the challenge, the blob and the
  Type1/Type2/Type3 messages incrementally, so no stack frame on the NTLM path
  grows with the server's challenge or target information. Postconditions keep
  pre-state values as `F (State)'Old` rather than `F (State'Old)`, so the
  runtime check stores a function result instead of a copy of the whole engine
  state; only two-state relations and `State = State'Old` copy it. In a build
  without inlining, which shows each subprogram's own frame, the check also
  rejects runtime-sized frames in `SMB.Client` and `SMB.Transport` other than
  those sized by host, path, name or exception-message strings: frame-,
  packet-, transfer-, request- and directory-sized buffers there are
  heap-allocated and held by `SMB.Heap_Owner` owners, which free them on every
  exit path, the directory listing result is built on the secondary stack, and
  sockets are read in 16-KiB chunks. The secondary stack (unconstrained
  function results such as received frames and directory listings) is not
  counted; on the native GNAT 14.2 runtime it grows from the heap, and a
  100,000-entry listing (about 3.2 MB) returned this way succeeded in a task
  with a 256-KiB stack. `Connection` keeps the engine's state on the heap for
  this: with a component whose type has an invariant, as the state's has, GNAT
  would copy such a result into the frame of the caller. The check compiles a
  program that keeps results (`tests/result_caller.adb`) and accepts only
  frames of a fixed size. SHA-256 and HMAC-SHA256 absorb input in 64-byte
  blocks, and `Core_Wire.Verify_Signature` feeds the response to an incremental
  HMAC in three pieces (before, zeroed, after the signature field) instead of
  copying it; the check also requires those frames, the MD5/HMAC-MD5 frames and
  `Core_Auth.Authenticate`, `Process_Target_Info` and `Build_Type3` to stay
  fixed-size, because the peer chooses those lengths (for responses, before the
  signature is known to be valid).
* The function `Read` is capped at 1 MiB, `Write` and the procedure `Read` at
  2**31 - 1 bytes, what they have in flight at 32 requests and 7.5 MiB, each wire
  READ or WRITE at 960 KiB, the credits counted at 8,192, encoded names at
  65,534 bytes, open handles at 256, directory pages at 4,096 and directory
  entries at 100,000. Exhaustion is reported, not wrapped.
* For each request, one absolute receive deadline covers interim frames and the
  final response. `Read` and `Write` have one for the next final response to any
  of their requests in flight. Timeout/backpressure behavior is tested, not
  proved.
* Cryptographic hardness, generated machine code's timing/side-channel resistance,
  secure key erasure, FIPS certification, complete SMB conformance, all servers
  and all Windows versions/configurations are not established. Where the code
  sets a key or a password to zero that nothing reads any more, a
  `pragma Inspection_Point` keeps the optimizer from dropping that. Not every
  secret is cleared: `Core_Auth.Authenticate` leaves the password in UTF-16 and
  the keys that it derives on the stack, and the one-shot operations on AES
  (`MAC`, `Seal`, `Open`) leave their key schedule there. Nothing clears the
  copies that the compiler makes in registers and stack frames.
* The SET_INFO coordinator proves bounded disposition/rename body construction,
  signed command-17 request framing, validated response correlation and
  single-use receipt consumption while preserving validated file/directory
  handle identity. The facade pump remains trusted. Integration demonstrates a
  remote rename effect even when a deliberately malformed signed response
  causes local `Protocol_Error` and disconnect; rollback and exactly-once
  semantics are not claimed.
* No `Assume`, `False_Positive`, or SPARK-off body substitutes for proof.
  `make prove` uses checks-as-errors. GitHub Actions runs the builds, unit,
  conformance and transport tests (Linux and Windows), the Samba
  integration test (Linux) and the same integration client against the
  Windows runner's own SMB server (SMB 3.1.1 with encryption required under
  each of the four ciphers, SMB 2.1, both also with few credits, and Kerberos)
  on pushes to `main` and pull requests, and the full proof weekly and on
  demand; see `.github/workflows`.
* Mutation testing (AdaMutant, configured in `adamutant.toml`) measures how
  much of the executable library code the unit and conformance tests
  constrain. It mutates only executable code, not contracts or ghost code, and
  runs `test_suite` and the conformance tests of the mutated unit, so a mutant
  that only an integration test would catch is reported as surviving.
  The socket facade (`SMB.Client`, `SMB.Transport`), which only integration
  and socket tests exercise, is left out for that reason. It says nothing
  about the proofs.

## Unverified authentication diagnostics

`Core_Client.Unverified_Authentication_Status` is a read-only SPARK helper. It
requires the current sent authentication context, matches the unsigned response
header against the pending request, parses the error body and returns only an
error-severity NTSTATUS (or zero). Its contract establishes bounded access and
correspondence to the packet status, not authenticity. It never creates a receipt,
changes Engine state or marks a session authenticated. Normal `Complete_Authenticate`
still rejects the response and invalidates keys/state. The trusted facade saves
the hint separately across that failure cleanup and labels the exception text
"unverified". `Last_NT_Status` semantics and all signature/MIC requirements remain
unchanged. Connect/Disconnect clear the hint. This is not a verified server error.

`Last_Kerberos_Error` is another such hint: the number in the KRB-ERROR with
which the KDC or the server ended `Authenticate_Kerberos`, or zero. RFC 4120 has
no key for these errors. The NTSTATUS with which a KDC explains its error
becomes the hint above, and so does that of a server which refuses the logon
without a KRB-ERROR. Neither the errors nor their absence ever make
a logon succeed: for that, `SMB.Core_KDC` needs an answer under a key that comes
from the password, and `SMB.Core_Logon` a signature under the new session key.

The Windows OS binding is outside SPARK, like the Unix entropy adapter. The source
audit permits only that named `BCryptGenRandom` import rather than permitting
foreign calls throughout the protocol/crypto implementation.
