# AdaSMB

English | [日本語](README.ja.md)

AdaSMB is a synchronous SMB 3.1.1 (dialect `0x0311`) and SMB 2.1 (`0x0210`)
client library implemented with only GNAT's regular Ada runtime. It is not a sample that merely builds SMB
packets: it implements logons with NTLMv2 and Kerberos, signed and encrypted
sessions, file I/O and directory operations.

## Scope

* SMB 3.1.1 by default, over TCP port 445 (the API can change the port).
  `Connect (..., Dialects => SMB_311_Or_21)` also offers SMB 2.1, which an
  active attacker can then force by stripping 3.1.1 from the request; with
  the default `SMB_311_Only`, a server that selects 2.1 is refused.
  `Negotiated_Dialect` reports the outcome. The 3.1.1 negotiation is
  protected by its SHA-512 preauth integrity hash.
* SMB 3.1.1 encryption with AES-128-GCM, AES-128-CCM, AES-256-GCM or
  AES-256-CCM, whichever the server chooses from the four the client offers
  (in that order), whenever the server negotiates a cipher: every request
  after authentication, the share's
  TREE_CONNECT included, is sealed in a transform header under a nonce
  from a counter that never repeats, and every response must arrive sealed
  and pass its tag check, or the connection is torn down. `Is_Encrypted`
  reports it, and `Connect (..., Require_Encryption => True)` refuses a
  server that negotiates no cipher (or 2.1). A server that wants the
  session or share encrypted is accepted only with a cipher. CI runs the
  integration client with encryption against Samba, there also with each
  AES-256 cipher as the only one allowed, and against the Windows runner's
  own SMB server (Windows Server 2025) with each of the four ciphers in turn
  as the only one allowed. `Negotiated_Cipher` reports the cipher. The
  signing key is AES-128 under every cipher.
* NTLMv2 (`Authenticate`) or Kerberos (`Authenticate_Kerberos`), both inside
  SPNEGO. The caller chooses, and neither falls back to the other. NTLMv2 takes
  only ASCII user names, because the library does not carry the complete
  Windows upper-case table for Unicode; Kerberos takes any. All strings are
  UTF-8. File names, and with NTLMv2 the password, the domain and the server's
  name, are converted strictly to UTF-16LE, including surrogate pairs for
  non-BMP characters.
* A logon says for which server it is meant: `cifs/` and the host given to
  `Connect`. With NTLMv2 a Windows server can check that
  (`SmbServerNameHardeningLevel` 1 or 2), so that nobody can pass on to it a
  logon for another server. It then takes its computer name and its addresses,
  but refuses an alias, and without a domain it refused its DNS name, too. For
  such a host, `Service_Host` gives the computer name. A server in a domain has
  not been tried.
* Kerberos logs on accounts of an Active Directory domain, with a password and
  the account's name or its user principal name (`alice@example.com`). The
  library gets the tickets itself, over TCP port 88, from the domain controller
  that the caller names or from the first address of the domain's DNS name.
  * For a user principal name the domain controller has to confirm the request
    (RFC 6806 11), as Samba and Windows Server 2025 do. Such a logon has been
    tried with Samba only.
  * Only AES is used (encryption types 17 and 18). Both the user's account and
    the server's need an AES key. In a Windows domain, an account that needs no
    preauthentication also has to be marked for AES
    (`msDS-SupportedEncryptionTypes`).
  * The ticket is for `cifs/` and the host given to `Connect`, and the server
    has to prove that it can open it. If the domain does not know that name,
    because it is an address or an alias, `Service_Host` gives the server's
    real one.
  * The client's clock need not be right.
  * The session ends with the ticket: by default after ten hours, and after
    four for members of Protected Users. From then on operations raise
    `SMB.NT_Status_Error`, and `Last_NT_Status` is
    `SMB.Status_Network_Session_Expired`. The caller then has to call
    `Disconnect`, connect again and log on again.
  * Someone who can record the logon can try to guess the password offline, as
    with NTLMv2. The design's
    [security notes](docs/kerberos-design.md#security-notes) say what else
    somebody on the network can do.
  * Keytabs, ticket caches, certificates, and servers in another domain than
    the user's are not supported.
  * CI logs on to a Samba domain controller that refuses NTLM, and to a Windows
    server with tickets that the test makes. Another test, outside CI, logs on
    to a Windows Server 2025 domain controller in a virtual machine.
* SMB signing is required for the final Session Setup response and for all
  unencrypted traffic after it. SMB 3.1.1 signs with AES-128-CMAC under a
  key derived (SP 800-108) from the session key and the session's preauth
  integrity hash; SMB 2.1 verifies the first 16 bytes of HMAC-SHA256 under
  the session key. A frame that fails signature verification or carries a
  wrong correlation number tears the connection down.
  Signing detects tampering; only encryption hides file contents.
* AES-128-GMAC signing is offered only when the caller allows it:
  `Connect (..., Signing => AES_CMAC_Or_GMAC)` offers AES-CMAC, then
  AES-GMAC, the server chooses, and `Negotiated_Signing` reports the
  algorithm. Only a server that accepts nothing but AES-GMAC needs it.
  AES-GMAC takes its nonce from the message number, and a server can use a
  number twice under one key, which lets an attacker on the network forge
  signatures
  ([CVE-2026-126983](https://www.samba.org/samba/security/CVE-2026-126983.html));
  Samba has removed it. Releases 0.3.0 and 0.4.0 always offer AES-GMAC, and
  offer it first.
* A connection can have up to 64 shares at once, see
  [Several shares](#several-shares).
* One operation at a time. Connections and handles are not thread-safe. Calls
  to `Connect` on different connections must also be serialized by the caller,
  because they share the allocation of owner IDs. Handles record a monotonic
  integer owner ID, an epoch and an open ticket, and foreign, stale or closed
  handles are rejected before any network I/O. So are shares that are no
  longer connected or belong to another connection.
* `Query_Information` asks the server for an open file's size, allocation
  size, attributes and four times (FileNetworkOpenInformation, through a
  handle of any access mode), and `List_Directory` returns the same times
  for each entry. Times are FILETIMEs as the server sends them;
  `To_Time` converts one to `Ada.Calendar.Time`. `Set_Size` truncates or
  extends a file opened for writing (FileEndOfFileInformation).
* A Windows server follows a junction by itself. A symbolic link it leaves to
  the client, and AdaSMB does not follow it: the operation raises
  `SMB.NT_Status_Error` with the status 16#8000_002D#
  (STATUS_STOPPED_ON_SYMLINK). Samba follows its links by itself. (In releases
  up to 0.6.0 the connection ends at a junction.)
* `Remove_File`, `Remove_Directory` and `Rename` work on a link or a junction
  itself and leave what is behind it. `Rename` is for files and for links to
  files: for a directory it raises `SMB.NT_Status_Error`. (Samba 4.20 and 4.21
  remove or rename what is behind a link all the same. So do later versions if
  the share has `wide links = yes`.)
* **A program that copies a whole tree must look at `Is_Link`** of each
  `Directory_Entry` and leave out every entry where it is true, also files. A
  symbolic link on a Windows server cannot be opened. Behind a junction there
  are files of another place, or the way leads round in circles. Samba does not
  say what is a link: there `Is_Link` is false, so the program should also have
  a limit for how deep it goes.
* **A program that deletes a whole tree must not go through links**, or it
  deletes files of another place. So it calls `Remove_Directory` for each
  directory first, also for the one in which it begins (unless that is the
  share itself, which cannot be removed). The call removes an empty directory,
  and a link or a junction itself. The program goes into the directory only if
  the call fails with the status 16#C000_0101# (STATUS_DIRECTORY_NOT_EMPTY).
  When it has deleted what the directory has in it, it calls `Remove_Directory`
  once more. If that fails with the same status, there is something that the
  server does not list, and the program has to give up.
  * If the first call fails with 16#C000_0103# (STATUS_NOT_A_DIRECTORY), there
    is a link on a Samba server, or, where the program begins, perhaps a file.
    `Remove_File` removes it.
  * Samba before 4.22 does not tell, and later versions do not if the share has
    `wide links = yes`. There the program also deletes the files behind links.
  * This does not help if somebody else can change the tree at the same time.
* The connection stays open after an error that the server reports for a file,
  a directory or a share. It also does when `List_Directory` raises
  `SMB.Protocol_Error`: for a name that is not UTF-16 or has `/` or `\` in it,
  and for more than 100,000 entries (`.` and `..` included). An invalid
  response, a broken connection and a timeout end it; `Is_Connected` tells. To
  connect again after an error, call `Disconnect` first: as long as the
  connection is open, `Connect` raises `SMB.Invalid_State`.
* Frames are limited to 1 MiB. With a server that supports
  SMB2_GLOBAL_CAP_LARGE_MTU (Windows and Samba do), one READ or WRITE can
  carry up to 960 KiB on up to fifteen credits, as far as the server's
  MaxReadSize or MaxWriteSize and the credits it has granted allow;
  otherwise a request carries at most 64 KiB.
  Received offsets, lengths and their sums are range-checked. SMB1, SMB 3.0 and 3.0.2, compression, compound requests
  and guest/null fallback are not implemented.
* `Read` and `Write` send up to 7.5 MiB, in at most 32 requests, before the
  first answer has come. That makes large transfers faster, most of all over a
  line with a long round trip, but only if a call has enough to send: give it
  8 MiB or more at a time. `Write` and the procedure `Read` take data of any
  length, the function `Read` at most 1 MiB.
* A `Write` that fails may have written any part of its data, also parts that
  lie behind a missing one. To go on after an error, start again at the
  `Offset` of that call, and do not take the file's size for what has arrived.
* `Connect`'s `Timeout_Seconds` bounds sending each whole request and the wait
  for each whole response, either of which may be 960 KiB, so on a link slower
  than about 1 Mbit/s raise it. `Read` and `Write` wait that long for the next
  answer, whichever it is. A server that works on all their requests at the
  same time has to manage up to 7.5 MiB within the limit: with the default of
  10 s, about 800 KB/s.
* Stack usage is outside the proofs. The state of a `Connection` (about
  14 KiB, with its keys) and the buffers for frames, transfers, requests and
  directory listings live on the heap, and the socket is read 16 KiB at a time.
  Response signature verification and NTLM authentication compute
  HMAC-SHA256 / HMAC-MD5 incrementally in 64-byte blocks and copy no
  peer-sized data onto the stack. `make stack-check` checks that the worst-case
  stack use of each public API (a static estimate that excludes the GNAT
  runtime) stays within 256 KiB (the largest is `Authenticate`, about
  225 KiB). Call the library from a thread or task with a stack of at least
  1 MiB.

The public API is synchronous. `Read` and `Write` can have several requests in
flight, and every other operation sends one at a time. After
authentication, LOGOFF, TREE_DISCONNECT, CREATE, CLOSE, READ, WRITE,
QUERY_DIRECTORY, QUERY_INFO and SET_INFO handle SMB 2.x `STATUS_PENDING`
interim responses
and the matching async final responses. As the specification says, interim
responses are not signature-checked; only their correlation with the request,
a non-zero AsyncId and the mandatory fields of the ERROR body are checked. An
interim response is never taken as success, authenticated data or an NTSTATUS.
The final response is signature-checked as usual over the original bytes
received. On an encrypted session the interim and the final response must
both arrive encrypted, and the tag of each is checked instead of a
signature. References to the official specification and the verification
results are in the
[proof report](docs/proof-report.md#smb-21-asynchronous-interim-responses).

The server's grants are counted, and a request is sent only if the credits on
hand pay for it. Each request but NEGOTIATE asks for what it costs and for what
the count then lacks to 128, or for one credit if it lacks nothing. A response
may grant none as long as some are left or another request is in flight.
Otherwise it ends the connection, because nothing could be sent after it. The
final response after an interim one must grant none. Interim responses do not
extend the wait: there is one absolute receive deadline, set when the request
has been sent, and with several in flight again after each final response. Async
responses to NEGOTIATE, SESSION_SETUP and TREE_CONNECT, compound requests and
cancel are out of scope.

"Pure Ada" means that the implementation is written in Ada and links no C
crypto library or `libsmbclient`; it does not refer to the Ada package
property `pragma Pure`. The library depends on GNAT.Sockets, GNAT.OS_Lib and
GNAT's regular runtime. The default entropy source is `/dev/urandom` on Unix
and `BCryptGenRandom` (the OS standard CSPRNG) on Windows. Only the Windows
build links `bcrypt`, to obtain OS random numbers, and calls it directly from
an Ada OS adapter. Hashes, HMAC, NTLM, Kerberos and SMB signing remain pure Ada. The
existing entropy callback of `Connect` can still be used. When the CSPRNG
fails, the library fails closed and does not fall back to another source. The
project is experimental.

On Windows the adapter is selected automatically from `OS=Windows_NT`. For
cross builds, pass `-XADASMB_OS=Windows_NT` or `-XADASMB_OS=Unix` explicitly in
addition to the compiler's target.

An unsigned final authentication failure is also rejected and the connection
closed, but an error that matches the request and is well formed can be
diagnosed through `Last_Unverified_Authentication_Status` and the exception
message. This is a **claim by an unauthenticated peer**. It is kept apart from
`Last_NT_Status` and is never used to decide that authentication succeeded or
to retry automatically. The value 0 means no diagnosis; `Connect` and
`Disconnect` clear it.

After `Authenticate_Kerberos`, `Last_Kerberos_Error` has the number of the
error with which the domain controller or the server refused the logon, and
the exception's message says what it means: 24 is a wrong password, and 7 a
server that the domain does not know under that name. A domain controller can
add an NTSTATUS, for example for an account that is locked out. Then
`Last_Unverified_Authentication_Status` has it, and the message gives the reason
if it is [one that the library knows](docs/kerberos-design.md#errors). None of
this is authenticated either.

## What SPARK covers

The crypto computations, UTF conversions, authentication (NTLMv2, Kerberos,
SPNEGO), parsing and building of SMB headers, operation bodies and frames,
transfer progress, and state and handle management that the public API actually
uses are in the SPARK core. The proofs are not about a separate model. What is
proved is the absence of run-time errors and the stated boundary and state
contracts.

The real `SMB.Client` paths for CREATE and CLOSE go through the
typed coordinator in `SMB.Core_Client`. The core builds complete packets from
the Engine's request expectations, signs those that will not be encrypted, and
accepts a response only after the send has been confirmed.
For `Read` and `Write`, `SMB.Core_Window` keeps the parts of a call and says
what comes next, and `SMB.Core_Transfer` builds the request for a part and
takes its answer. What is proved there: every part lies inside the call's data,
and no two in flight overlap. A WRITE carries its part's bytes of the caller's
array. An answer is taken only for a request in flight, only once, and for its
own part. A READ's bytes go from the verified packet to that part's place and
change no other byte of the caller's array. A `Write` ends without an error
only after the server has confirmed every byte. A `Read` has every byte before
its result's end, and the procedure ends early only where the file does. The
engine counts the credits each response grants and each request spends, and
begins no request that the credits on hand do not pay for.
On an uncertain send or receive
or an invalid response, the Engine is invalidated without a retry and the
facade closes the Channel. Socket I/O, transfer of the returned slices,
allocation, exception handling and container lifetime are trust boundaries.
Authentication, directory enumeration and DISPOSITION/RENAME also go through
typed cores, as do QUERY_INFO in `SMB.Core_Query`, setting a file's size
in `SMB.Core_Resize` and the Kerberos logon in `SMB.Core_KDC` and
`SMB.Core_Logon`, and
`SMB.Core_Connection` manages the state updates of connect, share connect and
disconnect from requests and responses.

The socket path uses `SMB.Core_Transport`, which proves the bytes of the whole
frame in the native array actually sent, the copy of partial receives that
keeps the data already received, and the remaining slice and progress of
partial sends. The meaning of the byte counts returned by the OS, the socket
loops, the deadlines, and allocation, initialization and exception handling
are not proved.

The calendar calculation of the FILETIME passed to authentication and its
truncation to 100 ns units are proved in `SMB.Core_Clock`. Reading the OS clock
and splitting UTC time are trust boundaries.

For relative paths and share names, the string-level rejection rules, the
exact separator conversion on success and the clearing of the output on
failure are also under contract. This does not prove what a path means on the
server, such as link resolution or Unicode normalization.

The call order, buffer allocation and exception handling of the public
`SMB.Client`, the sockets, OS random numbers and clock, the runtime and memory
allocation remain trust boundaries. **This does not mean that unconditional
safety of the whole public API, cryptographic security or full SMB conformance
has been proved.** Proof results and commands to reproduce them are in
[`docs/proof-report.md`](docs/proof-report.md), and every non-SPARK part and
assumption is listed in [`docs/assurance.md`](docs/assurance.md).

## API and build

The main API of `SMB.Client` is `Connect`, `Authenticate` or
`Authenticate_Kerberos`, `Connect_Share`, `Open_File`, `Read`, `Write`,
`Close`, `Query_Information`, `Set_Size`, `List_Directory`, `Make_Directory`,
`Remove_File`, `Remove_Directory`, `Rename`, `Disconnect_Share` and
`Disconnect`. Paths are relative to the share; absolute paths, `..` escapes and
embedded NULs are rejected.

### Several shares

The procedure `Connect_Share` connects the default share, and a call with a
path is for that one. There is also a function `Connect_Share`. It returns a
`Share`, which each of these calls takes in front of the path. This copies a
file from one share to another. (For large files, a buffer of 8 MiB on the heap
is faster, as in [the example](example/smb_example.adb).)

```ada
declare
   use type SMB.QWord;
   Source : constant SMB.Client.Share :=
     SMB.Client.Connect_Share (Client, "projects");
   Target : constant SMB.Client.Share :=
     SMB.Client.Connect_Share (Client, "backup");
   From : SMB.Client.Handle :=
     SMB.Client.Open_File (Client, Source, "plan.txt");
   To : SMB.Client.Handle :=
     SMB.Client.Open_File
       (Client, Target, "plan.txt", SMB.Client.Write_Only,
        SMB.Client.Create_Or_Truncate);
   Data : SMB.Bytes (0 .. 65_535);
   Count : Natural;
   Offset : SMB.QWord := 0;
begin
   loop
      SMB.Client.Read (Client, From, Offset, Data, Count);
      exit when Count = 0;
      SMB.Client.Write (Client, To, Offset, Data (0 .. Count - 1));
      Offset := Offset + SMB.QWord (Count);
   end loop;
   SMB.Client.Close (Client, To);
   SMB.Client.Close (Client, From);
   SMB.Client.Disconnect_Share (Client, Target);
   SMB.Client.Disconnect_Share (Client, Source);
end;
```

* Source and target must not be the same file, or `Create_Or_Truncate` empties
  it before the first `Read`.
* Each `Connect_Share` begins a use of the share, and needs a
  `Disconnect_Share` of its own. So two parts of a program can use the same
  share without knowing of each other. The client connects it only once, and
  disconnects it when its last use ends. It treats two names as the same share
  if they differ only in the case of the letters A to Z.
* When the last use of a share ends, the files that are still open on it are
  closed.
* `Disconnect_Share` does nothing if there is nothing left to end. So a program
  can call it in any order, and also after an error.
* If the server refuses a share, `Connect_Share` raises `SMB.NT_Status_Error`.
  It raises `SMB.Protocol_Error` for a printer, for named pipes (`IPC$`), and
  for a share that must be encrypted when the connection is not. The connection
  and its other shares stay.
* The server can end a share while it is in use, for example when an
  administrator removes it. Then every call for it raises
  `SMB.NT_Status_Error`, and `Last_NT_Status` is
  `SMB.Status_Network_Name_Deleted`. The other shares go on. To use the share
  again, call `Disconnect_Share` and then `Connect_Share`. Look at
  `Last_NT_Status` before that, because `Disconnect_Share` sets a new one.
* There is one default share at a time. It can also be connected with the
  function, as another use.
* All shares of a connection have the same user. Another user needs another
  connection.
* `Disconnect` closes the files that are still open, disconnects every share
  and logs off. So does the end of the `Connection`'s scope.

### Build and tests

You need GNAT, GPRbuild and GNU Make. Time conversion requires GNAT's
`Duration` with a 1 ns step, and a runtime with a different precision is
rejected at compile time.

```sh
make build                  # static library build/lib/libsmb.a
make test                   # crypto, wire, UTF-8/UTF-16 and SPNEGO tests, then spec_test
make unicode-test           # all Unicode scalars against Python's standard codecs
make ntlm-test              # NTLM challenge handling and authentication output
make ntlm-client-test       # Authenticate over sockets, with a server in Python
make crypto-test            # hashes and HMAC against OpenSSL / Python
make aes-test               # AES-128 and AES-256 against Python's cryptography package
make cmac-test              # AES-128-CMAC against Python's cryptography package
make ccm-test               # AES-CCM (128- and 256-bit keys) against Python's cryptography package
make gcm-test               # AES-GCM (128- and 256-bit keys) against Python's cryptography package
make kdf-test               # SMB 3.1.1 key derivation against Python's cryptography
make sha1-test              # SHA-1, HMAC-SHA1 and PBKDF2 (for Kerberos) against Python's hashlib
make kerberos-crypto-test   # Kerberos' AES encryption against Python's cryptography package
make kerberos-message-test  # the messages of a Kerberos logon against an implementation in Python
make kerberos-exchange-test # whole Kerberos logons with a KDC in Python against a client in Python
make kerberos-logon-test    # the SESSION_SETUP of a Kerberos logon and its keys against Python
make kerberos-client-test   # Authenticate_Kerberos over sockets, with a KDC and a server in Python
make signing-test           # SMB 2.1 and 3.1.1 (CMAC and GMAC) signing and tamper rejection against Python
make clock-test             # FILETIME for every day, second and 100 ns fraction
make check                  # warnings as errors and dependency checks (with stack-check)
make stack-check            # worst-case stack use per public API from GCC call graphs
make example                # build/bin/smb_example
make prove                  # needs GNATprove + cvc5/z3/alt-ergo; fails on any unproved check
make prove PROOF_CACHE=dir  # the same, taking unchanged proof goals' results from dir
make prove PROOF_REPORT=statistics  # each check's provers, time and steps (tests/proof_steps.py sums them up)
make transport-test         # TCP fragmentation, send/receive timeouts, disconnects, recovery
make transfer-test          # Read and Write over sockets, with a server in Python
make links-test             # links, listings and refused CLOSEs, with a server in Python
make shares-test            # several shares on one connection, with a server in Python
make integration            # opt-in test that explicitly starts a local Samba
make mutation               # mutation testing of the tests over all of src/*.adb (needs AdaMutant)
make mutation-diff          # the same, only for lines changed since origin/main
```

The test programs, and the library with them, are built with
`pragma Initialize_Scalars` and validity checks (`-gnatVa`). A subprogram that
leaves an output unset then fails the tests in most cases, instead of passing
whenever a stale value happens to be the expected one.

The library build (`smb.gpr`) checks the preconditions and most assertions of
the SPARK core at run time, but not its postconditions: GNATprove proves them,
and as the plan in [docs/platinum-design.md](docs/platinum-design.md)
progresses they state results in terms of specifications that would be
costly to run ([`contracts.adc`](contracts.adc)). The test programs compile
the library's sources with every contract checked (except where a unit turns
a check off itself), and `-XADASMB_CONTRACT_CHECKS=all` gives the library
build the same. `spec_test` runs the specification packages (`SMB.Spec.*`)
on their own, on published vectors and known values.

The library and the test programs are compiled with `-O2`; without it signing
and encryption take about three times as long. To follow the library in a
debugger, add `-cargs:Ada -O0 -g` to the `gprbuild` command of your own
project, which then compiles the library that way too (gprbuild 25 also needs
`-s` to compile it again after a build with other switches).

`make mutation` checks the tests and the proof with
[AdaMutant](https://github.com/gomurin0428/AdaMutant), which must be on `PATH`
(or named with `ADAMUTANT=`), as must GNATprove; AdaMutant builds with Alire
(`alr build`, which brings Libadalang; the first build takes about 20
minutes). It makes one small change at a
time to the library source (an operator, a literal, an attribute, a
condition, or a whole assignment, call, `raise` or `return;` replaced by
`null`), rebuilds `test_suite` and runs it; a
mutant the tests do not notice then goes to GNATprove, which proves the
mutated unit ([`tests/mutant_prove.py`](tests/mutant_prove.py)). A change that
neither notices is a surviving mutant. When `test_suite` misses a mutant of a
unit that a comparison test covers (NTLM, hashes, PBKDF2, AES, AES-CMAC, AES-CCM,
AES-GCM, the key derivation and signing, Kerberos, UTF conversion, the clock),
[`tests/mutant_tests.py`](tests/mutant_tests.py) also runs that comparison test, so only the mutants that every applicable test
misses survive. The unmutated baseline runs every comparison test, so
`make mutation` and `make mutation-diff` need what those tests need, including
Python's `cryptography` package. The contracts, assertions and ghost code in
the bodies are mutated too, an operand of an `and` or an assertion pragma
left out among them: such a mutant that the proof still proves shows a part
of a contract that nothing needs (a postcondition clause no caller uses, an
assertion the proof does not need), or one the body could make stronger.
Before the mutants, AdaMutant proves the units to mutate once more with
GNATprove's proof warnings, and lists where the proof proves anything (a
precondition that is always False, code that is never reached).
`src/smb-client.adb` and `src/smb-transport.adb` are left out:
they need a live server or peer, so only the integration tests and those with
a server in Python exercise them, and those are too slow to run once per
mutant. The settings are in [`adamutant.toml`](adamutant.toml), and the HTML
and JSON reports go to `.adamutant/reports`. [`tests/mutation_survivors.py`](tests/mutation_survivors.py)
lists, for a person to judge, the mutants that neither the tests nor the proof
detected, and those that only the proof detected (candidates for a missing
test), in AdaMutant's groups: confirmed by a counterexample run with the real
code, a contract that says too little, and undecided. Mutants of a contract
are not candidates (no test could detect them), and the places where the
proof proves anything are listed too: both come from AdaMutant's console
output, which [`tests/adamutant_run.sh`](tests/adamutant_run.sh) keeps in
`.adamutant/console.txt`. Undetected mutants do
not fail the run, and nothing is excluded by hand: a mutant whose object code
at `-O2` is unchanged is recognized as equivalent, and the rest are judged in
the pull request. With `PROOF_CACHE=dir`, the mutation targets first prove
the whole project into the cache, and AdaMutant's own cache for each sandbox
starts from it, so that each mutant's proof proves only the goals it
changes. The provers stop at a steps limit (`PROOF_STEPS` in the Makefile,
which `make prove` uses too), so a goal that a mutant breaks fails at the
same point under any load. A mutated unit that also proves at a much lower
limit, with room to spare ([`tests/mutant_low_steps.py`](tests/mutant_low_steps.py)
checks it before each run), has its mutants proved at that limit, where a
broken goal fails sooner; `make prove` is not affected.

`make unicode-test` uses Python 3's standard codecs as an independent
reference and checks all 1,112,063 Unicode scalars except NUL, every
combination of short byte sequences, and composite strings and fixed-seed
inputs. NUL is rejected by SMB policy. This differential test is not a formal
proof of Unicode semantics. Python is used only for testing and is not a
run-time dependency of the library.

`make crypto-test` needs Python 3 and the legacy provider of OpenSSL 3. MD4 is
compared with OpenSSL, and MD5/SHA-256/SHA-512 and HMAC with Python's
`hashlib`/`hmac`, covering block boundaries, long keys, the maximum input
length and differing array lower bounds. These are test-only dependencies. The
test does not prove cryptographic strength or constant-time behavior, and
MD4/MD5 are not recommended for new designs beyond NTLM compatibility.

`make aes-test` needs Python's `cryptography` package, also test-only. It
compares AES-128 and AES-256 encryption, of one block and of four at once, and
decryption on the FIPS 197 examples and SP 800-38A's AES-256 example, and for
each key length on every single-bit key and plaintext, every S-box input and
seeded random blocks. The S-box is computed rather than looked up, so no table
index depends on secret data; that is a coding rule, not a tested or proved
property.

`make cmac-test` compares AES-128-CMAC, the SMB 3.1.1 signing MAC, with the
same package: the RFC 4493 and NIST examples; every length up to five blocks
and the lengths around larger block boundaries up to 4 KiB, under keys that
take every subkey-doubling path; the lengths around 64 KiB and the frame
limit; messages that only the padding tells apart; and seeded random
messages, each one-shot and fed in pieces.

`make ccm-test` compares AES-CCM, an SMB 3.x message cipher, with the
same package's `AESCCM`, always with SMB's 11-byte nonce and 16-byte tag:
the four messages of Microsoft's SMB 3.1.1 encryption examples; every data
length up to five blocks and the lengths around larger block boundaries; the
lengths where the counter and the length field carry, up to the frame limit;
associated data from none to 65,279 bytes; and single-bit changes and seeded
random messages. AES-256-CCM, for which no SMB examples are published, gets
the same kinds of messages under 32-byte keys, fewer of each. Each message
is sealed and opened at several array bounds, and a changed tag or
ciphertext must be rejected with the data zeroed.

`make gcm-test` compares AES-GCM, the SMB 3.1.1 message cipher, with the
same package's `AESGCM`, always with SMB's 12-byte nonce and 16-byte tag:
the four messages of Microsoft's SMB 3.1.1 encryption examples; every data
length up to five blocks and the lengths around larger block boundaries; the
lengths where the counter carries, up to the frame limit; associated data
of every length up to three blocks and some longer; and single-bit changes
and seeded random messages. AES-256-GCM gets test cases 13 to 16 of the GCM
specification and the same kinds of messages under 32-byte keys, fewer of
each. Each message is sealed and opened at several
array bounds, and a changed tag or ciphertext must be rejected with the
data zeroed. GMAC, the SMB 3.1.1 AES-GMAC signing MAC, gets the published
no-plaintext tags of the GCM specification and NIST's CAVP, every message
length up to ten blocks, the lengths around larger block boundaries and the
frame limit, single-bit changes and seeded random messages, each in one
call and fed in whole blocks.

`make kdf-test` compares the SMB 3.1.1 key derivation (SP 800-108 in counter
mode with HMAC-SHA256) with the same package's `KBKDFHMAC`: Microsoft's twelve
published 3.1.1 signing, encryption and decryption keys, all-zero and all-one
inputs, and seeded random session keys and preauth hashes, each under all
three labels, as 16-byte keys and as the 32-byte keys AES-256 needs, the
latter from 32-byte session keys as well.

`make sha1-test` compares SHA-1, HMAC-SHA1 and PBKDF2 with Python's `hashlib`
and `hmac`: the vectors of RFC 2202 and RFC 6070, every message length up to
200 bytes and the lengths around larger block boundaries up to the frame
limit, every length of a derived key, and seeded random passwords and salts.

`make kerberos-crypto-test` compares Kerberos' AES encryption (types 17 and
18, RFC 3962) with AES-CBC from the same `cryptography` package and with
`hashlib`: every key usage, every length of plain text up to 100 bytes and the
lengths around larger block boundaries up to the frame limit, the keys of
seeded random passwords, and n-fold (RFC 3961) for pairs of lengths. A changed
message must be rejected with the data zeroed.

`make kerberos-message-test` compares what a Kerberos logon sends, byte for
byte, with what [`tests/kerberos_reference.py`](tests/kerberos_reference.py)
writes for the same names, keys and tickets, and what the library finds in
the answers with what that script finds. The answers include every truncation
and several changes of every byte of one message of each kind, and seeded
random damage.

`make kerberos-exchange-test` plays whole Kerberos logons with a small KDC and
server in Python ([`tests/kerberos_kdc.py`](tests/kerberos_kdc.py)), which
check the requests as real ones do. It compares every request, the state
after every answer and the session key with a client in Python that follows
the same rules: sound logons, with clocks that are years apart and every kind
of account; logons in which one thing in an answer is wrong; requests that
somebody changes on their way to the KDC; and seeded random damage.

`make kerberos-logon-test` goes on to the SMB server. It compares the
SESSION_SETUP request with one that Python builds, byte for byte. The response
is signed with the key that it brings, and after it the session must have the
same keys as Python's: random logons under SMB 2.1 and 3.1.1 with every cipher
and signing algorithm and with session keys of both lengths. It also takes
responses in which one thing is wrong, and responses with one damaged byte,
which must never lead to a session.

`make kerberos-client-test` puts the same KDC and server behind ports of this
machine and calls `SMB.Client.Authenticate_Kerberos`
([`tests/kerberos_integration.py`](tests/kerberos_integration.py)): sound
logons that go on to a share, and one for each way in which the KDC, the
server or the network can fail, with the message that the caller gets.

`make ntlm-client-test`
([`tests/ntlm_integration.py`](tests/ntlm_integration.py)) calls
`SMB.Client.Authenticate` in the same way. The server knows the password and
compares the client's whole answer to its challenge with Python's, including
the name of the server that the logon is meant for. It also refuses logons.

`make transfer-test`
([`tests/transfer_integration.py`](tests/transfer_integration.py)) calls
`Read` and `Write` in the same way, signed and encrypted. The server holds its
answers back until the client has sent what it should, and never more. Then it
answers in another order, brings fewer bytes, refuses a part, says first that
an answer will take time, grants few credits, lets the file grow or hangs up.
It also sends answers that do not belong there.

`make links-test` ([`tests/links_integration.py`](tests/links_integration.py))
calls the operations that take a path in the same way. The server has symbolic
links and junctions, names that are not UTF-16 or are paths, listings that
fail, and files that it does not close or has closed already. It checks every
request.

`make shares-test`
([`tests/shares_integration.py`](tests/shares_integration.py)) does the same
for several shares on one connection. The server checks for which share each
request is. It refuses shares and ends them, gives the number of one to
another, reports errors while shares are disconnected, hangs up, or says
nothing. The test also aborts each call at every place where that is possible.

The example takes the host, share and path as arguments, but not the
password. It reads the `SMB_USER`, `SMB_DOMAIN` and `SMB_PASSWORD` environment
variables. With `SMB_REALM`, the DNS name of an Active Directory domain, it logs
on with Kerberos instead of NTLMv2; `SMB_KDC` can name the domain controller.
Environment variables may be readable through the process environment, so take
care on shared hosts.

```sh
SMB_USER=alice SMB_PASSWORD='...' SMB_DOMAIN=WORKGROUP \
  build/bin/smb_example 127.0.0.1 public README.txt
SMB_USER=alice SMB_PASSWORD='...' SMB_REALM=example.com \
  build/bin/smb_example files.example.com public README.txt
```

Run `make integration` only on a local Linux machine with root privileges. It
creates a dedicated temporary Samba configuration with its shares and an
`ada_smb_test_only` user (with a known, test-only password), and removes them
at the end. It does not connect to remote hosts. It needs `smbd`, `smbcontrol`,
`smbstatus`, `smbpasswd`, Python 3 and its `cryptography`. It removes and
renames symbolic links of the server, too, and uses several shares on one
connection, 64 at the most, while the server refuses some and ends one. Then it
makes calls for some of them in a random order, and compares how each ends with
a model of the specification. It also runs protocol tests through a local proxy
that alters the server's responses: most of them over SMB 2.1, and over 3.1.1
(the `ADASMB_SMB311_ONLY=1` runs) an altered NEGOTIATE response, which the
preauth integrity hash must expose, and altered READ and WRITE responses that
the proxy signs again with the 3.1.1 key or, when the session encrypts, opens
and encrypts again with its keys. With a Samba that still has AES-GMAC,
`ADASMB_SMB311_ONLY=1 ADASMB_SMB_SIGNING=AES-128-GMAC` limits the server to it
and tests a client that allows it. CI's Samba no longer has it, so CI does not
run this.

`make integration` ends with
[`tests/samba_dc_integration.py`](tests/samba_dc_integration.py), which makes
an Active Directory domain with Samba and logs on to its domain controller with
Kerberos: file operations over SMB 3.1.1 and 2.1, every cipher, other names of
the user and the server, wrong clocks and the errors of the KDC. The domain
lives in network, mount and process namespaces of its own, so nothing of it is
left, and the machine's own Samba is not touched. On Ubuntu it needs the
packages `samba-ad-dc`, `samba-ad-provision`, `samba-dsdb-modules`,
`samba-vfs-modules`, `winbind` and `faketime` as well.

[`tests/windows_integration.py`](tests/windows_integration.py) runs the same
integration client against the Windows SMB server of the machine it runs on. It
is meant for a disposable Windows machine where it runs as an administrator,
such as the CI runner, and refuses to start unless `ADASMB_WINDOWS_SERVER=1` is
set. It adds shares, a shared printer and the local account `adasmb_test_only`,
with a random password that it generates and never prints. For the runs it
changes which dialects and ciphers the server allows and how many credits it
grants, and lets it require NTLM signing and SMB signing and check for which
server a logon is meant. It also makes junctions, symbolic links and a name
that is not UTF-16, and checks what each operation does with them. It uses
several shares on one connection, while the server refuses some and ends one,
also with calls in a random order.
Then it gives the machine a Kerberos realm and a new computer password
(`ksetup`) and logs on with tickets that it makes itself. It needs Python's
`cryptography`. At the end it removes the account, the shares and the printer
and restores the settings. This stays:

* what `ksetup` has changed: the realm, the mapping of its users to local
  accounts, the workgroup's name and the computer's password. NTLM logons to
  the machine then have to name a domain.
* the firewall's rules for file and printer sharing, which Windows switches on
  when it gets a new share. With them other computers can reach its shares.
* the printer's driver, with the share `print$` that Windows makes for it.
* the services Server and Print Spooler, which the script starts if they do
  not run.

[`tests/windows_dc_integration.py`](tests/windows_dc_integration.py) logs on to
a domain controller with Windows Server 2025: file operations over SMB 3.1.1
and 2.1, every cipher, all kinds of accounts and names, the errors of the KDC, a
server that refuses NTLM and the end of a ticket. CI does not run it. It makes
the domain controller itself, in a virtual machine (QEMU) that reaches no other
computer, from Microsoft's
[evaluation ISO](https://www.microsoft.com/en-us/evalcenter/download-windows-server-2025):

```sh
python tests/windows_dc_integration.py MACHINE --iso FILE --accept-license
python tests/windows_dc_integration.py MACHINE
```

The first command installs Windows into the new directory `MACHINE` and then
runs the tests, the second only runs them, on a copy that is thrown away.
`--accept-license` means that you accept Microsoft's licence terms: nobody sees
the question during the installation. Microsoft lets the machine run for ten
days. The test needs QEMU, OpenSSH's client, Python's `cryptography`, 10 GB of
disk space besides the ISO, 4 GB of memory, and the Windows Hypervisor Platform
or KVM; only the former has been tried.

## CI

GitHub Actions (`.github/workflows`) runs the following. The toolchain (GNAT
16.1.0, gprbuild 26.0.1 and gnatprove 16.1.0) is installed with Alire 2.1.1
(`alr` is checked against the release's SHA-256, and the installation is
cached).

* `ci.yml` (pushes to main, pull requests and manual runs; not run for
  documentation-only changes)
  * Linux: `make check` (including `stack-check`), `make test`, the comparison
    tests, `make transport-test`, `make ntlm-client-test`,
    `make kerberos-client-test`, `make transfer-test`, `make links-test`,
    `make shares-test`, and on the disposable VM the Samba integration test and
    the Kerberos logons to a Samba domain controller
  * Windows: build with warnings as errors, source and stack checks, unit
    tests, the integration client against the runner's own SMB server (SMB
    3.1.1 with a cipher negotiated, the same with AES-GMAC signing allowed, SMB
    2.1, then SMB 3.1.1 with encryption required under each of AES-128-GCM,
    AES-128-CCM, AES-256-GCM and AES-256-CCM as the only cipher allowed; SMB
    2.1 and encrypted 3.1.1 once more with at most 16 credits; the server is
    set to require NTLM signing and SMB signing in all but the first), links
    and several shares on the same server over SMB 3.1.1 and 2.1, the same
    server checking for which server a logon is meant, and with Kerberos
    tickets that the test makes, the comparison tests, the TCP transport test,
    the NTLM and Kerberos client tests and the tests of `make transfer-test`,
    `make links-test` and `make shares-test`
  * macOS (ARM64): build with warnings as errors
  * Pull requests only: the full proof into the proof cache, which must pass,
    then mutation testing of the `src/*.adb` lines the pull request changes,
    with the tests and then the proof; the undetected mutants, and those only
    the proof detects, are listed in the job summary for the pull request to
    judge
* `mutation.yml` (every Saturday 18:00 UTC, which is Sunday 03:00 JST, and
  manual runs): the full proof into the proof cache, then mutation testing of
  all of `src/*.adb` with the tests and the proof, split over eight jobs of
  about the same number of mutants. The reports are kept as artifacts.
* `proof.yml` (after each merge into main, every Sunday 18:00 UTC, which is
  Monday 03:00 JST, and manual runs): the full proof with `make prove`, with
  GNATprove's proof cache (`--memcached-server=file:...`) kept between runs, so
  that goals that did not change are not proved again: on unchanged sources the
  proof took 7 seconds instead of 67 minutes. GitHub stops scheduled runs in
  repositories without activity for 60 days.

## Protocol references

Signing follows
[MS-SMB2 signing](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/a3e9ea1e-53c8-4cff-94bd-d98fb20417c0):
HMAC-SHA256 over the whole SMB2 message with the signature field zeroed. The
NTLMv2 NTOWFv2, response and session base key follow
[MS-NLMP NTOWFv2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/5e550938-91d4-459f-b67d-75d70009e3f3),
and the timestamp, zero LM response and MIC/AV flags follow
[MS-NLMP timestamp and MIC](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/c0250a97-2940-40c7-82fb-20d208c71e96).
Kerberos follows [RFC 4120](https://www.rfc-editor.org/rfc/rfc4120), its AES
encryption [RFC 3962](https://www.rfc-editor.org/rfc/rfc3962), the token
[RFC 4121](https://www.rfc-editor.org/rfc/rfc4121) and
[RFC 4178](https://www.rfc-editor.org/rfc/rfc4178), and the session's keys
[MS-SMB2 3.2.5.3.1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/7fd079ca-17e6-4f02-8449-46b606ea289c).
These links do not widen the implemented scope above.

See [`docs/protocol.md`](docs/protocol.md) (in Japanese) for the detailed state
transitions, rejected inputs and limitations, and
[`docs/assurance.md`](docs/assurance.md) for what SPARK covers and what is
unproved.

An Ada project uses the client by referring to the library from its GPR
project:

```gpr
with "/path/to/AdaSMB/smb.gpr";
project Example is
   for Source_Dirs use ("src");
   for Main use ("client.adb");
end Example;
```

The project needs no language switch: Ada 2012, GNAT's default, will do.

## Alire

The Alire crate is named `smb` ([`alire.toml`](alire.toml)) and is published
in the Alire community index. Add it to a project as a dependency with:

```sh
alr with smb
```

Builds through Alire require GNAT 14 or later and set `ADASMB_OS` to
`Windows_NT` or `Unix` according to the OS. No Alire crate configuration files
(`config/`) are generated.

## License

Dual-licensed under `MIT OR Apache-2.0`; you may use it under either license.
See [`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE) for the
texts.
