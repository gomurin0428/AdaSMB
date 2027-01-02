# Handover

State of the SMB 3.1.1 work at release 0.7.0, for whoever picks it up. Fold what
stays useful into the other documents, and delete this file, once it is out
of date.

## Where things stand

* 0.1.0 (SMB 2.1) is released and on Alire as the crate `smb`. 0.2.0 (SMB
  3.1.1 with signing and encryption) is tagged `v0.2.0` with a GitHub
  release and on the Alire index (alire-project/alire-index#2340, merged
  on 2026-11-14). 0.3.0 (the AES-256 ciphers and AES-GMAC signing) is
  tagged `v0.3.0` with a GitHub release and on the Alire index
  (alire-project/alire-index#2357, merged on 2026-11-16).
* After 0.3.0 the maintainer approved three pieces, in this order: file
  information (`Query_Information`, #134, and `Set_Size`, #135), reads and
  writes larger than 64 KiB per request (#137 and #138), and teaching the
  adversarial proxy SMB 3.1.1 (#142 and #144). With all three done, the
  maintainer asked on 2026-11-18 for 0.4.0, on the Alire index too: it is
  tagged `v0.4.0` with a GitHub release (#146) and on the Alire index
  (alire-project/alire-index#2375, merged on 2026-11-20).
* On 2026-12-30 the maintainer asked for 0.5.0, on the Alire index too, so
  that the crate's users get AES-GMAC signing only when they allow it
  (#172) and can log on to an old Samba without a DNS domain (#173). It
  also has the rename fix for Windows Server (#153) and SPARK Platinum as
  far as the hashes (#149 to #171). It is tagged `v0.5.0` with a GitHub
  release (#174) and on the Alire index (alire-project/alire-index#2575,
  merged on 2026-12-30). A project that has `smb = "~0.4.0"`, which is what
  `alr with smb` wrote, does not get it with `alr update` until it changes
  that line.
* The same day the maintainer declined a 0.4.1 with only the fixes and
  asked for more features instead, before the rest of SPARK Platinum. The
  first is Kerberos, after [kerberos-design.md](kerberos-design.md), which
  the maintainer approved that day.
* On 2026-12-31 the maintainer asked for 0.6.0, on the Alire index too, so
  that the crate's users get Kerberos (#175 to #189), NTLMv2 logons that name
  their server (#190) and the faster transfers (#191 to #195). It is tagged
  `v0.6.0` with a GitHub release (#197) and on the Alire index
  (alire-project/alire-index#2579, merged on 2026-12-31). A project that has
  `smb = "~0.5.0"` has to change that line to get it.
* On 2027-01-02 the maintainer asked for 0.7.0, on the Alire index too: several
  requests in flight (#200 to #205) and several shares per connection (#206 to
  #211). The review of its notes found a small mistake, which #213 repairs.
  It is tagged `v0.7.0` with a GitHub release (#212) and on the Alire index
  (alire-project/alire-index#2584, merged on 2027-01-02). A project that has
  `smb = "~0.6.0"` has to change that line to get it.
* The work toward 0.2.0 followed [smb3-design.md](smb3-design.md); read it
  first. The maintainer approved its decisions:
  * SMB 3.1.1 only (no 3.0 or 3.0.2).
  * 3.1.1 is required by default. The client offers 2.1 only when the
    caller explicitly allows it, because offering both lets a
    man-in-the-middle strip 3.1.1.
  * The client encrypts whenever the server supports a cipher, and a
    "require encryption" option refuses servers that do not.
  * AES-128 only in 0.2.0; AES-256 is offered since #130.
  * Out of scope: compression and multichannel. AES-GMAC signing, READs and
    WRITEs above 64 KiB and Kerberos, first out of scope, came in with #132,
    #137 and #138, and #175 to #180 and #183.
* Phase status (the phases are listed in the design document):

| Phase | Item | State |
| --- | --- | --- |
| 1 | Design document | merged (#101) |
| 2 | SHA-512 | merged (#112) |
| 2 | AES-128, encryption direction | merged (#113) |
| 2 | AES-128-CMAC | merged (#114) |
| 2 | SP 800-108 KDF (counter mode, HMAC-SHA256) | merged (#115) |
| 2 | AES-128-CCM | merged (#118) |
| 2 | AES-128-GCM | merged (#119) |
| 3 | 3.1.1 negotiate contexts (`SMB.Core_Negotiate`) | merged (#120) |
| 3 | Preauth integrity hash (`SMB.Core_Preauth`) | merged (#121) |
| 3 | AES-CMAC message signing in `SMB.Core_Wire` | merged (#122) |
| 3 | Engine: 3.1.1 negotiation, keys, CMAC signing, dialect policy | merged (#123) |
| 4 | Transform header (`SMB.Core_Transform`) | merged (#124) |
| 4 | Engine: encryption keys, nonce counter, encryption policy | merged (#125) |
| 5 | Windows server interop (`tests/windows_integration.py`) | merged (#126) |
| 5 | Release 0.2.0 (`alire.toml`, tag, GitHub release) | merged (#127) |
| after 0.2.0 | AES-256 primitives (`SMB.AES`, CCM, GCM, `SMB.KDF.Derive_256`) | merged (#129) |
| after 0.2.0 | AES-256 in negotiation, the transform and the engine | merged (#130) |
| after 0.2.0 | AES-GMAC signing (GMAC, the signing context, the engine) | merged (#132) |
| after 0.2.0 | Release 0.3.0 (`alire.toml`, tag, GitHub release) | merged (#131) |
| after 0.2.0 | 0.3.0 on the Alire index | merged (alire-project/alire-index#2357) |
| after 0.3.0 | File information: QUERY_INFO (`SMB.Core_Query`), directory entry times, `To_Time` | merged (#134) |
| after 0.3.0 | Setting a file's size: SET_INFO FileEndOfFileInformation (`SMB.Core_Resize`, `SMB.Core_Request`) | merged (#135) |
| after 0.3.0 | The proof cache in `proof.yml` (`make prove PROOF_CACHE=`) | merged (#136) |
| after 0.3.0 | Multi-credit READs: LARGE_MTU, the engine's credit count, READs up to 960 KiB | merged (#137) |
| after 0.3.0 | AdaMutant d1d049e: a proof cache per sandbox, steps limits, main's cache kept current | merged (#139) |
| after 0.3.0 | The adversarial proxy over SMB 3.1.1: NEGOTIATE tampering, signing with the 3.1.1 key | merged (#142) |
| after 0.3.0 | The adversarial proxy over SMB 3.1.1: encryption (open and encrypt again) | merged (#144) |
| after 0.3.0 | Multi-credit WRITEs: WRITEs up to 960 KiB, built and signed in place | merged (#138) |
| after 0.3.0 | From #139's review: a margin for the low limit, no cache saved from a cancelled run | merged (#141) |
| after 0.3.0 | Tests for what only the proof reached in #138's mutation run | merged (#145) |
| after 0.3.0 | Release 0.4.0 (`alire.toml`, tag, GitHub release) | merged (#146) |
| after 0.4.0 | SPARK Platinum design ([platinum-design.md](platinum-design.md)) | merged (#148) |
| after 0.4.0 | Platinum phase 2: Ada 2022, the run-time contract policy, `SMB.Spec`, `spec_test` | merged (#149) |
| after 0.4.0 | Platinum phase 3, the header: `SMB.Spec.SMB2`, `Initialize_Header` and `Prepare_Header` proved against it | merged (#150) |
| after 0.4.0 | `Write_U64` without loop invariants, which ran over the whole packet in production | merged (#151) |
| after 0.4.0 | Platinum phase 3, CLOSE, READ and WRITE: their requests in `SMB.Spec.SMB2`, `Build_Close`, `Build_Read`, `Build_Write` proved against them | merged (#152) |
| after 0.4.0 | AdaMutant 2c87491: built with Libadalang, contract mutants, where the proof proves anything | merged (#154) |
| after 0.4.0 | A mutant's proof gets 5 minutes; an unfinished mutation run reports instead of failing | merged (#156) |
| after 0.4.0 | Rename: FILE_RENAME_INFORMATION padded to 24 bytes; Windows Server refused a one-character target | merged (#153) |
| after 0.4.0 | Platinum phase 3, SESSION_SETUP, TREE_CONNECT, LOGOFF and TREE_DISCONNECT against the specification | merged (#155) |
| after 0.4.0 | Platinum phase 3, CREATE and QUERY_DIRECTORY against the specification; a directory is only opened or created | merged (#157) |
| after 0.4.0 | Platinum phase 3, QUERY_INFO and SET_INFO (disposition, end of file, rename) against MS-SMB2 and MS-FSCC | merged (#158) |
| after 0.4.0 | Platinum phase 3, the SMB 3.1.1 NEGOTIATE against the specification; the unused 2.1 builder removed | merged (#159) |
| after 0.4.0 | Platinum phase 3, the transform header that `Core_Transform.Seal` writes against MS-SMB2 2.2.41 and 3.1.4.3 | merged (#160) |
| after 0.4.0 | Platinum phase 3, the QUERY_INFO and SET_INFO requests of `Core_Query` and `Core_Resize` (every byte but the Signature) against the specifications | merged (#161) |
| after 0.4.0 | Platinum phase 4, UTF-8 to UTF-16: `SMB.Spec.Unicode` and `Core_Text.UTF8_To_UTF16` against it | merged (#162) |
| after 0.4.0 | AdaMutant 4489d69 (the latest, at the maintainer's request) | merged (#165) |
| after 0.4.0 | `Core_Negotiate.Request` proved a part at a time: its one postcondition goal timed out on a runner | merged (#166) |
| after 0.4.0 | Platinum phase 4, UTF-16 to UTF-8: `Core_Text.UTF16_To_UTF8` against `SMB.Spec.Unicode` | merged (#163) |
| after 0.4.0 | Proofs with a margin on CI: four goals near the provers' limits, split up | merged (#167) |
| after 0.4.0 | Platinum phase 5, SHA-256: `SMB.Spec.SHA2` (FIPS 180-4) and `Crypto`'s compression function against it | merged (#168) |
| after 0.4.0 | Platinum phase 4, `Core_Text.Validate_UTF16` against `SMB.Spec.Unicode` | merged (#164) |
| after 0.4.0 | Platinum phase 5, SHA-256 whole: a model of a message hashed in pieces, `SHA256`'s context and digest against the specification | merged (#169) |
| after 0.4.0 | Platinum phase 5, SHA-512 and the preauth integrity hash (`Core_Preauth.Update`) against the specification | merged (#170) |
| after 0.4.0 | Platinum phase 5, MD5 (RFC 1321) and MD4 (RFC 1320) against their specifications | merged (#171) |
| after 0.4.0 | AES-GMAC signing only when the caller allows it (CVE-2026-126983) | merged (#172) |
| after 0.4.0 | An empty DNS name sent as one NUL in the NTLM challenge (Samba 4.11 and 4.13 without a DNS domain) | merged (#173) |
| after 0.4.0 | Release 0.5.0 (`alire.toml`, tag, GitHub release); callers in Ada 2012 can use the library again | merged (#174) |
| after 0.4.0 | 0.5.0 on the Alire index | merged (alire-project/alire-index#2575) |
| after 0.5.0 | Kerberos phase 1: the design ([kerberos-design.md](kerberos-design.md)) | merged (#175) |
| after 0.5.0 | Kerberos phase 2: SHA-1, HMAC-SHA1 and PBKDF2 (`SMB.SHA1`) | merged (#176) |
| after 0.5.0 | Kerberos phase 3: AES decryption and Kerberos' encryption (`SMB.Kerberos_Crypto`) | merged (#177) |
| after 0.5.0 | Kerberos phase 4: DER and the messages (`SMB.Core_DER`, `SMB.Core_Kerberos`) | merged (#178) |
| after 0.5.0 | Kerberos phase 5: the exchange with the KDC (`SMB.Core_KDC`) | merged (#179) |
| after 0.5.0 | Kerberos phase 6, first part: the SESSION_SETUP (`SMB.Core_Logon`) | merged (#180) |
| after 0.5.0 | `Connect` to a numeric address that has no name in DNS | merged (#181) |
| after 0.5.0 | The Unix entropy source leaves no copy of the random bytes in freed memory | merged (#182) |
| after 0.5.0 | Kerberos phase 6, second part: `SMB.Client.Authenticate_Kerberos`, tested against a Samba domain controller | merged (#183) |
| after 0.5.0 | Kerberos phase 6, last part: Kerberos, SMB 2.1 and required NTLM signing against a Windows server | merged (#184) |
| after 0.5.0 | The reason that a KDC gives for its error (KERB-ERROR-DATA), and what else a Windows domain controller answers differently | merged (#186) |
| after 0.5.0 | Kerberos: checks for the gaps that the mutation runs showed | merged (#187) |
| after 0.5.0 | A test with a Windows Server 2025 domain controller in a virtual machine | merged (#188) |
| after 0.5.0 | User principal names (`alice@example.com`) with Kerberos | merged (#189) |
| after 0.5.0 | The NTLMv2 logon says for which server it is meant | merged (#190) |
| after 0.5.0 | AES on four blocks at once: signing and encrypting take a tenth of the time | merged (#191) |
| after 0.5.0 | The library is built with `-O2`: requests take a third of the time | merged (#192) |
| after 0.5.0 | GHASH from precomputed multiples: AES-GCM takes three fifths of the time | merged (#193) |
| after 0.5.0 | An encrypted request is not signed as well | merged (#194) |
| after 0.5.0 | A transfer's data: no proved assertion reads it at run time, and it is copied in blocks | merged (#195) |
| after 0.5.0 | The Windows server test: the server's restart is tried again if PowerShell missed it | merged (#196) |
| after 0.5.0 | Release 0.6.0 (`alire.toml`, tag, GitHub release) | merged (#197) |
| after 0.5.0 | 0.6.0 on the Alire index | merged (alire-project/alire-index#2579) |
| after 0.6.0 | NTLM tests: checks for the gaps that the mutation run of #190 showed | merged (#199) |
| after 0.6.0 | Several requests in flight: the design ([pipelining-design.md](pipelining-design.md)) | merged (#200) |
| after 0.6.0 | Several requests in flight, phase 2: a response may grant no credits, and requests ask for more | merged (#201) |
| after 0.6.0 | Several requests in flight, phase 3: the engine keeps up to 32 READs and WRITEs that wait for their answers | merged (#202) |
| after 0.6.0 | Several requests in flight, phase 4: the parts of a call, and single READs and WRITEs from and into the caller's data | merged (#203) |
| after 0.6.0 | Several requests in flight, phase 5: `Read` and `Write` use them, for data of any length | merged (#204) |
| after 0.6.0 | Several requests in flight, phase 6: Windows Server with few credits, and the speed measured again | merged (#205) |
| after 0.6.0 | Several shares per connection: the design ([shares-design.md](shares-design.md)) | merged (#206) |
| after 0.6.0 | Several shares per connection, phase 2: links and unusual listings no longer end the connection | merged (#207) |
| after 0.6.0 | Several shares per connection, phase 3: the engine keeps up to 64 shares | merged (#208) |
| after 0.6.0 | Several shares per connection, phase 4: `Share`, `Connect_Share` and `Disconnect_Share` in `SMB.Client` | merged (#209) |
| after 0.6.0 | Several shares per connection, phase 5: the same calls with Windows Server | merged (#210) |
| after 0.6.0 | Several shares per connection: calls in a random order, compared with a model | merged (#211) |
| after 0.6.0 | What a failed logon leaves behind stays until `Connect` or `Disconnect` | merged (#213) |
| after 0.6.0 | Release 0.7.0 (`alire.toml`, tag, GitHub release) | merged (#212) |
| after 0.6.0 | 0.7.0 on the Alire index | merged (alire-project/alire-index#2584) |

* Mutation testing: [AdaMutant](https://github.com/gomurin0428/AdaMutant)
  came in with #103. The first full run over `src/*.adb` was triaged in
  #104 to #111, so `main` had no known surviving mutants after #112. Since
  #137 a person judges the survivors, by the triage rules below. #185 judges
  those of #176 and #177, #187 those of #178 to #184, and #199 those of #189
  to #195. Ten of the 251 showed a gap in the tests, which is closed. One
  leaves a copy of a session key in memory, which no test and no proof can
  see. The others change no result. The runs of #178, #179 and #194 reached
  the limit of 200 minutes with 245, 343 and 223 mutants still to be tried.
  They are left to the weekly run, which has failed since 2026-11-21, because
  `actions/cache/save` does not save the proof cache that its shards need: it
  only warns "Maximum call stack size exceeded". For the same reason the
  mutation job of each pull request proves almost everything again, in two to
  three hours. The runs of #186 and #193 left no mutant undetected. #207 judges
  the 108 that those of #201 to #203 left. One showed a gap, which is closed:
  no test had a refused logon whose answer grants no credits. Four are in a
  check of `Core_Transfer.Take_Write_Answer` that `Parse_Response` has made
  before. The others change no result. #204 and #205 had no mutants. #210
  judges the 37 of #207. One showed a gap, which `shares_integration.py` of
  #209 has closed: a CREATE that the server answers with
  STATUS_NETWORK_NAME_DELETED must not end the connection. Fifteen are in the
  checks of `Engine.Close_Handle`, whose contract promises them. The others
  change no result or cannot happen. The run of #208 reached the job's limit of
  six hours, because the proofs before its first mutant took 5 h 50 min. The
  tests detected all 247 mutants that it tried; the other 287 of its 534 were
  not tried.

## AES-128 (#113)

`SMB.AES` (`src/smb-aes.ads`, `src/smb-aes.adb`) has key expansion and the
encryption direction of FIPS 197 AES-128. CMAC, CCM and GCM never run the
cipher backwards, so there is no decryption.

* The S-box is computed, not looked up, and no table index or branch depends
  on the key or the data. This is a coding rule, not a proved property. How
  it is computed changed with #191, see
  [below](#aes-on-four-blocks-at-once-191).
* A `Key_Schedule` is `Ready` only after `Expand_Key`, and `Encrypt`
  requires `Ready`, as `SMB.Crypto`'s contexts do.
* Every helper in the body has a contract, if only `Post => True`. The first
  version had none, and GNATprove inlined each helper into its callers
  (contextual analysis). With the nested calls of the inversion, `gnatwhy3`
  grew to about 50 GB on Windows without finishing. With the contracts the
  unit proves in about 35 seconds with 1.2 GB (66 checks, none unproved).
  `--no-inlining` on the command line is a quick way to check whether
  inlining is the cause of a slow proof.
* Tests: `test_suite` checks FIPS 197 appendices B and C.1 and a 1,000-step
  chain. `tests/aes_conformance.py` (`make aes-test`) compares 1,287 cases
  with Python's `cryptography` through `crypto_probe` (record type `A`),
  with three sensitivity checks.
* The CI changed-line mutation run found two equivalent survivors. The code
  of one is gone since #191. Because of the other, the substituted word in
  `Expand_Key` is a four-byte array, so that its loop bound is checked.

## AES-128-CMAC (#114)

`SMB.AES.CMAC` (`src/smb-aes-cmac.ads`, `src/smb-aes-cmac.adb`) is a child of
`SMB.AES`, so its private part sees `Key_Schedule`'s default, and it uses only
the public `Expand_Key`, `Encrypt` and `Ready`. It has a one-shot `MAC` and a
`MAC_Context` with `Start (Context, Key)`, `Update` and `Finish (Context,
Tag)`, whose `Ready`/`Length` contracts match `SMB.Crypto`'s incremental
HMAC-SHA256. `Ready` also states the buffering rule `(Used = 0) = (Total =
0)`, and `Finish` leaves the context `Wiped`. It proves with 43 checks in
about 5 seconds.

Decisions worth keeping for phase 3:

* The engine keeps the raw 16-byte signing key, and each message calls
  `Start` with it. No prepared key is cached: beside its own blocks a
  message costs one key expansion and one AES block, together less than half
  of what they took before #191, and the engine's key contracts stay as they
  are.
* `Core_Wire.Verify_Signature` can feed the header (48 bytes), a zero
  signature and the rest, as it does for HMAC-SHA256; the `Update`
  preconditions discharge the same way.
* AES bounds the speed. Since #191 a 64 KiB CMAC takes 4 ms on Windows
  without optimization and 1.2 ms at `-O2` (the default since #192), before
  that 45 ms and 28 ms.

## Key derivation (#115)

`SMB.KDF.Derive (Session_Key, Purpose, Preauth_Hash)` derives the 3.1.1
signing, encryption (client to server) and decryption (server to client)
keys. `Purpose` selects the label, so a caller cannot pass a label without
its NUL, an SMB 3.0 label or the ApplicationKey label, and every length is
fixed by the types. Phase 3 calls it once per key after the final
SESSION_SETUP response, with the NTLM ExportedSessionKey and the session's
final preauth hash. The tests use Microsoft's twelve published 3.1.1 keys;
the same posts also give 3.0 and ApplicationKey vectors, which this API
deliberately cannot produce.

## SHA-1, HMAC-SHA1 and PBKDF2 (#176)

`SMB.SHA1` is phase 2 of [kerberos-design.md](kerberos-design.md), apart from
`SMB.Crypto` so that its proof stays small. HMAC keeps the two hash states
that a key leads to, so PBKDF2 pads the key once and then takes two
compressions per iteration and output block. `make sha1-test` compares the
three with Python's `hashlib`. The unit tests of the Kerberos primitives are
in `Kerberos_Crypto_Tests`, which `test_suite kerberos-crypto` runs alone.

## Kerberos' encryption (#177)

`SMB.Kerberos_Crypto` is phase 3 of [kerberos-design.md](kerberos-design.md):
`String_To_Key`, `Seal` and `Open` in place, and `Checksum`. A message's part
is 16 bytes of confounder, the plain text and 12 bytes of checksum, so `Seal`
takes a buffer that already has room for the first and the last.

* Every use of a key derives two others (n-fold and AES). A logon has fewer
  than ten such parts, so nothing is cached.
* `N_Fold`, `Encrypt_CTS` and `Decrypt_CTS` are visible only because the RFCs'
  vectors are about them.
* The RFCs have no vector for the keys of a usage, a whole message or a
  checksum, and the comparison shares the client's reading of RFC 3961 5.3.
  Exchanging two of its constants in both went unnoticed. The vectors of MIT
  krb5's own tests (`Test_Published_Messages`) are the evidence for them.
* The comparison (`make kerberos-crypto-test`) runs messages above 4,096 bytes
  at one array bound instead of three, which took it from 27 seconds to 5.

## The messages of a Kerberos logon (#178)

`SMB.Core_DER` and `SMB.Core_Kerberos` are phase 4 of
[kerberos-design.md](kerberos-design.md).

* **Reading** copies nothing and has one way to fail: a `Part` that is not
  `Present`. Looking for something inside a missing part gives a missing part,
  so a message is read as a chain of `Field` calls without a check after
  each, and `SMB.Core_KDC` (phase 5) looks at the few values that matter.
  Every message starts at index 0, so an offset is an index.
* **The reader is not a DER validator.** It takes the first element with the
  tag it wants and skips the others, and it accepts a length in more bytes
  than necessary, as MIT krb5 does. It rejects the indefinite form and an
  element longer than its parent.
* An encrypted part or a key that is not for AES is missing for the reader,
  so no caller has to look at the number of an encryption type. Only
  `Has_Subkey` tells a server's subkey of another type from none.
* **Writing** goes from the end of the buffer to its start, so a header is
  written when its length is known. What does not fit is left out and clears
  `Space.Enough`, which the caller checks once, at the end.
* An AP-REQ takes over the client's name, the realm and the ticket from the
  KDC's answer as they are. `Reply_Message` holds them as parts of it, so
  that answer must stay in its buffer until the next request is written.
* All that is random in a request is one `Random_Bytes` (55 bytes) from the
  caller, so a test can expect the whole request byte for byte.
* The microseconds are random. RFC 4120 (3.2.3) wants two authenticators
  within one second to differ, and the clock of some systems has ticks of 16
  milliseconds.
* Tests: `test_suite kerberos-messages` and `make kerberos-message-test`.
  `tests/kerberos_recorded.ads` is a logon recorded against Samba 4.19.5 with
  its keys, and `tests/kerberos_reference.py` the same messages in Python.

## The exchange with the KDC (#179)

`SMB.Core_KDC` is phase 5 of [kerberos-design.md](kerberos-design.md): a state
machine without input or output. The caller alternates `Put_Request` and
`Take_Answer` until `Stage_Of` is `Finished` or `Failure_Of` is not `None`,
sends the first two or three requests to the KDC and the last one to the SMB
server.

* An `Exchange` holds the last answer, because the next request takes the
  ticket from it, and the last request, because the KDC confirms it. Each has
  room for 128 KiB. So it belongs on the heap (`SMB.Client` keeps its other
  large state there too), and `Erase` clears it.
* The first request goes without the time, as Windows and MIT krb5 do it: only
  the KDC knows the salt.
* `Failure` says who is to blame in general terms. The same failure means
  another thing at another stage: `Not_Decrypted` is a wrong password with the
  KDC, unless somebody forged the answer, and a server that is not the one it
  claims to be at the logon. So whoever writes the message for the user needs
  both.
* The first draft took over any name in the AS-REP. An independent review
  showed that somebody between the client and the KDC could so turn a logon
  into one of another account with the same password, or into one at another
  server, in a realm where the user has the same password. `Name_Problem` is
  the answer to that, and `NAMES` in the comparison plays both attacks.
* A KDC that sets the flag enc-pa-rep but sends no checksum is refused, as
  MIT krb5 refuses it. Only the AS-REP is checked: Windows sets the flag in a
  TGS-REP without a checksum
  ([MS-KILE, note 42](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kile/1163bb03-7035-433e-b5a4-802247262d18)).
* The AS-REP in `tests/kerberos_recorded.ads` confirms the bytes of its
  AS-REQ. Whoever changes the AS-REQ has to record the logon again, with
  `client` of `kerberos_exchange_conformance.py` and with the clock and the
  random bytes of `Kerberos_Exchange_Tests`.
* `Difference` is a modular number, so no clock makes it overflow. When the
  corrected time would lie after the year 9999, the client's own is sent.
* An error in the KDC's answer is looked for first. `Core_Kerberos.Read_Reply`
  finds nothing in an error, and `Read_Error` nothing in a reply.
* `tests/kerberos_kdc.py` is a KDC and an SMB server's half of the logon, both
  strict about what they receive. Its hook `change` alters an answer before it
  is encrypted, which is how the faults in
  `tests/kerberos_exchange_conformance.py` are made. Phase 6 puts it behind a
  socket.
* The client in that script was written from the design, not from the Ada
  code. It found two mistakes in the first draft: an empty realm in the AS-REP
  was accepted, and an unknown SPNEGO state was taken for another round.

## The SESSION_SETUP of a Kerberos logon (#180)

`SMB.Core_Logon` is the first part of phase 6: one request with the token of
`SMB.Core_KDC`, and one response. It is a unit of its own because it shares
nothing with the NTLM logon in `SMB.Core_Client` but the packet's layout: that
one has two rounds and knows the key before it sends the second.

* The response is signed with a key that its own token brings, so it is read
  twice. `Engine.Read_Logon_Response` says what it claims, before anything can
  be verified, and changes nothing. `Core_KDC.Take_Answer` checks the token.
  `Engine.Accept_Logon` then starts again from the packet: header, signature,
  status, content. Nothing from the first reading gets into the session.
* `Accept_Logon` takes the whole session key. `Engine.Short_Key` cuts it to
  the 16 bytes of `Session.SessionKey`; only the AES-256 cipher keys use the
  rest (`Engine.Cipher_Key`).
* The caller of `Take_Response` gets three results and must look at them in
  the order that its comment gives. The status in a refusal is not signed, and
  no signature could be verified: it is a claim, as it is after a failed NTLM
  logon.
* A status that contradicts the token is `Invalid_Protocol`: a success whose
  token is refused, or a request for more with a token that is complete.
* `Core_Preauth.Updated` is `Update` as a function, for `Put_Request`'s
  contract. That one cannot name `SMB.Spec.SHA2.SHA512` itself: it recurses,
  contracts run in the test builds, and `make stack-check` accepts no
  recursion below `SMB.Client`.
* `Engine_Fixtures.Negotiate` puts an engine into the state after NEGOTIATE,
  for the unit tests and `kerberos_probe`.

## `Authenticate_Kerberos` (#183)

The call in `SMB.Client` is the second part of phase 6. It carries the messages
of `SMB.Core_KDC` and `SMB.Core_Logon` and turns each failure into an exception
whose message says what to repair (`Require_Progress`, `Meaning`).

* The KDC gets a new connection for each request, through `SMB.Transport`: a
  Kerberos message over TCP has the same four bytes in front as an SMB frame.
* Any failure closes the SMB connection, except names that cannot be right,
  which are refused before anything is sent.
* `Disconnect` does not report STATUS_NETWORK_SESSION_EXPIRED: with it a
  server refuses to disconnect the share once the ticket has ended, and the
  caller wants to log on again.
* `kerberos_client` logs on once and prints how that ended. Five scripts drive
  it: these two, those against Windows of the next two sections, and with NTLM
  `tests/ntlm_integration.py`.
  * `tests/kerberos_integration.py` (`make kerberos-client-test`, in CI on
    Linux and Windows) puts the KDC and the server of `tests/kerberos_kdc.py`
    behind ports. Its table `CASES` has a case for every message about the
    KDC, the server or the network. `kerberos_client` itself makes the calls
    that are refused before anything is sent.
  * `tests/samba_dc_integration.py` (in CI on Linux) makes a domain with
    `samba-tool domain provision` and runs `samba` as its domain controller, in
    12 seconds. `unshare` gives it a network, mounts and processes of its own,
    because the KDC's port, `/etc/hosts` and Samba's directories cannot be
    chosen freely. `samba-tool` does not keep `ntlm auth` when it is given as an
    option, so a second `[global]` section follows in `smb.conf`. Between two
    settings the test waits for every process of the old `samba`: one that was
    still starting took port 389 from the next one, once in 6 runs and once in
    36. Since then 64 runs passed, eight at a time. For the end of a ticket
    `faketime` puts the domain controller's clock two hours ahead. A clock that
    runs fast does it too, but then Samba's own timeouts end too early on a
    busy machine.
* The integration client logs on with Kerberos when `SMB_TEST_REALM` is set
  (`tests/test_logon.adb`), and then goes through the same file operations as
  with NTLM.
* `faketime` shifts the client's clock in the test against Samba. The KDC and
  the server there share the machine's clock.

## Kerberos against a Windows server without a domain (#184)

`tests/windows_integration.py` gives the machine it runs on a Kerberos realm
with `ksetup`, and the KDC in Python makes tickets for it. What that needs, all
of it found by trying (Windows 11 Enterprise 24H2 in Windows Sandbox):

* `/setmachpassword` and `/setrealm` ask for a restart, but restarting the
  server service is enough: tickets under the new password's key work at once.
* The salt of that key is `WORKGROUPhost<name>.workgroup`, with the
  computer's NetBIOS name in lower case, until the machine restarts.
  `/setrealm` changes the workgroup's name at once (to `ADASMB` here), so the
  test reads it before.
* After `/setrealm` an NTLM logon that names no domain fails with
  STATUS_NO_LOGON_SERVERS. So Kerberos comes last.
* `Set-SmbServerConfiguration -Smb2DialectMax None` refuses even SMB 3.1.1.
  `SMB311` lifts the limit, and `Reset-SmbServerConfiguration -Smb2DialectMax`
  puts the default back.
* A ticket that has ended less than five minutes ago still logs on, and the
  next request gets STATUS_NETWORK_SESSION_EXPIRED.

To try a change without the runner: Windows Sandbox, with the tree, Python and
its packages mapped as read-only folders, runs the script as SYSTEM (`wsb exec
-r System`) in four to nine minutes. The script with the shares and the printer
of #210 passes there, too. The sandbox sees no files that are added to a mapped
folder later; `wsb share` maps another one.

## Kerberos against a Windows domain controller (#186, #188)

On 2026-12-31 the maintainer asked to try Kerberos with a real domain before
the next feature, and accepted Microsoft's terms for the evaluation copy of
Windows Server 2025. [kerberos-design.md](kerberos-design.md) has the results
under "What was checked". The logon worked at the first try. What the library
said about failed ones did not always help: #186.

`tests/windows_dc_integration.py` makes a domain controller from the ISO and
tests against it. It is not in CI. The trial also had a member server and a
child domain, which were set up by hand in the same way.

* `windows_dc/autounattend.xml` answers all questions of Windows Setup, and
  `first.ps1` starts the SSH server that Windows Server 2025 brings along. Over
  SSH the test then runs `forest.ps1`, which makes the domain, and `domain.ps1`,
  which makes its accounts and the share.
* QEMU 10.2.0 runs the machine with the Windows Hypervisor Platform, which needs
  no administrator. Windows Server 2025 wants a processor with SSE4.2 and POPCNT,
  which QEMU's default one lacks. With `kernel-irqchip=off`, which many recipes
  have, Windows Setup hangs. A restart of the machine ends QEMU, so the test
  runs it with `-no-reboot` and starts it again.
* QEMU for Windows opens only paths in ASCII, so the test refuses others. Its
  virtual USB stick (`fat:`) is then simply empty, and Windows Setup waits for
  answers on a screen that nobody sees.
* QEMU's user network (`-netdev user`) resets every TCP connection that it sees
  and does not know. Two servers therefore cannot share a network with it: the
  trial had a network of their own for them, and a small program that passed on
  only what was meant for the outside.
* The evaluation copy wants to be activated over the internet within ten days.
  The machine has no internet, so it is made anew after that.
* A domain that requires FAST refuses the logon of SSH as well. That case is the
  last one of the test, and the machine's changes are thrown away.
* On Windows, Ada reads the environment in the system's code page, which has no
  room for every name. The scripts therefore give `kerberos_client` the user and
  the password percent-encoded.

What the trial showed that the library could learn. The maintainer chose the
first two the same day:

* A user principal name with its suffix, `alice@ad.example.com`, is what many
  users type. It got error 6. Since #189 AdaSMB sends it as a name of another
  type, and Samba accepts that. The test with Windows has four cases for it that
  have not been run, because the ISO and the machine were deleted after the
  trial. Look then at the last of them: by the specification Windows takes the
  name before the `@` as an account's, whatever follows it, and Samba does not.
* A server with `SmbServerNameHardeningLevel` 2 refused the NTLMv2 logon with
  STATUS_ACCESS_DENIED, because AdaSMB did not say which server it wants. Since
  #190 it does, see
  [below](#the-servers-name-in-the-ntlmv2-logon-190).
* Servers in another domain of the forest need referrals.

## AES-128-CCM (#118)

`SMB.AES.CCM` (`src/smb-aes-ccm.ads`, `src/smb-aes-ccm.adb`) has
`Seal (Key, Nonce, AAD, Data, Tag)` and `Open (Key, Nonce, AAD, Data, Tag,
Authentic)` with SMB's parameters fixed by the types: an 11-byte nonce
(`Nonce_88`), so a four-byte length field, and a 16-byte tag. Both work on
`Data` in place. `Open` decrypts, recomputes the tag and compares it with
`SMB.Crypto.Constant_Time_Equal`; on a mismatch it zeroes `Data`, which its
postcondition states. Associated data may be up to 65,279 bytes (the
two-byte length encoding) and data up to `Maximum_Frame_Size`. It proves
with 70 checks in about 10 seconds.

Decisions worth keeping for phase 4:

* The caller passes the transform header's 32 bytes from the Nonce field on
  as the associated data and the first 11 bytes of the Nonce field as the
  nonce, and the tag is the header's Signature field. The tests take all
  three from Microsoft's four A.2 messages.
* Each call expands the key, as `SMB.AES.CMAC.MAC` does. A message costs one
  key expansion and two AES blocks per 16 bytes, of which one comes from a
  group of four since #191: a quarter to a half more than CMAC's time.
* `Open` returns `Authentic`, not a status. Phase 4 maps a rejected message
  to its own error and must not use `Data` then.
* Passing the nonce, the associated data, the tag and `Data` as slices of
  one frame buffer proves without aliasing warnings only with literal
  offsets on a 0-based buffer (`Frame (20 .. 51)`, `Frame (52 ..
  Frame'Last)`). With offsets from `Frame'First`, GNATprove 16.1.0 reports
  that the formals might be aliased; copy the 52-byte header into a local
  then.

## AES-128-GCM (#119)

`SMB.AES.GCM` (`src/smb-aes-gcm.ads`, `src/smb-aes-gcm.adb`) has the same
`Seal` and `Open` as `SMB.AES.CCM`, with a 12-byte nonce (`Nonce_96`) and a
16-byte tag. Associated data and data may each be up to
`Maximum_Frame_Size`. It proved with 126 checks in about 10 seconds then.

* GHASH multiplied bit by bit (SP 800-38D algorithm 1) with masks, until
  #193 (below).
* The caller passes the transform header's 32 bytes from the Nonce field on
  as the associated data and the first 12 bytes of the Nonce field as the
  nonce; the tag is the Signature field. The tests take all three from
  Microsoft's four A.1 messages.
* `Open` decrypts as it hashes and zeroes `Data` on a mismatch, as CCM's
  does, so both ciphers have one shape for phase 4. GCM could check the tag
  before decrypting, at the cost of a second pass over the data; a rejected
  message would then never put plaintext in `Data` or key stream on the
  stack. Consider it if phase 4 needs that.
* `crypto_probe`'s CCM check became the generic `Check_AEAD`, with a CCM and
  a GCM instance.
* The library was built as Ada 2012 then (`smb.gpr`; as Ada 2022 since
  #149) and the proof as Ada 2022 (`proof.gpr`). An Ada 2022 construct such
  as an iterated component association proved but did not build, so
  `To_Block` is a positional aggregate.

## AES on four blocks at once (#191)

On 2026-12-31 a request of 960 KiB to Samba on the same PC took 0.77 s with the
library as it was built then, nearly all of it AES. Several requests in flight,
the next feature in the maintainer's order, can only save round trips, so on a
connection with a round trip of 20 ms it would have saved 20 of 790 ms. The
maintainer decided to make AES faster first.

* The state is eight 64-bit words, one for each bit of a byte, for the 64
  bytes of four blocks. The private part of `SMB.AES` says which bit is where.
  `Load` and `Transpose` bring blocks into this form, `Transpose` and `Stored`
  bring them back.
* The S-box is the circuit of J. Boyar and R. Peralta (SEA 2010), 115 gates
  that work on all 64 bytes, instead of the power x^254 with its reductions.
  Decryption uses the same circuit between two inverse affine steps.
* A key schedule holds the round keys in the same form, each of them for all
  four blocks: 968 bytes instead of 244.
* `Encrypt_Four` takes less than twice as long as `Encrypt`, which leaves
  three of the four places empty; at `-O2` it is a fifth more. GCM and CCM
  take their key stream from it, and the first group includes the counter
  block that masks the tag. CMAC and CCM's CBC-MAC need the last block's
  result for the next one and cannot use it.
* Milliseconds for 960 KiB, on Windows with GNAT 16.1.0:

  | | `-O0` | before | `-O2` | before |
  | --- | --- | --- | --- | --- |
  | CMAC | 60 | 682 | 19 | 424 |
  | GCM | 47 | 710 | 14 | 422 |
  | CCM | 88 | 1,359 | 24 | 834 |
  | GMAC (hardly any AES) | 21 | 21 | 8 | 8 |

* Milliseconds for a request of 960 KiB to Samba 4.19.5 in a container on the
  same PC, with GNAT Commons 27.0:

  | | `-O0` | before | `-O2` | before |
  | --- | --- | --- | --- | --- |
  | signed WRITE | 74 | 758 | 26 | 444 |
  | signed READ | 70 | 755 | 22 | 413 |
  | encrypted WRITE | 127 | 1,548 | 40 | 870 |
  | encrypted READ | 61 | 770 | 18 | 429 |

* What took the time after that: `smb.gpr` set no `-O` (#192, below); GHASH
  went bit by bit (#193, below); a request that got encrypted was also signed,
  so it was computed over twice (#194, below); CMAC goes block by block.
* Taking whole pieces of a block instead of single bytes in CMAC's `Update`
  saves only 3 %, so it stayed as it was.

## The library is built with -O2 (#192)

`smb.gpr` and `smb_tests.gpr` set no `-O` before, which for GNAT means `-O0`.
With `-O2` the `-O2` columns of the section above hold for the default build:
a request of 960 KiB to Samba on the same PC takes 18 to 40 ms instead of 61
to 127, and `test_suite` 4 s instead of 16. The optimizer needed three things
looked at:

* **Clearing.** GCC drops an assignment that nothing reads. Here that was the
  clearing of a Kerberos logon's session key in `Core_Logon.Take_Response` and
  of the keys in the answers that `Core_KDC.Take_Answer` takes. Every place
  that clears a secret in a local variable, or in a parameter that inlining
  can turn into one, now has a `pragma Inspection_Point` (Ada RM H.3.2) after
  it, which GNAT turns into an empty `asm` that reads the object. The machine
  code of GNAT 16.1.0 (Windows on x86-64, macOS on ARM64) and of GNAT Commons
  27.0 (Linux on x86-64) has the clearing at each of them, and so has that of
  GNAT 14.2 and 15.3 on Windows (checked for 0.6.0). New code that clears a
  local secret needs one too.
* **Branches and addresses that depend on secrets.** The code avoids them, but
  the optimizer may put them back. A program outside the repository ran the
  library's code on Linux one instruction at a time (`ptrace`) and compared,
  for twelve secrets of the same length, the addresses of the instructions and
  those of the memory they use. They were the same for AES, CMAC, GCM, GMAC,
  CCM, MD4, MD5, SHA-1, SHA-256, SHA-512, the HMACs, PBKDF2, the key
  derivation, Kerberos' encryption and checksum, and `Constant_Time_Equal`
  with equal and with different data; it did find an `if`, a table index and a
  comparison with `=` that were put in to test it. That holds for this
  compiler, GNAT Commons 27.0, and for these lengths. It is not a proof, and
  it is no claim about the time that an instruction takes.
* **The stack check.** Inlining puts one subprogram's frame into another's,
  so the list of subprograms that must have a static frame no longer matched.
  `make stack-check` now checks the budget with the build that users get
  (`--budget`), and the single frames with a second build that has
  `-fno-inline`, as the build with all contracts has. In the first it still
  asks that a listed subprogram's frame is static if there is one, and that no
  unit's call graph is missing. The largest call is still `Authenticate`,
  229,904 bytes (232,880 before).

For a debugger, a caller adds `-cargs:Ada -O0 -g` to the `gprbuild` command of
their own project. Switches after `-cargs:Ada` reach the library too and come
last, and the last `-O` counts. Building `smb.gpr` alone that way does not
last: gprbuild 26 compiles the library again with `-O2` when the caller's
project is built without them.

## GHASH from precomputed multiples (#193)

GHASH multiplies by the hash subkey in GF(2^128) once for every 16 bytes. The
product is a sum of multiples of the subkey, times x^0 to x^127, one for each
bit that is set in the block. Each multiple was made anew for every block, one
after the other, and that took more than half of AES-GCM's time. Now
`Multiples_Of` makes the 128 multiples once per call, and `Multiply` only adds
them up.

* `Multiply` reads all of them for every block and takes or drops each with a
  mask made from the bit, as before. So no table index depends on a secret.
* The loop goes over the 32 bits of a word and takes one bit of each of the
  block's four words at a time. The table is laid out for that: the 32-bit
  words that meet the same word of the block are next to each other. GCC makes
  vector instructions of it at `-O2`, SSE2 on x86-64 and NEON on ARM64, which
  every such processor has. `Bit_Mask` takes the bit from a table of constants
  because SSE2 cannot shift each word by a number of its own; with
  `Shift_Right (Value, 31 - I)` GMAC took more than twice as long.
* Milliseconds for 960 KiB at `-O2` with GNAT 16.1.0, on the Windows PC and
  on a Mac mini with an Apple M4:

  | | Windows | before | Mac | before |
  | --- | --- | --- | --- | --- |
  | GMAC | 2.4 | 8.0 | 2.0 | 7.1 |
  | GCM | 8.0 | 13.7 | 7.8 | 13.1 |

  At `-O0` it takes as long as before (GMAC 20 ms). A message of 104 bytes is
  not slower either. The table takes 2 KiB of stack: `Seal` needs 4,224 bytes
  now, 2,176 before, and `Connect_Share` 93,104, 92,432 before.
* **Integer multiplications** of 64-bit words that hold every fourth bit, as
  in BearSSL's `ghash_ctmul64`, are equally fast (GMAC 2.4 ms on the PC, 1.6
  on the Mac). They were tried first and dropped: the time of a multiplication
  must then not depend on the words, and it does on ARM's Cortex-A53
  ([arXiv 2311.14246](https://arxiv.org/abs/2311.14246), section 2.1) and on
  several 32-bit processors
  ([BearSSL's page](https://www.bearssl.org/ctmul.html)). The code now needs
  no more of a processor than AES's bit planes do.
* The comparison step by step, as for `-O2` above, found no branch and no
  address in the new GMAC and GCM that depends on a secret.

## An encrypted request is not signed as well (#194)

Until now a request had the signed flag and a signature inside its transform
header too, so AES-CMAC or AES-GMAC went over all of it before the cipher did.
Now it has neither: the cipher's tag covers the whole request.

* `SMB.Engine.Begin_Request` decides it. `Expected.Request_Signed` is False
  for every request once the engine encrypts, and the coordinators take the
  header's flag from it and sign only when it is True. Their contracts say
  that a request after the logon has the flag exactly when the engine does not
  encrypt. A session without a cipher signs as before.
* The facade's `Send_Request` looks once more: without encryption it sends a
  request other than NEGOTIATE and SESSION_SETUP only with the signed flag.
* `SMB.Core_Query` and `SMB.Core_Resize` get the header and the signature from
  one procedure now, `SMB.Core_Request.Finish`. Its contract is the predicate
  `Has_Header`, which gives the whole header with its Signature: zeros when
  the request is not signed. A clause of its own for the zeros, over the 16
  bytes, was more than GNATprove 16 could prove in time.
* **The specification** (MS-SMB2) asks for more. A client signs as long as the
  server has not marked the session as encrypted
  ([3.2.4.1.1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/973630a8-8aa1-4398-89a8-13cf830f194d)
  with
  [3.2.5.3.1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/7fd079ca-17e6-4f02-8449-46b606ea289c)).
  Until then the server refuses every request without the flag, encrypted or
  not
  ([3.3.5.2.4](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/85df1680-2ee7-4d25-a916-a982371ddc75)),
  if signing is required, and that it is, because this client asks for it in
  its SecurityMode. By the letter of
  [3.3.5.7](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/652e0c14-5014-4470-999d-b174d7b2da87)
  a 3.1.1 server even disconnects on a TREE_CONNECT that is "not signed or not
  encrypted".
* The implementations looked at do not follow that for encrypted requests. The
  Linux client (`smb2_hdr_assemble`) and Samba's (`smb2cli_req_create`) leave
  the flag out whenever they encrypt, and Samba and Windows Server 2025 accept
  such requests, also in a session that they have not marked as encrypted.
  `windows_integration.py` has such a session: it sets `EncryptData` to false
  for its first two runs, and `RequireSecuritySignature` to true from the
  second on, whatever the server's defaults are.
* Microsoft's examples of encrypted requests have the flag and a Signature of
  zeros. Do not send that: ksmbd, the server in the Linux kernel, checks the
  signature of every request that has the flag, encrypted or not.
* The notes of 0.6.0 say this, also for those who call the core packages
  directly: `Begin_Request` can return `Expected.Request_Signed` as False where
  the parameter was True, and such a request must go out through `Seal_Request`.
  `SMB.Core_Request.Sign_Packet` is gone, too; `Finish` writes the header and
  signs if the request is to be signed.

## A transfer's data at run time (#195)

With #191 to #194 the ciphers no longer took nearly all of the time, and a
profile showed what else did.

* The library build runs the assertions in the code. Three of `Prepare_Next`
  and one of `Complete_Read` read all of a request's data, up to 960 KiB.
  GNATprove proves them, so they are never run now: each stands in a block
  with `pragma Assertion_Policy (Assert => Ignore)`, as those of `Core_Text`
  that read a whole text do. The other assertions of the two are still run.
  An assertion that reads the data belongs in such a block.
* `Core_Transport` copied a frame byte by byte, with the checks for each byte,
  because the elements of `Ada.Streams`' arrays have another type than a
  packet's. It converts blocks of 64 bytes now and only the rest byte by byte.
* Milliseconds for a request of 960 KiB to Samba 4.19.5 in a container on the
  same PC, with GNAT Commons 27.0, as `smb.gpr` built the library after each
  step:

  | | before | #191 | #192 | #193 | #194 | #195 |
  | --- | --- | --- | --- | --- | --- | --- |
  | signed WRITE | 758 | 74 | 26 | 27 | 26 | 22 |
  | signed READ | 755 | 70 | 23 | 23 | 23 | 22 |
  | encrypted WRITE | 1,548 | 127 | 41 | 34 | 16 | 12 |
  | encrypted READ | 770 | 61 | 19 | 12 | 12 | 9 |

  What is left is almost only the ciphers: CMAC takes 19 ms for 960 KiB and GCM
  8 ms. So a session without encryption is the slower one now.
* Over a simulated line of 1 Gbit/s an encrypted request takes 20 ms with a
  round trip of 0.5 ms and 40 ms with one of 20 ms, that is 48 and 24 MB/s.
  The line needs 8 ms for 960 KiB, but nothing overlaps: neither the cipher
  with the line nor one request with the next. That is what several requests
  in flight can save.
* Over a real line, from a Mac mini (M4) on Wi-Fi (802.11ax) through an SSH
  tunnel to the same Samba, 0.5.0 and 0.6.0 as `smb.gpr` builds them with GNAT
  16.1, in milliseconds for a request of 960 KiB, medians of three:

  | | 0.5.0 | 0.6.0 |
  | --- | --- | --- |
  | SMB 2.1 WRITE | 95 | 43 |
  | SMB 2.1 READ | 111 | 67 |
  | signed WRITE | 973 | 63 |
  | signed READ | 978 | 88 |
  | encrypted WRITE | 1,889 | 51 |
  | encrypted READ | 1,002 | 75 |

  The tunnel alone carried 50 MB/s to the PC and 20 MB/s from it. An encrypted
  WRITE got 19 MB/s of that and an encrypted READ 13 MB/s.
* Tried and dropped, since they made no difference that could be measured:
  AES's round steps inlined, and whole blocks instead of bytes in the loops of
  `CMAC.Update` and of GCM's `Transform`.

## Responses without credits (#201)

Phase 2 of [pipelining-design.md](pipelining-design.md). Requests still go one
at a time. New is which responses the engine takes and how many credits a
request asks for.

* A response may grant no credits, whether interim or final. Only the final
  response after an interim one must grant none, and `Validate_Header` checks
  just that. The engine has the count, so it decides about the rest:
  `Accept_Response`, `Accept_Logon` and `Inspect_Interim_Response` end the
  connection (`Invalid_Protocol`) if the client has no credit left after the
  response. `Accept_Response` and `Accept_Logon` check the signature first.
* So the client always has at least one credit when nothing is in flight. The
  contracts say so right after each response, and since #202 also that the other
  procedures of the engine leave the count alone. `Begin_Request` now refuses
  every request that the credits on hand do not pay for. A request that costs
  one credit used to go even with none.
* `Credit_Target` is 128 instead of 32, also without LARGE_MTU. A request that
  leaves 128 credits or more asks for one, no longer for its charge: Samba
  grants the charge plus what was asked for, less one, so the count grew with
  every READ until Samba's limit.
* Measured with Samba 4.19.5, over SMB 3.1.1 and 2.1: the count is 129 after
  the logon and never above 157 in 80 requests of 960 KiB. A server that allows
  no more than 40 or 16 credits (`smb2 max credits`) keeps the client at that
  number.
* If the server refuses a logon with a response that grants nothing,
  `Last_Unverified_Authentication_Status` now has its NTSTATUS, which was lost
  before.
* #202 loosens one thing: with other requests in flight, a response may also
  leave the client without credits.

## Requests in flight in the engine (#202)

Phase 3 of [pipelining-design.md](pipelining-design.md). `SMB.Engine` can keep
several requests that wait for their answers. One thing is different for
programs: a `Connection` now takes about 13 KiB from the heap when it is
created.

* The engine still has its one pending request, and a new table for up to 32
  that have been sent. `Park_Request` moves the pending READ or WRITE there.
  `Recall_Request` makes the one that a response answers the pending one again,
  by the MessageId in the packet's header, and returns it. The response is then
  checked as before (`Inspect_Interim_Response`, `Accept_Response`), and after
  an interim one the request is parked again, with its AsyncId.
* A response to a MessageId that is not in the table ends the connection, so
  also a second response to the same request, or one to the second MessageId of
  a request that takes several.
* `Begin_Request` checks what the design asks for: beside requests in flight it
  refuses everything but a READ or WRITE (`Invalid_State_Status`), and the 33rd
  request (`Resource_Limit`), before anything is sent. So parking a request
  never fails for lack of room.
* In an encrypted session, `Unwrap_Response` decrypts a frame before anybody
  knows to which request it belongs. It now needs the pending request or one in
  the table. While a decrypted response is held, no request begins and none is
  parked.
* What holds of the table is a type invariant of `Engine_State`, the first in
  this project: all MessageIds differ and are below the next one, the table has
  only READs and WRITEs, and there is a free place for the pending request.
  GNATprove proves it for every operation. As with postconditions, the test
  build runs it and the library build does not (`contracts.adc`).
* **`Connection` must not have a component whose type has an invariant.** GNAT
  14, 15 and 16 then compile the programs that use the library differently,
  whether the invariant is run or not. They copy the result of a function that
  has such an `in out` parameter, for instance of `Read` or `List_Directory`,
  to the stack of its caller. So a task with a small stack could no longer list
  a large directory. If the invariant is run, they also reject expressions such
  as `SMB.Client.Query_Information (Client, File).Size /= Size` with "value of
  actual may be affected by call in other actual". Therefore `Connection` keeps
  the engine's state on the heap now, held by an `SMB.Heap_Owner`.
  `make stack-check` compiles a program that keeps such results
  (`tests/result_caller.adb`) and accepts only frames of a fixed size.
* If the heap has no room for that state, creating the `Connection` raises
  `Storage_Error`. GNAT may still finalize the object then, so the state is the
  last component, and `Initialize` allocates it. With an allocator in the
  component's default expression, `Finalize` freed a pointer that had never been
  set.
* After its own finalization a `Connection` has no state any more. An object
  that is finalized later may still call `Disconnect` and the functions that only
  ask something of the connection, such as `Is_Connected`. Everything else raises
  `Constraint_Error` then.
* Tests: `tests/in_flight_tests.adb` (`test_suite in-flight`).

## The parts of a call (#203)

Phase 4 of [pipelining-design.md](pipelining-design.md): what `Read` and `Write`
need to have several requests in flight.

* `SMB.Core_Window` knows the parts of one call by their places and lengths and
  says what comes next: send a part, wait for an answer, or finish. It knows
  nothing of files and packets and counts bytes from the start of the call's
  data. The rules for short answers, the file's end and errors are all there.
* An answer without data is the end of the file only if its part was sent when
  nothing else was in flight. `Was_Alone` keeps that for each part.
* `SMB.Core_Transfer` stands between the window, the engine and the packets.
  `Prepare_Read` and `Prepare_Write` begin the request for the next part and
  write its packet, a WRITE's straight from the caller's array.
  `Take_Read_Answer` and `Take_Write_Answer` recall the request that a packet
  answers, have the engine check it, and put a READ's bytes in their place in
  the caller's array. Sending a request and parking it is left to `SMB.Client`.
* `Go_On` is False only for the function `Read`, which returns what lies before
  the first short answer.
* `SMB.Core_Request.Finish` now computes the signature over the packet where it
  is. It used to go through `Sign_Packet`, whose contract compares the packet
  with a copy of it, which for a WRITE would be 960 KiB on the stack of the test
  programs. No build runs its postcondition any more.
* No build runs the postconditions of the two new units either. They speak of
  every byte of a call, and would copy the caller's array.
* Tests: `tests/window_tests.adb` (`test_suite window`) compares calls with what
  one request at a time would give, for all orders and outcomes of four parts
  and for random calls. `tests/core_transfer_tests.adb` (`test_suite
  core-transfer`) runs calls through the engine against a made-up server.

## Read and Write with several requests in flight (#204)

Phase 5 of [pipelining-design.md](pipelining-design.md).

* `Run_Transfer` in `SMB.Client` is the loop for both. It asks
  `SMB.Core_Transfer.Decide` what comes next, and then sends and parks a
  request, or waits for the next final response, or ends. What a READ and a
  WRITE do differently is in the two procedures that it is instantiated with.
* `Write` takes data of any length now, and there is a procedure `Read` that
  fills an array of any length. The function `Read` has kept its limit of 1 MiB.
  It still ends at the first short answer, the other two go on.
* The procedure `Read` puts the data straight into the caller's array, and
  `Write` takes it from there. Until now each call had a copy of up to 1 MiB on
  the heap. The function `Read` still has one, because it does not know how
  long its result will be.
* `Transfer_Guard` ends the connection if a call is left while a request is
  pending or in flight, whatever the reason. Its `Finalize` also runs when the
  task is aborted, which an exception handler does not. The other operations do
  not have such a guard. If a task is aborted in one of them, the engine keeps
  the pending request and refuses every later one.
* An answer may be for any request in flight, so the receive deadline starts
  anew after each final one. Interim ones do not move it.
* `SMB.Transport` sets `TCP_NODELAY`.
* Every error raises the same exception as before, but some messages are
  different. A bad interim response is now an "SMB READ response" or "SMB WRITE
  response", too. A response to an unknown MessageId is `INVALID_PROTOCOL`, not
  `CORRELATION_ERROR`. If the server hangs up while requests are on their way,
  the system may report a reset instead of "peer closed SMB connection".
* Gone are the `Transfer` of `SMB.Core_Client` with everything that belongs to
  it, `Current_Read_Chunk` and `Current_Write_Chunk` of the engine, and the
  transfer arithmetic of `SMB.Core_Protocol`. The sections below that name them
  describe the library before #204.
* Tests: `tests/transfer_integration.py` (`make transfer-test`, in CI on Linux
  and Windows) has a server of its own, in Python. A case says how many requests
  the client must have in flight and which answers it gets then. The design had
  this in `adversarial_proxy.py`. That needs Samba behind it, which there is not
  on Windows, and passes on answers that Samba has made.
  The integration client reads and writes up to 64 MiB in one call against Samba
  and Windows.

## Several requests in flight: Windows Server and the speed (#205)

Phase 6 of [pipelining-design.md](pipelining-design.md), the last one.

* `tests/windows_integration.py` lets the server of the CI runner (Windows
  Server 2025) grant a client at most 16 credits (`Smb2CreditsMax`) for two
  more runs, one over SMB 2.1 and one encrypted over 3.1.1. A request of 960
  KiB costs 15 credits, so only one of them can be under way then.
* A Windows server follows a change of these limits only after a restart. That
  was seen with Windows 11. So the integration client looks at its credits when
  nothing is in flight. With a limit (`SMB_TEST_MAX_CREDITS`) they must pay for
  a request of 960 KiB and stay within the limit. Without one they must be at
  least the 128 that the client aims at. Programs cannot ask for the number:
  `SMB.Client.Current_Credits` is in `tests/`.
* In CI the client has 16 credits in these two runs and 551 in all others,
  where the server has its defaults, 512 to 8,192. With Samba 4.19.5 it has
  577. That is more than 128 because each request in flight asks for what is
       lacking when it is sent, as if it were the only one.
* Of the real servers only Samba is tried with SMB 3.1.1 without encryption.
  With its default settings a Windows server chooses a cipher whenever the
  client offers one.
* Tried by hand with Samba 4.19.5, as with the prototype: at most 40 and 16
  credits, requests of 64 KiB (`smb2 max read` and `smb2 max write`), and no
  multi-credit requests (port 139).
* The speed in MB/s, of 0.6.0 with calls of 960 KiB and of the library now with
  calls of 8 MiB:

  | Line | Session | WRITE, 0.6.0 | WRITE, now | READ, 0.6.0 | READ, now |
  | --- | --- | --- | --- | --- | --- |
  | none, the server in the same container | encrypted | 95 | 113 | 112 | 116 |
  | none, the server in the same container | signed | 47 | 51 | 49 | 52 |
  | 1 Gbit/s, round trip 0.5 ms | encrypted | 52 | 95 | 55 | 99 |
  | 1 Gbit/s, round trip 0.5 ms | signed | 33 | 48 | 34 | 47 |
  | 1 Gbit/s, round trip 20 ms | encrypted | 24 | 67 | 25 | 68 |
  | 1 Gbit/s, round trip 20 ms | signed | 19 | 41 | 19 | 40 |
  | 100 Mbit/s, round trip 10 ms | encrypted | 9 | 11 | 9 | 11 |
  | 100 Mbit/s, round trip 10 ms | signed | 8 | 11 | 9 | 11 |
  | Wi-Fi, from a Mac mini (M4) | encrypted | 23 | 44.5 | 16 | 25 |
  | Wi-Fi, from a Mac mini (M4) | signed | 18 | 35 | 13 | 24 |

  The server was Samba 4.19.5 in a container on a PC (Core i7-13700K). All runs
  but those over Wi-Fi were in that container, over lines simulated between two
  network namespaces or none at all, and GNAT Commons 27.0 had built both
  versions there as `smb.gpr` does. Those numbers are medians of five, without
  a line of three. Each pair ran in turn while the PC was less than 60 % busy.
  On the Mac GNAT 16.1 had built both, and the numbers are medians of five or
  six. The Wi-Fi went through an SSH tunnel, which carries 47 MB/s to the PC
  and 25 MB/s from it without SMB.
* So an encrypted transfer takes more than 80 % of what a line of 1 Gbit/s
  carries (117 MB/s) if the round trip is short, nearly 60 % with one of 20 ms,
  and almost all that the tunnel lets through. In a signed session AES-CMAC
  sets the limit, about 50 MB/s on the PC.
* A longer call gets closer to the line, because each call waits for its last
  answers before the next one begins. An encrypted session over the line with
  20 ms, in MB/s:

  | Call | 1 MiB | 2 MiB | 4 MiB | 8 MiB | 16 MiB | 32 MiB | 64 MiB |
  | --- | --- | --- | --- | --- | --- | --- | --- |
  | WRITE | 26 | 41 | 56 | 74 | 85 | 90 | 95 |
  | READ | 26 | 41 | 57 | 76 | 88 | 97 | 100 |

* Runs through the tunnel can stop. Three of 30 did, each in the READs of the
  library now, and each time the tunnel's own TCP connection was dead. The
  library is not the cause: plain data without SMB, 64 MiB to the PC and then
  64 MiB from it over the same connection, stopped in three of 30 runs.

## Links and listings (#207)

Phase 2 of [shares-design.md](shares-design.md). In every release up to 0.6.0
the connection ends when a Windows server answers about a junction or, over SMB
3.1.1, a symbolic link, and when a directory has a name that is not UTF-16 or
more than 100,000 entries. And with Samba 4.20 and later the calls that remove
and rename work on what is behind a link. The
[tables](shares-design.md#links-and-listings) of the design say what each call
does now.

* `Parse_Error` does not look at ErrorContextCount any more: over SMB 3.1.1
  Windows describes a symbolic link in an error context.
* In the response to a CREATE the flag may be 1: the server has followed a
  junction at the end of the path (`Followed_Reparse_Point`).
* A CREATE with DELETE access, which only `Remove_File`, `Remove_Directory` and
  `Rename` send, asks for the link itself (`Core_Protocol.Create_Options`). If
  the flag comes all the same, `Core_Client.Complete` ends the connection.
  Do not undo one of these without the other: when only the flag was accepted,
  removing a junction removed the directory behind it.
* Such a CREATE asks for DELETE and for no other access
  (`Core_Client.Access_Mask`). Samba 4.22 to 4.24 open a symbolic link itself
  only then. To a request that also asks to read the data they answer
  STATUS_OBJECT_NAME_NOT_FOUND, and no link could be removed or renamed. Files
  that the user may delete but not read can now be removed and renamed, too
  (tried with Windows 11).
* `Directory_Entry.Is_Link` comes from the tag of the reparse point, which the
  server sends in the place of EaSize.
* A listing that fails for a name or for its length sets only
  `Directory_Failed`. The engine stays valid, and `SMB.Client` closes the
  directory. By the contracts of `SMB.Core_Client` every other failure
  disconnects the engine, and `SMB.Client` looks only at that.
* `List_Directory` refuses a name with `/` or `\` in it, and does not end the
  connection. A program that puts such a name behind its directory gets to
  another place, on the share or on its own disk. All releases up to 0.6.0 pass
  such names on. Samba's client library did so, too
  ([CVE-2019-10218](https://www.samba.org/samba/security/CVE-2019-10218.html)).
  A Samba server with `mangled names = no` sends one for a Unix file that has
  a backslash in its name. By default it sends a short name instead.
* STATUS_FILE_CLOSED and STATUS_NETWORK_NAME_DELETED as the answer to a CLOSE
  free the file's place among the 256 (`Core_Protocol.Means_Closed`). With
  another error the file stays open, and its owner can call `Close` again. But
  when a call fails and the server refuses its CLOSE, too, nobody has that
  file's handle any more. It keeps its place until the connection ends.
* Tests: `tests/links_integration.py` (`make links-test`, in CI on Linux and
  Windows) has the server of `tests/transfer_integration.py` and knows every
  request that should come. It also has listings of exactly 100,000 entries and
  4,096 pages, and of one more. `tests/windows_integration.py` goes through the
  design's table on a real server, over SMB 3.1.1 and 2.1. Both use
  `tests/path_client.adb`, which makes the calls given on its command line, and
  so does `tests/samba_integration.py` for the links of a Samba server.
* CI has Samba 4.19.5, which ignores FILE_OPEN_REPARSE_POINT. So CI's Samba
  cannot show that these requests are right. `tests/links_integration.py` only
  says that they have not changed. Whoever changes them has to run
  `tests/samba_integration.py` with a newer Samba. 4.20.4, 4.21.4, 4.22.3,
  4.23.6 and 4.24.7 were tried in containers: an `ubuntu:24.04` image whose
  package sources name a later release, such as `resolute` for 4.23.6.
* The part for the Windows server can be tried without the CI runner, in
  Windows Sandbox, which has a real SMB server. Its network has to be on:
  without one nothing listens on port 445.

## The table of shares in the engine (#208)

Phase 3 of [shares-design.md](shares-design.md). `SMB.Engine` can keep up to 64
shares of its session, each with its open files. `SMB.Client` used only one of
them until #209.

* At most one share is the current one. Requests are for it, and the phase is
  `Share_Connected`. In the phase `Authenticated` none is the current one, but
  some can be connected. `Select_Share` and `Select_Share_Of`, which takes a
  file, choose a share. `Leave_Share` chooses none, as a TREE_CONNECT needs it.
  While a request waits for its answer, or an answer for its use (`Is_Busy`),
  all three refuse.
* A file counts as open only while its share is the current one. At other times
  `Validate_Handle` refuses it as if it were closed, and so does everything
  that builds a request for it.
* `SMB.Core_Transfer` looks for its file before each READ and WRITE, no longer
  only when a call starts. So a `Transfer` keeps the file's token now, and not
  its FileId.
* The ticket in a `Share_Token` is the next MessageId at the moment when the
  share comes into the table. The share's own TREE_CONNECT has just raised that
  number. So no share before had this ticket, and there is no counter of its
  own for it, which could run out.
* If a new share gets the TreeId of one in the table, the older one is gone
  with its files: the server must have ended it.
* A TREE_DISCONNECT ends the share with its files, whatever the server answers.
  Before, a refused one left the share connected in the engine.
* `Parse_Response` also accepts shares of named pipes and printers
  (`Is_Disk`). `Mark_Share_Connected` decides whether files can be opened on a
  share (`Can_Open_Files`). If not, only a TREE_DISCONNECT or a LOGOFF can
  begin while it is the current one.
* What holds of the table is part of the type invariant of `Engine_State`. Two
  of its clauses are there for the proof: for a TREE_CONNECT that has begun
  there is a free place, and its share will get a ticket higher than all others
  (`Is_Connecting_Share`).
* The proof did not get through `Parse_Response`'s postcondition any more when
  that also said what kind of share it is. So this is a contract case, and
  `Parse_Tree_Connect` a procedure of its own. Put what comes next apart, too:
  the postcondition is proved for all commands at once.
* `Handle_Matches` and `Valid_Handle` are defined in the engine's body. So the
  proof of `Core_Transfer` knows only what the contracts say of them, and the
  contract of `Validate_Handle` has to say that the file has the access that
  was asked for. And for the provers two FileIds with the same bytes are still
  two values: a function whose definition is hidden, such as
  `Is_Write_Fields`, needs a lemma to hold for both (`Lemma_Write_Fields`).
* The invariants of `SMB.Engine`'s loops are not checked at run time any more,
  nor does the ghost code of `Core_Transfer.Prepare_Read` and `Prepare_Write`
  run. All of it is for the proof. At run time each step of a loop went through
  the whole table of files again. That was most of the work of a CLOSE, and the
  shares made it more. Processor time of the client, with 200 other files open
  (medians of three runs in turn, encrypted, GNAT 15.2, on a busy PC):

  | Call | Before the shares | With the shares | Without these checks |
  | --- | --- | --- | --- |
  | Open and close a file | 299 µs | 518 µs | 159 µs |
  | `Read` of 4 KiB | 135 µs | 206 µs | 123 µs |
  | `Write` of 4 KiB | 132 µs | 178 µs | 134 µs |
* Tests: `tests/share_tests.adb` (`test_suite shares`). What `SMB.Client` does
  if no files can be opened on a share has been in `shares_integration.py`
  since [#209](#shares-in-smbclient-209).

## Shares in `SMB.Client` (#209)

Phase 4 of [shares-design.md](shares-design.md), whose rules hold. The
[README](../README.md#several-shares) says how a program uses it.

* `Connection.Shares` has 64 places. One for a share in use has its name, its
  token in the engine and the numbers of its uses. A place without uses is
  free, and a new share gets the first one. A `Share` is the number of a use
  and that of its connection, the first one that the engine has given the
  connection. The engine gives it a new one with each `Connect`, because it
  has to tell the files of one logon from those of the next.
* Every call first makes its share the current one in the engine: `Use_Share`
  for a path, `Use_Share_Of` for a file. If another share has got the TreeId,
  these two raise the error that the server would have sent (`Is_Replaced`).
* `Connect_Share` joins a share that is there, unless the server has said that
  it has ended (`Has_Ended`), or has given its TreeId away, which the engine
  knows.
* `Disconnect_Share` and `Disconnect` go on after an error and raise the first
  one when they are through (`Kept_Error`). An error that ends the connection
  takes the place of an earlier one.
* `List_Directory`, `Rename`, `Read`, `Write`, `Query_Information` and
  `Set_Size` clear a connection once more when they find that it has ended.
  Before #213 that also cleared what a failed logon had left in
  `Last_Kerberos_Error` and `Last_Unverified_Authentication_Status`, and in
  0.6.0 nearly every call did so. Now only `Connect` and `Disconnect` do, as
  `smb-client.ads` says. `tests/kerberos_client.adb` tries the other calls
  after each logon that fails.
* A call that is aborted can leave a request without its answer. `Read` and
  `Write` then end the connection (`Transfer_Guard`). After another call the
  engine stays busy and refuses every request, as before. `Is_Connected` is
  still true, and only `Disconnect` helps. It ends the connection, but raises
  `SMB.Protocol_Error`. `Connect` and `Authenticate` can be aborted halfway,
  too. Then also only `Disconnect` helps, which raises nothing before the logon
  is complete, and `Is_Connected` can be false.
* With GNAT, an abort takes effect after the next finalization of an object,
  not at every assignment. The table of shares has to be right at each such
  place:
  * The vectors of uses do without the checks for tampering. With them, GNAT
    finalizes an object each time it looks for a number in a vector. In
    `Disconnect_Share` for the default share an abort could then take effect
    when that share is forgotten, but its use has not ended. Only `Disconnect`
    could end that use then.
  * A new share comes into the table only after the server's answer, in
    assignments between which no abort takes effect.
  * The table is an array. A loop over a vector has such places, and one of
    them was between the end of a share's uses and its TREE_DISCONNECT.
* GNAT 14.2 has more such places. At one of them an abort can damage the heap:
  a new object that needs finalization is already in the run-time's list, but
  not initialized yet (`Allocate_Any_Controlled` in `s-stposu.adb`). That is
  another reason for the array. `List_Directory` still has a vector that grows
  in this way, as in 0.6.0. GNAT 15.3 and 16.1 do not have this place.
* Tests: `tests/shares_integration.py` (`make shares-test`, in CI on Linux and
  Windows) goes through the rules with a made-up server, as
  `tests/links_integration.py` does, and checks the TreeId of each request.
  `tests/samba_integration.py` has two shares with files of the same names, a
  share that the server ends, shares that cannot be had, and 64 at once. So has
  `tests/windows_integration.py` since #210. The calls with Samba were also
  tried with 4.20.4, 4.21.4, 4.22.3, 4.23.6 and 4.24.7, and all ended as with
  CI's 4.19.5. All three use `tests/path_client.adb`, whose calls can name a
  share.
* `Test_Aborts` aborts a task at a chosen one of these places, without a clock.
  `tests/shares_integration.py` does so with each call at every place that it
  has with the GNAT at hand, 15 or later. Afterwards all must be as before the
  call or as after it, or only `Disconnect` may work. When the program then
  ends the uses that it knows of, no share may be left. And after `Disconnect`
  the same `Connection` can connect again.
* That script makes about 1,800 connections. Windows has 16,384 ports for
  outgoing ones and keeps each for two minutes, so do not run several at the
  same time.
* In these calls Windows and Samba differ in one point: a share to which the
  user has no right. Samba refuses the TREE_CONNECT. Windows connects the
  share, and refuses each file and listing.
* AdaMutant leaves `src/smb-client.adb` out. So 82 mistakes were put into these
  parts one by one, by a script. `tests/shares_integration.py` alone finds all
  but three, which change no result. Without `Has_Engine` in
  `Disconnect_Share`, the table of a finalized `Connection` is empty anyway. A
  use can also get its number after it is in the vector, because no abort takes
  effect in between. And `Reserve_Capacity` only matters when the heap has no
  room.
* Since #211 `tests/samba_integration.py` and `tests/windows_integration.py`
  also make calls in a random order, 400 for each seed. `Model` in
  `tests/shares_integration.py` chooses them and says how each has to end, from
  `src/smb-client.ads` and [shares-design.md](shares-design.md). It has up to
  five uses and the default share, for four shares in two folders, five files,
  and a server that ends a share. `ADASMB_RANDOM_SEEDS=9-17` says which seeds,
  0 to 2 by default. Three do not reach all that the model knows. So CI's six
  runs with Samba have 0 to 17 between them, and Windows Server has 9 to 17.
  An error names the seed, and `Model(seed).calls(400)` gives its calls.
* With the seeds 0 to 17 this test alone finds 37 of the mistakes above. The
  review of #211 put in one more, which no test had noticed until then: a
  `Connect_Share` that takes a new default share in the place of one that the
  server has ended, instead of raising `SMB.Invalid_State`. These calls find
  it, and `tests/shares_integration.py` has that case now, too.
* The random calls passed with 1,200 seeds in each of three settings of Samba
  4.23.6, 1.5 million calls, and with 60 on Windows 11 over SMB 3.1.1 and 2.1.
  A larger program of this kind, which is not in the repository, made 4.95
  million calls with the same Samba, for two connections and up to 16 uses of
  eight shares. All ended as its model said.
* To find its share costs a call nothing that could be measured, neither with
  4 KiB nor with 8 MiB. The
  [engine's section](#the-table-of-shares-in-the-engine-208) has numbers.
* The memory does not grow. A program made 2,000 connections one after the
  other, encrypted, signed and over SMB 2.1 (Linux, GNAT 15.2), and 500 on
  Windows (GNAT 14.2 and 16.1). Each used seven shares, had some calls refused
  and left some files and shares to `Disconnect` or to the finalization. Its
  memory and its handles stayed the same, and valgrind found no lost block of
  the library's.
* valgrind reports that a jump in `SMB.Engine.Mark_Negotiated` depends on a
  value that is not initialized, once for each `Connect`. That is no mistake.
  GCC compares three neighbouring components in one step, together with an
  unused byte between them that cannot change the result. Without optimization
  (`-O0`) valgrind reports nothing.

## SMB 3.1.1 negotiate contexts (#120)

`SMB.Core_Negotiate` (`src/smb-core_negotiate.ads`, `.adb`) is the first
part of phase 3. Nothing calls it yet.

* `Request (Guid, Salt, Allow_21)` returns the 102-byte NEGOTIATE request
  body: SecurityMode 3 as today, Capabilities `0x40` (encryption) only,
  dialect `0x0311` and, with `Allow_21`, `0x0210`, then the preauth
  integrity context (SHA-512 and the 32-byte salt) and the encryption
  context (GCM, then CCM). The contexts start at body offset 40 (104 from
  the header) with one dialect or two, so the layout does not depend on
  `Allow_21`. The contexts are byte for byte those of Microsoft's A.1
  request, which the test checks. `Request` is completed in the spec's
  private part, so the engine's proofs can see the bytes it sends.
* `Check_Response_Contexts (Packet, Cipher, Status)` takes the whole
  response, header included, because the offset fields count from the
  header. It applies the design document's rules and returns the cipher,
  or `No_Cipher` with any failure. A compression, transport, RDMA or
  signing context fails it, since we offer none. (#132 offers and accepts
  a signing context.) It also requires the
  first context at or after offset 128, the end of the fixed response body
  (ours).
* It does not check DialectRevision or call anything; the engine pull
  request does that, takes the salt from the entropy source and hashes the
  messages.
* Mutation testing shaped the code: every four-byte field holds a value
  below 2**16, so they are written as two bytes and two zeros; bounds are
  written as additions (`Position + 8 > Packet'Length`) so that `>` and
  `>=` differ in some test; and only positions the loop advances to are
  checked inside it, since the first is checked before.

## Preauth integrity hash (#121)

`SMB.Core_Preauth.Update (Value, Message)` sets `Value` to SHA-512 of
`Value` followed by `Message`; `Initial` is the 64 zero bytes. The test
replays Microsoft's A.1 and A.2 chains, from the NEGOTIATE request to the
second SESSION_SETUP request, and derives each session's signing,
encryption and decryption keys with `SMB.KDF` from the final value: they
are the published keys. The A.1 and A.2 messages are shared constants in
`tests/test_suite.adb`, for the engine tests to reuse.

* Hash every message whole, from its header, without the TCP framing, and
  not the final, successful SESSION_SETUP response.
* The hash state is 64 bytes per connection and per session in progress;
  the engine pull request decides where it lives.

## AES-CMAC message signing (#122)

`SMB.Core_Wire.Sign_CMAC` and `Verify_Signature_CMAC` are the SMB 3.1.1
forms of `Sign` and `Verify_Signature`: AES-128-CMAC over the whole message
with the Signature field zeroed, under a 16-byte key typed as
`SMB.AES.Key_128`. Nothing calls them yet.

* They are separate procedures, not an algorithm parameter of `Sign`, so
  the contracts that `core_connection`, `core_client` and the engine prove
  against stay as they were. The engine pull request picks one by dialect.
* `Verify_Signature_CMAC` feeds the header, a zero signature and the rest
  to the incremental CMAC. The rest is skipped when empty: for a bare
  header that ends at `Natural'Last`, its first index would overflow,
  which GNATprove reported and a test now covers.
* Like `Sign`, `Sign_CMAC` has a postcondition with `Data'Old`, which
  `-gnata` copies at run time, so it is not on the stack check's list of
  static frames; `Verify_Signature_CMAC` is.
* The final SESSION_SETUP responses of Microsoft's A.1 and A.2 examples
  are the published vectors: each verifies with its session's derived
  signing key.

## SMB 3.1.1 in the engine (#123)

Phase 3 is complete: `Connect` offers SMB 3.1.1 by default and signs a
3.1.1 session with AES-128-CMAC.

* `SMB.Client.Connect` has `Dialects : Dialect_Policy := SMB_311_Only`.
  `SMB_311_Or_21` also offers 2.1. `Negotiated_Dialect` reports the result.
  This changes behavior: a 2.1-only server now needs `SMB_311_Or_21`.
* `SMB.Core_Connection.Prepare_Negotiate` takes the salt and `Allow_21`,
  sends `SMB.Core_Negotiate.Request` and keeps the request's preauth hash.
  `Complete` accepts 3.1.1 only with valid negotiate contexts, and 2.1 only
  when it was offered; its postcondition proves that downgrade rule.
  `Parse_Response` accepts both dialects, records the one chosen in
  `Response_Info.Dialect`, and rejects SMB 3 capabilities only from a 2.1
  server (Samba sends multichannel with 3.1.1).
* The engine records the dialect, the cipher and the connection's preauth
  hash (`Mark_Negotiated`). `Current_Signing_Key` stays the NTLM session
  key, which also keys the SPNEGO mechListMIC; a 3.1.1 session signs with a
  separate key, `Current_SMB3_Signing_Key`, that
  `Derive_SMB3_Signing_Key` (now `Derive_SMB3_Keys`) sets to `SMB.KDF.Derive` of the session key and
  the session's preauth hash. Its postcondition proves that provenance and
  lists every other accessor as unchanged, because the accessors are
  completed in the body and callers cannot see that they depend only on
  other fields.
* The session's preauth hash lives in `SMB.Core_Client`'s `Authentication`
  record, so hashing does not change the engine state. `Prepare_Negotiate`
  starts it from the connection's, `Complete_Challenge` adds the challenge,
  and `Prepare_Authenticate` adds the second request once its header is
  written, then derives the key. The engine verifies the final response
  with AES-CMAC under it.
* Every request signer (`Sign_Packet` in both units, and the direct call in
  `Prepare_Close`) picks HMAC-SHA256 or AES-CMAC by `Current_Dialect`.
  (Since #132, `Sign_Packet` picks by `Current_Signing`. Since #194
  `Prepare_Close` calls it too.)
* The cipher is negotiated and recorded but not used; a share or session
  the server wants encrypted is refused. Because the request now offers
  encryption, that includes servers that only prefer it (Samba's
  `server smb encrypt = desired`, Windows' `EncryptData` without
  `RejectUnencryptedAccess`), which accepted this client unencrypted over
  2.1: the session flag fails SESSION_SETUP as `Invalid_Protocol`, the
  share flag fails TREE_CONNECT as `Unsupported_Feature`. Phase 4 encrypts
  and removes this regression.
* Samba runs twice in CI: as before with 2.1 for the proxy tests (every
  integration client passes `Test_Dialects.Policy`), and with
  `ADASMB_SMB311_ONLY=1`, a 3.1.1-only server with mandatory signing, for
  `integration_client` in its default policy (and, since #142, the proxy
  cases that 3.1.1 can run; see that section).

## The transform header (#124)

`SMB.Core_Transform` seals a message into a TRANSFORM_HEADER and checks and
opens a received one. It is a stateless SPARK unit, like
`SMB.Core_Negotiate`, and nothing calls it yet.

* `Seal` takes the whole 16-byte Nonce field and keeps only the bytes the
  cipher uses (11 for CCM, 12 for GCM), with zeros after them, so
  Microsoft's examples, whose nonces are random, test it. `Counter_Nonce`
  is the nonce the engine will use: a 64-bit counter in little-endian
  order, then zeros.
* `Unwrap` applies every check that `docs/smb3-design.md` lists under
  Encryption, except that it asks the decrypted message to start with
  `FE 'SMB'`, not just not to start with `FD 'SMB'`. On any failure every
  byte after the header is zero, so a caller cannot use the ciphertext or
  a forged plaintext by mistake.
* `Test_AES_CCM` and `Test_AES_GCM` pass each of Microsoft's eight
  transformed messages to `Check_Transform_Vector`, which seals the
  plaintext back into the published bytes and opens them.

## Encryption in the engine (#125)

* `Derive_SMB3_Keys` (renamed from `Derive_SMB3_Signing_Key`) also derives
  the encryption (`SMBC2SCipherKey`) and decryption (`SMBS2CCipherKey`)
  keys when a cipher was negotiated, and sets the nonce counter to 1.
  `Mark_Authenticated` turns encryption on (`Is_Encrypting`), so the final
  SESSION_SETUP exchange is the last one in the clear.
* `Seal_Request` seals with `Counter_Nonce (Next_Nonce)` and advances the
  counter; `Counter_Exhausted` at `QWord'Last`. The counter is assigned in
  five places only (`Initialize`, `Invalidate`, `Derive_SMB3_Keys`,
  `Seal_Request` and, since #180, `Accept_Logon`).
* `Unwrap_Response` decrypts a frame in place and sets
  `Holds_Decrypted_Response`. `Accept_Response` and
  `Inspect_Interim_Response` refuse anything else while encrypting, and
  consume the flag. A decrypted response may claim a signature or not:
  Windows clears SMB2_FLAGS_SIGNED in encrypted responses, while Samba copies
  the request's flags (`smbd_smb2_request_setup_out`) and so claims one it
  never computes, when the request had the flag (until #194). The first Samba
  run failed on exactly that. So
  `Validate_Header` gets the packet's own flag, no signature is read, and
  `Response_Header_Matches_Request` does not constrain the flag of a
  decrypted response. `Receipt_Signed` still records the request's
  expectation, so the phase transitions are unchanged.
* Requests were also signed inside the transform until #194 (above).
* `Response_Info.Encrypt_Data` reports SESSION_SETUP's ENCRYPT_DATA session
  flag (the only nonzero SessionFlags accepted; guest and null still fail)
  and TREE_CONNECT's ENCRYPT_DATA share flag. The engine refuses the session
  flag with `Unsupported_Feature` when no cipher was negotiated. (#125 tested
  for the cipher keys instead, which Windows broke; see #126.) Until
  [#208](#the-table-of-shares-in-the-engine-208) it refused the share flag in
  the same way. Now no file can be opened on such a share.
* The facade: `Receive_Response` declares the received frame as a variable
  initialized by `Receive_Frame`. GNAT leaves that object on the secondary
  stack, so it can be decrypted in place without a frame-sized primary
  stack frame. A heap copy that was returned from inside its owner's scope
  made the frame runtime-sized, because the result had to be copied before
  the owner freed it. `Send_Request` replaces every direct `Send_Frame` and
  seals into a heap buffer once the engine encrypts. `Connect` gains
  `Require_Encryption` and the client `Is_Encrypted`.
* Samba runs four times in CI. The 3.1.1 runs set
  `server smb encrypt = off` (signing only; the integration client also
  checks that `Require_Encryption` refuses the server), `= default` (a
  cipher is negotiated but not required, and the client encrypts anyway)
  and `= required` (the client passes `Require_Encryption`). The client
  checks `Is_Encrypted` in each.

## Windows server interop (#126)

* The Windows CI job runs `tests/windows_integration.py` against the
  runner's own SMB server (Windows Server 2025; the job is an
  administrator on a disposable VM). The harness adds a local account with
  a random password it generates and never prints, and a share with the
  Samba test's fixture. It runs `integration_client` (3.1.1 only) three
  times:
  * a cipher negotiated but not required;
  * `EncryptData` on and only `AES_128_GCM` allowed;
  * the same with only `AES_128_CCM`.
  Then it restores the server settings and removes the share and account.
  It refuses to run without `ADASMB_WINDOWS_SERVER=1`.
* The first run passed as it was. The required run failed: Windows sets
  SMB2_SESSION_FLAG_ENCRYPT_DATA in the challenge response already, and the
  engine refused that flag whenever the cipher keys did not exist yet. The
  rule now tests for a negotiated cipher. Its `Nt_Status := 0` had been
  annotated as unreachable for a non-success response; a unit test now
  covers an encrypted challenge without a cipher.
* Windows encrypts the LOGOFF response, as Samba does, so `Disconnect`
  passes; the watch item from #125 is closed. Windows accepts encrypted
  requests with SMB2_FLAGS_SIGNED and a signature, which this client sent
  until #194, and without them, and a NEGOTIATE without NETNAME.
* With its default settings, a Windows server negotiates a cipher whenever
  a 3.1.1 client offers one, so the signing-only 3.1.1 path is tested
  against Samba only. SMB 2.1 is tested against Windows too since #184.

## Next steps

* Kerberos is done as [kerberos-design.md](kerberos-design.md) planned it.
  "Later" there lists what could follow.
* Faster transfers came before the next feature, by the maintainer's decision
  of 2026-12-31: [AES](#aes-on-four-blocks-at-once-191),
  [`-O2`](#the-library-is-built-with--o2-192),
  [GHASH](#ghash-from-precomputed-multiples-193),
  [the double signature](#an-encrypted-request-is-not-signed-as-well-194) and
  [a transfer's data](#a-transfers-data-at-run-time-195), whose section has
  the times. What is left is almost only the ciphers, and then the line.
* The features after it, in the maintainer's order of 2026-11-18: several
  requests in flight, several shares per connection, DFS, share listing
  (DCE/RPC), then the remaining file operations (times and attributes,
  locks, leases, change notification, ACLs, streams, reparse points,
  server-side copy) and durable handles. Since 2026-12-30 they come before
  the rest of Platinum. The first two are done as
  [pipelining-design.md](pipelining-design.md) (#200 to #205) and
  [shares-design.md](shares-design.md) (#206 to #210) planned them. The
  sections about the second are
  [links and listings](#links-and-listings-207),
  [the engine](#the-table-of-shares-in-the-engine-208) and
  [the API](#shares-in-smbclient-209).
* Both are in 0.7.0: the maintainer decided on 2027-01-01 that it waits for all
  phases of the second. Its notes say what programs have to do that copy or
  delete whole trees (README, `Is_Link`).
* SPARK Platinum ([platinum-design.md](platinum-design.md)), whose
  decisions the maintainer approved on 2026-11-18: phase 2 is merged
  (#149); phase 3 (the SMB2 messages) started with the header (#150) and
  CLOSE, READ and WRITE (#152), then SESSION_SETUP, TREE_CONNECT, LOGOFF
  and TREE_DISCONNECT (#155), then CREATE and QUERY_DIRECTORY (#157),
  then QUERY_INFO and SET_INFO (#158), then the 3.1.1 NEGOTIATE (#159),
  then the transform header (#160), then the requests of `Core_Query`
  and `Core_Resize` (#161), which ends phase 3's builders. Phase 4
  (text) did UTF-8 to UTF-16 (#162), UTF-16 to UTF-8 (#163) and
  `Validate_UTF16` (#164). Phase 5 (hashes and HMAC)
  started with SHA-256's compression function (#168) and its context and
  digest (#169), then SHA-512 and the preauth hash (#170), then MD5 and
  MD4 (#171). HMAC is next.
* Submit a release to the Alire index only when the maintainer says so.
  * The index manifest is `alire.toml` at the release tag with an
    `[origin]` section added: `commit` is the tag's commit and `url` is
    `git+https://github.com/gomurin0428/AdaSMB.git`, as in the index's
    `index/sm/smb/smb-0.2.0.toml`.
  * `alr publish` wrote that file for 0.1.0. Later ones were written by
    hand in the same form, on a branch of the fork gomurin0428/alire-index
    cut from the index's `stable-1.4.0`.
  * The index is a third-party repository: leave the Claude session URL
    and any `Claude-Session:` commit trailer out of pull requests and
    commits there.
  * The manifest's `website` is the maintainer's article about the library
    since 0.5.0, not the GitHub page: the maintainer's wish. The index
    accepts any website.
  * Before the tag, build a project as a user makes it (`alr init --bin`,
    then `alr with smb --use=<checkout>`), with GNAT 14 and with the newest
    GNAT. For 0.5.0 that showed what the next section describes. Let one
    such project, without switches, name every public unit: GNAT 14 and 15
    reject ghost policies in a spec that 16, the only GNAT in CI, accepts.
  * That does not show the upgrade, since `--use` pins the checkout. For a
    0.x crate `alr with` writes a tilde dependency (`~0.4.0`), which allows
    0.4.1 but not 0.5.0, so the notes of a new 0.x release must tell its
    users to change the line and run `alr update --online` (without the
    option, `alr` refreshes its copy of the index once a day).
  * Rehearse that upgrade with the whole index, not with a copy cut down to
    a few crates. Right after a refresh, alr 2.1.1 on Windows spends the
    solver's time limit on loading the 2,645 files: `alr -n update` ends
    with "New solution is incomplete (timed out)", and a second
    `alr update` works. At a terminal it asks whether to keep solving, and
    "yes" works. The notes of 0.5.0 say so.
  * The notes say how many checks GNATprove proved. `proof.yml` runs on `main`
    only, one run at a time: for 0.6.0 the release commit's ended three and a
    half hours after the merge. Meanwhile the same sources were proved on the
    PC, from nothing, with the options of `make prove` and `-j18`: 11,677
    checks in 2 h 17 min. CI's run had the same number. 0.7.0's release commit
    changed no proved source, so its notes link the run of the last commit
    that did: 12,761 checks. A Mac mini (M4) had proved as many, from nothing,
    in 2 h 31 min.
  * Open the index pull request before the GitHub release, and link it in
    the notes: until it is merged, `alr with smb` still gives the previous
    release. That took from 75 minutes to almost three days. The index
    merges a new release of a crate it already has by itself: its bot looks
    once an hour, and wants the checks passed and the last push an hour old.
  * One of the index's checks can fail for a reason of its own: for 0.6.0 a
    macOS machine could not resolve github.com. Only the index's maintainers
    can run a job again. Closing the pull request and opening it again runs
    every check, but the merge bot also counts the failed run as long as the
    head commit is the same, and leaves the pull request to the maintainers
    (label `auto-merge: manual`). Push an empty commit instead: the bot then
    sees only the new runs. It squashes the commits, and its hour starts anew.
* The adversarial proxy speaks 3.1.1 signing (#142) and encryption (#144;
  below). Hostile transform headers themselves are covered by unit tests
  through the engine. The other proxy modes still run over 2.1 only.

## Callers in Ada 2012 (#174)

* A new Alire project that names `SMB.Client`, and the README's own project,
  did not compile on `main`: "declare expression is an Ada 2022 feature".
  The compiler reads the specs of the library's units in the caller's
  language mode, not in `smb.gpr`'s, and GNAT's default is Ada 2012 (14.2,
  15.3 and 16.1 alike). It began with #159, whose specification was the
  first to use Ada 2022 syntax, and had reached 23 of the 44 units. No
  release has the problem: 0.4.0 is from before.
* A caller can set Ada 2012 for the library's bodies too, with
  `-cargs:Ada -gnat2012` or with the global switches or configuration
  pragmas of its project's `Builder` package. Two bodies use Ada 2022.
* CI missed it because #149 had moved the example to `-gnat2022` with the
  library.
* So a unit that uses Ada 2022 starts with `pragma Ada_2022`: seven specs
  and two bodies did. (Since #194 it is six specs: `Core_Request`'s, and no
  longer those of `Core_Query` and `Core_Resize`. Since #195 it is three
  bodies, with `Core_Transport`'s.)
* Tests: `make check` and Windows CI build the library a second time with
  `-gnat2012` (and without `contracts.adc`, which could set the mode as
  well), which fails without any one of these pragmas.
  `smb_example.gpr` leaves GNAT's defaults alone, as a caller's project
  does: no language switch and no `-gnata`.
* GNAT 14 and 15 warned, wrongly, about eight constants of declare
  expressions in the hash specifications, so the library did not build for
  a caller that sets `-gnatwe` for the whole build. A `pragma Warnings`
  pair inside the three packages silences them. At the top of the file, it
  would silence the caller's own warnings as well.
* The sources need `smb.gpr`, or at least `-gnata`. Without it GNAT rejects
  `Core_Protocol`, `Core_Text` and `Crypto` ("incompatible ghost
  policies"), which set `Ghost => Check` again after a part that ignores
  ghost code. 0.4.0's sources compiled without a switch.
* CI's server tests run the test project's build, which compiles `src/`
  itself with every contract checked, not the library as `smb.gpr` builds
  it for callers. So for 0.5.0 the integration client was also built by
  hand, as Ada 2012 in a project of its own that `with`s `smb.gpr`, with
  GNAT 14.2, 15.3 and 16.1 on Windows (and with `-O3 -gnatn` on 14.2 and
  16.1). It passed against Samba 4.19.5 each time: SMB 2.1 signed, and
  3.1.1 signed, encrypted, and limited to AES-256-GCM.
* For 0.6.0 that was done again, without `-O3`, and on Linux with Ubuntu
  24.04's GNAT 14.2, too. `test_suite`, `spec_test`, the comparison scripts and
  the transport, NTLM and Kerberos client tests also passed with the library as
  callers get it, on Windows with the same three compilers, on that Linux and
  on macOS (ARM64) with GNAT 16.1. For that, a copy of the tree got a
  `smb_tests.gpr` that `with`s `smb.gpr`, has only `tests` as a source
  directory, has no `Builder` package and, on Windows, links with
  `-Wl,--stack=0x4000000`.
* `smb_tests.gpr` needs GNAT 15 or later since #149: 14.2 crashes on
  `smb-core_protocol.adb` under `tests/initialize_scalars.adc`. Without
  that file 14.2 builds it, and `test_suite` then runs out of the 2 MiB
  main stack on Windows, as 0.4.0's does; it passes with
  `-Wl,--stack=0x4000000`.

## NTLM signing, which Windows servers will require

* From May 2027 Windows servers require NTLM signing by default
  ([KB5135557](https://support.microsoft.com/en-us/servicing/os/windows/docs/2026/11/kb5135557-ntlm-signing-security-improvements)).
  The setting came with the updates of November 2026:
  `ServerRequireNtlmSign` = 1 under
  `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0`, in force at once.
* 0.5.0 passes. On 2026-12-30 the integration client ran against Windows 11
  Enterprise 24H2 (build 26100.9974) in Windows Sandbox with the setting at
  0 and at 1. A build that did not offer NTLMSSP_NEGOTIATE_SIGN was refused
  at 1 with STATUS_NOT_SUPPORTED, so the setting was in force.
* The client does not negotiate NTLMSSP_NEGOTIATE_KEY_EXCH, which needs RC4.
  So the server logs its logons as event 4023, a warning, with "Session Key
  Status: Missing" and the flags 0x20888215. The KB's table wants that flag
  too, but the server does not ask for it today.
* `tests/windows_integration.py` runs NTLM with the setting at 1 since #184,
  but does not check that it is in force. The runner's image gets the monthly
  updates, so the Windows job will show it if a server begins to ask for more.

## AES-GMAC only when the caller allows it (#172)

* Why: AES-GMAC's nonce comes from the MessageId, and two messages signed
  under one key and nonce let a man in the middle forge signatures
  ([CVE-2026-126983](https://www.samba.org/samba/security/CVE-2026-126983.html)).
  The advisory names two ways a nonce repeats: a session bound to further
  connections (multichannel), which it calls a problem of the protocol that
  affects Windows as well; and Samba's error response to a SESSION_SETUP on
  another connection, signed with the named session's key under a MessageId
  the attacker chose. This client binds no sessions, but the second needs
  no bind. Samba removed AES-GMAC (4.23.14, 4.24.10, 4.25.3, and Ubuntu
  24.04's 2:4.19.5+dfsg-4ubuntu9.12). The client had offered it first since
  #132.
* The maintainer decided on 2026-12-29 to stop offering it, but to keep it
  working for a caller who asks, for compatibility.
  `Connect (..., Signing => AES_CMAC_Or_GMAC)` offers AES-CMAC, then
  AES-GMAC. The default, `AES_CMAC_Only`, offers AES-CMAC alone, and a
  response that chooses AES-GMAC then fails `Connect`.
* Who needs the option: only a server limited to AES-GMAC. MS-SMB2 3.3.5.4
  has a server without a common algorithm use AES-CMAC. A Samba from
  before the fix with `server smb3 signing algorithms = AES-128-GMAC`
  refuses the default client instead (STATUS_INVALID_PARAMETER).
* What a server that has both chooses, when both are offered: that Samba
  with its default algorithms, AES-GMAC, although AES-CMAC comes first (it
  goes by its own order); Windows 11 (build 26300, NEGOTIATE only),
  AES-CMAC (it goes by the client's: Windows Server 2025 chose AES-GMAC
  when the client offered that first). For the default client both choose
  AES-CMAC.
* `Allow_GMAC` runs next to `Allow_21`, from `Connect` through
  `Core_Connection` (`Connection_State_Snapshot` records it) to
  `Core_Negotiate.Request` and `Check_Response_Contexts`. The latter and
  `Core_Connection.Complete` state that AES-GMAC signs only when it was
  offered.
* The signing context now comes before the encryption context. There one
  algorithm (12 bytes) and two (14) both pad to 16, so `Request_Length` is
  still a constant: 122 bytes, 186 with the header (126 and 190 before).
  Servers take contexts in any order (2.2.3.1). Samba 4.15 and 4.19 and
  Windows 11 take this one. So does Samba 4.11, which does not know the
  signing context: it still chooses a cipher from the encryption context
  behind it, and the integration client passes (on a host with a DNS
  domain; see #173).
* Tests: the unit tests and `spec_test` run both policies, and `spec_test`
  also checks that 0.4.0's request is neither. `SMB_TEST_ALLOW_GMAC=1`
  makes the test clients allow AES-GMAC. The proxy's
  `negotiate-signing-algorithm` needs it, and the new
  `negotiate-signing-not-offered` makes the same change for a client that
  leaves `Signing` at its default: `Connect` must fail before any
  SESSION_SETUP. The Windows harness expects AES-CMAC, with one more run
  that allows AES-GMAC and accepts either.
* Proof: `Core_Negotiate` with its specification, and `Core_Connection`,
  prove with CI's options (GNATprove 16.1.0 on Windows). `Request` is still
  proved a part at a time (#166); its slowest goal takes 45k steps, 58k
  before. The units that only use the changed declarations were left to
  CI's proof of the whole project.
* CI's step with Samba limited to AES-GMAC is gone. The runners' Samba no
  longer has the algorithm, ignores the setting and refuses every
  connection, so the step could only fail (main's last run before this
  change, on 2026-11-23, still had 4ubuntu9.8 and passed). CI now tests
  AES-GMAC against no server, neither the client's signatures nor its
  check of a server's: the one Windows run that allows it gets AES-CMAC,
  since Windows goes by the client's order. So test it by hand after a
  change to signing or to the test clients: in an Ubuntu 24.04
  container, downgrade the samba packages to
  2:4.19.5+dfsg-4ubuntu9.8, with the .deb files from Launchpad
  (`https://launchpad.net/ubuntu/+archive/primary/+files/`), then
  `ADASMB_SMB311_ONLY=1 ADASMB_SMB_SIGNING=AES-128-GMAC python3
  tests/samba_integration.py`. For this change it found a `Connect` in the
  integration client that did not pass the option, which no other run could.

## Platinum phase 5, MD5 and MD4 (#171)

* `SMB.Spec.MD5` transcribes RFC 1321: the padding and the little-endian
  length (3.1, 3.2), the buffer (3.3, a record of four words), the
  auxiliary functions, the T table (computed again from the sines) and
  the 64 operations with the RFC's word and shift tables (3.4), the
  digest (3.5), and the model of a message hashed in pieces, as SHA-256's.
  The RFC turns the operation's names (ABCD, DABC, ...); the specification
  turns the buffer instead, which is what the code does.
  `SMB.Spec.MD5.Lemmas` repeats #169's lemmas; a buffer is a record of
  words, which the provers compare as values, so only blocks need the
  congruence lemmas.
* `SMB.Spec.MD4` transcribes RFC 1320's three rounds (48 operations, the
  constants 5A827999 and 6ED9EBA1); its steps 1 to 3 are RFC 1321's word
  for word, so they are `SMB.Spec.MD5`'s.
* `Crypto`:
  * `MD5_Compress`, the MD5 context and `MD5` are proved as SHA-256's,
    with case-split lemmas for the code's word indices (`(5 * I + 1) mod
    16` and the rest, against the RFC's table), the little-endian length
    bytes and the digest's bytes, and `Lemma_MD5_Digest` for the digest
    (233k steps in `MD5_Finish` before it).
  * `MD4` hashes a padded copy: `Padded`'s postcondition now gives every
    byte as `SMB.Spec.MD5.Padded_Byte`, and `Padded_Length` equals the
    specification's; each block is the specification's `Padded_Block`,
    and the three rounds are the specification's operations.
  * The code is unchanged but for the word array, now set to zero before
    the loop that fills it (its invariant reads it); `Get_Le` and
    `Store_Le` gained postconditions.
* A round's step with a shift taken from a table (MD5's and MD4's
  shifts are not constants, as SHA-2's are) took 334k steps until its
  sum was named by a ghost constant and the rotation asserted on it; the
  slowest goal in the MD code is now 40k.
* `spec_test` (+18 checks, 167): RFC 1321's and RFC 1320's test suites
  (appendix A.5 of each), MS-NLMP's NTOWFv1 example for MD4, GNAT.MD5 on
  every length up to 300 bytes and on 8,192 and 70,000 bytes, and the MD5
  model on every split. Python's hashlib has no MD4 (OpenSSL 3 put it in
  its legacy provider), so the specification rests on the RFC's vectors
  and MS-NLMP's; `make crypto-test` checks `Crypto.MD4` against OpenSSL's
  legacy MD4 on lengths 0 to 129 and 255 up to the input bound, and
  `test_suite` checks `Crypto.MD4` against the specification, which
  together carry OpenSSL's check over to the specification.
* GNAT 14 and 15 warn, wrongly, that the constant of `Compress`'s declare
  expression is not used (as they do for `SMB.Spec.SHA2`'s since #168).
  Silenced since #174; CI builds with 16.
* `test_suite` (606 calls): `Crypto.MD5` and `Crypto.MD4` against the
  specifications on every length up to 300 bytes and on 8,192 and 70,000
  bytes.
* Next: HMAC (RFC 2104) over the models, then `KDF` and the signatures.

## A numeric address without a name (#181)

* `GNAT.Sockets.Get_Host_By_Name` takes a numeric address too, but asks the
  name service for its name and fails if there is none. So `Connect` to
  10.99.0.1 failed on a network without a reverse zone, on Windows after five
  seconds. Active Directory does not make that zone by itself. The review of
  the Kerberos logon found it, whose KDC may be given as an address.
* `SMB.Transport.Address_Of` now takes such an address as it is. Names go to
  `Get_Host_By_Name` as before, which uses the first address it gets.
* `transport_integration.py` connects to 127.7.7.7 and to ::1. macOS has no
  127.7.7.7 and says so in the output.

## The server's name in the NTLMv2 logon (#190)

* `Authenticate` has a new last parameter, `Service_Host`, as
  `Authenticate_Kerberos` has. The answer to the challenge names the server
  that the client wants, `cifs/Service_Host` (MsvAvTargetName, AvId 9), by
  default the Host given to `Connect`. The library used to send no name.
* The notes of 0.6.0 say this:
  * A server whose `SmbServerNameHardeningLevel` is 1 took a logon through an
    alias up to 0.5.0, because it named no server, and now refuses it with
    STATUS_ACCESS_DENIED. Without a domain the same goes for the server's DNS
    name. `Service_Host` with the computer name repairs that, and so does the
    refused name in the server's `SrvAllowedServerNames`.
  * `SMB.NTLM.Authenticate`, `Authenticate` and `Validate_Credentials` of
    `SMB.Core_Auth`, and `SMB.Core_Client.Prepare_Authenticate` have a new
    parameter `Host` without a default. Whoever calls them directly has to
    change the calls.
* Only the client knows which server it wants. So AvId 9 of a challenge is
  checked as before but not copied into the answer, and the flag 0x4 (the name
  comes from an untrusted source) is cleared.
* What a Windows server does with the name, tried on 2026-12-31 with Windows 11
  24H2 (build 26100.9974) in Windows Sandbox, without a domain, and with a small
  client in Python that can send any name. It ran on the server itself. The
  setting works at once, and a refusal is STATUS_ACCESS_DENIED in the
  SESSION_SETUP response.
  * Level 0, the default: every logon passes.
  * Level 2: only `cifs/` with the computer's NetBIOS name, `localhost`,
    `127.0.0.1`, `::1` or another address of the computer, all in any letter
    case. An IPv6 address may have brackets or the scope id that it has on the
    server, or be an `ipv6-literal.net` name. What follows another slash is
    ignored (`cifs/NAME/x`). Refused are no name, an empty one, another service
    (`host/`), the DNS name that DHCP had given to the computer, a dot at the
    end, a port, `127.0.0.2`, and the right name with the flag 0x4.
  * Level 1: as 2, but a logon without the pair passes. An empty name does not.
  * `SrvAllowedServerNames` (REG_MULTI_SZ under
    `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters`) adds
    names. The service was restarted before that was tried, so whether it has to
    be is not known.
  * MsvAvChannelBindings with 16 zero bytes, which a client should send
    according to MS-NLMP 3.1.5.1.2, changes nothing, and AdaSMB does not send
    it.
  * Not tried: the DNS name of a member of a domain. The test with a Windows
    domain controller has cases for it that have not been run.
* Tests: `test_suite` (`Test_NTLM_Authenticate`) and `ntlm_av_conformance.py`
  for the core, and `ntlm_integration.py` (`make ntlm-client-test`, in CI on
  Linux and Windows) for the call in `SMB.Client`: a server in Python compares
  the client's whole answer. `windows_integration.py` logs on to a real server
  for two of its names and for another server at each of the three levels. CI's
  Samba takes the logon and does not look at the name.

## An empty DNS name sent as one NUL (#173)

* Symptom: with an old Samba, such as 4.11 or 4.13, on a host without a
  DNS domain, `Connect` works and `Authenticate` raises `Protocol_Error`,
  "cannot construct NTLM authentication token". Every release up to 0.4.0
  does this.
* Cause: such a server sends the name it does not have
  (`MsvAvDnsDomainName`, AvId 4, in the challenge's target information) as
  one U+0000, and `Core_Auth.Process_Target_Info` refused every NUL in a
  name. Seen with Samba 4.11.6 and 4.13.13; 4.15.13, 4.17.12 and 4.19.5
  send length 0. By the source, that began with 4.14.13 and 4.15.6
  (`ndr_push_string`): every Samba 4 before them is affected, 4.15.0 to
  4.15.5 included, and can send the DNS computer name (AvId 3) this way
  too.
* The rule now: a DNS name (AvId 3 to 5) that is exactly one U+0000 is an
  empty name, and goes into the AUTHENTICATE message as it came. Any other
  NUL is refused as before: in the NetBIOS names (AvId 1 and 2) and the
  target name (9), twice, or next to other characters.
* Why it is copied and not made empty: MS-NLMP 2.2.2.1 says that names are
  not null-terminated, but not what a client does with one that is.
  3.1.5.1.2 has the client build its list from the server's, and names the
  three items that it adds or changes; none is a DNS name.
* Tests: `test_suite` (`Test_NTLM_Authenticate`) and
  `ntlm_av_conformance.py` hold these forms, accepted and refused. The code
  before the fix fails both.
* CI's Samba sends length 0, so test this by hand after a change to the
  target information. `apt-get install samba` gives 4.11.6 in an
  `ubuntu:20.04` container whose `sources.list` keeps only `focal`, and
  4.13.13 in a `debian:11` one that keeps only `bullseye`. Docker's default
  host name has no domain. Set smbd up as `tests/samba_integration.py`
  does, but with `smb encrypt`: neither knows `server smb encrypt`. Then
  run `integration_client` with `SMB_TEST_DIALECTS=311`, and
  `SMB_TEST_ENCRYPTION` `off`, then `on`. For this change all four runs
  passed, and four more with a DNS domain
  (`docker run --hostname old.example.test`).
* Proof: `Core_Auth` proves with CI's options (GNATprove 16.1.0 on
  Windows). The length test before the new condition looks redundant,
  since an empty name is valid, but the proof needs it: an empty name that
  ends an array at the last index would overflow. `test_suite` has that
  case. The other units were left to CI's proof of the whole project.

## Platinum phase 5, SHA-512 and the preauth hash (#170)

* `SMB.Spec.SHA2` adds SHA-512 as it has SHA-256: the functions on
  64-bit words (4.1.3), the constants (4.2.3, 5.3.5; computed again from
  the primes' cube and square roots), the padding with its 128-bit
  length (5.1.2), the blocks (5.2.2), the hash computation (6.4.2:
  `Schedule_Prefix_512`, `Rounds_512`, `Compress_512`), the digest
  (`SHA512`) and the model of a message hashed in pieces (`State_512`,
  `Absorb_512`, `Finish_512`). `SMB.Spec.SHA2.Lemmas` repeats #169's
  lemmas for it (`_512`), the join included.
* `Crypto`: `SHA512_Compress` against `Compress_512` with #168's ghost
  steps (its words are loaded by a loop over eight bytes, which GNATprove
  unrolls); the context's public contract adds `SHA512_State`, a ghost
  function giving the model, and states `SHA512_Start`, `SHA512_Update`
  and `SHA512_Finish` in it; `SHA512` is the specification's digest.
  These declarations moved below the spec's pragma that ignores
  postconditions at run time, so the test build no longer runs their
  `Ready`/`Length` postconditions either (`test_suite` still asserts
  them), and `SHA512_Update`'s invariants (`Total` unchanged, `Active`),
  which ran in every build, are ignored with the rest; all are proved.
* `Core_Preauth.Update`: `Value = SMB.Spec.SHA2.SHA512 (Value'Old &
  Message)`, MS-SMB2 3.2.5.2's step, proved from the context's contract,
  the join and `Lemma_Finish_512`, and not run.
* `spec_test` (+11 checks, 149): FIPS's "abc" and 896-bit messages,
  the empty message and the padding's boundaries (111, 112, 113, 127 and
  128 zero bytes, digests from hashlib), the padded length, GNAT.SHA512
  on every length up to 300 bytes and on 16,384 and 70,000 bytes, and
  the model on every split of every message up to 260 bytes.
* `test_suite` (34,793 calls): `Crypto.SHA512` on every length up to 300
  bytes; the context fed in two pieces at every split of every message
  up to 260 bytes; `Core_Preauth.Update` on 301 messages after 64 bytes
  of previous value.
* The proof follows SHA-256's, with two more steps where SHA-512's goals
  grew: the digest's congruence is a lemma of its own
  (`Lemma_Digest_Equal_512`; `Lemma_Finish_512`'s postcondition took
  439k steps without it, and the lemma unit's slowest goal is now an
  assertion of 26k), and `SHA512_Compress` ends with
  `Lemma_Final_512` after asserting the rounds' result and each sum (the
  postcondition took 158k steps; adding in the standard's order instead
  made it 214k). The slowest goal in `Crypto` is now a round's assertion,
  87k steps. The callers of `Core_Preauth.Update` prove with its new
  postcondition (`Core_Connection` in 8 minutes, `Core_Client` in 36,
  their slowest goals 73k and 144k steps).
* Lesson: prove from an empty `build/proof-obj` before trusting a result.
  `--limit-subp` over an earlier session reported three assertions as
  unproved that a run from scratch proved.
* Next: MD5 and MD4, then HMAC (RFC 2104) over the models, then `KDF`
  and HMAC-SHA256 signing.

## Platinum phase 5, SHA-256's context and digest (#169)

* `SMB.Spec.SHA2` adds a model of a message hashed as it arrives, which
  the standard does not state: a state (`State_256`: the hash value after
  the whole blocks so far, the next block's bytes, how many), a byte
  absorbed (`Absorb_Byte_256`, through `Put_256`), a message absorbed
  (`Absorb_Prefix_256`, `Absorb_256`), and the padding and digest after
  it (`Pad_Block_256`, `Length_Block_256`, `Before_Length_256`,
  `Finish_256`). `SHA256`'s digest is now `Digest_Of_256` of the last
  hash value.
* `SMB.Spec.SHA2.Lemmas` (ignored ghost code: no build generates code
  for it) proves what ties the model to the standard: finishing what
  absorbed a message from the start gives its `SHA256` (`Lemma_Finish`,
  for any message and bounds, through `Lemma_Absorb_Holds`: after N bytes
  the hash value is that of their whole blocks), and two pieces absorbed
  in turn are the two joined (`Lemma_Absorb_Join`, for a first piece
  that starts below 2**30), which HMAC-SHA256 will need; the preauth
  hash will need SHA-512's.
* The context's subprograms state their results in the model:
  `SHA256_Start` gives `Start_256`, `SHA256_Update` absorbs the message,
  `SHA256_Finish` gives `Finish_256`; and `Crypto.SHA256`'s
  postcondition is `SHA256'Result = SMB.Spec.SHA2.SHA256 (Message)`,
  under the spec's pragma that ignores postconditions at run time.
  `SHA256_Update`'s invariant that `Total` stays, which ran in every
  build, is now ignored with the rest (it is proved).
  `test_suite` checks it on 604 messages: every length up to 300 bytes
  with two contents, each from an index other than 0, and 8,192 and
  70,000 bytes.
* `spec_test` (+1 check, 138): the model on every message up to 130
  bytes, split in two at every point: finishing gives the digest, and the
  two pieces absorbed in turn are the message absorbed.
* Lessons:
  * Ada's `=` on arrays (and on records that hold them) compares
    elements, and the provers know nothing of a function's result on
    another array with the same elements: `Compress_256 (H, X)` and
    `Compress_256 (H, Y)` with `X = Y` could not be shown equal even
    alone. Congruence lemmas prove it by induction over the schedule and
    the rounds (`Lemma_Compress_Equal`), then over the model
    (`Lemma_Absorb_Byte_Equal`, `Lemma_Absorb_Equal`,
    `Lemma_Finish_Equal`).
  * Every aggregate is a term of its own: `(B with delta 63 => X)` in a
    lemma is not the same term as the same text inside a specification
    function. Writing the store as a function (`Put_256`) gives both the
    same term.
  * A shift by a variable amount against the specification's quotient
    by a variable power of two did not prove; a lemma with one case per
    byte, each a constant shift, did.
  * A recursive function's unfolding at a loop's step is a lemma call,
    as in #168.
  * A specification without a body is proved only when the whole project
    is, or with `-u` on its own `.ads`: proving the units that use it
    never analyzes it. `Absorb_Prefix_256`'s precondition compared `N`
    with `Message'Length`, which does not fit `Natural` when an array
    spans all of `Natural` (`'First = 0`, `'Last = Natural'Last`); the
    mutation job's whole-project proof failed on it, and the preconditions
    now bound the length first. Prove `-u smb-spec-*.ads` for each
    specification a pull request changes.
  * Proof-only source still compiles in every build, so it must suit
    every GNAT the crate supports (`gnat >= 14`): GNAT 14 rejects an
    expression function whose body is a bare delta aggregate, which 16
    accepts (`((B with delta P => X))`). CI builds with 16 only; the
    review built with 14.2.
* Next: SHA-512 the same way (its context is public, for
  `Core_Preauth`), then MD5 and MD4, then HMAC over the models.

## Platinum phase 4, Validate_UTF16 (#164)

* `Validate_UTF16`'s verdict is also stated against the specification:
  an odd length, else `Is_Client_UTF16`. Its old clause, against
  `Core_Text`'s own `Valid_UTF16_Text`, stays for its callers
  (`Core_Auth.Process_Target_Info`, `Authenticate_Challenge`,
  `Core_Protocol.Parse_Directory_Entry`), which prove unchanged.
* As the converters: the declaration moved under the
  ignored-postcondition pragma, the loop's exit after the invariants, the
  same lemmas over the hidden run, assertions tying each unit to
  `Code_Unit`, and `Lemma_Invalid_UTF16_Unit` in each refusing branch
  (without it the old clause timed out in the larger context).
  `test_suite`'s UTF-16 probe checks the verdict on every short input.
  The move stops the old, non-recursive clause from running in the test
  build too (the price of a pragma that covers whole declarations, as
  for #163); the probe and the assertions in the body make up for it.

## Platinum phase 5, SHA-256's compression function (#168)

* `SMB.Spec.SHA2` transcribes FIPS 180-4 for SHA-256: the functions
  (2.2.2, 4.1.2) and constants (4.2.2, 5.3.3), the padded message as
  bytes and its blocks (5.1.1, 5.2.1: `Padded_Length_256`,
  `Padded_Byte_256`, `Padded_Block_256`, `Block_Word`), one block's hash
  computation (6.2.2: `Schedule_Prefix_256`, `Rounds_256`,
  `Compress_256`), and the digest (`Hash_Blocks_256`, `SHA256`). The
  schedule and the rounds are recursive, each step from the one before,
  so the specification runs in linear time.
* `Crypto.SHA256_Compress` states its result as `Compress_256`. The code
  is unchanged; ghost steps lead the proof through it: in each round,
  assertions that T1 and T2 are the specification's, then the round;
  in the schedule, each new word in the standard's order. Five lemmas, in
  an ignored ghost region as `Core_Text`'s, unfold the specification's
  definitions once (the schedule's and the rounds' first and next steps,
  and `Compress_256` after the loops). The procedure proves in 15 s, its
  slowest goal 50k steps.
* A first version put a round and a schedule word in subprograms of
  their own, which proved alone in a few thousand steps, but the review
  measured SHA-256 1.5 times slower without `-O` (smb.gpr passes none):
  every round was a call copying eight words. The ghost steps keep the
  proof as small without the calls.
* From `SHA256_Compress` on, a pragma ignores the `Crypto` body's
  postconditions at run time: the specifications recurse, and the stack
  check rejects recursion reachable from `SMB.Client` in the
  all-contracts build too. It also ignores the `Total` postconditions of
  `SHA256_Start`, `SHA256_Update` and the MD5 ones, run-time-safety
  facts the proof covers, which the specification's will replace. The
  new assertions and loop invariants are ignored the same way.
  `contracts.adc`, `assurance.md` and the design say so.
* `spec_test` (+21 checks, 137): NIST's "abc" example with its padded
  block, schedule and working variables after rounds 1 and 64, and the
  two-block 448-bit message; SHA2_Additional's SHA-256 messages #1 to #9
  (one byte, four bytes, 55, 56, 57, 64 and 1,000 zero bytes, 1,000 "A",
  1,005 "U"); the empty message and the 896-bit one; the padding at its
  boundaries; and GNAT.SHA256 on every length up to 300 bytes and on
  8,191, 8,192 and 70,000 bytes, which set the length field's higher
  bytes.
* Lessons:
  * In a loop's context the provers did not unfold a recursive
    specification function (`Rounds_256 (..., I + 1)`), though alone it
    takes one step: a lemma per unfolding.
  * Give a recursive specification function the same term everywhere.
    With the schedule as the code's array (`Words_32 (W)`) in one place
    and `Message_Schedule_256 (Block)` in another, Ada's equality of the
    two did not let the provers put one for the other. (Ada's `=` on
    arrays compares elements, and a function of an array is not known to
    give the same result on another array with the same elements; for
    those, lemmas prove it, as the next step will need.)
  * A round's bit operations are cheap against the specification once
    T1 and T2 are asserted first; without those steps the same goal ran
    out of time. The schedule's invariant went from 731k steps to 4k
    when the new word was asserted in the standard's order of addition
    and the invariant was stated element by element.
  * Comparing the code's table of 64 constants with the specification's
    is cheap.
* Next (done in #169): the incremental contexts against a model of the
  absorbed message, and `SHA256`'s postcondition.

## Proofs with a margin on CI (#167)

* #164's mutation job failed in its fresh proof of the project on two
  goals of merged code, and its statistics showed two more near the
  limits. Measured alone on the Mac, before and after:

  | Goal | Before | After |
  | --- | --- | --- |
  | `Core_Protocol.Build_Rename`'s postcondition (#158) | 860k steps (failed on CI) | 37k |
  | `Core_Text.UTF8_To_UTF16`'s validity invariant (#162) | 527k (over 1M on CI) | 1.6k (its steps, asserted in each branch: 16k at most) |
  | `Core_Protocol.Build_Write`'s postcondition (#152) | 464k, 119 s on CI | 3.1k (25k for the new byte assertion) |
  | `UTF8_To_UTF16`'s invariant of the run from `Position` (#162) | 241k (317k on CI) | 433 (now `Shifted_Run`; `Lemma_Extend` at most 11k) |

  The heaviest goal left in `Core_Text` is an older assertion on a
  surrogate pair's units, 108k steps (95k on CI).

* How:
  * `Build_Rename` writes its 52 fixed bytes on their own slice
    (`Build_Rename_Fields`, as `Build_Write_Fixed` does), copies the name,
    and asserts the bytes at fixed places (constant cost); a ghost lemma,
    `Lemma_Rename_Request`, takes the bytes to the specifications.
  * `Build_Write` asserts the bytes at fixed places after copying the
    data, and `Lemma_Write_Request` takes the fields and the data to
    `Is_Write_Request` (an assertion of it would read up to 960 KiB a
    WRITE).
  * `UTF8_To_UTF16`'s two invariants on the run are hidden ghost
    predicates (`Holds_Run`, `Shifted_Run`) that the lemmas unfold
    (`Lemma_Extend` for a step, `Lemma_Run_Begins` before the loop,
    `Lemma_Holds_Whole_Run` after it); `Store_Unit` states that it keeps
    `Holds_Run` before where it writes. The validity of the units is
    asserted in each branch right after its writes, in steps, under
    `Assert => Ignore` (proved, never run: over the whole output it would
    cost a pass a character).
  * The lemmas are ghost code under `Ghost => Ignore`; nothing new runs in
    production but the constant-cost assertions.
* Lesson, as with #166: `proof.yml` replays main's cached proof, so a goal
  near the limits shows only when a run proves it afresh, on a runner
  whose provers may take more steps than the Mac's. After a change, look
  at the heaviest goals of the units it touches (`--report=statistics`)
  and split any above a few hundred thousand steps.

## Platinum phase 4, UTF-16 to UTF-8 (#163)

* `SMB.Spec.Unicode` adds the other way: a code unit (`Code_Unit`), D91's
  well-formed UTF-16 read back (`UTF16_Length`, `UTF16_Scalar`,
  `Valid_UTF16_At`), Table 3-6's encoding (`UTF8_Size`, `UTF8_Byte`), and
  the run over units with its UTF-8 (`Valid_UTF16_Run`, `UTF8_Run_Size`,
  `UTF8_Run_Byte`, `Is_UTF8_Run`, `Is_Client_UTF16`).
* `UTF16_To_UTF8` states its exact status (an odd length first, then the
  first failure of a scan from the front) and, on success, its whole
  output; on failure it leaves nothing, as `UTF8_To_UTF16` since #162.
  Its declaration moved under the same ignored-postcondition pragma, and
  `test_suite` checks it at run time on every input of up to three
  units from an alphabet of D91's edges, odd lengths too, at every
  capacity (34,866 calls). Its old partial outputs were expected by seven
  test cases, which now expect nothing.
* The proof follows #162's: lemmas over the hidden runs
  (`Lemma_Run16_Step`, `Lemma_Run16_Stop`, `Lemma_Extend8`, the inductive
  `Lemma_Run8_Bytes`), invariants in the specification's terms, and
  assertions in the decoder's branches that tie each unit to
  `Code_Unit` (constant cost, so they stay checked). Its invariants sit at
  the end of the loop body, so the exit was not a problem here.
* `spec_test` (+4 checks, 116): the standard's example read back from
  UTF-16 and its run in UTF-8, every unit alone, every scalar's UTF-16
  read back and its UTF-8 against GNAT's encoder, ill-formed surrogates,
  and runs; from the review, every byte of the example flipped against
  both `Is_UTF8_Run` and #162's `Is_UTF16_Run` (a predicate that skipped
  a scalar's first byte survived the one-byte change before), and
  `UTF8_Run_Byte` past a surrogate pair.

## Core_Negotiate.Request proved a part at a time (#166)

* #163's mutation job failed in its first step, the proof of the whole
  project: `Core_Negotiate.Request`'s postcondition (from #159), one goal
  that took 58 s and 550,049 steps on the Mac, ran into the provers' time
  limit on the runner ("provers reached time limit"). `proof.yml` on main
  had passed, replaying the cached result.
* `Request` is now a function with a body (no longer an expression
  function completed in the private part): it builds the request from
  its four parts (the fields and dialects, the preauth, encryption and
  signing contexts), asserts each context part against the
  specification, where each part lies in the request, and the
  specification of the request a piece at a time (the fields directly on
  the request, which the provers find faster).
* AdaMutant now mutates `Request` (a body), assertions included: deleting
  one of these proof aids changes nothing a test can see, so such
  mutants go to the proof, and some may survive where the rest suffices.
* The slowest goal now takes 16 s and 58k steps. The declaration and its
  postcondition are unchanged; callers see only the
  postcondition (`Core_Connection.Prepare_Negotiate` proves unchanged).
  The assertions run once a connection.
* Lesson: a goal near the time limit passes and fails by runner; main's
  cached proof hides it until a run proves it afresh. Look at the
  slowest goals (`--report=statistics`) when a specification grows.

## Platinum phase 4, UTF-8 to UTF-16 (#162)

* `SMB.Spec.Unicode` transcribes The Unicode Standard 16.0, section 3.9:
  scalar values (D76), UTF-8 (D92: Table 3-7's well-formed sequences and
  Table 3-6's bits) and UTF-16 (D91, Table 3-5), and a whole string from
  the front: the run of valid sequences from a position
  (`Valid_UTF8_Run`), its UTF-16 size and bytes (`UTF16_Run_Size`,
  `UTF16_Run_Byte`), and `Is_UTF16_Run`, the same bytes scalar by scalar.
  U+0000 is refused (ours: no name or credential holds it).
* `UTF8_To_UTF16` states its exact status, the first failure of a scan
  from the front (a sequence that does not fit before a refused one), and
  on success its whole output against the specification. On failure it
  now leaves nothing (`Used` 0, the output zero), as the builders do; it
  used to leave the units converted so far, which no caller used, and
  the six test expectations of them now expect nothing.
* The proof: the loop's invariants say the input up to `Position` is part
  of the run and the output holds the run's first `Used` bytes; ghost
  lemmas unfold the recursive functions a step at a time (their bodies
  are hidden elsewhere), `Lemma_Extend` takes a scalar's step out of the
  loop, and an inductive `Lemma_Run_Bytes` turns the byte-by-byte form
  into `Is_UTF16_Run`. The loop's exit moved after the invariants, so
  that at the exit the provers know them and not the whole last
  iteration (with `while`, one obligation there timed out).
* Run-time checking. The specification's functions recurse once per
  scalar: run on a megabyte (a test does) they overflow the stack, and a
  byte-indexed post was cubic. So:
  * the converter's postcondition and the lemmas are proved and never run,
    even in the test build (`Assertion_Policy (Post => Ignore)` for the
    end of `Core_Text`'s spec, `Ghost => Ignore` for the lemmas; the loop
    invariants already were); the tests check the outputs directly, and
    `spec_test` runs the specification;
  * `Is_UTF16_Run` checks in linear time, and `UTF16_Run_Size`'s bound
    needs no recursion, for wherever they do run;
  * `make stack-check` keeps rejecting any recursion in the library
    build, which is what caught an `Assert_And_Cut` that would have run
    the recursion in production.
  GNAT 16's assertion levels could mark just the whole-input clauses as
  proof-only (`Ghost => Static`, `Post => (Static => ...)`: GNATprove
  proves them, `-gnata` never runs them; tried on a small example), but
  GNAT 14 and 15, which the crate supports (`gnat = ">=14"`), reject the
  syntax. Whether to require GNAT 16 is the maintainer's call.
* Mutation testing could not judge `Core_Text`'s contract mutants: the
  lemma contracts never run and `Decode_UTF8`'s new clauses restate its
  old ones, so only the proof can detect their mutants, and a mutant's
  proof covers the whole unit, which takes longer than the 5-minute cap
  (#156). The run was cut off at the step limit with 106 such survivors;
  one plainly false lemma mutant, proved locally, fails the proof (4 min
  for that lemma alone). Not tuned further (the maintainer's guidance).
* `spec_test` (+6 checks, 111): D90 to D92's example in UTF-8 and UTF-16,
  every row of Table 3-7 at both ends, section 3.9's ill-formed examples
  and others, every scalar against GNAT's own encoder
  (`Ada.Strings.UTF_Encoding`; it refuses U+FFFE and U+FFFF, which are
  checked by hand), every two- and three-byte sequence and four-byte ones
  at the continuation edges, and runs.

## Platinum phase 3, the packets of Core_Query and Core_Resize (#161)

* `Core_Query.Packet_Matches` and `Core_Resize.Packet_Matches`, which
  their `Prepare` postconditions use, also state the request against the
  specifications: the header (`Is_Sync_Header` of `Request_Header`, with
  the expectation's credits, MessageId, TreeId and SessionId and Flags
  signed; every byte but the Signature), and the body, the QUERY_INFO for
  FileNetworkOpenInformation (`Client_Query_Info`) and the SET_INFO with
  FileEndOfFileInformation (`Client_Set_Info`,
  `Is_End_Of_File_Information`). The byte clauses stay, for callers.
  `Core_Request.Prepare_Header` gave the whole header already, and
  `Sign_Packet` changes only the Signature.
* What the specification does not state yet: the Signature (HMAC-SHA256
  or AES-CMAC/GMAC: phases 5 and 6); `Prepare`'s exact failure statuses
  (a short Output, `Begin_Request`'s) and the bytes after `Used`, which
  are the coordinators' (phase 9).
* This ends phase 3's builders: every request is stated against
  `SMB.Spec.SMB2` (and `SMB.Spec.FSCC`) but its Signature. The packet
  matchers of `Core_Client` and `Core_Connection`, which still restate
  bytes, go with the coordinators in phase 9.
* From the review: `docs/assurance.md` lists the users of each
  specification, and no longer counts "the other builders" of
  `Core_Protocol` among the gaps (all twelve are stated).

## Platinum phase 3, the transform header (#160)

* `SMB.Spec.SMB2.Transform` is a new specification package for the
  TRANSFORM_HEADER (MS-SMB2 2.2.41): ProtocolId, the Nonce (11 bytes and
  5 Reserved with CCM, 12 and 4 with GCM), OriginalMessageSize, Reserved,
  Flags (Encrypted, 0x0001, in 3.1.1) and SessionId. The Signature and
  the encrypted message are the cipher's, for phase 6.
* `Client_Transform` is the header a sender builds by 3.1.4.3: the
  message's size, the session's ID, Flags 0x0001, Reserved 0 (the client
  MUST), and the cipher's nonce bytes, then zeros (MUST with GCM, SHOULD
  with CCM, footnote 83). That the nonce is never reused in a session is
  the engine's part (phase 9).
* `Core_Transform.Seal` states its header against the specification;
  `Core_Transform.Cipher_Code` maps `Cipher_Id` to the wire's cipher IDs
  (a case expression: from `'Pos` the provers could not see the nonce
  length). `Unwrap`, which checks a received header, is phase 7's
  (response acceptance).
* `spec_test` (+5 checks): the eight transform headers of Microsoft's
  "SMB 3.1.1 Encryption in Windows 10" blog (A.2 with AES-128-CCM, A.1
  with AES-128-GCM: a WRITE and a READ, each request and response), each
  as this client would build it (the responses' Windows server happened
  to send zeros where only the client must); a header whose fields all
  differ, at high indices and followed by message bytes, with every byte
  flipped but the Signature; the nonce's length for each cipher, AES-256
  too; the constants. `test_suite` pins `Cipher_Code`'s four IDs.
* From the review: footnote 83 says Windows 8 and Windows Server 2012
  and later fill the CCM nonce's Reserved bytes with "an arbitrary
  value", so a receiver must not require them zero; `Unwrap` does not,
  and phase 7 (now naming `Unwrap` in the plan) must keep it so.

## Platinum phase 3, the SMB 3.1.1 NEGOTIATE (#159)

* `SMB.Spec.SMB2.Negotiation` is a new specification package (a child of
  `SMB.Spec.SMB2`, whose `Negotiate` constant is the command code) for the
  NEGOTIATE request: its fields and dialects (MS-SMB2 2.2.3:
  StructureSize 36, DialectCount above 0, Reserved and Reserved2 0, and
  ClientStartTime 0 when 0x0311 is not offered), the negotiate context
  (2.2.3.1: ContextType, DataLength, Reserved 0), the alignment rules
  (the first context at the first 8-byte boundary after the dialects, as
  3.2.4.2.2.2 pads "to make the next field 8-byte aligned"; each later
  one "at the first 8-byte-aligned offset following the previous"), and
  the three contexts this client sends
  (2.2.3.1.1, 2.2.3.1.2, 2.2.3.1.7, each count "MUST be greater than
  zero").
* This client's request comes from 3.2.4.2.2.2: the dialects are the
  caller's (SpecifiedDialects: 3.1.1, then 2.1 when allowed), SecurityMode
  3, Capabilities SMB2_GLOBAL_CAP_ENCRYPTION and _LARGE_MTU, the preauth
  context first with SHA-512 and a 32-byte salt (as Windows, footnote
  134), then the encryption and signing contexts (in the other order since
  the AES-GMAC change above), and zero padding (the
  standard gives none). `Is_Client_Negotiate_Request` states all of it,
  with nothing after the last context.
* `Core_Negotiate.Request` states its result against
  `Is_Client_Negotiate_Request`. It was an expression function completed
  in the private part, so the predicates were unhidden by a pragma right
  after the completion: GNATprove accepts `Unhide_Info` "just after a
  subprogram ... body or declaration", not elsewhere in a private part.
  Since #166 it has a body, and the pragmas start its declarative part.
* `Core_Protocol.Build_Negotiate`, the 2.1-only NEGOTIATE that had no
  caller since 0.2.0, is gone.
* `spec_test` (+9 checks): the NEGOTIATE requests of the test client in
  the Microsoft Open Specifications blog's "SMB 3.1.1 Pre-authentication
  integrity in Windows 10" (appendices A.1, with Windows 10's contexts,
  A.2 and B), A.1 with every byte flipped but the padding; every byte of
  ClientStartTime without 3.1.1; no empty dialect or algorithm list, no
  unknown-only dialects, an aligned context offset, DialectCount and the
  GUID's length; exact context data; the alignment; this client's
  request for both dialect sets, at high indices, with every byte
  flipped, and the wrong length, dialects or salt; its fields and the
  constants.
* Proof notes: arrays of 16-bit values are indexed by a subtype bounded
  like `SMB.Bytes`'s lengths, or every `'Length` needs a range check that
  only times out; and `Has_Words` bounds the list with
  `2 * Words'Length <= Data'Length - Offset`, not a division, which the
  provers could not use.

## Platinum phase 3, QUERY_INFO and SET_INFO (#158)

* `SMB.Spec.FSCC` is a new specification package for the MS-FSCC file
  information structures this client uses: FileDispositionInformation
  (2.4.11), FileEndOfFileInformation (2.4.14, "MUST be greater than or
  equal to 0"), FILE_RENAME_INFORMATION_TYPE_2 (2.4.42.2: RootDirectory
  "MUST always be zero" for network operations, padding to at least 24
  bytes; the Reserved bytes "can contain any value") and the size of
  FileNetworkOpenInformation (2.4.34), with their classes.
* `SMB.Spec.SMB2` adds QUERY_INFO (2.2.37) and SET_INFO (2.2.39), and
  this client's (`Client_Query_Info`, `Client_Set_Info`, from 3.2.4.8 and
  3.2.4.9): SMB2_0_INFO_FILE, Reserved, AdditionalInformation and Flags 0
  (MUST), no input buffer (SHOULD), and the SET_INFO information right
  after the fields (BufferOffset 96).
* `Build_Query_Information`, `Build_Disposition`, `Build_End_Of_File` and
  `Build_Rename` state their exact status, `Used`, the request and its
  information against both specifications, and zero bytes after it. The
  QUERY_INFO's one byte of Buffer, which the standard leaves open, is 0
  (as Windows clients send it). `Core_Protocol.Rename_Information_Length`
  equals the specification's.
* From #153's audit: `Build_End_Of_File` requires the size to be at most
  2**63 - 1 (`Core_Resize` already refused a larger one), and
  `Build_Rename` refuses an odd name before writing anything and lost its
  unreachable `Name'Length > SMB.DWord'Last - 20` branch, which #155's
  proof warnings listed.
* `spec_test` (91 checks): MS-SMB2 4.6's SET_INFO FileEndOfFileInformation
  (every field given there), also at indices that do not start at 0;
  QUERY_INFO and SET_INFO requests whose fields all differ, every byte
  flipped in turn; a wrong BufferLength and an offset into the fields; the
  three structures, the rename one for a one-character name (padded) and a
  longer one with every byte flipped (but the Reserved bytes), with no
  more padding than needed; this client's requests and the classes.
* `test_suite` also builds a CREATE one byte short of its fields and name,
  the test #157's mutation run asked for (`Build_Create`'s early return
  went unnoticed by the tests), a SET_INFO disposition and rename one byte
  short, and an odd rename target in a short buffer (refused for the
  name).
* From the review:
  * A QUERY_INFO request needs only its 40 bytes of fields: StructureSize
    counts a byte of Buffer, but the standard does not require one. The
    builder still sends it, as Windows clients do (endnote <80>).
  * ReplaceIfExists is an MS-FSCC 2.1.8 Boolean, TRUE for any nonzero
    value; the client sends FALSE (0).
  * BufferOffset 96 is the standard's (3.2.4.9 puts the information in
    Buffer[], right after the fields), not the client's choice.
  * 2.2.37 and 2.2.39 say FileInfoClass "MUST contain one of" the classes
    they list. The builders' postconditions name the classes this client
    uses; a precondition on `Client_Query_Info` and `Client_Set_Info`
    restricting the class cost `Build_Rename`'s proof, so the comments
    say it instead.
  * Not stated: the rename target's form (UTF-16, and the full path from
    the share's root that 3.3.5.21.1 requires), which `Core_Client`
    prepares as it does CREATE's; `Build_Rename` accepts an empty name,
    which `Core_Client` refuses.

## Platinum phase 3, CREATE and QUERY_DIRECTORY (#157)

* `SMB.Spec.SMB2` adds CREATE (2.2.13) and QUERY_DIRECTORY (2.2.33), with
  `Client_Create` and `Client_Query_Directory` from the client sections
  3.2.4.3 and 3.2.4.17. CREATE: SecurityFlags 0 (MUST), no oplock
  (RequestedOplockLevel NONE: when the server supports leasing, 3.2.4.3
  says the client "SHOULD" ask for a lease, which this client does not
  support), ImpersonationLevel Impersonation, SmbCreateFlags and Reserved
  0, the application's DesiredAccess and disposition, FileAttributes
  FILE_ATTRIBUTE_DIRECTORY or 0, ShareAccess read, write and delete,
  CreateOptions FILE_DIRECTORY_FILE or FILE_NON_DIRECTORY_FILE, the name
  at 120 (SHOULD) and no create contexts (MUST). QUERY_DIRECTORY:
  FileIdBothDirectoryInformation, SMB2_RESTART_SCANS on the first page,
  FileIndex 0 (MUST), the pattern `*` at 96 and OutputBufferLength 65536.
* **A MUST the client did not keep.** 2.2.13: with FILE_DIRECTORY_FILE,
  "the CreateDisposition field MUST be set to FILE_CREATE, FILE_OPEN_IF,
  or FILE_OPEN". `Build_Create` and `Core_Client.Prepare_Create` accepted
  a directory with any disposition (`Prepare_Create` any of 1 to 5,
  `Build_Create` any value at all; the public API never asks for another
  one). `Build_Create` now requires the disposition to be one of the six of
  2.2.13 (MUST) and, for a directory, one of the three; `Prepare_Create`
  refuses another with `Invalid_Value`, as it refuses one outside 1 to 5.
  `Client_Create` has the same precondition.
* `Build_Create` puts the fields into their own 56 bytes with
  `Build_Create_Fields`, then the name after them, as `Build_Write` does:
  in one procedure, the chain of nine writes and the name's copy went past
  the provers. `Is_Create_Request` is `Is_Create_Fields` and the name.
  `Build_Create` and `Build_Query_Directory` state their exact status (an
  odd name before a short buffer), `Used`, the request, and zero bytes
  after it; `Build_Create` refuses an odd name before writing anything.
* The predicates follow two further rules of the layouts: CREATE's
  NameOffset points to "the 8-byte aligned file name", and with no search
  pattern QUERY_DIRECTORY's FileNameOffset and FileNameLength "MUST be 0".
* `spec_test` (78 checks): a CREATE (its name 8-byte aligned at 128) and a
  QUERY_DIRECTORY whose fields all hold distinct multi-byte values, every
  byte flipped in turn; wrong lengths; offsets into the fields with the
  data encoding them and the bytes there as the name; an unaligned name; a
  CREATE without its byte of Buffer; a QUERY_DIRECTORY without a pattern;
  and this client's requests, a directory's included. The review's 22
  mutants of the specification all fail it (with the first version of
  the tests, 8 passed). No CREATE or QUERY_DIRECTORY bytes are published
  here; MS-SMB2 4.5 gives a CREATE only field by field, with values this
  client does not send.

## Platinum phase 3, SESSION_SETUP, TREE_CONNECT, LOGOFF and TREE_DISCONNECT (#155)

* `SMB.Spec.SMB2` adds SESSION_SETUP (2.2.5), TREE_CONNECT (2.2.9), LOGOFF
  (2.2.7) and TREE_DISCONNECT (2.2.11), and `Has_Bytes_At_Offset` for a
  variable part placed by an offset counted from the header
  (SecurityBufferOffset, PathOffset), after the fields. Read from both
  the layouts and the client sections (3.2.4.2.3, 3.2.4.2.4), as #152
  learned: `Client_Session_Setup` has Flags 0 (MUST), SecurityMode
  SIGNING_REQUIRED (MUST, since the client requires signing) with
  SIGNING_ENABLED (the server ignores it), Capabilities 0 (no DFS),
  Channel 0 and PreviousSessionId 0 (MUST), the token at 88;
  `Client_Tree_Connect` has Flags 0 and the path at 72 (the offsets are
  this client's choice; the standard asks only that they describe where
  the token and the path are). The builders' bytes deviate from neither
  section. Two deviations around them, which #153's audit recorded, stay
  for later phases: the share path is not checked against 2.2.9's MUSTs
  (a server component under 256 characters, a share under 81 without
  MS-FSCC 2.1.6's characters), and `Disconnect` sends TREE_DISCONNECT
  without first closing the open files (3.2.4.22).
* `Build_Session_Setup`, `Build_Tree_Connect` and `Build_Simple` state
  their exact status, `Used`, the request against the specification and
  zero bytes past it, as the transfer builders do. `Build_Tree_Connect`
  refuses an odd path length (`Invalid_Length`, before a short buffer's
  `Resource_Limit`) before writing anything, so that a failure leaves the
  buffer zero; before, it had written StructureSize and PathOffset.
  `Build_Session_Setup` no longer writes the Flags byte's zero, nor checks
  a token length that its precondition already bounds.
* `spec_test` (70 checks) checks the first SESSION_SETUP request of the
  encryption blog's A.1, MS-SMB2 4.1's TREE_CONNECT to `\\smb2server\IPC$`
  (the standard gives it field by field), 4.7's LOGOFF, and constructed
  requests whose fields all differ, every byte flipped in turn (the bytes
  between the fields and an offset-placed part excepted).
* The callers (`Core_Client`'s two SESSION_SETUP preparations,
  `Core_Connection`'s TREE_CONNECT, TREE_DISCONNECT and LOGOFF) prove alone
  with the new contracts, the predicates' bodies hidden as before.

## Platinum phase 3, CLOSE, READ and WRITE (#152)

* `SMB.Spec.SMB2` adds the CLOSE (2.2.15), READ (2.2.19) and WRITE
  (2.2.21) requests as records with `Is_Close_Request`, `Is_Read_Request`,
  `Is_Write_Fields` (the 48 bytes of fields) and `Is_Write_Request` (the
  fields, then the data at DataOffset counted from the header), stated as
  fields read at their offsets, as for the header. `Has_Bytes` says that
  bytes from an offset are a given array.
* `Client_Read` and `Client_Write` are this client's requests, from
  MS-SMB2 3.2.4.6 and 3.2.4.7 (not over RDMA, no unbuffered, compressed or
  write-through operation): no channel, so RemainingBytes and the channel
  information zero, no read or write flags, MinimumCount 0 (SHOULD, when
  the application gives none), and the WRITE's data straight after its
  fields (DataOffset, "implementation-specific", 112).
* **A protocol fix that the specification found.** 3.2.4.6 says "The first
  byte of the Buffer field MUST be set to 0" and "The Padding field SHOULD
  be set to 0x50". `Build_Read` sent Buffer byte 1 and Padding 0. A first
  version of this pull request wrote the 1 into the specification as the
  client's choice, reading only 2.2.19 (which gives the byte no value);
  the review read 3.2.4.6. `Build_Read` now sends 0 and 0x50, and the
  specification says so. Samba and Windows Server accepted the old bytes,
  so nothing failed before; read a request's client section (3.2.4.x) as
  well as its layout (2.2.x) when writing the next ones.
* `Is_Write_Request` requires the data after the fields (DataOffset at
  least 112) and the bytes between the fields and the data zero (3.2.4.7:
  the client "MUST fill" them "with zeros").
* `Build_Close`, `Build_Read` and `Build_Write` state their exact status
  (`Resource_Limit` when the buffer is too short) and `Used`, the request
  against the specification, and `Zero_After (Output, Used)`: every byte
  past the request is zero, the whole buffer when they fail. Their former
  clauses stay, since `Core_Client` uses them.
* The bodies of the request predicates and of `Zero_After` are hidden
  (`Annotate => (GNATprove, Hide_Info, "Expression_Function_Body")`), and
  each builder unhides what it proves (`pragma Annotate (GNATprove,
  Unhide_Info, "Expression_Function_Body", F)` in its declarative part).
  Visible, their quantifiers went into the context of every caller of a
  builder: `Core_Client.Prepare_Next` and `Prepare_Close`, which use only
  the former clauses, no longer proved within the steps limit (2 and 1
  minutes on main, failing after 9 and 11). Hide a specification's
  predicates the same way when callers do not need them; a caller that
  does unhides them.
* `Build_Write` no longer asserts the data with `Has_Bytes` after copying
  it: the assertion ran in the library build too (`contracts.adc` checks
  assertions) and took about 1 ms (`-O2`) to 2.5 ms (no `-O`) for 960 KiB
  of data, against 0.03 ms without; the postcondition proves without it.
  The failure branch after `Build_Write_Fixed`, which always succeeds, is
  gone.
* For that, the helpers say what they return: `Begin_Build` its exact
  status, `Finish` its status from the status before, and `Put_Byte`,
  `Put_U16`, `Put_U32`, `Put_U64` and `Copy` that a write that fits keeps
  `Ok`. `Build_Write_Fixed` (the 48 bytes of a WRITE) always succeeds, and
  `Build_Write` carries its fields from the slice to the whole buffer.
* `spec_test` checks the READ and WRITE request bodies of the blog's A.2
  messages (the blog's client sends READ Padding 0), and a READ, a WRITE
  (its data after an 8-byte gap) and a CLOSE whose fields all hold
  multi-byte values whose bytes differ: changing any one byte of each
  breaks the match, so every byte is fixed and each field is read at its
  own offset and width. The review's 15 mutants of the specification that
  the first version let through (swapped fields, wrong widths, checks left
  out, `Has_Bytes` skipping a byte) all fail it.
* Proving a few subprograms of the 47-minute `Core_Protocol` alone
  (`--limit-subp`) took 2 to 10 minutes each; after a failed attempt,
  delete `build/proof-obj` first (see #150): stale failures came back for
  `Build_Write` until it was.
## Rename padding (#153)

* MS-FSCC 2.4.42.2: FILE_RENAME_INFORMATION_TYPE_2 ends with Padding whose
  "Length ... MUST be the number of bytes required to make the size of
  this structure at least 24", and MS-SMB2 3.3.5.21.1: a server "MUST fail
  the request with STATUS_INFO_LENGTH_MISMATCH" when the buffer is shorter.
  The structure is 20 bytes and the name, so a one-character target (2
  bytes in UTF-16) made 22. `Build_Rename` now pads with zeros to 24
  (`Core_Protocol.Rename_Information_Length`); BufferLength and the request
  (`Rename_Request_Length`, 32 bytes before it) follow, in `Core_Client`'s
  contracts and the facade's buffer too.
* Found by an audit of the builders against MS-SMB2 and MS-FSCC for the
  next Platinum phase. Windows Server refused it: a CI run of the
  integration test with a rename to `r` and without the fix failed on
  Windows with NTSTATUS 0xC0000004 (STATUS_INFO_LENGTH_MISMATCH); Samba
  accepted it. The integration client now renames to a one-character name.
* The same audit's other findings, for the Platinum phases that cover
  them:
  * TREE_DISCONNECT goes out while files are still open; MS-SMB2 3.2.4.22
    says the client "MUST" close them first. `SMB.Client.Disconnect`
    should close the open handles (or the engine should refuse) first.
    LOGOFF likewise follows a failed TREE_DISCONNECT (3.2.4.23).
  * Names are not checked against all of MS-FSCC 2.1.5 (`.` components,
    `" * ? < > |` and control characters, components over 255
    characters, paths over 32,760) nor share names against 2.2.9 and
    MS-FSCC 2.1.6 (80 characters, more forbidden characters): phase 4.
  * Core-level gaps a precondition should close: `Build_Create` accepts a
    directory with an overwrite disposition (closed by #157);
    `Build_End_Of_File` accepts a size over 2**63 - 1 (`Core_Resize`
    checks it; closed by #158).
  * SHOULDs not followed: no NETNAME negotiate context (an open question
    already), no lease requested when the server offers leasing (no lease
    support), MaxTransactSize not read from the NEGOTIATE response.
  * `Build_Negotiate`, the 2.1-only NEGOTIATE, has no caller (removed by
    #159).

## Platinum phase 3, the SMB2 header (#150)

* `SMB.Spec.SMB2` models the SYNC header (MS-SMB2 2.2.1.2) as a record of
  its field values. `Is_Sync_Header (Data, Header)` says that Data starts
  with ProtocolId and each field read little-endian at its offset
  (`SMB.Spec.Encoding.LE16`/`LE32`/`LE64`) equals the record's, and the
  Signature bytes are its Signature: that fixes all 64 bytes.
  `Request_Header` is the header of a client's own request (3.2.4.1):
  Status, NextCommand, Reserved and Signature zero.
* State a specification by fields read at offsets, not byte by byte with
  `LE_Byte`: a first version said "byte I is `Sync_Header_Byte (H, I)`",
  whose `LE_Byte` divides by `2 ** (8 * Index)` with Index unknown, and
  the provers ran out of steps on every check of `Initialize_Header`, even
  the trivial ones.
* After such a run, delete `build/proof-obj` before proving again:
  GNATprove kept the failed attempts in its session and reported them
  again in seconds, without retrying, until the directory was removed.
  CI starts from an empty directory and is not affected.
* `Core_Wire`'s `Encoded_U16`, `Encoded_U32` and `Encoded_U64` have
  postconditions equating them to `LE16`, `LE32` and `LE64`, so every
  contract stated with them is now stated against the specification too.
  `Header_Nt_Status` is `LE32 (Data, 8)`.
* `Initialize_Header`'s postcondition adds `Is_Sync_Header (Data,
  Request_Header (...))` with Flags 0; `Core_Request.Prepare_Header`'s adds
  the same with Flags `SMB2_FLAGS_SIGNED` when the request is signed, its
  exact status, and that a failure leaves the packet unchanged. The body
  of `Initialize_Header` checks, after each write, that the fields no write
  touches (ProtocolId, Status, Flags, NextCommand, Reserved, Signature) are
  still as the zero fill left them, so each check follows from one write.
* The existing `Encoded_U*` clauses of those postconditions stay: callers
  use them, and dropping them would mean re-proving the callers from the
  header record.
* `spec_test` checks `Is_Sync_Header` on the WRITE request and READ
  response headers of Microsoft's encryption blog (A.2) and three
  SESSION_SETUP headers of its A.1, chosen because their fields differ
  where the A.2 ones agree: CreditCharge 1 against CreditRequest 0x80, a
  Status, Flags 1 and 9, a Signature that is not zero. NextCommand, which
  none of them sets, is checked on a changed copy. It also checks that
  changing any one value of the record breaks the match, a changed
  ProtocolId or StructureSize, 63 bytes, the command codes and flags
  against 2.2.1.2's tables, and `Request_Header`. The review's mutants of
  the specification (offsets swapped or moved, a check removed, a constant
  changed) all fail it; with only the A.2 headers, nine of them passed.
* The assertions in a body run in the library build too (`contracts.adc`
  checks assertions; ghost code is enabled). Those in `Initialize_Header`
  and `Prepare_Header` cost about 150 ns a call, whatever the packet's
  size. A later phase must not put a costly specification (a digest of the
  whole message, say) in a body's `pragma Assert`: that would run it in
  production, which the run-time policy means to avoid. Find out first
  whether GNAT 16's assertion levels (a ghost level that is never
  executed) can hold such proof-only steps. (A block with
  `pragma Assertion_Policy (Assert => Ignore)` holds them with every GNAT:
  [#195](#a-transfers-data-at-run-time-195).)
* Found in the review and fixed in #151: `Write_U64` kept a loop invariant over
  the whole of `Data` with `Data'Loop_Entry`, which ran in production too, and
  `Prepare_Header` is called on the whole output buffer. Preparing a header
  took about 400 microseconds for a 64 KiB buffer and 6 to 8 ms for 1 MiB at
  `-O2`, and about 2.4 ms and 39 ms at `-O0`, which was the default then.
  `'Loop_Entry` also put a copy of the whole buffer on the stack (`Write_U64`'s
  frame was dynamic). Without the invariants GNATprove unrolls the eight
  iterations, as it does for `Write_U32`'s four. The header now takes well
  under a microsecond, whatever the buffer's size, and
  `tests/check_stack_usage.py` requires `Write_U64`'s frame to be static. A
  loop invariant that compares a whole buffer with its `'Loop_Entry` costs that
  much on every iteration in the library build. Prefer a short loop without
  one, or a local `Assertion_Policy (Loop_Invariant => Ignore)` where a long
  loop needs it, as `Validate_Header`, `Core_Transport` and `Core_Text` do. The
  invariants over the 256-slot handle table in `Engine` (`Validate_Handle`,
  `Close_Handle`) are bounded, not packet-sized. They stayed until
  [#208](#the-table-of-shares-in-the-engine-208).
* `Is_Sync_Header` says how a header is encoded, not which headers are
  valid: a SYNC header with SMB2_FLAGS_ASYNC_COMMAND, or a request with
  SERVER_TO_REDIR, still matches. The validity predicates come with
  response acceptance (phase 7).
* Not in this pull request: `Validate_Header` (response acceptance, phase
  7) and the header copies in `Core_Client` and `Core_Connection` (with
  their coordinators, phase 9).

## Platinum phase 2: infrastructure (#149)

* The build is Ada 2022 (`-gnat2022`, as `proof.gpr` already was), with
  `-gnatwJ`: Ada 2022 calls `(...)` array aggregates obsolescent, and the
  code has hundreds of them.
* `contracts.adc` is the library build's run-time policy (the scenario
  variable `ADASMB_CONTRACT_CHECKS`, `proved` by default), as the design
  decided: preconditions and assertions (including loop invariants and
  variants) checked; postconditions (`Post`, `Refined_Post`,
  `Contract_Cases`) ignored. Ghost code stays `Check`, not `Ignore` as the
  design first said: some preconditions call ghost functions
  (`Core_Connection`'s `Body_Matches_Kind`), and SPARK rejects a checked
  contract that references ignored ghost code. Ghost code then runs only
  where a precondition, an assertion or a ghost statement uses it. The
  policy covers every source of `smb.gpr`, so `tests/check_sources.py`
  rejects a postcondition in a unit that `proof.gpr` does not prove.
* `smb_tests.gpr` no longer `with`s `smb.gpr`: it compiles the library's
  sources itself (with the same `ADASMB_OS` platform choice), so the tests
  check every contract. `smb_example.gpr` keeps the library build.
* `SMB.Spec` (ghost) roots the specification packages; the first is
  `SMB.Spec.Encoding`, little-endian integers as sums of bytes times
  powers of 256. `tests/spec_test.adb` runs them: a ghost function can be
  called only from ghost code or an assertion, so each check is a
  `pragma Assert` (the program forces the `Check` policy) followed by a
  count. `make test` runs it after `test_suite`.
  Windows CI runs it too.
* `tests/check_sources.py` requires every `smb-spec*.ads` to declare a
  ghost package, and the context clause of every `smb-spec*` file to name
  only `SMB`, `SMB.Spec.*` and `Interfaces` (comments stripped, any case,
  several clauses per line). A specification that needs big integers will
  have to add `Ada.Numerics.Big_Numbers` both there and to the exceptions
  of the `FORBIDDEN` list.
* `proof.gpr` includes the specification packages; GNATprove proves them
  free of run-time errors (30 checks). A specification with an array
  parameter bounds it as the core does, `Data'Length <=
  SMB.Maximum_Frame_Size`, before it uses `Data'Length`, so that the core's
  preconditions imply the specification's. (`Data'Last < Natural'Last`
  also proves the specification but not its use from `Core_Wire`, and
  `Data'Length <= Natural'Last` fails a range check: `Data'Length` is
  converted to `Integer` first.)
* `make stack-check` (and Windows CI) measures both the library build and
  the `-XADASMB_CONTRACT_CHECKS=all` build; the largest call is
  `Authenticate`, 232,960 and 235,136 bytes.

## The adversarial proxy over SMB 3.1.1 (#142)

* `SigningState` in `tests/adversarial_proxy.py` follows a connection as
  the client sees it: the dialect and the signing algorithm from the
  NEGOTIATE response, and the preauth integrity hash (SHA-512 over the
  NEGOTIATE request and response, each SESSION_SETUP request, and each
  STATUS_MORE_PROCESSING_REQUIRED response). Every signature the proxy
  checks or writes goes through it: HMAC-SHA256 with the session key for
  2.1, and for 3.1.1 AES-128-CMAC or AES-128-GMAC with
  SMB3KDF(session key, "SMBSigningKey\0", preauth hash). Checked by hand
  when it was written (no test runs this): its signatures match
  `tests/signing_conformance.py`'s on random messages, and on Microsoft's
  published 3.1.1 exchanges (the vectors in `tests/test_suite.adb`) it
  derives the published signing keys and verifies the real final
  SESSION_SETUP signature. It is fed the server's responses before the
  proxy alters them; no mode both alters a hashed message and signs later.
* `NEGOTIATE_TAMPERS`: the proxy alters one field of the 3.1.1 NEGOTIATE
  response (the signing algorithm, the cipher, a byte of the preauth salt,
  a byte of the server GUID) and relays the rest. The client then derives
  keys that differ from the server's, and `adversarial_client` requires
  `Authenticate` to raise `Authentication_Error` with "server did not
  complete signed SMB authentication" (an unsigned logon failure would not
  count) and the connection to close; the proxy requires two SESSION_SETUP
  requests, a final response that completed the logon with a signature,
  and nothing after it. The cipher, salt and GUID changes test the hash
  alone; the signing algorithm change also makes the client check with
  the other algorithm, which the client must have been told to offer (see
  the AES-GMAC change above). These run in every
  `ADASMB_SMB311_ONLY=1` Samba run (the cipher one only where a cipher is
  negotiated).
* In the 3.1.1 runs that sign without encrypting (one in CI, with
  AES-CMAC, since the AES-GMAC change above),
  the 14 `RESPONSE_MUTATIONS` (READ and WRITE fields, header fields) run as
  in the 2.1 run, the proxy signing the altered responses with the 3.1.1
  key.
* Since #144 they also run in the four encrypted runs. `SigningState`
  takes the cipher from the NEGOTIATE response and derives the keys
  (SMB3KDF with "SMBC2SCipherKey\0" and "SMBS2CCipherKey\0", 32 bytes,
  L = 256, for the AES-256 ciphers). The proxy opens each transform message
  (AES-CCM with an 11-byte nonce or AES-GCM with a 12-byte one, the header
  from the Nonce field on as associated data): an encrypted request only to
  look at it, forwarding the original bytes, and every encrypted response,
  passed on or altered, which `to_client` encrypts again under the same
  nonce and SessionId with the new OriginalMessageSize. In the encrypted
  runs the proxy requires the response it alters to have come encrypted. Inside encryption the proxy, like the
  client, neither checks nor rewrites the Signature field: the tag
  authenticated the response when it was opened, and servers differ on the
  SIGNED flag there (Windows clears it, Samba copies the request's; the
  first CI run of #144 met Samba's). The KDF matches
  `tests/kdf_conformance.py`'s for every label at 16 and 32 bytes, and
  `open` and `seal` reproduce Microsoft's published AES-128-CCM and
  AES-128-GCM transform messages (checked by hand, not by a test). Samba
  picks AES-128-GCM where it may choose, so AES-128-CCM never reaches the
  proxy in CI.
* Still over 2.1 only: everything else the proxies do, among them the
  directory, SET_INFO, CREATE, reserved-field, security-buffer,
  connection-level, unsigned and tampered-signature, interrupted READ and
  lost WRITE modes, `AsyncProxy` and the directory limits.

## A mutant's proof gets 5 minutes (#156)

* With AdaMutant 2c87491 the contracts in the bodies are mutated too, and
  a mutant of a contract in a large unit changes many of its goals. #153
  touched about 11 lines of `Core_Client`'s local contracts: 79
  changed-line mutants (3 with d1d049e), whose proofs, once AdaMutant
  started mutating 98 minutes into the step (the baseline and the proof
  with proof warnings run without a limit), ran to the 20-minute limit one
  after another; the job was cut off at 6 hours after 35 of them.
* The maintainer chose to cap each mutant's proof: `prove_timeout_ms` is 5
  minutes (it was 20), for pull requests, the weekly run and `make
  mutation` alike (AdaMutant has no switch for it). Such a mutant counts
  as undetected "(the proof timed out)" for the pull request to judge. In
  the #154 trial on `Core_Request` and `Core_Resize`, 5 of the 53
  mutants that only the proof detected took longer than 5 minutes: those
  now time out as well.
* The mutation steps have a time limit of their own (200 minutes in
  `ci.yml`, after up to two hours of building AdaMutant and proving; 300
  in each weekly shard) and `continue-on-error`. A run stopped there
  leaves the job green, and `mutation_survivors.py` says how far it got
  from `.adamutant/console.txt`, which the artifact now keeps, with the
  ids of the mutants it finished. An AdaMutant error (a failing baseline, a
  configuration mistake) still fails the job: `adamutant_run.sh` writes
  AdaMutant's exit status to `.adamutant/status` when it exits, and the
  listing step fails on a non-zero one, so the baseline logs show again.

## AdaMutant 4489d69 (#165)

* At the maintainer's request (2026-11-20), CI uses the latest AdaMutant,
  4489d69 (its PR #56), from now on; `ADAMUTANT_COMMIT` in `ci.yml` and
  `mutation.yml`.
* What changed since 2c87491 (29 commits, 6 of them merges):
  * LogicalOperator makes the "sufficient set" on Booleans (each operand
    left out, `(A) = (B)` or `/=` for two operands outside contracts, the
    constant) instead of `and`/`or` swaps; ConjunctDeletion in contracts
    on any type.
  * EqualityOperator: a relation that is an operand of `and`/`or` no
    longer gets the constants True/False (LogicalOperator's deletions and
    chain constant make those mutants), and `X > 0`/`0 < X` keep `/=`
    unless a range proof rules it out (before, only where `X` was known
    to be possibly negative). Measured with `adamutant list` on the tree
    (28 files): 16,454 mutants become 15,526; EqualityOperator 3,558
    become 2,631, its constants 1,148 become 174, its `/=` 1,068 become
    1,115.
  * No `abs X` -> `X` where `X` is never negative (no effect here);
    comparison replacements that a range proof shows equivalent are
    counted, in AdaMutant's console summary, the JSON report
    (`provenEquivalentComparisonSkips`) and the HTML report, not in
    `tests/mutation_survivors.py`'s step summary.
  * A warning on a mutant's line no longer makes it a CompileError
    (unless warnings are errors and no line has an error).
  * Opt-in only, and not set here: a bounded search for an input that
    tells a survivor from the original (`search_project`) and verified
    test suggestions from proof counterexamples (`suggestion_project`).
    Both handle only package functions over integer scalars (and Booleans
    or enumerations for the search), which the core has few of.
* `adamutant.toml` keeps its keys; `tests/mutation_survivors.py` reads
  only the report's stable fields and the progress lines.
* The cache of the AdaMutant build is keyed by the commit, and a PR can
  only read main's cache: after merging, run `mutation.yml` by hand on
  main with a small `files`, as after #154, so that later PRs do not
  build AdaMutant and Libadalang again (about 17 minutes).

## AdaMutant 2c87491 (#154)

* AdaMutant finds the places to mutate on Libadalang's syntax tree now,
  and builds with Alire (`alr build`). `.github/scripts/fetch-alr.sh`
  downloads and checks alr 2.1.1 (taken out of `install-ada.sh`, which uses
  it too); `install-adamutant.sh` builds AdaMutant with it and keeps only
  the executable (Libadalang is linked in). The first build took 16.5
  minutes on a GitHub runner; both mutation workflows cache the executable
  for each commit.
* Contracts, assertions and ghost code in the bodies are mutated too,
  among them ConjunctDeletion (an operand of an `and` left out) and
  AssertionDeletion. A survivor of those is a contract part that nothing
  needs, or one the body could make stronger: read AdaMutant's README
  ("How to read the mutants of a contract"). The mutated files are still
  the bodies only; mutating the specifications (`.ads`) would need the
  proof of every unit that uses the changed contract, which
  `mutant_prove.py` does not do.
* The prove command gets `$ADAMUTANT_PROVE_SWITCHES`. With
  `--proof-warnings=on` and no mutant, AdaMutant runs it once on the
  unmodified project to find where the proof proves anything (an always
  False precondition, unreachable code); `mutant_prove.py` then proves the
  units that `tests/mutation_units.py` lists in `ADASMB_MUTATION_UNITS`
  (the proved units to mutate; the workflows and the Makefile set it, and
  when it is empty nothing is proved), without the shared proof cache,
  whose goals differ.
* AdaMutant leaves the mutants of a contract out of the candidates for a
  missing test, but its JSON report does not mark them, so
  `tests/adamutant_run.sh` keeps the console output in
  `.adamutant/console.txt` and `mutation_survivors.py` takes the
  candidates, and the places where the proof proves anything, from it. On
  the trial's report it listed 53 candidates without the console and 29,
  as AdaMutant does, with it.
* The trial (by hand, `files` = `src/smb-core_request.adb
  src/smb-core_resize.adb`) made 242 mutants, some 35 of them in
  contracts, and took 90 minutes, 25 of them before the first mutant (the
  baseline and the proof with proof warnings; d1d049e took 24 minutes on
  the same files). Score 95.4 %: 230 detected, 11 undetected, 1
  equivalent. It listed two places where the proof proves anything, both
  failure branches of `Core_Request.Prepare_Header` after calls that
  cannot fail: there the mutants of the conditions and of the `return;`
  survive, and a deleted `Status := Field_Status;` is caught only by flow
  analysis ("might not be initialized") and listed as Undecided. Among the
  survivors is also the early length check of `Prepare_Header`, which
  `Initialize_Header` repeats, so removing it changes nothing. These are
  for the pull requests that touch those units to judge.
* The executable cache is saved per branch: pull requests can read only
  their own and main's, and main gets it only from the weekly run or a run
  by hand there. Run `mutation.yml` by hand on main with a small `files`
  after merging, so pull requests stop building AdaMutant. Watch the first
  weekly run's time: the contract mutants add proofs, and the two largest
  shards took about 2.5 hours of AdaMutant time on 2026-11-14 against the
  job's 350 minutes.

## AdaMutant d1d049e (#139, #141)

* AdaMutant gives each sandbox a proof cache of its own
  (`ADAMUTANT_PROVE_CACHE`) and removes what a proof wrote when the proof
  runs out of time (an entry cut short stops GNATprove). Each sandbox's
  baseline run of `tests/mutant_prove.py` hard-links into it the entries of
  `PROOF_CACHE`, which CI's whole proof filled. Before, the sandboxes all
  wrote into `PROOF_CACHE` itself.
* The proof of a mutant has its own time limit, `prove_timeout_ms` (20
  minutes); the tests' margin, `timeout_ms`, is back to a minute.
* `PROOF_STEPS` in the Makefile (1,000,000) is the provers' steps limit for
  `make prove` and for each mutant's proof; the cache keys hold it, so the
  two must agree, and `mutant_prove.py` reads it from the Makefile. CI
  proves with `PROOF_REPORT=statistics`, and `tests/proof_steps.py` puts the
  most steps any check took, per prover, in the job summary. Without a
  limit, on GitHub Actions, the most were Z3 930,070
  (`Core_Connection.Complete`'s postcondition, 2,284 since #138), CVC5
  558,271 (`smb-core_protocol.ads:425`) and Alt-Ergo 34,121.
* Mutants get a lower limit where the unit allows it (the maintainer's
  choice, so that `make prove` and the pull request's proof are not
  affected): before each mutation run, `tests/mutant_low_steps.py` proves
  each mutated unit at `LOW_STEPS` (20,000) into `PROOF_CACHE/low/cache`
  and lists in `PROOF_CACHE/low/units.txt` those that proved with no check
  taking more than 10,000 steps (#141's margin); their mutants are proved
  at 20,000, the others at `PROOF_STEPS`. The list is made anew each run
  from the units it checks, so a unit that stops proving there falls back
  by itself. Not every unit proves there (`Core_Text`, `Core_Negotiate` do
  not); rewriting them for it was judged not worth the time.
* A steps limit (or a time limit, as before) can still count a mutant as
  detected that breaks nothing: one that leaves every goal true but makes
  one need more than the limit. The margin makes that less likely at
  20,000; at `PROOF_STEPS` the largest count left on main after #138 is
  CVC5's 558,271, of 1,000,000 (before #138, Z3's 930,070 once made #141's
  first proof run out). Such a mutant shows among those only the proof
  detected, as Undecided, which the pull request judges. AdaMutant's
  equivalence check runs on survivors only, so an equivalent mutant whose
  goal got harder shows there too.
* d1d049e (since 2c9351e) also deletes `raise` statements and value-less
  `return`s and swaps more attributes, so the next full run has new
  mutants.
* #141 (from #139's review): the proof cache is not saved from a cancelled
  or timed-out run (a prover stopped while writing leaves an entry cut
  short); a `proof.yml` run after a merge is not cancelled by the next
  merge (only one more waits; a scheduled or by-hand run still cancels); the
  Mutation workflow's run by hand proves only the given SPARK units and
  does not cancel the weekly run, and its shards fail when the cache is
  missing; `make prove PROOF_UNITS=` removes earlier results first.
* The effect, on the Mac over `smb-core_resize.adb` (145 mutants,
  concurrency 2): AdaMutant 33e56e3 with no limit, 131 detected (9 by the
  proof), 12 undetected (mostly proofs out of time), 13,438 s; 2c9351e at
  20,000 steps, 142 detected (20 by the proof), 2 undetected, 3,253 s. At
  3,000,000 steps, two mutants' proofs still ran out of their 20 minutes.
* GNATprove's exit status with `-u` also counts the unproved checks that an
  earlier run left in the object directory for other units. In a sandbox,
  a mutant of one unit that the proof detected would then make the proof
  of a later mutant of another unit fail too, a false detection. Both
  scripts now remove the earlier results (`*.spark`) first.
* `proof.yml` also runs on each push to main, so main's proof cache, the
  one a new pull request starts from, follows main. Before, it was saved
  only by the weekly run, and a pull request after a change to widely used
  records (#137) proved nearly everything again.
* GNATprove's cache keys hold each goal's source position, so lines added
  in the middle of a large unit (`smb-core_client.adb`) make the goals
  after them miss the cache.

## File information (#134)

* `SMB.Core_Query` is a new SPARK unit for QUERY_INFO, rather than another
  operation in `SMB.Core_Client`, so that a change to it re-proves a small
  unit. Since #135 it shares `Prepare_Header` and `Sign_Packet` with
  `SMB.Core_Resize` through `SMB.Core_Request`, whose `Finish` calls both since
  #194; `SMB.Core_Client` and `SMB.Core_Connection` keep copies of their own.
* One request shape: FileNetworkOpenInformation (class 34), 56 bytes, on
  an open handle. Every access mode of `Open_File` includes
  FILE_READ_ATTRIBUTES (`Core_Client.Access_Mask`), so every handle that a
  program gets can be queried; the integration client queries through
  write-only and read-write handles and a read-only one.
* The response has QUERY_DIRECTORY's layout, so `Parse_Response` takes
  command 16 on QUERY_DIRECTORY's branch, and the engine accepts command 16
  where it accepts 14 and 17 (requests, interim responses, and the
  postcondition that the phase and handles are unchanged). A success
  response whose OutputBufferLength is not 56 invalidates the connection;
  an error status finishes the operation with a zero result and keeps it.
* `Directory_Info` gains the four times at offsets 8 to 32 of
  FileIdBothDirectoryInformation, and `Parse_Directory_Entry`'s
  postcondition states them. `Next_Directory_Entry`'s postcondition does
  not repeat them; the facade copies them.
* `To_Time` is facade code. It splits the day count into a civil date
  (H. Hinnant's civil_from_days, from 1600-03-01) and calls
  `Ada.Calendar.Formatting.Time_Of` with the time of day, so it does not
  depend on how the runtime adds days or counts leap seconds. GNAT accepts
  times in 2400; the function refuses them, because the language guarantees
  only 1901 to 2399. A unit test steps through every day of the range.
* `Complete` states three outcomes, as `Complete_Metadata` does: success,
  `Invalid_State_Status` with nothing changed, or the operation failed and
  the connection invalidated. The stronger form of `Core_Connection` (a
  call made in flight never reports `Invalid_State_Status`) would need the
  engine to state that `Handle_Matches` implies `Validate_Handle` succeeds.
* The adversarial proxy mutates QUERY_DIRECTORY and SET_INFO responses but
  not QUERY_INFO; it can be added to the 2.1 run, or to the 3.1.1
  signing runs now that the proxy signs with the 3.1.1 key (#142).
* Not done: a path-based query that opens and closes a handle itself (it
  would need to tell files from directories first).

## Multi-credit READs (#137)

* The NEGOTIATE request offers SMB2_GLOBAL_CAP_LARGE_MTU (`0x04`, with
  encryption's `0x40`). `Parse_Response` records the server's bit as
  `Response_Info.Large_MTU`, clamps MaxReadSize to `Maximum_Read_Chunk`
  (fifteen credits, 960 KiB) with it and to 64 KiB without, and
  `Mark_Negotiated` copies it into the engine (`Has_Large_MTU`).
* The engine counts credits (`Current_Credits`): one on `Mark_Connected`, the
  charge taken off in `Begin_Request`, each response's CreditResponse added
  in `Accept_Response` and `Inspect_Interim_Response`, at most
  `Maximum_Credits` (8,192); `Invalidate` and a LOGOFF reset it. #201 changed
  the rules for grants, see [above](#responses-without-credits-201).
* Only a READ (and, since #138, a WRITE), and only with LARGE_MTU, takes
  more than one credit: `Core_Protocol.Credit_Charge` (one per 64 KiB
  started). `Begin_Request`
  refuses a multi-credit request the count does not cover (`Resource_Limit`)
  and advances the message id by the charge. (Until #201 a one-credit request
  went even with no credit counted.)
* `Request_Expectation` carries `Credit_Charge` and `Credit_Request`, which
  every `Prepare_Header` copy writes at offsets 6 and 14
  (`Core_Wire.Initialize_Header`'s new `Charge`). The CreditRequest was 1
  without LARGE_MTU, and otherwise the charge plus what brings the count back
  to `Credit_Target`, 32 until #201.
* `Core_Client.Prepare_Next` asks for at most `Engine.Current_Read_Chunk`:
  the negotiated limit, and no more than the credits on hand pay for, one
  credit at least. WRITE stayed at 64 KiB here: its body was built in a
  stack buffer and copied (`Body_Buffer`, `Payload`); #138 builds it in the
  output.
* Tests: `tests/credit_tests.adb` (counting, the reset on `Invalidate`,
  charges, the CreditRequest on the wire, the chunk limit, a 1 MiB READ in
  two requests or, without LARGE_MTU, sixteen, and chunks that shrink with
  small grants), and the integration client reads a 1 MiB file back in one
  call. The adversarial proxy clears LARGE_MTU in the SMB 2.1 NEGOTIATE
  response for `interrupted-read-after-progress`, `read-reserved-fields`
  and `lost-write-response-after-progress`, which need a transfer in
  several 64 KiB requests.
* A server may grant more than a request asks for. Samba 4.19 grants the
  charge plus the request minus one, so until #201 the count grew by about
  fourteen per 960 KiB READ, up to Samba's limit. Credits in responses that
  are not authenticated (an
  interim response under signing alone, and the NEGOTIATE and first
  SESSION_SETUP responses of SMB 2.1) are counted as they are: an on-path
  attacker could inflate the count and get the connection dropped, a
  denial of service it can cause anyway.
* One receive deadline (`Timeout_Seconds`, 10 s by default) still covers a
  whole response, now up to 960 KiB, and since #138 one send deadline of
  the same length a whole request of up to 960 KiB (`Transport.Send_Frame`).
  On a link slower than about 0.8 Mbit/s, raise it.

## Multi-credit WRITEs (#138)

* A WRITE takes credits as a READ does: with LARGE_MTU, one per 64 KiB
  started, up to fifteen (`Maximum_Write_Chunk`, 960 KiB, which with the
  headers and a transform header fits a 1 MiB frame). `Parse_Response`
  clamps MaxWriteSize to it with the bit and to 64 KiB without;
  `Engine.Current_Write_Chunk` is `Current_Read_Chunk`'s twin, and
  `Begin_Request` charges a WRITE by its amount. A WRITE response's Count
  may now be up to 960 KiB.
* `Core_Client.Prepare_Next` builds the request body straight into
  `Output`, a WRITE's data straight from the transfer's buffer (no
  `Body_Buffer` or `Payload` copy any more).
* The library is built with `-gnata`, so postconditions are checked at run
  time, and a postcondition with `X'Old`, for an `in out` array X, copies
  X onto the stack. Every step that took the whole request `in out`
  (`Prepare_Header` and its `Core_Wire` calls, `Sign_Packet` and
  `Core_Wire.Sign`, and `Core_Protocol`'s field writers in `Build_Write`)
  kept such a copy, nested several deep: with 960 KiB WRITEs
  `Credit_Tests` needed 10 to 12 MiB of stack and overflowed the 8 MiB main
  thread. Now:
  * `Build_Write` writes the 48 fixed bytes through `Build_Write_Fixed`, on
    their own slice, and puts the data after them with one assignment.
  * `Prepare_Next` passes `Prepare_Header` the 64-byte header slice.
  * `Prepare_Next` signs with `Request_Signature`, which reads the request
    (`in`) and returns the signature through `Core_Wire.Compute_Signature`
    or `Compute_Signature_SMB3`; `Prepare_Next` zeroes the Signature field
    first and puts the result in place. `Sign` and `Sign_SMB3` are now
    built on the same two procedures.
* A 1 MiB transfer through `SMB.Core_Client` in 960 KiB and 64 KiB
  requests, WRITE or READ, now runs on a 128 KiB main-thread stack (a probe
  built like the library, `ulimit -s 128`); `-fstack-usage` shows no
  dynamic frame left on the WRITE path but the 64-byte header's and the
  48-byte fixed part's. `Credit_Tests` still peaks at about 4.9 MB
  (`gnatbind -u`), as on `main`: its `Read_Response` builds each 960 KiB
  READ response with `SMB.Wire`'s `in out` helpers, which keep those
  copies. That is the test's fixture, not the library.
* `Prepare_Next` keeps a WRITE to what `Output` holds once that is more
  than 64 KiB, so a caller that sized `Output` for 64 KiB WRITEs (64 + 48 +
  64 KiB) gets 64 KiB WRITEs with LARGE_MTU rather than `Resource_Limit`;
  below 64 KiB the old rule stands, and an `Output` one byte short still
  fails. `SMB.Client.Write` sizes its buffer by the data, up to 960 KiB.
* Tests: `Credit_Tests` (191 checks) adds WRITE charges (fifteen credits
  for 960 KiB, three for 128 KiB and a byte, refusals past fifteen
  credits, of nothing, with too few credits and past 64 KiB without
  LARGE_MTU), `Current_Write_Chunk`, the MaxWriteSize clamp, and 1 MiB
  WRITEs through `SMB.Core_Client`: two requests with LARGE_MTU, sixteen
  without, a 512 KiB one whose chunks follow grants of 4, 2, 1 and 1, and
  outputs that hold 192 KiB and 64 KiB of data. Each request's data,
  StructureSize, DataOffset, zero fields, signature, charge, CreditRequest
  and message id are checked on the wire. A WRITE response Count one above
  the request is refused with LARGE_MTU and without. The 3.1.1 operations
  test signs a WRITE and a READ with AES-CMAC and AES-GMAC through
  `Prepare_Next`. `Response_Mutation_Tests` accepts a WRITE Count up to
  960 KiB and tests the cap. The integration client's 1 MiB write now goes
  in two WRITEs.

## Setting a file's size (#135)

* `SMB.Client.Set_Size` sends SET_INFO FileEndOfFileInformation (class 20,
  an eight-byte EndOfFile) through the new SPARK unit `SMB.Core_Resize`,
  built like `SMB.Core_Query` rather than as a third `Metadata_Kind` in
  `SMB.Core_Client`, whose proof takes about 40 minutes on the Mac.
* `Prepare` asks the engine for a handle that may write
  (`Validate_Handle (..., Need_Write => True)`), so a read-only handle is
  refused with `Invalid_State_Status` before any I/O, and refuses a size
  past 2**63 - 1 (EndOfFile is signed) with `Invalid_Value`, which the
  facade raises as `SMB.Protocol_Error`, as it does for a READ that is too
  long.
* `SMB.Core_Request` holds the header and signing steps that
  `SMB.Core_Query` kept its own copy of; both new units use it.
* The integration client truncates the 70,001-byte file to 1,000 bytes,
  extends it to 5,000 and reads zeros past 1,000, and checks the two local
  refusals. The async proxy's success workflow calls `Set_Size` as well.

## AES-256 primitives (#129)

* `SMB.AES.Expand_Key` takes a 16- or 32-byte `SMB.Bytes` key (its
  precondition) and expands it word by word as FIPS 197 5.2 does, so one
  loop serves both lengths: every Nk-th word takes SubWord (RotWord) and a
  round constant, and with AES-256 the word halfway between takes SubWord.
  The branches depend on the key's length, not its bytes. `Key_Schedule`
  holds the round keys (960 bytes since #191, 240 before) and the round
  count; `Ready` is a count of 10 or 14.
* `SMB.AES.CCM` and `SMB.AES.GCM` take `Key : SMB.Bytes` with the same
  length precondition; their bodies were already independent of the key
  length. CMAC keeps `Key_128`: 3.1.1 signing is AES-128-CMAC under every
  cipher.
* `SMB.KDF.Derive_256` returns the whole HMAC-SHA256 block with L = 256
  (`00000100`). Both `Derive` and `Derive_256` call one `PRF_Block`.
* No AES-256 test vectors exist for SMB. The unit tests use FIPS 197 C.3,
  SP 800-38A F.1.5 and a 1,000-step chain for AES, test cases 13 to 16 of
  the GCM specification for GCM, and one CCM message and three L = 256 keys
  computed with `cryptography`, so `make test` covers AES-256 without
  Python. `gcm_conformance.py` checks `cryptography` against the same GCM
  test cases before using it; for CCM and the KDF it is the only reference.
* `crypto_probe` tells the key length from the fixture: a 32-byte AES key,
  a 32-byte key before the AEAD nonce, or a 32-byte expected KDF result.

## AES-256 in the protocol (#130)

* `SMB.Core_Negotiate.Cipher_Id` gains `AES_256_CCM` and `AES_256_GCM`; the
  enumeration's positions are the wire IDs 1 to 4. The request offers
  AES-128-GCM, AES-128-CCM, AES-256-GCM, AES-256-CCM, the Windows client's
  default order, so `Request_Length` grows from 102 to 106 and the
  NEGOTIATE packet from 166 to 170 bytes. A response may select 3 or 4.
* `SMB.Core_Transform.AEAD_Cipher` covers all four ciphers.
  `Key_Length (Cipher)` is 16 or 32, and `Seal` and `Unwrap` take
  `Key : SMB.Bytes` of that length (precondition).
* The engine stores the cipher keys as `SMB.AES.Key_256`. `Cipher_Key`
  (in the spec, so contracts can name it) is `Derive_256` under an AES-256
  cipher and `Derive` followed by 16 zero bytes otherwise; `Seal_Request`
  and `Unwrap_Response` pass the first `Key_Length` bytes. The signing key
  is `Derive` (L = 128) under every cipher.
* Tests: the transform tests loop over all four ciphers and add a check
  that the same mode under the other key length fails; the engine's
  encryption tests loop over all four with keys derived independently in
  the test; the negotiate tests accept cipher IDs 3 and 4 and refuse 5 and
  0xFFFF. Microsoft's A.1 request offers only the AES-128 ciphers, so only
  its preauth context is compared with ours now.
* Integration: `ADASMB_SMB_CIPHER` makes the Samba harness set
  `server smb3 encryption algorithms` to one cipher, and CI runs Samba with
  AES-256-GCM only and AES-256-CCM only. The Windows harness runs all four
  ciphers as the only one allowed. All passed on the first try.
* The signing key under AES-256 is L = 128, although MS-SMB2 3.1.4.2 reads
  as L = 256 for every key: Windows Server 2025 and Samba both sign the
  final SESSION_SETUP response with the L = 128 key, which the client
  verifies. Requests after authentication are encrypted, so the servers
  never check the client's signature under that key.

## AES-GMAC signing (#132)

Since then the client offers AES-GMAC only when the caller allows it, and
the request's layout and the tests changed with that: see "AES-GMAC only
when the caller allows it" above. This section is #132 as it was merged.

* `SMB.AES.GCM.MAC` is GMAC, GCM with no data, and `MAC_Context`
  (`Start`, `Update`, `Finish`) its incremental form. GHASH pads only the
  last block, so `Update` requires the length so far to be a multiple of
  16; the pieces `Core_Wire` verifies (48 bytes, the 16-byte zero
  signature, the rest) meet that. The context keeps the hash subkey, the
  GHASH state and the encrypted first counter block, not the key schedule,
  and `Finish` wipes it.
* `SMB.Core_Negotiate.Signing_Id` is `HMAC_SHA256`, `AES_CMAC`,
  `AES_GMAC` (wire IDs 0 to 2), and `SMB3_Signing_Id` the last two. The
  request gains a SIGNING_CAPABILITIES context offering AES-GMAC, then
  AES-CMAC: `Request_Length` grows from 106 to 126 and the NEGOTIATE packet
  from 170 to 190 bytes, with `Request_Context_Count` 3.
  `Check_Response_Contexts` returns the algorithm, `AES_CMAC` without a
  signing context or on failure, and refuses HMAC-SHA256, unknown IDs, a
  count other than one and a second signing context.
* `SMB.Core_Wire.Sign_CMAC` and `Verify_Signature_CMAC` became `Sign_SMB3`
  and `Verify_Signature_SMB3` with an `Algorithm` parameter, with the same
  contracts. `GMAC_Nonce` builds the nonce from the header: the MessageId,
  then bit 0 from SMB2_FLAGS_SERVER_TO_REDIR (as Samba does) and bit 1 for
  command 12 (CANCEL), which the client never sends.
* The engine records the algorithm in `Mark_Negotiated`, which gained a
  `Signing` parameter. `Current_Signing` is the recorded algorithm under
  3.1.1 and `HMAC_SHA256` otherwise; its postcondition says so, which lets
  `Prepare_Close` pass it where it has just checked the dialect. Resets
  leave the field alone, because they set the dialect to 0, which hides
  it. `SMB.Client.Negotiated_Signing` reports it.
* No SMB message signed with AES-GMAC is published. GMAC is checked
  against the GCM specification's test case 1 and the first no-plaintext
  vectors of NIST's CAVP for AES-128 and AES-256, which
  `gcm_conformance.py` also checks `cryptography` against; SMB signing
  against `cryptography`, with a nonce built from the header as MS-SMB2
  3.1.4.1 says, and a signature over A.1's final SESSION_SETUP response
  computed with it.
* Integration: `ADASMB_SMB_SIGNING` makes the Samba harness set
  `server smb3 signing algorithms` to one algorithm, and the client must
  report it (`SMB_TEST_SIGNING`). CI runs the signing-only 3.1.1 Samba
  configuration with AES-128-GMAC only and with AES-128-CMAC only. The
  Windows harness requires AES-GMAC: Windows Server 2025 chooses it. With
  encryption on, Windows signs only the final SESSION_SETUP response, so
  the requests signed with AES-GMAC are tested against Samba.

## Checklist for a new primitive

The AES pull request touches each of these. Its diff is the template.

* `src/`: the unit with `pragma SPARK_Mode (On)`, bounded inputs, and no heap.
  Give every helper in the body a contract, if only `Post => True`, so that
  GNATprove does not inline it into its callers (see the AES section). A
  type that must be set up before use gets a `Ready` function, required by
  the subprograms that use it.
* `proof.gpr` and `tests/check_sources.py` (`PROOF_UNITS`, `PROOF_BODIES`).
* `tests/test_suite.adb`: the published known answers.
* `tests/crypto_probe.adb`: a record type for the differential test.
* `tests/<name>_conformance.py`: the oracle comparison and sensitivity checks.
* `tests/mutant_tests.py`: `CONFORMANCE` and `SECOND_STAGE`, so mutants of
  the unit also run the comparison test.
* `tests/check_stack_usage.py`, when a subprogram will process peer-sized
  messages (SHA-512 did this).
* `Makefile`, and for a new test dependency `.github/workflows/ci.yml` (the
  Linux, Windows and changed-line mutation jobs) and
  `.github/workflows/mutation.yml`: the mutation baseline runs every
  comparison test.
* `README.md`, `README.ja.md`, `docs/protocol.md` and `docs/assurance.md`.

## Conventions

* One topic per branch, squash-merged. Commit messages and pull request
  descriptions are in English.
* The repository does not allow GitHub auto-merge, so merge by hand once
  the checks are green. The Codex and Devin review bots no longer review
  this repository, so run an independent review of your own before each
  merge.
* Before opening a pull request, all of these should pass:
  * `-gnatwe` builds;
  * `test_suite`, the conformance scripts, `check_sources.py` and the stack
    check;
  * GNATprove on the changed units with no unproved checks;
  * a changed-line mutation run (CI runs it), whose undetected mutants and
    proof-only detections the pull request lists with a judgement for each.
* `smb.gpr` and `smb_tests.gpr` compile with `-gnat2022` since #149, as
  `proof.gpr` always did (before, `src/` could not use Ada 2022 features).
  `smb_example.gpr` is a caller's project, Ada 2012 by GNAT's default: a
  unit that uses Ada 2022 starts with `pragma Ada_2022` (#174).
* Mutation triage rules, since #137 (AdaMutant with the proof, no
  exclusion comments; the maintainer's decision: survivors are not a
  failure, a person judges them):
  * The tests run first, and a mutant they miss goes to GNATprove
    (`tests/mutant_prove.py`). The job summary lists what neither detects
    and what only the proof detects, the latter in AdaMutant's groups:
    confirmed (a counterexample ran with the real code), a contract that
    says too little, and undecided. A proof that runs out of time counts
    as undetected.
  * A real gap that the tests can observe gets a test, also when only the
    proof detected it.
  * A contract that says too little is made stronger where that is worth
    it.
  * Dead code, and a check that only duplicates another layer's check, may
    be removed if the unit still proves.
  * What remains, such as an equivalent mutant the object-code comparison
    does not catch, is left as it is and judged in the pull request. There
    are no `adamutant:disable` comments any more: #137 removed all 706.

## Toolchain

* CI builds, tests, mutates and proves with GNAT 16.1.0, gprbuild 26.0.1
  and gnatprove 16.1.0. `make prove` runs cvc5, z3 and alt-ergo: z3 and
  cvc5 time out on a few checks in `smb-core_client.adb`, whose context
  carries the whole Engine state, and alt-ergo proves them.
* The prover timeout is in `proof.gpr`, not on the command line: 120
  seconds, and 300 for `core_protocol` and `core_client`, whose slowest
  checks take up to 83 seconds on an M4. The GitHub runner can be four
  times slower on one check. A `--timeout` on the command line overrides
  it.
* `UTF8_To_UTF16`'s nested `Store_Unit` has a postcondition: the units
  before the new one keep their values, and a valid unit stays valid. The
  loop is proved from it, not from the inlined byte stores, for which the
  check after the loop ran past 300 seconds on the GitHub runner. The
  postcondition is ignored at run time, so `Output'Old` is not copied.
* Moving the proof from gnatprove 14.1.1 to 16.1.0 left 12 checks
  unproved, which now have proof hints: byte-slice equalities and
  bit-vector reconstructions in `smb-core_text.adb` (UTF-8 to UTF-16
  emission), `smb-core_wire.adb` (`Write_U64`), `smb-core_client.adb`
  (`Prepare_Metadata`), `smb-engine.adb` (the final MIC suffix),
  `smb-core_protocol.adb` (`Build_Write`, `Build_Rename`) and
  `smb-core_connection.adb` (`Prepare_Negotiate`'s client GUID). The hints
  are ghost lemmas, `pragma Assert_And_Cut`, and a `Seal_Request` helper
  that takes the signing step out of `Prepare_Metadata`'s context.
  `Build_Write` no longer writes the zero Flags field (bytes 44 to 47),
  which `Begin_Build` already cleared.
* alr 2.1.1 installs every one of these versions. When GitHub's release
  downloads fail (HTTP 504), `gh release download` through the API still
  works; check the archive against the Alire index's SHA-256.

## macOS environment notes

* `alr -n install --prefix=<dir> gnat_native=16.1.0 gprbuild=26.0.1` and,
  in another prefix, `gnatprove=16.1.0` install the toolchain, as CI's
  `.github/scripts/install-ada.sh` does. The bundled alt-ergo needs
  Homebrew's `gmp`.
* With 16 GB of RAM, prove one unit at a time with `-j4` and watch
  `gnatwhy3`'s memory. The full gnatprove 16.1.0 proof with cvc5, z3 and
  alt-ergo took 67 to 84 minutes on an M4 Mac mini, and the prover
  processes together peaked near 9.6 GB. On the GitHub runner it took 50
  minutes.
* `make aes-test`, `make cmac-test`, `make ccm-test`, `make gcm-test`,
  `make kdf-test` and the mutation runs need `cryptography` for the
  interpreter behind `python`; `python -m pip install --user cryptography==50.0.2` matches the
  Windows CI pin.
* GNU make is available, so the Makefile targets work directly. A
  changed-line AdaMutant run of the AES unit took about three minutes with
  `--concurrency 8`.

## Windows environment notes

* The toolchain comes from Alire 2.1.1. Builds and tests used gnat_native
  14.2.1 and gprbuild 25.0.1 before #116, and the proof used gnatprove
  14.1.1 before #117; see "Toolchain" above for what CI uses now.
* There is no GNU make on Windows, so run each Makefile recipe's commands
  directly.
* Run GNATprove from PowerShell or cmd. Started from Git Bash (MSYS), it
  silently reports every prover check as unproved.
* Delete `build/proof-obj` before proving a changed unit again. Over the
  files of another version of `core_auth`, 16.1.0 reported a check as
  unproved ("provers reached step limit", after one step); from nothing the
  same code proves.
* Prove one unit at a time. With gnatprove 14.1.1, the large core units
  (`core_auth`, `core_client`) took about four minutes each; with 16.1.0,
  `core_auth` takes about seven. Use the provers `make prove` uses:

  ```powershell
  gnatprove -P proof.gpr -u smb-aes.adb --subdirs=aes-check --mode=all --level=2 --proof=progressive --report=fail --checks-as-errors=on --prover=cvc5,z3,altergo --timeout=120 -j8
  ```

* AdaMutant:
  * Build it at the commit pinned in `ADAMUTANT_COMMIT` (in the workflows).
    Earlier commits report false kills on Windows because of ALI time
    stamps.
  * Run it with `adamutant run --since origin/main --concurrency 8`, then
    list the survivors with `python tests/mutation_survivors.py`.
  * Do not redirect its output into a file inside the repository during a
    run. AdaMutant copies the tree into its sandbox, and a file held open
    makes that fail with "cannot copy".
  * A full run of `src/*.adb` takes about four hours on a fast machine.
    The weekly `mutation.yml` splits it into eight jobs.
* `make aes-test`, `make cmac-test`, `make ccm-test`, `make gcm-test` and
  `make kdf-test` need `pip install cryptography`. CI pins 50.0.2 on Windows.

## Open items

* The design document's open question: whether `Connect` should send
  NETNAME. Samba and Windows Server 2025 do not need it.
* One AdaMutant survivor seen on macOS did not reproduce on Windows and was
  never investigated. The weekly mutation run shows whether it comes back.
