# Kerberos design

This is the design of the logon with Kerberos, which the maintainer approved
on 2026-12-30. `SMB.Client.Authenticate_Kerberos` implements it, but for the
parts under [Later](#later). What is proved is in [assurance.md](assurance.md),
not here.

## Why

* AdaSMB logged on with NTLMv2 only, and NTLM is on its way out. Microsoft's
  current target for turning network NTLM off by default is the next major
  release of Windows Server and Windows, "subject to change"
  ([FAQ](https://techcommunity.microsoft.com/blog/windows-itpro-blog/retiring-ntlm-frequently-asked-questions/4550522)).
  The same FAQ says that third-party SMB clients go on working if they can
  negotiate Kerberos.
* Some logons failed: to a server whose administrator blocks NTLM, to a
  Samba with `ntlm auth = disabled`, and for every member of
  [Protected Users](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group).
* With Kerberos the client knows which server answers, because only the
  holder of the service's key can open the ticket. NTLM cannot tell. The
  session key is a random number, not something derived from the password.
* The NTLMv2 logon takes ASCII user names only. Kerberos takes any.

The maintainer's articles describe both protocols, when Windows falls back
from one to the other, and how a company moves off NTLM:
[NTLM vs Kerberos](https://comcomponent.com/en/blog/ntlm-kerberos-explained/)
and
[NTLM Deprecation](https://comcomponent.com/en/blog/ntlm-deprecation-audit-migration/).

## Decisions

1. **A user name and a password, in one realm.** Realm means the Active
   Directory domain. No keytab, no ticket cache, no trust between domains
   yet.
2. **A call of its own, and no fallback in either direction.** The caller
   chooses `Authenticate` (NTLMv2) or `Authenticate_Kerberos`. A failed
   Kerberos logon is an error that says why. Windows falls back to NTLM
   without showing it to the user, which is why so much NTLM is left. The
   client offers the server nothing but Kerberos, so no server can steer
   it to NTLM.
3. **Written in Ada and SPARK, like the rest of the library**, so it runs
   wherever the library runs. The other way is to let the system do it:
   SSPI on Windows, GSS-API elsewhere. That is much less code and can log
   on as the current user, the computer or a gMSA without a password. But
   it exists only where the system has it, and nothing about it can be
   proved here. It can come later as a second source of the same token.
4. **AES only**: encryption types 18 (AES-256) and 17 (AES-128). No RC4 and
   no DES. An account without AES keys gets the KDC's error 14.
5. **The KDC by name, over TCP.** The caller may name it. The default is the
   realm's DNS name, which in Active Directory resolves to the domain
   controllers. Like `Connect`, the client uses the name's first address.
   GNAT's run-time has no SRV lookups.
6. **The KDC's clock counts, not the client's.** Windows and MIT krb5 make up
   for a client clock that is wrong, so nobody expects a logon to fail on
   it. A device without a battery-backed clock depends on it.
7. **Proof at today's level**: no run-time errors, and the stated length and
   initialization contracts. The functional specifications of the new
   hash and cipher code join phases 5 and 6 of
   [platinum-design.md](platinum-design.md).

## What was checked

The library logs on to Samba 4.19.5 as an Active Directory domain controller
that refuses NTLM, over SMB 3.1.1 with every cipher and without one, and over
SMB 2.1. CI repeats that with other names, wrong clocks and the errors 6, 7, 14,
18, 23 and 24 of the table under [Errors](#errors)
(`tests/samba_dc_integration.py`). It also logs on to Windows Server 2025, as it
does to Windows 11 Enterprise 24H2, both without a domain; see
[Testing](#testing).

On 2026-12-31 it was tried in **a domain of Windows Server 2025** (build
26100.32230, evaluation copies in virtual machines): a domain controller, a
member server, and the domain controller of a child domain.
`tests/windows_dc_integration.py` repeats most of what one domain controller can
show. These work:

* All file operations, on the domain controller and on the member server, with
  each of the four ciphers as the only one allowed and over SMB 2.1. Inside the
  domain, nothing but the names of the realm and the server is needed.
* A user in another letter case, with a Japanese or German name and a Japanese
  password, in Protected Users, with AES-128 only, renamed (the KDC sends the
  salt), marked as not to be delegated, limited to certain workstations (the
  request does not say from which one it comes), or in 1,000 groups, which makes
  a ticket of 9 KB. The realm in upper case or as the NetBIOS name, and the
  server's name without its domain.
* A server that refuses NTLM, requires signing, or checks the name for which the
  client has come (`SmbServerNameHardeningLevel` 1 and 2). A domain that forbids
  RC4, and one that supports FAST.
* A client clock that is eleven hours slow or fast.

These do not:

* A server in the child domain for a user of the parent, and the other way
  round: the message names the server's realm, see [Later](#later).
* A domain that requires FAST, an account that needs a smart card, and an
  account whose AS-REP comes in RC4: see [Errors](#errors).

A user principal name such as `alice@ad.example.com` got error 6 there, because
AdaSMB sent it like the name of an account. It now sends it as a name of another
type (see [the rules](#the-exchange-with-the-kdc)). In the trial, a script that
did so got the right answers from Windows: the salt of a user of the domain, and
for a user of the child domain error 68 with that domain's name. AdaSMB itself
has logged on that way only to Samba since, also with a suffix that is not the
realm's name. The cases for Windows are in `tests/windows_dc_integration.py`,
but have not been run.

Before it was written, on 2026-12-30, a Python prototype that takes only AES,
HMAC, PBKDF2, CMAC and the AEAD modes from a library was tried with:

* **Samba 4.19.5 as an Active Directory domain controller**: password, ticket
  for the realm, ticket for the server, one SESSION_SETUP, encrypted
  TREE_CONNECT. It also works with `ntlm auth = disabled`, where NTLM gets
  STATUS_NTLM_BLOCKED.
* **Windows 11 Enterprise 24H2 (build 26100.9974) as the SMB server**, in
  Windows Sandbox, with a ticket that the prototype made itself. The server
  belongs to no domain; see [Testing](#testing).

| Fact | Samba | Windows |
| --- | --- | --- |
| One SESSION_SETUP is enough: accept-completed, mechanism MS-KRB5, no mechListMIC | yes | yes |
| The AP-REP brings a subkey, and that is the session key | yes | yes |
| Without mutual authentication the client's subkey is the session key | yes | yes |
| Signing key and AES-128 cipher keys come from its first 16 bytes | yes | yes |
| AES-256 cipher keys come from all 32 bytes, and 16 are refused | yes | yes |
| A client clock that is wrong (90 minutes, a day, ten years) works when corrected as below | yes | not tried here, but above |
| A clock that differs by ten minutes gets error 37, in a response with STATUS_MORE_PROCESSING_REQUIRED | yes | yes |
| A ticket that the server cannot open | STATUS_LOGON_FAILURE | error 41, in the same way |
| The session ends when the ticket does, with STATUS_NETWORK_SESSION_EXPIRED | yes | yes |

* Names, against Samba: a user with a Japanese or German name and a
  Japanese password, another letter case of the user, the realm in lower
  case or as the NetBIOS name, and the server's name in upper case or
  without its domain all work. Samba returns the server's name as it was
  asked for, and the user and realm in its own form. An IP address gives
  error 7.
* Samba and Windows Server 2025 confirm the AS-REQ that they have received
  (RFC 6806 11).
* **Not checked**: older Windows domain controllers, other vendors' servers.

## The exchange with the KDC

RFC 4120 over TCP port 88, one connection per request. A message has a
4-byte length in front, the same bytes as an SMB frame's header, so
`SMB.Transport` can carry it.

1. AS-REQ without preauthentication, for `krbtgt/<realm>`. Options:
   `canonicalize` only. `till` is 19700101000000Z, which asks for the
   longest lifetime the KDC allows (5.4.1). PA-REQ-ENC-PA-REP asks it to
   confirm the request (RFC 6806 11), here and in step 3.
2. KRB-ERROR 25 (preauthentication required). Its ETYPE-INFO2 names the
   encryption type, the salt and the iteration count, and its `stime` the
   KDC's time. Without a count it is 4,096. Without a salt it is the realm
   and the user name as the caller gave them, which then have to be the
   account's own; Windows and Samba send a salt. An account that needs no
   preauthentication gets its AS-REP here, and that names them instead.
3. AS-REQ with the time encrypted under the password's key (key usage 1).
4. AS-REP (key usage 3): the ticket for the realm, its session key and, if
   the KDC confirms requests, a checksum of the one it has received (key
   usage 56).
5. TGS-REQ for `cifs/<server>`, with the same options and `till`, and an
   authenticator (key usage 7, no subkey) that covers the request (key
   usage 6).
6. TGS-REP (key usage 8): the ticket for the server and its session key.

Rules:

* The encrypted part of each answer must have the request's nonce, and be
  for the service that was asked for, in any letter case. For the realm's
  ticket that is `krbtgt/<realm>`, with the realm that the answer names:
  asked for the NetBIOS name, Samba answers with the DNS name. The server's
  ticket must come from that realm.
* **The type of the user's name** is NT-PRINCIPAL. One with an `@` is a user
  principal name and goes to the KDC whole, as an NT-ENTERPRISE name (RFC 6806
  5). The domain controller decides whose it is. By MS-KILE 3.3.5.6.1 and
  MS-ADTS 3.1.1.13.7 that is the account with this user principal name, or if
  there is none, the one whose name stands before the `@`, whatever follows it.
  So `alice@partner.example` can log on the realm's own `alice`. Samba 4.19.5
  takes the name before the `@` only if its own domain's name follows. The realm
  stays the one that the caller gives, because the suffix of a user principal
  name need not be a domain's name.
* **The user and the realm.** The KDC may correct their names, and the AS-REP
  alone does not tell that from a request that somebody changed on its way.
  With the password's key it opens for every account that has the same
  password: for the user's other account, or for one in another realm, where
  somebody else may own the server's name (RFC 6806 13.1). So the KDC's names
  count only if it has confirmed the request, and one that says in the
  ticket's flags that it can do so must have done it. From any other KDC the
  client accepts the names that it asked for, in any letter case of A to Z,
  but neither the DNS name of the realm for its NetBIOS name nor the account's
  name for a user principal name or an alias.
* The encryption type of that part and of the session key must be ones that
  were offered. The KDC chooses the ticket's own type by the server's key,
  and the client never looks at it.
* An AS-REP with an ETYPE-INFO2 of its own is opened with the key that this
  one describes. Its encrypted part may have the tag of a TGS-REP's, as
  some KDCs send it (5.4.2).
* A KDC that answers with a ticket for another realm (a referral) is an
  error that names the realm.
* Each request takes the user's name and realm from the last answer, as the
  KDC writes them, because whoever opens the ticket compares them with those
  in it. In the answer they are not encrypted, so forging them only makes
  the logon fail.
* The iteration count must be 4,096 to 100,000. It comes unauthenticated,
  and a low one would make the password cheaper to guess, a high one block
  the client.
* **Time.** The encrypted time in step 3 is the local clock plus the
  difference to `stime`, which nobody has authenticated. Afterwards the
  difference comes from `authtime` in the AS-REP, which only the holder of
  the password's key can write (3.1.5). The system's clock is never set.
* The name in `cifs/<server>` is the `Host` given to `Connect`, or
  `Service_Host`. Active Directory treats `HOST/<server>`, which every
  member has, as covering `cifs`. An alias or an IP address works only if
  the administrator has registered it; otherwise the caller connects to
  the alias or address and passes the server's real name as
  `Service_Host`.

## The logon on the SMB server

* The token is a NegTokenInit that offers MS-KRB5 (1.2.840.48018.1.2.2) and
  KRB5 (1.2.840.113554.1.2.2), in the order in which Windows clients offer
  them. Both mean the same Kerberos. The AP-REQ is inside, marked KRB5 (RFC
  4121 4.1). A ticket carries the user's groups, so the token can be large.
  The limit stays at the 65,535 bytes that SESSION_SETUP can hold.
* The AP-REQ asks for mutual authentication. Its authenticator (key usage
  11) has the checksum of RFC 4121 4.1.1 (no delegation, no channel
  binding), a subkey and a sequence number.
* The response must be STATUS_SUCCESS, with accept-completed and an AP-REP
  (key usage 12, under the ticket's session key) that returns the
  authenticator's time, or the logon fails. A mechListMIC would be ignored:
  it protects the choice of mechanism, and here there is nothing to choose.
* A server that prefers the name KRB5 may ask for that MIC in another round
  (RFC 4178 5). The first version reports it as an error. Samba and Windows
  take MS-KRB5.
* The session key is the AP-REP's subkey or, without one, the client's.
* An error leaves the connection closed, as a failed NTLMv2 logon does, also
  when it comes from the KDC.

### Keys (MS-SMB2 3.2.5.3.1)

* SessionKey is the first 16 bytes of the session key. The signing key and
  the AES-128 ciphers' keys come from it, and SMB 2.1 signs with it.
* FullSessionKey is all of it. The AES-256 ciphers' keys come from that.
* For NTLMv2 the two are the same 16 bytes, so nothing changes there.

### When the ticket ends

Active Directory's tickets last ten hours by default, and four for members
of Protected Users. From then on the server refuses requests with
STATUS_NETWORK_SESSION_EXPIRED. The first version reports that, and the
caller disconnects and connects again. An NTLMv2 session has no such end, so
a program that keeps a connection open for days must be ready for it; the
README says so. Logging on again on the same connection, which keeps the
files open, is the first thing to add afterwards.

## Errors

A Kerberos error says what to repair, so the exception's message gives its
number and meaning, and `Last_Kerberos_Error` the number. Windows and Samba
add an NTSTATUS to some of the KDC's errors (KERB-ERROR-DATA, MS-KILE 2.2.2).
Then `Last_Unverified_Authentication_Status` has it, and with one of those
below the message gives the reason that belongs to it.

Nobody has authenticated these errors. Most only make the logon fail. Error
25 also decides under which key the client sends the time in step 3: it
names the encryption type, the salt and the iteration count, and the client
limits only the type and the count. What somebody can do with that is in the
security notes.

| Error | From | Meaning |
| --- | --- | --- |
| 6 | KDC | unknown user or realm |
| 7 | KDC | no account has the name `cifs/<server>`: an alias, an address; or that account is disabled (C0000072) |
| 12 | KDC | a policy of the domain forbids the logon: the account needs a smart card (C00002FA), or the domain requires FAST (C00002FB) |
| 14 | KDC | the user's or the server's account has no AES key |
| 18 | KDC | the account is disabled (C0000072), locked out (C0000234), expired (C0000193) or outside its logon hours (C000006F) |
| 23 | KDC | the password has expired (C0000071) or must be changed (C0000224) |
| 24 | KDC | wrong password |
| 37 | KDC | two domain controllers' clocks differ, or somebody changed the time |
| 37 | server | its clock differs from the KDC's by more than five minutes |
| 41 | server | it cannot open the ticket: the name belongs to another account |
| 68 | KDC | the user belongs to another realm, which the message names, or this KDC does not serve the realm |

Other failures have no number, only a message:

* The KDC offers no AES encryption for the user's account. An account that
  needs no preauthentication gets its AS-REP in RC4 from Windows, whatever the
  request says, until its administrator sets AES in the account's encryption
  types (msDS-SupportedEncryptionTypes) or requires preauthentication.
* The KDC's iteration count is outside the limits.
* The KDC answers for another realm or another user than was asked for, without
  a confirmation of the request.
* The KDC's answer is not for the request that was sent.
* The server belongs to another realm, which the message names if the KDC does.
* The server did not prove its identity: its AP-REP is not encrypted under the
  ticket's session key, or returns another time.
* The server asks for another round of SPNEGO.

A server need not say so much: for a ticket it cannot open, Samba only
refuses the logon. Windows clients answer error 37 with a second try under
the server's time (MS-KILE 3.2.5.8). The first version only reports it.

## New cryptography

| Primitive | Used for | Vectors |
| --- | --- | --- |
| SHA-1, HMAC-SHA1 | integrity of every encrypted part (12 bytes), PBKDF2 | FIPS 180-4, RFC 2202 |
| PBKDF2-HMAC-SHA1 | the password's key | RFC 6070, RFC 3962 B |
| n-fold, DR and DK | the password's key and the keys per usage | RFC 3961 A.1, RFC 3962 B |
| AES decryption | reading what the KDC and the server encrypted | FIPS 197 |
| CBC with ciphertext stealing | the encryption itself | RFC 3962 B |

Each also gets a comparison with Python's `cryptography`, as the other
primitives have. The inverse S-box is computed, not looked up. SHA-1 is
broken for signatures but not in HMAC; the encryption types that use SHA-2
instead (RFC 8009) can come later.

## Units

New, all in SPARK:

* `SMB.SHA1`, `SMB.Kerberos_Crypto`: the table above.
* `SMB.Core_DER`: a bounded reader and a writer that fills its buffer from
  the end, so that no length is needed in advance.
* `SMB.Core_Kerberos`: the messages.
* `SMB.Core_KDC`: the exchange with the KDC as a state machine without
  input or output.
* `SMB.Core_Logon`: the SESSION_SETUP that takes the token to the server, and
  its response.

Extended:

* `SMB.AES` (decryption), `SMB.KDF` (a 32-byte key).
* `SMB.Engine`: a logon in one round. With NTLMv2 the key is known before the
  last request is sent. With Kerberos it arrives in the very response whose
  signature it verifies. So the engine reads that response before it has a
  key, `SMB.Core_Logon` checks the AP-REP in it, and the session is
  authenticated only when the engine has then verified the signature with the
  new key.
* `SMB.Client`: the connection to the KDC, the new call, wiping the password
  and the keys.

## Public API

```ada
procedure Authenticate_Kerberos
  (Client : in out Connection;
   User, Password : String;
   Realm : String;
   KDC : String := "";
   KDC_Port : Positive := 88;
   Service_Host : String := "");

function Last_Kerberos_Error (Client : Connection) return Natural;
```

* `User` is the account's name or, with a `KDC` that confirms requests, its user
  principal name.
* `Realm` is the domain's DNS name, in any letter case. The NetBIOS name
  will do with a `KDC` that confirms requests, but is weaker: see the security
  notes.
* `KDC` is a domain controller's name or address, by default `Realm`.
* `Service_Host` is the server's name in the ticket, by default the `Host`
  given to `Connect`.
* The connections to the KDC have the timeout given to `Connect`. Each looks
  the name up again, and may reach another domain controller: a ticket from
  one is good at all of them.

Existing calls do not change.

## Security notes

* Someone who records the exchange with the KDC can guess the password
  offline, as with NTLMv2, but each guess costs at least 4,096 iterations.
  Someone who answers in the KDC's place chooses the salt, so that one
  dictionary serves against every user, and can choose type 17, which halves
  the work. Only FAST or a certificate prevents either.
* Someone between the client and the server can pass a logon on to the same
  server, on a connection of their own. They never learn the session key, so
  it gains them nothing where the server requires signing or encryption, or
  accepts nothing below SMB 3.1.1. Elsewhere they act as the user. That is
  the default of Windows Server 2025 and of a Samba that is not a domain
  controller. NTLMv2 has the same weakness, and only the server's
  administrator can prevent it.
* Somebody who changes an AS-REQ on its way is found out if the KDC confirms
  requests. With any other KDC the client only notices names that differ in
  more than the letter case of A to Z. Somebody can take type 18 out of the
  request then, shorten the ticket's life or, where the KDC's names are
  case-sensitive, change Alice into alice.
* A confirmation says that this KDC has received this request, not which
  domain it serves. Somebody can pass on a request for a NetBIOS name to
  another domain with that name. If the user has the same password there, the
  logon ends there. A DNS name belongs to one domain.
* What the KDC and the server send is parsed with bounds: 128 KiB for a
  message from the KDC, 65,535 bytes for a token.
* The password, the keys and the plain text of tickets are wiped, as the
  NTLMv2 secrets are. Copies that the compiler makes stay on the stack.

## Testing

* The vectors and comparisons above, and unit tests on recorded and on
  hostile messages.
* **A small KDC in Python** for the tests. It can also misbehave: another
  nonce, another service, a referral, a bad iteration count, a wrong clock,
  no preauthentication (Samba 4.19.5 asks every account for it). A request
  can be changed on its way to it.
* **Samba as a domain controller on the Linux runner**, with NTLM disabled:
  every cipher, SMB 3.1.1 and 2.1, the errors 6, 7, 14, 18, 23 and 24.
* **Windows Server on the Windows runner**, without a domain: each cipher, SMB
  3.1.1 and 2.1, a ticket under another key, a wrong clock and the ticket's
  end. A stand-alone Windows takes tickets under a key made from a password,
  and it needs no restart for that, which a runner could not do:

  ```
  ksetup /addkdc ADASMB.TEST 127.0.0.1
  ksetup /setmachpassword <password>
  ksetup /setrealm ADASMB.TEST
  ksetup /mapuser * *
  Restart-Service LanmanServer -Force
  ```

  The test KDC encrypts its tickets with that key: the password's, under the
  salt `WORKGROUPhost<NetBIOS name in lower case>.workgroup` until the next
  restart, where WORKGROUP is the workgroup's name before `/setrealm`.
* Windows Sandbox runs the same test on a developer's PC, unattended, with
  the `wsb` command. The sandbox needs a network adapter, or its SMB server
  does not listen.
* **Windows Server 2025 as a domain controller**, in a virtual machine that
  `tests/windows_dc_integration.py` makes from Microsoft's evaluation ISO, all
  by itself. It is not part of CI: the ISO has 8 GB, making the machine takes
  ten minutes, and whoever runs it has to accept Microsoft's licence terms.

## Phases

Each phase is one or more pull requests, each with its proofs passing.

1. This document.
2. SHA-1, HMAC-SHA1 and PBKDF2.
3. AES decryption, ciphertext stealing and the Kerberos key derivation.
4. DER and the messages.
5. The exchange with the KDC, tested with the Python KDC and with Samba.
6. The logon, tested against Samba without NTLM and against Windows.
7. README, protocol.md and assurance.md. A release when the maintainer
   asks for one.

## Later

* Logging on again on the same connection when the ticket ends.
* The second try after error 37.
* Accounts in another domain of the same forest (referrals).
* A keytab, a ticket shared by several connections, the current Windows user
  through SSPI.
* IAKerb and LocalKDC, Microsoft's Kerberos for clients that cannot reach a
  domain controller and for local accounts. Both are in preview
  (FAQ above). `SMB.Core_KDC` has no input or output so that it can also
  run through the SMB server, as IAKerb does.
