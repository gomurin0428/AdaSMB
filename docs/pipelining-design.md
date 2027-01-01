# Several requests in flight: design

This is the design of READs and WRITEs that are under way at the same time. It
was written on 2027-01-01, and the maintainer approved it on that day. How far
its [phases](#phases) are is in [handover.md](handover.md).

## Why

* AdaSMB sends one READ or WRITE, waits for the answer, and only then prepares
  the next. While a request is under way the cipher rests, and while the cipher
  works the line does. Each request also costs a whole round trip. So a line of
  1 Gbit/s with a round trip of 20 ms carries an encrypted transfer at 24 MB/s,
  a fifth of what it could.
* Other clients keep several requests in flight. Samba's `smbclient` keeps
  [16 MiB](https://github.com/samba-team/samba/blob/samba-4.19.5/source3/libsmb/clireadwrite.c)
  by default, and the Linux kernel's client as much as
  [its credits](https://github.com/torvalds/linux/blob/master/fs/smb/client/smb2ops.c)
  allow.
* MS-SMB2 provides for it. The credits that the server grants say how many
  requests may be outstanding
  ([3.2.4.1.2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/f9595d40-74dc-4c6c-85ae-e2bd2509ec76)),
  and the client may send the parts of one
  [read](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/ff304074-293b-4106-a5ea-c19c35ca736a)
  or
  [write](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/49dce94d-71fd-4fdf-b730-a60d6b27fbba)
  in any order.

A prototype shows what it brings. MB/s, with one request at a time as in 0.6.0
and with eight in flight:

| Line | Session | WRITE, one | WRITE, eight | READ, one | READ, eight |
| --- | --- | --- | --- | --- | --- |
| 1 Gbit/s, round trip 0.5 ms | encrypted | 50 | 74 | 50 | 83 |
| 1 Gbit/s, round trip 0.5 ms | signed | 29 | 32 | 27 | 37 |
| 1 Gbit/s, round trip 20 ms | encrypted | 24 | 66 | 25 | 62 |
| 1 Gbit/s, round trip 20 ms | signed | 16 | 32 | 18 | 34 |
| 100 Mbit/s, round trip 10 ms | encrypted | 9 | 12 | 9 | 12 |
| 100 Mbit/s, round trip 10 ms | signed | 8 | 11 | 8 | 11 |
| Wi-Fi, from a Mac mini (M4) | encrypted | 20 | 43 | 13 | 20 |
| Wi-Fi, from a Mac mini (M4) | signed | 16 | 33 | 10 | 19 |

* The server was Samba 4.19.5 in a container, and a request had 960 KiB. The
  first six lines were simulated between two network namespaces. Those numbers
  are medians of three, taken in turn on a PC that had other work to do, so an
  idle one is faster. The Wi-Fi went through an SSH tunnel that by itself
  carries about 50 MB/s to the PC and 20 MB/s from it. Its encrypted numbers
  are medians of six and eight, the signed ones single measurements.
* Where the cipher is slower than the line, there is little to gain: in a
  signed session, whose AES-CMAC takes 19 ms for 960 KiB, on a short line, and
  in every session with a server on the same PC.

## Decisions

1. **Only inside one call.** `Read` and `Write` cut the caller's data into
   requests and keep several of them in flight. When the call returns, every
   request has its answer. The API stays synchronous, and all other operations
   send one request at a time as before.
2. **Larger calls.** A call takes 1 MiB at most today. That makes two requests,
   too few to gain anything. `Write` is to take data of any length, and a new
   procedure `Read` is to fill an array that the caller provides, also of any
   length. It returns fewer bytes than asked for only where the file ends. The
   function `Read` keeps its limit, because its result may end up on the
   caller's stack. A call of about 8 MiB is enough: over the Wi-Fi above, calls
   of 1, 4, 7.5 and 32 MiB wrote 20, 35, 43 and 48 MB/s.
3. **Up to 7.5 MiB in flight, in at most 32 requests.** That is eight requests
   of 960 KiB, or 32 of 64 KiB with a server that takes no more at a time.
   There is no setting for it. Single runs of the prototype gave the numbers:
   on a short line four requests were as fast as eight. With a round trip of
   20 ms eight wrote 57 MB/s and four 48, and with one of 50 ms sixteen hardly
   wrote more than eight. For requests of 64 KiB, 32 in flight were up to four
   times as fast as eight.
4. **One task, as before.** The client sends until enough is in flight, then
   takes a response and sends the next request. The line works while the cipher
   does, because the system's socket buffers hold what is on its way. Ciphers
   on several tasks can come later. Until then the cipher sets the limit, with
   8 ms for 960 KiB about 120 MB/s.
5. **The engine keeps its one pending request**, and with it nearly all that is
   proved about beginning a request and accepting a response. New is a table of
   requests that have been sent. `Park_Request` moves the pending request
   there. `Recall_Request` makes the one to which a response belongs the
   pending one again, and then the response is checked as today. An encrypted
   response has to be decrypted before that, so decrypting must also work while
   the request is only in the table. The other way is an engine with many
   pending requests, which would touch almost every contract that it has.
6. **The server's credits decide how much is sent**, and the client asks for
   enough of them: see [Credits](#credits).
7. **A failed `Write` may leave gaps.** Parts behind the one that failed may
   already be in the file. Today a failed `Write` has written a beginning of
   its data or nothing. A program that goes on after an error must therefore
   start again at the `Offset` of the call that failed, and must not take the
   file's size for what has arrived. This also holds for a call of up to 1 MiB,
   if it takes more than one request.
8. **Proof at today's level**: no run-time errors, and the contracts under
   [Units](#units).

## What was checked

The prototype puts about 400 lines on top of 0.6.0, without proofs, and has the
table of decision 5. It is not in the repository. Every byte that it read back
was compared with what it had written. It worked with:

* **Samba 4.19.5** over SMB 3.1.1 (encrypted, and signed only) and SMB 2.1,
  with up to 32 requests in flight. Also with 64 KiB per request
  (`smb2 max read` and `smb2 max write`), without multi-credit requests (port
  139) and with 40 and 16 credits in all (`smb2 max credits`).
* **Windows 11 Enterprise** (build 26100) in Windows Sandbox: encrypted, with
  up to 16 requests in flight, and over SMB 2.1, with up to 32. Also with 64
  and with 16 credits in all (`Smb2CreditsMax`).
* A READ of 8 MiB across the end of the file, with both servers: a file of 0
  bytes, of 960 KiB, of 3 MiB and 123 bytes, and of one byte less than the
  call.

The prototype ends a READ at a short answer, as 0.6.0 does. The
[rules for short answers](#short-answers-the-end-of-the-file-and-errors) are
newer. They were tried only in a small model, with made-up servers that answer
short and in any order, refuse parts, grant few credits, or have a file that
grows during the call. In four million random calls no result was wrong and no
call hung.

| Fact | Samba 4.19.5 | Windows 11 |
| --- | --- | --- |
| Responses overtake each other | one in six | one in four |
| Interim responses to READ and WRITE | some | none seen |
| Short answers before the end of the file | none seen | none seen |
| Several responses in one frame | none seen | none seen |
| Grant for a request that costs 15 credits and asks for 1 | 15 | 15 |
| Most credits that a client can hold, by default | 8,192 | 2,048 |
| Responses that grant no credits, with several requests in flight | when the client holds the most | when the client holds the most |

* SMB 2.1, whose signatures cost less, gained more than the signed lines above:
  from 30 to 86 MB/s for WRITEs and from 34 to 68 for READs, over 1 Gbit/s with
  a round trip of 10 ms. Servers that take 64 KiB at a time went from 5 or 6 to
  between 46 and 97 MB/s there. These are single measurements.
* Two of 16 runs through the SSH tunnel stopped, one with the prototype and one
  with the released code. In the first the data was stuck inside the tunnel.
  The second was not examined. Later the tunnel also stopped without SMB, see
  [handover.md](handover.md).
* **Not checked**: SMB 3.1.1 without encryption on Windows, Windows Server,
  other vendors' servers, a real line of 1 Gbit/s or more.

## Rules

### The loop

`Read` and `Write` share one loop. A new unit, `SMB.Core_Window`, keeps the
parts of the call and says what comes next:

* **Send a part.** The loop builds it, begins the request, signs or encrypts
  it, sends it and parks it.
* **Wait for an answer.** The loop receives a frame, decrypts it and recalls
  the request to which it belongs. If it is an interim response, the request is
  parked again. If it is the final one, it is verified, and its data (READ) or
  its count (WRITE) is taken.
* **Finish.** The call returns its result or raises an error.

It says "wait" only while a request is in flight, and "finish" only when none
is.

### Sending

* The parts of a call go out from the lowest offset to the highest. Each has
  960 KiB, or what the server takes at a time if that is less.
* The next part is sent when the limits of decision 3 allow it and the credits
  on hand pay for all of it. If they do not, the client waits for a response.
  Only when nothing is in flight does it send a smaller part, as today.
* Client and server never both wait for the other to read. All READ requests in
  flight together, or all answers to the WRITEs, have less than 10 KB, which
  the sockets' buffers hold.
* `TCP_NODELAY` is set on the socket. Without it the system holds back a small
  request until the one before it has been acknowledged (Nagle's algorithm),
  which costs a round trip per call. Calls of 2 MiB became a fifth faster with
  a round trip of 20 ms.

### Receiving

* Responses come in any order. The MessageId says to which request one belongs,
  and the signature or the encryption covers it.
* A response to a MessageId that is not in flight ends the connection. That
  includes a second response to the same request.
* An interim response puts its AsyncId into the table, and the final response
  must have the same one, as today.
* A READ's data goes straight from the verified packet to its place in the
  caller's array. Today it is copied three times on its way to the caller.
* A frame with several responses in it ends the connection, as today. MS-SMB2
  lets a server
  [put them together](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/dde8b59f-52ca-4cf8-8253-211bc43639cf)
  and asks a client to
  [take them apart](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/e8fe53ff-72c2-4065-a39f-29805a996a5f).
  But Windows servers do that only for requests that came in one frame
  ([note 236](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/a64e55aa-1152-48e4-8206-edd96444e7f7)),
  and AdaSMB sends none.

### Short answers, the end of the file, and errors

An answer can bring fewer bytes than its part has, or none, or an error status.
Then the client sends nothing more and waits for all answers that are due. What
the parts behind that place say does not count, not even an error, because one
request at a time would not have come that far. If there are several such
places, the lowest one decides:

* **The server has refused the part.** The call raises the error.
* **A READ got no bytes** (STATUS_END_OF_FILE or an empty answer), **and it was
  sent when everything before it had arrived.** The file ends there.
* **Otherwise** the client goes on from the first missing byte, as if the call
  began there, but with one request alone. Once a request is answered in full,
  several are in flight again.

The last rule keeps a server that often answers short at one request at a time,
as today. It also finds the end of the file. An empty answer to a READ that was
sent together with others does not settle that: if another program has made the
file longer in the meantime, the result could end where the file never did.

A WRITE that succeeds with no byte written is an invalid response, as today.

* So the new `Read` returns fewer bytes than asked for only where the file
  ends. That costs one more round trip when a call asks for more than the file
  has.
* The function `Read` does not go on, as today. If the lowest such place is a
  short or an empty answer, it returns what lies before it, and only an empty
  result means the end of the file. Programs that read many small files with it
  do not get slower.
* `Last_NT_Status` is the status of the answer that decided.
* An invalid response, a broken connection and the time limit end the
  connection, as today. If the server had refused a part before that,
  `Last_NT_Status` still has its status.
* A guard object ends the connection if the call is left in any other way after
  its first request has begun, for example because its task is aborted. So no
  call leaves a request in flight behind.

### Time limit

* `Timeout_Seconds` still bounds sending each request, and now the wait for the
  next final response, whichever request that belongs to. Interim responses do
  not extend it.
* A slow line needs no higher limit than today, because the answers arrive one
  after the other. Eight requests in flight worked at 2 Mbit/s, where each
  takes four seconds, with a limit of six.
* A slow server may need a higher one. If it works on all requests side by
  side, their answers come at about the same time, and it has to manage up to
  7.5 MiB within the limit. With the default of 10 s that takes about 800 KB/s,
  where one request at a time takes 100 KB/s. The README will say so.
* If one request is never answered, the call ends when no other answer has come
  for `Timeout_Seconds`.

### Credits

Samba grants what a request costs plus what it asks for, less one. A READ of
960 KiB costs 15 credits and asks for 15, so the client's balance grows by 14
each time, until it holds the most that Samba allows. From then on some
responses grant no credits when several requests are in flight, and so do those
of Windows when the client holds the most that it allows. MS-SMB2 permits that:
the server only has to make sure that the client's credits
[never reach zero](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/2e366edb-b006-47e7-aa94-ef6f71043ced).
Today's engine takes such a response for an invalid one and ends the
connection. With the prototype that happened to Samba after about 600 requests.

* **A response may grant no credits**, whether final or interim, as long as the
  client has credits left or another request is in flight. With neither it
  could never send again, so that ends the connection. The final response after
  an interim one must still grant none.
* **A request asks for what it costs, plus what the balance after it lacks to
  128.** If that balance is 128 or more, it asks for one. Windows' clients ask
  for up to 128 by default
  ([note 113](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/a64e55aa-1152-48e4-8206-edd96444e7f7)),
  and eight requests of 960 KiB take 120. The balance then stayed below 800
  with both servers.
* The same holds for a server without multi-credit requests. Today a request to
  such a server asks for one credit, so the client keeps only one. NEGOTIATE
  still asks for one.
* **While requests are in flight, the engine refuses to begin one that the
  credits on hand do not pay for.** Today it checks that only for requests that
  cost more than one credit.

### Security

* Someone on the path can delay responses and change their order, but cannot
  exchange them: each is verified by itself, with its MessageId.
* Interim responses are not signed in a session without encryption. Someone can
  forge one for each request in flight and end the connection that way, as
  today, but nothing else.
* Each request keeps its own MessageId and nonce. Nothing changes there.

## Units

* `SMB.Core_Wire`, `SMB.Engine`: the credits.
* `SMB.Engine`: `Park_Request`, `Recall_Request` and the table.
  `Unwrap_Response`, which decrypts, then needs a request in the table or the
  pending one.
* `SMB.Core_Window`, new: which parts are in flight, the lowest place where an
  answer was short, empty or an error, and what comes next.
* `SMB.Core_Transfer`, new: builds one READ or WRITE from the caller's data and
  takes the data out of a response. The `Transfer` of `SMB.Core_Client` with its
  buffer of 1 MiB goes.
* `SMB.Client`: the loop for `Read` and `Write`, and the guard.
* `SMB.Transport`: `TCP_NODELAY`.

To be proved, besides the absence of run-time errors:

* A response is accepted only for a request that is in flight, and only once.
  All MessageIds in the table differ.
* While requests are in the table, only READs and WRITEs can begin, and only
  those that the credits on hand pay for.
* Every part lies inside the call's data, and no two in flight overlap.
* Each request names its part's offset and length, and a WRITE carries that
  part's bytes. An answer is taken for the part whose request it answers.
* A READ's bytes in the caller's array, in that part's place, are those of the
  verified packet, and taking them changes no other byte of the array.
* When a WRITE ends without an error, the server has confirmed every byte. When
  a READ does, the server has sent every byte up to the result's end, and the
  new `Read` ends early only if a READ that was sent after all these bytes had
  arrived got nothing.
* The window says "wait" only while a request is in flight, and "finish" only
  when none is.

Not proved, as today, is what `SMB.Client` itself does: that it sends a request
before it parks it, the time limit, and the guard.

## Public API

```ada
--  Reads Data'Length bytes from Offset on into Data. Count is how many it
--  has read: fewer only where the file ends. The rest of Data has no
--  meaning, and after an exception none of it has.
procedure Read
  (Client : in out Connection;
   File : Handle;
   Offset : SMB.QWord;
   Data : out SMB.Bytes;
   Count : out Natural);

--  Writes Data at Offset. After an exception any part of it may be in the
--  file: start again at Offset.
procedure Write
  (Client : in out Connection;
   File : Handle;
   Offset : SMB.QWord;
   Data : SMB.Bytes);
```

* The new `Read` stands beside the function of the same name. `Write` stays as
  it is, without the limit of 1 MiB.
* Both check the handle, its access mode and the range before they send
  anything, also for a call without data, as today. An array of 2 GiB, whose
  length does not fit into `Count`, is refused as well.
* Existing programs compile and work as before, except for decision 7. They get
  faster only with larger calls. The README will say so, and recommend 8 MiB.

### Other ways to call it

* **Reading ahead and writing behind.** Existing programs would get faster
  without a change. But a `Write` would return before the server has the data,
  its error would come with a later call or never, and data that was read ahead
  may be out of date.
* **A whole file at a time, with a callback for each piece.** The transfer
  would never pause between calls, and nobody would need a large array. But
  calls of 8 MiB already reach nine tenths of the speed of calls of 32 MiB.
  This can come later, on top.
* **Requests that the caller starts and finishes.** Then the caller has to keep
  the order and the errors, which this library should do.

## Testing

* **Unit tests** of the engine and the window: every order of the answers to
  four parts, with the end of the file, short answers and errors at every
  place, and the credits.
* **A made-up server** behind a socket, over SMB 2.1 and 3.1.1, signed and
  encrypted. It holds its answers back until the client has sent as much as it
  should. Then come responses in reverse order; one twice; one for a MessageId
  that is not in flight; two with their MessageIds exchanged; interim responses
  to all requests and the final ones in another order, or with another AsyncId;
  an error in the middle, also one behind a short READ; short READs and WRITEs
  in the middle and at the end; two responses in one frame; responses without
  credits, and a client left without any; a connection that breaks in the
  middle, also after an error; a file that grows during the call; a request
  that is never answered; a task that is aborted. After each the test checks
  what the call returned or raised, `Last_NT_Status` and whether the connection
  still works.
* This server also counts: eight requests are in flight at some point, but never
  more than 32, than 7.5 MiB or than the credits pay for.
* **Samba**: what the prototype did, and lengths of 0, 1, 960 KiB, 7.5 MiB,
  each of the two also with one byte more and less, and 64 MiB.
* **Windows Server on the Windows runner**: the same with every cipher, over SMB
  2.1, and with few credits (`Smb2CreditsMax`). Not over SMB 3.1.1 without
  encryption: with its default settings a Windows server chooses a cipher
  whenever the client offers one.
* The speed is measured by hand, not in CI.

## Phases

Each phase is one or more pull requests, each with its proofs passing.

1. This document.
2. The credits, with what README, protocol.md and assurance.md say about them.
3. The engine: requests parked and recalled.
4. The window, `SMB.Core_Window`, and single READs and WRITEs from and into the
   caller's data, `SMB.Core_Transfer`.
5. `Read` and `Write` in `SMB.Client`, tested with Samba and the made-up server,
   with the rest of those documents.
6. Windows Server, and the speed measured again.

Programs see nothing of phases 2 to 4, so a release is possible at any time. It
comes when the maintainer asks for one.

## Later

* Ciphers on several tasks, which would lift the limit of decision 4.
* Several files at the same time over one connection.
* A whole file at a time, with a callback.
* A setting for how much is in flight, if somebody needs one.
* CANCEL for what is still in flight after an error.
* Frames with several responses in them, if a server sends such.
