# Several shares per connection: design

This is the design of using several shares of a server over one connection. It
was written on 2027-01-01, and the maintainer approved it on that day. How far
its [phases](#phases) are is in [handover.md](handover.md).

## Why

* A connection of AdaSMB has one share. To copy a file from one share of a
  server to another, a program needs two connections and two logons. With NTLM
  a second connection costs seven round trips from its beginning to its end, a
  second share on the connection that is there only two. With server and
  client on one PC that was 10 to 21 ms against about 1 ms.
* The next two features need a second share. Share listing talks to the server
  through a named pipe on the share `IPC$`, while the user's share stays
  connected. DFS asks for its referrals over any share that is connected, or
  else over `IPC$`
  ([3.2.4.20.3](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/81da0080-7f42-486e-932d-64f14f24ebcf)).
* A server can copy a file by itself, which comes later in the list of
  features. It does that only between files of one session
  ([3.3.5.15.6](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/cd0162e4-7650-4293-8a2a-d696923203ef)).
  So between two shares it needs both of them on one connection.
* MS-SMB2 provides for it. Each connected share has a TreeId, which no other
  share of the session has
  ([3.3.1.9](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/f129e8e1-da12-45be-8fa1-5d7f2c85e37b)),
  and every request for a share or a file names it. The libraries
  [smbj](https://github.com/hierynomus/smbj/blob/master/src/main/java/com/hierynomus/smbj/session/Session.java),
  [Impacket](https://github.com/fortra/impacket/blob/master/impacket/smb3.py),
  [go-smb2](https://github.com/hirochachacha/go-smb2/blob/v1.1.0/client.go) and
  [libsmb2](https://github.com/sahlberg/libsmb2/blob/master/include/libsmb2-private.h)
  do it, and so does the
  [Linux kernel](https://github.com/torvalds/linux/blob/v6.12/fs/smb/client/connect.c).

## Decisions

1. **A share is a value.** There will be a function `Connect_Share`, which
   returns a `Share`. The calls that take a path get a second form, with the
   share in front of the path. Calls with an open file stay as they are,
   because a file belongs to its share.
2. **Existing programs stay as they are.** The procedure `Connect_Share`
   connects the *default share*, and the calls without a share mean that one.
3. **A share that is used twice is connected once.** MS-SMB2 wants a client to
   use the share that is connected already, and to send nothing
   ([3.2.4.2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/61c68667-0b8c-4300-ac8a-246a86f2b11d)).
   So the first `Connect_Share` with a name connects the share, and the last
   `Disconnect_Share` disconnects it. A program can then be given one share as
   source and as target, and no part of a program takes a share away from
   another. Impacket and the Linux kernel do the same. With smbj the first end
   is the end for all.
4. **Each `Connect_Share` begins a use of its own.** The use has a number, and
   the `Share` that the call returns stands for it. So a use can end only once,
   even if `Disconnect_Share` is called twice with the same `Share` or with a
   copy of it. If the uses were only counted, such a mistake would disconnect
   the share while another part of the program works with it. A `Connection`
   never gives a number twice, also not after another `Connect`.
5. **The files of a share are closed before it is disconnected**, and every
   share is disconnected before the logoff. MS-SMB2 demands both
   ([3.2.4.22](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/77968a7e-4b47-464e-b15a-6628223ce75f),
   [3.2.4.23](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/58abc9fb-252c-4e37-aeae-24e5cae45aba)).
   Today `Disconnect` leaves the files to the server.
6. **What goes wrong on one share leaves the others alone.** Today some errors
   end the connection although the server has answered properly. That mattered
   less as long as nothing else was on the connection. See
   [What ends the connection](#what-ends-the-connection).
7. **Links come first.** What a Windows server answers about symbolic links and
   junctions ends the connection today, also with a single share. This is
   corrected before the rest. The calls that remove and rename then work on the
   link itself, and a listing says which entries are links. Programs that copy
   or delete whole trees need that, see
   [below](#programs-that-go-through-a-whole-tree).
8. **A share that the server has ended is not returned again.** See
   [When the server ends a share](#when-the-server-ends-a-share).
9. **At most 64 shares at a time**, and 256 open files on all of them together,
   as today on the one. A program that needs more can open another connection.
10. **One call at a time, by one task at a time, as before**, also for calls on
    different shares.
11. **The engine has a current share.** It gets a table of the connected
    shares. One of them is the current one, and its TreeId goes into the
    requests, as that of the only share does today. `SMB.Client` selects the
    share before each call. So nearly all that is proved about requests and
    responses stays as it is. The other way, a share as a parameter of
    everything that makes a request, would touch the contracts of every unit
    that makes one.

    The engine also knows the share of each open file, and no request for a
    file goes out while another share is the current one. So a mistake in
    `SMB.Client`, which is not proved, cannot send such a request with another
    share's TreeId.
12. **Proof at today's level**: no run-time errors, and the contracts under
    [Units](#units).

## What was checked

A prototype has the engine and the API of these decisions. It is not in the
repository. It worked with:

* **Samba 4.19.5** over SMB 3.1.1 (encrypted, with encryption required, and
  signed only) and SMB 2.1.
* **Windows 11 Enterprise** (build 26100) in Windows Sandbox, over SMB 3.1.1
  (encrypted) and SMB 2.1.

With both it did the following:

* Two shares with files of the same name, written and read in turn, renamed,
  listed and removed.
* One share disconnected with two files open, while the other goes on.
* Shares that the server refuses, beside one that is in use.
* A share that the server ends between two calls, in the middle of a listing,
  and while two parts of the program use it.
* 64 shares with an open file on each. One share more was refused, and the
  connection stayed.
* A named pipe on `IPC$` beside a file share. The server's `srvsvc`, which
  lists shares, answered a first message.

The unit tests and the integration client, which know nothing of all this,
passed unchanged, the latter with the four kinds of session on Samba. The
[example](#public-api) below copied a file of 9 MB between two shares on Samba.

GNATprove was tried on the prototype, too. The six units that build on the
engine were proved unchanged (1,700 checks). Of the 1,857 checks of the engine
and `SMB.Core_Connection`, 1,850 were proved at the first attempt. The other
seven need more help for the prover: preconditions of two internal procedures,
loop invariants in `Close_Handle`, two facts that belong in the type invariant,
and more time for one long postcondition. None of them points to a mistake in
the design.

| Fact | Samba 4.19.5 | Windows 11 |
| --- | --- | --- |
| TreeIds | random numbers | 1, 5, 9 and so on |
| The TreeId of an ended share given to another one (six shares tried) | not seen | not seen |
| The same share connected twice | accepted | accepted |
| TREE_DISCONNECT while files are open | accepted | accepted |
| LOGOFF while shares are connected | accepted | accepted |
| A file's request with another share's TreeId | STATUS_FILE_CLOSED | STATUS_NETWORK_NAME_DELETED |
| A share that does not exist | STATUS_BAD_NETWORK_NAME | the same |
| A share to which the user has no right | STATUS_ACCESS_DENIED | connected, then STATUS_ACCESS_DENIED for each file and listing |
| A share that requires encryption, in a session without | STATUS_ACCESS_DENIED | the same by default |
| A share that the server has ended | STATUS_NETWORK_NAME_DELETED for every request, also CLOSE and TREE_DISCONNECT | the same |
| A file that an administrator has closed | not tried | STATUS_FILE_CLOSED for every request, and its share goes on |
| A session that an administrator has closed | not tried | the connection ends |
| 64 shares, with a file opened on each | 0.14 to 0.16 s | 0.07 to 0.09 s |

What the prototype does not have: a use of its own for each `Connect_Share` (it
counts them), shares that cannot be used, a TreeId that comes again, shares of
another connection, the check before each READ and WRITE of a call, and what an
answer to a CLOSE says about the file. The changes for links and listings were
tried apart, see [Links and listings](#links-and-listings).

**Not checked**: Windows Server, SMB 3.1.1 without encryption on Windows, a
printer share on Windows, other vendors' servers, a server that gives a TreeId
to another share while the client still has the old one, and reparse points
other than links, such as the files and directories of Azure File Sync.

Phase 5 made up for two of these. Windows Server 2025 answers as Windows 11 in
the table for a share that does not exist, one to which the user has no right
and one that requires encryption, and it takes 64 shares with a file open on
each. When it has ended a share, opening and reading a file fail as in the
table. What it then says to CLOSE and TREE_DISCONNECT, the test does not see. A
printer share is connected on both, and `Connect_Share` then raises
`SMB.Protocol_Error` and leaves the connection as it was.

## Rules

### Connecting a share

* A share name that cannot be right raises `SMB.Protocol_Error`, as today, and
  a 65th share `SMB.Invalid_State`. Both happen before anything is sent, and
  the connection stays.
* Names are compared without regard to the case of the letters A to Z. Two
  spellings that differ in another letter, such as `É` and `é`, are two shares
  for AdaSMB. That does no harm, because servers accept the same share twice.
* If the server refuses the share, the call raises `SMB.NT_Status_Error`, and
  everything else stays as it was.
* Some shares cannot be used: printers, named pipes
  ([2.2.10](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/dd34e26c-a75e-47fa-aab2-6efc27502e96)),
  and shares that require encryption when the session has none. The client
  disconnects such a share again and raises `SMB.Protocol_Error`, whatever the
  server answers to that. `IPC$` is one of them. Share listing and DFS will
  connect it inside the client, where it takes one of the 64 places.
* If a new share gets the TreeId of one in the table, the server must have
  ended that one, since no two shares of a session have the same. The old one
  is then treated [as ended](#when-the-server-ends-a-share), and nothing is
  sent for it or its files any more.

### Using a share

* A call with a `Share` whose use has ended raises `SMB.Invalid_State` before
  anything is sent. So does a call with a `Share` that never was connected, one
  from before a `Disconnect`, or one of another connection.
* The same holds for a file whose share has been disconnected.

### Disconnecting a share

* `Disconnect_Share` ends one use. As long as the share has others, nothing is
  sent. Files belong to the share and not to a use, so they stay open until the
  last use has ended.
* The last one sends a CLOSE for each file that is still open on the share, and
  then the TREE_DISCONNECT. Whatever the server answers, the share and its
  files are gone then for the client.
* Three answers are no error. STATUS_NETWORK_NAME_DELETED, and
  STATUS_FILE_CLOSED for a CLOSE, say that there is nothing left to end. After
  STATUS_NETWORK_SESSION_EXPIRED the logoff ends it: in a session that has
  expired, a server still takes CLOSE and LOGOFF, but refuses a TREE_DISCONNECT
  ([3.3.5.2.9](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/b495e2da-8711-4772-b292-453be0394b49)).
* After another error the client goes on with the other files, and raises the
  first error at the end. If the connection ends on the way, it raises that
  error.
* `Last_NT_Status` is the status of the error that the call raises. After a
  call that raises none it is zero, also if nothing was sent.
* If there is nothing left to end, `Disconnect_Share` does nothing: the use has
  ended already or has never begun, the connection has been closed or is
  broken, or there is no default share. So a program can end its shares in any
  order, and also after a `Connect_Share` that failed. Only a `Share` of
  another connection raises `SMB.Invalid_State`, because that is a mistake.
* Files are closed before their share is disconnected, or left to that. A
  `Close` after it raises `SMB.Invalid_State`.
* `Disconnect` does the same for every share, however many uses it has, and
  then logs off. The connection has ended then, even if `Disconnect` raises an
  error. The finalization of a `Connection` calls `Disconnect`, so it can send
  up to 256 CLOSEs and 64 TREE_DISCONNECTs, one after the other.

MS-SMB2 wants it a little different: an error for a share that is not connected
([3.2.4.22](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/77968a7e-4b47-464e-b15a-6628223ce75f)),
and success whatever the server answers to the TREE_DISCONNECT
([3.2.5.6](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/c8157cf0-e412-4e76-982a-f2e651ac77e6)).
The first would be in the way of every clean-up, and the second would hide that
something went wrong.

### When the server ends a share

An administrator can remove a share or close the connections to it while it is
in use. From then on the server answers every request for it with
STATUS_NETWORK_NAME_DELETED. The client learns it from the first such answer.
The calls raise `SMB.NT_Status_Error`, and the other shares go on.

* `Connect_Share` with its name then connects it anew. Without this rule, one
  part of a program could not recover by itself: it would get the dead share
  back until all others had disconnected it as well.
* To recover, a part of a program calls `Disconnect_Share`, then
  `Connect_Share`, and then tries again. The package `SMB` gets a name for the
  status, `Status_Network_Name_Deleted`. A program compares it with
  `Last_NT_Status` before it calls `Disconnect_Share`, which sets a new one.
* If its TreeId has come again, the client no longer asks the server. Calls
  with the old share and with its files then raise `SMB.NT_Status_Error` by
  themselves, and `Last_NT_Status` is STATUS_NETWORK_NAME_DELETED. So a program
  sees no difference.
* The old share keeps its place among the 64 until its last
  `Disconnect_Share`.
* If it is the default share, `Disconnect_Share` without a share comes first,
  because there is only one default share.

### What ends the connection

| Event | Today | New |
| --- | --- | --- |
| The server refuses a share | nothing ends | the same |
| The share cannot be used: a printer, a named pipe, or encryption required in a session without | the connection ends | the share is disconnected again |
| The server answers a call with an error and details in the form of SMB 3.1.1, as for a symbolic link | the connection ends | the call raises `SMB.NT_Status_Error` |
| The server says that it has followed a junction or another reparse point at the end of the path | the connection ends | `Open_File` and `List_Directory` go on. For the calls that remove and rename the connection still ends |
| A listing has a name that is not UTF-16, or more than 100,000 entries or 4,096 pages | the connection ends | the call closes the directory and raises `SMB.Protocol_Error` |
| `List_Directory` or another call with a path fails after it has opened its file, and the server refuses the CLOSE, too | the connection ends | the call raises its error. The file keeps its place among the 256 until its share is disconnected, unless the answer to the CLOSE says that it is closed already |
| An invalid response, a broken connection, the time limit, a task that is aborted in `Read` or `Write`, or the end of the session on the server | the connection ends | the same |

* The sixth line is what happens when a share ends during a listing. With
  today's rule the prototype lost the other share as well, with the new one it
  did not.
* If the answer to a CLOSE is STATUS_NETWORK_NAME_DELETED or
  STATUS_FILE_CLOSED, the file is closed already, and its place is free at
  once. That holds for the program's own `Close`, too, which raises
  `SMB.NT_Status_Error` as today.
* AdaSMB takes an interim response to a TREE_CONNECT for an invalid one, as
  today. A server may send one for any request
  ([3.3.4.2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/c1692ece-7c6d-45c8-a0e3-6b53c0483030)).
  But the final response would then have an AsyncId where the TreeId belongs
  ([2.2.1.1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/ea4560b7-90da-4803-82b5-344754b92a79)).
  Neither Samba nor Windows sent one.

### Links and listings

A Windows server follows a junction. If the path ends there, a flag in the
answer says so. A symbolic link it does not follow: it answers with the error
STATUS_STOPPED_ON_SYMLINK and details about the link. Over SMB 3.1.1 these have
a form of their own, the error contexts. AdaSMB takes the flag and the error
contexts for an invalid response. Samba with its default settings follows links
by itself and says nothing.

A directory can also have names that are not valid UTF-16. Windows allows them,
and AdaSMB cannot return them as UTF-8.

This was tried with Windows 11, with today's library and with a changed one:

| Call | Today, SMB 3.1.1 | Today, SMB 2.1 | Changed |
| --- | --- | --- | --- |
| Open or list a symbolic link, or a path through one | connection lost | `SMB.NT_Status_Error` | `SMB.NT_Status_Error` |
| Open a file through a junction | works | works | works |
| List a junction | connection lost | connection lost | works |
| Remove a symbolic link | connection lost | `SMB.NT_Status_Error` | the link is removed |
| Rename a symbolic link to a file | connection lost | `SMB.NT_Status_Error` | the link is renamed |
| Remove a junction | connection lost | connection lost | the junction is removed |
| Delete a whole tree that has a junction in it, without looking for links | connection lost | connection lost | **also deletes the files behind the junction** |
| The same, but without entering reparse points | connection lost | connection lost | deletes the tree and the junction only |
| List a directory with a name that is not UTF-16 | connection lost | connection lost | `SMB.Protocol_Error` |

* An error with details
  ([2.2.2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/d4da8b67-c180-47e3-ba7a-d24214ac4aaa))
  raises `SMB.NT_Status_Error` like any other. AdaSMB does not use the details,
  and does not follow the link by itself.
* The flag in the response to a CREATE that says that the path ends at a
  reparse point, such as a junction
  ([2.2.14](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/d166aa9e-0b53-410e-b35e-3933d8131927)),
  is accepted where the call follows links.
* `Remove_File`, `Remove_Directory` and `Rename` open the link itself, with
  FILE_OPEN_REPARSE_POINT
  ([2.2.13](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/e8fb45c1-a03d-44ca-b7ae-47385cfd7997)).
  They ask for DELETE and no other access, because of Samba, see below.
  Windows, too, removes the link and not what is behind it when a program calls
  [RemoveDirectory](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-removedirectoryw)
  or
  [DeleteFile](https://learn.microsoft.com/en-us/windows/win32/fileio/symbolic-link-effects-on-file-systems-functions).
  **The flag must not be accepted without this.** When only the flag was
  accepted, `Remove_Directory` on a junction removed the empty directory behind
  it, and left the junction.
* In the answer to such a CREATE the flag stays invalid. It would mean that the
  server has followed the link all the same. The connection then ends as today,
  and nothing is removed or renamed. Windows 11 did not set the flag there in
  any of these calls.
* `Rename` works on files only, as today. For a directory, a junction or a link
  to a directory it raises `SMB.NT_Status_Error`. (Samba 4.22 to 4.24 rename a
  link to a directory, see below.)
* A listing that fails for its names or its length closes its directory, as
  after any other error, and leaves the connection. It still raises
  `SMB.Protocol_Error`. With more than 100,000 entries, tried on Samba, it was
  the same as with the name in the table.
* A listing also fails for a name with `/` or `\` in it. A program that makes a
  path from such a name gets to another place. This came up in the review of
  phase 2. Samba's own client library had the same mistake
  ([CVE-2019-10218](https://www.samba.org/samba/security/CVE-2019-10218.html)).

Samba with its default settings follows links by itself. What it does for the
calls that remove and rename depends on its version. This was tried with
Ubuntu's packages:

| Call, for a symbolic link | 4.19.5 | 4.20.4 and 4.21.4 | 4.22.3, 4.23.6 and 4.24.7, today | The same, changed |
| --- | --- | --- | --- | --- |
| `Remove_File` and `Rename`, link to a file | the link is removed or renamed | **the file behind it is** | **the file behind it is** | the link is removed or renamed |
| `Remove_Directory`, link to an empty directory | the link is removed | **the directory behind it is** | **the directory behind it is** | `SMB.NT_Status_Error` with STATUS_NOT_A_DIRECTORY. `Remove_File` removes the link |
| Delete a whole tree that has links in it | deletes the tree, and also **the files behind a link to a directory** | deletes **what is behind the links**. The links stay, and the tree with them | deletes **what is behind the links**. The links stay, and the tree with them | deletes the tree and the links only |

* Up to 4.21 Samba ignores FILE_OPEN_REPARSE_POINT, and the change makes no
  difference. Nor does it on the later versions if the share has
  `wide links = yes`, which is not the default: they also follow the link, even
  out of the share.
* Otherwise 4.22 to 4.24 open the link itself, but only for a request that asks
  for DELETE and nothing else. To one that also asks to read the data they
  answer STATUS_OBJECT_NAME_NOT_FOUND. This came up in the review of phase 2.
  The design had not foreseen it.
* The link itself is not a directory to Samba, also if it leads to one. So
  `Rename` works on it, too.
* Samba 4.25 was not tried.

### Programs that go through a whole tree

Today a program that deletes or copies a whole tree stops at a junction,
because the connection ends. With the change it can go on behind the junction.
If it deletes what it finds, it deletes the files there, as the table above
shows. If the junction leads to a directory above it, the program goes round in
circles. Python's `rmtree` went through junctions, too,
[until version 3.8](https://docs.python.org/3/library/shutil.html#shutil.rmtree).

* So each entry of a listing gets a component `Is_Link`. It is true if the
  entry is a reparse point with a tag that says that it stands for something
  else ([MS-FSCC 2.1.2.1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/c8e77b37-3909-4fe6-a4ea-2b9d423b1ee4)).
  Junctions and symbolic links have such a tag. The directories of Azure File
  Sync, for example, are reparse points without it, and a program should enter
  them.
* The server sends the tag with each entry
  ([MS-FSCC 2.4.22](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/1e144bff-c056-45aa-bd29-c13d214ee2ba)).
  Windows 11 did so for junctions and symbolic links.
* A program that copies a tree must leave out the entries with `Is_Link`, also
  files: a symbolic link on a Windows server cannot be opened.
* A program that deletes a tree calls `Remove_Directory` for each directory
  first, also for the one in which it begins: that can be a junction, too, and
  no listing says so. The call removes an empty directory, and a link or a
  junction itself. The program goes into the directory only if the server
  answers STATUS_DIRECTORY_NOT_EMPTY, and makes the call once more afterwards.
  If the answer is the same again, there is something that the server does not
  list, and the program has to give up. If the first answer is
  STATUS_NOT_A_DIRECTORY, there is a link on a Samba server, and `Remove_File`
  removes it.
* README and release notes say so.
* On Samba no listing says what is a link, today as later: it looks like what
  is behind it. So a program that copies a tree should also have a limit for
  how deep it goes. Up to 4.21, and later with `wide links = yes`,
  `Remove_Directory` does not tell, either. There the deletion of a tree also
  deletes the files behind its links, as it does with today's library.
* Nothing of this helps against somebody who puts a junction in the place of a
  directory at the same moment. Every call finds its file by the path. So a
  program should not delete trees in which others can do that.

### Security

* The signature or the encryption covers the TreeId, so nobody on the path can
  move a request to another share.
* All shares of a connection belong to one session, with one user and one set
  of keys. Another user needs another connection, as today.
* In a session with a cipher everything after the logon is encrypted, whatever
  the share requires. That stays as it is.
* Over SMB 2.1 a server cannot say that a share requires encryption. Windows
  refuses such a share to clients without it, unless the administrator has
  allowed them. Then the share is used without encryption, and the client
  cannot know that it should not be. That is so today, too.

## Units

* `SMB.Engine`: the table of shares, the current one, and the share of each
  open file. New are operations to select a share, by itself or by one of its
  files, to have none selected before another one is connected, and to drop a
  file that the server has closed. Beginning and ending a TREE_CONNECT and a
  TREE_DISCONNECT change.
* `SMB.Core_Connection`: a TREE_CONNECT can tell of a share that cannot be
  used, and can end an old share with its files if its TreeId comes again. A
  TREE_DISCONNECT ends one share, not the only one.
* `SMB.Core_Transfer`: a call keeps its file, and checks before each READ and
  WRITE that it is open on the current share. Today it checks that only once,
  at its beginning.
* `SMB.Core_Protocol`: what kind of share a TREE_CONNECT response tells of, and
  for the links the error contexts, the flag, the new option of a CREATE, and
  the tag of an entry. The specification of the CREATE in `SMB.Spec.SMB2`
  changes with it.
* `SMB.Core_Client`: the answers to a CLOSE, listings that end without ending
  the connection, and which CREATEs open the link itself and must not be
  answered with the flag.
* `SMB.Client`: the API, the names and the uses of the shares, closing the
  files, and what ends the connection. A `Handle` remembers its share.

  A `Connection` needs a number that it keeps for its whole life, to tell its
  own old shares from those of another connection. It takes the first number
  that the engine gives it. The engine goes on to take a new one with each
  `Connect`, because only the number tells it a file of an earlier connection
  from one of the present.
* No other unit changes.

To be proved, besides the absence of run-time errors:

* No two shares in the table have the same TreeId, and every open file belongs
  to a share in the table. Both become part of the type invariant of the
  engine's state.
* A request for an open file carries the TreeId of the share on which the file
  was opened, also each READ and WRITE of a call that has several in flight.
  Every other request for a share carries that of the current one.
* Selecting a share changes nothing but which one is the current one. It is
  possible only when nothing is under way: no request waits for its answer, and
  no answer waits for its use.
* Connecting or disconnecting a share leaves the others and their files as they
  were, except a share whose TreeId a new one has got.
* A share that cannot be used can only be disconnected.
* The engine selects a share only as long as it is connected, and only for its
  own connection. The second half needs the numbers of the connections to
  differ, which is a condition on the callers, as for files today
  ([assurance.md](assurance.md)).

Not proved, as today, is what `SMB.Client` itself does: the names, the uses,
and that it selects the share that the caller has given. If it selected another
one, no request for an open file would go out, but one with a path would go to
the wrong share. The tests look for that with files of the same name on both
shares.

## Public API

```ada
--  A use of a share, which Connect_Share has begun. A copy means the same
--  use.
type Share is private;

--  Begins a use of a share of the server, and connects the share if it is
--  not connected yet. Keep the result: each use needs its Disconnect_Share.
function Connect_Share
  (Client : in out Connection; Name : String) return Share;

--  Ends the use Item, unless it has ended already. The last use of a share
--  closes the files that are still open on the share and disconnects it.
procedure Disconnect_Share (Client : in out Connection; Item : Share);

--  The same for the default share, which the calls without a share use
procedure Connect_Share (Client : in out Connection; Share : String);
procedure Disconnect_Share (Client : in out Connection);

function Open_File
  (Client : in out Connection;
   On : Share;
   Path : String;
   Mode : Access_Mode := Read_Only;
   Disposition : Create_Disposition := Open_Existing) return Handle;
--  Likewise List_Directory, Make_Directory, Remove_File, Remove_Directory
--  and Rename
```

A file is copied from one share to another like this:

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
   Data : SMB.Bytes (0 .. 1_048_575);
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

* After an exception, `Disconnect` or the finalization of the `Connection` ends
  whatever is left.
* Source and target must not be the same file: `Create_Or_Truncate` would empty
  it before the first `Read`.
* The procedure `Connect_Share` raises `SMB.Invalid_State` if there is a
  default share already, as today. If its share has been connected with the
  function, it becomes the default share without a request, which is one more
  use of it.
* A program that connects its shares only with the function has no default
  share. Calls without a share then raise `SMB.Invalid_State`.
* A `Share` that goes out of scope disconnects nothing, as a `Handle` closes
  nothing. Unlike a `Handle` it is not limited, because a program has to put a
  new one into its variable when the server has ended the old one.
* Two calls of `Connect_Share` give two different values, also for the same
  share.
* `Directory_Entry` gets the component `Is_Link`, see
  [above](#programs-that-go-through-a-whole-tree).

Existing programs behave as before, with these exceptions:

* The connection ends less often, and removing and renaming work on links
  themselves, as the two tables [above](#what-ends-the-connection) say.
* So a program that connects again after an error has to call `Disconnect`
  first. Otherwise `Connect` raises `SMB.Invalid_State` if the error has not
  ended the connection. If it has, `Disconnect` sends nothing and raises
  nothing. Either way it replaces `Last_NT_Status`, so a program that needs the
  status reads it before.
* A program that copies or deletes whole trees has to take care of links, see
  [above](#programs-that-go-through-a-whole-tree).
* `List_Directory` raises `SMB.Protocol_Error` if the directory has a name with
  `/` or `\` in it. Until now it returned such names.
* `Disconnect` closes files that the program has left open. That costs a round
  trip for each, and if the server reports an error there, `Disconnect` raises
  it. But it no longer raises one if the server says that the share is gone
  already.
* Two messages of `SMB.Invalid_State` are new: "SMB share is not connected"
  for a call without a share, and "there is a default SMB share already" for a
  second one.
* After a logon that has failed, only `Connect` and `Disconnect` clear
  `Last_Unverified_Authentication_Status` and `Last_Kerberos_Error`. Until now
  other calls did it, too.
* A few programs no longer compile: those with `use` clauses for `SMB.Client`
  and for a package that has something else called `Share`, or a
  `Disconnect_Share` for a `Connection`. They need a prefix. A type derived
  from `Connection` that has a `Disconnect_Share` of its own now overrides the
  new one, and must not say `not overriding`. An aggregate of type
  `Directory_Entry` needs the new component.

### Other ways to do it

* **A TREE_CONNECT for each `Connect_Share`**, as in go-smb2. The client would
  not have to know the uses. But MS-SMB2 wants it otherwise, and each one takes
  one of the connections that an administrator allows for a share
  ([3.3.5.7](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/652e0c14-5014-4470-999d-b174d7b2da87)).
* **The name of the share in every call.** Nothing has to be connected or
  disconnected. But then the client never knows when a share is no longer
  needed, and `List_Directory (Client, "projects")` could mean a share or a
  directory.
* **A current share that the program changes.** Only one new call. But what
  each call does then depends on an earlier one, and a change that was
  forgotten deletes the file of the same name on another share.
* **A share that holds its connection**, as in smbj and go-smb2. Calls get
  shorter: `Open_File (Source, "plan.txt")`. But the share would need a
  reference to a `Connection` that may be gone before it, and calls with a file
  would still need the connection.
* **No listing of a junction, unless the program asks for it.** A program that
  does not look for links would then stop at one, as today. But the flag does
  not tell a junction from a directory that is a reparse point for another
  reason. Where Azure File Sync is in use, for example, every program might
  have to ask for it, and the protection would be gone.

## Testing

* **Unit tests** of the engine: requests for files on two shares and their
  TreeIds, a file whose share is not the current one, also between two READs or
  WRITEs of a call, a full table, a TreeId that comes again, shares that are
  old, ended, from another connection or cannot be used, one share disconnected
  among several, and selecting while something is under way.
* **Unit tests for links**: an error with contexts, the flag in the answer to a
  CREATE that follows links and to one that does not, which calls ask for the
  link itself, and `Is_Link` for several tags.
* **The test server of `tests/transfer_integration.py`**, for what the real
  ones do not do: a TreeId that comes again, a CLOSE or a TREE_DISCONNECT that
  is refused, a connection that breaks or stays silent in the middle of a
  `Disconnect_Share`, a share or a session that ends while requests are in
  flight, a share that requires encryption in a session without, and a listing
  that fails and whose CLOSE is refused, once with an answer that says that the
  file is closed. The tests also check which requests the client sends, and in
  which order.
* **Samba**, over SMB 3.1.1 (encrypted and signed) and SMB 2.1: what the
  prototype did, a printer share, the default share under the same name as
  another use, and ending a use twice, with a copy, after a new `Connect`, and
  after the finalization of the connection. After a new `Connect` the old files
  are tried while new ones are open. Only the test server ends a share in the
  middle of a listing.
* **Windows Server on the Windows runner**, which tests every pull request that
  changes code: in phase 2 the table about links, in phase 5 the same as with
  Samba, encrypted over SMB 3.1.1 and over SMB 2.1.

## Phases

Each phase is one or more pull requests, each with its proofs passing.

1. This document.
2. Answers that are valid but end the connection today: links, and listings
   with unusual names or over the limits. `Is_Link` comes with it. It needs
   nothing of what follows, and helps programs with a single share as well. The
   tests that demand today's behavior change with it.
3. The engine with its table, and the other proved units. Programs see nothing
   of it: `SMB.Client` still has one share, and still ends the connection if it
   cannot be used.
4. `SMB.Client`, tested with Samba and the test server, with README,
   protocol.md and assurance.md.
5. Windows Server.

The maintainer wants the next release, 0.7.0, after the last phase. It also has
[several requests in flight](pipelining-design.md).

## Later

* Share listing and DFS, which use `IPC$`.
* Copies that the server makes by itself, also from one share to another.
* Closing many files at once when their share is disconnected.
* Several tasks on one connection.
* Some shares of a cluster. If such a share is continuously available and
  "asymmetric", MS-SMB2 wants a connection for it alone
  ([3.2.5.5](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/5b80eb31-7e0a-4f24-b570-15217d28f239)).
  AdaSMB treats it like any other.
