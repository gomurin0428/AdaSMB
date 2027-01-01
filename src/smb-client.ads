with Ada.Calendar;
with Ada.Finalization;
with Ada.Strings.Unbounded;
with SMB.Core_Negotiate;
with SMB.Engine;
with SMB.Transport;
private with Ada.Containers.Vectors;
private with SMB.Heap_Owner;

package SMB.Client is
   type Connection is new Ada.Finalization.Limited_Controlled with private;
   type Handle is limited private;

   --  A use of a share, which the function Connect_Share has begun. A copy
   --  means the same use. An object that has got no value is no share.
   type Share is private;

   type Entropy_Source is access procedure (Output : out SMB.Bytes);
   type Access_Mode is (Read_Only, Write_Only, Read_Write);
   type Create_Disposition is
     (Open_Existing, Create_New, Open_Or_Create, Truncate_Existing,
      Create_Or_Truncate);

   --  The dialects Connect offers. SMB 3.1.1 protects the negotiation with
   --  its preauth integrity hash; offering 2.1 as well lets an active
   --  attacker strip 3.1.1 from the request and force 2.1.
   type Dialect_Policy is (SMB_311_Only, SMB_311_Or_21);

   --  The SMB 3.1.1 signing algorithms Connect offers. AES-GMAC is for a
   --  server that signs with nothing else: its nonce can repeat under one
   --  key, and an attacker on the path can then forge signatures
   --  (CVE-2026-126983). AES_CMAC_Or_GMAC offers AES-CMAC first, but the
   --  server chooses, and one that has both may well choose AES-GMAC.
   type Signing_Policy is (AES_CMAC_Only, AES_CMAC_Or_GMAC);

   --  File times are FILETIMEs, as the server sends them: 100-nanosecond
   --  intervals since 1601-01-01 UTC. To_Time converts one.
   --
   --  Is_Link says that the entry is a symbolic link, a junction or another
   --  reparse point that stands for something else. Samba does not say so:
   --  there a link looks like what it leads to, and Is_Link is False.
   --
   --  A program that copies a whole tree must leave out the entries with
   --  Is_Link, also files. A symbolic link on a Windows server cannot be
   --  opened. Behind a junction there are files of another place, or the way
   --  leads round in circles. For Samba the program should also have a limit
   --  for how deep it goes.
   --
   --  A program that deletes a whole tree must not go through links, either.
   --  So it calls Remove_Directory for each directory first, also for the one
   --  in which it begins. That removes an empty directory, and a link itself.
   --  The program goes into the directory only if the call fails with
   --  16#C000_0101# (STATUS_DIRECTORY_NOT_EMPTY). Afterwards it makes the
   --  call once more. If that fails in the same way, there is something that
   --  the server does not list, and the program has to give up. If the first
   --  call fails with 16#C000_0103# (STATUS_NOT_A_DIRECTORY), there is a link
   --  on a Samba server, and Remove_File removes it. Samba before 4.22 does
   --  not tell, and later versions do not with "wide links = yes". There the
   --  program also deletes files behind links.
   type Directory_Entry is record
      Name : Ada.Strings.Unbounded.Unbounded_String;
      Size : SMB.QWord := 0;
      Attributes : SMB.DWord := 0;
      Creation_Time : SMB.QWord := 0;
      Last_Access_Time : SMB.QWord := 0;
      Last_Write_Time : SMB.QWord := 0;
      Change_Time : SMB.QWord := 0;
      Is_Link : Boolean := False;
   end record;
   type Directory_Entry_Array is array (Natural range <>) of Directory_Entry;

   --  Host is a name or a numeric address, IPv4 or IPv6. If Client is
   --  connected already, this raises SMB.Invalid_State. After an error the
   --  connection may still be there, so call Disconnect before this.
   procedure Connect
     (Client : in out Connection;
      Host : String;
      Port : Positive := 445;
      Timeout_Seconds : Duration := 10.0;
      Entropy : Entropy_Source := null;
      Dialects : Dialect_Policy := SMB_311_Only;
      Require_Encryption : Boolean := False;
      Signing : Signing_Policy := AES_CMAC_Only);

   --  Logs on with NTLMv2.
   --
   --  The logon says for which server it is meant: cifs/Service_Host, by
   --  default the Host given to Connect. A Windows server can check that
   --  (SmbServerNameHardeningLevel), so that nobody can pass on to it a logon
   --  that was meant for another server. It then takes its computer name and
   --  its addresses, but refuses an alias with STATUS_ACCESS_DENIED, and
   --  without a domain it refused its DNS name, too. For such a Host,
   --  Service_Host is the computer name, which must come from somebody whom
   --  the caller trusts.
   procedure Authenticate
     (Client : in out Connection;
      User, Password : String;
      Domain : String := "";
      Service_Host : String := "");

   --  Logs on with Kerberos, with a user name and a password of Realm, an
   --  Active Directory domain. Neither call falls back to the other.
   --
   --  User is the account's name, without a domain, and Realm the domain's
   --  DNS name, both in any letter case. Other names that the KDC knows for
   --  them will do if it confirms the request that it received (RFC 6806
   --  11), as Samba and Windows Server 2025 do: for the account its user
   --  principal name, such as alice@example.com, and for the domain its
   --  NetBIOS name. But another domain can have the same NetBIOS name, not
   --  the same DNS name. What follows the @ need not be a domain's name, so
   --  it never stands in for Realm.
   --
   --  KDC is the name or address of a domain controller. By default it is
   --  Realm, which must then be the domain's DNS name. The call makes up to
   --  three connections to it. The timeout given to Connect applies to each
   --  step of each: connecting, sending and receiving.
   --
   --  The ticket is for the server cifs/Service_Host, by default the Host
   --  given to Connect. When that is an alias or an address that the domain
   --  does not know, Service_Host is the server's real name. Whoever has the
   --  key of that name's account is the right server for the client, so the
   --  name must come from somebody whom the caller trusts.
   --
   --  All names are in UTF-8.
   --
   --  The message of the exception says what to repair, and
   --  Last_Kerberos_Error has the number of the Kerberos error behind it.
   --  Last_Unverified_Authentication_Status has the NTSTATUS with which the
   --  KDC explains that error, as Windows and Samba do for a locked account,
   --  or with which the server refused the logon without a Kerberos error. As
   --  after Authenticate, the connection is then closed, unless the call was
   --  refused before it sent anything: names or a password that cannot be
   --  right (SMB.Authentication_Error), or no connection that waits for a
   --  logon (SMB.Invalid_State).
   --
   --  The session ends with the ticket, after ten hours by default. From
   --  then on operations raise SMB.NT_Status_Error, and Last_NT_Status is
   --  SMB.Status_Network_Session_Expired. The caller must then call
   --  Disconnect, connect again and log on again.
   procedure Authenticate_Kerberos
     (Client : in out Connection;
      User, Password : String;
      Realm : String;
      KDC : String := "";
      KDC_Port : Positive := 88;
      Service_Host : String := "");

   --  Begins a use of a share of the server, and connects the share if it is
   --  not connected yet. Keep the result: each use needs its
   --  Disconnect_Share. A connection can have 64 shares at a time, and 256
   --  open files on all of them together.
   --
   --  Without ending the connection, this raises SMB.NT_Status_Error if the
   --  server refuses the share, SMB.Invalid_State for a 65th share or without
   --  a logon, and SMB.Protocol_Error for a name that cannot be right, or for
   --  a share that AdaSMB cannot use: one of named pipes, such as IPC$, a
   --  printer, or one that must be encrypted when the connection is not.
   --
   --  The server can end a share while it is in use. Then every call for it
   --  or its files raises SMB.NT_Status_Error, and Last_NT_Status is
   --  SMB.Status_Network_Name_Deleted. Until such a call, Connect_Share
   --  begins another use of the ended share. To go on, look at that status,
   --  disconnect the share, which sets another Last_NT_Status, and connect it
   --  again.
   function Connect_Share
     (Client : in out Connection; Name : String) return Share;

   --  Ends the use Item, unless it has ended already. With the last use of a
   --  share, its files that are still open are closed and the share is
   --  disconnected, whatever the server answers. If it reports an error,
   --  this raises the first one at the end. It is no error if a file, the
   --  share or the session is gone already. If the connection ends on the
   --  way, this raises what ended it. Without a connection it does nothing.
   --  It raises SMB.Invalid_State only for a share of another Connection.
   procedure Disconnect_Share (Client : in out Connection; Item : Share);

   --  The same for the default share, which the calls without a share use.
   --  There is one at a time: Connect_Share raises SMB.Invalid_State if the
   --  connection has one already.
   procedure Connect_Share (Client : in out Connection; Share : String);
   procedure Disconnect_Share (Client : in out Connection);

   --  Every call with a path has two forms. One has the share as On. The
   --  other is for the default share. Both raise SMB.Invalid_State if there
   --  is no such share, or if its use has ended. Calls with a file are for
   --  the share on which it was opened.
   function Open_File
     (Client : in out Connection;
      On : Share;
      Path : String;
      Mode : Access_Mode := Read_Only;
      Disposition : Create_Disposition := Open_Existing) return Handle;
   function Open_File
     (Client : in out Connection;
      Path : String;
      Mode : Access_Mode := Read_Only;
      Disposition : Create_Disposition := Open_Existing) return Handle;

   --  Reads up to Length bytes, 1 MiB at most. The result can be shorter than
   --  that before the end of the file, and is empty only there.
   function Read
     (Client : in out Connection;
      File : Handle;
      Offset : SMB.QWord;
      Length : Positive) return SMB.Bytes;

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

   --  If the server refuses, this raises SMB.NT_Status_Error, and File stays
   --  open unless the server says that it is closed already. Calls with a
   --  file that is closed raise SMB.Invalid_State.
   procedure Close (Client : in out Connection; File : in out Handle);

   --  What the server reports of an open file: its FileNetworkOpenInformation
   --  (MS-FSCC). Size is the end of file, and Allocation_Size the
   --  space the file takes on disk.
   type File_Information is record
      Size : SMB.QWord := 0;
      Allocation_Size : SMB.QWord := 0;
      Attributes : SMB.DWord := 0;
      Creation_Time : SMB.QWord := 0;
      Last_Access_Time : SMB.QWord := 0;
      Last_Write_Time : SMB.QWord := 0;
      Change_Time : SMB.QWord := 0;
   end record;

   --  Asks the server for File's information now: the size reflects writes
   --  made through File, though a server may update the last-write time
   --  only later (Windows and Samba both can). Works on a handle of any
   --  Access_Mode.
   function Query_Information
     (Client : in out Connection; File : Handle) return File_Information;

   --  Sets File's size (FileEndOfFileInformation), truncating the file or
   --  extending it; Windows and Samba fill an extension with zeros. File
   --  must have been opened Write_Only or Read_Write (SMB.Invalid_State
   --  otherwise, before any network I/O), and Size cannot pass 2**63 - 1
   --  (SMB.Protocol_Error).
   procedure Set_Size
     (Client : in out Connection; File : Handle; Size : SMB.QWord);

   --  The Ada.Calendar.Time of a FILETIME. Raises Ada.Calendar.Time_Error
   --  outside Ada.Calendar's range, 1901 to 2399; that includes 0, which a
   --  server sends for a time it does not keep.
   function To_Time (Value : SMB.QWord) return Ada.Calendar.Time;

   --  Raises SMB.Protocol_Error, without ending the connection, if the
   --  directory has a name that is not UTF-16 or has "/" or "\" in it, or
   --  more than 100_000 entries, "." and ".." included.
   function List_Directory
     (Client : in out Connection;
      On : Share;
      Path : String := "") return Directory_Entry_Array;
   function List_Directory
     (Client : in out Connection;
      Path : String := "") return Directory_Entry_Array;

   procedure Make_Directory
     (Client : in out Connection; On : Share; Path : String);
   procedure Make_Directory (Client : in out Connection; Path : String);

   --  If Path is a link, these three work on the link itself. (Samba 4.20 and
   --  4.21 remove or rename what is behind it all the same, and so do later
   --  versions with "wide links = yes".) Rename is for files and for links to
   --  files.
   procedure Remove_File
     (Client : in out Connection; On : Share; Path : String);
   procedure Remove_File (Client : in out Connection; Path : String);
   procedure Remove_Directory
     (Client : in out Connection; On : Share; Path : String);
   procedure Remove_Directory (Client : in out Connection; Path : String);
   procedure Rename
     (Client : in out Connection; On : Share; Old_Path, New_Path : String);
   procedure Rename (Client : in out Connection; Old_Path, New_Path : String);

   --  Closes the files that are still open, disconnects every share, however
   --  many uses it has, and logs off. The connection has ended then, also if
   --  this raises an error. That is the server's first one, as for
   --  Disconnect_Share, or what ended the connection before the logoff.
   --  Without a connection this does nothing.
   --
   --  If a task is aborted in another call, the connection may refuse every
   --  call but this one, which may then raise SMB.Protocol_Error when it has
   --  ended the connection.
   procedure Disconnect (Client : in out Connection);

   function Last_NT_Status (Client : Connection) return SMB.DWord;
   --  Diagnostic only: unauthenticated peer claim, never a trusted NTSTATUS.
   --  Zero means absent. Cleared by Connect or Disconnect.
   function Last_Unverified_Authentication_Status
     (Client : Connection) return SMB.DWord;
   --  The Kerberos error (RFC 4120 7.5.9) with which the KDC or the server
   --  ended Authenticate_Kerberos, such as 24 for a wrong password. Nobody
   --  has authenticated it, nor what the exception's message says about it.
   --  Zero means absent. Cleared by Connect or Disconnect.
   function Last_Kerberos_Error (Client : Connection) return Natural;
   function Is_Connected (Client : Connection) return Boolean;
   --  The dialect Connect negotiated, 16#0311# or 16#0210#; 0 before it.
   function Negotiated_Dialect (Client : Connection) return SMB.Word;
   --  Whether requests and responses are encrypted. A 3.1.1 connection
   --  whose negotiation chose a cipher encrypts everything after the logon;
   --  Connect with Require_Encryption fails when there is no cipher.
   function Is_Encrypted (Client : Connection) return Boolean;
   --  The cipher Connect negotiated when a 3.1.1 server supports one of
   --  those offered (AES_128_GCM, AES_128_CCM, AES_256_GCM, AES_256_CCM;
   --  the server chooses), No_Cipher otherwise and before Connect.
   function Negotiated_Cipher
     (Client : Connection) return SMB.Core_Negotiate.Cipher_Id;
   --  The algorithm that signs messages on the connection: under 3.1.1
   --  AES_CMAC, or AES_GMAC when Connect allowed it and the server chose
   --  it, and HMAC_SHA256 under 2.1 and before Connect.
   function Negotiated_Signing
     (Client : Connection) return SMB.Core_Negotiate.Signing_Id;
   overriding procedure Finalize (Client : in out Connection);

private
   --  The engine's state is on the heap. Its type has an invariant, and if
   --  Connection had a component with one, GNAT would copy the result of a
   --  function such as Read or List_Directory to the stack of its caller.
   type Engine_Access is access SMB.Engine.Engine_State;
   procedure Erase (State : in out SMB.Engine.Engine_State);
   package Engine_Owners is new SMB.Heap_Owner
     (SMB.Engine.Engine_State, Engine_Access, Erase);
   type Engine_Owner is new Engine_Owners.Owner with null record;
   overriding procedure Initialize (Self : in out Engine_Owner);

   --  Owner is the number of the Connection, and Number that of the use. A
   --  Connection gives no number twice, whatever it is connected to.
   type Share is record
      Owner : SMB.QWord := 0;
      Number : SMB.QWord := 0;
   end record;

   --  An abort takes effect after the finalization of an object, for example,
   --  and the table of shares has to be right then. With these checks, GNAT
   --  finalizes one each time it looks for an element in a vector. In
   --  Disconnect_Share that would be when the default share is forgotten, but
   --  its use has not ended.
   pragma Suppress (Tampering_Check);

   use type SMB.QWord;
   package Number_Vectors is new Ada.Containers.Vectors (Positive, SMB.QWord);

   --  A share that is in use, or a free place for one
   type Used_Share is record
      Name : Ada.Strings.Unbounded.Unbounded_String;
      Token : SMB.Engine.Share_Token;
      --  The numbers of its uses. Without any, the place is free.
      Uses : Number_Vectors.Vector;
      --  The server has answered that it has ended the share. If it has
      --  given its TreeId to another one, only the engine knows that.
      Has_Ended : Boolean := False;
   end record;
   type Share_Table is array (1 .. SMB.Engine.Maximum_Shares) of Used_Share;

   type Connection is new Ada.Finalization.Limited_Controlled with record
      Channel : SMB.Transport.Connection;
      Host : Ada.Strings.Unbounded.Unbounded_String;
      Timeout : Duration := 0.0;
      Entropy : Entropy_Source := null;
      Last_Status : SMB.DWord := SMB.Success;
      Unverified_Authentication_Status : SMB.DWord := 0;
      Kerberos_Error : Natural := 0;
      --  The first number that the engine has given to the connection. It
      --  gives a new one with each Connect, and none to two objects.
      Number : SMB.QWord := 0;
      Shares : Share_Table;
      Last_Use : SMB.QWord := 0;
      Default_Share : Share;
      --  The last component: if the heap has no room for the state, GNAT may
      --  still finalize the object, and then needs all that is before it.
      Core : Engine_Owner;
   end record;

   --  Share_Token is the share on which the file was opened.
   type Handle is limited record
      Engine_Token : SMB.Engine.Handle_Token;
      Share_Token : SMB.Engine.Share_Token;
   end record;
end SMB.Client;
