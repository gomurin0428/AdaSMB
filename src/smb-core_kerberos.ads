with SMB.Core_Clock;
with SMB.Core_DER;
with SMB.Kerberos_Crypto;

--  The messages of a Kerberos logon with a password: those for the KDC (RFC
--  4120) and the tokens for the SMB server (RFC 4178, RFC 4121).
--
--  A request is written from the end of a buffer to its start (SMB.Core_DER).
--  An answer is read as parts of the message. Where it lacks something, or
--  has it in a form that cannot be right, that part is not Present, the
--  number -1 and the time 0. What is encrypted is decrypted in its place.
--
--  Whether an answer is acceptable is for SMB.Core_KDC to say.
--
--  Nothing is wiped: a decrypted message holds a session key, and the writers
--  leave the client's subkey in the body's frames.
package SMB.Core_Kerberos is
   pragma SPARK_Mode (On);
   use type SMB.Byte;
   use type SMB.QWord;
   use type SMB.Kerberos_Crypto.Encryption_Type;

   package DER renames SMB.Core_DER;
   package Crypto renames SMB.Kerberos_Crypto;

   --  The error that asks for the encrypted time (RFC 4120 7.5.9)
   Preauthentication_Required : constant := 25;

   --  Names are UTF-8 without a terminator. The longest realm and user fit
   --  into a salt for SMB.SHA1.PBKDF2.
   Maximum_Realm : constant := 255;
   Maximum_User : constant := 768;
   Maximum_Host : constant := 255;

   --  "krbtgt" and "cifs"
   Realm_Service : constant SMB.Bytes (0 .. 5) :=
     (16#6B#, 16#72#, 16#62#, 16#74#, 16#67#, 16#74#);
   File_Service : constant SMB.Bytes (0 .. 3) :=
     (16#63#, 16#69#, 16#66#, 16#73#);

   --  The random part of a request: the confounder, the nonce or sequence
   --  number, the microseconds and the subkey. Two requests in one tick of
   --  the clock must differ (RFC 4120 3.2.3), so the microseconds are random
   --  as well.
   subtype Random_Bytes is SMB.Bytes (0 .. 54);

   function Nonce_Of (Random : Random_Bytes) return Natural is
     (Natural (Random (16) mod 128) * 2**24 + Natural (Random (17)) * 2**16
      + Natural (Random (18)) * 2**8 + Natural (Random (19)));

   subtype Microseconds is Natural range 0 .. 999_999;

   function Microseconds_Of (Random : Random_Bytes) return Microseconds is
     ((Natural (Random (20)) * 2**16 + Natural (Random (21)) * 2**8
       + Natural (Random (22))) mod 1_000_000);

   function Subkey_Of
     (Random : Random_Bytes; Kind : Crypto.Encryption_Type)
      return Crypto.Protocol_Key;

   --  A KerberosTime, "YYYYMMDDHHMMSSZ"
   subtype Time_Text is SMB.Bytes (0 .. 14);

   function To_Text (Time : SMB.QWord) return Time_Text
   with Pre => Time < SMB.Core_Clock.Filetime_Limit;

   function To_Time (Data : SMB.Bytes; Item : DER.Part) return SMB.QWord
   with Pre => DER.Is_Message (Data) and then DER.Inside (Item, Data),
     Post => To_Time'Result < SMB.Core_Clock.Filetime_Limit;

   --  Reading

   --  EncryptedData. Cipher is not Present either if it is not for AES.
   type Encrypted_Data is record
      Kind : Crypto.Encryption_Type := Crypto.AES_256;
      Cipher : DER.Part := DER.Missing;
   end record;

   --  KRB-ERROR. Methods is the list of PA-DATA in e-data. Nt_Status is the
   --  reason that Windows and Samba put there instead (KERB-ERROR-DATA,
   --  MS-KILE 2.2.2), or 0.
   type Error_Message is record
      Code : Integer := -1;
      Nt_Status : SMB.DWord := 0;
      Server_Time : SMB.QWord := 0;
      Client_Realm : DER.Part := DER.Missing;
      Methods : DER.Part := DER.Missing;
   end record;

   function Read_Error
     (Data : SMB.Bytes; Within : DER.Part) return Error_Message
   with Pre => DER.Is_Message (Data) and then DER.Inside (Within, Data),
     Post => DER.Inside (Read_Error'Result.Client_Realm, Data)
       and then DER.Inside (Read_Error'Result.Methods, Data);

   --  AS-REP and TGS-REP. Client_Realm, Client_Name and Ticket are whole
   --  elements, as an AP-REQ takes them over.
   type Reply_Kind is (Realm_Reply, Service_Reply);

   type Reply_Message is record
      Methods : DER.Part := DER.Missing;
      Client_Realm : DER.Part := DER.Missing;
      Client_Name : DER.Part := DER.Missing;
      Ticket : DER.Part := DER.Missing;
      Secret : Encrypted_Data;
   end record;

   function Inside (Reply : Reply_Message; Data : SMB.Bytes) return Boolean is
     (DER.Inside (Reply.Methods, Data)
      and then DER.Inside (Reply.Client_Realm, Data)
      and then DER.Inside (Reply.Client_Name, Data)
      and then DER.Inside (Reply.Ticket, Data)
      and then DER.Inside (Reply.Secret.Cipher, Data))
   with Pre => DER.Is_Message (Data);

   --  Whether Reply has all that an AP-REQ takes over from it.
   function Has_Ticket (Reply : Reply_Message) return Boolean is
     (Reply.Client_Realm.Present
      and then Reply.Client_Name.Present
      and then Reply.Ticket.Present);

   function Read_Reply
     (Data : SMB.Bytes; Kind : Reply_Kind) return Reply_Message
   with Pre => DER.Is_Message (Data),
     Post => Inside (Read_Reply'Result, Data);

   --  The first ETYPE-INFO2 entry for AES in a list of PA-DATA. Without a
   --  salt the key has the default one, realm and user name; without an
   --  iteration count it is made with the default one. Iterations is 0 for a
   --  count that is not four bytes and for 2**32, which is written as four
   --  zeros.
   Default_Iterations : constant := 4_096;

   type Key_Description is record
      Present : Boolean := False;
      Kind : Crypto.Encryption_Type := Crypto.AES_256;
      Salt : DER.Part := DER.Missing;
      Iterations : Natural := 0;
   end record;

   function Read_Key_Description
     (Data : SMB.Bytes; Methods : DER.Part) return Key_Description
   with Pre => DER.Is_Message (Data) and then DER.Inside (Methods, Data),
     Post => DER.Inside (Read_Key_Description'Result.Salt, Data);

   --  Plain is what Secret holds, or not Present if Key does not open it. A
   --  cipher with another checksum becomes zeros.
   procedure Decrypt
     (Data : in out SMB.Bytes;
      Secret : Encrypted_Data;
      Key : Crypto.Protocol_Key;
      Usage : Crypto.Key_Usage;
      Plain : out DER.Part)
   with Pre => DER.Is_Message (Data)
       and then DER.Inside (Secret.Cipher, Data),
     Post => DER.Inside (Plain, Data);

   --  An EncryptionKey, if there is one for AES
   type Optional_Key (Present : Boolean := False) is record
      case Present is
         when True => Key : Crypto.Protocol_Key;
         when False => null;
      end case;
   end record;

   --  EncKDCRepPart. Names is the content of the service's name-string.
   --  Confirms says that the KDC knows how to confirm a request (RFC 6806
   --  11), and Confirmation is the checksum with which it did.
   type Reply_Details is record
      Key : Optional_Key;
      Nonce : Integer := -1;
      Authentication_Time : SMB.QWord := 0;
      Realm : DER.Part := DER.Missing;
      Names : DER.Part := DER.Missing;
      Confirms : Boolean := False;
      Confirmation : DER.Part := DER.Missing;
   end record;

   function Read_Details
     (Data : SMB.Bytes; Plain : DER.Part) return Reply_Details
   with Pre => DER.Is_Message (Data) and then DER.Inside (Plain, Data),
     Post => DER.Inside (Read_Details'Result.Realm, Data)
       and then DER.Inside (Read_Details'Result.Names, Data)
       and then DER.Inside (Read_Details'Result.Confirmation, Data);

   --  Whether the two are the same but for the case of the letters A to Z.
   function Same_Name (Left, Right : SMB.Bytes) return Boolean
   with Pre => Left'Length <= DER.Maximum_Message
     and then Right'Length <= DER.Maximum_Message;

   --  Name I of Names, counted from 0
   function Name
     (Data : SMB.Bytes; Names : DER.Part; I : Natural) return DER.Part
   with Pre => DER.Is_Message (Data) and then DER.Inside (Names, Data),
     Post => DER.Inside (Name'Result, Data);

   --  The realm and the names of the client in a reply. They are not
   --  encrypted.
   function Client_Realm
     (Data : SMB.Bytes; Reply : Reply_Message) return DER.Part
   is
     (DER.Element (Data, Reply.Client_Realm, DER.General_String_Tag))
   with Pre => DER.Is_Message (Data) and then Inside (Reply, Data),
     Post => DER.Inside (Client_Realm'Result, Data);

   function Client_Names
     (Data : SMB.Bytes; Reply : Reply_Message) return DER.Part
   is
     (DER.Field
        (Data, DER.Element (Data, Reply.Client_Name, DER.Sequence_Tag), 1,
         DER.Sequence_Tag))
   with Pre => DER.Is_Message (Data) and then Inside (Reply, Data),
     Post => DER.Inside (Client_Names'Result, Data);

   --  The server's NegTokenResp, with an AP-REP or a KRB-ERROR inside, and
   --  the values of its State
   Accept_Completed : constant := 0;
   Accept_Incomplete : constant := 1;
   Reject : constant := 2;
   Request_MIC : constant := 3;

   type Logon_Answer is record
      State : Integer := -1;
      Error_Code : Integer := -1;
      Secret : Encrypted_Data;
   end record;

   function Read_Logon_Answer (Data : SMB.Bytes) return Logon_Answer
   with Pre => DER.Is_Message (Data),
     Post => DER.Inside (Read_Logon_Answer'Result.Secret.Cipher, Data);

   --  EncAPRepPart. Has_Subkey is True as well for a key that is not for AES.
   type Logon_Details is record
      Time : DER.Part := DER.Missing;
      Microsecond : Integer := -1;
      Has_Subkey : Boolean := False;
      Subkey : Optional_Key;
   end record;

   function Read_Logon_Details
     (Data : SMB.Bytes; Plain : DER.Part) return Logon_Details
   with Pre => DER.Is_Message (Data) and then DER.Inside (Plain, Data),
     Post => DER.Inside (Read_Logon_Details'Result.Time, Data);

   --  Writing

   --  AS-REQ for the realm's ticket, which asks the KDC to confirm it.
   --  With_Time adds the encrypted Time.
   procedure Put_Realm_Request
     (Buffer : in out SMB.Bytes;
      Room : in out DER.Space;
      User, Realm : SMB.Bytes;
      Random : Random_Bytes;
      With_Time : Boolean;
      Key : Crypto.Protocol_Key;
      Time : Time_Text)
   with Pre => DER.Can_Write (Buffer, Room)
       and then User'Length in 1 .. Maximum_User
       and then Realm'Length in 1 .. Maximum_Realm,
     Post => DER.Can_Write (Buffer, Room)
       and then Room.Free <= Room'Old.Free
       and then (if Room.Enough then Room'Old.Enough);

   --  TGS-REQ for cifs/Host. Reply is the AS-REP in Answer, and Realm and Key
   --  are those of its ticket.
   procedure Put_Service_Request
     (Buffer : in out SMB.Bytes;
      Room : in out DER.Space;
      Answer : SMB.Bytes;
      Reply : Reply_Message;
      Realm, Host : SMB.Bytes;
      Key : Crypto.Protocol_Key;
      Random : Random_Bytes;
      Time : Time_Text)
   with Pre => DER.Can_Write (Buffer, Room)
       and then DER.Is_Message (Answer)
       and then Inside (Reply, Answer)
       and then Has_Ticket (Reply)
       and then Realm'Length in 1 .. DER.Maximum_Message
       and then Host'Length in 1 .. Maximum_Host,
     Post => DER.Can_Write (Buffer, Room)
       and then Room.Free <= Room'Old.Free
       and then (if Room.Enough then Room'Old.Enough);

   --  The NegTokenInit with an AP-REQ for the SMB server. Reply is the
   --  TGS-REP in Answer, and Key is that of its ticket.
   procedure Put_Logon_Token
     (Buffer : in out SMB.Bytes;
      Room : in out DER.Space;
      Answer : SMB.Bytes;
      Reply : Reply_Message;
      Key : Crypto.Protocol_Key;
      Random : Random_Bytes;
      Time : Time_Text)
   with Pre => DER.Can_Write (Buffer, Room)
       and then DER.Is_Message (Answer)
       and then Inside (Reply, Answer)
       and then Has_Ticket (Reply),
     Post => DER.Can_Write (Buffer, Room)
       and then Room.Free <= Room'Old.Free
       and then (if Room.Enough then Room'Old.Enough);
end SMB.Core_Kerberos;
