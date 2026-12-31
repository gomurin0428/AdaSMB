with Ada.Text_IO;
with Ada.Unchecked_Deallocation;
with Engine_Fixtures;
with Kerberos_Recorded;
with SMB.Core_DER;
with SMB.Core_KDC;
with SMB.Core_Kerberos;
with SMB.Core_Logon;
with SMB.Core_Negotiate;
with SMB.Core_Preauth;
with SMB.Core_Protocol;
with SMB.Core_Wire;
with SMB.Engine;
with SMB.KDF;
with SMB.Wire;
with Test_Bytes;

package body Kerberos_Logon_Tests is
   use type SMB.Byte;
   use type SMB.Bytes;
   use type SMB.Word;
   use type SMB.DWord;
   use type SMB.QWord;
   use type SMB.Core_Status;
   use type SMB.Core_KDC.Failure;
   use type SMB.Core_KDC.Stage;
   use type SMB.Core_Negotiate.Cipher_Id;
   use type SMB.Engine.Phase;

   package DER renames SMB.Core_DER;
   package KDC renames SMB.Core_KDC;

   function Hex (Value : String) return SMB.Bytes renames Test_Bytes.Hex;

   type Exchange_Access is access KDC.Exchange;
   procedure Free is new Ada.Unchecked_Deallocation
     (KDC.Exchange, Exchange_Access);

   --  The client's clock stands still at the start of 1970. The recorded
   --  answers are from 2026.
   Clock : constant SMB.QWord := 116_444_736_000_000_000;

   Session_Id : constant SMB.QWord := 16#A1B2_C3D4_E5F6#;
   Connection_Preauth : constant SMB.Core_Preauth.Hash_Value :=
     (others => 16#3E#);
   Session_Key : constant SMB.Bytes := Hex (Kerberos_Recorded.Logon_Subkey);
   Logon_Failure : constant SMB.DWord := 16#C000_006D#;

   Checks : Natural := 0;

   procedure Check (Condition : Boolean; Name : String) is
   begin
      Checks := Checks + 1;
      if not Condition then
         raise Program_Error with Name;
      end if;
   end Check;

   --  What the recorded client drew
   function Random (Stage : KDC.Stage) return SMB.Core_Kerberos.Random_Bytes
   is
     (0 .. 15 => 9,
      16 => (if Stage = KDC.Service_Request then 16#55# else 16#11#),
      17 => (if Stage = KDC.Service_Request then 16#66# else 16#22#),
      18 => (if Stage = KDC.Service_Request then 16#77# else 16#33#),
      19 => (if Stage = KDC.Service_Request then 16#88# else 16#44#),
      20 => 16#0C#, 21 => 16#05#, 22 => 16#FC#,
      23 .. 54 => 16#A5#);

   --  The recorded answer with the server's ticket, which nobody but the
   --  server can read, made longer
   function Service_Answer (More : Natural) return SMB.Bytes is
      Recorded : constant SMB.Bytes := Hex (Kerberos_Recorded.Service_Answer);
      Fields : constant DER.Part :=
        DER.Element
          (Recorded,
           DER.Element (Recorded, DER.Whole (Recorded), DER.Application (13)),
           DER.Sequence_Tag);
      Ticket : constant DER.Part :=
        DER.Element (Recorded, Fields, DER.Context (5));
      Buffer : SMB.Bytes (0 .. Recorded'Last + More + 8) := (others => 0);
      Room : DER.Space := (Free => Buffer'Length, Enough => True);
      Behind_Ticket : Natural;
   begin
      DER.Put
        (Buffer, Room,
         Recorded (Ticket.First + Ticket.Length .. Recorded'Last));
      Behind_Ticket := Room.Free;
      DER.Put (Buffer, Room, (1 .. More => 0));
      DER.Put
        (Buffer, Room,
         Recorded (Ticket.First .. Ticket.First + Ticket.Length - 1));
      DER.Wrap (Buffer, Room, DER.Context (5), Behind_Ticket);
      --  What is in front of the ticket's header, which has four bytes
      DER.Put (Buffer, Room, Recorded (Fields.First .. Ticket.First - 5));
      DER.Wrap (Buffer, Room, DER.Sequence_Tag, Buffer'Length);
      DER.Wrap (Buffer, Room, DER.Application (13), Buffer'Length);
      Check (Room.Enough, "an answer with a longer ticket");
      return Buffer (Room.Free .. Buffer'Last);
   end Service_Answer;

   --  The recorded exchange until the client has the server's ticket, or one
   --  that is longer
   procedure Get_Ticket (Item : in out KDC.Exchange; More : Natural := 0) is
      Buffer : SMB.Bytes (0 .. 3_999) := (others => 0);
      First : Natural;
   begin
      KDC.Start
        (Item, Kerberos_Recorded.User, Kerberos_Recorded.Password,
         Kerberos_Recorded.Realm, Kerberos_Recorded.Host);
      for Stage in KDC.First_Request .. KDC.Service_Request loop
         KDC.Put_Request (Item, Random (Stage), Clock, Buffer, First);
         KDC.Take_Answer
           (Item,
            (case Stage is
                when KDC.First_Request =>
                  Hex (Kerberos_Recorded.Preauthentication_Error),
                when KDC.Timed_Request =>
                  Hex (Kerberos_Recorded.Realm_Answer),
                when others => Service_Answer (More)),
            Clock);
      end loop;
      Check
        (KDC.Stage_Of (Item) = KDC.Logon
         and then KDC.Failure_Of (Item) = KDC.None, "the server's ticket");
   end Get_Ticket;

   --  An engine that has negotiated this
   procedure Negotiate
     (State : in out SMB.Engine.Engine_State;
      Dialect : SMB.Word;
      Cipher : SMB.Core_Negotiate.Cipher_Id :=
        SMB.Core_Negotiate.No_Cipher;
      Signing : SMB.Core_Negotiate.SMB3_Signing_Id :=
        SMB.Core_Negotiate.AES_CMAC) is
   begin
      Engine_Fixtures.Negotiate
        (State, Dialect, Cipher, Signing, Connection_Preauth);
   end Negotiate;

   --  Whether nothing of the session is left
   function Is_Gone (State : SMB.Engine.Engine_State) return Boolean is
     (SMB.Engine.Current_Phase (State) = SMB.Engine.Disconnected
      and then not SMB.Engine.Has_Pending_Request (State)
      and then not SMB.Engine.Has_Signing_Key (State)
      and then not SMB.Engine.Has_SMB3_Signing_Key (State)
      and then not SMB.Engine.Has_Cipher_Keys (State)
      and then not SMB.Engine.Is_Encrypting (State)
      and then SMB.Engine.Signing_Key_Is_Zero (State)
      and then SMB.Engine.Current_Session_Id (State) = 0);

   --  The server's side

   --  A response with Token, or an error with that data
   function Response
     (Message_Id : SMB.QWord;
      Token : SMB.Bytes;
      Nt_Status : SMB.DWord := SMB.Success;
      Signed : Boolean := True) return SMB.Bytes
   is
      Packet : SMB.Bytes (0 .. 71 + Token'Length);
   begin
      SMB.Wire.Initialize_Header
        (Packet, 1, Message_Id, 0, Session_Id, Credit => 31);
      SMB.Wire.Put_U32 (Packet, 8, Nt_Status);
      SMB.Wire.Put_U32 (Packet, 16, (if Signed then 9 else 1));
      Packet (64) := 9;
      if Nt_Status in SMB.Success | SMB.Status_More_Processing_Required then
         Packet (68) := 72;
         SMB.Wire.Put_U16 (Packet, 70, Token'Length);
      end if;
      Packet (72 .. Packet'Last) := Token;
      return Packet;
   end Response;

   --  Signed as a session with this key would sign it under this dialect
   function Signed
     (Packet : SMB.Bytes;
      Dialect : SMB.Word;
      Key : SMB.Bytes;
      Preauth : SMB.Core_Preauth.Hash_Value;
      Signing : SMB.Core_Negotiate.SMB3_Signing_Id :=
        SMB.Core_Negotiate.AES_CMAC) return SMB.Bytes
   is
      Result : SMB.Bytes := Packet;
      Short : constant SMB.Bytes (0 .. 15) := Key (Key'First .. Key'First + 15);
      Status : SMB.Core_Status := SMB.Ok;
   begin
      if Dialect = SMB.SMB2_Dialect_0311 then
         SMB.Core_Wire.Sign_SMB3
           (Result, SMB.KDF.Derive (Short, SMB.KDF.Signing, Preauth),
            Signing, Status);
      else
         SMB.Wire.Sign (Result, Short);
      end if;
      Check (Status = SMB.Ok, "signature of the server");
      return Result;
   end Signed;

   --  The engine alone

   procedure Test_Engine is
      State : SMB.Engine.Engine_State;
      Status : SMB.Core_Status;
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      Preauth : constant SMB.Core_Preauth.Hash_Value := (others => 16#77#);
      Token : constant SMB.Bytes := (1, 2, 3);

      procedure Begin_Logon
        (Dialect : SMB.Word;
         Cipher : SMB.Core_Negotiate.Cipher_Id :=
           SMB.Core_Negotiate.No_Cipher;
         Signing : SMB.Core_Negotiate.SMB3_Signing_Id :=
           SMB.Core_Negotiate.AES_CMAC) is
      begin
         Negotiate (State, Dialect, Cipher, Signing);
         SMB.Engine.Begin_Request
           (State, 1, False, False, Message_Id, Expected, Status);
         Check (Status = SMB.Ok, "SESSION_SETUP begun");
      end Begin_Logon;

      procedure Test_Keys
        (Dialect : SMB.Word;
         Cipher : SMB.Core_Negotiate.Cipher_Id;
         Signing : SMB.Core_Negotiate.SMB3_Signing_Id;
         Key : SMB.Bytes)
      is
         Name : constant String :=
           Dialect'Image & " " & Cipher'Image & " " & Signing'Image
           & Key'Length'Image & ": ";
         Short : constant SMB.Bytes (0 .. 15) := Key (0 .. 15);
         Is_311 : constant Boolean := Dialect = SMB.SMB2_Dialect_0311;
         Encrypted : constant Boolean :=
           Is_311 and then Cipher /= SMB.Core_Negotiate.No_Cipher;
         Credits : Natural;

         function Cipher_Key (Purpose : SMB.KDF.Key_Purpose) return SMB.Bytes
         is
           (if Cipher in SMB.Core_Negotiate.AES_256_CCM
                       | SMB.Core_Negotiate.AES_256_GCM
            then SMB.KDF.Derive_256 (Key, Purpose, Preauth)
            else SMB.KDF.Derive (Short, Purpose, Preauth) & (1 .. 16 => 0));
      begin
         Begin_Logon (Dialect, Cipher, Signing);
         Credits := SMB.Engine.Current_Credits (State);
         SMB.Engine.Accept_Logon
           (State,
            Signed
              (Response (Message_Id, Token), Dialect, Key, Preauth, Signing),
            Key, Preauth, Status);
         Check
           (Status = SMB.Ok
            and then SMB.Engine.Current_Phase (State) =
              SMB.Engine.Authenticated
            and then SMB.Engine.Current_Session_Id (State) = Session_Id
            and then not SMB.Engine.Has_Pending_Request (State)
            and then not SMB.Engine.Has_Validated_Response (State)
            and then SMB.Engine.Current_Credits (State) = Credits + 31,
            Name & "authenticated");
         Check
           (SMB.Engine.Has_Signing_Key (State)
            and then SMB.Engine.Current_Signing_Key (State) = Short
            and then SMB.Engine.Has_SMB3_Signing_Key (State) = Is_311
            and then
              (if Is_311 then
                 SMB.Engine.Current_SMB3_Signing_Key (State) =
                   SMB.KDF.Derive (Short, SMB.KDF.Signing, Preauth)),
            Name & "signing keys");
         Check
           (SMB.Engine.Has_Cipher_Keys (State) = Encrypted
            and then SMB.Engine.Is_Encrypting (State) = Encrypted
            and then
              (if Encrypted then
                 SMB.Engine.Current_Encryption_Key (State) =
                   Cipher_Key (SMB.KDF.Encryption)
                 and then SMB.Engine.Current_Decryption_Key (State) =
                   Cipher_Key (SMB.KDF.Decryption)
                 and then SMB.Engine.Next_Nonce (State) = 1),
            Name & "cipher keys");
         --  The session works: the next request is a signed TREE_CONNECT.
         SMB.Engine.Begin_Request
           (State, 3, True, True, Message_Id, Expected, Status);
         Check
           (Status = SMB.Ok and then Expected.Session_Id = Session_Id
            and then Message_Id = 2, Name & "next request");
      end Test_Keys;

      --  A response that is refused with this status, whatever it is
      procedure Check_Refused
        (Packet : SMB.Bytes;
         Failure : SMB.Core_Status;
         Name : String;
         Key : SMB.Bytes := Session_Key) is
      begin
         SMB.Engine.Accept_Logon (State, Packet, Key, Preauth, Status);
         Check
           (Status = Failure and then Is_Gone (State),
            Name & ": " & Status'Image);
      end Check_Refused;

      function Good
        (Dialect : SMB.Word := SMB.SMB2_Dialect_0311;
         Nt_Status : SMB.DWord := SMB.Success) return SMB.Bytes
      is
        (Signed
           (Response (Message_Id, Token, Nt_Status), Dialect, Session_Key,
            Preauth));

      --  Changes a byte and signs again.
      function Changed
        (Offset : Natural;
         Value : SMB.Byte;
         Dialect : SMB.Word := SMB.SMB2_Dialect_0311) return SMB.Bytes
      is
         Packet : SMB.Bytes := Response (Message_Id, Token);
      begin
         Packet (Offset) := Value;
         return Signed (Packet, Dialect, Session_Key, Preauth);
      end Changed;

      Dialects : constant array (1 .. 2) of SMB.Word :=
        (SMB.SMB2_Dialect_0210, SMB.SMB2_Dialect_0311);
   begin
      for Dialect of Dialects loop
         for Cipher in SMB.Core_Negotiate.Cipher_Id loop
            for Signing in SMB.Core_Negotiate.SMB3_Signing_Id loop
               Test_Keys (Dialect, Cipher, Signing, Session_Key);
               Test_Keys (Dialect, Cipher, Signing, Session_Key (0 .. 15));
            end loop;
         end loop;
      end loop;

      --  Signatures
      for Dialect of Dialects loop
         Begin_Logon (Dialect);
         declare
            Packet : SMB.Bytes := Good (Dialect);
         begin
            Packet (55) := Packet (55) xor 1;
            Check_Refused (Packet, SMB.Signature_Error, "damaged signature");
         end;
         Begin_Logon (Dialect);
         declare
            Packet : SMB.Bytes := Good (Dialect);
         begin
            Packet (Packet'Last) := Packet (Packet'Last) xor 1;
            Check_Refused (Packet, SMB.Signature_Error, "damaged token");
         end;
         Begin_Logon (Dialect);
         Check_Refused
           (Good (Dialect), SMB.Signature_Error, "another key",
            Key => (1 .. 32 => 5));
         Begin_Logon (Dialect);
         Check_Refused
           (Response (Message_Id, Token), SMB.Signature_Error,
            "no signature");
         Begin_Logon (Dialect);
         Check_Refused
           (Response (Message_Id, Token, Signed => False),
            SMB.Signature_Error, "not marked as signed");
         Begin_Logon (Dialect);
         Check_Refused
           (Response (Message_Id, Token, Logon_Failure), SMB.Signature_Error,
            "refusal without a signature");
         Begin_Logon (Dialect);
         Check_Refused
           (Good (if Dialect = SMB.SMB2_Dialect_0311
                  then SMB.SMB2_Dialect_0210 else SMB.SMB2_Dialect_0311),
            SMB.Signature_Error, "the other dialect's signature");
      end loop;
      Begin_Logon (SMB.SMB2_Dialect_0311,
                   Signing => SMB.Core_Negotiate.AES_GMAC);
      Check_Refused (Good, SMB.Signature_Error, "CMAC for GMAC");

      --  What a signed response says
      Begin_Logon (SMB.SMB2_Dialect_0311);
      Check_Refused
        (Good (Nt_Status => SMB.Status_More_Processing_Required),
         SMB.Invalid_Protocol, "not finished");
      Begin_Logon (SMB.SMB2_Dialect_0311);
      Check_Refused
        (Good (Nt_Status => Logon_Failure), SMB.Invalid_Protocol, "refusal");
      Begin_Logon (SMB.SMB2_Dialect_0311);
      Check_Refused (Changed (66, 1), SMB.Invalid_Protocol, "guest");
      Begin_Logon (SMB.SMB2_Dialect_0311);
      Check_Refused (Changed (66, 2), SMB.Invalid_Protocol, "null session");
      Begin_Logon (SMB.SMB2_Dialect_0311);
      Check_Refused
        (Changed (66, 4), SMB.Unsupported_Feature, "encryption, no cipher");
      Begin_Logon (SMB.SMB2_Dialect_0210);
      Check_Refused
        (Changed (66, 4, SMB.SMB2_Dialect_0210), SMB.Unsupported_Feature,
         "encryption in 2.1");
      Begin_Logon (SMB.SMB2_Dialect_0311, SMB.Core_Negotiate.AES_128_GCM);
      SMB.Engine.Accept_Logon
        (State, Changed (66, 4), Session_Key, Preauth, Status);
      Check
        (Status = SMB.Ok and then SMB.Engine.Is_Encrypting (State),
         "encryption with a cipher");
      Begin_Logon (SMB.SMB2_Dialect_0311);
      Check_Refused (Changed (64, 8), SMB.Invalid_Protocol, "structure size");
      Begin_Logon (SMB.SMB2_Dialect_0311);
      Check_Refused (Changed (68, 73), SMB.Invalid_Offset, "token outside");
      Begin_Logon (SMB.SMB2_Dialect_0311);
      Check_Refused (Changed (12, 3), SMB.Correlation_Error, "command");
      Begin_Logon (SMB.SMB2_Dialect_0311);
      Check_Refused (Changed (24, 9), SMB.Correlation_Error, "message id");
      Begin_Logon (SMB.SMB2_Dialect_0311);
      Check_Refused ((1 .. 63 => 0), SMB.Invalid_Length, "too short");
      Begin_Logon (SMB.SMB2_Dialect_0311);
      declare
         Packet : SMB.Bytes := Response (Message_Id, Token);
      begin
         SMB.Wire.Put_U64 (Packet, 40, 0);
         Check_Refused
           (Signed (Packet, SMB.SMB2_Dialect_0311, Session_Key, Preauth),
            SMB.Invalid_Protocol, "no session id");
      end;

      --  Not the time for it
      Negotiate (State, SMB.SMB2_Dialect_0311);
      Message_Id := 1;
      Check_Refused (Good, SMB.Invalid_State_Status, "no request");
      Begin_Logon (SMB.SMB2_Dialect_0311);
      SMB.Engine.Accept_Logon (State, Good, Session_Key, Preauth, Status);
      Check (Status = SMB.Ok, "a session before the next request");
      SMB.Engine.Begin_Request
        (State, 3, True, True, Message_Id, Expected, Status);
      Check_Refused (Good, SMB.Invalid_State_Status, "another request");
      SMB.Engine.Invalidate (State, Status);
      Check_Refused (Good, SMB.Invalid_State_Status, "no connection");
      --  With a key there is an NTLM logon under way.
      Begin_Logon (SMB.SMB2_Dialect_0311);
      declare
         Nt_Status : SMB.DWord;
      begin
         SMB.Engine.Accept_Response
           (State,
            Response
              (Message_Id, Token, SMB.Status_More_Processing_Required,
               Signed => False),
            Nt_Status, Status);
         SMB.Engine.Install_Session_Key
           (State, Session_Id, Session_Key (0 .. 15), Status);
         Check (Status = SMB.Ok, "NTLM's session key");
         SMB.Engine.Begin_Request
           (State, 1, False, True, Message_Id, Expected, Status);
         Check (Status = SMB.Ok, "NTLM's second request");
         Check_Refused (Good, SMB.Invalid_State_Status, "NTLM's logon");
      end;

      --  Before the signature can be verified
      declare
         Info : SMB.Core_Protocol.Response_Info;
         Nt_Status : SMB.DWord;

         procedure Check_Read
           (Packet : SMB.Bytes;
            Wanted : SMB.Core_Status;
            Wanted_Nt_Status : SMB.DWord;
            Name : String)
         is
            Before : constant SMB.Engine.Phase :=
              SMB.Engine.Current_Phase (State);
         begin
            SMB.Engine.Read_Logon_Response
              (State, Packet, Nt_Status, Info, Status);
            Check
              (Status = Wanted
               and then (if Wanted = SMB.Ok then Nt_Status = Wanted_Nt_Status)
               and then SMB.Engine.Current_Phase (State) = Before,
               "read, " & Name & ": " & Status'Image);
         end Check_Read;
      begin
         Begin_Logon (SMB.SMB2_Dialect_0311);
         Check_Read (Good, SMB.Ok, SMB.Success, "signed");
         Check
           (Info.Data_Offset = 72 and then Info.Data_Length = 3,
            "read, token");
         Check_Read
           (Response
              (Message_Id, Token, SMB.Status_More_Processing_Required,
               Signed => False),
            SMB.Ok, SMB.Status_More_Processing_Required, "not signed");
         Check
           (Info.Data_Offset = 72 and then Info.Data_Length = 3,
            "read, token without a signature");
         Check_Read
           (Response (Message_Id, (1 => 0), Logon_Failure, Signed => False),
            SMB.Ok, Logon_Failure, "refusal");
         Check_Read
           (Good (Nt_Status => SMB.Status_Pending), SMB.Invalid_Protocol, 0,
            "interim");
         Check_Read ((1 .. 63 => 0), SMB.Invalid_Length, 0, "too short");
         Check_Read ((1 .. 0 => 0), SMB.Invalid_Length, 0, "empty");
         Check_Read
           (Response (Message_Id, Token) (0 .. 63), SMB.Invalid_Length, 0,
            "only a header");
         Check_Read
           (Response (Message_Id + 1, Token) (0 .. 63),
            SMB.Correlation_Error, 0, "only a header, with another message id");
         Check_Read
           (Changed (36, 5), SMB.Ok, SMB.Success, "any tree id");
         Check_Read
           (Response (Message_Id + 1, Token), SMB.Correlation_Error, 0,
            "message id");
         Check_Read
           (Changed (66, 1), SMB.Invalid_Protocol, 0, "guest");
         Negotiate (State, SMB.SMB2_Dialect_0311);
         Message_Id := 1;
         Check_Read
           (Good, SMB.Invalid_State_Status, 0, "no request");
         Begin_Logon (SMB.SMB2_Dialect_0311);
         SMB.Engine.Accept_Logon (State, Good, Session_Key, Preauth, Status);
         SMB.Engine.Begin_Request
           (State, 3, True, True, Message_Id, Expected, Status);
         Check_Read
           (Good, SMB.Invalid_State_Status, 0, "another request");
         Begin_Logon (SMB.SMB2_Dialect_0311);
         SMB.Engine.Invalidate (State, Status);
         Check_Read
           (Good, SMB.Invalid_State_Status, 0, "the connection is gone");
      end;
   end Test_Engine;

   --  The whole

   procedure Test_Logon (Item : in out KDC.Exchange) is
      State : SMB.Engine.Engine_State;
      Status : SMB.Core_Status;
      Nt_Status : SMB.DWord;
      Packet : SMB.Core_Logon.Request_Packet;
      Used : Natural;
      Preauth : SMB.Core_Preauth.Hash_Value;
      Token : constant SMB.Bytes := Hex (Kerberos_Recorded.Logon_Answer);

      procedure Send (Dialect : SMB.Word) is
      begin
         Get_Ticket (Item);
         Negotiate (State, Dialect, SMB.Core_Negotiate.AES_256_GCM);
         Packet := (others => 16#5A#);
         SMB.Core_Logon.Put_Request
           (Item, State, Random (KDC.Logon), Clock, Packet, Used, Preauth,
            Status);
         Check
           (Status = SMB.Ok and then KDC.Is_Waiting (Item)
            and then SMB.Engine.Has_Pending_Request (State)
            and then SMB.Engine.Current_Phase (State) = SMB.Engine.Negotiated,
            "request");
      end Send;

      procedure Take (Response : SMB.Bytes) is
      begin
         SMB.Core_Logon.Take_Response
           (Item, State, Response, Preauth, Nt_Status, Status);
      end Take;

      procedure Check_Failed
        (Response : SMB.Bytes;
         Failure : KDC.Failure;
         Wanted : SMB.Core_Status;
         Wanted_Nt_Status : SMB.DWord;
         Name : String) is
      begin
         Send (SMB.SMB2_Dialect_0311);
         Take (Response);
         Check
           (KDC.Failure_Of (Item) = Failure
            and then Status = Wanted
            and then Nt_Status = Wanted_Nt_Status
            and then Is_Gone (State),
            Name & ": " & KDC.Failure_Of (Item)'Image & " " & Status'Image
            & Nt_Status'Image);
      end Check_Failed;

      Dialects : constant array (1 .. 2) of SMB.Word :=
        (SMB.SMB2_Dialect_0210, SMB.SMB2_Dialect_0311);
   begin
      for Dialect of Dialects loop
         Send (Dialect);
         Check
           (Used = 88 + 1_497
            and then SMB.Wire.U16 (Packet, 12) = 1
            and then SMB.Wire.U32 (Packet, 16) = 0
            and then SMB.Wire.U64 (Packet, 24) = 1
            and then SMB.Wire.U64 (Packet, 40) = 0
            and then Packet (64) = 25 and then Packet (67) = 3
            and then SMB.Wire.U16 (Packet, 76) = 88
            and then SMB.Wire.U16 (Packet, 78) = 1_497
            and then Packet (88) = 16#60#
            and then (for all B of Packet (Used .. Packet'Last) => B = 0),
            "the request's fields");
         declare
            Hash : SMB.Core_Preauth.Hash_Value := Connection_Preauth;
         begin
            SMB.Core_Preauth.Update (Hash, Packet (0 .. Used - 1));
            Check
              (Preauth =
                 (if Dialect = SMB.SMB2_Dialect_0311 then Hash
                  else Connection_Preauth),
               "the session's preauth integrity hash");
         end;
         Take
           (Signed (Response (1, Token), Dialect, Session_Key, Preauth));
         Check
           (Status = SMB.Ok and then Nt_Status = SMB.Success
            and then KDC.Stage_Of (Item) = KDC.Finished
            and then SMB.Engine.Current_Phase (State) =
              SMB.Engine.Authenticated
            and then SMB.Engine.Current_Session_Id (State) = Session_Id
            and then SMB.Engine.Current_Signing_Key (State) =
              Session_Key (0 .. 15)
            and then SMB.Engine.Is_Encrypting (State) =
              (Dialect = SMB.SMB2_Dialect_0311), "logon");
      end loop;
      Check
        (SMB.Engine.Current_Encryption_Key (State) =
           SMB.KDF.Derive_256 (Session_Key, SMB.KDF.Encryption, Preauth),
         "AES-256 key from the whole session key");

      --  A right token does not make up for a wrong signature.
      Check_Failed
        (Response (1, Token), KDC.None, SMB.Signature_Error, 0,
         "no signature");
      Check_Failed
        (Response (1, Token, Signed => False), KDC.None,
         SMB.Signature_Error, 0, "not marked as signed");
      Check_Failed
        (Signed
           (Response (1, Token), SMB.SMB2_Dialect_0210, Session_Key,
            Preauth), KDC.None, SMB.Signature_Error, 0, "the 2.1 signature");
      --  Nor the other way round.
      Check_Failed
        (Response (1, (1 .. 0 => 0)), KDC.Malformed, SMB.Invalid_Protocol, 0,
         "no token");
      Check_Failed
        (Response (1, Hex (Kerberos_Recorded.Logon_Error)), KDC.Refused,
         SMB.Invalid_Protocol, 0, "success with an error's token");
      --  The server says why, or only that.
      Check_Failed
        (Response
           (1, Hex (Kerberos_Recorded.Logon_Error),
            SMB.Status_More_Processing_Required, Signed => False),
         KDC.Refused, SMB.Ok, SMB.Status_More_Processing_Required,
         "error 37");
      Check (KDC.Error_Code (Item) = 37, "the number of error 37");
      Check_Failed
        (Response (1, (1 => 0), Logon_Failure, Signed => False), KDC.None,
         SMB.Ok, Logon_Failure, "refusal without a reason");
      Check (KDC.Is_Waiting (Item), "a refusal has no token");
      --  The token says that all is done, and the status does not.
      Check_Failed
        (Response
           (1, Token, SMB.Status_More_Processing_Required, Signed => False),
         KDC.None, SMB.Invalid_Protocol, 0, "one round too many");
      Check_Failed
        (Response (2, Token), KDC.None, SMB.Correlation_Error, 0,
         "another message");

      --  The request can say that its token has up to 65,535 bytes.
      for Too_Many in 0 .. 1 loop
         Get_Ticket (Item, More => 65_535 - 1_497 + Too_Many);
         Negotiate (State, SMB.SMB2_Dialect_0311);
         Packet := (others => 16#5A#);
         SMB.Core_Logon.Put_Request
           (Item, State, Random (KDC.Logon), Clock, Packet, Used, Preauth,
            Status);
         if Too_Many = 0 then
            Check
              (Status = SMB.Ok and then Used = Packet'Length,
               "the longest token");
            Take
              (Signed
                 (Response (1, Token), SMB.SMB2_Dialect_0311, Session_Key,
                  Preauth));
            Check
              (Status = SMB.Ok and then Nt_Status = SMB.Success,
               "logon with the longest token");
         else
            Check
              (Status = SMB.Resource_Limit
               and then KDC.Failure_Of (Item) = KDC.Too_Long
               and then Used = 0
               and then (for all B of Packet => B = 0)
               and then not SMB.Engine.Has_Pending_Request (State),
               "a token that is too long");
         end if;
      end loop;

      --  The engine does not take the request.
      Get_Ticket (Item);
      Negotiate (State, SMB.SMB2_Dialect_0311);
      SMB.Engine.Invalidate (State, Status);
      Packet := (others => 16#5A#);
      SMB.Core_Logon.Put_Request
        (Item, State, Random (KDC.Logon), Clock, Packet, Used, Preauth,
         Status);
      Check
        (Status = SMB.Invalid_State_Status and then Used = 0
         and then (for all B of Packet => B = 0), "no connection");
   end Test_Logon;

   procedure Run is
      Item : Exchange_Access := new KDC.Exchange;
   begin
      Checks := 0;
      Test_Engine;
      Test_Logon (Item.all);
      Free (Item);
      Ada.Text_IO.Put_Line
        ("Kerberos logon:" & Checks'Image & " checks passed");
   end Run;
end Kerberos_Logon_Tests;
