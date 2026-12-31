with Ada.Text_IO;
with Ada.Unchecked_Deallocation;
with SMB;
with SMB.Core_Client;
with SMB.Core_Negotiate;
with SMB.Core_Preauth;
with SMB.Core_Protocol;
with SMB.Core_Transform;
with SMB.Core_Wire;
with SMB.Engine;
with SMB.KDF;
with SMB.Wire;
with Engine_Fixtures; use Engine_Fixtures;

package body Credit_Tests is
   use type SMB.Byte;
   use type SMB.Bytes;
   use type SMB.Core_Status;
   use type SMB.DWord;
   use type SMB.QWord;
   use type SMB.Word;
   use type SMB.Engine.Engine_State;
   use type SMB.Core_Client.Transfer_Stage;
   use type SMB.Engine.Phase;

   subtype Engine is SMB.Engine.Engine_State;
   subtype Handle is SMB.Engine.Handle_Token;
   Read_Chunk : constant := SMB.Core_Protocol.Maximum_Read_Chunk;
   Write_Chunk : constant := SMB.Core_Protocol.Maximum_Write_Chunk;
   Credit : constant := SMB.Core_Protocol.Maximum_IO_Chunk;

   type Bytes_Access is access SMB.Bytes;
   procedure Free is new Ada.Unchecked_Deallocation (SMB.Bytes, Bytes_Access);
   type Transfer_Access is access SMB.Core_Client.Transfer;
   procedure Free is new Ada.Unchecked_Deallocation
     (SMB.Core_Client.Transfer, Transfer_Access);

   Checks : Natural := 0;

   procedure Check (Condition : Boolean; Message : String) is
   begin
      Checks := Checks + 1;
      Assert (Condition, Message);
   end Check;

   procedure Shared
     (State : in out Engine;
      Large_MTU : Boolean;
      Credits : SMB.Word;
      Maximum_Read : Natural := 65_536;
      Stop_At : Fixture_Stage := Shared;
      Maximum_Write : Natural := 65_536)
   is
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      Status : SMB.Core_Status;
   begin
      Setup_Share
        (State, Message_Id, Expected, Status, Stop_At => Stop_At,
         Maximum_Read => Maximum_Read, Maximum_Write => Maximum_Write,
         Large_MTU => Large_MTU, Credits => Credits);
      Assert (Status = SMB.Ok, "credit fixture");
   end Shared;

   --  A signed response with no body beyond its StructureSize, granting
   --  Grant credits.
   function Granting
     (Command : SMB.Wire.Command_Code;
      Message_Id : SMB.QWord;
      Grant : SMB.Word;
      Structure : SMB.Word) return SMB.Bytes
   is
      Packet : SMB.Bytes (0 .. 123) := (others => 0);
   begin
      SMB.Wire.Initialize_Header
        (Packet, Command, Message_Id, Tree_Id, Session_Id, Credit => Grant);
      SMB.Wire.Put_U32 (Packet, 16, 9);
      SMB.Wire.Put_U16 (Packet, 64, Structure);
      SMB.Wire.Sign (Packet, Key);
      return Packet;
   end Granting;

   --  A signed READ response carrying Length bytes of the pattern from
   --  Offset on, granting Grant credits. On the heap: it can be large.
   function Read_Response
     (Message_Id : SMB.QWord;
      Offset : Natural;
      Length : Natural;
      Grant : SMB.Word) return Bytes_Access
   is
      Packet : constant Bytes_Access := new SMB.Bytes (0 .. 79 + Length);
   begin
      Packet.all := (others => 0);
      SMB.Wire.Initialize_Header
        (Packet.all, 8, Message_Id, Tree_Id, Session_Id, Credit => Grant);
      SMB.Wire.Put_U32 (Packet.all, 16, 9);
      SMB.Wire.Put_U16 (Packet.all, 64, 17);
      Packet (66) := 80;
      SMB.Wire.Put_U32 (Packet.all, 68, SMB.DWord (Length));
      for Index in 0 .. Length - 1 loop
         Packet (80 + Index) := SMB.Byte ((Offset + Index) mod 251);
      end loop;
      SMB.Wire.Sign (Packet.all, Key);
      return Packet;
   end Read_Response;

   --  A signed WRITE response for Count bytes, granting Grant credits.
   function Write_Response
     (Message_Id : SMB.QWord;
      Count : Natural;
      Grant : SMB.Word) return SMB.Bytes
   is
      Packet : SMB.Bytes (0 .. 79) := (others => 0);
   begin
      SMB.Wire.Initialize_Header
        (Packet, 9, Message_Id, Tree_Id, Session_Id, Credit => Grant);
      SMB.Wire.Put_U32 (Packet, 16, 9);
      SMB.Wire.Put_U16 (Packet, 64, 17);
      SMB.Wire.Put_U32 (Packet, 68, SMB.DWord (Count));
      SMB.Wire.Sign (Packet, Key);
      return Packet;
   end Write_Response;

   --  The engine's count from the connection on: one credit for the
   --  NEGOTIATE, each request spends its charge, each response adds what
   --  it grants, at most Maximum_Credits.
   procedure Test_Counting is
      State : Engine;
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      Status : SMB.Core_Status;
      Nt_Status : SMB.DWord;
   begin
      Shared (State, True, 1, Stop_At => Connected);
      Check (SMB.Engine.Current_Credits (State) = 1
             and then not SMB.Engine.Has_Large_MTU (State),
             "one credit on connection");
      SMB.Engine.Begin_Request
        (State, 0, False, False, Message_Id, Expected, Status);
      Check (Status = SMB.Ok and then Expected.Credit_Charge = 1
             and then Expected.Credit_Request = 1
             and then SMB.Engine.Current_Credits (State) = 0,
             "the NEGOTIATE spends it and asks for one");
      Shared (State, True, 10, Stop_At => Negotiated);
      Check (SMB.Engine.Current_Credits (State) = 10
             and then SMB.Engine.Has_Large_MTU (State),
             "the NEGOTIATE spends one, its response grants ten");
      Shared (State, False, 10, Stop_At => Negotiated);
      Check (SMB.Engine.Current_Credits (State) = 10
             and then not SMB.Engine.Has_Large_MTU (State),
             "no LARGE_MTU without the capability");
      Shared (State, True, 40);
      --  NEGOTIATE, two SESSION_SETUPs and the TREE_CONNECT, each 1 - 1 + 40.
      Check (SMB.Engine.Current_Credits (State) = 157,
             "four exchanges at forty credits each:"
             & Natural'Image (SMB.Engine.Current_Credits (State)));
      declare
         Copy : Engine := State;
      begin
         SMB.Engine.Invalidate (Copy, Status);
         Check (SMB.Engine.Current_Credits (Copy) = 0
                and then not SMB.Engine.Has_Large_MTU (Copy),
                "Invalidate drops the credits and LARGE_MTU");
         SMB.Engine.Mark_Connected (Copy, Status);
         Check (Status = SMB.Ok and then SMB.Engine.Current_Credits (Copy) = 1,
                "a new connection starts at one credit");
      end;

      --  A one-credit request records charge 1; a response's grant is added.
      SMB.Engine.Begin_Request
        (State, 17, True, True, Message_Id, Expected, Status);
      Check (Status = SMB.Ok and then Expected.Credit_Charge = 1
             and then Expected.Credit_Request = 1
             and then SMB.Engine.Current_Credits (State) = 156,
             "one credit spent, the target already met");
      SMB.Engine.Accept_Response
        (State, Granting (17, Message_Id, 7, 2), Nt_Status, Status);
      SMB.Engine.Discard_Response_Receipt (State, Status);
      Check (SMB.Engine.Current_Credits (State) = 163,
             "a grant of seven is added");
      SMB.Engine.Begin_Request
        (State, 17, True, True, Message_Id, Expected, Status);
      SMB.Engine.Accept_Response
        (State, Granting (17, Message_Id, SMB.Word'Last, 2), Nt_Status,
         Status);
      SMB.Engine.Discard_Response_Receipt (State, Status);
      Check (SMB.Engine.Current_Credits (State) = SMB.Engine.Maximum_Credits,
             "the count stops at the maximum");

      --  An error response grants credits too.
      Shared (State, True, 1);
      SMB.Engine.Begin_Request
        (State, 17, True, True, Message_Id, Expected, Status);
      Check (Expected.Credit_Request = 129,
             "with no credits left, the request asks for its charge and the"
             & " target");
      declare
         Packet : SMB.Bytes (0 .. 72) := (others => 0);
      begin
         SMB.Wire.Initialize_Header
           (Packet, 17, Message_Id, Tree_Id, Session_Id, Credit => 5);
         SMB.Wire.Put_U32 (Packet, 8, 16#C000_0022#);
         SMB.Wire.Put_U32 (Packet, 16, 9);
         SMB.Wire.Put_U16 (Packet, 64, 9);
         SMB.Wire.Sign (Packet, Key);
         SMB.Engine.Accept_Response (State, Packet, Nt_Status, Status);
         SMB.Engine.Discard_Response_Receipt (State, Status);
         Check (Nt_Status = 16#C000_0022#
                and then SMB.Engine.Current_Credits (State) = 5,
                "an error response's grant is added");
      end;

      --  An interim response grants credits; the async final grants none.
      declare
         Interim : SMB.Bytes (0 .. 71) := (others => 0);
         Final : SMB.Bytes (0 .. 65) := (others => 0);
         Is_Interim : Boolean;
         Before : Natural;
      begin
         SMB.Engine.Begin_Request
           (State, 17, True, True, Message_Id, Expected, Status);
         Before := SMB.Engine.Current_Credits (State);
         SMB.Wire.Initialize_Header
           (Interim, 17, Message_Id, 0, Session_Id, Credit => 3);
         SMB.Wire.Put_U32 (Interim, 8, SMB.Status_Pending);
         SMB.Wire.Put_U32 (Interim, 16, 3);
         SMB.Wire.Put_U64 (Interim, 32, 16#0A0B#);
         SMB.Wire.Put_U16 (Interim, 64, 9);
         SMB.Engine.Inspect_Interim_Response
           (State, Interim, Is_Interim, Status);
         Check (Status = SMB.Ok and then Is_Interim
                and then SMB.Engine.Current_Credits (State) = Before + 3,
                "an interim response's grant is added");
         SMB.Wire.Initialize_Header
           (Final, 17, Message_Id, Tree_Id, Session_Id, Credit => 0);
         SMB.Wire.Put_U32 (Final, 16, 11);
         SMB.Wire.Put_U64 (Final, 32, 16#0A0B#);
         SMB.Wire.Put_U16 (Final, 64, 2);
         SMB.Wire.Sign (Final, Key);
         SMB.Engine.Accept_Response (State, Final, Nt_Status, Status);
         Check (Status = SMB.Ok
                and then SMB.Engine.Current_Credits (State) = Before + 3,
                "the async final response grants none");
         SMB.Engine.Discard_Response_Receipt (State, Status);
      end;
   end Test_Counting;

   --  Responses that grant nothing: taken while the client has credits
   --  left, and otherwise the end of the connection. A final response
   --  after an interim one must grant nothing.
   procedure Test_No_Grant is
      Async_Id : constant := 16#0A0B#;
      State : Engine;
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      Status : SMB.Core_Status;
      Nt_Status : SMB.DWord;

      --  A session with Left credits on hand after one more request
      procedure Request_Leaving (Left : Natural) is
      begin
         Shared (State, True, 1);
         if Left > 0 then
            SMB.Engine.Begin_Request
              (State, 17, True, True, Message_Id, Expected, Status);
            SMB.Engine.Accept_Response
              (State, Granting (17, Message_Id, SMB.Word (Left + 1), 2),
               Nt_Status, Status);
            SMB.Engine.Discard_Response_Receipt (State, Status);
         end if;
         SMB.Engine.Begin_Request
           (State, 17, True, True, Message_Id, Expected, Status);
         Assert (Status = SMB.Ok
                 and then SMB.Engine.Current_Credits (State) = Left,
                 "a request that leaves" & Left'Image);
      end Request_Leaving;

      procedure Interim (Grant : SMB.Word) is
         Packet : SMB.Bytes (0 .. 71) := (others => 0);
         Is_Interim : Boolean;
      begin
         SMB.Wire.Initialize_Header
           (Packet, 17, Message_Id, 0, Session_Id, Credit => Grant);
         SMB.Wire.Put_U32 (Packet, 8, SMB.Status_Pending);
         SMB.Wire.Put_U32 (Packet, 16, 3);
         SMB.Wire.Put_U64 (Packet, 32, Async_Id);
         SMB.Wire.Put_U16 (Packet, 64, 9);
         SMB.Engine.Inspect_Interim_Response
           (State, Packet, Is_Interim, Status);
         Check (Is_Interim = (Status = SMB.Ok),
                "an interim response or an error");
      end Interim;

      procedure Async_Final (Grant : SMB.Word) is
         Packet : SMB.Bytes := Granting (17, Message_Id, Grant, 2);
      begin
         SMB.Wire.Put_U32 (Packet, 16, 11);
         SMB.Wire.Put_U64 (Packet, 32, Async_Id);
         SMB.Wire.Sign (Packet, Key);
         SMB.Engine.Accept_Response (State, Packet, Nt_Status, Status);
      end Async_Final;

      procedure Taken (Credits : Natural; Label : String) is
      begin
         Check (Status = SMB.Ok
                and then SMB.Engine.Current_Phase (State) =
                  SMB.Engine.Share_Connected
                and then SMB.Engine.Current_Credits (State) = Credits,
                Label & ": " & SMB.Core_Status'Image (Status)
                & Natural'Image (SMB.Engine.Current_Credits (State)));
      end Taken;

      procedure Ended (Label : String) is
      begin
         Check (Status = SMB.Invalid_Protocol
                and then SMB.Engine.Current_Phase (State) =
                  SMB.Engine.Disconnected
                and then SMB.Engine.Current_Credits (State) = 0
                and then not SMB.Engine.Has_Pending_Request (State),
                Label & ": " & SMB.Core_Status'Image (Status));
      end Ended;
   begin
      for Left in 0 .. 2 loop
         Request_Leaving (Left);
         SMB.Engine.Accept_Response
           (State, Granting (17, Message_Id, 0, 2), Nt_Status, Status);
         if Left = 0 then
            Ended ("no grant and nothing left");
         else
            Taken (Left, "no grant," & Left'Image & " left");
         end if;

         Request_Leaving (Left);
         Interim (0);
         if Left = 0 then
            Ended ("an interim response without a grant, nothing left");
         else
            Taken (Left, "an interim response without a grant,"
                   & Left'Image & " left");
            Async_Final (0);
            Taken (Left, "and its final response");
         end if;
      end loop;

      Request_Leaving (0);
      Interim (1);
      Taken (1, "an interim response that grants the only credit");
      Interim (0);
      Taken (1, "and one that grants nothing");
      Interim (2);
      Taken (3, "and one that grants two more");
      Async_Final (0);
      Taken (3, "and their final response");

      Request_Leaving (2);
      Interim (1);
      Async_Final (1);
      Ended ("a final response that grants after an interim one");

      --  A response's signature is checked before its grant.
      Request_Leaving (0);
      declare
         Packet : SMB.Bytes := Granting (17, Message_Id, 1, 2);
      begin
         SMB.Wire.Put_U16 (Packet, 14, 0);
         SMB.Engine.Accept_Response (State, Packet, Nt_Status, Status);
         Check (Status = SMB.Signature_Error,
                "a grant that somebody took out: "
                & SMB.Core_Status'Image (Status));
      end;

      --  NEGOTIATE has spent the only credit that there is.
      Shared (State, True, 1, Stop_At => Connected);
      SMB.Engine.Begin_Request
        (State, 0, False, False, Message_Id, Expected, Status);
      declare
         Packet : SMB.Bytes (0 .. 127) := (others => 0);
      begin
         SMB.Wire.Initialize_Header (Packet, 0, Message_Id, Credit => 0);
         SMB.Wire.Put_U32 (Packet, 16, 1);
         Packet (64) := 65;
         Packet (66) := 1;
         Packet (68) := 16#10#;
         Packet (69) := 2;
         SMB.Wire.Put_U32 (Packet, 96, 65_536);
         SMB.Wire.Put_U32 (Packet, 100, 65_536);
         SMB.Engine.Accept_Response (State, Packet, Nt_Status, Status);
      end;
      Ended ("a NEGOTIATE response without a grant");
   end Test_No_Grant;

   --  The same for the other responses: errors, those of a logon and of the
   --  requests around a share, and encrypted ones. The first pass answers a
   --  request that took the only credit.
   procedure Test_No_Grant_Elsewhere is
      Preauth : constant SMB.Core_Preauth.Hash_Value := (others => 16#77#);
      Cipher : constant SMB.Core_Transform.AEAD_Cipher :=
        SMB.Core_Negotiate.AES_128_GCM;
      Async_Id : constant := 16#0A0B#;
      Access_Denied : constant SMB.DWord := 16#C000_0022#;
      Logon_Failure : constant SMB.DWord := 16#C000_006D#;

      State : Engine;
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      Status : SMB.Core_Status;
      Nt_Status : SMB.DWord;
      Left : Natural;  --  with the request in flight

      --  A response that grants nothing, for SMB 2.1 signed if Flags say so
      function Response
        (Command : SMB.Wire.Command_Code;
         Last : Natural;
         Structure : SMB.Word;
         Nt : SMB.DWord := SMB.Success;
         Flags : SMB.DWord := 9;
         Grant : SMB.Word := 0) return SMB.Bytes
      is
         Packet : SMB.Bytes (0 .. Last) := (others => 0);
      begin
         SMB.Wire.Initialize_Header
           (Packet, Command, Message_Id, (if Command = 1 then 0 else Tree_Id),
            Session_Id, Credit => Grant);
         SMB.Wire.Put_U32 (Packet, 8, Nt);
         SMB.Wire.Put_U32 (Packet, 16, Flags);
         if (Flags and 2) /= 0 then
            SMB.Wire.Put_U64 (Packet, 32, Async_Id);
         end if;
         SMB.Wire.Put_U16 (Packet, 64, Structure);
         if Command = 3 then
            Packet (66) := 1;
         end if;
         if (Flags and 8) /= 0 then
            SMB.Wire.Sign (Packet, Key);
         end if;
         return Packet;
      end Response;

      --  The final response to a SESSION_SETUP, with a server's token
      function Logon_Response
        (Token : SMB.Bytes; Grant : SMB.Word := 0) return SMB.Bytes
      is
         Packet : SMB.Bytes :=
           Response (1, 71 + Token'Length, 9, Grant => Grant);
      begin
         SMB.Wire.Put_U16 (Packet, 68, 72);
         SMB.Wire.Put_U16 (Packet, 70, Token'Length);
         Packet (72 .. Packet'Last) := Token;
         SMB.Wire.Sign (Packet, Key);
         return Packet;
      end Logon_Response;

      procedure Send
        (Command : SMB.Core_Wire.Command_Code;
         Label : String;
         Use_Tree, Is_Signed : Boolean := True) is
      begin
         SMB.Engine.Begin_Request
           (State, Command, Use_Tree, Is_Signed, Message_Id, Expected,
            Status);
         Left := SMB.Engine.Current_Credits (State);
         Assert (Status = SMB.Ok, Label & ": request");
      end Send;

      --  A session whose responses so far granted Credits each, and one
      --  more request
      procedure Send_At
        (Stage : Fixture_Stage;
         Credits : SMB.Word;
         Command : SMB.Core_Wire.Command_Code;
         Label : String;
         Use_Tree, Is_Signed : Boolean := True) is
      begin
         Shared (State, True, Credits, Stop_At => Stage);
         Send (Command, Label, Use_Tree, Is_Signed);
      end Send_At;

      procedure Accept_Final (Packet : SMB.Bytes) is
      begin
         SMB.Engine.Accept_Response (State, Packet, Nt_Status, Status);
      end Accept_Final;

      procedure Ended
        (Label : String;
         Wanted : SMB.Core_Status := SMB.Invalid_Protocol) is
      begin
         Check (Status = Wanted
                and then SMB.Engine.Current_Phase (State) =
                  SMB.Engine.Disconnected
                and then SMB.Engine.Current_Credits (State) = 0,
                Label & ": " & SMB.Core_Status'Image (Status));
      end Ended;

      procedure Answered (Credits : SMB.Word; Label : String) is
      begin
         Assert ((Left = 0) = (Credits = 1), Label & ": credits left");
         if Left = 0 then
            Ended (Label & " without a grant, nothing left");
         else
            Check (Status = SMB.Ok
                   and then SMB.Engine.Current_Phase (State) /=
                     SMB.Engine.Disconnected
                   and then SMB.Engine.Current_Credits (State) = Left,
                   Label & " without a grant," & Left'Image & " left: "
                   & SMB.Core_Status'Image (Status));
         end if;
      end Answered;

      --  An encrypted session with Credits on hand
      procedure Encrypted (Credits : SMB.Word) is
      begin
         Negotiate (State, SMB.SMB2_Dialect_0311, Cipher,
                    SMB.Core_Negotiate.AES_CMAC, Preauth);
         Send (1, "logon to an encrypted session", False, False);
         declare
            Packet : SMB.Bytes := Logon_Response ((1, 2, 3), Credits);
         begin
            SMB.Core_Wire.Sign_SMB3
              (Packet, SMB.KDF.Derive (Key, SMB.KDF.Signing, Preauth),
               SMB.Core_Negotiate.AES_CMAC, Status);
            SMB.Engine.Accept_Logon (State, Packet, Key, Preauth, Status);
         end;
         Assert (Status = SMB.Ok
                 and then SMB.Engine.Is_Encrypting (State)
                 and then SMB.Engine.Current_Credits (State) =
                   Natural (Credits),
                 "encrypted session");
      end Encrypted;

      --  Packet arrives sealed: an interim response, or the final one
      procedure Arrive (Packet : SMB.Bytes; Interim : Boolean) is
         Frame : SMB.Bytes
           (0 .. SMB.Core_Transform.Header_Size + Packet'Length - 1);
         Used : Natural;
         Whole : constant SMB.Bytes (0 .. 31) :=
           SMB.Bytes (SMB.Engine.Current_Decryption_Key (State));
         Is_Interim : Boolean;
      begin
         SMB.Core_Transform.Seal
           (Cipher, Whole (0 .. 15),
            SMB.Core_Transform.Counter_Nonce (16#5E5E#), Session_Id, Packet,
            Frame, Used, Status);
         Assert (Status = SMB.Ok, "sealed response");
         SMB.Engine.Unwrap_Response (State, Frame, Status);
         Assert (Status = SMB.Ok, "opened response");
         SMB.Engine.Inspect_Interim_Response
           (State, Frame (SMB.Core_Transform.Header_Size .. Frame'Last),
            Is_Interim, Status);
         Check (Is_Interim = (Interim and then Status = SMB.Ok),
                "an encrypted interim response or not");
         if not Interim then
            Accept_Final
              (Frame (SMB.Core_Transform.Header_Size .. Frame'Last));
         end if;
      end Arrive;
   begin
      for Credits in SMB.Word range 1 .. 2 loop
         Send_At (Shared, Credits, 17, "error");
         Accept_Final (Response (17, 72, 9, Access_Denied));
         Answered (Credits, "an error");
         Check (Nt_Status = (if Left = 0 then 0 else Access_Denied),
                "its NTSTATUS");

         Send_At (Negotiated, Credits, 1, "NTLM", False, False);
         Accept_Final
           (Response (1, 71, 9, SMB.Status_More_Processing_Required, 1));
         Answered (Credits, "NTLM's first response");

         Send_At (Keyed, Credits, 1, "NTLM", False);
         Accept_Final (Logon_Response (Final_Token));
         Answered (Credits, "NTLM's second response");

         Send_At (Negotiated, Credits, 1, "one round", False, False);
         SMB.Engine.Accept_Logon
           (State, Logon_Response ((1, 2, 3)), Key, Preauth, Status);
         Answered (Credits, "a logon in one round");

         Send_At (Authenticated, Credits, 3, "TREE_CONNECT");
         Accept_Final (Response (3, 79, 16));
         Answered (Credits, "TREE_CONNECT");

         Send_At (Shared, Credits, 4, "TREE_DISCONNECT");
         Accept_Final (Response (4, 67, 4));
         Answered (Credits, "TREE_DISCONNECT");

         --  A LOGOFF ends the state in any case.
         Send_At (Shared, Credits, 2, "LOGOFF");
         Accept_Final (Response (2, 67, 4));
         Ended ("LOGOFF without a grant," & Left'Image & " left",
                (if Left = 0 then SMB.Invalid_Protocol else SMB.Ok));

         Encrypted (Credits);
         Send (3, "encrypted TREE_CONNECT");
         Arrive (Response (3, 79, 16, Flags => 1), Interim => False);
         Answered (Credits, "an encrypted response");

         Encrypted (Credits);
         Send (2, "encrypted LOGOFF");
         Arrive
           (Response (2, 71, 9, SMB.Status_Pending, 3), Interim => True);
         Answered (Credits, "an encrypted interim response");
      end loop;

      --  A logon's signature is checked before its grant.
      Send_At (Negotiated, 1, 1, "one round", False, False);
      declare
         Packet : SMB.Bytes := Logon_Response ((1, 2, 3), 31);
      begin
         SMB.Wire.Put_U16 (Packet, 14, 0);
         SMB.Engine.Accept_Logon (State, Packet, Key, Preauth, Status);
      end;
      Ended ("a logon whose grant somebody took out", SMB.Signature_Error);

      --  Reading a logon response takes no credits, so none are needed.
      Send_At (Negotiated, 1, 1, "one round", False, False);
      declare
         Info : SMB.Core_Protocol.Response_Info;
      begin
         SMB.Engine.Read_Logon_Response
           (State, Response (1, 72, 9, Logon_Failure, 1), Nt_Status, Info,
            Status);
         Check (Status = SMB.Ok and then Nt_Status = Logon_Failure,
                "a refused logon without a grant: "
                & SMB.Core_Status'Image (Status));
      end;
   end Test_No_Grant_Elsewhere;

   --  The charge of a READ or WRITE: one per 64 KiB with LARGE_MTU and
   --  credits on hand, and one, with requests of at most 64 KiB, without.
   procedure Test_Charges is
      State : Engine;
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      Status : SMB.Core_Status;

      procedure Refused
        (Command : SMB.Core_Wire.Command_Code;
         Amount : Natural;
         Wanted : SMB.Core_Status;
         Label : String)
      is
         Before : constant Engine := State;
      begin
         SMB.Engine.Begin_Request
           (State, Command, True, True, Message_Id, Expected, Status,
            Request_Amount => Amount);
         Check (Status = Wanted and then State = Before,
                Label & ": " & SMB.Core_Status'Image (Status));
      end Refused;
   begin
      Check (SMB.Core_Protocol.Credit_Charge (0) = 1
             and then SMB.Core_Protocol.Credit_Charge (1) = 1
             and then SMB.Core_Protocol.Credit_Charge (Credit) = 1
             and then SMB.Core_Protocol.Credit_Charge (Credit + 1) = 2
             and then SMB.Core_Protocol.Credit_Charge (Read_Chunk) = 15,
             "credit charges at the 64 KiB boundaries");

      --  The message id after a one-credit request goes up by one, after
      --  the fifteen-credit READ by fifteen.
      Shared (State, True, 40, Maximum_Read => Read_Chunk);
      declare
         Nt_Status : SMB.DWord;
         First, Read_Id : SMB.QWord;
      begin
         SMB.Engine.Begin_Request
           (State, 17, True, True, First, Expected, Status);
         SMB.Engine.Accept_Response
           (State, Granting (17, First, 1, 2), Nt_Status, Status);
         SMB.Engine.Discard_Response_Receipt (State, Status);
         SMB.Engine.Begin_Request
           (State, 8, True, True, Read_Id, Expected, Status,
            Request_Amount => Read_Chunk);
         Check (Status = SMB.Ok and then Read_Id = First + 1
                and then Expected.Credit_Charge = 15
                and then Expected.Credit_Request = 1
                and then SMB.Engine.Current_Credits (State) = 157 - 15,
                "a 960 KiB READ takes fifteen credits");
         SMB.Engine.Accept_Response
           (State, Granting (8, Read_Id, 15, 17), Nt_Status, Status);
         SMB.Engine.Discard_Response_Receipt (State, Status);
         SMB.Engine.Begin_Request
           (State, 17, True, True, Message_Id, Expected, Status);
         Check (Status = SMB.Ok and then Message_Id = Read_Id + 15,
                "and fifteen message ids");
      end;

      Shared (State, True, 1, Maximum_Read => Read_Chunk);
      Check (SMB.Engine.Current_Credits (State) = 1
             and then SMB.Engine.Current_Read_Chunk (State) = Credit,
             "one credit on hand: READs of 64 KiB");
      Refused (8, Credit + 1, SMB.Resource_Limit,
               "a two-credit READ with one credit");
      SMB.Engine.Begin_Request
        (State, 8, True, True, Message_Id, Expected, Status,
         Request_Amount => Credit);
      Check (Status = SMB.Ok and then Expected.Credit_Charge = 1
             and then Expected.Credit_Request = 129,
             "a one-credit READ with none left asks for 1 + 128");

      Check (SMB.Engine.Credit_Request_For (0, 1) = 129
             and then SMB.Engine.Credit_Request_For (0, 15) = 143
             and then SMB.Engine.Credit_Request_For (127, 1) = 2
             and then SMB.Engine.Credit_Request_For (127, 15) = 16
             and then SMB.Engine.Credit_Request_For (128, 1) = 1
             and then SMB.Engine.Credit_Request_For (128, 15) = 1
             and then SMB.Engine.Credit_Request_For
               (SMB.Engine.Maximum_Credits, 15) = 1,
             "what a request asks for around the target");

      Shared (State, False, 1);
      SMB.Engine.Begin_Request
        (State, 8, True, True, Message_Id, Expected, Status,
         Request_Amount => Credit);
      Check (Status = SMB.Ok and then Expected.Credit_Charge = 1
             and then Expected.Credit_Request = 129,
             "without LARGE_MTU: 1 + 128 asked for too");

      Shared (State, False, 40);
      Check (SMB.Engine.Current_Read_Chunk (State) = Credit,
             "without LARGE_MTU: READs of 64 KiB");
      Refused (8, Credit + 1, SMB.Invalid_Value,
               "a READ past 64 KiB without LARGE_MTU");
      SMB.Engine.Begin_Request
        (State, 8, True, True, Message_Id, Expected, Status,
         Request_Amount => Credit);
      Check (Status = SMB.Ok and then Expected.Credit_Charge = 1
             and then Expected.Credit_Request = 1
             and then SMB.Engine.Current_Credits (State) = 156,
             "without LARGE_MTU: one credit, and one asked for above the"
             & " target");

      Shared (State, True, 40, Maximum_Read => Read_Chunk);
      Refused (8, Read_Chunk + 1, SMB.Invalid_Value,
               "a READ past fifteen credits");
      Refused (8, 0, SMB.Invalid_Value, "a READ of nothing");

      --  A WRITE the same way.
      Shared (State, True, 40, Maximum_Write => Write_Chunk);
      SMB.Engine.Begin_Request
        (State, 9, True, True, Message_Id, Expected, Status,
         Request_Amount => Write_Chunk);
      Check (Status = SMB.Ok and then Expected.Credit_Charge = 15
             and then Expected.Credit_Request = 1
             and then SMB.Engine.Current_Credits (State) = 157 - 15,
             "a 960 KiB WRITE takes fifteen credits");
      Shared (State, True, 40, Maximum_Write => Write_Chunk);
      SMB.Engine.Begin_Request
        (State, 9, True, True, Message_Id, Expected, Status,
         Request_Amount => 2 * Credit + 1);
      Check (Status = SMB.Ok and then Expected.Credit_Charge = 3,
             "a WRITE of 128 KiB and a byte takes three");
      Shared (State, True, 40, Maximum_Write => Write_Chunk);
      Refused (9, Write_Chunk + 1, SMB.Invalid_Value,
               "a WRITE past fifteen credits");
      Refused (9, 0, SMB.Invalid_Value, "a WRITE of nothing");
      Shared (State, True, 1, Maximum_Write => Write_Chunk);
      Refused (9, Credit + 1, SMB.Resource_Limit,
               "a two-credit WRITE with one credit");
      Shared (State, False, 40);
      Refused (9, Credit + 1, SMB.Invalid_Value,
               "a WRITE past 64 KiB without LARGE_MTU");
      SMB.Engine.Begin_Request
        (State, 9, True, True, Message_Id, Expected, Status,
         Request_Amount => Credit);
      Check (Status = SMB.Ok and then Expected.Credit_Charge = 1
             and then Expected.Credit_Request = 1,
             "without LARGE_MTU: a 64 KiB WRITE takes one credit");
   end Test_Charges;

   --  Current_Read_Chunk against the credits on hand and the negotiated
   --  limit, and that limit's clamp in Parse_Response.
   procedure Test_Read_Chunk is
      State : Engine;
      Info : SMB.Core_Protocol.Response_Info;
      Status : SMB.Core_Status;

      function Negotiate_Response
        (Capabilities, Max_Read : SMB.DWord;
         Max_Write : SMB.DWord := 8_388_608) return SMB.Bytes
      is
         Packet : SMB.Bytes (0 .. 127) := (others => 0);
      begin
         SMB.Wire.Initialize_Header (Packet, 0, 0, 0, 0);
         SMB.Wire.Put_U32 (Packet, 16, 1);
         Packet (64) := 65;
         Packet (66) := 1;
         Packet (68) := 16#10#;
         Packet (69) := 2;
         SMB.Wire.Put_U32 (Packet, 88, Capabilities);
         SMB.Wire.Put_U32 (Packet, 96, Max_Read);
         SMB.Wire.Put_U32 (Packet, 100, Max_Write);
         return Packet;
      end Negotiate_Response;
   begin
      --  One credit, then a response that grants three.
      Shared (State, True, 1, Maximum_Read => Read_Chunk);
      declare
         Message_Id : SMB.QWord;
         Expected : SMB.Engine.Request_Expectation;
         Nt_Status : SMB.DWord;
      begin
         SMB.Engine.Begin_Request
           (State, 17, True, True, Message_Id, Expected, Status);
         SMB.Engine.Accept_Response
           (State, Granting (17, Message_Id, 3, 2), Nt_Status, Status);
         SMB.Engine.Discard_Response_Receipt (State, Status);
      end;
      Check (SMB.Engine.Current_Read_Chunk (State) = 3 * Credit,
             "three credits: READs of 192 KiB:"
             & Natural'Image (SMB.Engine.Current_Read_Chunk (State)));
      Shared (State, True, 40, Maximum_Read => 100_000);
      Check (SMB.Engine.Current_Read_Chunk (State) = 100_000,
             "the negotiated limit below the credits");
      Shared (State, True, 40, Maximum_Read => Read_Chunk);
      Check (SMB.Engine.Current_Read_Chunk (State) = Read_Chunk,
             "fifteen credits at most");

      --  Current_Write_Chunk the same way, with MaxWriteSize.
      Shared (State, True, 1, Maximum_Write => Write_Chunk);
      Check (SMB.Engine.Current_Write_Chunk (State) = Credit,
             "one credit: WRITEs of 64 KiB");
      --  Four exchanges granting two each leave five credits.
      Shared (State, True, 2, Maximum_Write => Write_Chunk);
      Check (SMB.Engine.Current_Credits (State) = 5
             and then SMB.Engine.Current_Write_Chunk (State) = 5 * Credit,
             "five credits: WRITEs of 320 KiB:"
             & Natural'Image (SMB.Engine.Current_Write_Chunk (State)));
      Shared (State, True, 40, Maximum_Write => 100_000);
      Check (SMB.Engine.Current_Write_Chunk (State) = 100_000,
             "the negotiated WRITE limit below the credits");
      Shared (State, True, 40, Maximum_Write => Write_Chunk);
      Check (SMB.Engine.Current_Write_Chunk (State) = Write_Chunk,
             "WRITEs: fifteen credits at most");
      Shared (State, False, 40);
      Check (SMB.Engine.Current_Write_Chunk (State) = Credit,
             "without LARGE_MTU: WRITEs of 64 KiB");
      SMB.Engine.Invalidate (State, Status);
      Check (SMB.Engine.Current_Write_Chunk (State) = 0,
             "no WRITEs after Invalidate");

      SMB.Core_Protocol.Parse_Response
        (Negotiate_Response (4, 8_388_608), 0, SMB.Success, Info, Status);
      Check (Status = SMB.Ok and then Info.Large_MTU
             and then Info.Max_Read = Read_Chunk
             and then Info.Max_Write = Write_Chunk,
             "LARGE_MTU: MaxReadSize and MaxWriteSize clamped to fifteen"
             & " credits");
      SMB.Core_Protocol.Parse_Response
        (Negotiate_Response (0, 8_388_608), 0, SMB.Success, Info, Status);
      Check (Status = SMB.Ok and then not Info.Large_MTU
             and then Info.Max_Read = Credit
             and then Info.Max_Write = Credit,
             "no LARGE_MTU bit: MaxReadSize and MaxWriteSize clamped to"
             & " 64 KiB");
      SMB.Core_Protocol.Parse_Response
        (Negotiate_Response (4, 8_388_608, 100_000), 0, SMB.Success, Info,
         Status);
      Check (Status = SMB.Ok and then Info.Max_Write = 100_000,
             "LARGE_MTU: a MaxWriteSize below the clamp is kept");
      SMB.Core_Protocol.Parse_Response
        (Negotiate_Response (16#FFFF_FF83#, 8_388_608), 0, SMB.Success, Info,
         Status);
      Check (Status = SMB.Ok and then not Info.Large_MTU
             and then Info.Max_Write = Credit,
             "every other capability a 2.1 server may claim: no LARGE_MTU");
   end Test_Read_Chunk;

   --  A 1 MiB READ through SMB.Core_Client: 960 KiB on fifteen credits, then
   --  64 KiB on one, the message ids fifteen apart; and in 64 KiB pieces
   --  without LARGE_MTU.
   procedure Test_Large_Read (Large_MTU : Boolean) is
      Total : constant := 1_048_576;
      Label : constant String :=
        (if Large_MTU then "LARGE_MTU READ" else "READ without LARGE_MTU");
      State : Engine;
      Token : Handle;
      --  1 MiB: on the heap, as the facade keeps it.
      Value : Transfer_Access := new SMB.Core_Client.Transfer (Total);
      Output : SMB.Bytes (0 .. 255);
      Used, Completed : Natural;
      Status : SMB.Core_Status;
      Nt_Status : SMB.DWord;
      Requests : Natural := 0;
      Previous_Id : SMB.QWord := 0;
      Result : Bytes_Access := new SMB.Bytes (0 .. Total - 1);
   begin
      Shared (State, Large_MTU, 40,
              Maximum_Read => (if Large_MTU then Read_Chunk else Credit));
      Open_Handle (State, Token, SMB.Engine.Read_Only);
      SMB.Core_Client.Start_Read (Value.all, State, Token, 0, Total, Status);
      Check (Status = SMB.Ok, Label & ": start");
      while SMB.Core_Client.Transfer_Stage_Of (Value.all) /=
        SMB.Core_Client.Transfer_Finished
      loop
         SMB.Core_Client.Prepare_Next (Value.all, State, Output, Used, Status);
         declare
            Offset : constant Natural :=
              SMB.Core_Client.Transfer_Completed_Of (Value.all);
            Amount : constant Natural :=
              Natural (SMB.Wire.U32 (Output, 64 + 4));
            Charge : constant SMB.Word := SMB.Wire.U16 (Output, 6);
            Request : constant SMB.Word := SMB.Wire.U16 (Output, 14);
            Message_Id : constant SMB.QWord := SMB.Wire.U64 (Output, 24);
            Expected_Amount : constant Natural :=
              (if Large_MTU and then Requests = 0 then Read_Chunk
               elsif Large_MTU then Total - Read_Chunk
               else Credit);
            Response : Bytes_Access;
         begin
            Check
              (Status = SMB.Ok
               and then SMB.Wire.Verify_Signature (Output (0 .. Used - 1), Key)
               and then Amount = Expected_Amount
               and then Charge = SMB.Word
                 (SMB.Core_Protocol.Credit_Charge (Amount))
               and then Request =
                 SMB.Engine.Credit_Request_For
                   (SMB.Engine.Current_Credits (State), Charge)
               and then (Requests = 0
                         or else Message_Id =
                           Previous_Id
                           + (if Large_MTU and then Requests = 1 then 15
                              else 1)),
               Label & ": request" & Natural'Image (Requests + 1)
               & " of" & Natural'Image (Amount) & " bytes, charge"
               & SMB.Word'Image (Charge));
            Previous_Id := Message_Id;
            Requests := Requests + 1;
            SMB.Core_Client.Transfer_Send_Succeeded (Value.all, State, Status);
            Response := Read_Response (Message_Id, Offset, Amount, 15);
            SMB.Core_Client.Complete_Read
              (Value.all, State, Response.all, Nt_Status, Status);
            Free (Response);
            Check (Status = SMB.Ok and then Nt_Status = SMB.Success,
                   Label & ": response " & SMB.Core_Status'Image (Status));
         end;
      end loop;
      SMB.Core_Client.Copy_Read_Result (Value.all, Result.all, Completed, Status);
      declare
         Matches : Boolean := Status = SMB.Ok and then Completed = Total;
      begin
         for Index in 0 .. Total - 1 loop
            Matches := Matches
              and then Result (Index) = SMB.Byte (Index mod 251);
         end loop;
         Check (Matches and then Requests = (if Large_MTU then 2 else 16),
                Label & ": 1 MiB in" & Natural'Image (Requests)
                & " requests");
      end;
      Free (Result);
      Free (Value);
   end Test_Large_Read;

   --  A READ of 512 KiB that starts with one credit and gets 4, 2 and 1
   --  credits back: requests of 64, 256, 128 and 64 KiB.
   procedure Test_Small_Grants is
      Total : constant := 524_288;
      Grants : constant array (1 .. 4) of SMB.Word := (4, 2, 1, 1);
      Amounts : constant array (1 .. 4) of Natural :=
        (Credit, 4 * Credit, 2 * Credit, Credit);
      State : Engine;
      Token : Handle;
      Value : Transfer_Access := new SMB.Core_Client.Transfer (Total);
      Output : SMB.Bytes (0 .. 255);
      Used : Natural;
      Status : SMB.Core_Status;
      Nt_Status : SMB.DWord;
      Requests : Natural := 0;
   begin
      Shared (State, True, 1, Maximum_Read => Read_Chunk);
      Open_Handle (State, Token, SMB.Engine.Read_Only);
      SMB.Core_Client.Start_Read (Value.all, State, Token, 0, Total, Status);
      while SMB.Core_Client.Transfer_Stage_Of (Value.all) /=
        SMB.Core_Client.Transfer_Finished
        and then Requests < Amounts'Last
      loop
         Requests := Requests + 1;
         SMB.Core_Client.Prepare_Next (Value.all, State, Output, Used, Status);
         declare
            Offset : constant Natural :=
              SMB.Core_Client.Transfer_Completed_Of (Value.all);
            Amount : constant Natural :=
              Natural (SMB.Wire.U32 (Output, 64 + 4));
            Response : Bytes_Access;
         begin
            Check (Status = SMB.Ok and then Amount = Amounts (Requests),
                   "small grants: request" & Natural'Image (Requests)
                   & " of" & Natural'Image (Amount) & " bytes");
            SMB.Core_Client.Transfer_Send_Succeeded (Value.all, State, Status);
            Response := Read_Response
              (SMB.Wire.U64 (Output, 24), Offset, Amount, Grants (Requests));
            SMB.Core_Client.Complete_Read
              (Value.all, State, Response.all, Nt_Status, Status);
            Free (Response);
         end;
      end loop;
      Check (SMB.Core_Client.Transfer_Stage_Of (Value.all) =
               SMB.Core_Client.Transfer_Finished
             and then Requests = 4,
             "small grants: 512 KiB in four requests");
      Free (Value);
   end Test_Small_Grants;

   --  A 1 MiB WRITE through SMB.Core_Client: 960 KiB on fifteen credits,
   --  then 64 KiB on one, each request carrying its part of the data; and in
   --  64 KiB pieces without LARGE_MTU. Grants (when given) are the credits
   --  each response grants, and Amounts, in credits, the requests' sizes
   --  that follow from them or from Room, the bytes of data the output
   --  holds.
   procedure Test_Large_Write
     (Large_MTU : Boolean;
      Label : String;
      Total : Natural := 1_048_576;
      Credits : SMB.Word := 40;
      Grants : SMB.Bytes := (1 .. 0 => 0);
      Amounts : SMB.Bytes := (1 .. 0 => 0);
      Room : Natural := Write_Chunk)
   is
      State : Engine;
      Token : Handle;
      Data : Bytes_Access := new SMB.Bytes (0 .. Total - 1);
      Value : Transfer_Access := new SMB.Core_Client.Transfer (Total);
      Output : Bytes_Access :=
        new SMB.Bytes (0 .. SMB.Core_Wire.Header_Size + 48 + Room - 1);
      Used : Natural;
      Status : SMB.Core_Status;
      Nt_Status : SMB.DWord;
      Requests : Natural := 0;
      Previous_Id : SMB.QWord := 0;
      Previous_Charge : SMB.Word := 0;
   begin
      for Index in Data'Range loop
         Data (Index) := SMB.Byte ((Index * 7 + 3) mod 253);
      end loop;
      Shared (State, Large_MTU, Credits,
              Maximum_Write => (if Large_MTU then Write_Chunk else Credit));
      Open_Handle (State, Token, SMB.Engine.Read_Write);
      SMB.Core_Client.Start_Write (Value.all, State, Token, 0, Data.all, Status);
      Check (Status = SMB.Ok, Label & ": start");
      while SMB.Core_Client.Transfer_Stage_Of (Value.all) /=
        SMB.Core_Client.Transfer_Finished
        and then Requests < 32
      loop
         SMB.Core_Client.Prepare_Next
           (Value.all, State, Output.all, Used, Status);
         declare
            Offset : constant Natural :=
              SMB.Core_Client.Transfer_Completed_Of (Value.all);
            Amount : constant Natural :=
              Natural (SMB.Wire.U32 (Output.all, 64 + 4));
            Charge : constant SMB.Word := SMB.Wire.U16 (Output.all, 6);
            Request : constant SMB.Word := SMB.Wire.U16 (Output.all, 14);
            Message_Id : constant SMB.QWord := SMB.Wire.U64 (Output.all, 24);
            Expected_Amount : constant Natural :=
              (if Amounts'Length > 0
               then Natural (Amounts (Amounts'First + Requests)) * Credit
               elsif Large_MTU and then Requests = 0 then Write_Chunk
               elsif Large_MTU then Total - Write_Chunk
               else Credit);
            Carried : Boolean :=
              Status = SMB.Ok
              and then Used = SMB.Core_Wire.Header_Size + 48 + Amount
              and then Amount <= Total - Offset
              and then SMB.Wire.U64 (Output.all, 64 + 8) = SMB.QWord (Offset);
         begin
            if Carried then
               for Index in 0 .. Amount - 1 loop
                  Carried := Carried
                    and then Output (SMB.Core_Wire.Header_Size + 48 + Index) =
                      Data (Offset + Index);
               end loop;
            end if;
            --  StructureSize 49, DataOffset 112, and Channel to Flags zero.
            Check
              (Carried
               and then SMB.Wire.U16 (Output.all, 64) = 49
               and then SMB.Wire.U16 (Output.all, 66) = 112
               and then Output (64 + 32 .. 64 + 47) = (64 + 32 .. 64 + 47 => 0)
               and then SMB.Wire.U16 (Output.all, 12) = 9
               and then SMB.Wire.Verify_Signature
                 (Output (0 .. Used - 1), Key)
               and then Amount = Expected_Amount
               and then Charge =
                 (if Large_MTU
                  then SMB.Word (SMB.Core_Protocol.Credit_Charge (Amount))
                  else 1)
               and then Request =
                 SMB.Engine.Credit_Request_For
                   (SMB.Engine.Current_Credits (State), Charge)
               and then (Requests = 0
                         or else Message_Id =
                           Previous_Id + SMB.QWord (Previous_Charge)),
               Label & ": request" & Natural'Image (Requests + 1)
               & " of" & Natural'Image (Amount) & " bytes, charge"
               & SMB.Word'Image (Charge));
            Previous_Id := Message_Id;
            Previous_Charge := Charge;
            SMB.Core_Client.Transfer_Send_Succeeded (Value.all, State, Status);
            SMB.Core_Client.Complete_Write
              (Value.all, State,
               Write_Response
                 (Message_Id, Amount,
                  (if Grants'Length > 0
                   then SMB.Word (Grants (Grants'First + Requests))
                   else 15)),
               Nt_Status, Status);
            Requests := Requests + 1;
            Check (Status = SMB.Ok and then Nt_Status = SMB.Success,
                   Label & ": response " & SMB.Core_Status'Image (Status));
         end;
      end loop;
      Check (SMB.Core_Client.Transfer_Stage_Of (Value.all) =
               SMB.Core_Client.Transfer_Finished
             and then SMB.Core_Client.Transfer_Completed_Of (Value.all) = Total
             and then Requests =
               (if Amounts'Length > 0 then Amounts'Length
                elsif Large_MTU then 2 else 16),
             Label & ": all of it in" & Natural'Image (Requests)
             & " requests");
      Free (Output);
      Free (Value);
      Free (Data);
   end Test_Large_Write;

   --  A WRITE response whose Count is above what the request carried is
   --  refused, with LARGE_MTU or without: the parser takes Counts up to
   --  960 KiB, so for a 64 KiB WRITE the check against the request is what
   --  catches 64 KiB and one.
   procedure Test_Write_Count (Large_MTU : Boolean) is
      Label : constant String :=
        (if Large_MTU then "LARGE_MTU WRITE" else "WRITE without LARGE_MTU");
      Amount : constant Natural := (if Large_MTU then 2 * Credit else Credit);
      State : Engine;
      Token : Handle;
      Data : Bytes_Access := new SMB.Bytes'(0 .. Amount - 1 => 16#4D#);
      Value : Transfer_Access := new SMB.Core_Client.Transfer (Amount);
      Output : Bytes_Access :=
        new SMB.Bytes (0 .. SMB.Core_Wire.Header_Size + 48 + Write_Chunk - 1);
      Used : Natural;
      Status : SMB.Core_Status;
      Nt_Status : SMB.DWord;
   begin
      Shared (State, Large_MTU, 40,
              Maximum_Write => (if Large_MTU then Write_Chunk else Credit));
      Open_Handle (State, Token, SMB.Engine.Read_Write);
      SMB.Core_Client.Start_Write (Value.all, State, Token, 0, Data.all, Status);
      SMB.Core_Client.Prepare_Next (Value.all, State, Output.all, Used, Status);
      Check (Status = SMB.Ok
             and then Natural (SMB.Wire.U32 (Output.all, 64 + 4)) = Amount,
             Label & " Count: the request");
      SMB.Core_Client.Transfer_Send_Succeeded (Value.all, State, Status);
      SMB.Core_Client.Complete_Write
        (Value.all, State,
         Write_Response (SMB.Wire.U64 (Output.all, 24), Amount + 1, 15),
         Nt_Status, Status);
      Check (Status /= SMB.Ok
             and then SMB.Core_Client.Transfer_Stage_Of (Value.all) =
               SMB.Core_Client.Transfer_Failed
             and then SMB.Engine.Current_Phase (State) =
               SMB.Engine.Disconnected,
             Label & ": a Count one above the request: "
             & SMB.Core_Status'Image (Status));
      Free (Output);
      Free (Value);
      Free (Data);
   end Test_Write_Count;

   procedure Run is
   begin
      Test_Counting;
      Test_No_Grant;
      Test_No_Grant_Elsewhere;
      Test_Charges;
      Test_Read_Chunk;
      Test_Large_Read (True);
      Test_Large_Read (False);
      Test_Small_Grants;
      Test_Large_Write (True, "LARGE_MTU WRITE");
      Test_Large_Write (False, "WRITE without LARGE_MTU");
      --  512 KiB from one credit, getting 4, 2, 1 and 1 back: WRITEs of
      --  64, 256, 128 and 64 KiB.
      Test_Large_Write
        (True, "WRITE with small grants", Total => 524_288, Credits => 1,
         Grants => (4, 2, 1, 1), Amounts => (1, 4, 2, 1));
      --  An output that holds 192 KiB of data: WRITEs of 192 KiB, and one
      --  output sized for 64 KiB WRITEs still works with LARGE_MTU.
      Test_Large_Write
        (True, "WRITE into a 192 KiB output", Room => 3 * Credit,
         Amounts => (3, 3, 3, 3, 3, 1));
      Test_Large_Write
        (True, "WRITE into a 64 KiB output", Room => Credit,
         Amounts => (1 .. 16 => 1));
      Test_Write_Count (True);
      Test_Write_Count (False);
      Ada.Text_IO.Put_Line
        ("credits and multi-credit READs and WRITEs:" & Natural'Image (Checks)
         & " checks passed");
   end Run;
end Credit_Tests;
