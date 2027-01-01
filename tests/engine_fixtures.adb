with SMB.AES;
with SMB.Core_Transform;
with SMB.Core_Wire;
with SMB.KDF;

package body Engine_Fixtures is
   use type SMB.DWord;
   use type SMB.Core_Negotiate.Cipher_Id;
   use type SMB.Core_Negotiate.Signing_Id;

   --  The preauth integrity hash of the SMB 3.1.1 sessions, and the key that
   --  they sign with
   Preauth : constant SMB.Core_Preauth.Hash_Value := (others => 16#77#);
   SMB3_Key : constant SMB.AES.Key_128 :=
     SMB.KDF.Derive (Key, SMB.KDF.Signing, Preauth);

   procedure Assert (Condition : Boolean; Message : String) is
   begin
      if not Condition then
         raise Program_Error with Message;
      end if;
   end Assert;

   procedure Setup_Share
     (State : in out SMB.Engine.Engine_State;
      Message_Id : out SMB.QWord;
      Expected : out SMB.Engine.Request_Expectation;
      Status : out SMB.Core_Status;
      Stop_At : Fixture_Stage := Shared;
      Session : SMB.QWord := Session_Id;
      Reconnect : Boolean := False;
      Maximum_Read, Maximum_Write : Natural := 65_536;
      Large_MTU : Boolean := False;
      Credits : SMB.Word := 1) is
   begin
      Message_Id := 0;
      Expected := (others => <>);
      SMB.Engine.Invalidate (State, Status);
      Assert (Status = SMB.Ok, "async fixture reset");
      if not Reconnect then
         SMB.Engine.Initialize (State, Status);
         Assert (Status = SMB.Ok, "async fixture engine initialization");
      end if;
      SMB.Engine.Mark_Connected (State, Status);
      Assert (Status = SMB.Ok, "async fixture transport connection");
      if Stop_At = Connected then
         return;
      end if;
      declare
         Packet : SMB.Bytes (0 .. 127) := (others => 0);
         Nt_Status : SMB.DWord;
      begin
         SMB.Engine.Begin_Request
           (State, 0, False, False, Message_Id, Expected, Status);
         Assert (Status = SMB.Ok, "async fixture negotiate request");
         SMB.Wire.Initialize_Header
           (Packet, 0, Message_Id, 0, 0, Credit => Credits);
         SMB.Wire.Put_U32 (Packet, 16, 1);
         Packet (64) := 65;
         Packet (66) := 1;
         Packet (68) := 16#10#;
         Packet (69) := 2;
         SMB.Wire.Put_U32 (Packet, 88, (if Large_MTU then 4 else 0));
         SMB.Wire.Put_U32 (Packet, 96, SMB.DWord (Maximum_Read));
         SMB.Wire.Put_U32 (Packet, 100, SMB.DWord (Maximum_Write));
         SMB.Engine.Accept_Response (State, Packet, Nt_Status, Status);
      end;
      Assert
        (Status = SMB.Ok,
         "async fixture negotiate response: " & SMB.Core_Status'Image (Status));
      SMB.Engine.Mark_Negotiated
        (State, Maximum_Read, Maximum_Write, SMB.Core_Negotiate.No_Cipher,
         SMB.Core_Negotiate.AES_CMAC, SMB.Core_Preauth.Initial, Status);
      Assert (Status = SMB.Ok, "async fixture negotiation state");
      if Stop_At = Negotiated then
         return;
      end if;
      declare
         Packet : SMB.Bytes (0 .. 71) := (others => 0);
         Nt_Status : SMB.DWord;
      begin
         SMB.Engine.Begin_Request
           (State, 1, False, False, Message_Id, Expected, Status);
         Assert (Status = SMB.Ok, "async fixture challenge request");
         SMB.Wire.Initialize_Header
           (Packet, 1, Message_Id, 0, Session, Credit => Credits);
         SMB.Wire.Put_U32 (Packet, 16, 1);
         SMB.Wire.Put_U32 (Packet, 8, SMB.Status_More_Processing_Required);
         Packet (64) := 9;
         SMB.Engine.Accept_Response (State, Packet, Nt_Status, Status);
         Assert
           (Status = SMB.Ok
            and then Nt_Status = SMB.Status_More_Processing_Required,
            "async fixture challenge response");
         SMB.Engine.Install_Session_Key (State, Session, Key, Status);
         Assert (Status = SMB.Ok, "async fixture signing key");
      end;
      if Stop_At = Keyed then
         return;
      end if;
      declare
         Packet : SMB.Bytes (0 .. 100) := (others => 0);
         Nt_Status : SMB.DWord;
      begin
         SMB.Engine.Begin_Request
           (State, 1, False, True, Message_Id, Expected, Status);
         Assert (Status = SMB.Ok, "async fixture authenticate request");
         SMB.Wire.Initialize_Header
           (Packet, 1, Message_Id, 0, Session, Credit => Credits);
         SMB.Wire.Put_U32 (Packet, 16, 9);
         Packet (64) := 9;
         SMB.Wire.Put_U16 (Packet, 68, 72);
         SMB.Wire.Put_U16 (Packet, 70, Final_Token'Length);
         for Index in Final_Token'Range loop
            Packet (72 + Index) := Final_Token (Index);
         end loop;
         SMB.Wire.Sign (Packet, Key);
         SMB.Engine.Accept_Response (State, Packet, Nt_Status, Status);
         Assert
           (Status = SMB.Ok,
            "async fixture signed authentication: "
            & SMB.Core_Status'Image (Status));
         SMB.Engine.Mark_Authenticated (State, Status);
         Assert (Status = SMB.Ok, "async fixture authenticated state");
      end;
      if Stop_At = Authenticated then
         return;
      end if;
      declare
         Packet : SMB.Bytes (0 .. 79) := (others => 0);
         Nt_Status : SMB.DWord;
      begin
         SMB.Engine.Begin_Request
           (State, 3, True, True, Message_Id, Expected, Status);
         Assert (Status = SMB.Ok, "async fixture tree request");
         SMB.Wire.Initialize_Header
           (Packet, 3, Message_Id, Tree_Id, Session, Credit => Credits);
         SMB.Wire.Put_U32 (Packet, 16, 9);
         Packet (64) := 16;
         Packet (66) := 1;
         SMB.Wire.Sign (Packet, Key);
         SMB.Engine.Accept_Response (State, Packet, Nt_Status, Status);
         Assert (Status = SMB.Ok, "async fixture signed tree response");
         SMB.Engine.Mark_Share_Connected (State, Tree_Id, Status);
         Assert (Status = SMB.Ok, "async fixture share state");
      end;
   end Setup_Share;

   procedure Negotiate
     (State : in out SMB.Engine.Engine_State;
      Dialect : SMB.Word;
      Cipher : SMB.Core_Negotiate.Cipher_Id;
      Signing : SMB.Core_Negotiate.SMB3_Signing_Id;
      Preauth : SMB.Core_Preauth.Hash_Value;
      Maximum_Read, Maximum_Write : Natural := 65_536;
      Large_MTU : Boolean := False)
   is
      Packet : SMB.Bytes (0 .. 127) := (others => 0);
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      Nt_Status : SMB.DWord;
      Status : SMB.Core_Status;
   begin
      SMB.Engine.Invalidate (State, Status);
      SMB.Engine.Initialize (State, Status);
      SMB.Engine.Mark_Connected (State, Status);
      SMB.Engine.Begin_Request
        (State, 0, False, False, Message_Id, Expected, Status);
      SMB.Wire.Initialize_Header (Packet, 0, Message_Id);
      SMB.Wire.Put_U32 (Packet, 16, 1);
      Packet (64) := 65;
      Packet (66) := 1;
      SMB.Wire.Put_U16 (Packet, 68, Dialect);
      SMB.Wire.Put_U32 (Packet, 88, (if Large_MTU then 4 else 0));
      SMB.Wire.Put_U32 (Packet, 96, SMB.DWord (Maximum_Read));
      SMB.Wire.Put_U32 (Packet, 100, SMB.DWord (Maximum_Write));
      SMB.Engine.Accept_Response (State, Packet, Nt_Status, Status);
      Assert (Status = SMB.Ok, "fixture negotiate response");
      SMB.Engine.Mark_Negotiated
        (State, Maximum_Read, Maximum_Write, Cipher, Signing, Preauth,
         Status);
      Assert (Status = SMB.Ok, "fixture negotiated");
   end Negotiate;

   function Sealed
     (State : SMB.Engine.Engine_State; Plain : SMB.Bytes) return SMB.Bytes
   is
      Cipher : constant SMB.Core_Transform.AEAD_Cipher :=
        SMB.Engine.Current_Cipher (State);
      Whole_Key : constant SMB.Bytes :=
        SMB.Bytes (SMB.Engine.Current_Decryption_Key (State));
      Frame : SMB.Bytes
        (0 .. SMB.Core_Transform.Header_Size + Plain'Length - 1);
      Used : Natural;
      Status : SMB.Core_Status;
   begin
      SMB.Core_Transform.Seal
        (Cipher,
         Whole_Key
           (Whole_Key'First .. Whole_Key'First
              + SMB.Core_Transform.Key_Length (Cipher) - 1),
         SMB.Core_Transform.Counter_Nonce (16#5E5E#), Session_Id, Plain,
         Frame, Used, Status);
      Assert (Status = SMB.Ok and then Used = Frame'Length,
              "fixture sealed response");
      return Frame;
   end Sealed;

   procedure Sign_Response
     (State : SMB.Engine.Engine_State; Packet : in out SMB.Bytes)
   is
      Status : SMB.Core_Status;
   begin
      SMB.Wire.Put_U32 (Packet, 16, SMB.Wire.U32 (Packet, 16) or 9);
      if SMB.Engine.Current_Signing (State) = SMB.Core_Negotiate.HMAC_SHA256
      then
         SMB.Wire.Sign (Packet, Key);
      else
         SMB.Core_Wire.Sign_SMB3
           (Packet, SMB3_Key, SMB.Engine.Current_Signing (State), Status);
         Assert (Status = SMB.Ok, "fixture signed response");
      end if;
   end Sign_Response;

   function Has_Right_Signature
     (State : SMB.Engine.Engine_State; Packet : SMB.Bytes) return Boolean
   is
      Is_Valid : Boolean;
      Status : SMB.Core_Status;
   begin
      if SMB.Engine.Current_Signing (State) = SMB.Core_Negotiate.HMAC_SHA256
      then
         return SMB.Wire.Verify_Signature (Packet, Key);
      end if;
      SMB.Core_Wire.Verify_Signature_SMB3
        (Packet, SMB3_Key, SMB.Engine.Current_Signing (State), Is_Valid,
         Status);
      return Status = SMB.Ok and then Is_Valid;
   end Has_Right_Signature;

   --  Accepts Packet, a response signed for SMB 2.1, as the server of the
   --  session would send it.
   procedure Accept_Answer
     (State : in out SMB.Engine.Engine_State; Packet : SMB.Bytes)
   is
      Nt_Status : SMB.DWord;
      Status : SMB.Core_Status;
   begin
      if SMB.Engine.Is_Encrypting (State) then
         declare
            Plain : SMB.Bytes (0 .. Packet'Length - 1) := Packet;
            Frame : SMB.Bytes
              (0 .. SMB.Core_Transform.Header_Size + Packet'Length - 1);
         begin
            SMB.Wire.Put_U32 (Plain, 16, 1);
            Plain (48 .. 63) := (others => 0);
            Frame := Sealed (State, Plain);
            SMB.Engine.Unwrap_Response (State, Frame, Status);
            Assert (Status = SMB.Ok, "fixture opened response");
            SMB.Engine.Accept_Response
              (State, Frame (SMB.Core_Transform.Header_Size .. Frame'Last),
               Nt_Status, Status);
         end;
      else
         declare
            Signed : SMB.Bytes (0 .. Packet'Length - 1) := Packet;
         begin
            Sign_Response (State, Signed);
            SMB.Engine.Accept_Response (State, Signed, Nt_Status, Status);
         end;
      end if;
      Assert (Status = SMB.Ok,
              "fixture response: " & SMB.Core_Status'Image (Status));
   end Accept_Answer;

   procedure Setup_SMB3_Share
     (State : in out SMB.Engine.Engine_State;
      Cipher : SMB.Core_Negotiate.Cipher_Id;
      Stop_At : Fixture_Stage := Shared;
      Credits : SMB.Word := 1;
      Signing : SMB.Core_Negotiate.SMB3_Signing_Id :=
        SMB.Core_Negotiate.AES_CMAC;
      Maximum_Read, Maximum_Write : Natural := 65_536;
      Large_MTU : Boolean := False)
   is
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      Status : SMB.Core_Status;
   begin
      Negotiate (State, SMB.SMB2_Dialect_0311, Cipher, Signing, Preauth,
                 Maximum_Read, Maximum_Write, Large_MTU);
      SMB.Engine.Begin_Request
        (State, 1, False, False, Message_Id, Expected, Status);
      Assert (Status = SMB.Ok, "fixture logon request");
      declare
         Packet : SMB.Bytes (0 .. 74) := (others => 0);
      begin
         SMB.Wire.Initialize_Header
           (Packet, 1, Message_Id, 0, Session_Id, Credit => Credits);
         SMB.Wire.Put_U32 (Packet, 16, 9);
         Packet (64) := 9;
         Packet (68) := 72;
         Packet (70) := 3;
         Packet (72 .. 74) := (1, 2, 3);
         SMB.Core_Wire.Sign_SMB3 (Packet, SMB3_Key, Signing, Status);
         SMB.Engine.Accept_Logon (State, Packet, Key, Preauth, Status);
      end;
      Assert
        (Status = SMB.Ok
         and then SMB.Engine.Is_Encrypting (State) =
           (Cipher /= SMB.Core_Negotiate.No_Cipher),
         "fixture SMB 3.1.1 session");
      if Stop_At /= Shared then
         return;
      end if;
      SMB.Engine.Begin_Request
        (State, 3, True, True, Message_Id, Expected, Status);
      Assert (Status = SMB.Ok, "fixture SMB 3.1.1 tree request");
      declare
         Packet : SMB.Bytes (0 .. 79) := (others => 0);
      begin
         SMB.Wire.Initialize_Header
           (Packet, 3, Message_Id, Tree_Id, Session_Id, Credit => Credits);
         Packet (64) := 16;
         Packet (66) := 1;
         Accept_Answer (State, Packet);
      end;
      SMB.Engine.Mark_Share_Connected (State, Tree_Id, Status);
      Assert (Status = SMB.Ok, "fixture SMB 3.1.1 share");
   end Setup_SMB3_Share;

   function Signed_Response
     (Command : SMB.Wire.Command_Code;
      Message_Id : SMB.QWord;
      Last : Natural;
      Structure : SMB.Word;
      Body_Bytes : SMB.Bytes := (1 .. 0 => 0);
      Session : SMB.QWord := Session_Id;
      Tree : SMB.DWord := Tree_Id) return SMB.Bytes
   is
      Packet : SMB.Bytes (0 .. Last) := (others => 0);
   begin
      SMB.Wire.Initialize_Header (Packet, Command, Message_Id, Tree, Session);
      SMB.Wire.Put_U32 (Packet, 16, 9);
      SMB.Wire.Put_U16 (Packet, 64, Structure);
      for Index in Body_Bytes'Range loop
         Packet (66 + Index - Body_Bytes'First) := Body_Bytes (Index);
      end loop;
      SMB.Wire.Sign (Packet, Key);
      return Packet;
   end Signed_Response;

   procedure Open_Handle
     (State : in out SMB.Engine.Engine_State;
      Token : out SMB.Engine.Handle_Token;
      Access_Mode : SMB.Engine.Access_Kind := SMB.Engine.Read_Only;
      Directory : Boolean := False;
      Id : SMB.Bytes := File_Id)
   is
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      Status : SMB.Core_Status;
      Body_Bytes : SMB.Bytes (66 .. 143) := (others => 0);
   begin
      SMB.Engine.Begin_Request
        (State, 5, True, True, Message_Id, Expected, Status);
      Assert (Status = SMB.Ok, "CREATE request for a handle");
      Body_Bytes (128 .. 143) := Id;
      Accept_Answer
        (State,
         Signed_Response
           (5, Message_Id, 151, 89, Body_Bytes,
            Tree => SMB.Engine.Current_Tree_Id (State)));
      SMB.Engine.Register_Handle
        (State, Id, Access_Mode, Directory, Token, Status);
      Assert (Status = SMB.Ok, "register the handle");
   end Open_Handle;

   procedure Close_Open_Handle
     (State : in out SMB.Engine.Engine_State;
      Token : SMB.Engine.Handle_Token)
   is
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      Status : SMB.Core_Status;
   begin
      SMB.Engine.Begin_Request
        (State, 6, True, True, Message_Id, Expected, Status,
         Close_Token => Token);
      Assert (Status = SMB.Ok, "CLOSE request for the handle");
      Accept_Answer
        (State,
         Signed_Response
           (6, Message_Id, 123, 60,
            Tree => SMB.Engine.Current_Tree_Id (State)));
      SMB.Engine.Close_Handle (State, Token, Status, Close_Token => Token);
      Assert (Status = SMB.Ok, "close the handle");
   end Close_Open_Handle;
end Engine_Fixtures;
