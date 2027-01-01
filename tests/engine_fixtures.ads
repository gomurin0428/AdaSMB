with SMB;
with SMB.Core_Negotiate;
with SMB.Core_Preauth;
with SMB.Engine;
with SMB.Wire;

--  An engine taken through NEGOTIATE, SESSION_SETUP and TREE_CONNECT with
--  hand-built responses, and signed responses to its requests.
package Engine_Fixtures is
   use type SMB.Core_Status;

   Session_Id : constant SMB.QWord := 16#8123_4567_89AB_CDEF#;
   Tree_Id : constant SMB.DWord := 16#1020_3040#;
   Key : constant SMB.Bytes (0 .. 15) :=
     (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
   File_Id : constant SMB.Bytes (0 .. 15) := (others => 16#3C#);
   --  The server's final SPNEGO token, with the MIC for Key.
   Final_Token : constant SMB.Bytes (0 .. 28) :=
     (16#A1#, 16#1B#, 16#30#, 16#19#,
      16#A0#, 16#03#, 16#0A#, 16#01#, 0,
      16#A3#, 16#12#, 16#04#, 16#10#,
      1, 0, 0, 0, 16#0A#, 16#FB#, 16#34#, 16#90#,
      16#3A#, 16#3E#, 16#4E#, 16#54#, 0, 0, 0, 0);

   procedure Assert (Condition : Boolean; Message : String);

   --  How far Setup_Share takes the engine.
   type Fixture_Stage is (Connected, Negotiated, Keyed, Authenticated, Shared);

   --  Reconnect keeps the engine's owner, so its epoch moves past zero.
   --  Large_MTU sets SMB2_GLOBAL_CAP_LARGE_MTU in the NEGOTIATE response,
   --  and each of the fixture's responses grants Credits.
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
      Credits : SMB.Word := 1);

   --  A new engine that has negotiated this and nothing more. The next
   --  request has the message id 1.
   procedure Negotiate
     (State : in out SMB.Engine.Engine_State;
      Dialect : SMB.Word;
      Cipher : SMB.Core_Negotiate.Cipher_Id;
      Signing : SMB.Core_Negotiate.SMB3_Signing_Id;
      Preauth : SMB.Core_Preauth.Hash_Value;
      Maximum_Read, Maximum_Write : Natural := 65_536;
      Large_MTU : Boolean := False);

   --  An SMB 3.1.1 session after a logon in one round. It encrypts, or with
   --  No_Cipher it only signs. It stops at Authenticated or Shared. The
   --  responses to the logon and to TREE_CONNECT grant Credits each.
   procedure Setup_SMB3_Share
     (State : in out SMB.Engine.Engine_State;
      Cipher : SMB.Core_Negotiate.Cipher_Id;
      Stop_At : Fixture_Stage := Shared;
      Credits : SMB.Word := 1;
      Signing : SMB.Core_Negotiate.SMB3_Signing_Id :=
        SMB.Core_Negotiate.AES_CMAC;
      Maximum_Read, Maximum_Write : Natural := 65_536;
      Large_MTU : Boolean := False);

   --  Plain, an unsigned response, as the server of a session that encrypts
   --  sends it
   function Sealed
     (State : SMB.Engine.Engine_State; Plain : SMB.Bytes) return SMB.Bytes;

   --  Signs Packet, a response, as the server of the session does.
   procedure Sign_Response
     (State : SMB.Engine.Engine_State; Packet : in out SMB.Bytes);

   --  Whether Packet, a request, has the signature that the server of the
   --  session wants
   function Has_Right_Signature
     (State : SMB.Engine.Engine_State; Packet : SMB.Bytes) return Boolean;

   --  A signed response to the pending request: header, structure size, and
   --  Body_Bytes written from offset 66.
   function Signed_Response
     (Command : SMB.Wire.Command_Code;
      Message_Id : SMB.QWord;
      Last : Natural;
      Structure : SMB.Word;
      Body_Bytes : SMB.Bytes := (1 .. 0 => 0);
      Session : SMB.QWord := Session_Id;
      Tree : SMB.DWord := Tree_Id) return SMB.Bytes;

   --  CREATE a file with this FileId and register it, in any of these
   --  sessions, on the current share.
   procedure Open_Handle
     (State : in out SMB.Engine.Engine_State;
      Token : out SMB.Engine.Handle_Token;
      Access_Mode : SMB.Engine.Access_Kind := SMB.Engine.Read_Only;
      Directory : Boolean := False;
      Id : SMB.Bytes := File_Id)
   with Pre => Id'Length = 16;

   procedure Close_Open_Handle
     (State : in out SMB.Engine.Engine_State;
      Token : SMB.Engine.Handle_Token);
end Engine_Fixtures;
