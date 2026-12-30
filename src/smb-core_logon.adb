with SMB.Core_Protocol;
with SMB.Core_Request;
with SMB.Kerberos_Crypto;

package body SMB.Core_Logon is
   pragma SPARK_Mode (On);

   --  A request with the token Token has it at Token_Offset.
   procedure Lemma_Token_Inside (Packet : Request_Packet; Token : SMB.Bytes)
   with Ghost,
     Pre => Token'Length <= Maximum_Token
       and then SMB.Spec.SMB2.Is_Session_Setup_Request
         (Packet (SMB.Core_Wire.Header_Size .. Packet'Last),
          SMB.Spec.SMB2.Client_Session_Setup (SMB.Word (Token'Length)),
          Token),
     Post => SMB.Spec.SMB2.Is_Session_Setup_Request
       (Packet (SMB.Core_Wire.Header_Size .. Packet'Last),
        SMB.Spec.SMB2.Client_Session_Setup (SMB.Word (Token'Length)),
        Packet (Token_Offset .. Token_Offset + Token'Length - 1))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         SMB.Spec.SMB2.Is_Session_Setup_Request);
   begin
      null;
   end Lemma_Token_Inside;

   procedure Put_Request
     (Exchange : in out KDC.Exchange;
      State : in out SMB.Engine.Engine_State;
      Random : SMB.Core_Kerberos.Random_Bytes;
      Clock : SMB.QWord;
      Packet : out Request_Packet;
      Used : out Natural;
      Preauth : out SMB.Core_Preauth.Hash_Value;
      Status : out SMB.Core_Status)
   is
      Token : SMB.Bytes (0 .. Maximum_Token - 1) := (others => 0);
      First : Natural;
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
   begin
      Packet := (others => 0);
      Used := 0;
      Preauth := SMB.Engine.Current_Preauth (State);
      KDC.Put_Request (Exchange, Random, Clock, Token, First);
      if KDC.Failure_Of (Exchange) /= KDC.None then
         Status := SMB.Resource_Limit;
         return;
      end if;
      SMB.Engine.Begin_Request
        (State, 1, False, False, Message_Id, Expected, Status);
      if Status /= SMB.Ok then
         return;
      end if;
      SMB.Core_Request.Prepare_Header (Packet, Expected, Status);
      pragma Assert (Status = SMB.Ok);
      SMB.Core_Protocol.Build_Session_Setup
        (Token (First .. Token'Last),
         Packet (SMB.Core_Wire.Header_Size .. Packet'Last), Used, Status);
      pragma Assert (Status = SMB.Ok);
      Lemma_Token_Inside (Packet, Token (First .. Token'Last));
      Used := SMB.Core_Wire.Header_Size + Used;
      --  The final response is not part of the hash (MS-SMB2 3.2.5.3.1).
      if SMB.Engine.Current_Dialect (State) = SMB.SMB2_Dialect_0311 then
         SMB.Core_Preauth.Update (Preauth, Packet (0 .. Used - 1));
      end if;
   end Put_Request;

   --  Ends the session for good, whatever the reason.
   procedure Give_Up (State : in out SMB.Engine.Engine_State)
   with Post =>
     SMB.Engine.Current_Phase (State) = SMB.Engine.Disconnected
     and then not SMB.Engine.Has_Signing_Key (State)
     and then SMB.Engine.Signing_Key_Is_Zero (State)
     and then SMB.Engine.Current_Session_Id (State) = 0
     and then not SMB.Engine.Has_Pending_Request (State)
     and then not SMB.Engine.Has_Validated_Response (State)
   is
      Ignored : SMB.Core_Status;
   begin
      SMB.Engine.Invalidate (State, Ignored);
   end Give_Up;

   procedure Erase (Data : out SMB.Bytes)
   with Post => (for all B of Data => B = 0)
   is
   begin
      Data := (others => 0);
   end Erase;

   procedure Take_Response
     (Exchange : in out KDC.Exchange;
      State : in out SMB.Engine.Engine_State;
      Packet : SMB.Bytes;
      Preauth : SMB.Core_Preauth.Hash_Value;
      Nt_Status : out SMB.DWord;
      Status : out SMB.Core_Status)
   is
      Info : SMB.Core_Protocol.Response_Info;
      Key : SMB.Kerberos_Crypto.Protocol_Key;
   begin
      SMB.Engine.Read_Logon_Response (State, Packet, Nt_Status, Info, Status);
      if Status /= SMB.Ok then
         Give_Up (State);
         Nt_Status := 0;
         return;
      elsif Nt_Status not in
        SMB.Success | SMB.Status_More_Processing_Required
      then
         Give_Up (State);
         return;
      end if;
      --  The time matters to the KDC's answers only.
      KDC.Take_Answer
        (Exchange,
         Packet (Info.Data_Offset .. Info.Data_Offset + Info.Data_Length - 1),
         Clock => 0);
      if Nt_Status /= SMB.Success
        and then KDC.Failure_Of (Exchange) /= KDC.None
      then
         Give_Up (State);
         return;
      elsif Nt_Status /= SMB.Success
        or else KDC.Failure_Of (Exchange) /= KDC.None
      then
         --  The status and the token contradict each other.
         Give_Up (State);
         Nt_Status := 0;
         Status := SMB.Invalid_Protocol;
         return;
      end if;
      Key := KDC.Session_Key (Exchange);
      SMB.Engine.Accept_Logon
        (State, Packet,
         Key.Value (0 .. SMB.Kerberos_Crypto.Key_Length (Key.Kind) - 1),
         Preauth, Status);
      Erase (Key.Value);
      if Status /= SMB.Ok then
         Nt_Status := 0;
      end if;
   end Take_Response;
end SMB.Core_Logon;
