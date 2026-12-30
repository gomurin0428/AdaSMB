with SMB.Core_Clock;
with SMB.Core_KDC;
with SMB.Core_Kerberos;
with SMB.Core_Negotiate;
with SMB.Core_Preauth;
with SMB.Core_Wire;
with SMB.Engine;
with SMB.KDF;
with SMB.Kerberos_Crypto;
with SMB.Spec.SMB2;

--  The SESSION_SETUP of a Kerberos logon: one request, which brings the
--  ticket, and one response. SMB.Core_KDC writes the token in the one and
--  checks the token in the other. That token brings the session's key, which
--  signs the very response it came in, so SMB.Engine checks the signature
--  afterwards. The session is authenticated only if both agree.
package SMB.Core_Logon is
   pragma SPARK_Mode (On);
   use type SMB.Byte;
   use type SMB.Word;
   use type SMB.DWord;
   use type SMB.QWord;
   use type SMB.Core_KDC.Failure;
   use type SMB.Core_KDC.Stage;
   use type SMB.Core_Negotiate.Cipher_Id;
   use type SMB.Core_Wire.Command_Code;
   use type SMB.Engine.Engine_State;
   use type SMB.Engine.Phase;
   pragma Unevaluated_Use_Of_Old (Allow);

   package KDC renames SMB.Core_KDC;

   Maximum_Token : constant := 65_535;
   Token_Offset : constant := 88;
   subtype Request_Packet is
     SMB.Bytes (0 .. Token_Offset + Maximum_Token - 1);

   --  Writes the request: Packet (0 .. Used - 1). Random must be new each
   --  time, and the caller wipes it: it can become the key of the session.
   --  Clock is the client's time, which may be wrong. Preauth is the
   --  session's preauth integrity hash, for Take_Response. Status is
   --  Resource_Limit if the ticket is too large.
   procedure Put_Request
     (Exchange : in out KDC.Exchange;
      State : in out SMB.Engine.Engine_State;
      Random : SMB.Core_Kerberos.Random_Bytes;
      Clock : SMB.QWord;
      Packet : out Request_Packet;
      Used : out Natural;
      Preauth : out SMB.Core_Preauth.Hash_Value;
      Status : out SMB.Core_Status)
   with
     Pre => KDC.Is_Sound (Exchange)
       and then KDC.Stage_Of (Exchange) = KDC.Logon
       and then KDC.Failure_Of (Exchange) = KDC.None
       and then not KDC.Is_Waiting (Exchange)
       and then Clock < SMB.Core_Clock.Filetime_Limit,
     Post => KDC.Is_Sound (Exchange)
       and then KDC.Stage_Of (Exchange) = KDC.Logon
       and then
         (if Status = SMB.Ok then
            KDC.Is_Waiting (Exchange)
            and then SMB.Engine.Connection_Context_Equivalent
              (State'Old, State)
            and then SMB.Engine.Has_Pending_Request (State)
            and then SMB.Engine.Pending_Command (State) = 1
            and then Used in Token_Offset .. Packet'Length
            --  Every byte but the token's is as the specification says.
            and then SMB.Spec.SMB2.Is_Sync_Header
              (Packet,
               SMB.Spec.SMB2.Request_Header
                 (Command => SMB.Spec.SMB2.Session_Setup,
                  Credit_Charge => 1,
                  Credit_Request =>
                    SMB.Engine.Credit_Request_For
                      (SMB.Engine.Has_Large_MTU (State),
                       SMB.Engine.Current_Credits (State), 1),
                  Flags => 0,
                  Message_Id => SMB.Engine.Next_Request_Id (State)'Old,
                  Tree_Id => SMB.Engine.Current_Tree_Id (State),
                  Session_Id => SMB.Engine.Current_Session_Id (State)))
            and then SMB.Spec.SMB2.Is_Session_Setup_Request
              (Packet (SMB.Core_Wire.Header_Size .. Packet'Last),
               SMB.Spec.SMB2.Client_Session_Setup
                 (SMB.Word (Used - Token_Offset)),
               Packet (Token_Offset .. Used - 1))
            and then
              (if SMB.Engine.Current_Dialect (State) = SMB.SMB2_Dialect_0311
               then Preauth = SMB.Core_Preauth.Updated
                 (SMB.Engine.Current_Preauth (State)'Old,
                  Packet (0 .. Used - 1)))
          else
            State = State'Old
            and then Used = 0
            and then (for all B of Packet => B = 0))
       and then
         (if KDC.Failure_Of (Exchange) /= KDC.None then
            Status = SMB.Resource_Limit);

   --  All of the session key of a finished exchange
   function Whole_Key (Exchange : KDC.Exchange) return SMB.Bytes is
     (KDC.Session_Key (Exchange).Value
        (0 .. SMB.Kerberos_Crypto.Key_Length
                (KDC.Session_Key (Exchange).Kind) - 1))
   with Ghost, Pre => KDC.Stage_Of (Exchange) = KDC.Finished;

   --  The logon has succeeded if Status is Ok and Nt_Status is Success. In
   --  any other case the connection's state is gone, and the reason is the
   --  first of these: Failure_Of (Exchange), Status, Nt_Status. A refusal
   --  carries no signature that could be verified.
   procedure Take_Response
     (Exchange : in out KDC.Exchange;
      State : in out SMB.Engine.Engine_State;
      Packet : SMB.Bytes;
      Preauth : SMB.Core_Preauth.Hash_Value;
      Nt_Status : out SMB.DWord;
      Status : out SMB.Core_Status)
   with
     Pre => KDC.Is_Sound (Exchange)
       and then KDC.Stage_Of (Exchange) = KDC.Logon
       and then KDC.Is_Waiting (Exchange)
       and then Packet'First = 0
       and then Packet'Length <= SMB.Maximum_Frame_Size,
     Post => KDC.Is_Sound (Exchange)
       and then (if Status /= SMB.Ok then Nt_Status = 0)
       and then
         (if Status = SMB.Ok and then Nt_Status = SMB.Success then
            KDC.Stage_Of (Exchange) = KDC.Finished
            and then KDC.Failure_Of (Exchange) = KDC.None
            and then SMB.Engine.Current_Phase (State)'Old =
              SMB.Engine.Negotiated
            and then SMB.Engine.Current_Phase (State) =
              SMB.Engine.Authenticated
            and then SMB.Engine.Same_Connection (State'Old, State)
            and then SMB.Engine.Current_Session_Id (State) =
              SMB.Core_Wire.Encoded_U64 (Packet, 40)
            and then SMB.Engine.Current_Session_Id (State) /= 0
            and then SMB.Engine.Current_Tree_Id (State) =
              SMB.Engine.Current_Tree_Id (State)'Old
            and then not SMB.Engine.Has_Pending_Request (State)
            and then not SMB.Engine.Has_Validated_Response (State)
            --  Every key comes from the exchange's, and nonces start again.
            and then SMB.Engine.Has_Signing_Key (State)
            and then SMB.Engine.Current_Signing_Key (State) =
              SMB.Engine.Short_Key (Whole_Key (Exchange))
            and then SMB.Engine.Has_SMB3_Signing_Key (State) =
              (SMB.Engine.Current_Dialect (State) = SMB.SMB2_Dialect_0311)
            and then
              (if SMB.Engine.Has_SMB3_Signing_Key (State) then
                 SMB.Engine.Current_SMB3_Signing_Key (State) =
                   SMB.KDF.Derive
                     (SMB.Engine.Short_Key (Whole_Key (Exchange)),
                      SMB.KDF.Signing, Preauth))
            --  With a cipher, everything after this is encrypted.
            and then SMB.Engine.Is_Encrypting (State) =
              (SMB.Engine.Current_Dialect (State) = SMB.SMB2_Dialect_0311
               and then SMB.Engine.Current_Cipher (State) /=
                 SMB.Core_Negotiate.No_Cipher)
            and then
              (if SMB.Engine.Is_Encrypting (State) then
                 SMB.Engine.Current_Encryption_Key (State) =
                   SMB.Engine.Cipher_Key
                     (Whole_Key (Exchange), SMB.KDF.Encryption, Preauth,
                      SMB.Engine.Current_Cipher (State))
                 and then SMB.Engine.Current_Decryption_Key (State) =
                   SMB.Engine.Cipher_Key
                     (Whole_Key (Exchange), SMB.KDF.Decryption, Preauth,
                      SMB.Engine.Current_Cipher (State))
                 and then SMB.Engine.Next_Nonce (State) = 1)
          else SMB.Engine.Is_Invalid (State));
end SMB.Core_Logon;
