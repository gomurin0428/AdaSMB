with SMB.AES;
with SMB.Core_Negotiate;
with SMB.Core_Preauth;
with SMB.Core_Transform;
with SMB.Core_Wire;
with SMB.Core_Protocol;
with SMB.KDF;
with SMB.Core_NTLM;
with SMB.Crypto;

package SMB.Engine
  with SPARK_Mode,
       Abstract_State => Identity_Registry,
       Initializes => Identity_Registry
is
   use type SMB.Byte;
   use type SMB.Word;
   use type SMB.Core_Negotiate.Cipher_Id;
   use type SMB.Core_Negotiate.Signing_Id;
   use type SMB.Core_Wire.Command_Code;
   use type SMB.DWord;
   use type SMB.QWord;
   pragma Unevaluated_Use_Of_Old (Allow);

   Maximum_Handles : constant := 256;
   --  The most shares connected at a time.
   Maximum_Shares : constant := 64;
   --  The most requests in flight, with the pending one.
   Maximum_In_Flight : constant := 32;
   --  The most credits counted as on hand, and up to how many a request asks
   --  to have the rest filled up, besides what it costs itself. A server may
   --  grant more or fewer.
   Maximum_Credits : constant := 8_192;
   Credit_Target : constant := 128;

   --  Share_Connected: one of the connected shares is the current one. In
   --  the phase Authenticated none is, but some can be connected.
   type Phase is
     (Disconnected, Transport_Connected, Negotiated, Authenticated,
      Share_Connected);
   type Access_Kind is (Read_Only, Write_Only, Read_Write);

   subtype Handle_Slot is Natural range 0 .. Maximum_Handles - 1;
   type Handle_Token is record
      Owner : SMB.QWord := 0;
      Epoch : SMB.QWord := 0;
      Ticket : SMB.QWord := 0;
   end record;

   --  A share from its TREE_CONNECT to its TREE_DISCONNECT. No other share
   --  ever gets the same token.
   type Share_Token is record
      Owner : SMB.QWord := 0;
      Epoch : SMB.QWord := 0;
      Ticket : SMB.QWord := 0;
   end record;

   type Request_Expectation is record
      Command : SMB.Core_Wire.Command_Code := 0;
      Message_Id : SMB.QWord := 0;
      Tree_Id : SMB.DWord := 0;
      Session_Id : SMB.QWord := 0;
      Match_Tree : Boolean := False;
      Match_Session : Boolean := False;
      --  Request_Signed: the request has the signed flag and a signature.
      --  Signed: so must its response, unless it comes encrypted.
      Request_Signed : Boolean := False;
      Signed : Boolean := False;
      Request_Amount : Natural := 0;
      Close_Token : Handle_Token := (others => 0);
      --  The header's CreditCharge and CreditRequest.
      Credit_Charge : SMB.Word := 1;
      Credit_Request : SMB.Word := 1;
   end record;

   --  The CreditRequest of a request that costs Charge credits and leaves
   --  Remaining on hand: what it costs and what Remaining lacks to
   --  Credit_Target, or one if it lacks nothing.
   function Credit_Request_For
     (Remaining : Natural;
      Charge : SMB.Word) return SMB.Word is
     (if Remaining >= Credit_Target then 1
      else Charge + SMB.Word (Credit_Target - Remaining))
   with Pre => Charge <= SMB.Core_Protocol.Maximum_Credit_Charge;

   --  The credits on hand once Response has added what it grants, its
   --  CreditResponse, to Before.
   function Credits_After
     (Before : Natural;
      Response : SMB.Bytes) return Natural is
     (Natural'Min
        (Maximum_Credits,
         Before + Natural (SMB.Core_Wire.Encoded_U16 (Response, 14))))
   with Pre => Before <= Maximum_Credits
     and then Response'Length in
       SMB.Core_Wire.Header_Size .. SMB.Maximum_Frame_Size;

   type Engine_State is private;

   --  The same files are open and the same shares are connected. If both
   --  states have a current share, it is the same one.
   function Handle_Table_Equivalent
     (Left, Right : Engine_State) return Boolean
   with Ghost;

   --  The same, but for the file with Except_Ticket and files that Right has
   --  in addition.
   function Other_Handles_Preserved
     (Left, Right : Engine_State;
      Except_Ticket : SMB.QWord := 0) return Boolean
   with Ghost;

   --  The same shares are connected, and the same files are open on them.
   --  This leaves out the share with the TreeId Except and its files, and
   --  which share is the current one.
   function Other_Shares_Preserved
     (Left, Right : Engine_State; Except : SMB.DWord) return Boolean
   with Ghost;

   function Current_Phase (State : Engine_State) return Phase;
   function Current_Session_Id (State : Engine_State) return SMB.QWord;

   --  Requests are for the current share. It stays the current one as long
   --  as one of them waits for its response, or a response for its use. A
   --  file belongs to the share that was the current one when it was opened,
   --  and no request for it goes out while another share is the current one.
   function Current_Share (State : Engine_State) return Share_Token
   with Post =>
     (if Current_Phase (State) = Share_Connected
      then Is_Connected (State, Current_Share'Result)
      else Current_Share'Result = Share_Token'(others => 0));
   --  The TreeId of the current share. No two connected shares have the
   --  same.
   function Current_Tree_Id (State : Engine_State) return SMB.DWord
   with Post =>
     (if Current_Phase (State) = Share_Connected
      then Current_Tree_Id'Result /= 0
        and then Has_Tree_Id (State, Current_Tree_Id'Result)
      else Current_Tree_Id'Result = 0);
   function Is_Connected
     (State : Engine_State; Share : Share_Token) return Boolean;
   --  Whether a connected share has this TreeId.
   function Has_Tree_Id
     (State : Engine_State; Tree_Id : SMB.DWord) return Boolean
   with Ghost;
   --  Whether files can be opened on the current share: it is not one of
   --  named pipes or a printer, and if the server wants it encrypted, the
   --  session is. Otherwise only a TREE_DISCONNECT or a LOGOFF can begin.
   function Can_Open_Files (State : Engine_State) return Boolean;
   --  The file in this slot, if it belongs to the current share, or zeros.
   function Open_File_At
     (State : Engine_State; Slot : Handle_Slot) return Handle_Token
   with
     Post =>
       (if Open_File_At'Result.Ticket /= 0
        then Valid_Handle (State, Open_File_At'Result, False, False)
        else Open_File_At'Result = Handle_Token'(others => 0));
   function Is_Share_Empty (State : Engine_State) return Boolean is
     (for all Slot in Handle_Slot => Open_File_At (State, Slot).Ticket = 0)
   with Ghost;
   --  Each open file of the current share has a slot. So the share has no
   --  files if Is_Share_Empty.
   procedure Lemma_File_Has_Slot
     (State : Engine_State; Token : Handle_Token)
   with Ghost,
     Pre => Valid_Handle (State, Token, False, False),
     Post =>
       (for some Slot in Handle_Slot => Open_File_At (State, Slot) = Token)
       and then not Is_Share_Empty (State);
   --  The current share of After is new and has no files. The others are as
   --  before, but for one that had its TreeId, which is gone.
   function Is_Share_Added (Before, After : Engine_State) return Boolean is
     (Current_Phase (After) = Share_Connected
      and then not Is_Connected (Before, Current_Share (After))
      and then Is_Share_Empty (After)
      and then Other_Shares_Preserved
        (Before, After, Except => Current_Tree_Id (After)))
   with Ghost;
   --  The current share of Before is gone with its files. The others are as
   --  before.
   function Is_Share_Removed (Before, After : Engine_State) return Boolean is
     (not Has_Tree_Id (After, Current_Tree_Id (Before))
      and then Other_Shares_Preserved
        (Before, After, Except => Current_Tree_Id (Before)))
   with Ghost;

   function Current_Max_Read (State : Engine_State) return Natural;
   function Current_Max_Write (State : Engine_State) return Natural;
   --  Whether negotiation granted SMB2_GLOBAL_CAP_LARGE_MTU, and the
   --  credits the server has granted that no request has spent yet.
   function Has_Large_MTU (State : Engine_State) return Boolean;
   function Current_Credits (State : Engine_State) return Natural
   with Post => Current_Credits'Result <= Maximum_Credits;
   function Current_Async_Id (State : Engine_State) return SMB.QWord;
   function Has_Open_Handles (State : Engine_State) return Boolean;
   function Has_Pending_Request (State : Engine_State) return Boolean;
   --  The requests in flight are READs and WRITEs that have been sent and
   --  parked, each until its response comes. Their MessageIds differ, also
   --  from the pending request's, and no later request gets one of them.
   function Has_Requests_In_Flight (State : Engine_State) return Boolean;
   function Is_In_Flight
     (State : Engine_State; Message_Id : SMB.QWord) return Boolean
   with Ghost,
     Post =>
       (if Is_In_Flight'Result then
          Has_Requests_In_Flight (State)
          and then Message_Id < Next_Request_Id (State)
          and then
            (if Has_Pending_Request (State)
             then Message_Id /= Pending_Request (State).Message_Id));
   --  Whether the request in flight with Expected's MessageId is Expected,
   --  and Async_Id the AsyncId from its interim response, or zero.
   function Request_In_Flight_Matches
     (State : Engine_State;
      Expected : Request_Expectation;
      Async_Id : SMB.QWord) return Boolean
   with Ghost,
     Post =>
       (if Request_In_Flight_Matches'Result
        then Is_In_Flight (State, Expected.Message_Id)
          and then Expected.Tree_Id = Current_Tree_Id (State));
   function Requests_In_Flight_Equivalent
     (Left, Right : Engine_State) return Boolean
   with Ghost;
   --  The same requests are in flight, but for the one with Message_Id.
   function Other_Requests_Preserved
     (Left, Right : Engine_State; Message_Id : SMB.QWord) return Boolean
   with Ghost;
   function Has_Signing_Key (State : Engine_State) return Boolean;
   function Current_Response_Info (State : Engine_State)
     return SMB.Core_Protocol.Response_Info;
   function Signing_Key_Is_Zero (State : Engine_State) return Boolean;
   --  The dialect and cipher that negotiation chose (0 and No_Cipher before
   --  it), and the connection's preauth integrity hash after the NEGOTIATE
   --  exchange, which a 3.1.1 session continues.
   function Current_Dialect (State : Engine_State) return SMB.Word;
   function Current_Cipher
     (State : Engine_State) return SMB.Core_Negotiate.Cipher_Id;
   --  The algorithm that signs: HMAC-SHA256 unless negotiation chose 3.1.1,
   --  and then the one the server chose, AES-CMAC or AES-GMAC.
   function Current_Signing
     (State : Engine_State) return SMB.Core_Negotiate.Signing_Id
   with Post =>
     (Current_Signing'Result = SMB.Core_Negotiate.HMAC_SHA256) =
       (Current_Dialect (State) /= SMB.SMB2_Dialect_0311);
   function Current_Preauth
     (State : Engine_State) return SMB.Core_Preauth.Hash_Value;
   --  A 3.1.1 session signs with a key derived from the session key, which
   --  Current_Signing_Key holds as for 2.1 and which still keys the SPNEGO
   --  mechListMIC.
   function Has_SMB3_Signing_Key (State : Engine_State) return Boolean;
   function Current_SMB3_Signing_Key
     (State : Engine_State) return SMB.AES.Key_128;
   --  With a cipher, a 3.1.1 session also derives the keys that encrypt
   --  requests and decrypt responses, as Cipher_Key gives them. Encryption
   --  starts once the session is authenticated; from then on every request
   --  is sealed with the next nonce, and only a response that
   --  Unwrap_Response decrypted is accepted.
   function Has_Cipher_Keys (State : Engine_State) return Boolean;
   function Current_Encryption_Key
     (State : Engine_State) return SMB.AES.Key_256;
   function Current_Decryption_Key
     (State : Engine_State) return SMB.AES.Key_256;

   --  The first 16 bytes of a session key, MS-SMB2's Session.SessionKey.
   --  They key the signatures and the AES-128 ciphers. All of it, which is
   --  32 bytes after a Kerberos logon with AES-256, is
   --  Session.FullSessionKey and keys the AES-256 ciphers.
   function Short_Key (Session_Key : SMB.Bytes) return SMB.Crypto.Digest_128
   is
     (Session_Key (Session_Key'First .. Session_Key'First + 15))
   with Pre => Session_Key'Length in 16 | 32;

   --  The cipher key a 3.1.1 session derives for Purpose under Cipher, in
   --  32 bytes: SMB.KDF.Derive_256 (L = 256) for AES-256-CCM and
   --  AES-256-GCM, and otherwise SMB.KDF.Derive (L = 128) followed by 16
   --  zero bytes. Seal_Request and Unwrap_Response use the first
   --  SMB.Core_Transform.Key_Length (Cipher) bytes. The signing key is
   --  SMB.KDF.Derive (L = 128) under every cipher, since 3.1.1 signs with
   --  AES-128-CMAC. MS-SMB2 3.1.4.2 sets L = 256 under an AES-256 cipher
   --  without singling out the signing key, but Windows Server 2025 and
   --  Samba sign the final SESSION_SETUP response with the L = 128 key.
   function Cipher_Key
     (Session_Key : SMB.Bytes;
      Purpose : SMB.KDF.Key_Purpose;
      Preauth : SMB.Core_Preauth.Hash_Value;
      Cipher : SMB.Core_Negotiate.Cipher_Id) return SMB.AES.Key_256 is
     (if Cipher in SMB.Core_Negotiate.AES_256_CCM
                 | SMB.Core_Negotiate.AES_256_GCM
      then SMB.KDF.Derive_256 (Session_Key, Purpose, Preauth)
      else SMB.KDF.Derive (Short_Key (Session_Key), Purpose, Preauth)
           & SMB.Crypto.Digest_128'(others => 0))
   with Pre => Session_Key'Length in 16 | 32;
   function Is_Encrypting (State : Engine_State) return Boolean;
   function Next_Nonce (State : Engine_State) return SMB.QWord;
   function Holds_Decrypted_Response (State : Engine_State) return Boolean;
   function Current_Owner_Id (State : Engine_State) return SMB.QWord;
   function Current_Epoch (State : Engine_State) return SMB.QWord;
   function Connection_Context_Equivalent
     (Left, Right : Engine_State) return Boolean
   with Ghost,
     Post => Connection_Context_Equivalent'Result =
       (Current_Phase (Left) = Current_Phase (Right)
        and then Current_Owner_Id (Left) = Current_Owner_Id (Right)
        and then Current_Epoch (Left) = Current_Epoch (Right)
        and then Current_Session_Id (Left) = Current_Session_Id (Right)
        and then Current_Tree_Id (Left) = Current_Tree_Id (Right)
        and then Current_Max_Read (Left) = Current_Max_Read (Right)
        and then Current_Max_Write (Left) = Current_Max_Write (Right)
        and then Has_Signing_Key (Left) = Has_Signing_Key (Right)
        and then Current_Signing_Key (Left) = Current_Signing_Key (Right)
        and then Handle_Table_Equivalent (Left, Right)
        and then Requests_In_Flight_Equivalent (Left, Right));
   function Interim_Context_Equivalent
     (Left, Right : Engine_State) return Boolean
   with Ghost,
     Post =>
       (if Interim_Context_Equivalent'Result then
          Pending_Request (Left) = Pending_Request (Right)
          and then Requests_In_Flight_Equivalent (Left, Right));
   procedure Lemma_Connection_Context_Transitive
     (First, Middle, Last : Engine_State)
   with Ghost,
     Pre => Connection_Context_Equivalent (First, Middle)
       and then Connection_Context_Equivalent (Middle, Last),
     Post => Connection_Context_Equivalent (First, Last);
   procedure Lemma_Share_Added (First, Middle, Last : Engine_State)
   with Ghost,
     Pre => Connection_Context_Equivalent (First, Middle)
       and then Is_Share_Added (Middle, Last),
     Post => Is_Share_Added (First, Last);

   --  Whether the file is open, on whichever share.
   function Is_Open
     (State : Engine_State; Token : Handle_Token) return Boolean
   with Ghost;
   --  Whether the file is open on this share.
   function Is_Open_On
     (State : Engine_State;
      Token : Handle_Token;
      Share : Share_Token) return Boolean
   with Ghost;
   --  Whether the file is open on the current share, for the access that is
   --  needed. Only then a request for it can go out.
   function Valid_Handle
     (State : Engine_State;
      Token : Handle_Token;
      Need_Read, Need_Write : Boolean) return Boolean
   with Ghost,
     Post =>
       (if Valid_Handle'Result
        then Is_Open_On (State, Token, Current_Share (State)));
   function Handle_Matches
     (State : Engine_State;
      Token : Handle_Token;
      File_Id : SMB.Bytes;
      Access_Mode : Access_Kind;
      Is_Directory : Boolean) return Boolean
   with Ghost,
     Post =>
       (if Handle_Matches'Result
        then Is_Open_On (State, Token, Current_Share (State)));
   function Handle_Matches_In_States
     (Before, After : Engine_State;
      Token : Handle_Token;
      File_Id : SMB.Bytes;
      Access_Mode : Access_Kind;
      Is_Directory : Boolean) return Boolean
   with
     Ghost,
     Pre => File_Id'Length = 16,
     Post =>
       Handle_Matches_In_States'Result =
         (Handle_Table_Equivalent (Before, After)
          and then Current_Phase (Before) = Current_Phase (After)
          and then Current_Owner_Id (Before) = Current_Owner_Id (After)
          and then Current_Epoch (Before) = Current_Epoch (After))
       and then
         (if Handle_Matches_In_States'Result then
            Handle_Matches
              (Before, Token, File_Id, Access_Mode, Is_Directory) =
            Handle_Matches
              (After, Token, File_Id, Access_Mode, Is_Directory));
   function Handle_Matches_Equivalent
     (State : Engine_State;
      Token : Handle_Token;
      Left_File_Id, Right_File_Id : SMB.Bytes;
      Access_Mode : Access_Kind;
      Is_Directory : Boolean) return Boolean
   with
     Ghost,
     Pre =>
       Left_File_Id'Length = 16
       and then Right_File_Id'Length = 16
       and then
         (for all Index in 0 .. 15 =>
            Left_File_Id (Left_File_Id'First + Index) =
              Right_File_Id (Right_File_Id'First + Index)),
     Post =>
       Handle_Matches_Equivalent'Result
       and then Handle_Matches
         (State, Token, Left_File_Id, Access_Mode, Is_Directory) =
       Handle_Matches
         (State, Token, Right_File_Id, Access_Mode, Is_Directory);
   function Has_Validated_Response (State : Engine_State) return Boolean;
   --  Whether a request waits for its response, or a response for its use.
   function Is_Busy (State : Engine_State) return Boolean is
     (Has_Pending_Request (State)
      or else Has_Requests_In_Flight (State)
      or else Has_Validated_Response (State));
   function Response_Receipt_Matches
     (State : Engine_State;
      Command : SMB.Core_Wire.Command_Code;
      Nt_Status : SMB.DWord;
      Signed, MIC_Valid : Boolean) return Boolean;
   --  A request for a share, which is every one from TREE_DISCONNECT on, is
   --  for the current one.
   function Pending_Request (State : Engine_State) return Request_Expectation
   with Ghost,
     Post =>
       (if Has_Pending_Request (State)
          and then Pending_Request'Result.Command >= 4
        then Current_Phase (State) = Share_Connected
          and then Pending_Request'Result.Tree_Id = Current_Tree_Id (State));
   function Pending_Command
     (State : Engine_State) return SMB.Core_Wire.Command_Code
   with Ghost;
   function Pending_Response_Is_Signed
     (State : Engine_State) return Boolean
   with Ghost;
   function Response_Header_Matches_Request
     (State : Engine_State; Packet : SMB.Bytes; Interim : Boolean)
      return Boolean
   with Ghost;
   function Pending_Request_Matches
     (State : Engine_State;
      Expected : Request_Expectation) return Boolean
   with Post =>
     (if Pending_Request_Matches'Result then
        Has_Pending_Request (State)
        and then Pending_Request (State) = Expected
        and then Pending_Command (State) = Expected.Command
        and then Pending_Response_Is_Signed (State) = Expected.Signed);
   function Create_Receipt_Matches_File_Id
     (State : Engine_State;
      File_Id : SMB.Bytes) return Boolean
   with Ghost;
   function Close_Receipt_Matches
     (State : Engine_State;
      Token : Handle_Token) return Boolean
   with Ghost;

   function Last_Allocated_Owner_Id return SMB.QWord
   with Ghost, Global => (Input => Identity_Registry);

   function Next_Request_Id (State : Engine_State) return SMB.QWord
   with Ghost;

   function Last_Allocated_Handle_Ticket (State : Engine_State) return SMB.QWord
   with Ghost;

   procedure Initialize
     (State : in out Engine_State;
      Status : out SMB.Core_Status)
   with
     Global => (In_Out => Identity_Registry),
     Post =>
       Last_Allocated_Owner_Id = Last_Allocated_Owner_Id'Old
         + (if Status = SMB.Ok then 1 else 0)
       and (Status /= SMB.Ok
            or Last_Allocated_Owner_Id'Old < SMB.QWord'Last)
       and (Status /= SMB.Counter_Exhausted
            or Last_Allocated_Owner_Id'Old = SMB.QWord'Last)
       and
       (if Status = SMB.Ok then
          Current_Phase (State)'Old = Disconnected
          and not Has_Pending_Request (State)'Old
          and not Has_Signing_Key (State)'Old
          and not Has_Validated_Response (State)'Old
          and not Has_Open_Handles (State)'Old
          and Current_Phase (State) = Disconnected
          and Current_Owner_Id (State) = Last_Allocated_Owner_Id
          and Current_Owner_Id (State) /= 0
          and Current_Epoch (State) = 0
          and Next_Request_Id (State) = 0
          and Last_Allocated_Handle_Ticket (State) = 0
          and Current_Session_Id (State) = 0
          and Current_Tree_Id (State) = 0
          and Current_Max_Read (State) = 0
          and Current_Max_Write (State) = 0
          and not Has_Open_Handles (State)
          and not Has_Pending_Request (State)
          and not Has_Requests_In_Flight (State)
          and not Has_Validated_Response (State)
          and not Has_Signing_Key (State)
          and Current_Async_Id (State) = 0
          and Signing_Key_Is_Zero (State)
          and not Has_Cipher_Keys (State)
          and Current_Encryption_Key (State) = SMB.AES.Key_256'(others => 0)
          and Current_Decryption_Key (State) = SMB.AES.Key_256'(others => 0)
          and Next_Nonce (State) = 0
          and not Is_Encrypting (State)
          and not Holds_Decrypted_Response (State)
        else State = State'Old
          and (if Current_Phase (State)'Old /= Disconnected
                 or else Has_Pending_Request (State)'Old
                 or else Has_Signing_Key (State)'Old
                 or else Has_Validated_Response (State)'Old
                 or else Has_Open_Handles (State)'Old
               then Status = SMB.Invalid_State_Status
               else Status = SMB.Counter_Exhausted));

   procedure Mark_Connected
     (State : in out Engine_State;
      Status : out SMB.Core_Status)
   with
     Post =>
       Next_Request_Id (State) = Next_Request_Id (State)'Old
       and then
       Last_Allocated_Handle_Ticket (State) = Last_Allocated_Handle_Ticket (State)'Old
       and then
       (if Status = SMB.Ok then
          Current_Phase (State)'Old = Disconnected
          and Current_Owner_Id (State)'Old /= 0
          and Current_Phase (State) = Transport_Connected
          and Current_Credits (State) = 1
          and not Has_Large_MTU (State)
          and Current_Owner_Id (State) = Current_Owner_Id (State)'Old
          and Current_Epoch (State) = Current_Epoch (State)'Old
          and Current_Session_Id (State) = Current_Session_Id (State)'Old
          and Current_Tree_Id (State) = Current_Tree_Id (State)'Old
          and Current_Max_Read (State) = Current_Max_Read (State)'Old
          and Current_Max_Write (State) = Current_Max_Write (State)'Old
          and Has_Signing_Key (State) = Has_Signing_Key (State)'Old
          and Current_Signing_Key (State) = Current_Signing_Key (State)'Old
          and Handle_Table_Equivalent (State'Old, State)
          and Has_Pending_Request (State) = Has_Pending_Request (State)'Old
          and Has_Validated_Response (State) =
            Has_Validated_Response (State)'Old
        else State = State'Old and Status = SMB.Invalid_State_Status);

   --  Cipher, Signing and Preauth are those of a 3.1.1 response; a 2.1
   --  response has none of them, and gets No_Cipher and HMAC-SHA256.
   procedure Mark_Negotiated
     (State : in out Engine_State;
      Maximum_Read, Maximum_Write : Natural;
      Cipher : SMB.Core_Negotiate.Cipher_Id;
      Signing : SMB.Core_Negotiate.SMB3_Signing_Id;
      Preauth : SMB.Core_Preauth.Hash_Value;
      Status : out SMB.Core_Status)
   with
     Post =>
       Next_Request_Id (State) = Next_Request_Id (State)'Old
       and then
       Last_Allocated_Handle_Ticket (State) = Last_Allocated_Handle_Ticket (State)'Old
       and then
       Status =
         (if Current_Phase (State)'Old = Transport_Connected
             and then not Has_Pending_Request (State)'Old
             and then Response_Receipt_Matches
               (State, 0, SMB.Success, False, False)'Old
             and then Maximum_Read in 1 .. SMB.Maximum_Frame_Size
             and then Maximum_Write in 1 .. SMB.Maximum_Frame_Size
             and then Current_Response_Info (State)'Old.Max_Read = Maximum_Read
             and then Current_Response_Info (State)'Old.Max_Write = Maximum_Write
          then SMB.Ok else SMB.Invalid_Value)
       and then
       (if Status = SMB.Ok then
          Current_Phase (State)'Old = Transport_Connected
          and not Has_Pending_Request (State)'Old
          and Response_Receipt_Matches
            (State, 0, SMB.Success, False, False)'Old
          and Current_Response_Info (State)'Old.Max_Read = Maximum_Read
          and Current_Response_Info (State)'Old.Max_Write = Maximum_Write
          and
          Current_Phase (State) = Negotiated
          and Current_Owner_Id (State) = Current_Owner_Id (State)'Old
          and Current_Epoch (State) = Current_Epoch (State)'Old
          and Current_Tree_Id (State) = Current_Tree_Id (State)'Old
          and Current_Signing_Key (State) = Current_Signing_Key (State)'Old
          and Has_Signing_Key (State) = Has_Signing_Key (State)'Old
          and Handle_Table_Equivalent (State'Old, State)
          and Current_Max_Read (State) = Maximum_Read
          and Current_Max_Write (State) = Maximum_Write
          and Has_Large_MTU (State) = Current_Response_Info (State)'Old.Large_MTU
          and Current_Credits (State) = Current_Credits (State)'Old
          and Current_Session_Id (State) = 0
          and Current_Dialect (State) =
            Current_Response_Info (State)'Old.Dialect
          and Current_Cipher (State) =
            (if Current_Dialect (State) = SMB.SMB2_Dialect_0311 then Cipher
             else SMB.Core_Negotiate.No_Cipher)
          and Current_Signing (State) =
            (if Current_Dialect (State) = SMB.SMB2_Dialect_0311 then Signing
             else SMB.Core_Negotiate.HMAC_SHA256)
          and Current_Preauth (State) = Preauth
          and not Has_SMB3_Signing_Key (State)
          and not Has_Validated_Response (State)
          and not Has_Pending_Request (State)
        else State = State'Old);

   --  True when After differs from Before at most in the 3.1.1 signing key.
   function Only_SMB3_Keys_Changed (Before, After : Engine_State) return Boolean
   with Ghost;

   --  Derives the 3.1.1 signing key from the session key and Preauth, the
   --  session's final preauth integrity hash, once the last SESSION_SETUP
   --  request that enters it is built (MS-SMB2 3.2.5.3.1). The final
   --  response is verified with it. With a cipher it also derives the
   --  encryption and decryption keys and starts the nonce counter at 1.
   procedure Derive_SMB3_Keys
     (State : in out Engine_State;
      Preauth : SMB.Core_Preauth.Hash_Value;
      Status : out SMB.Core_Status)
   with
     Post =>
       (if Status = SMB.Ok then
          Current_Dialect (State)'Old = SMB.SMB2_Dialect_0311
          and Has_Signing_Key (State)'Old
          and not Has_SMB3_Signing_Key (State)'Old
          and not Has_Cipher_Keys (State)'Old
          and Only_SMB3_Keys_Changed (State'Old, State)
          and Next_Request_Id (State) = Next_Request_Id (State)'Old
          and Last_Allocated_Handle_Ticket (State) =
            Last_Allocated_Handle_Ticket (State)'Old
          and Current_Phase (State) = Current_Phase (State)'Old
          and Current_Owner_Id (State) = Current_Owner_Id (State)'Old
          and Current_Epoch (State) = Current_Epoch (State)'Old
          and Current_Session_Id (State) = Current_Session_Id (State)'Old
          and Current_Tree_Id (State) = Current_Tree_Id (State)'Old
          and Current_Max_Read (State) = Current_Max_Read (State)'Old
          and Current_Max_Write (State) = Current_Max_Write (State)'Old
          and Current_Signing_Key (State) = Current_Signing_Key (State)'Old
          and Has_Signing_Key (State) = Has_Signing_Key (State)'Old
          and Signing_Key_Is_Zero (State) = Signing_Key_Is_Zero (State)'Old
          and Has_Pending_Request (State) = Has_Pending_Request (State)'Old
          and Has_Validated_Response (State) =
            Has_Validated_Response (State)'Old
          and SMB.Core_Protocol."="
            (Current_Response_Info (State), Current_Response_Info (State)'Old)
          and Handle_Table_Equivalent (State'Old, State)
          and Current_Dialect (State) = Current_Dialect (State)'Old
          and Current_Cipher (State) = Current_Cipher (State)'Old
          and Current_Preauth (State) = Current_Preauth (State)'Old
          and Has_SMB3_Signing_Key (State)
          and Current_SMB3_Signing_Key (State) =
            SMB.KDF.Derive
              (Current_Signing_Key (State), SMB.KDF.Signing, Preauth)
          and Is_Encrypting (State) = Is_Encrypting (State)'Old
          and Holds_Decrypted_Response (State) =
            Holds_Decrypted_Response (State)'Old
          and
            (if Current_Cipher (State) = SMB.Core_Negotiate.No_Cipher then
               not Has_Cipher_Keys (State)
               and Current_Encryption_Key (State) =
                 Current_Encryption_Key (State)'Old
               and Current_Decryption_Key (State) =
                 Current_Decryption_Key (State)'Old
               and Next_Nonce (State) = Next_Nonce (State)'Old
             else
               Has_Cipher_Keys (State)
               and Current_Encryption_Key (State) =
                 Cipher_Key
                   (Current_Signing_Key (State), SMB.KDF.Encryption,
                    Preauth, Current_Cipher (State))
               and Current_Decryption_Key (State) =
                 Cipher_Key
                   (Current_Signing_Key (State), SMB.KDF.Decryption,
                    Preauth, Current_Cipher (State))
               and Next_Nonce (State) = 1)
        else State = State'Old and Status = SMB.Invalid_State_Status);

   procedure Install_Session_Key
     (State : in out Engine_State;
      Session_Id : SMB.QWord;
      Key : SMB.Bytes;
      Status : out SMB.Core_Status)
   with
     Post =>
       Next_Request_Id (State) = Next_Request_Id (State)'Old
       and then Current_Credits (State) = Current_Credits (State)'Old
       and then
       Last_Allocated_Handle_Ticket (State) = Last_Allocated_Handle_Ticket (State)'Old
       and then
       (if Status = SMB.Ok then
          Current_Owner_Id (State) = Current_Owner_Id (State)'Old
          and Current_Epoch (State) = Current_Epoch (State)'Old
          and Current_Phase (State)'Old = Negotiated
          and not Has_Pending_Request (State)'Old
          and Response_Receipt_Matches
            (State, 1, SMB.Status_More_Processing_Required, False, False)'Old
          and Current_Response_Info (State)'Old.Session_Id = Session_Id
          and not Has_Signing_Key (State)'Old
          and not Has_Pending_Request (State)'Old
          and Session_Id /= 0
          and Key'Length = 16
          and
          Current_Phase (State) = Negotiated
          and
          Has_Signing_Key (State)
          and Current_Session_Id (State) = Session_Id
          and Current_Signing_Key (State) = Key
          and not Has_Validated_Response (State)
        else State = State'Old and Status = SMB.Invalid_Value);

   procedure Mark_Authenticated
     (State : in out Engine_State;
      Status : out SMB.Core_Status)
   with
     Post =>
       Next_Request_Id (State) = Next_Request_Id (State)'Old
       and then Current_Credits (State) = Current_Credits (State)'Old
       and then
       Last_Allocated_Handle_Ticket (State) = Last_Allocated_Handle_Ticket (State)'Old
       and then
       (if Status = SMB.Ok then
          Current_Owner_Id (State) = Current_Owner_Id (State)'Old
          and Current_Epoch (State) = Current_Epoch (State)'Old
          and Current_Phase (State)'Old = Negotiated
          and Has_Signing_Key (State)'Old
          and not Has_Pending_Request (State)'Old
          and Response_Receipt_Matches (State, 1, SMB.Success, True, True)'Old
          and Current_Response_Info (State)'Old.Session_Id =
            Current_Session_Id (State)'Old
          and
          Current_Phase (State) = Authenticated
          and Current_Session_Id (State) = Current_Session_Id (State)'Old
          and Has_Signing_Key (State)
          and Current_Signing_Key (State) = Current_Signing_Key (State)'Old
          and SMB.Core_Protocol."="
            (Current_Response_Info (State), Current_Response_Info (State)'Old)
          and SMB.Core_NTLM.Mechanism_List_MIC
            (SMB.Crypto.Digest_128 (Current_Signing_Key (State)), True) =
            SMB.Core_NTLM.Mechanism_List_MIC
              (SMB.Crypto.Digest_128 (Current_Signing_Key (State)'Old), True)
          and not Has_Validated_Response (State)
          and not Has_Pending_Request (State)
          --  Encryption starts with the first request after authentication.
          and Is_Encrypting (State) = Has_Cipher_Keys (State)'Old
        else State = State'Old and Status = SMB.Invalid_State_Status);

   --  The share that a TREE_CONNECT brought is connected from now on, and it
   --  is the current one. If it has got the TreeId of another share, the
   --  server has ended that one, which is then gone with its files. The
   --  ticket is the MessageId of the next request, so a later share gets a
   --  higher one.
   procedure Mark_Share_Connected
     (State : in out Engine_State;
      Tree_Id : SMB.DWord;
      Status : out SMB.Core_Status)
   with
     Post =>
       Next_Request_Id (State) = Next_Request_Id (State)'Old
       and then Current_Credits (State) = Current_Credits (State)'Old
       and then
       Last_Allocated_Handle_Ticket (State) = Last_Allocated_Handle_Ticket (State)'Old
       and then
       Status =
         (if Current_Phase (State)'Old = Authenticated
             and then not Has_Pending_Request (State)'Old
             and then Tree_Id /= 0
             and then Response_Receipt_Matches
               (State, 3, SMB.Success, True, False)'Old
             and then Current_Response_Info (State)'Old.Tree_Id = Tree_Id
          then SMB.Ok else SMB.Invalid_State_Status)
       and then
       (if Status = SMB.Ok then
          Current_Phase (State)'Old = Authenticated
          and not Has_Pending_Request (State)'Old
          and Tree_Id /= 0
          and Response_Receipt_Matches (State, 3, SMB.Success, True, False)'Old
          and Current_Response_Info (State)'Old.Tree_Id = Tree_Id
          and
          Current_Phase (State) = Share_Connected
          and Current_Owner_Id (State) = Current_Owner_Id (State)'Old
          and Current_Epoch (State) = Current_Epoch (State)'Old
          and Current_Session_Id (State) = Current_Session_Id (State)'Old
          and Current_Signing_Key (State) = Current_Signing_Key (State)'Old
          and Has_Signing_Key (State) = Has_Signing_Key (State)'Old
          and Is_Encrypting (State) = Is_Encrypting (State)'Old
          and Current_Tree_Id (State) = Tree_Id
          and Current_Share (State).Ticket = Next_Request_Id (State)
          and Is_Share_Added (State'Old, State)
          and Can_Open_Files (State) =
            (Current_Response_Info (State)'Old.Is_Disk
             and then
               (if Current_Response_Info (State)'Old.Encrypt_Data
                then Is_Encrypting (State)))
          and Current_Max_Read (State) = Current_Max_Read (State)'Old
          and Current_Max_Write (State) = Current_Max_Write (State)'Old
          and not Has_Validated_Response (State)
          and not Has_Pending_Request (State)
        else State = State'Old);

   --  After differs from Before at most in which share is the current one.
   function Only_Share_Selected (Before, After : Engine_State) return Boolean
   with Ghost;

   --  Makes Share the current one.
   procedure Select_Share
     (State : in out Engine_State;
      Share : Share_Token;
      Status : out SMB.Core_Status)
   with
     Post =>
       Status =
         (if not Is_Busy (State)'Old and then Is_Connected (State'Old, Share)
          then SMB.Ok else SMB.Invalid_State_Status)
       and then
       (if Status = SMB.Ok then
          Current_Phase (State) = Share_Connected
          and then Current_Share (State) = Share
          and then Only_Share_Selected (State'Old, State)
        else State = State'Old);

   --  Makes the share of this file the current one.
   procedure Select_Share_Of
     (State : in out Engine_State;
      Token : Handle_Token;
      Status : out SMB.Core_Status)
   with
     Post =>
       Status =
         (if Is_Busy (State)'Old then SMB.Invalid_State_Status
          elsif Is_Open (State'Old, Token) then SMB.Ok
          else SMB.Invalid_Handle_Status)
       and then
       (if Status = SMB.Ok then
          Valid_Handle (State, Token, False, False)
          and then Only_Share_Selected (State'Old, State)
        else State = State'Old);

   --  Makes no share the current one, as a TREE_CONNECT needs it.
   procedure Leave_Share
     (State : in out Engine_State;
      Status : out SMB.Core_Status)
   with
     Post =>
       Status =
         (if not Is_Busy (State)'Old
            and then Current_Phase (State)'Old in
              Authenticated | Share_Connected
          then SMB.Ok else SMB.Invalid_State_Status)
       and then
       (if Status = SMB.Ok then
          Current_Phase (State) = Authenticated
          and then Only_Share_Selected (State'Old, State)
        else State = State'Old);

   --  Request_Signed is True for the commands of a session. The request is
   --  signed then, but not once the engine encrypts: the cipher's tag covers
   --  the whole message, so it gets neither the signed flag nor a signature,
   --  as in the Linux and Samba clients. Expected.Request_Signed says which.
   --  A request that is not signed for that reason must go out through
   --  Seal_Request. While requests are in flight, only a READ or WRITE can
   --  begin, and only if there is room to park it. A TREE_CONNECT can begin
   --  only if there is room for another share.
   procedure Begin_Request
     (State : in out Engine_State;
      Command : SMB.Core_Wire.Command_Code;
      Request_Signed : Boolean;
      Response_Signed : Boolean;
      Message_Id : out SMB.QWord;
      Expected : out Request_Expectation;
      Status : out SMB.Core_Status;
      Request_Amount : Natural := 0;
      Close_Token : Handle_Token := (others => 0))
   with
     Post =>
       Last_Allocated_Handle_Ticket (State) = Last_Allocated_Handle_Ticket (State)'Old
       and then
       Connection_Context_Equivalent (State'Old, State)
       and then
       Current_Owner_Id (State) = Current_Owner_Id (State)'Old
       and then Current_Epoch (State) = Current_Epoch (State)'Old
       and then
         (if Status /= SMB.Ok then State = State'Old)
       and then
         (if not Has_Pending_Request (State)'Old
             and then Next_Request_Id (State)'Old = SMB.QWord'Last
          then Status = SMB.Counter_Exhausted)
       and then
         (if not Has_Pending_Request (State)'Old
             and then Can_Open_Files (State)'Old
             and then Command = 5 and then Request_Signed and then Response_Signed
             and then Last_Allocated_Handle_Ticket (State)'Old = SMB.QWord'Last
          then Status = SMB.Counter_Exhausted)
       and then
       (if Status = SMB.Ok then
          Has_Pending_Request (State)
          and (if Has_Requests_In_Flight (State)
               then Command = 8 or else Command = 9)
          and (if Command > 4 then Can_Open_Files (State))
          and (if Command = 6
               then Valid_Handle (State, Close_Token, False, False))
          and not Holds_Decrypted_Response (State)
          and Next_Request_Id (State)'Old < SMB.QWord'Last
          and Expected.Credit_Charge =
            (if (Command = 8 or else Command = 9)
               and then Has_Large_MTU (State)'Old
             then SMB.Word (SMB.Core_Protocol.Credit_Charge (Request_Amount))
             else 1)
          and Expected.Credit_Charge in
            1 .. SMB.Core_Protocol.Maximum_Credit_Charge
          and Natural (Expected.Credit_Charge) <= Current_Credits (State)'Old
          and Next_Request_Id (State)'Old <=
            SMB.QWord'Last - SMB.QWord (Expected.Credit_Charge)
          and Message_Id = Next_Request_Id (State)'Old
          and Next_Request_Id (State) =
            Next_Request_Id (State)'Old + SMB.QWord (Expected.Credit_Charge)
          and Current_Credits (State) =
            Current_Credits (State)'Old - Natural (Expected.Credit_Charge)
          and Has_Large_MTU (State) = Has_Large_MTU (State)'Old
          and Expected.Credit_Request =
            (if Command = 0 then 1
             else Credit_Request_For
               (Current_Credits (State), Expected.Credit_Charge))
          and not Has_Validated_Response (State)
          and Current_Async_Id (State) = 0
          and (if Command = 5 then Last_Allocated_Handle_Ticket (State) < SMB.QWord'Last)
          and Expected.Command = Command
          and Message_Id = Expected.Message_Id
          and Is_Encrypting (State) = Is_Encrypting (State)'Old
          and Expected.Request_Signed =
            (Request_Signed and not Is_Encrypting (State))
          and Expected.Signed = Response_Signed
          and Expected.Request_Amount = Request_Amount
          and Expected.Close_Token = Close_Token
          and Expected.Match_Tree =
            (Current_Phase (State) = Share_Connected and then Command /= 2)
          and Expected.Match_Session =
            (Current_Phase (State) = Authenticated
             or else Current_Phase (State) = Share_Connected
             or else (Command = 1 and then Has_Signing_Key (State)))
          and Expected.Session_Id = Current_Session_Id (State)
          and Expected.Tree_Id =
            (if Command = 0 or else Command = 2 or else Command = 3
             then 0 else Current_Tree_Id (State))
          and Current_Session_Id (State) = Current_Session_Id (State)'Old
          and Current_Phase (State) = Current_Phase (State)'Old
          and Has_Signing_Key (State) = Has_Signing_Key (State)'Old
          and Handle_Table_Equivalent (State'Old, State)
          and Pending_Request_Matches (State, Expected)
        else Message_Id = 0 and Expected = Request_Expectation'(others => <>));

   function Only_Requests_Moved (Before, After : Engine_State) return Boolean
   with Ghost;

   --  Parks the pending READ or WRITE, which has been sent, so that another
   --  one can begin. Its AsyncId stays with it. A decrypted response must be
   --  taken first.
   procedure Park_Request
     (State : in out Engine_State;
      Status : out SMB.Core_Status)
   with
     Post =>
       Status =
         (if Has_Pending_Request (State)'Old
            and then Pending_Command (State)'Old in 8 | 9
            and then not Holds_Decrypted_Response (State)'Old
          then SMB.Ok else SMB.Invalid_State_Status)
       and then
       (if Status = SMB.Ok then
          not Has_Pending_Request (State)
          and then not Is_In_Flight
            (State'Old, Pending_Request (State)'Old.Message_Id)
          and then Request_In_Flight_Matches
            (State, Pending_Request (State)'Old, Current_Async_Id (State)'Old)
          and then Other_Requests_Preserved
            (State'Old, State, Pending_Request (State)'Old.Message_Id)
          and then Only_Requests_Moved (State'Old, State)
        else State = State'Old);

   --  Makes the request in flight that Packet answers, by its MessageId, the
   --  pending one again; it is Expected. Then Inspect_Interim_Response and
   --  Accept_Response check Packet; nothing in it counts before. The receipt
   --  of the response before must be gone. A response to a MessageId that is
   --  not in flight invalidates the engine, so also a second one to the same
   --  request.
   procedure Recall_Request
     (State : in out Engine_State;
      Packet : SMB.Bytes;
      Expected : out Request_Expectation;
      Status : out SMB.Core_Status)
   with
     Pre => Packet'Length <= SMB.Maximum_Frame_Size,
     Post =>
       (Status = SMB.Ok) =
         (Packet'Length >= SMB.Core_Wire.Header_Size
          and then not Has_Pending_Request (State)'Old
          and then not Has_Validated_Response (State)'Old
          and then Is_In_Flight
            (State'Old, SMB.Core_Wire.Encoded_U64 (Packet, 24)))
       and then
       (if Status = SMB.Ok then
          not Has_Validated_Response (State)
          and then Pending_Request_Matches (State, Expected)
          and then Pending_Request (State) = Expected
          and then Expected.Command in 8 | 9
          and then Expected.Message_Id =
            SMB.Core_Wire.Encoded_U64 (Packet, 24)
          and then Request_In_Flight_Matches
            (State'Old, Expected, Current_Async_Id (State))
          and then not Is_In_Flight (State, Expected.Message_Id)
          and then Other_Requests_Preserved
            (State'Old, State, Expected.Message_Id)
          and then Only_Requests_Moved (State'Old, State)
        else Is_Invalid (State)
          and then Expected = Request_Expectation'(others => <>)
          and then Status in SMB.Invalid_State_Status | SMB.Invalid_Protocol);

   procedure Inspect_Interim_Response
     (State : in out Engine_State;
      Packet : SMB.Bytes;
      Is_Interim : out Boolean;
      Status : out SMB.Core_Status)
   with
     Pre => Packet'Length <= SMB.Maximum_Frame_Size,
     Post =>
       Next_Request_Id (State) =
         (if Status = SMB.Ok then Next_Request_Id (State)'Old else 0)
       and then
       Last_Allocated_Handle_Ticket (State) =
         (if Status = SMB.Ok then Last_Allocated_Handle_Ticket (State)'Old else 0)
       and then
       (if Status = SMB.Ok then
          (if Is_Interim then
             Interim_Context_Equivalent (State'Old, State)
             and then Has_Pending_Request (State)'Old
             and then Has_Pending_Request (State)
             and then not Has_Validated_Response (State)
             and then Current_Async_Id (State) /= 0
             and then Packet'Length >= 72
             and then Current_Credits (State) =
               Credits_After (Current_Credits (State)'Old, Packet)
             and then (Current_Credits (State) > 0
                       or else Has_Requests_In_Flight (State))
             and then Has_Large_MTU (State) = Has_Large_MTU (State)'Old
             and then Current_Async_Id (State) =
               SMB.Core_Wire.Encoded_U64 (Packet, 32)
             and then Response_Header_Matches_Request
               (State, Packet, True)'Old
             and then
               (if Current_Async_Id (State)'Old /= 0 then
                  Current_Async_Id (State) = Current_Async_Id (State)'Old)
           else State = State'Old)
        else
          not Is_Interim
          and then Current_Phase (State) = Disconnected
          and then not Has_Signing_Key (State)
          and then Current_Session_Id (State) = 0
          and then Current_Tree_Id (State) = 0
          and then Current_Async_Id (State) = 0
          and then not Has_Pending_Request (State)
          and then not Has_Requests_In_Flight (State)
          and then not Has_Validated_Response (State)
          and then not Has_Open_Handles (State)
          and then Signing_Key_Is_Zero (State))
       --  While encrypting, an interim response must have been decrypted,
       --  and the final one is decrypted on its own.
       and then
         (if Status = SMB.Ok and then Is_Interim then
            (if Is_Encrypting (State)'Old then
               Holds_Decrypted_Response (State)'Old)
            and then not Holds_Decrypted_Response (State)
            and then Is_Encrypting (State) = Is_Encrypting (State)'Old
            and then Next_Nonce (State) = Next_Nonce (State)'Old);

   function Only_Nonce_Advanced (Before, After : Engine_State) return Boolean
   with Ghost;
   function Only_Decryption_Recorded
     (Before, After : Engine_State) return Boolean
   with Ghost;

   --  Seals Message, a request ready to send, into a transform header with
   --  the encryption key and the next nonce (MS-SMB2 3.1.4.3), and advances
   --  the counter, so no nonce is used twice under a key. It fails when
   --  encryption is off, and with Counter_Exhausted rather than wrap.
   procedure Seal_Request
     (State : in out Engine_State;
      Message : SMB.Bytes;
      Output : out SMB.Bytes;
      Used : out Natural;
      Status : out SMB.Core_Status)
   with
     Pre => Message'Length in 1 .. SMB.Core_Transform.Maximum_Message_Size
       and then Output'Length <= SMB.Maximum_Frame_Size,
     Post =>
       Status in SMB.Ok | SMB.Invalid_State_Status | SMB.Counter_Exhausted
                | SMB.Invalid_Length
       and then
         (if Status = SMB.Ok then
            Is_Encrypting (State)'Old
            and then Next_Nonce (State)'Old < SMB.QWord'Last
            and then Next_Nonce (State) = Next_Nonce (State)'Old + 1
            and then Only_Nonce_Advanced (State'Old, State)
            and then Used = SMB.Core_Transform.Header_Size + Message'Length
            and then Used <= Output'Length
            and then SMB.Core_Transform.Is_Transformed (Output)
            and then
              (for all Index in SMB.Core_Transform.Nonce_Field'Range =>
                 Output (Output'First + 20 + Index) =
                   SMB.Core_Transform.Counter_Nonce
                     (Next_Nonce (State)'Old) (Index))
            and then SMB.Core_Wire.Encoded_U64 (Output, 44) =
              Current_Session_Id (State)
          else State = State'Old and then Used = 0);

   --  Checks and decrypts Packet, a whole received frame, in place with the
   --  decryption key (SMB.Core_Transform.Unwrap), for the pending request or
   --  one in flight: on Ok the message after the transform header is what
   --  Recall_Request, Accept_Response or Inspect_Interim_Response may take,
   --  without a signature. It needs encryption on, such a request and no
   --  decrypted response held; any failure, a plaintext frame included,
   --  invalidates the engine and leaves no bytes after the transform header.
   procedure Unwrap_Response
     (State : in out Engine_State;
      Packet : in out SMB.Bytes;
      Status : out SMB.Core_Status)
   with
     Pre => Packet'Length <= SMB.Maximum_Frame_Size,
     Post =>
       (if Status = SMB.Ok then
          Is_Encrypting (State)'Old
          and then (Has_Pending_Request (State)'Old
                    or else Has_Requests_In_Flight (State)'Old)
          and then not Holds_Decrypted_Response (State)'Old
          and then Holds_Decrypted_Response (State)
          and then Only_Decryption_Recorded (State'Old, State)
          and then Packet'Length - SMB.Core_Transform.Header_Size >=
            SMB.Core_Transform.SMB2_Header_Size
          and then SMB.Core_Wire.Encoded_U64
            (Packet, SMB.Core_Transform.Header_Size + 40) =
              Current_Session_Id (State)
        else
          Current_Phase (State) = Disconnected
          and then not Has_Pending_Request (State)
          and then not Has_Requests_In_Flight (State)
          and then not Has_Validated_Response (State)
          and then not Has_Signing_Key (State)
          and then not Is_Encrypting (State)
          and then not Holds_Decrypted_Response (State)
          and then
            (for all Index in Packet'Range =>
               (if Index - Packet'First >= SMB.Core_Transform.Header_Size
                then Packet (Index) = 0)));

   function Final_Token_MIC_Matches
     (Packet : SMB.Bytes;
      Info : SMB.Core_Protocol.Response_Info;
      Expected_MIC : SMB.Crypto.Digest_128) return Boolean
   is
     (Packet'Length <= SMB.Maximum_Frame_Size
      and then Info.Data_Length >= 16
      and then Info.Data_Offset <= Packet'Length
      and then Info.Data_Length <= Packet'Length - Info.Data_Offset
      and then Packet
        (Packet'Last
         - (Packet'Length - Info.Data_Offset - Info.Data_Length) - 15
         .. Packet'Last
            - (Packet'Length - Info.Data_Offset - Info.Data_Length)) =
        Expected_MIC)
   with Ghost,
     Annotate => (GNATprove, Inline_For_Proof);

   procedure Lemma_Final_Token_MIC_Transfer
     (Packet : SMB.Bytes;
      Left_Info, Right_Info : SMB.Core_Protocol.Response_Info;
      Left_MIC, Right_MIC : SMB.Crypto.Digest_128)
   with Ghost,
     Pre =>
       Final_Token_MIC_Matches (Packet, Left_Info, Left_MIC)
       and then SMB.Core_Protocol."=" (Left_Info, Right_Info)
       and then Left_MIC = Right_MIC,
     Post => Final_Token_MIC_Matches (Packet, Right_Info, Right_MIC);

   --  A successful answer to a READ or WRITE brings or confirms no more than
   --  Request asks for, and a READ's data lies inside the packet.
   function Fits_Request
     (Info : SMB.Core_Protocol.Response_Info;
      Request : Request_Expectation;
      Packet_Length : Natural) return Boolean
   is
     (if Request.Command = 8 then
        Info.Data_Length <= Request.Request_Amount
        and then Info.Data_Offset <= Packet_Length
        and then Info.Data_Length <= Packet_Length - Info.Data_Offset
      elsif Request.Command = 9 then Info.Count <= Request.Request_Amount)
   with Ghost;

   procedure Accept_Response
     (State : in out Engine_State;
      Packet : SMB.Bytes;
      Nt_Status : out SMB.DWord;
      Status : out SMB.Core_Status)
   with
     Pre => Packet'Length <= SMB.Maximum_Frame_Size,
     Post =>
       Next_Request_Id (State) =
         (if Status /= SMB.Ok
             or else (Pending_Command (State)'Old = 2 and then Nt_Status = SMB.Success)
          then 0 else Next_Request_Id (State)'Old)
       and then
       Last_Allocated_Handle_Ticket (State) =
         (if Status /= SMB.Ok
             or else (Pending_Command (State)'Old = 2 and then Nt_Status = SMB.Success)
          then 0 else Last_Allocated_Handle_Ticket (State)'Old)
       and then
       (if Status /= SMB.Ok then
          Current_Phase (State) = Disconnected
          and not Has_Signing_Key (State)
          and Current_Session_Id (State) = 0
          and Current_Tree_Id (State) = 0
          and Current_Async_Id (State) = 0
          and Nt_Status = 0
          and not Has_Pending_Request (State)
          and not Has_Requests_In_Flight (State)
          and not Has_Validated_Response (State)
          and not Has_Open_Handles (State)
          and Signing_Key_Is_Zero (State)
        else
          Packet'Length >= SMB.Core_Wire.Header_Size
          and then Response_Header_Matches_Request (State, Packet, False)'Old
          and then Nt_Status = SMB.Core_Wire.Header_Nt_Status (Packet)
          --  The credits the response grants are on hand, unless a LOGOFF
          --  ended the connection's state. It may grant none, but if no other
          --  request is in flight, it may not leave the client without any,
          --  which could then never send again.
          and then
          (if not (Pending_Command (State)'Old = 2
                   and then Nt_Status = SMB.Success)
           then Current_Credits (State) =
             Credits_After (Current_Credits (State)'Old, Packet)
             and then (Current_Credits (State) > 0
                       or else Has_Requests_In_Flight (State))
             and then Has_Large_MTU (State) = Has_Large_MTU (State)'Old)
          and then
          (if Pending_Command (State)'Old = 2
                and then Nt_Status = SMB.Success
           then True
           else Current_Owner_Id (State) = Current_Owner_Id (State)'Old
             and then Current_Epoch (State) = Current_Epoch (State)'Old)
          and then
          not Has_Pending_Request (State)
          and then Current_Async_Id (State) = 0
          and then
            --  Whatever the server answers to a TREE_DISCONNECT, the share is
            --  gone with its files.
            (if Pending_Command (State)'Old = 4
             then Current_Phase (State) = Authenticated
               and Current_Session_Id (State) = Current_Session_Id (State)'Old
               and Current_Signing_Key (State) = Current_Signing_Key (State)'Old
               and Has_Signing_Key (State) = Has_Signing_Key (State)'Old
               and Is_Share_Removed (State'Old, State)
               and not Has_Validated_Response (State)
             elsif Pending_Command (State)'Old = 2
               and then Nt_Status = SMB.Success
             then Current_Phase (State) = Disconnected
               and Signing_Key_Is_Zero (State)
               and not Has_Signing_Key (State)
               and Current_Session_Id (State) = 0
               and Current_Tree_Id (State) = 0
               and not Has_Open_Handles (State)
               and not Has_Validated_Response (State)
             else Connection_Context_Equivalent (State'Old, State)
               and then Response_Receipt_Matches
               (State, Pending_Command (State)'Old, Nt_Status,
                Pending_Response_Is_Signed (State)'Old,
                Pending_Command (State)'Old = 1
                  and then Nt_Status = SMB.Success)
               and then
                 (if Pending_Command (State)'Old = 1
                    and then Nt_Status = SMB.Success
                  then Final_Token_MIC_Matches
                    (Packet, Current_Response_Info (State),
                     SMB.Core_NTLM.Mechanism_List_MIC
                       (SMB.Crypto.Digest_128 (Current_Signing_Key (State)),
                        True)))
               and then
                 (if Pending_Command (State)'Old = 0
                    and then Nt_Status = SMB.Success
                  then Packet'Length >= 128
                    and then Current_Response_Info (State).Dialect in
                      SMB.SMB2_Dialect_0210 | SMB.SMB2_Dialect_0311
                    and then Current_Response_Info (State).Large_MTU =
                      ((SMB.Core_Wire.Encoded_U32 (Packet, 88)
                          and SMB.Core_Protocol.Large_MTU_Capability) /= 0)
                    and then Current_Response_Info (State).Max_Read in
                      1 .. SMB.Core_Protocol.Maximum_Read_Chunk
                    and then Current_Response_Info (State).Max_Write in
                      1 .. SMB.Core_Protocol.Maximum_Write_Chunk
                    and then Current_Response_Info (State).Max_Read =
                      Natural (SMB.DWord'Min
                        ((if Current_Response_Info (State).Large_MTU
                          then SMB.Core_Protocol.Maximum_Read_Chunk
                          else SMB.Core_Protocol.Maximum_IO_Chunk),
                         SMB.Core_Wire.Encoded_U32 (Packet, 96)))
                    and then Current_Response_Info (State).Max_Write =
                      Natural (SMB.DWord'Min
                        ((if Current_Response_Info (State).Large_MTU
                          then SMB.Core_Protocol.Maximum_Write_Chunk
                          else SMB.Core_Protocol.Maximum_IO_Chunk),
                         SMB.Core_Wire.Encoded_U32 (Packet, 100)))
                  elsif Pending_Command (State)'Old = 3
                    and then Nt_Status = SMB.Success
                  then Packet'Length >= 80
                    and then Current_Response_Info (State).Tree_Id /= 0
                    and then Current_Response_Info (State).Tree_Id =
                      SMB.Core_Wire.Encoded_U32 (Packet, 36)
                    and then Current_Response_Info (State).Is_Disk =
                      (Packet (Packet'First + 66) =
                         SMB.Core_Protocol.Disk_Share)
                    and then Current_Response_Info (State).Encrypt_Data =
                      ((SMB.Core_Wire.Encoded_U32 (Packet, 68)
                          and SMB.Core_Protocol.Share_Encrypt_Data) /= 0))
               and then
                 (if Pending_Command (State)'Old = 1
                    and then Nt_Status =
                      SMB.Status_More_Processing_Required
                  then Packet'Length >= 72
                    and then Current_Response_Info (State).Data_Offset =
                      Natural (SMB.Core_Wire.Encoded_U16 (Packet, 68))
                    and then Current_Response_Info (State).Data_Length =
                      Natural (SMB.Core_Wire.Encoded_U16 (Packet, 70)))
               and then
                 (if Pending_Command (State)'Old = 8
                    and then Nt_Status = SMB.Success
                  then Packet'Length >= 80
                    and then Current_Response_Info (State).Data_Offset =
                      Natural (Packet (Packet'First + 66))
                    and then SMB.Core_Wire.Encoded_U32 (Packet, 68) <=
                      SMB.DWord (SMB.Core_Protocol.Maximum_Read_Chunk)
                    and then Current_Response_Info (State).Data_Length =
                      Natural (SMB.Core_Wire.Encoded_U32 (Packet, 68))
                  elsif Pending_Command (State)'Old = 9
                    and then Nt_Status = SMB.Success
                  then Packet'Length >= 80
                    and then SMB.Core_Wire.Encoded_U32 (Packet, 68) <=
                      SMB.DWord (SMB.Core_Protocol.Maximum_Write_Chunk)
                    and then Current_Response_Info (State).Count =
                      Natural (SMB.Core_Wire.Encoded_U32 (Packet, 68))
                  elsif (Pending_Command (State)'Old = 14
                         or else Pending_Command (State)'Old = 16)
                    and then Nt_Status = SMB.Success
                  then Packet'Length >= 72
                    and then SMB.Core_Wire.Encoded_U32 (Packet, 68) <=
                      SMB.DWord (SMB.Core_Protocol.Maximum_IO_Chunk)
                    and then Current_Response_Info (State).Data_Offset =
                      Natural (SMB.Core_Wire.Encoded_U16 (Packet, 66))
                    and then Current_Response_Info (State).Data_Length <=
                      SMB.Core_Protocol.Maximum_IO_Chunk
                    and then Current_Response_Info (State).Data_Length =
                      Natural (SMB.Core_Wire.Encoded_U32 (Packet, 68))
                    and then
                      (Current_Response_Info (State).Data_Length = 0
                       or else Current_Response_Info (State).Data_Offset >= 72)
                    and then Current_Response_Info (State).Data_Offset <=
                      Packet'Length
                    and then Current_Response_Info (State).Data_Length <=
                      Packet'Length -
                        Current_Response_Info (State).Data_Offset
                    ))
               and then
                 (if Pending_Command (State)'Old = 16
                     or else Pending_Command (State)'Old = 17
                  then
                    Current_Phase (State) = Current_Phase (State)'Old
                    and then Handle_Table_Equivalent (State'Old, State)))
       and then
         (if Status = SMB.Ok and then Nt_Status = SMB.Success
          then Fits_Request
            (Current_Response_Info (State), Pending_Request (State)'Old,
             Packet'Length))
       --  While encrypting, only a decrypted response is taken; the flag is
       --  consumed either way, and only a successful LOGOFF, which ends the
       --  session, stops encryption or moves the nonce counter.
       and then not Holds_Decrypted_Response (State)
       and then
         (if Status = SMB.Ok then
            (if Is_Encrypting (State)'Old then
               Holds_Decrypted_Response (State)'Old)
            and then
              (if not (Pending_Command (State)'Old = 2
                       and then Nt_Status = SMB.Success)
               then Is_Encrypting (State) = Is_Encrypting (State)'Old
                 and then Next_Nonce (State) = Next_Nonce (State)'Old));
   --  A failed wire/signature check invalidates the session and all handles.

   --  Whether this is still the same connection with what its negotiation
   --  settled.
   function Same_Connection (Left, Right : Engine_State) return Boolean is
     (Current_Owner_Id (Left) = Current_Owner_Id (Right)
      and then Current_Epoch (Left) = Current_Epoch (Right)
      and then Next_Request_Id (Left) = Next_Request_Id (Right)
      and then Current_Dialect (Left) = Current_Dialect (Right)
      and then Current_Cipher (Left) = Current_Cipher (Right)
      and then Current_Signing (Left) = Current_Signing (Right)
      and then Current_Preauth (Left) = Current_Preauth (Right)
      and then Has_Large_MTU (Left) = Has_Large_MTU (Right)
      and then Current_Max_Read (Left) = Current_Max_Read (Right)
      and then Current_Max_Write (Left) = Current_Max_Write (Right))
   with Ghost;

   --  What Invalidate leaves of a connection: no session, no key, and
   --  nothing that waits for an answer.
   function Is_Invalid (State : Engine_State) return Boolean is
     (Current_Phase (State) = Disconnected
      and then Current_Session_Id (State) = 0
      and then Current_Tree_Id (State) = 0
      and then not Has_Open_Handles (State)
      and then not Has_Pending_Request (State)
      and then not Has_Requests_In_Flight (State)
      and then Current_Async_Id (State) = 0
      and then not Has_Validated_Response (State)
      and then not Holds_Decrypted_Response (State)
      and then not Has_Signing_Key (State)
      and then Signing_Key_Is_Zero (State)
      and then not Has_SMB3_Signing_Key (State)
      and then Current_SMB3_Signing_Key (State) =
        SMB.AES.Key_128'(others => 0)
      and then not Has_Cipher_Keys (State)
      and then Current_Encryption_Key (State) =
        SMB.AES.Key_256'(others => 0)
      and then Current_Decryption_Key (State) =
        SMB.AES.Key_256'(others => 0)
      and then Next_Nonce (State) = 0
      and then not Is_Encrypting (State))
   with Ghost;

   --  What an answer to the pending SESSION_SETUP says, before anything in
   --  it can be verified: its status, and in Info where its token is. Status
   --  is Ok if it is a well-formed answer to that request, signed or not.
   procedure Read_Logon_Response
     (State : Engine_State;
      Packet : SMB.Bytes;
      Nt_Status : out SMB.DWord;
      Info : out SMB.Core_Protocol.Response_Info;
      Status : out SMB.Core_Status)
   with
     Pre => Packet'Length <= SMB.Maximum_Frame_Size,
     Post =>
       (if Status = SMB.Ok then
          Has_Pending_Request (State)
          and then Pending_Command (State) = 1
          and then Packet'Length >= SMB.Core_Wire.Header_Size
          and then Nt_Status = SMB.Core_Wire.Header_Nt_Status (Packet)
          and then Info.Data_Offset <= Packet'Length
          and then Info.Data_Length <= Packet'Length - Info.Data_Offset);

   --  The response to a logon in one round (Kerberos). It is signed with the
   --  key that its own token brought: Key, the whole session key, from a
   --  token that the caller has checked. Preauth is the session's final
   --  preauth integrity hash. If Packet says that the logon succeeded, and
   --  its signature is right, the session is authenticated. Otherwise the
   --  connection's state is gone.
   procedure Accept_Logon
     (State : in out Engine_State;
      Packet : SMB.Bytes;
      Key : SMB.Bytes;
      Preauth : SMB.Core_Preauth.Hash_Value;
      Status : out SMB.Core_Status)
   with
     Pre => Packet'Length <= SMB.Maximum_Frame_Size
       and then Key'Length in 16 | 32,
     Post =>
       (if Status = SMB.Ok then
          Current_Phase (State)'Old = Negotiated
          and then Has_Pending_Request (State)'Old
          and then Pending_Command (State)'Old = 1
          and then not Has_Signing_Key (State)'Old
          and then Packet'Length >= SMB.Core_Wire.Header_Size
          and then SMB.Core_Wire.Header_Nt_Status (Packet) = SMB.Success
          and then (SMB.Core_Wire.Encoded_U32 (Packet, 16) and 8) /= 0
          and then Same_Connection (State'Old, State)
          and then Current_Credits (State) =
            Credits_After (Current_Credits (State)'Old, Packet)
          and then Current_Credits (State) > 0
          and then Current_Phase (State) = Authenticated
          and then Current_Session_Id (State) =
            SMB.Core_Wire.Encoded_U64 (Packet, 40)
          and then Current_Session_Id (State) /= 0
          and then Current_Tree_Id (State) = Current_Tree_Id (State)'Old
          and then Last_Allocated_Handle_Ticket (State) =
            Last_Allocated_Handle_Ticket (State)'Old
          and then Handle_Table_Equivalent (State'Old, State)
          and then not Has_Pending_Request (State)
          and then Current_Async_Id (State) = 0
          and then not Has_Validated_Response (State)
          and then not Holds_Decrypted_Response (State)
          and then Has_Signing_Key (State)
          and then Current_Signing_Key (State) = Short_Key (Key)
          and then Has_SMB3_Signing_Key (State) =
            (Current_Dialect (State) = SMB.SMB2_Dialect_0311)
          and then
            (if Has_SMB3_Signing_Key (State) then
               Current_SMB3_Signing_Key (State) =
                 SMB.KDF.Derive (Short_Key (Key), SMB.KDF.Signing, Preauth))
          and then Has_Cipher_Keys (State) =
            (Current_Dialect (State) = SMB.SMB2_Dialect_0311
             and then Current_Cipher (State) /= SMB.Core_Negotiate.No_Cipher)
          and then
            (if Has_Cipher_Keys (State) then
               Current_Encryption_Key (State) =
                 Cipher_Key
                   (Key, SMB.KDF.Encryption, Preauth, Current_Cipher (State))
               and then Current_Decryption_Key (State) =
                 Cipher_Key
                   (Key, SMB.KDF.Decryption, Preauth, Current_Cipher (State))
               and then Next_Nonce (State) = 1)
          --  Encryption starts with the first request after this.
          and then Is_Encrypting (State) = Has_Cipher_Keys (State)
        else Is_Invalid (State));

   procedure Register_Handle
     (State : in out Engine_State;
      File_Id : SMB.Bytes;
      Access_Mode : Access_Kind;
      Is_Directory : Boolean;
      Token : out Handle_Token;
      Status : out SMB.Core_Status)
   with
      Post =>
       Next_Request_Id (State) = Next_Request_Id (State)'Old
       and then Current_Credits (State) = Current_Credits (State)'Old
       and then
       (if Status = SMB.Counter_Exhausted then
          Last_Allocated_Handle_Ticket (State) = SMB.QWord'Last)
       and then
       (if Status = SMB.Ok then
          Last_Allocated_Handle_Ticket (State)'Old < SMB.QWord'Last
          and Last_Allocated_Handle_Ticket (State) =
            Last_Allocated_Handle_Ticket (State)'Old + 1
          and Token.Ticket = Last_Allocated_Handle_Ticket (State)
          and
          Current_Phase (State)'Old = Share_Connected
          and not Has_Pending_Request (State)'Old
          and Create_Receipt_Matches_File_Id (State, File_Id)'Old
          and
          Handle_Matches (State, Token, File_Id, Access_Mode, Is_Directory)
          and Other_Handles_Preserved (State'Old, State)
          and not Has_Validated_Response (State)
        else State = State'Old
          and Token.Owner = 0 and Token.Epoch = 0 and Token.Ticket = 0);

   procedure Validate_Handle
     (State : Engine_State;
      Token : Handle_Token;
      Need_Read, Need_Write : Boolean;
      File_Id : out SMB.Bytes;
      Access_Mode : out Access_Kind;
      Is_Directory : out Boolean;
      Status : out SMB.Core_Status)
   with
     Post =>
       (if File_Id'Length = 16 then
          (Status = SMB.Ok) =
            Valid_Handle (State, Token, Need_Read, Need_Write)
          and then
            (if Status = SMB.Ok then
               Handle_Matches (State, Token, File_Id, Access_Mode, Is_Directory)
               and then (if Need_Read then Access_Mode /= Write_Only)
               and then (if Need_Write then Access_Mode /= Read_Only)
             else Status = SMB.Invalid_Handle_Status)
        else Status = SMB.Invalid_Length)
       and then
         (if Status /= SMB.Ok then
            (for all Index in File_Id'Range => File_Id (Index) = 0)
            and then Access_Mode = Read_Only
            and then not Is_Directory);

   procedure Discard_Response_Receipt
     (State : in out Engine_State;
      Status : out SMB.Core_Status)
   with
     Post =>
       Next_Request_Id (State) = Next_Request_Id (State)'Old
       and then Current_Credits (State) = Current_Credits (State)'Old
       and then
       Last_Allocated_Handle_Ticket (State) = Last_Allocated_Handle_Ticket (State)'Old
       and then
       Status =
         (if Has_Pending_Request (State)'Old
          then SMB.Invalid_State_Status else SMB.Ok)
       and then Connection_Context_Equivalent (State'Old, State)
       and then Current_Phase (State) = Current_Phase (State)'Old
       and then Current_Owner_Id (State) = Current_Owner_Id (State)'Old
       and then Current_Epoch (State) = Current_Epoch (State)'Old
       and then Current_Session_Id (State) =
         Current_Session_Id (State)'Old
       and then Current_Tree_Id (State) = Current_Tree_Id (State)'Old
       and then Current_Max_Read (State) = Current_Max_Read (State)'Old
       and then Current_Max_Write (State) = Current_Max_Write (State)'Old
       and then Has_Signing_Key (State) = Has_Signing_Key (State)'Old
       and then Current_Signing_Key (State) =
         Current_Signing_Key (State)'Old
       and then Handle_Table_Equivalent (State'Old, State)
       and then (if Status = SMB.Ok then
          not Has_Validated_Response (State)
          and not Has_Pending_Request (State)
          and SMB.Core_Protocol."="
            (Current_Response_Info (State),
             SMB.Core_Protocol.Response_Info'(others => <>))
        else State = State'Old);

   procedure Close_Handle
     (State : in out Engine_State;
      Token : Handle_Token;
      Status : out SMB.Core_Status;
      Close_Token : Handle_Token := (others => 0))
   with
     Post =>
       Next_Request_Id (State) = Next_Request_Id (State)'Old
       and then Current_Credits (State) = Current_Credits (State)'Old
       and then
       Last_Allocated_Handle_Ticket (State) = Last_Allocated_Handle_Ticket (State)'Old
       and then
       (if Status = SMB.Ok then
          Current_Phase (State)'Old = Share_Connected
          and not Has_Pending_Request (State)'Old
          and Valid_Handle (State, Token, False, False)'Old
          and Close_Receipt_Matches (State, Token)'Old
          and Close_Token.Owner = Token.Owner
          and Close_Token.Epoch = Token.Epoch
          and Close_Token.Ticket = Token.Ticket
          and
          not Valid_Handle (State, Token, False, False)
          and Other_Handles_Preserved (State'Old, State, Token.Ticket)
          and not Has_Validated_Response (State)
        else State = State'Old and Status = SMB.Invalid_Handle_Status);

   procedure Invalidate
     (State : in out Engine_State;
      Status : out SMB.Core_Status)
   with
     Post =>
       Current_Phase (State) = Disconnected
       and not Has_Open_Handles (State)
       and not Has_Pending_Request (State)
       and not Has_Requests_In_Flight (State)
       and not Has_Validated_Response (State)
       and Signing_Key_Is_Zero (State)
       and not Has_Signing_Key (State)
       and not Has_SMB3_Signing_Key (State)
       and Current_SMB3_Signing_Key (State) = SMB.AES.Key_128'(others => 0)
       and Current_Session_Id (State) = 0
       and Current_Tree_Id (State) = 0
       and Current_Async_Id (State) = 0
       and Current_Max_Read (State) = 0
       and Current_Max_Write (State) = 0
       and Next_Request_Id (State) = 0
       and Last_Allocated_Handle_Ticket (State) = 0
       and not Has_Cipher_Keys (State)
       and Current_Encryption_Key (State) = SMB.AES.Key_256'(others => 0)
       and Current_Decryption_Key (State) = SMB.AES.Key_256'(others => 0)
       and Next_Nonce (State) = 0
       and Current_Credits (State) = 0
       and not Has_Large_MTU (State)
       and not Is_Encrypting (State)
       and not Holds_Decrypted_Response (State)
       and SMB.Core_Protocol."="
         (Current_Response_Info (State),
          SMB.Core_Protocol.Response_Info'(others => <>))
       and Status =
         (if Current_Epoch (State)'Old = SMB.QWord'Last
          then SMB.Counter_Exhausted
          else SMB.Ok)
       and
         (if Status = SMB.Ok then
            Current_Owner_Id (State) = Current_Owner_Id (State)'Old
            and Current_Epoch (State)'Old < SMB.QWord'Last
            and Current_Epoch (State) = Current_Epoch (State)'Old + 1
          else
            Current_Owner_Id (State) = 0
            and Current_Epoch (State) = Current_Epoch (State)'Old);

   function Current_Signing_Key (State : Engine_State) return SMB.Bytes
   with Post => Current_Signing_Key'Result'Length = 16;

private

   type Share_Record is record
      Active : Boolean := False;
      Can_Open_Files : Boolean := False;
      Tree_Id : SMB.DWord := 0;
      Ticket : SMB.QWord := 0;
   end record;

   subtype Share_Slot is Natural range 0 .. Maximum_Shares - 1;
   type Share_Table is array (Share_Slot) of Share_Record;

   type Handle_Record is record
      Active : Boolean := False;
      Share : Share_Slot := 0;
      Ticket : SMB.QWord := 0;
      File_Id : SMB.Bytes (0 .. 15) := (others => 0);
      Access_Mode : Access_Kind := Read_Only;
      Is_Directory : Boolean := False;
   end record;

   type Handle_Table is array (Handle_Slot)
      of Handle_Record;

   type Sent_Request is record
      Active : Boolean := False;
      Expected : Request_Expectation;
      Async_Id : SMB.QWord := 0;
   end record;

   subtype Request_Slot is Natural range 0 .. Maximum_In_Flight - 1;
   type Request_Table is array (Request_Slot) of Sent_Request;

   type Engine_State is record
      Current : Phase := Disconnected;
      Owner_Id : SMB.QWord := 0;
      Epoch : SMB.QWord := 0;
      Next_Message_Id : SMB.QWord := 0;
      Next_Ticket : SMB.QWord := 0;
      Session_Id : SMB.QWord := 0;
      --  In the phase Share_Connected, the slot of the current share.
      Share : Share_Slot := 0;
      Shares : Share_Table;
      Max_Read : Natural := 0;
      Max_Write : Natural := 0;
      --  Credits granted and not yet spent, and SMB2_GLOBAL_CAP_LARGE_MTU.
      Credits : Natural range 0 .. Maximum_Credits := 0;
      Large_MTU : Boolean := False;
      Signing_Key : SMB.Bytes (0 .. 15) := (others => 0);
      Has_Key : Boolean := False;
      SMB3_Key : SMB.AES.Key_128 := (others => 0);
      Has_SMB3_Key : Boolean := False;
      Encryption_Key : SMB.AES.Key_256 := (others => 0);
      Decryption_Key : SMB.AES.Key_256 := (others => 0);
      Has_Cipher_Keys : Boolean := False;
      Encrypting : Boolean := False;
      Decrypted : Boolean := False;
      Nonce_Counter : SMB.QWord := 0;
      Dialect : SMB.Word := 0;
      Cipher : SMB.Core_Negotiate.Cipher_Id := SMB.Core_Negotiate.No_Cipher;
      --  Read only under 3.1.1, for which Mark_Negotiated sets it; the
      --  dialect that resets set to 0 hides it (see Current_Signing).
      Signing : SMB.Core_Negotiate.SMB3_Signing_Id :=
        SMB.Core_Negotiate.AES_CMAC;
      Preauth : SMB.Core_Preauth.Hash_Value := SMB.Core_Preauth.Initial;
      Pending : Boolean := False;
      Pending_Async_Id : SMB.QWord := 0;
      Pending_Expected : Request_Expectation;
      In_Flight : Request_Table;
      Receipt_Valid : Boolean := False;
      Receipt_Command : SMB.Core_Wire.Command_Code := 0;
      Receipt_Status : SMB.DWord := 0;
      Receipt_Signed : Boolean := False;
      Receipt_MIC_Valid : Boolean := False;
      Receipt_Close_Token : Handle_Token := (others => 0);
      Receipt_Info : SMB.Core_Protocol.Response_Info;
      Handles : Handle_Table;
   end record
   with Type_Invariant =>
     Requests_Are_Valid (Engine_State)
     and then Shares_Are_Valid (Engine_State);

   function Has_Room (State : Engine_State) return Boolean is
     (for some Item of State.In_Flight => not Item.Active);

   --  The pending request can be parked. Those in flight are READs and
   --  WRITEs, and no other request is pending beside them. Every request has
   --  a MessageId of its own, and the next one's is higher than all of them.
   --  A request for a share is for the current one.
   function Requests_Are_Valid (State : Engine_State) return Boolean is
     ((if State.Pending
       then Has_Room (State)
         and then State.Pending_Expected.Message_Id < State.Next_Message_Id
         and then
           (if State.Pending_Expected.Command >= 4
            then State.Current = Share_Connected
              and then State.Pending_Expected.Tree_Id =
                State.Shares (State.Share).Tree_Id)
         and then
           (if State.Pending_Expected.Command not in 8 | 9
            then (for all Item of State.In_Flight => not Item.Active)))
      and then
        (for all Slot in Request_Slot =>
           (if State.In_Flight (Slot).Active then
              State.Current = Share_Connected
              and then State.In_Flight (Slot).Expected.Tree_Id =
                State.Shares (State.Share).Tree_Id
              and then State.In_Flight (Slot).Expected.Command in 8 | 9
              and then State.In_Flight (Slot).Expected.Message_Id <
                State.Next_Message_Id
              and then
                (if State.Pending
                 then State.In_Flight (Slot).Expected.Message_Id /=
                   State.Pending_Expected.Message_Id)
              and then
                (for all Other in Request_Slot =>
                   (if Other /= Slot and then State.In_Flight (Other).Active
                    then State.In_Flight (Other).Expected.Message_Id /=
                      State.In_Flight (Slot).Expected.Message_Id)))));

   function Has_Room_For_Share (State : Engine_State) return Boolean is
     (for some Item of State.Shares => not Item.Active);

   --  A TREE_CONNECT has begun, and its share is not in the table yet.
   function Is_Connecting_Share (State : Engine_State) return Boolean is
     ((State.Pending and then State.Pending_Expected.Command = 3)
      or else (State.Receipt_Valid and then State.Receipt_Command = 3));

   --  There are shares only in a session. Each has a TreeId and a ticket of
   --  its own. The ticket is where Next_Message_Id stood when the share came
   --  into the table. Its TREE_CONNECT had raised that, so no share has got
   --  this ticket before. For a share to come there is a free slot. Every
   --  open file is on one of the shares.
   function Shares_Are_Valid (State : Engine_State) return Boolean is
     ((if State.Current = Share_Connected
       then State.Shares (State.Share).Active)
      and then
        (if Is_Connecting_Share (State)
         then Has_Room_For_Share (State) and then State.Next_Message_Id > 0)
      and then
        (for all Slot in Share_Slot =>
           (if State.Shares (Slot).Active then
              State.Current in Authenticated | Share_Connected
              and then State.Shares (Slot).Tree_Id /= 0
              and then State.Shares (Slot).Ticket in
                1 .. State.Next_Message_Id
              and then
                (if Is_Connecting_Share (State)
                 then State.Shares (Slot).Ticket < State.Next_Message_Id)
              and then
                (for all Other in Share_Slot =>
                   (if Other /= Slot and then State.Shares (Other).Active
                    then State.Shares (Other).Tree_Id /=
                        State.Shares (Slot).Tree_Id
                      and then State.Shares (Other).Ticket /=
                        State.Shares (Slot).Ticket))))
      and then
        (for all Item of State.Handles =>
           (if Item.Active
            then Item.Ticket /= 0
              and then State.Shares (Item.Share).Active)));

   function Only_SMB3_Keys_Changed (Before, After : Engine_State) return Boolean
   is (After.Current = Before.Current
       and then After.Owner_Id = Before.Owner_Id
       and then After.Epoch = Before.Epoch
       and then After.Next_Message_Id = Before.Next_Message_Id
       and then After.Next_Ticket = Before.Next_Ticket
       and then After.Session_Id = Before.Session_Id
       and then After.Share = Before.Share
       and then After.Shares = Before.Shares
       and then After.Max_Read = Before.Max_Read
       and then After.Max_Write = Before.Max_Write
       and then After.Credits = Before.Credits
       and then After.Large_MTU = Before.Large_MTU
       and then After.Signing_Key = Before.Signing_Key
       and then After.Has_Key = Before.Has_Key
       and then After.Dialect = Before.Dialect
       and then After.Cipher = Before.Cipher
       and then After.Signing = Before.Signing
       and then After.Preauth = Before.Preauth
       and then After.Pending = Before.Pending
       and then After.Pending_Async_Id = Before.Pending_Async_Id
       and then After.Pending_Expected = Before.Pending_Expected
       and then After.In_Flight = Before.In_Flight
       and then After.Receipt_Valid = Before.Receipt_Valid
       and then After.Receipt_Command = Before.Receipt_Command
       and then After.Receipt_Status = Before.Receipt_Status
       and then After.Receipt_Signed = Before.Receipt_Signed
       and then After.Receipt_MIC_Valid = Before.Receipt_MIC_Valid
       and then After.Receipt_Close_Token = Before.Receipt_Close_Token
       and then SMB.Core_Protocol."=" (After.Receipt_Info, Before.Receipt_Info)
       and then After.Handles = Before.Handles
       and then After.Encrypting = Before.Encrypting
       and then After.Decrypted = Before.Decrypted);

   --  Every field but those that say which share is the current one.
   function Only_Share_Selected (Before, After : Engine_State) return Boolean
   is (After.Owner_Id = Before.Owner_Id
       and then After.Epoch = Before.Epoch
       and then After.Next_Message_Id = Before.Next_Message_Id
       and then After.Next_Ticket = Before.Next_Ticket
       and then After.Session_Id = Before.Session_Id
       and then After.Shares = Before.Shares
       and then After.Max_Read = Before.Max_Read
       and then After.Max_Write = Before.Max_Write
       and then After.Credits = Before.Credits
       and then After.Large_MTU = Before.Large_MTU
       and then After.Signing_Key = Before.Signing_Key
       and then After.Has_Key = Before.Has_Key
       and then After.SMB3_Key = Before.SMB3_Key
       and then After.Has_SMB3_Key = Before.Has_SMB3_Key
       and then After.Encryption_Key = Before.Encryption_Key
       and then After.Decryption_Key = Before.Decryption_Key
       and then After.Has_Cipher_Keys = Before.Has_Cipher_Keys
       and then After.Encrypting = Before.Encrypting
       and then After.Decrypted = Before.Decrypted
       and then After.Nonce_Counter = Before.Nonce_Counter
       and then After.Dialect = Before.Dialect
       and then After.Cipher = Before.Cipher
       and then After.Signing = Before.Signing
       and then After.Preauth = Before.Preauth
       and then After.Pending = Before.Pending
       and then After.Pending_Async_Id = Before.Pending_Async_Id
       and then After.Pending_Expected = Before.Pending_Expected
       and then After.In_Flight = Before.In_Flight
       and then After.Receipt_Valid = Before.Receipt_Valid
       and then After.Receipt_Command = Before.Receipt_Command
       and then After.Receipt_Status = Before.Receipt_Status
       and then After.Receipt_Signed = Before.Receipt_Signed
       and then After.Receipt_MIC_Valid = Before.Receipt_MIC_Valid
       and then After.Receipt_Close_Token = Before.Receipt_Close_Token
       and then SMB.Core_Protocol."=" (After.Receipt_Info, Before.Receipt_Info)
       and then After.Handles = Before.Handles);

   --  Every field but the nonce counter.
   function Only_Nonce_Advanced (Before, After : Engine_State) return Boolean
   is (After.Current = Before.Current
       and then After.Owner_Id = Before.Owner_Id
       and then After.Epoch = Before.Epoch
       and then After.Next_Message_Id = Before.Next_Message_Id
       and then After.Next_Ticket = Before.Next_Ticket
       and then After.Session_Id = Before.Session_Id
       and then After.Share = Before.Share
       and then After.Shares = Before.Shares
       and then After.Max_Read = Before.Max_Read
       and then After.Max_Write = Before.Max_Write
       and then After.Credits = Before.Credits
       and then After.Large_MTU = Before.Large_MTU
       and then After.Signing_Key = Before.Signing_Key
       and then After.Has_Key = Before.Has_Key
       and then After.SMB3_Key = Before.SMB3_Key
       and then After.Has_SMB3_Key = Before.Has_SMB3_Key
       and then After.Encryption_Key = Before.Encryption_Key
       and then After.Decryption_Key = Before.Decryption_Key
       and then After.Has_Cipher_Keys = Before.Has_Cipher_Keys
       and then After.Encrypting = Before.Encrypting
       and then After.Decrypted = Before.Decrypted
       and then After.Dialect = Before.Dialect
       and then After.Cipher = Before.Cipher
       and then After.Signing = Before.Signing
       and then After.Preauth = Before.Preauth
       and then After.Pending = Before.Pending
       and then After.Pending_Async_Id = Before.Pending_Async_Id
       and then After.Pending_Expected = Before.Pending_Expected
       and then After.In_Flight = Before.In_Flight
       and then After.Receipt_Valid = Before.Receipt_Valid
       and then After.Receipt_Command = Before.Receipt_Command
       and then After.Receipt_Status = Before.Receipt_Status
       and then After.Receipt_Signed = Before.Receipt_Signed
       and then After.Receipt_MIC_Valid = Before.Receipt_MIC_Valid
       and then After.Receipt_Close_Token = Before.Receipt_Close_Token
       and then SMB.Core_Protocol."=" (After.Receipt_Info, Before.Receipt_Info)
       and then After.Handles = Before.Handles);

   --  Every field but the decrypted-response flag.
   function Only_Decryption_Recorded
     (Before, After : Engine_State) return Boolean
   is (After.Current = Before.Current
       and then After.Owner_Id = Before.Owner_Id
       and then After.Epoch = Before.Epoch
       and then After.Next_Message_Id = Before.Next_Message_Id
       and then After.Next_Ticket = Before.Next_Ticket
       and then After.Session_Id = Before.Session_Id
       and then After.Share = Before.Share
       and then After.Shares = Before.Shares
       and then After.Max_Read = Before.Max_Read
       and then After.Max_Write = Before.Max_Write
       and then After.Credits = Before.Credits
       and then After.Large_MTU = Before.Large_MTU
       and then After.Signing_Key = Before.Signing_Key
       and then After.Has_Key = Before.Has_Key
       and then After.SMB3_Key = Before.SMB3_Key
       and then After.Has_SMB3_Key = Before.Has_SMB3_Key
       and then After.Encryption_Key = Before.Encryption_Key
       and then After.Decryption_Key = Before.Decryption_Key
       and then After.Has_Cipher_Keys = Before.Has_Cipher_Keys
       and then After.Encrypting = Before.Encrypting
       and then After.Nonce_Counter = Before.Nonce_Counter
       and then After.Dialect = Before.Dialect
       and then After.Cipher = Before.Cipher
       and then After.Signing = Before.Signing
       and then After.Preauth = Before.Preauth
       and then After.Pending = Before.Pending
       and then After.Pending_Async_Id = Before.Pending_Async_Id
       and then After.Pending_Expected = Before.Pending_Expected
       and then After.In_Flight = Before.In_Flight
       and then After.Receipt_Valid = Before.Receipt_Valid
       and then After.Receipt_Command = Before.Receipt_Command
       and then After.Receipt_Status = Before.Receipt_Status
       and then After.Receipt_Signed = Before.Receipt_Signed
       and then After.Receipt_MIC_Valid = Before.Receipt_MIC_Valid
       and then After.Receipt_Close_Token = Before.Receipt_Close_Token
       and then SMB.Core_Protocol."=" (After.Receipt_Info, Before.Receipt_Info)
       and then After.Handles = Before.Handles);

   --  Every field but the pending request's and the requests in flight.
   function Only_Requests_Moved (Before, After : Engine_State) return Boolean
   is (After.Current = Before.Current
       and then After.Owner_Id = Before.Owner_Id
       and then After.Epoch = Before.Epoch
       and then After.Next_Message_Id = Before.Next_Message_Id
       and then After.Next_Ticket = Before.Next_Ticket
       and then After.Session_Id = Before.Session_Id
       and then After.Share = Before.Share
       and then After.Shares = Before.Shares
       and then After.Max_Read = Before.Max_Read
       and then After.Max_Write = Before.Max_Write
       and then After.Credits = Before.Credits
       and then After.Large_MTU = Before.Large_MTU
       and then After.Signing_Key = Before.Signing_Key
       and then After.Has_Key = Before.Has_Key
       and then After.SMB3_Key = Before.SMB3_Key
       and then After.Has_SMB3_Key = Before.Has_SMB3_Key
       and then After.Encryption_Key = Before.Encryption_Key
       and then After.Decryption_Key = Before.Decryption_Key
       and then After.Has_Cipher_Keys = Before.Has_Cipher_Keys
       and then After.Encrypting = Before.Encrypting
       and then After.Decrypted = Before.Decrypted
       and then After.Nonce_Counter = Before.Nonce_Counter
       and then After.Dialect = Before.Dialect
       and then After.Cipher = Before.Cipher
       and then After.Signing = Before.Signing
       and then After.Preauth = Before.Preauth
       and then After.Receipt_Valid = Before.Receipt_Valid
       and then After.Receipt_Command = Before.Receipt_Command
       and then After.Receipt_Status = Before.Receipt_Status
       and then After.Receipt_Signed = Before.Receipt_Signed
       and then After.Receipt_MIC_Valid = Before.Receipt_MIC_Valid
       and then After.Receipt_Close_Token = Before.Receipt_Close_Token
       and then SMB.Core_Protocol."=" (After.Receipt_Info, Before.Receipt_Info)
       and then After.Handles = Before.Handles);

   function Has_Pending_Request (State : Engine_State) return Boolean is
     (State.Pending);

   function Has_Validated_Response (State : Engine_State) return Boolean is
     (State.Receipt_Valid);

   function Response_Receipt_Matches
     (State : Engine_State;
      Command : SMB.Core_Wire.Command_Code;
      Nt_Status : SMB.DWord;
      Signed, MIC_Valid : Boolean) return Boolean is
     (State.Receipt_Valid
      and then State.Receipt_Command = Command
      and then State.Receipt_Status = Nt_Status
      and then State.Receipt_Signed = Signed
      and then State.Receipt_MIC_Valid = MIC_Valid);

   function Pending_Request_Matches
     (State : Engine_State;
     Expected : Request_Expectation) return Boolean is
     (State.Pending
      and then State.Pending_Expected = Expected);

   function Pending_Request (State : Engine_State) return Request_Expectation
   is (State.Pending_Expected);

   function Pending_Command
     (State : Engine_State) return SMB.Core_Wire.Command_Code is
     (State.Pending_Expected.Command);

   function Pending_Response_Is_Signed
     (State : Engine_State) return Boolean is
     (State.Pending_Expected.Signed);

   function Response_Header_Matches_Request
     (State : Engine_State; Packet : SMB.Bytes; Interim : Boolean)
      return Boolean is
     (State.Pending
      and then Packet'Length >= SMB.Core_Wire.Header_Size
      and then Packet'Length <= SMB.Maximum_Frame_Size
      and then SMB.Core_Wire.Encoded_U16 (Packet, 12) =
        SMB.Word (State.Pending_Expected.Command)
      and then SMB.Core_Wire.Encoded_U64 (Packet, 24) =
        State.Pending_Expected.Message_Id
      and then
        (if State.Pending_Expected.Match_Session then
           SMB.Core_Wire.Encoded_U64 (Packet, 40) =
             State.Pending_Expected.Session_Id)
      and then
        (if State.Pending_Expected.Match_Tree
           and not Interim and State.Pending_Async_Id = 0
         then
           SMB.Core_Wire.Encoded_U32 (Packet, 36) =
             State.Pending_Expected.Tree_Id)
      and then (SMB.Core_Wire.Encoded_U32 (Packet, 16) and 1) /= 0
      and then ((SMB.Core_Wire.Encoded_U32 (Packet, 16) and 2) /= 0) =
        (Interim or State.Pending_Async_Id /= 0)
      and then (SMB.Core_Wire.Header_Nt_Status (Packet) = SMB.Status_Pending) =
        Interim
      and then
        (if Interim or State.Pending_Async_Id /= 0 then
           SMB.Core_Wire.Encoded_U64 (Packet, 32) /= 0
           and then
             (if State.Pending_Async_Id /= 0 then
                SMB.Core_Wire.Encoded_U64 (Packet, 32) = State.Pending_Async_Id))
      --  A decrypted response may carry the SIGNED flag or not.
      and then
        (if not Interim and not State.Decrypted then
           ((SMB.Core_Wire.Encoded_U32 (Packet, 16) and 8) /= 0) =
             State.Pending_Expected.Signed));

end SMB.Engine;
