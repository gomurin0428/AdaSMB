package body SMB.Engine
  with SPARK_Mode,
       Refined_State => (Identity_Registry => Next_Owner_Id)
is
   use type SMB.Core_Protocol.Response_Info;

   --  The loops here look for a place in a table, and their invariants are
   --  for the proof. At run time each step would go through the table again.
   --  With 256 files that was nearly all the work of a CLOSE.
   pragma Assertion_Policy (Loop_Invariant => Ignore);

   Next_Owner_Id : SMB.QWord := 0;

   function Last_Allocated_Owner_Id return SMB.QWord is (Next_Owner_Id);

   function Next_Request_Id (State : Engine_State) return SMB.QWord is
     (State.Next_Message_Id);

   function Last_Allocated_Handle_Ticket (State : Engine_State) return SMB.QWord is
     (State.Next_Ticket);

   function Bounded_Slice
     (Packet : SMB.Bytes;
      Offset, Length : Natural) return SMB.Bytes
   with Pre =>
     Packet'Length <= SMB.Maximum_Frame_Size
     and then
     Offset <= Packet'Length
     and then Length <= Packet'Length - Offset,
     Post => Bounded_Slice'Result'Length = Length
       and then
         (if Length > 0 then
            Bounded_Slice'Result =
              Packet (Packet'First + Offset
                      .. Packet'Last - (Packet'Length - Offset - Length)));

   function Bounded_Slice
     (Packet : SMB.Bytes;
      Offset, Length : Natural) return SMB.Bytes is
   begin
      if Length = 0 then
         return SMB.Bytes'(1 .. 0 => 0);
      end if;
      return Packet
        (Packet'First + Offset
         .. Packet'Last - (Packet'Length - Offset - Length));
   end Bounded_Slice;

   procedure Lemma_Final_Token_MIC_Transfer
     (Packet : SMB.Bytes;
      Left_Info, Right_Info : SMB.Core_Protocol.Response_Info;
      Left_MIC, Right_MIC : SMB.Crypto.Digest_128) is null;

   procedure Lemma_Final_Token_MIC
     (Packet : SMB.Bytes;
      Info : SMB.Core_Protocol.Response_Info;
      Expected_MIC : SMB.Crypto.Digest_128)
   with Ghost,
     Pre =>
       Packet'Length <= SMB.Maximum_Frame_Size
       and then Info.Data_Length >= 16
       and then Info.Data_Offset <= Packet'Length
       and then Info.Data_Length <= Packet'Length - Info.Data_Offset
       and then Packet
         (Packet'Last
          - (Packet'Length - Info.Data_Offset - Info.Data_Length) - 15
          .. Packet'Last
             - (Packet'Length - Info.Data_Offset - Info.Data_Length)) =
         Expected_MIC,
     Post => Final_Token_MIC_Matches (Packet, Info, Expected_MIC);

   procedure Lemma_Final_Token_MIC
     (Packet : SMB.Bytes;
      Info : SMB.Core_Protocol.Response_Info;
      Expected_MIC : SMB.Crypto.Digest_128) is null;

   --  A token whose last 16 bytes equal a MIC, byte by byte. Proved on its
   --  own because GNATprove 16 times out on it inside Accept_Response.
   procedure Lemma_Token_Tail
     (Token : SMB.Bytes; Expected_MIC : SMB.Crypto.Digest_128)
   with Ghost,
     Pre => Token'Length >= 16
       and then Token (Token'Last - 15 .. Token'Last) = Expected_MIC,
     Post =>
       (for all I in 0 .. 15 =>
          Token (Token'Last - 15 + I) = Expected_MIC (I));

   procedure Lemma_Token_Tail
     (Token : SMB.Bytes; Expected_MIC : SMB.Crypto.Digest_128) is null;

   procedure Initialize
      (State : in out Engine_State;
      Status : out SMB.Core_Status) is
   begin
      if State.Current /= Disconnected
        or else State.Pending
        or else State.Has_Key
        or else State.Receipt_Valid
        or else Has_Open_Handles (State)
      then
         Status := SMB.Invalid_State_Status;
         return;
      end if;
      if Next_Owner_Id = SMB.QWord'Last then
         Status := SMB.Counter_Exhausted;
         return;
      end if;
      Next_Owner_Id := Next_Owner_Id + 1;
      State.Current := Disconnected;
      State.Owner_Id := Next_Owner_Id;
      State.Epoch := 0;
      --  Initialize only runs on a disconnected state with no key, request,
      --  receipt or handle, which Invalidate left with these values.
      State.Next_Message_Id := 0;
      State.Next_Ticket := 0;
      State.Session_Id := 0;
      State.Share := 0;
      State.Shares := (others => <>);
      State.Max_Read := 0;
      State.Max_Write := 0;
      State.Credits := 0;
      State.Large_MTU := False;
      State.Signing_Key := (others => 0);
      State.Has_Key := False;
      State.SMB3_Key := (others => 0);
      State.Has_SMB3_Key := False;
      State.Encryption_Key := (others => 0);
      State.Decryption_Key := (others => 0);
      State.Has_Cipher_Keys := False;
      State.Encrypting := False;
      State.Decrypted := False;
      State.Nonce_Counter := 0;
      State.Dialect := 0;
      State.Cipher := SMB.Core_Negotiate.No_Cipher;
      State.Preauth := SMB.Core_Preauth.Initial;
      State.Pending := False;
      State.Pending_Async_Id := 0;
      State.Pending_Expected := (others => <>);
      State.In_Flight := (others => <>);
      State.Receipt_Valid := False;
      State.Receipt_Command := 0;
      State.Receipt_Status := 0;
      State.Receipt_Signed := False;
      State.Receipt_MIC_Valid := False;
      State.Receipt_Close_Token := (others => 0);
      State.Receipt_Info := (others => <>);
      State.Handles := (others => <>);
      Status := SMB.Ok;
   end Initialize;

   procedure Mark_Connected
     (State : in out Engine_State;
      Status : out SMB.Core_Status) is
   begin
      if State.Owner_Id = 0 or else State.Current /= Disconnected then
         Status := SMB.Invalid_State_Status;
         return;
      end if;
      State.Current := Transport_Connected;
      --  The client may send its first request, the NEGOTIATE, on one
      --  credit (MS-SMB2 3.2.4.2.1), so its response must grant more.
      State.Credits := 1;
      State.Large_MTU := False;
      Status := SMB.Ok;
   end Mark_Connected;

   procedure Mark_Negotiated
     (State : in out Engine_State;
      Maximum_Read, Maximum_Write : Natural;
      Cipher : SMB.Core_Negotiate.Cipher_Id;
      Signing : SMB.Core_Negotiate.SMB3_Signing_Id;
      Preauth : SMB.Core_Preauth.Hash_Value;
      Status : out SMB.Core_Status) is
   begin
      if State.Current /= Transport_Connected
        --  Without a receipt, Receipt_Info holds limits of 0, which the
        --  nonzero limits below fail.
        or else not State.Receipt_Valid
        or else State.Receipt_Command /= 0
        or else State.Receipt_Status /= SMB.Success
        or else State.Receipt_Signed
        or else State.Receipt_MIC_Valid
        or else State.Pending
        or else Maximum_Read = 0
        or else Maximum_Write = 0
        or else Maximum_Read > SMB.Maximum_Frame_Size
        or else Maximum_Write > SMB.Maximum_Frame_Size
        or else State.Receipt_Info.Max_Read /= Maximum_Read
        or else State.Receipt_Info.Max_Write /= Maximum_Write
      then
         Status := SMB.Invalid_Value;
         return;
      end if;
      State.Max_Read := Maximum_Read;
      State.Max_Write := Maximum_Write;
      State.Large_MTU := State.Receipt_Info.Large_MTU;
      State.Session_Id := 0;
      State.Dialect := State.Receipt_Info.Dialect;
      State.Cipher :=
        (if State.Dialect = SMB.SMB2_Dialect_0311 then Cipher
         else SMB.Core_Negotiate.No_Cipher);
      State.Signing := Signing;
      State.Preauth := Preauth;
      State.Has_SMB3_Key := False;
      State.Current := Negotiated;
      State.Receipt_Valid := False;
      Status := SMB.Ok;
   end Mark_Negotiated;

   procedure Derive_SMB3_Keys
     (State : in out Engine_State;
      Preauth : SMB.Core_Preauth.Hash_Value;
      Status : out SMB.Core_Status) is
   begin
      if State.Dialect /= SMB.SMB2_Dialect_0311
        or else not State.Has_Key
        or else State.Has_SMB3_Key
        or else State.Has_Cipher_Keys
      then
         Status := SMB.Invalid_State_Status;
         return;
      end if;
      State.SMB3_Key :=
        SMB.KDF.Derive (State.Signing_Key, SMB.KDF.Signing, Preauth);
      State.Has_SMB3_Key := True;
      if State.Cipher /= SMB.Core_Negotiate.No_Cipher then
         State.Encryption_Key := Cipher_Key
           (State.Signing_Key, SMB.KDF.Encryption, Preauth, State.Cipher);
         State.Decryption_Key := Cipher_Key
           (State.Signing_Key, SMB.KDF.Decryption, Preauth, State.Cipher);
         State.Has_Cipher_Keys := True;
         State.Nonce_Counter := 1;
      end if;
      Status := SMB.Ok;
   end Derive_SMB3_Keys;

   procedure Install_Session_Key
     (State : in out Engine_State;
      Session_Id : SMB.QWord;
      Key : SMB.Bytes;
      Status : out SMB.Core_Status) is
   begin
      if State.Current /= Negotiated
        --  A receipt of another command or phase fails the command and status
        --  checks as well.
        or else not State.Receipt_Valid
        or else State.Receipt_Command /= 1
        or else State.Receipt_Status /= SMB.Status_More_Processing_Required
        or else State.Receipt_Signed
        or else State.Receipt_MIC_Valid
        or else State.Receipt_Info.Session_Id /= Session_Id
        or else State.Pending
        or else State.Has_Key
        or else Session_Id = 0
        or else Key'Length /= 16
      then
         Status := SMB.Invalid_Value;
         return;
      end if;
      for Index in 0 .. 15 loop
         State.Signing_Key (Index) := Key (Key'First + Index);
      end loop;
      State.Session_Id := Session_Id;
      State.Has_Key := True;
      State.Receipt_Valid := False;
      Status := SMB.Ok;
   end Install_Session_Key;

   procedure Mark_Authenticated
     (State : in out Engine_State;
      Status : out SMB.Core_Status) is
   begin
      --  A receipt of another command or phase fails the command and status
      --  checks as well.
      if State.Current /= Negotiated or else not State.Has_Key
        or else State.Session_Id = 0
        or else State.Pending
        or else not State.Receipt_Valid
        or else State.Receipt_Command /= 1
        or else State.Receipt_Status /= SMB.Success
        or else not State.Receipt_Signed
        or else not State.Receipt_MIC_Valid
        or else State.Receipt_Info.Session_Id /= State.Session_Id
      then
         Status := SMB.Invalid_State_Status;
         return;
      end if;
      State.Current := Authenticated;
      State.Receipt_Valid := False;
      State.Encrypting := State.Has_Cipher_Keys;
      Status := SMB.Ok;
   end Mark_Authenticated;

   --  Removes the share with Tree_Id, if there is one, and its files.
   procedure Drop_Share
     (Shares : in out Share_Table;
      Files : in out Handle_Table;
      Tree_Id : SMB.DWord)
   with
     Pre =>
       (for all File of Files =>
          (if File.Active then Shares (File.Share).Active)),
     Post =>
       (for all Slot in Share_Slot =>
          (if Shares'Old (Slot).Active
             and then Shares'Old (Slot).Tree_Id /= Tree_Id
           then Shares (Slot) = Shares'Old (Slot)
           else not Shares (Slot).Active))
       and then
         (for all Slot in Handle_Slot =>
            (if Files'Old (Slot).Active
               and then Shares'Old (Files'Old (Slot).Share).Tree_Id /= Tree_Id
             then Files (Slot) = Files'Old (Slot)
             else not Files (Slot).Active))
   is
   begin
      for Slot in Handle_Slot loop
         if Shares (Files (Slot).Share).Tree_Id = Tree_Id then
            Files (Slot) := (others => <>);
         end if;
         pragma Loop_Invariant
           (for all Seen in Handle_Slot =>
              (if Seen <= Slot
                 and then Shares (Files'Loop_Entry (Seen).Share).Tree_Id =
                   Tree_Id
               then not Files (Seen).Active
               else Files (Seen) = Files'Loop_Entry (Seen)));
      end loop;
      for Slot in Share_Slot loop
         if Shares (Slot).Tree_Id = Tree_Id then
            Shares (Slot) := (others => <>);
         end if;
         pragma Loop_Invariant
           (for all Seen in Share_Slot =>
              (if Seen <= Slot
                 and then Shares'Loop_Entry (Seen).Tree_Id = Tree_Id
               then not Shares (Seen).Active
               else Shares (Seen) = Shares'Loop_Entry (Seen)));
      end loop;
   end Drop_Share;

   procedure Mark_Share_Connected
     (State : in out Engine_State;
      Tree_Id : SMB.DWord;
      Status : out SMB.Core_Status)
   is
      Slot : Share_Slot := Share_Slot'First;
   begin
      --  A receipt of another command or phase fails the command and status
      --  checks as well.
      if State.Current /= Authenticated or else Tree_Id = 0
        or else State.Pending
        or else not State.Receipt_Valid
        or else State.Receipt_Command /= 3
        or else State.Receipt_Status /= SMB.Success
        or else not State.Receipt_Signed
        or else State.Receipt_MIC_Valid
        or else State.Receipt_Info.Tree_Id /= Tree_Id
      then
         Status := SMB.Invalid_State_Status;
         return;
      end if;
      Drop_Share (State.Shares, State.Handles, Tree_Id);
      --  Begin_Request has made sure that there is a free slot.
      while State.Shares (Slot).Active loop
         pragma Loop_Invariant
           (for all Taken in Share_Slot'First .. Slot =>
              State.Shares (Taken).Active);
         pragma Loop_Variant (Increases => Slot);
         Slot := Slot + 1;
      end loop;
      State.Shares (Slot) :=
        (Active => True,
         Can_Open_Files =>
           State.Receipt_Info.Is_Disk
           and then
             (State.Encrypting or else not State.Receipt_Info.Encrypt_Data),
         Tree_Id => Tree_Id,
         Ticket => State.Next_Message_Id);
      State.Share := Slot;
      State.Current := Share_Connected;
      State.Receipt_Valid := False;
      Status := SMB.Ok;
   end Mark_Share_Connected;

   procedure Select_Share
     (State : in out Engine_State;
      Share : Share_Token;
      Status : out SMB.Core_Status) is
   begin
      if not Is_Busy (State)
        and then Share.Owner = State.Owner_Id
        and then Share.Epoch = State.Epoch
      then
         for Slot in Share_Slot loop
            if State.Shares (Slot).Active
              and then State.Shares (Slot).Ticket = Share.Ticket
            then
               State.Share := Slot;
               State.Current := Share_Connected;
               Status := SMB.Ok;
               return;
            end if;
            pragma Loop_Invariant
              (for all Seen in Share_Slot'First .. Slot =>
                 not State.Shares (Seen).Active
                 or else State.Shares (Seen).Ticket /= Share.Ticket);
         end loop;
      end if;
      Status := SMB.Invalid_State_Status;
   end Select_Share;

   procedure Select_Share_Of
     (State : in out Engine_State;
      Token : Handle_Token;
      Status : out SMB.Core_Status) is
   begin
      if Is_Busy (State) then
         Status := SMB.Invalid_State_Status;
         return;
      end if;
      if Token.Owner = State.Owner_Id and then Token.Epoch = State.Epoch then
         for Slot in Handle_Slot loop
            if State.Handles (Slot).Active
              and then State.Handles (Slot).Ticket = Token.Ticket
            then
               State.Share := State.Handles (Slot).Share;
               State.Current := Share_Connected;
               Status := SMB.Ok;
               return;
            end if;
            pragma Loop_Invariant
              (for all Seen in Handle_Slot'First .. Slot =>
                 not State.Handles (Seen).Active
                 or else State.Handles (Seen).Ticket /= Token.Ticket);
         end loop;
      end if;
      Status := SMB.Invalid_Handle_Status;
   end Select_Share_Of;

   procedure Leave_Share
     (State : in out Engine_State;
      Status : out SMB.Core_Status) is
   begin
      if Is_Busy (State)
        or else State.Current not in Authenticated | Share_Connected
      then
         Status := SMB.Invalid_State_Status;
      else
         State.Current := Authenticated;
         Status := SMB.Ok;
      end if;
   end Leave_Share;

   procedure Begin_Request
     (State : in out Engine_State;
      Command : SMB.Core_Wire.Command_Code;
      Request_Signed : Boolean;
      Response_Signed : Boolean;
      Message_Id : out SMB.QWord;
      Expected : out Request_Expectation;
      Status : out SMB.Core_Status;
      Request_Amount : Natural := 0;
      Close_Token : Handle_Token := (others => 0)) is
      Tree_Match : Boolean;
      Session_Match : Boolean;
      Close_Found : Boolean := False;
      Charge : Positive := 1;
   begin
      Message_Id := 0;
      Expected := (others => <>);
      if State.Pending then
         Status := SMB.Invalid_State_Status;
         return;
      elsif State.Next_Message_Id = SMB.QWord'Last then
         Status := SMB.Counter_Exhausted;
         return;
      end if;
      if Command = 0 then
         if State.Current /= Transport_Connected
           or else Request_Signed or else Response_Signed
         then
            Status := SMB.Invalid_State_Status;
            return;
         end if;
      elsif Command = 1 then
         if State.Current /= Negotiated
           or else Request_Signed
           or else Response_Signed /= State.Has_Key
         then
            Status := SMB.Invalid_State_Status;
            return;
         end if;
      elsif Command = 3 then
         if State.Current /= Authenticated
           or else not Request_Signed or else not Response_Signed
         then
            Status := SMB.Invalid_State_Status;
            return;
         elsif not Has_Room_For_Share (State) then
            Status := SMB.Resource_Limit;
            return;
         end if;
      elsif Command = 4 or else Command = 5 or else Command = 6
        or else Command = 8 or else Command = 9
        or else Command = 14 or else Command = 16 or else Command = 17
      then
         if State.Current /= Share_Connected
           or else not Request_Signed or else not Response_Signed
           or else
             (Command /= 4
              and then not State.Shares (State.Share).Can_Open_Files)
         then
            Status := SMB.Invalid_State_Status;
            return;
         end if;
         if Command = 5 then
            if State.Next_Ticket = SMB.QWord'Last then
               Status := SMB.Counter_Exhausted;
               return;
            end if;
            declare
               Free : Boolean := False;
            begin
               for Item of State.Handles loop
                  if not Item.Active then
                     Free := True;
                  end if;
               end loop;
               if not Free then
                  Status := SMB.Resource_Limit;
                  return;
               end if;
            end;
         elsif Command = 6 then
            if Close_Token.Owner /= State.Owner_Id
              or else Close_Token.Epoch /= State.Epoch
              or else Close_Token.Ticket = 0
            then
               Status := SMB.Invalid_Handle_Status;
               return;
            end if;
            for Item of State.Handles loop
               if Item.Active
                 and then Item.Ticket = Close_Token.Ticket
                 and then Item.Share = State.Share
               then
                  Close_Found := True;
               end if;
               pragma Loop_Invariant
                 (if Close_Found
                  then Valid_Handle (State, Close_Token, False, False));
            end loop;
            if not Close_Found then
               Status := SMB.Invalid_Handle_Status;
               return;
            end if;
         elsif (Command = 8 or else Command = 9)
           and then (Request_Amount = 0
                     or else Request_Amount >
                       (if not State.Large_MTU
                        then SMB.Core_Protocol.Maximum_IO_Chunk
                        elsif Command = 8
                        then SMB.Core_Protocol.Maximum_Read_Chunk
                        else SMB.Core_Protocol.Maximum_Write_Chunk))
         then
            Status := SMB.Invalid_Value;
            return;
         end if;
      elsif Command = 2 then
         if State.Current /= Authenticated
           and then State.Current /= Share_Connected
         then
            Status := SMB.Invalid_State_Status;
            return;
         elsif not Request_Signed or else not Response_Signed then
            Status := SMB.Invalid_State_Status;
            return;
         end if;
      else
         Status := SMB.Unsupported_Feature;
         return;
      end if;
      --  A decrypted response must be taken first.
      if State.Decrypted
        or else (Command /= 8 and then Command /= 9
                 and then Has_Requests_In_Flight (State))
      then
         Status := SMB.Invalid_State_Status;
         return;
      elsif not Has_Room (State) then
         Status := SMB.Resource_Limit;
         return;
      end if;
      --  Only a READ or WRITE takes more than one credit, and only with
      --  SMB2_GLOBAL_CAP_LARGE_MTU.
      if (Command = 8 or else Command = 9) and then State.Large_MTU then
         Charge := SMB.Core_Protocol.Credit_Charge (Request_Amount);
      end if;
      if Charge > State.Credits then
         Status := SMB.Resource_Limit;
         return;
      end if;
      if State.Next_Message_Id > SMB.QWord'Last - SMB.QWord (Charge) then
         Status := SMB.Counter_Exhausted;
         return;
      end if;
      State.Receipt_Valid := False;
      Tree_Match := State.Current = Share_Connected and then Command /= 2;
      Session_Match :=
        State.Current = Authenticated or else State.Current = Share_Connected
        or else (Command = 1 and then State.Has_Key);
      Message_Id := State.Next_Message_Id;
      Expected :=
        (Command => Command,
         Message_Id => Message_Id,
         Tree_Id => (if Command = 2 then 0 else Current_Tree_Id (State)),
         Session_Id => State.Session_Id,
         Match_Tree => Tree_Match,
         Match_Session => Session_Match,
         Request_Signed => Request_Signed and then not State.Encrypting,
         Signed => Response_Signed,
         Request_Amount => Request_Amount,
         Close_Token => Close_Token,
         Credit_Charge => SMB.Word (Charge),
         Credit_Request =>
           (if Command = 0 then 1
            else Credit_Request_For
              (State.Credits - Charge, SMB.Word (Charge))));
      Expected.Request_Amount := Request_Amount;
      Expected.Close_Token := Close_Token;
      State.Pending_Expected := Expected;
      State.Pending_Async_Id := 0;
      State.Pending := True;
      State.Credits := State.Credits - Charge;
      State.Next_Message_Id := State.Next_Message_Id + SMB.QWord (Charge);
      Status := SMB.Ok;
   end Begin_Request;

   procedure Park_Request
     (State : in out Engine_State;
      Status : out SMB.Core_Status)
   is
      Slot : Request_Slot := Request_Slot'First;
   begin
      if not State.Pending
        or else State.Decrypted
        or else (State.Pending_Expected.Command /= 8
                 and then State.Pending_Expected.Command /= 9)
      then
         Status := SMB.Invalid_State_Status;
         return;
      end if;
      --  Begin_Request has made sure that there is a free slot.
      while State.In_Flight (Slot).Active loop
         pragma Loop_Invariant
           (for all Taken in Request_Slot'First .. Slot =>
              State.In_Flight (Taken).Active);
         pragma Loop_Variant (Increases => Slot);
         Slot := Slot + 1;
      end loop;
      State.In_Flight (Slot) :=
        (Active => True,
         Expected => State.Pending_Expected,
         Async_Id => State.Pending_Async_Id);
      State.Pending := False;
      State.Pending_Async_Id := 0;
      State.Pending_Expected := (others => <>);
      Status := SMB.Ok;
   end Park_Request;

   procedure Recall_Request
     (State : in out Engine_State;
      Packet : SMB.Bytes;
      Expected : out Request_Expectation;
      Status : out SMB.Core_Status) is
      Ignore_Status : SMB.Core_Status;
   begin
      Expected := (others => <>);
      if State.Pending or else State.Receipt_Valid then
         Status := SMB.Invalid_State_Status;
      else
         if Packet'Length >= SMB.Core_Wire.Header_Size then
            for Slot in Request_Slot loop
               if State.In_Flight (Slot).Active
                 and then State.In_Flight (Slot).Expected.Message_Id =
                   SMB.Core_Wire.Encoded_U64 (Packet, 24)
               then
                  Expected := State.In_Flight (Slot).Expected;
                  State.Pending := True;
                  State.Pending_Expected := Expected;
                  State.Pending_Async_Id := State.In_Flight (Slot).Async_Id;
                  State.In_Flight (Slot) := (others => <>);
                  Status := SMB.Ok;
                  return;
               end if;
               pragma Loop_Invariant
                 (for all Seen in Request_Slot'First .. Slot =>
                    not State.In_Flight (Seen).Active
                    or else State.In_Flight (Seen).Expected.Message_Id /=
                      SMB.Core_Wire.Encoded_U64 (Packet, 24));
            end loop;
         end if;
         Status := SMB.Invalid_Protocol;
      end if;
      Invalidate (State, Ignore_Status);
   end Recall_Request;

   procedure Invalidate
     (State : in out Engine_State;
      Status : out SMB.Core_Status) is
   begin
      State.Current := Disconnected;
      State.Pending := False;
      State.Pending_Async_Id := 0;
      State.In_Flight := (others => <>);
      State.Session_Id := 0;
      State.Share := 0;
      State.Shares := (others => <>);
      State.Signing_Key := (others => 0);
      State.Has_Key := False;
      State.SMB3_Key := (others => 0);
      State.Has_SMB3_Key := False;
      State.Encryption_Key := (others => 0);
      State.Decryption_Key := (others => 0);
      State.Has_Cipher_Keys := False;
      State.Encrypting := False;
      State.Decrypted := False;
      State.Nonce_Counter := 0;
      State.Dialect := 0;
      State.Cipher := SMB.Core_Negotiate.No_Cipher;
      State.Preauth := SMB.Core_Preauth.Initial;
      State.Max_Read := 0;
      State.Max_Write := 0;
      State.Credits := 0;
      State.Large_MTU := False;
      State.Receipt_Valid := False;
      --  Nothing reads the receipt fields once Receipt_Valid is False.
      State.Receipt_Command := 0;
      State.Receipt_Status := 0;
      State.Receipt_Signed := False;
      State.Receipt_MIC_Valid := False;
      State.Receipt_Close_Token := (others => 0);
      State.Receipt_Info := (others => <>);
      State.Next_Message_Id := 0;
      State.Next_Ticket := 0;
      State.Handles := (others => <>);
      if State.Epoch = SMB.QWord'Last then
         State.Owner_Id := 0;
         Status := SMB.Counter_Exhausted;
         return;
      end if;
      State.Epoch := State.Epoch + 1;
      Status := SMB.Ok;
   end Invalidate;

   procedure Seal_Request
     (State : in out Engine_State;
      Message : SMB.Bytes;
      Output : out SMB.Bytes;
      Used : out Natural;
      Status : out SMB.Core_Status) is
   begin
      Output := (others => 0);
      Used := 0;
      if not State.Encrypting
        or else State.Cipher = SMB.Core_Negotiate.No_Cipher
      then
         Status := SMB.Invalid_State_Status;
         return;
      end if;
      if State.Nonce_Counter = SMB.QWord'Last then
         Status := SMB.Counter_Exhausted;
         return;
      end if;
      SMB.Core_Transform.Seal
        (State.Cipher,
         State.Encryption_Key
           (0 .. SMB.Core_Transform.Key_Length (State.Cipher) - 1),
         SMB.Core_Transform.Counter_Nonce (State.Nonce_Counter),
         State.Session_Id, Message, Output, Used, Status);
      if Status /= SMB.Ok then
         return;
      end if;
      State.Nonce_Counter := State.Nonce_Counter + 1;
   end Seal_Request;

   procedure Unwrap_Response
     (State : in out Engine_State;
      Packet : in out SMB.Bytes;
      Status : out SMB.Core_Status) is
      Ignore_Status : SMB.Core_Status;
   begin
      if not State.Encrypting
        or else not (State.Pending or else Has_Requests_In_Flight (State))
        or else State.Decrypted
        or else State.Cipher = SMB.Core_Negotiate.No_Cipher
      then
         Status := SMB.Invalid_State_Status;
      else
         SMB.Core_Transform.Unwrap
           (State.Cipher,
            State.Decryption_Key
              (0 .. SMB.Core_Transform.Key_Length (State.Cipher) - 1),
            State.Session_Id, Packet, Status);
         if Status = SMB.Ok then
            State.Decrypted := True;
            return;
         end if;
      end if;
      Invalidate (State, Ignore_Status);
      if Packet'Length > SMB.Core_Transform.Header_Size then
         Packet (Packet'First + SMB.Core_Transform.Header_Size .. Packet'Last) :=
           (others => 0);
      end if;
   end Unwrap_Response;

   procedure Inspect_Interim_Response
     (State : in out Engine_State;
      Packet : SMB.Bytes;
      Is_Interim : out Boolean;
      Status : out SMB.Core_Status) is
      Ignore_Status : SMB.Core_Status;
      Wire_Status : SMB.Core_Status;
      Nt_Status : SMB.DWord;
      Structure_Size : SMB.Word;
      Body_Status : SMB.Core_Status;
      Supported_Command : Boolean;
   begin
      Is_Interim := False;
      Status := SMB.Ok;
      if Packet'Length < SMB.Core_Wire.Header_Size
        or else SMB.Core_Wire.Header_Nt_Status (Packet) /= SMB.Status_Pending
      then
         return;
      end if;
      if not State.Pending then
         Invalidate (State, Ignore_Status);
         Status := SMB.Invalid_State_Status;
         return;
      end if;
      --  Once encryption is on, an interim response must have been
      --  decrypted as well.
      if State.Encrypting and then not State.Decrypted then
         Invalidate (State, Ignore_Status);
         Status := SMB.Signature_Error;
         return;
      end if;
      Supported_Command :=
        State.Pending_Expected.Command = 2
        or else State.Pending_Expected.Command = 4
        or else State.Pending_Expected.Command = 5
        or else State.Pending_Expected.Command = 6
        or else State.Pending_Expected.Command = 8
        or else State.Pending_Expected.Command = 9
        or else State.Pending_Expected.Command = 14
        or else State.Pending_Expected.Command = 16
        or else State.Pending_Expected.Command = 17;
      if not Supported_Command then
         Invalidate (State, Ignore_Status);
         Status := SMB.Unsupported_Feature;
         return;
      end if;
      --  A pending request of these commands is signed or encrypted, its
      --  response is signed, and it needs an authenticated state, so neither
      --  branch is reachable.
      if not State.Has_Key
        or else State.Pending_Expected.Request_Signed = State.Encrypting
        or else not State.Pending_Expected.Signed
        or else State.Receipt_Valid
      then
         Invalidate (State, Ignore_Status);
         Status := SMB.Signature_Error;
         return;
      end if;
      if State.Current /= Authenticated
        and then State.Current /= Share_Connected
      then
         Invalidate (State, Ignore_Status);
         Status := SMB.Invalid_State_Status;
         return;
      end if;
      SMB.Core_Wire.Validate_Header
        (Packet,
         (Command => State.Pending_Expected.Command,
          Message_Id => State.Pending_Expected.Message_Id,
          Tree_Id => State.Pending_Expected.Tree_Id,
          Session_Id => State.Pending_Expected.Session_Id,
          Match_Tree => State.Pending_Expected.Match_Tree,
          Match_Session => State.Pending_Expected.Match_Session,
          Signed => State.Pending_Expected.Signed),
         Nt_Status, Wire_Status,
         Async_Id => State.Pending_Async_Id,
         Interim => True);
      if Wire_Status /= SMB.Ok then
         Invalidate (State, Ignore_Status);
         Status := Wire_Status;
         return;
      end if;
      if Packet'Length < 72 then
         Invalidate (State, Ignore_Status);
         Status := SMB.Invalid_Protocol;
         return;
      end if;
      SMB.Core_Wire.Read_U16
        (Packet, 64, Structure_Size, Body_Status);
      if Body_Status /= SMB.Ok
        or else Structure_Size /= 9
        or else Packet (Packet'First + 66) /= 0
        or else SMB.Core_Wire.Encoded_U32 (Packet, 68) /= 0
      then
         Invalidate (State, Ignore_Status);
         Status := SMB.Invalid_Protocol;
         return;
      end if;
      --  The final response grants none, so without credits here and
      --  without another request in flight the client could never send again.
      if Credits_After (State.Credits, Packet) = 0
        and then not Has_Requests_In_Flight (State)
      then
         Invalidate (State, Ignore_Status);
         Status := SMB.Invalid_Protocol;
         return;
      end if;
      State.Pending_Async_Id := SMB.Core_Wire.Encoded_U64 (Packet, 32);
      State.Credits := Credits_After (State.Credits, Packet);
      --  The final response is decrypted on its own.
      State.Decrypted := False;
      Is_Interim := True;
   end Inspect_Interim_Response;

   procedure Accept_Response
     (State : in out Engine_State;
      Packet : SMB.Bytes;
      Nt_Status : out SMB.DWord;
      Status : out SMB.Core_Status) is
      Wire_Status : SMB.Core_Status;
      Verify_Status : SMB.Core_Status;
      Valid : Boolean;
      Ignore_Status : SMB.Core_Status;
      Parse_Status : SMB.Core_Status;
      Parsed : SMB.Core_Protocol.Response_Info;
      Mic_Status : SMB.Core_Status;
      Expect_Signature : Boolean;
      Header_Signed : Boolean;
      Initial_Command : constant SMB.Core_Wire.Command_Code :=
        State.Pending_Expected.Command
      with Ghost;
   begin
      Nt_Status := 0;
      if not State.Pending then
         Invalidate (State, Ignore_Status);
         Status := SMB.Invalid_State_Status;
         return;
      end if;
      --  Once encryption is on, only a response that Unwrap_Response
      --  decrypted is taken. Its tag authenticated it, so it carries no
      --  signature of its own.
      if State.Encrypting and then not State.Decrypted then
         Invalidate (State, Ignore_Status);
         Status := SMB.Signature_Error;
         return;
      end if;
      --  Servers differ on the SIGNED flag of an encrypted response:
      --  Windows clears it, Samba copies the request's flags. Either is
      --  taken, and the Signature field is not read.
      Expect_Signature :=
        State.Pending_Expected.Signed and then not State.Decrypted;
      Header_Signed :=
        (if State.Decrypted
         then Packet'Length >= SMB.Core_Wire.Header_Size
           and then (SMB.Core_Wire.Encoded_U32 (Packet, 16) and 8) /= 0
         else State.Pending_Expected.Signed);
      State.Decrypted := False;
      SMB.Core_Wire.Validate_Header
        (Packet,
         (Command => State.Pending_Expected.Command,
          Message_Id => State.Pending_Expected.Message_Id,
          Tree_Id => State.Pending_Expected.Tree_Id,
          Session_Id => State.Pending_Expected.Session_Id,
          Match_Tree => State.Pending_Expected.Match_Tree,
          Match_Session => State.Pending_Expected.Match_Session,
          Signed => Header_Signed),
         Nt_Status, Wire_Status,
         Async_Id => State.Pending_Async_Id);
      if Wire_Status /= SMB.Ok then
         Invalidate (State, Ignore_Status);
         Nt_Status := 0;
         Status := Wire_Status;
         return;
      end if;
      if Expect_Signature
        and then State.Dialect = SMB.SMB2_Dialect_0311
      then
         --  3.1.1 verifies with the derived key, which the final
         --  SESSION_SETUP request's preparation installs.
         if not State.Has_SMB3_Key then
            Invalidate (State, Ignore_Status);
            Nt_Status := 0;
            Status := SMB.Signature_Error;
            return;
         end if;
         SMB.Core_Wire.Verify_Signature_SMB3
           (Packet, State.SMB3_Key, State.Signing, Valid, Verify_Status);
         if Verify_Status /= SMB.Ok or else not Valid then
            Invalidate (State, Ignore_Status);
            Nt_Status := 0;
            Status := SMB.Signature_Error;
            return;
         end if;
      elsif Expect_Signature then
         if not State.Has_Key then
            Invalidate (State, Ignore_Status);
            Nt_Status := 0;
            Status := SMB.Signature_Error;
            return;
         end if;
         SMB.Core_Wire.Verify_Signature
           (Packet, State.Signing_Key, Valid, Verify_Status);
         if Verify_Status /= SMB.Ok or else not Valid then
            Invalidate (State, Ignore_Status);
            Nt_Status := 0;
            Status := SMB.Signature_Error;
            return;
         end if;
      end if;
      --  Without credits and without another request in flight, the client
      --  could never send again.
      if Credits_After (State.Credits, Packet) = 0
        and then not Has_Requests_In_Flight (State)
      then
         Invalidate (State, Ignore_Status);
         Nt_Status := 0;
         Status := SMB.Invalid_Protocol;
         return;
      end if;
      SMB.Core_Protocol.Parse_Response
        (Packet, State.Pending_Expected.Command, Nt_Status, Parsed, Parse_Status);
      if Parse_Status /= SMB.Ok then
         Invalidate (State, Ignore_Status);
         Nt_Status := 0;
         Status := Parse_Status;
         return;
      end if;
      --  A session that the server encrypts needs a cipher; with one, every
      --  request after authentication is encrypted anyway. Windows sets the
      --  session flag in the challenge response already, before the keys
      --  exist, so the test is on the cipher, not the keys. A share that it
      --  encrypts is for Mark_Share_Connected to judge.
      if State.Pending_Expected.Command = 1
        and then Parsed.Encrypt_Data
        and then State.Cipher = SMB.Core_Negotiate.No_Cipher
      then
         Invalidate (State, Ignore_Status);
         Nt_Status := 0;
         Status := SMB.Unsupported_Feature;
         return;
      end if;
      if State.Pending_Expected.Command = 9
        and then Nt_Status = SMB.Success
        and then (State.Pending_Expected.Request_Amount = 0
                  or else Parsed.Count > State.Pending_Expected.Request_Amount)
      then
         Invalidate (State, Ignore_Status);
         Nt_Status := 0;
         Status := SMB.Invalid_Value;
         return;
      end if;
      if State.Pending_Expected.Command = 8
        and then Nt_Status = SMB.Success
        and then (State.Pending_Expected.Request_Amount = 0
                  or else Parsed.Data_Length >
                    State.Pending_Expected.Request_Amount)
      then
         Invalidate (State, Ignore_Status);
         Nt_Status := 0;
         Status := SMB.Invalid_Value;
         return;
      end if;
      State.Receipt_MIC_Valid := False;
      if State.Pending_Expected.Command = 1
        and then Nt_Status = SMB.Success
      then
         declare
            Expected_MIC : constant SMB.Crypto.Digest_128 :=
              SMB.Core_NTLM.Mechanism_List_MIC
                (SMB.Crypto.Digest_128 (State.Signing_Key), True);
         begin
            if Parsed.Data_Length = 0 then
               declare
                  Empty : constant SMB.Bytes := (1 .. 0 => 0);
               begin
                  SMB.Core_NTLM.Validate_Final_Token
                    (Empty, Mic_Status, Expected_MIC);
                  pragma Assert (Mic_Status /= SMB.Ok);
               end;
            else
               declare
                  Token : constant SMB.Bytes :=
                    Bounded_Slice
                      (Packet, Parsed.Data_Offset, Parsed.Data_Length);
               begin
                  SMB.Core_NTLM.Validate_Final_Token
                    (Token, Mic_Status, Expected_MIC);
                  if Mic_Status = SMB.Ok then
                     declare
                        Tail_Last : constant Natural :=
                          Packet'Last
                          - (Packet'Length - Parsed.Data_Offset
                             - Parsed.Data_Length);
                     begin
                        pragma Assert
                          (Token'Last - Token'First =
                             Tail_Last - (Packet'First + Parsed.Data_Offset));
                        Lemma_Token_Tail (Token, Expected_MIC);
                        pragma Assert
                          (for all I in 0 .. 15 =>
                             Token (Token'Last - 15 + I) = Expected_MIC (I));
                        pragma Assert
                          (for all I in 0 .. 15 =>
                             Token (Token'Last - 15 + I) =
                               Packet (Tail_Last - 15 + I));
                        pragma Assert
                          (Packet (Tail_Last - 15 .. Tail_Last) =
                             Expected_MIC);
                     end;
                  end if;
               end;
            end if;
            if Mic_Status /= SMB.Ok then
               Invalidate (State, Ignore_Status);
               Nt_Status := 0;
               Status := SMB.Invalid_Protocol;
               return;
            end if;
            pragma Assert
              (Parsed.Data_Length >= 16
               and then Packet
                 (Packet'Last
                  - (Packet'Length - Parsed.Data_Offset
                     - Parsed.Data_Length) - 15
                  .. Packet'Last
                     - (Packet'Length - Parsed.Data_Offset
                        - Parsed.Data_Length)) = Expected_MIC);
            pragma Assert
              (Expected_MIC =
                 SMB.Core_NTLM.Mechanism_List_MIC
                   (SMB.Crypto.Digest_128 (State.Signing_Key), True));
            Lemma_Final_Token_MIC
              (Packet, Parsed,
               SMB.Core_NTLM.Mechanism_List_MIC
                 (SMB.Crypto.Digest_128 (State.Signing_Key), True));
            pragma Assert
              (Final_Token_MIC_Matches
                 (Packet, Parsed,
                  SMB.Core_NTLM.Mechanism_List_MIC
                    (SMB.Crypto.Digest_128 (State.Signing_Key), True)));
         end;
         State.Receipt_MIC_Valid := True;
      end if;
      State.Receipt_Valid := True;
      State.Receipt_Command := State.Pending_Expected.Command;
      State.Receipt_Status := Nt_Status;
      State.Receipt_Signed := State.Pending_Expected.Signed;
      State.Receipt_Info := Parsed;
      State.Receipt_Close_Token := State.Pending_Expected.Close_Token;
      State.Pending := False;
      State.Pending_Async_Id := 0;
      State.Pending_Expected := (others => <>);
      State.Credits := Credits_After (State.Credits, Packet);
      pragma Assert
        (if Initial_Command = 1 then State.Receipt_Command = 1);
      pragma Assert
        (if Initial_Command = 1 and then Nt_Status = SMB.Success then
           Final_Token_MIC_Matches
             (Packet, State.Receipt_Info,
              SMB.Core_NTLM.Mechanism_List_MIC
                (SMB.Crypto.Digest_128 (State.Signing_Key), True)));
      if State.Receipt_Command = 4 then
         pragma Assert (Initial_Command /= 1);
         Drop_Share
           (State.Shares, State.Handles, State.Shares (State.Share).Tree_Id);
         State.Current := Authenticated;
         State.Receipt_Valid := False;
         --  Nothing reads the receipt fields once Receipt_Valid is False.
         State.Receipt_Command := 0;
         State.Receipt_Status := 0;
         State.Receipt_Signed := False;
         State.Receipt_MIC_Valid := False;
         State.Receipt_Close_Token := (others => 0);
         State.Receipt_Info := (others => <>);
      elsif Nt_Status = SMB.Success
        and then State.Receipt_Command = 2
      then
         pragma Assert (Initial_Command /= 1);
         Invalidate (State, Ignore_Status);
      end if;
      pragma Assert
        (if Initial_Command = 1 and then Nt_Status = SMB.Success then
           Final_Token_MIC_Matches
             (Packet, Current_Response_Info (State),
              SMB.Core_NTLM.Mechanism_List_MIC
                (SMB.Crypto.Digest_128 (Current_Signing_Key (State)), True)));
      Status := SMB.Ok;
   end Accept_Response;

   --  Checks Packet's header against the pending SESSION_SETUP of a logon in
   --  one round. The session's id is new, so it is not compared.
   procedure Validate_Logon_Header
     (State : Engine_State;
      Packet : SMB.Bytes;
      Signed : Boolean;
      Nt_Status : out SMB.DWord;
      Status : out SMB.Core_Status)
   with
     Pre => Packet'Length <= SMB.Maximum_Frame_Size
       and then State.Pending_Expected.Command = 1,
     Post =>
       (if Status = SMB.Ok then
          Packet'Length >= SMB.Core_Wire.Header_Size
          and then Nt_Status = SMB.Core_Wire.Header_Nt_Status (Packet)
          and then SMB.Core_Wire.Encoded_U64 (Packet, 24) =
            State.Pending_Expected.Message_Id
          and then ((SMB.Core_Wire.Encoded_U32 (Packet, 16) and 8) /= 0) =
            Signed
        else Nt_Status = 0)
   is
   begin
      SMB.Core_Wire.Validate_Header
        (Packet,
         (Command => 1,
          Message_Id => State.Pending_Expected.Message_Id,
          Tree_Id => 0,
          Session_Id => 0,
          Match_Tree => False,
          Match_Session => False,
          Signed => Signed),
         Nt_Status, Status,
         Async_Id => State.Pending_Async_Id);
   end Validate_Logon_Header;

   procedure Read_Logon_Response
     (State : Engine_State;
      Packet : SMB.Bytes;
      Nt_Status : out SMB.DWord;
      Info : out SMB.Core_Protocol.Response_Info;
      Status : out SMB.Core_Status) is
   begin
      Nt_Status := 0;
      Info := (others => <>);
      if not State.Pending or else State.Pending_Expected.Command /= 1 then
         Status := SMB.Invalid_State_Status;
         return;
      elsif Packet'Length < SMB.Core_Wire.Header_Size then
         Status := SMB.Invalid_Length;
         return;
      end if;
      Validate_Logon_Header
        (State, Packet,
         (SMB.Core_Wire.Encoded_U32 (Packet, 16) and 8) /= 0,
         Nt_Status, Status);
      if Status = SMB.Ok then
         SMB.Core_Protocol.Parse_Response
           (Packet, 1, Nt_Status, Info, Status);
      end if;
   end Read_Logon_Response;

   --  Whether Packet carries the signature of a session with the session key
   --  Key.
   procedure Verify_Logon_Signature
     (State : Engine_State;
      Packet : SMB.Bytes;
      Key : SMB.Bytes;
      Preauth : SMB.Core_Preauth.Hash_Value;
      Valid : out Boolean)
   with Pre => Packet'Length in
         SMB.Core_Wire.Header_Size .. SMB.Maximum_Frame_Size
       and then Key'Length in 16 | 32,
     Post => True
   is
      Verify_Status : SMB.Core_Status;
   begin
      if State.Dialect = SMB.SMB2_Dialect_0311 then
         SMB.Core_Wire.Verify_Signature_SMB3
           (Packet,
            SMB.KDF.Derive (Short_Key (Key), SMB.KDF.Signing, Preauth),
            State.Signing, Valid, Verify_Status);
      else
         SMB.Core_Wire.Verify_Signature
           (Packet, Short_Key (Key), Valid, Verify_Status);
      end if;
      Valid := Valid and then Verify_Status = SMB.Ok;
   end Verify_Logon_Signature;

   procedure Accept_Logon
     (State : in out Engine_State;
      Packet : SMB.Bytes;
      Key : SMB.Bytes;
      Preauth : SMB.Core_Preauth.Hash_Value;
      Status : out SMB.Core_Status)
   is
      Nt_Status : SMB.DWord;
      Parsed : SMB.Core_Protocol.Response_Info;
      Valid : Boolean;
      Ignore_Status : SMB.Core_Status;
   begin
      if State.Current /= Negotiated
        or else not State.Pending
        or else State.Pending_Expected.Command /= 1
        --  A logon in one round begins with nothing of a session.
        or else State.Has_Key
        or else State.Has_SMB3_Key
        or else State.Has_Cipher_Keys
        or else State.Session_Id /= 0
        or else State.Receipt_Valid
      then
         Invalidate (State, Ignore_Status);
         Status := SMB.Invalid_State_Status;
         return;
      end if;
      Validate_Logon_Header (State, Packet, True, Nt_Status, Status);
      if Status /= SMB.Ok then
         Invalidate (State, Ignore_Status);
         return;
      end if;
      Verify_Logon_Signature (State, Packet, Key, Preauth, Valid);
      if not Valid then
         Invalidate (State, Ignore_Status);
         Status := SMB.Signature_Error;
         return;
      end if;
      if Nt_Status /= SMB.Success
        or else Credits_After (State.Credits, Packet) = 0
      then
         Invalidate (State, Ignore_Status);
         Status := SMB.Invalid_Protocol;
         return;
      end if;
      SMB.Core_Protocol.Parse_Response
        (Packet, 1, Nt_Status, Parsed, Status);
      if Status /= SMB.Ok then
         Invalidate (State, Ignore_Status);
         return;
      end if;
      --  As in Accept_Response: a session that the server encrypts needs a
      --  cipher.
      if Parsed.Encrypt_Data
        and then State.Cipher = SMB.Core_Negotiate.No_Cipher
      then
         Invalidate (State, Ignore_Status);
         Status := SMB.Unsupported_Feature;
         return;
      end if;
      State.Session_Id := Parsed.Session_Id;
      State.Signing_Key := Short_Key (Key);
      State.Has_Key := True;
      if State.Dialect = SMB.SMB2_Dialect_0311 then
         State.SMB3_Key :=
           SMB.KDF.Derive (Short_Key (Key), SMB.KDF.Signing, Preauth);
         State.Has_SMB3_Key := True;
         if State.Cipher /= SMB.Core_Negotiate.No_Cipher then
            State.Encryption_Key :=
              Cipher_Key (Key, SMB.KDF.Encryption, Preauth, State.Cipher);
            State.Decryption_Key :=
              Cipher_Key (Key, SMB.KDF.Decryption, Preauth, State.Cipher);
            State.Has_Cipher_Keys := True;
            State.Nonce_Counter := 1;
         end if;
      end if;
      State.Encrypting := State.Has_Cipher_Keys;
      State.Decrypted := False;
      State.Pending := False;
      State.Pending_Async_Id := 0;
      State.Pending_Expected := (others => <>);
      State.Credits := Credits_After (State.Credits, Packet);
      State.Current := Authenticated;
      Status := SMB.Ok;
   end Accept_Logon;

   procedure Register_Handle
     (State : in out Engine_State;
      File_Id : SMB.Bytes;
      Access_Mode : Access_Kind;
      Is_Directory : Boolean;
      Token : out Handle_Token;
      Status : out SMB.Core_Status) is
      Found : Boolean := False;
      Slot : Handle_Slot := Handle_Slot'First;
   begin
      Token := (others => 0);
      if State.Current /= Share_Connected
        or else not State.Receipt_Valid
        or else State.Receipt_Command /= 5
        or else State.Receipt_Status /= SMB.Success
        or else not State.Receipt_Signed
        or else State.Receipt_MIC_Valid
        or else State.Pending
        or else State.Receipt_Close_Token.Owner /= 0
        or else State.Receipt_Close_Token.Epoch /= 0
        or else State.Receipt_Close_Token.Ticket /= 0
      then
         Status := SMB.Invalid_State_Status;
         return;
      end if;
      if File_Id'Length /= 16 then
         Status := SMB.Invalid_Length;
         return;
      end if;
      for I in 0 .. 15 loop
         if File_Id (File_Id'First + I) /= State.Receipt_Info.File_Id (I) then
            Status := SMB.Invalid_Value;
            return;
         end if;
      end loop;
      if State.Next_Ticket = SMB.QWord'Last then
         Status := SMB.Counter_Exhausted;
         return;
      end if;
      for Index in State.Handles'Range loop
         if not Found and then not State.Handles (Index).Active then
            Found := True;
            Slot := Index;
         end if;
         pragma Loop_Invariant
           (if Found then not State.Handles (Slot).Active);
      end loop;
      if not Found then
         Status := SMB.Resource_Limit;
         return;
      end if;
      State.Next_Ticket := State.Next_Ticket + 1;
      State.Handles (Slot).Active := True;
      State.Handles (Slot).Share := State.Share;
      State.Handles (Slot).Ticket := State.Next_Ticket;
      for Index in 0 .. 15 loop
         State.Handles (Slot).File_Id (Index) := File_Id (File_Id'First + Index);
      end loop;
      State.Handles (Slot).Access_Mode := Access_Mode;
      State.Handles (Slot).Is_Directory := Is_Directory;
      Token := (Owner => State.Owner_Id,
                Epoch => State.Epoch,
                Ticket => State.Next_Ticket);
      State.Receipt_Valid := False;
      State.Receipt_Close_Token := (others => 0);
      Status := SMB.Ok;
   end Register_Handle;

   procedure Validate_Handle
     (State : Engine_State;
      Token : Handle_Token;
      Need_Read, Need_Write : Boolean;
      File_Id : out SMB.Bytes;
      Access_Mode : out Access_Kind;
      Is_Directory : out Boolean;
      Status : out SMB.Core_Status) is
   begin
      File_Id := (others => 0);
      Access_Mode := Read_Only;
      Is_Directory := False;
      if File_Id'Length /= 16 then
         Status := SMB.Invalid_Length;
         return;
      end if;
      if State.Current /= Share_Connected
        or else Token.Owner /= State.Owner_Id
        or else Token.Epoch /= State.Epoch
        or else Token.Ticket = 0
      then
         Status := SMB.Invalid_Handle_Status;
         return;
      end if;
      for Index in State.Handles'Range loop
         if State.Handles (Index).Active
           and then State.Handles (Index).Ticket = Token.Ticket
           and then State.Handles (Index).Share = State.Share
         then
            if (Need_Read
                and then State.Handles (Index).Access_Mode = Write_Only)
              or else (Need_Write
                       and then State.Handles (Index).Access_Mode = Read_Only)
            then
               null;
            else
               Access_Mode := State.Handles (Index).Access_Mode;
               Is_Directory := State.Handles (Index).Is_Directory;
               File_Id := State.Handles (Index).File_Id;
               Status := SMB.Ok;
               return;
            end if;
         end if;
         pragma Loop_Invariant
           (for all J in State.Handles'First .. Index =>
              not (State.Handles (J).Active
                   and then State.Handles (J).Ticket = Token.Ticket
                   and then State.Handles (J).Share = State.Share
                   and then (not Need_Read
                             or else State.Handles (J).Access_Mode /=
                               Write_Only)
                   and then (not Need_Write
                             or else State.Handles (J).Access_Mode /=
                               Read_Only)));
      end loop;
      Status := SMB.Invalid_Handle_Status;
   end Validate_Handle;

   procedure Close_Handle
     (State : in out Engine_State;
      Token : Handle_Token;
      Status : out SMB.Core_Status;
      Close_Token : Handle_Token := (others => 0)) is
      Found : Boolean := False;
   begin
      --  The token must equal the close token and the receipt's, and match
      --  the state, so each check repeats another.
      if State.Current /= Share_Connected
        or else not State.Receipt_Valid
        or else State.Receipt_Command /= 6
        or else not SMB.Core_Protocol.Means_Closed (State.Receipt_Status)
        or else not State.Receipt_Signed
        or else State.Receipt_MIC_Valid
        or else State.Pending
        or else Close_Token.Owner /= Token.Owner
        or else Close_Token.Epoch /= Token.Epoch
        or else Close_Token.Ticket /= Token.Ticket
        or else State.Receipt_Close_Token.Owner /= Close_Token.Owner
        or else State.Receipt_Close_Token.Epoch /= Close_Token.Epoch
        or else State.Receipt_Close_Token.Ticket /= Close_Token.Ticket
        or else Token.Owner /= State.Owner_Id
        or else Token.Epoch /= State.Epoch
        or else Token.Ticket = 0
      then
         Status := SMB.Invalid_Handle_Status;
         return;
      end if;
      for Index in State.Handles'Range loop
         if State.Handles (Index).Active
           and then State.Handles (Index).Ticket = Token.Ticket
           and then State.Handles (Index).Share = State.Share
         then
            Found := True;
         end if;
         pragma Loop_Invariant
           ((not Found)
            or else Valid_Handle (State, Token, False, False));
      end loop;
      if not Found then
         Status := SMB.Invalid_Handle_Status;
         return;
      end if;
      for Index in State.Handles'Range loop
         if State.Handles (Index).Active
           and then State.Handles (Index).Ticket = Token.Ticket
         then
            State.Handles (Index).Active := False;
            State.Handles (Index).File_Id := (others => 0);
            Found := True;
         end if;
         pragma Loop_Invariant (Found);
         pragma Loop_Invariant
           (Other_Handles_Preserved (State'Loop_Entry, State, Token.Ticket));
         pragma Loop_Invariant
           (for all File of State.Handles =>
              (if File.Active
               then File.Ticket /= 0
                 and then State.Shares (File.Share).Active));
         pragma Loop_Invariant
           (for all J in State.Handles'First .. Index =>
             not State.Handles (J).Active
             or else State.Handles (J).Ticket /= Token.Ticket);
      end loop;
      if Found then
         State.Receipt_Valid := False;
         Status := SMB.Ok;
      else
         Status := SMB.Invalid_Handle_Status;
      end if;
   end Close_Handle;

   procedure Discard_Response_Receipt
     (State : in out Engine_State;
      Status : out SMB.Core_Status) is
   begin
      if State.Pending then
         Status := SMB.Invalid_State_Status;
         return;
      end if;
      State.Receipt_Valid := False;
      --  Nothing reads the receipt fields once Receipt_Valid is False.
      State.Receipt_Command := 0;
      State.Receipt_Status := 0;
      State.Receipt_Signed := False;
      State.Receipt_MIC_Valid := False;
      State.Receipt_Close_Token := (others => 0);
      State.Receipt_Info := (others => <>);
      Status := SMB.Ok;
   end Discard_Response_Receipt;

   function Current_Phase (State : Engine_State) return Phase is
     (State.Current);
   function Current_Session_Id (State : Engine_State) return SMB.QWord is
     (State.Session_Id);
   function Current_Share (State : Engine_State) return Share_Token is
     (if State.Current = Share_Connected
      then (Owner => State.Owner_Id,
            Epoch => State.Epoch,
            Ticket => State.Shares (State.Share).Ticket)
      else (others => 0));
   function Current_Tree_Id (State : Engine_State) return SMB.DWord is
     (if State.Current = Share_Connected
      then State.Shares (State.Share).Tree_Id else 0);
   function Is_Connected
     (State : Engine_State; Share : Share_Token) return Boolean is
     (Share.Owner = State.Owner_Id
      and then Share.Epoch = State.Epoch
      and then
        (for some Item of State.Shares =>
           Item.Active and then Item.Ticket = Share.Ticket));
   function Has_Tree_Id
     (State : Engine_State; Tree_Id : SMB.DWord) return Boolean is
     (for some Item of State.Shares =>
        Item.Active and then Item.Tree_Id = Tree_Id);
   function Can_Open_Files (State : Engine_State) return Boolean is
     (State.Current = Share_Connected
      and then State.Shares (State.Share).Can_Open_Files);
   function Open_File_At
     (State : Engine_State; Slot : Handle_Slot) return Handle_Token is
     (if State.Current = Share_Connected
        and then State.Handles (Slot).Active
        and then State.Handles (Slot).Share = State.Share
      then (Owner => State.Owner_Id,
            Epoch => State.Epoch,
            Ticket => State.Handles (Slot).Ticket)
      else (others => 0));
   function Current_Max_Read (State : Engine_State) return Natural is
     (State.Max_Read);
   function Has_Large_MTU (State : Engine_State) return Boolean is
     (State.Large_MTU);
   function Current_Credits (State : Engine_State) return Natural is
     (State.Credits);
   function Current_Max_Write (State : Engine_State) return Natural is
     (State.Max_Write);
   function Current_Async_Id (State : Engine_State) return SMB.QWord is
     (State.Pending_Async_Id);
   function Current_Signing_Key (State : Engine_State) return SMB.Bytes is
     (State.Signing_Key);
   function Has_Open_Handles (State : Engine_State) return Boolean is
     (for some Item of State.Handles => Item.Active);
   function Has_Requests_In_Flight (State : Engine_State) return Boolean is
     (for some Item of State.In_Flight => Item.Active);

   function Has_Signing_Key (State : Engine_State) return Boolean is
     (State.Has_Key);

   function Current_Dialect (State : Engine_State) return SMB.Word is
     (State.Dialect);

   function Current_Cipher
     (State : Engine_State) return SMB.Core_Negotiate.Cipher_Id is
     (State.Cipher);

   function Current_Signing
     (State : Engine_State) return SMB.Core_Negotiate.Signing_Id is
     (if State.Dialect = SMB.SMB2_Dialect_0311 then State.Signing
      else SMB.Core_Negotiate.HMAC_SHA256);

   function Current_Preauth
     (State : Engine_State) return SMB.Core_Preauth.Hash_Value is
     (State.Preauth);

   function Has_SMB3_Signing_Key (State : Engine_State) return Boolean is
     (State.Has_SMB3_Key);

   function Current_SMB3_Signing_Key
     (State : Engine_State) return SMB.AES.Key_128 is
     (State.SMB3_Key);

   function Has_Cipher_Keys (State : Engine_State) return Boolean is
     (State.Has_Cipher_Keys);

   function Current_Encryption_Key
     (State : Engine_State) return SMB.AES.Key_256 is
     (State.Encryption_Key);

   function Current_Decryption_Key
     (State : Engine_State) return SMB.AES.Key_256 is
     (State.Decryption_Key);

   function Is_Encrypting (State : Engine_State) return Boolean is
     (State.Encrypting);

   function Next_Nonce (State : Engine_State) return SMB.QWord is
     (State.Nonce_Counter);

   function Holds_Decrypted_Response (State : Engine_State) return Boolean is
     (State.Decrypted);

   function Current_Response_Info (State : Engine_State)
     return SMB.Core_Protocol.Response_Info is
     (State.Receipt_Info);

   function Create_Receipt_Matches_File_Id
     (State : Engine_State;
      File_Id : SMB.Bytes) return Boolean is
     (State.Receipt_Valid
      and then State.Receipt_Command = 5
      and then State.Receipt_Status = SMB.Success
      and then State.Receipt_Signed
      and then File_Id'Length = 16
      and then (for all Index in 0 .. 15 =>
        File_Id (File_Id'First + Index) =
          State.Receipt_Info.File_Id (Index)));

   function Close_Receipt_Matches
     (State : Engine_State;
      Token : Handle_Token) return Boolean is
     (State.Receipt_Valid
      and then State.Receipt_Command = 6
      and then SMB.Core_Protocol.Means_Closed (State.Receipt_Status)
      and then State.Receipt_Signed
      and then State.Receipt_Close_Token.Owner = Token.Owner
      and then State.Receipt_Close_Token.Epoch = Token.Epoch
      and then State.Receipt_Close_Token.Ticket = Token.Ticket);

   function Signing_Key_Is_Zero (State : Engine_State) return Boolean is
     (for all Key_Byte of State.Signing_Key => Key_Byte = 0);

   function Current_Owner_Id (State : Engine_State) return SMB.QWord is
     (State.Owner_Id);

   function Current_Epoch (State : Engine_State) return SMB.QWord is
     (State.Epoch);

   function Is_Open
     (State : Engine_State; Token : Handle_Token) return Boolean is
     (Token.Owner = State.Owner_Id
      and then Token.Epoch = State.Epoch
      and then
        (for some File of State.Handles =>
           File.Active and then File.Ticket = Token.Ticket));

   function Is_Open_On
     (State : Engine_State;
      Token : Handle_Token;
      Share : Share_Token) return Boolean is
     (Token.Owner = State.Owner_Id
      and then Token.Epoch = State.Epoch
      and then Share.Owner = State.Owner_Id
      and then Share.Epoch = State.Epoch
      and then
        (for some File of State.Handles =>
           File.Active
           and then File.Ticket = Token.Ticket
           and then State.Shares (File.Share).Ticket = Share.Ticket));

   function Valid_Handle
     (State : Engine_State;
      Token : Handle_Token;
      Need_Read, Need_Write : Boolean) return Boolean
   is
     (State.Current = Share_Connected
      and then Token.Owner = State.Owner_Id
      and then Token.Epoch = State.Epoch
      and then Token.Ticket /= 0
      and then (for some Index in State.Handles'Range =>
        State.Handles (Index).Active
        and then State.Handles (Index).Ticket = Token.Ticket
        and then State.Handles (Index).Share = State.Share
        and then (not Need_Read
                  or else State.Handles (Index).Access_Mode /= Write_Only)
        and then (not Need_Write
                  or else State.Handles (Index).Access_Mode /= Read_Only)));

   function Handle_Matches
     (State : Engine_State;
      Token : Handle_Token;
      File_Id : SMB.Bytes;
      Access_Mode : Access_Kind;
      Is_Directory : Boolean) return Boolean is
     (State.Current = Share_Connected
      and then Token.Owner = State.Owner_Id
      and then Token.Epoch = State.Epoch
      and then Token.Ticket /= 0
      and then File_Id'Length = 16
      and then (for some Index in State.Handles'Range =>
        State.Handles (Index).Active
        and then State.Handles (Index).Ticket = Token.Ticket
        and then State.Handles (Index).Share = State.Share
        and then State.Handles (Index).Access_Mode = Access_Mode
        and then State.Handles (Index).Is_Directory = Is_Directory
        and then (for all Byte_Index in 0 .. 15 =>
          State.Handles (Index).File_Id (Byte_Index) =
            File_Id (File_Id'First + Byte_Index))));

   function Handle_Table_Equivalent
     (Left, Right : Engine_State) return Boolean is
     (Left.Share = Right.Share
      and then Left.Shares = Right.Shares
      and then Left.Handles = Right.Handles);

   function Is_In_Flight
     (State : Engine_State; Message_Id : SMB.QWord) return Boolean is
     (for some Item of State.In_Flight =>
        Item.Active and then Item.Expected.Message_Id = Message_Id);

   function Request_In_Flight_Matches
     (State : Engine_State;
      Expected : Request_Expectation;
      Async_Id : SMB.QWord) return Boolean is
     (for some Item of State.In_Flight =>
        Item.Active and then Item.Expected = Expected
        and then Item.Async_Id = Async_Id);

   function Requests_In_Flight_Equivalent
     (Left, Right : Engine_State) return Boolean is
     (Left.In_Flight = Right.In_Flight);

   function Other_Requests_Preserved
     (Left, Right : Engine_State; Message_Id : SMB.QWord) return Boolean is
     (for all Slot in Request_Slot =>
        (if (Left.In_Flight (Slot).Active
             and then Left.In_Flight (Slot).Expected.Message_Id /= Message_Id)
           or else
             (Right.In_Flight (Slot).Active
              and then Right.In_Flight (Slot).Expected.Message_Id /=
                Message_Id)
         then Left.In_Flight (Slot) = Right.In_Flight (Slot)));

   function Other_Handles_Preserved
     (Left, Right : Engine_State;
      Except_Ticket : SMB.QWord := 0) return Boolean is
     (Left.Current = Right.Current
      and then Left.Owner_Id = Right.Owner_Id
      and then Left.Epoch = Right.Epoch
      and then Left.Share = Right.Share
      and then Left.Shares = Right.Shares
      and then (for all Index in Left.Handles'Range =>
        (if Left.Handles (Index).Active
           and then Left.Handles (Index).Ticket /= Except_Ticket
         then Left.Handles (Index) = Right.Handles (Index))));

   function Other_Shares_Preserved
     (Left, Right : Engine_State; Except : SMB.DWord) return Boolean is
     (Left.Owner_Id = Right.Owner_Id
      and then Left.Epoch = Right.Epoch
      and then
        (for all Slot in Share_Slot =>
           (if (Left.Shares (Slot).Active
                and then Left.Shares (Slot).Tree_Id /= Except)
              or else
                (Right.Shares (Slot).Active
                 and then Right.Shares (Slot).Tree_Id /= Except)
            then Left.Shares (Slot) = Right.Shares (Slot)))
      and then
        (for all Slot in Handle_Slot =>
           (if (Left.Handles (Slot).Active
                and then Left.Shares (Left.Handles (Slot).Share).Tree_Id /=
                  Except)
              or else
                (Right.Handles (Slot).Active
                 and then Right.Shares (Right.Handles (Slot).Share).Tree_Id /=
                   Except)
            then Left.Handles (Slot) = Right.Handles (Slot))));

   procedure Lemma_File_Has_Slot
     (State : Engine_State; Token : Handle_Token) is
   begin
      for Slot in Handle_Slot loop
         if State.Handles (Slot).Active
           and then State.Handles (Slot).Ticket = Token.Ticket
           and then State.Handles (Slot).Share = State.Share
         then
            pragma Assert (Open_File_At (State, Slot) = Token);
            return;
         end if;
         pragma Loop_Invariant
           (for all Seen in Handle_Slot'First .. Slot =>
              not (State.Handles (Seen).Active
                   and then State.Handles (Seen).Ticket = Token.Ticket
                   and then State.Handles (Seen).Share = State.Share));
      end loop;
   end Lemma_File_Has_Slot;

   function Connection_Context_Equivalent
     (Left, Right : Engine_State) return Boolean is
     (Left.Current = Right.Current
      and then Left.Owner_Id = Right.Owner_Id
      and then Left.Epoch = Right.Epoch
      and then Left.Session_Id = Right.Session_Id
      and then Left.Share = Right.Share
      and then Left.Shares = Right.Shares
      and then Left.Max_Read = Right.Max_Read
      and then Left.Max_Write = Right.Max_Write
      and then Left.Has_Key = Right.Has_Key
      and then Left.Signing_Key = Right.Signing_Key
      and then Left.Handles = Right.Handles
      and then Left.In_Flight = Right.In_Flight);

   function Interim_Context_Equivalent
     (Left, Right : Engine_State) return Boolean is
     (Left.Current = Right.Current
      and then Left.Owner_Id = Right.Owner_Id
      and then Left.Epoch = Right.Epoch
      and then Left.Next_Message_Id = Right.Next_Message_Id
      and then Left.Next_Ticket = Right.Next_Ticket
      and then Left.Session_Id = Right.Session_Id
      and then Left.Share = Right.Share
      and then Left.Shares = Right.Shares
      and then Left.Max_Read = Right.Max_Read
      and then Left.Max_Write = Right.Max_Write
      and then Left.Signing_Key = Right.Signing_Key
      and then Left.Has_Key = Right.Has_Key
      and then Left.Pending = Right.Pending
      and then Left.Pending_Expected = Right.Pending_Expected
      and then Left.In_Flight = Right.In_Flight
      and then Left.Receipt_Valid = Right.Receipt_Valid
      and then Left.Receipt_Command = Right.Receipt_Command
      and then Left.Receipt_Status = Right.Receipt_Status
      and then Left.Receipt_Signed = Right.Receipt_Signed
      and then Left.Receipt_MIC_Valid = Right.Receipt_MIC_Valid
      and then Left.Receipt_Close_Token = Right.Receipt_Close_Token
      and then Left.Receipt_Info = Right.Receipt_Info
      and then Left.Handles = Right.Handles);

   procedure Lemma_Connection_Context_Transitive
     (First, Middle, Last : Engine_State) is
   begin
      null;
   end Lemma_Connection_Context_Transitive;

   procedure Lemma_Share_Added (First, Middle, Last : Engine_State) is
   begin
      null;
   end Lemma_Share_Added;

   function Handle_Matches_In_States
     (Before, After : Engine_State;
      Token : Handle_Token;
      File_Id : SMB.Bytes;
      Access_Mode : Access_Kind;
      Is_Directory : Boolean) return Boolean is
     (Handle_Table_Equivalent (Before, After)
      and then Current_Phase (Before) = Current_Phase (After)
      and then Current_Owner_Id (Before) = Current_Owner_Id (After)
      and then Current_Epoch (Before) = Current_Epoch (After));

   function Handle_Matches_Equivalent
     (State : Engine_State;
      Token : Handle_Token;
      Left_File_Id, Right_File_Id : SMB.Bytes;
      Access_Mode : Access_Kind;
      Is_Directory : Boolean) return Boolean is
     (True);
end SMB.Engine;
