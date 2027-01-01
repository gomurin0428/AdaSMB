with Ada.Text_IO;
with Engine_Fixtures; use Engine_Fixtures;
with SMB.Core_Negotiate;
with SMB.Core_Protocol;
with SMB.Core_Transform;
with SMB.Core_Wire;
with SMB.Engine;
with SMB.Wire;

package body In_Flight_Tests is
   use type SMB.Bytes;
   use type SMB.Core_Status;
   use type SMB.DWord;
   use type SMB.QWord;
   use type SMB.Word;
   use type SMB.Core_Wire.Command_Code;
   use type SMB.Engine.Engine_State;
   use type SMB.Engine.Phase;
   use type SMB.Engine.Request_Expectation;

   subtype Engine is SMB.Engine.Engine_State;
   subtype Command_Code is SMB.Core_Wire.Command_Code;
   Read : constant Command_Code := 8;
   Write : constant Command_Code := 9;
   Refused : constant SMB.DWord := 16#C000_0022#;

   Checks : Natural := 0;

   procedure Check (Condition : Boolean; Message : String) is
   begin
      Checks := Checks + 1;
      Assert (Condition, Message);
   end Check;

   --  A request that has been sent
   type Request is record
      Command : Command_Code := Read;
      Amount : Positive := 1;
      Message_Id : SMB.QWord := 0;
      Async_Id : SMB.QWord := 0;
   end record;
   type Request_List is array (Positive range <>) of Request;
   type Request_Order is array (Positive range <>) of Positive;
   type Command_List is array (Positive range <>) of Command_Code;

   --  Whether the engine still waits for the answer to Item, which only
   --  assertions can ask it
   procedure Check_In_Flight
     (State : Engine; Item : Request; Waits : Boolean; Message : String) is
   begin
      Checks := Checks + 1;
      pragma Assert
        (SMB.Engine.Is_In_Flight (State, Item.Message_Id) = Waits, Message);
   end Check_In_Flight;

   --  An SMB 2.1 session in a share with Credits on hand
   procedure Shared (State : in out Engine; Credits : SMB.Word := 128) is
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      Status : SMB.Core_Status;
      Nt_Status : SMB.DWord;
   begin
      Setup_Share
        (State, Message_Id, Expected, Status, Stop_At => Authenticated,
         Maximum_Read => SMB.Core_Protocol.Maximum_Read_Chunk,
         Maximum_Write => SMB.Core_Protocol.Maximum_Write_Chunk,
         Large_MTU => True);
      SMB.Engine.Begin_Request
        (State, 3, True, True, Message_Id, Expected, Status);
      declare
         Packet : SMB.Bytes (0 .. 79) := (others => 0);
      begin
         SMB.Wire.Initialize_Header
           (Packet, 3, Message_Id, Tree_Id, Session_Id, Credit => Credits);
         SMB.Wire.Put_U32 (Packet, 16, 9);
         Packet (64) := 16;
         Packet (66) := 1;
         SMB.Wire.Sign (Packet, Key);
         SMB.Engine.Accept_Response (State, Packet, Nt_Status, Status);
         SMB.Engine.Mark_Share_Connected (State, Tree_Id, Status);
      end;
      Assert
        (Status = SMB.Ok
         and then SMB.Engine.Current_Credits (State) = Natural (Credits),
         "a share with credits");
   end Shared;

   --  Begins Item and parks it, as if it had been sent.
   procedure Send (State : in out Engine; Item : in out Request) is
      Expected : SMB.Engine.Request_Expectation;
      Status : SMB.Core_Status;
   begin
      SMB.Engine.Begin_Request
        (State, Item.Command, True, True, Item.Message_Id, Expected, Status,
         Request_Amount => Item.Amount);
      Check (Status = SMB.Ok, "a request beside others in flight");
      SMB.Engine.Park_Request (State, Status);
      Check
        (Status = SMB.Ok
         and then not SMB.Engine.Has_Pending_Request (State)
         and then SMB.Engine.Has_Requests_In_Flight (State),
         "a parked request");
      Check_In_Flight (State, Item, True, "the table has the request");
      pragma Assert
        (SMB.Engine.Request_In_Flight_Matches (State, Expected, 0),
         "the table has the request as it began");
   end Send;

   --  The final response to Item, without a signature: Grant credits, and
   --  Length bytes read or written.
   function Unsigned_Answer
     (Item : Request;
      Grant : SMB.Word;
      Length : Natural;
      Nt_Status : SMB.DWord := SMB.Success) return SMB.Bytes
   is
      Packet : SMB.Bytes
        (0 .. (if Nt_Status /= SMB.Success then 72
               elsif Item.Command = Read then 79 + Length else 79)) :=
          (others => 0);
   begin
      SMB.Wire.Initialize_Header
        (Packet, SMB.Wire.Command_Code (Item.Command), Item.Message_Id,
         Tree_Id, Session_Id, Credit => Grant);
      SMB.Wire.Put_U32 (Packet, 8, Nt_Status);
      SMB.Wire.Put_U32 (Packet, 16, 1);
      if Item.Async_Id /= 0 then
         SMB.Wire.Put_U32 (Packet, 16, 3);
         SMB.Wire.Put_U64 (Packet, 32, Item.Async_Id);
      end if;
      SMB.Wire.Put_U16
        (Packet, 64, (if Nt_Status = SMB.Success then 17 else 9));
      if Nt_Status = SMB.Success then
         if Item.Command = Read then
            Packet (66) := 80;
         end if;
         SMB.Wire.Put_U32 (Packet, 68, SMB.DWord (Length));
      end if;
      return Packet;
   end Unsigned_Answer;

   function Answer
     (Item : Request;
      Grant : SMB.Word;
      Length : Natural;
      Nt_Status : SMB.DWord := SMB.Success) return SMB.Bytes
   is
      Packet : SMB.Bytes := Unsigned_Answer (Item, Grant, Length, Nt_Status);
   begin
      SMB.Wire.Put_U32 (Packet, 16, SMB.Wire.U32 (Packet, 16) or 8);
      SMB.Wire.Sign (Packet, Key);
      return Packet;
   end Answer;

   --  An interim response with Item's AsyncId
   function Interim_Answer
     (Item : Request; Grant : SMB.Word) return SMB.Bytes
   is
      Packet : SMB.Bytes (0 .. 71) := (others => 0);
   begin
      SMB.Wire.Initialize_Header
        (Packet, SMB.Wire.Command_Code (Item.Command), Item.Message_Id, 0,
         Session_Id, Credit => Grant);
      SMB.Wire.Put_U32 (Packet, 8, SMB.Status_Pending);
      SMB.Wire.Put_U32 (Packet, 16, 3);
      SMB.Wire.Put_U64 (Packet, 32, Item.Async_Id);
      SMB.Wire.Put_U16 (Packet, 64, 9);
      return Packet;
   end Interim_Answer;

   --  Takes Packet as the client does: recalls the request, and parks it
   --  again if Packet is an interim response. Status is the first that is
   --  not Ok.
   procedure Take
     (State : in out Engine;
      Packet : SMB.Bytes;
      Is_Interim : out Boolean;
      Nt_Status : out SMB.DWord;
      Status : out SMB.Core_Status)
   is
      Expected : SMB.Engine.Request_Expectation;
   begin
      Is_Interim := False;
      Nt_Status := 0;
      SMB.Engine.Recall_Request (State, Packet, Expected, Status);
      if Status = SMB.Ok then
         Check
           (SMB.Engine.Pending_Request_Matches (State, Expected)
            and then Expected.Message_Id = SMB.Wire.U64 (Packet, 24),
            "the recalled request is the pending one");
         SMB.Engine.Inspect_Interim_Response
           (State, Packet, Is_Interim, Status);
      end if;
      if Status = SMB.Ok then
         if Is_Interim then
            SMB.Engine.Park_Request (State, Status);
         else
            SMB.Engine.Accept_Response (State, Packet, Nt_Status, Status);
         end if;
      end if;
   end Take;

   --  Takes the answer to Item, which brings what was asked for.
   procedure Take_Answer
     (State : in out Engine; Item : Request; Grant : SMB.Word := 1)
   is
      Is_Interim : Boolean;
      Nt_Status : SMB.DWord;
      Status : SMB.Core_Status;
   begin
      Take
        (State, Answer (Item, Grant, Item.Amount), Is_Interim, Nt_Status,
         Status);
      Check
        (Status = SMB.Ok and then Nt_Status = SMB.Success
         and then not Is_Interim
         and then not SMB.Engine.Has_Pending_Request (State)
         and then SMB.Engine.Response_Receipt_Matches
           (State, Item.Command, SMB.Success, True, False)
         and then
           (if Item.Command = Read
            then SMB.Engine.Current_Response_Info (State).Data_Length
            else SMB.Engine.Current_Response_Info (State).Count) =
              Item.Amount,
         "an answer: " & SMB.Core_Status'Image (Status));
      Check_In_Flight (State, Item, False, "a request that has its answer");
      SMB.Engine.Discard_Response_Receipt (State, Status);
      Check (Status = SMB.Ok, "discard the receipt");
   end Take_Answer;

   procedure Check_Ended
     (State : Engine;
      Status, Expected : SMB.Core_Status;
      Label : String) is
   begin
      Check
        (Status = Expected
         and then SMB.Engine.Current_Phase (State) = SMB.Engine.Disconnected
         and then not SMB.Engine.Has_Pending_Request (State)
         and then not SMB.Engine.Has_Requests_In_Flight (State)
         and then not SMB.Engine.Has_Validated_Response (State)
         and then not SMB.Engine.Has_Signing_Key (State),
         Label & " ends the connection: " & SMB.Core_Status'Image (Status));
   end Check_Ended;

   --  Packet, whatever takes it, ends the connection with this status.
   procedure Reject
     (Before : Engine;
      Packet : SMB.Bytes;
      Expected : SMB.Core_Status;
      Label : String)
   is
      State : Engine := Before;
      Is_Interim : Boolean;
      Nt_Status : SMB.DWord;
      Status : SMB.Core_Status;
   begin
      Take (State, Packet, Is_Interim, Nt_Status, Status);
      Check_Ended (State, Status, Expected, Label);
   end Reject;

   --  Four requests, answered in every order. After each answer the others
   --  are still in flight, and a second one to the same request ends the
   --  connection.
   procedure Test_Orders is
      Sent : Engine;
      Items : Request_List :=
        ((Read, 1, others => <>), (Write, 65_537, others => <>),
         (Read, 65_536, others => <>), (Write, 3, others => <>));
      Orders : Natural := 0;

      procedure Answer_In_Order (First, Second, Third, Fourth : Positive) is
         State : Engine := Sent;
         Order : constant array (Items'Range) of Positive :=
           (First, Second, Third, Fourth);
      begin
         Orders := Orders + 1;
         for Step in Order'Range loop
            Take_Answer (State, Items (Order (Step)));
            for Other in Order'Range loop
               Check_In_Flight
                 (State, Items (Order (Other)), Other > Step,
                  "the requests that wait after an answer");
            end loop;
            Reject
              (State, Answer (Items (Order (Step)), 1, 1),
               SMB.Invalid_Protocol, "a second answer");
         end loop;
         Check
           (not SMB.Engine.Has_Requests_In_Flight (State)
            and then SMB.Engine.Current_Credits (State) = 128 - 5 + 4,
            "the credits after four answers");
      end Answer_In_Order;
   begin
      Shared (Sent);
      for Item of Items loop
         Send (Sent, Item);
      end loop;
      Check
        (SMB.Engine.Current_Credits (Sent) = 128 - 5
         and then Items (2).Message_Id = Items (1).Message_Id + 1
         and then Items (3).Message_Id = Items (1).Message_Id + 3
         and then Items (4).Message_Id = Items (1).Message_Id + 4,
         "a request of 65,537 bytes takes two credits and MessageIds");
      --  The second MessageId of a request is not one that is answered.
      declare
         Second : Request := Items (2);
      begin
         Second.Message_Id := Second.Message_Id + 1;
         Reject (Sent, Answer (Second, 1, 1), SMB.Invalid_Protocol,
                 "an answer to a request's second MessageId");
      end;
      for First in Items'Range loop
         for Second in Items'Range loop
            for Third in Items'Range loop
               if First /= Second and then First /= Third
                 and then Second /= Third
               then
                  Answer_In_Order
                    (First, Second, Third, 10 - First - Second - Third);
               end if;
            end loop;
         end loop;
      end loop;
      Check (Orders = 24, "every order of four answers");
   end Test_Orders;

   --  Answers that belong to another request than their MessageId says, or
   --  to none
   procedure Test_Exchanged is
      Sent, State : Engine;
      Small : Request := (Read, 10, others => <>);
      Large : Request := (Read, 20, others => <>);
      Data : Request := (Write, 20, others => <>);
      Item : Request;
      Expected : SMB.Engine.Request_Expectation;
      Is_Interim : Boolean;
      Nt_Status : SMB.DWord;
      Status : SMB.Core_Status;
   begin
      Shared (Sent);
      Send (Sent, Small);
      Send (Sent, Large);
      Send (Sent, Data);
      Item := Small;
      Item.Message_Id := Data.Message_Id;
      Reject (Sent, Answer (Item, 1, 10), SMB.Correlation_Error,
              "a READ's answer with a WRITE's MessageId");
      Item := Large;
      Item.Message_Id := Small.Message_Id;
      Reject (Sent, Answer (Item, 1, 20), SMB.Invalid_Value,
              "more bytes than the request with this MessageId asked for");
      Item.Message_Id := Data.Message_Id + 1;
      Reject (Sent, Answer (Item, 1, 1), SMB.Invalid_Protocol,
              "the MessageId of the next request");
      Item.Message_Id := 0;
      Reject (Sent, Answer (Item, 1, 1), SMB.Invalid_Protocol,
              "the MessageId of the NEGOTIATE");
      Item.Message_Id := Small.Message_Id + 2 ** 32;
      Reject (Sent, Answer (Item, 1, 1), SMB.Invalid_Protocol,
              "a MessageId that differs only in its upper half");
      Item.Message_Id := SMB.QWord'Last;
      Reject (Sent, Answer (Item, 1, 1), SMB.Invalid_Protocol,
              "the MessageId of an oplock break");
      Reject (Sent, Answer (Small, 1, 1) (0 .. 62), SMB.Invalid_Protocol,
              "a part of a header");
      Reject (Sent, SMB.Bytes'(1 .. 0 => 0), SMB.Invalid_Protocol,
              "an empty packet");
      declare
         Packet : SMB.Bytes := Answer (Small, 1, 10);
      begin
         SMB.Wire.Put_U64 (Packet, 24, Large.Message_Id);
         Reject (Sent, Packet, SMB.Signature_Error,
                 "a MessageId changed on the way");
      end;

      --  An error answers one request; the others are still in flight.
      State := Sent;
      Take (State, Answer (Large, 1, 0, Refused), Is_Interim, Nt_Status,
            Status);
      Check (Status = SMB.Ok and then Nt_Status = Refused,
             "a request that the server refuses");
      Check_In_Flight (State, Large, False, "the refused request");
      Check_In_Flight (State, Small, True, "the request before it");
      Check_In_Flight (State, Data, True, "the request after it");
      SMB.Engine.Discard_Response_Receipt (State, Status);
      Take_Answer (State, Data);
      Take_Answer (State, Small);

      --  A header is enough to recall a request.
      State := Sent;
      SMB.Engine.Recall_Request
        (State, Answer (Small, 1, 1) (0 .. 63), Expected, Status);
      Check
        (Status = SMB.Ok and then Expected.Message_Id = Small.Message_Id,
         "recall a request with a header");

      --  Out of turn: with a request pending, or a receipt held
      State := Sent;
      SMB.Engine.Recall_Request
        (State, Answer (Small, 1, 1), Expected, Status);
      Check
        (Status = SMB.Ok
         and then Expected.Command = Small.Command
         and then Expected.Message_Id = Small.Message_Id
         and then Expected.Request_Amount = Small.Amount,
         "recall a request");
      SMB.Engine.Recall_Request
        (State, Answer (Large, 1, 1), Expected, Status);
      Check (Expected = SMB.Engine.Request_Expectation'(others => <>),
             "nothing recalled");
      Check_Ended (State, Status, SMB.Invalid_State_Status,
                   "to recall two requests");
      State := Sent;
      Take (State, Answer (Small, 1, 1), Is_Interim, Nt_Status, Status);
      SMB.Engine.Recall_Request
        (State, Answer (Large, 1, 1), Expected, Status);
      Check_Ended (State, Status, SMB.Invalid_State_Status,
                   "to recall a request before the receipt is gone");
   end Test_Exchanged;

   --  Interim responses to all requests, and the final ones in another order
   procedure Test_Interim is
      Sent, State : Engine;
      Items : Request_List :=
        ((Read, 5, others => <>), (Write, 6, others => <>),
         (Read, 7, others => <>));
      Is_Interim : Boolean;
      Nt_Status : SMB.DWord;
      Status : SMB.Core_Status;
   begin
      Shared (Sent);
      for Item of Items loop
         Send (Sent, Item);
      end loop;
      for Turn in 1 .. 2 loop
         for Index in reverse Items'Range loop
            Items (Index).Async_Id := SMB.QWord (100 * Index);
            Take (Sent, Interim_Answer (Items (Index), 1), Is_Interim,
                  Nt_Status, Status);
            Check
              (Status = SMB.Ok and then Is_Interim
               and then not SMB.Engine.Has_Pending_Request (Sent)
               and then SMB.Engine.Current_Async_Id (Sent) = 0,
               "an interim response," & Turn'Image);
            Check_In_Flight (Sent, Items (Index), True,
                             "a request after its interim response");
         end loop;
      end loop;
      Check (SMB.Engine.Current_Credits (Sent) = 128 - 3 + 6,
             "the credits of six interim responses");
      State := Sent;
      for Index of Request_Order'(2, 1, 3) loop
         Take_Answer (State, Items (Index), Grant => 0);
      end loop;
      Check (not SMB.Engine.Has_Requests_In_Flight (State)
             and then SMB.Engine.Current_Credits (State) = 128 - 3 + 6,
             "three final responses after interim ones");

      declare
         Other : Request := Items (1);
      begin
         Other.Async_Id := Items (2).Async_Id;
         Reject (Sent, Answer (Other, 0, 5), SMB.Correlation_Error,
                 "a final response with another request's AsyncId");
         Reject (Sent, Interim_Answer (Other, 0), SMB.Correlation_Error,
                 "a second interim response with another AsyncId");
         Other.Async_Id := 0;
         Reject (Sent, Answer (Other, 0, 5), SMB.Unsupported_Feature,
                 "a final response without the AsyncId");
      end;
      Take_Answer (Sent, Items (1), Grant => 0);
      Reject (Sent, Interim_Answer (Items (1), 0), SMB.Invalid_Protocol,
              "an interim response after the final one");
   end Test_Interim;

   --  Responses that grant no credits: with another request in flight the
   --  client may be left without any.
   procedure Test_Credits is
      State : Engine;
      Items : Request_List (1 .. 4) := (others => <>);
      One_More : Request;
      Expected : SMB.Engine.Request_Expectation;
      Is_Interim : Boolean;
      Nt_Status : SMB.DWord;
      Status : SMB.Core_Status;
   begin
      Shared (State, Credits => 4);
      for Item of Items loop
         Send (State, Item);
      end loop;
      declare
         Before : constant Engine := State;
      begin
         SMB.Engine.Begin_Request
           (State, Read, True, True, One_More.Message_Id, Expected, Status,
            Request_Amount => 1);
         Check (Status = SMB.Resource_Limit and then State = Before,
                "a request that no credit pays for");
         SMB.Engine.Begin_Request
           (State, 17, True, True, One_More.Message_Id, Expected, Status);
         Check (Status = SMB.Invalid_State_Status and then State = Before,
                "another command, beside others and without credits");
      end;
      Items (3).Async_Id := 7;
      Take (State, Interim_Answer (Items (3), 0), Is_Interim, Nt_Status,
            Status);
      Check (Status = SMB.Ok and then Is_Interim
             and then SMB.Engine.Current_Credits (State) = 0,
             "an interim response that leaves no credits");
      Take_Answer (State, Items (3), Grant => 0);
      Take_Answer (State, Items (1), Grant => 0);
      Check (SMB.Engine.Current_Credits (State) = 0,
             "two answers that leave no credits");
      declare
         Before : constant Engine := State;
      begin
         --  The last but one may leave none, too, but not the last.
         Take_Answer (State, Items (4), Grant => 0);
         Reject (State, Answer (Items (2), 0, 1), SMB.Invalid_Protocol,
                 "the last answer without credits");
         Items (2).Async_Id := 8;
         Reject (State, Interim_Answer (Items (2), 0), SMB.Invalid_Protocol,
                 "the last interim response without credits");
         Items (2).Async_Id := 0;
         Take_Answer (State, Items (2), Grant => 1);
         State := Before;
      end;
      --  A credit from the one before pays for the last one.
      Take_Answer (State, Items (2), Grant => 1);
      Take_Answer (State, Items (4), Grant => 0);
      Check (SMB.Engine.Current_Credits (State) = 1
             and then not SMB.Engine.Has_Requests_In_Flight (State),
             "one credit is left");
   end Test_Credits;

   --  At most 32 requests, and only READs and WRITEs
   procedure Test_Limits is
      State, Full : Engine;
      Items : Request_List (1 .. 32);
      Handle : SMB.Engine.Handle_Token;
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      Nt_Status : SMB.DWord;
      Status : SMB.Core_Status;

      procedure Reject_Request
        (Command : Command_Code;
         Refusal : SMB.Core_Status;
         Label : String)
      is
         Before : constant Engine := State;
      begin
         SMB.Engine.Begin_Request
           (State, Command, True, True, Message_Id, Expected, Status,
            Request_Amount =>
              (if Command in Read | Write then 1 else 0),
            Close_Token =>
              (if Command = 6 then Handle else (others => 0)));
         Check (Status = Refusal and then State = Before,
                Label & Command'Image & ": "
                & SMB.Core_Status'Image (Status));
      end Reject_Request;

      procedure Reject_Park (Label : String) is
         Before : constant Engine := State;
      begin
         SMB.Engine.Park_Request (State, Status);
         Check (Status = SMB.Invalid_State_Status and then State = Before,
                "park " & Label);
      end Reject_Park;
   begin
      Shared (State);
      Open_Handle (State, Handle);
      Reject_Park ("without a request");
      for Command of Command_List'(2, 4, 5, 6, 14, 16, 17) loop
         declare
            Before : constant Engine := State;
         begin
            SMB.Engine.Begin_Request
              (State, Command, True, True, Message_Id, Expected, Status,
               Close_Token =>
                 (if Command = 6 then Handle else (others => 0)));
            Check (Status = SMB.Ok, "a request alone:" & Command'Image);
            Reject_Park ("command" & Command'Image);
            State := Before;
         end;
      end loop;
      for Index in Items'Range loop
         Items (Index).Command := (if Index mod 2 = 0 then Read else Write);
         Send (State, Items (Index));
         if Index = 1 then
            for Command of Command_List'(2, 4, 5, 6, 14, 16, 17) loop
               Reject_Request
                 (Command, SMB.Invalid_State_Status, "beside a WRITE:");
            end loop;
         end if;
      end loop;
      Reject_Park ("with nothing pending");
      Full := State;
      Reject_Request (Read, SMB.Resource_Limit, "request 33:");
      Reject_Request (Write, SMB.Resource_Limit, "request 33:");
      Reject_Request (17, SMB.Invalid_State_Status, "beside 32:");
      --  Each of the 32 can be answered, and makes room for another.
      for Item of Items loop
         declare
            Another : Request := (Write, 4, others => <>);
         begin
            State := Full;
            Take_Answer (State, Item);
            Send (State, Another);
            Reject_Request (Write, SMB.Resource_Limit, "request 33 again:");
            Take_Answer (State, Another);
         end;
      end loop;
      --  One that waits alone is in flight, wherever the table has it.
      for Alone in Items'Range loop
         State := Full;
         for Index in Items'Range loop
            if Index /= Alone then
               Take_Answer (State, Items (Index));
            end if;
         end loop;
         Check (SMB.Engine.Has_Requests_In_Flight (State),
                "only request" & Alone'Image & " waits");
      end loop;
      --  When all have been answered, everything else can begin again.
      State := Full;
      for Item of reverse Items loop
         Take_Answer (State, Item);
      end loop;
      Check (not SMB.Engine.Has_Requests_In_Flight (State),
             "32 requests answered");
      Close_Open_Handle (State, Handle);
      --  The end of the connection takes the requests with it.
      SMB.Engine.Invalidate (Full, Status);
      Check (Status = SMB.Ok
             and then not SMB.Engine.Has_Requests_In_Flight (Full),
             "Invalidate with 32 requests in flight");
      SMB.Engine.Begin_Request
        (State, Read, True, True, Message_Id, Expected, Status,
         Request_Amount => 1);
      SMB.Engine.Accept_Response
        (State,
         Answer ((Read, 1, Message_Id, 0), 1, 1), Nt_Status, Status);
      Check (Status = SMB.Ok, "a request that is never parked");
      SMB.Engine.Discard_Response_Receipt (State, Status);
      SMB.Engine.Begin_Request
        (State, Read, True, True, Message_Id, Expected, Status,
         Request_Amount => 1);
      SMB.Engine.Invalidate (State, Status);
      Reject_Park ("after the end of the connection");
   end Test_Limits;

   --  An encrypted session: a response is decrypted before it says to which
   --  request it belongs.
   procedure Test_Encryption (Cipher : SMB.Core_Transform.AEAD_Cipher) is
      State, Sent : Engine;
      Items : Request_List :=
        ((Read, 11, others => <>), (Write, 12, others => <>),
         (Read, 13, others => <>));
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      Nt_Status : SMB.DWord;
      Status : SMB.Core_Status;
      Is_Interim : Boolean;

      --  Decrypts and takes a response.
      procedure Arrive (Plain : SMB.Bytes) is
         Frame : SMB.Bytes := Sealed (State, Plain);
      begin
         SMB.Engine.Unwrap_Response (State, Frame, Status);
         Check (Status = SMB.Ok
                and then SMB.Engine.Holds_Decrypted_Response (State),
                "decrypted with the request only in the table: "
                & SMB.Core_Status'Image (Status));
         Take (State, Frame (52 .. Frame'Last), Is_Interim, Nt_Status,
               Status);
         Check (Status = SMB.Ok
                and then not SMB.Engine.Holds_Decrypted_Response (State),
                "a decrypted response: " & SMB.Core_Status'Image (Status));
      end Arrive;
   begin
      Setup_Encrypted_Share (State, Cipher, Credits => 8);
      for Item of Items loop
         Send (State, Item);
      end loop;
      Sent := State;

      --  An interim response, then the final ones in another order
      Items (1).Async_Id := 5;
      Arrive (Interim_Answer (Items (1), 1));
      Check (Is_Interim, "an encrypted interim response");
      for Index of Request_Order'(3, 1, 2) loop
         Arrive
           (Unsigned_Answer
              (Items (Index), (if Index = 1 then 0 else 1),
               Items (Index).Amount));
         Check (Nt_Status = SMB.Success and then not Is_Interim,
                "an encrypted answer");
         Check_In_Flight (State, Items (Index), False,
                          "a request with an encrypted answer");
         SMB.Engine.Discard_Response_Receipt (State, Status);
      end loop;

      --  With nothing in flight there is nothing to decrypt.
      declare
         Frame : SMB.Bytes :=
           Sealed (Sent, Unsigned_Answer (Items (2), 1, 12));
      begin
         SMB.Engine.Unwrap_Response (State, Frame, Status);
         Check_Ended (State, Status, SMB.Invalid_State_Status,
                      "a response that nobody waits for");
      end;

      --  A response can be decrypted also while another request is pending.
      State := Sent;
      SMB.Engine.Begin_Request
        (State, Read, True, True, Message_Id, Expected, Status,
         Request_Amount => 1);
      declare
         Frame : SMB.Bytes :=
           Sealed (Sent, Unsigned_Answer (Items (2), 1, 12));
      begin
         SMB.Engine.Unwrap_Response (State, Frame, Status);
         Check (Status = SMB.Ok
                and then SMB.Engine.Holds_Decrypted_Response (State),
                "decrypted beside a pending request");
      end;
      --  It can be the pending one's.
      State := Sent;
      SMB.Engine.Begin_Request
        (State, Read, True, True, Message_Id, Expected, Status,
         Request_Amount => 1);
      declare
         Frame : SMB.Bytes :=
           Sealed (Sent, Unsigned_Answer ((Read, 1, Message_Id, 0), 1, 1));
      begin
         SMB.Engine.Unwrap_Response (State, Frame, Status);
         SMB.Engine.Accept_Response
           (State, Frame (52 .. Frame'Last), Nt_Status, Status);
         Check (Status = SMB.Ok, "the pending request's answer beside others");
      end;

      --  A decrypted response must be taken first.
      State := Sent;
      declare
         Frame : SMB.Bytes :=
           Sealed (Sent, Unsigned_Answer (Items (2), 1, 12));
         Again : SMB.Bytes := Frame;
         Before : Engine;
      begin
         SMB.Engine.Unwrap_Response (State, Frame, Status);
         Before := State;
         SMB.Engine.Begin_Request
           (State, Read, True, True, Message_Id, Expected, Status,
            Request_Amount => 1);
         Check (Status = SMB.Invalid_State_Status and then State = Before,
                "no request while a decrypted response is held");
         SMB.Engine.Recall_Request
           (State, Frame (52 .. Frame'Last), Expected, Status);
         Before := State;
         SMB.Engine.Park_Request (State, Status);
         Check (Status = SMB.Invalid_State_Status and then State = Before,
                "no parking while a decrypted response is held");
         SMB.Engine.Unwrap_Response (State, Again, Status);
         Check_Ended (State, Status, SMB.Invalid_State_Status,
                      "to decrypt two responses");
      end;

      --  A response that was not encrypted, signed or not
      declare
         Plain : SMB.Bytes := Unsigned_Answer (Items (2), 1, 12);
      begin
         Reject (Sent, Plain, SMB.Signature_Error, "a response in the clear");
         SMB.Wire.Put_U32 (Plain, 16, 9);
         SMB.Core_Wire.Sign_SMB3
           (Plain, SMB.Engine.Current_SMB3_Signing_Key (Sent),
            SMB.Core_Negotiate.AES_CMAC, Status);
         Reject (Sent, Plain, SMB.Signature_Error,
                 "a signed response in the clear");
         State := Sent;
         SMB.Engine.Unwrap_Response (State, Plain, Status);
         Check (Status /= SMB.Ok
                and then not SMB.Engine.Has_Requests_In_Flight (State)
                and then SMB.Engine.Current_Phase (State) =
                  SMB.Engine.Disconnected,
                "a response in the clear where a sealed one is due");
      end;
   end Test_Encryption;

   procedure Run is
   begin
      Test_Orders;
      Test_Exchanged;
      Test_Interim;
      Test_Credits;
      Test_Limits;
      for Cipher in SMB.Core_Transform.AEAD_Cipher loop
         Test_Encryption (Cipher);
      end loop;
      Ada.Text_IO.Put_Line
        ("Requests in flight:" & Natural'Image (Checks) & " checks passed");
   end Run;
end In_Flight_Tests;
