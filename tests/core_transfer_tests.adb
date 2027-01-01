with Ada.Numerics.Discrete_Random;
with Ada.Text_IO;
with Ada.Unchecked_Deallocation;
with Engine_Fixtures; use Engine_Fixtures;
with SMB.Core_Negotiate;
with SMB.Core_Transfer;
with SMB.Core_Transform;
with SMB.Core_Window;
with SMB.Core_Wire;
with SMB.Engine;
with SMB.Wire;

package body Core_Transfer_Tests is
   use SMB.Core_Transfer;
   use type SMB.Byte;
   use type SMB.Bytes;
   use type SMB.Core_Status;
   use type SMB.Core_Negotiate.Cipher_Id;
   use type SMB.Core_Window.Step;
   use type SMB.Core_Window.Stop_Reason;
   use type SMB.Core_Window.Window;
   use type SMB.DWord;
   use type SMB.QWord;
   use type SMB.Word;
   use type SMB.Engine.Engine_State;
   use type SMB.Engine.Phase;

   package Windows renames SMB.Core_Window;

   Refusal : constant SMB.DWord := 16#C000_0022#;
   --  Where the calls begin in the file: past 32 bits, and at no round place
   Base : constant SMB.QWord := 2 ** 33 + 12_345;

   --  How a session protects its requests and responses
   type Protection is record
      Signing : SMB.Core_Negotiate.Signing_Id :=
        SMB.Core_Negotiate.HMAC_SHA256;
      Cipher : SMB.Core_Negotiate.Cipher_Id := SMB.Core_Negotiate.No_Cipher;
   end record;
   SMB_2_1 : constant Protection := (others => <>);

   Checks : Natural := 0;

   procedure Check (Condition : Boolean; Message : String) is
   begin
      Checks := Checks + 1;
      Assert (Condition, Message);
   end Check;

   --  A byte of the file, or what is to be written there: of the call's
   --  data, the byte at Place, from 1 on
   function Content (Place : Positive) return SMB.Byte is
     (SMB.Byte
        (((Base + SMB.QWord (Place)) + (Base + SMB.QWord (Place)) / 255)
         mod 256));

   type Bytes_Access is access SMB.Bytes;
   procedure Free is new Ada.Unchecked_Deallocation (SMB.Bytes, Bytes_Access);

   --  A part that waits for its answer
   type Part is record
      Message_Id : SMB.QWord := 0;
      First, Length : Natural := 0;
      Async_Id : SMB.QWord := 0;
   end record;
   type Part_Array is array (Positive range <>) of Part;

   --  A call for the bytes of Data, with the parts in flight
   type Call (Total : Natural) is record
      State : SMB.Engine.Engine_State;
      Value : Transfer;
      Data : SMB.Bytes (1 .. Total);
      Count : Natural := 0;
      Parts : Part_Array (1 .. Windows.Maximum_Parts);
   end record;

   function Is_Read (Item : Call) return Boolean is
     (Kind_Of (Item.Value) = Read_Transfer);
   function Got (Item : Call) return Natural is
     (Windows.End_Of (Window_Of (Item.Value)));
   function Reason (Item : Call) return Windows.Stop_Reason is
     (Windows.Reason_Of (Window_Of (Item.Value)));

   --  Starts the call on a file of a share whose server takes Largest bytes
   --  at a time.
   procedure Open
     (Item : in out Call;
      Kind : Transfer_Kind;
      Largest : Positive := 100;
      Go_On : Boolean := True;
      Credits : SMB.Word := 40;
      Session : Protection := SMB_2_1)
   is
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      Token : SMB.Engine.Handle_Token;
      Status : SMB.Core_Status;
      Taken : constant Positive :=
        Natural'Min (Largest, Windows.Maximum_Part_Length);
      --  The limit for the other kind is not the one that counts.
      Other : constant Positive := (if Largest = 77 then 78 else 77);
      To_Read : constant Positive :=
        (if Kind = Read_Transfer then Largest else Other);
      To_Write : constant Positive :=
        (if Kind = Read_Transfer then Other else Largest);
   begin
      if Session = SMB_2_1 then
         Setup_Share
           (Item.State, Message_Id, Expected, Status,
            Maximum_Read => To_Read, Maximum_Write => To_Write,
            Large_MTU => True, Credits => Credits);
      else
         Setup_SMB3_Share
           (Item.State, Session.Cipher, Signing => Session.Signing,
            Maximum_Read => To_Read, Maximum_Write => To_Write,
            Large_MTU => True, Credits => Credits);
      end if;
      Open_Handle
        (Item.State, Token,
         (if Kind = Read_Transfer then SMB.Engine.Read_Only
          else SMB.Engine.Write_Only));
      Start (Item.Value, Item.State, Kind, Token, Base, Item.Total, Go_On,
             Status);
      Check
        (Status = SMB.Ok
         and then Kind_Of (Item.Value) = Kind
         and then Offset_Of (Item.Value) = Base
         and then Windows.Total_Of (Window_Of (Item.Value)) = Item.Total
         and then Windows.Largest_Of (Window_Of (Item.Value)) = Taken
         and then Windows.Goes_On (Window_Of (Item.Value)) = Go_On,
         "the start of a call: " & Status'Image);
      Item.Count := 0;
      if Kind = Read_Transfer then
         Item.Data := (others => 16#EE#);
      else
         for Place in Item.Data'Range loop
            Item.Data (Place) := Content (Place);
         end loop;
      end if;
   end Open;

   --  Builds the request for the next part, looks at it as the server does,
   --  and parks it.
   procedure Send (Item : in out Call; Length : Windows.Part_Length) is
      Before : constant Windows.Window := Window_Of (Item.Value);
      First : constant Natural := Got (Item);
      Message_Id : SMB.QWord;
      Is_Sealed : constant Boolean := SMB.Engine.Is_Encrypting (Item.State);
      Packet : Bytes_Access :=
        new SMB.Bytes
          (9 .. 8 + (if Is_Read (Item) then Read_Size
                     else Write_Size (Length)));
      Status : SMB.Core_Status;
   begin
      Check (Packet'Length = (if Is_Read (Item) then 113 else 112 + Length),
             "the size of a part's request");
      Packet.all := (others => 16#EE#);
      if Is_Read (Item) then
         Prepare_Read
           (Item.Value, Item.State, Length, Packet.all, Status);
      else
         Prepare_Write
           (Item.Value, Item.State, Item.Data, Length, Packet.all, Status);
      end if;
      Message_Id := SMB.Wire.U64 (Packet.all, 24);
      Check
        (Status = SMB.Ok
         and then SMB.Wire.U16 (Packet.all, 6) =
           SMB.Word ((Length - 1) / 65_536 + 1)
         and then SMB.Wire.U16 (Packet.all, 12) =
           (if Is_Read (Item) then 8 else 9)
         and then SMB.Wire.U32 (Packet.all, 16) = (if Is_Sealed then 0 else 8)
         and then SMB.Wire.U32 (Packet.all, 36) = Tree_Id
         and then SMB.Wire.U64 (Packet.all, 40) = Session_Id
         and then
           (if Is_Sealed then Packet (57 .. 72) = SMB.Bytes'(1 .. 16 => 0)
            else Has_Right_Signature (Item.State, Packet.all)),
         "the header of a part's request: " & Status'Image);
      Check
        (SMB.Wire.U16 (Packet.all, 64) = 49
         and then SMB.Wire.U32 (Packet.all, 68) = SMB.DWord (Length)
         and then SMB.Wire.U64 (Packet.all, 72) = Base + SMB.QWord (First)
         and then Packet (89 .. 104) = File_Id
         and then
           (if not Is_Read (Item) then
              SMB.Wire.U16 (Packet.all, 66) = 112
              and then Packet (121 .. Packet'Last) =
                Item.Data (First + 1 .. First + Length)),
         "the part that a request names, and a WRITE's bytes");
      Check
        (Got (Item) = First + Length
         and then not Windows.Is_In_Flight (Before, Message_Id)
         and then Windows.Is_In_Flight (Window_Of (Item.Value), Message_Id)
         and then Windows.First_Of (Window_Of (Item.Value), Message_Id) =
           First
         and then Windows.Length_Of (Window_Of (Item.Value), Message_Id) =
           Length,
         "the part is in flight");
      if Is_Sealed then
         declare
            Frame : SMB.Bytes
              (0 .. SMB.Core_Transform.Header_Size + Packet'Length - 1);
            Used : Natural;
         begin
            SMB.Engine.Seal_Request
              (Item.State, Packet.all, Frame, Used, Status);
            Check (Status = SMB.Ok, "encrypt a part's request");
         end;
      end if;
      SMB.Engine.Park_Request (Item.State, Status);
      Check (Status = SMB.Ok, "park a part's request");
      Item.Count := Item.Count + 1;
      Item.Parts (Item.Count) := (Message_Id, First, Length, 0);
      Free (Packet);
   end Send;

   --  The final answer to a part: Count of its bytes, or an error. A READ's
   --  bytes do not always follow right after the other fields.
   function Answer
     (Item : Call;
      To : Part;
      Count : Natural;
      Nt_Status : SMB.DWord := SMB.Success;
      Grant : SMB.Word := 1) return Bytes_Access
   is
      Place : constant Positive :=
        80 + 8 * (Natural (To.Message_Id mod 3));
      Packet : constant Bytes_Access :=
        new SMB.Bytes
          (0 .. (if Nt_Status /= SMB.Success then 72
                 elsif Is_Read (Item) then Place - 1 + Count else 79));
   begin
      Packet.all := (others => 0);
      SMB.Wire.Initialize_Header
        (Packet.all, (if Is_Read (Item) then 8 else 9), To.Message_Id,
         Tree_Id, Session_Id,
         Credit => (if To.Async_Id = 0 then Grant else 0));
      SMB.Wire.Put_U32 (Packet.all, 8, Nt_Status);
      SMB.Wire.Put_U32 (Packet.all, 16, (if To.Async_Id = 0 then 1 else 3));
      if To.Async_Id /= 0 then
         SMB.Wire.Put_U64 (Packet.all, 32, To.Async_Id);
      end if;
      SMB.Wire.Put_U16
        (Packet.all, 64, (if Nt_Status = SMB.Success then 17 else 9));
      if Nt_Status = SMB.Success then
         SMB.Wire.Put_U32 (Packet.all, 68, SMB.DWord (Count));
         if To.Message_Id mod 2 = 1 then
            --  Values in the fields that nobody uses: DataRemaining and the
            --  reserved ones, and a WRITE's Channel fields
            Packet (67) := 16#FF#;
            Packet (72 .. 79) := (others => 16#FF#);
         end if;
         if Is_Read (Item) then
            Packet (66) := SMB.Byte (Place);
            for Index in 1 .. Count loop
               Packet (Place - 1 + Index) := Content (To.First + Index);
            end loop;
         end if;
      end if;
      return Packet;
   end Answer;

   --  Packet arrives signed or, in an encrypted session, sealed.
   procedure Arrive
     (Item : in out Call;
      Packet : in out SMB.Bytes;
      Is_Final : out Boolean;
      Status : out SMB.Core_Status;
      Is_Signed : Boolean := True)
   is
      procedure Take (Plain : SMB.Bytes) is
      begin
         if Is_Read (Item) then
            Take_Read_Answer
              (Item.Value, Item.State, Plain, Item.Data, Is_Final, Status);
         else
            Take_Write_Answer
              (Item.Value, Item.State, Plain, Is_Final, Status);
         end if;
      end Take;
   begin
      if SMB.Engine.Is_Encrypting (Item.State) then
         declare
            Frame : SMB.Bytes := Sealed (Item.State, Packet);
         begin
            SMB.Engine.Unwrap_Response (Item.State, Frame, Status);
            Check (Status = SMB.Ok, "decrypt an answer");
            Take (Frame (SMB.Core_Transform.Header_Size .. Frame'Last));
         end;
      else
         if Is_Signed then
            Sign_Response (Item.State, Packet);
         end if;
         Take (Packet);
      end if;
   end Arrive;

   --  The part at Index gets its final answer.
   procedure Take
     (Item : in out Call;
      Index : Positive;
      Count : Natural;
      Nt_Status : SMB.DWord := SMB.Success;
      Grant : SMB.Word := 1)
   is
      To : constant Part := Item.Parts (Index);
      Packet : Bytes_Access := Answer (Item, To, Count, Nt_Status, Grant);
      Before : Bytes_Access := new SMB.Bytes'(Item.Data);
      Is_Final : Boolean;
      Status : SMB.Core_Status;
   begin
      Arrive (Item, Packet.all, Is_Final, Status);
      Check
        (Status = SMB.Ok and then Is_Final
         and then not SMB.Engine.Has_Pending_Request (Item.State)
         and then not SMB.Engine.Has_Validated_Response (Item.State)
         and then not Windows.Is_In_Flight
           (Window_Of (Item.Value), To.Message_Id),
         "the final answer to a part: " & Status'Image);
      Check
        ((if Is_Read (Item) then
            (for all Place in Item.Data'Range =>
               Item.Data (Place) =
                 (if Place in To.First + 1 .. To.First + Count
                  then Content (Place) else Before (Place)))
          else Item.Data = Before.all),
         "the bytes of a part, and no others");
      Item.Parts (Index .. Item.Count - 1) :=
        Item.Parts (Index + 1 .. Item.Count);
      Item.Count := Item.Count - 1;
      Free (Packet);
      Free (Before);
   end Take;

   function Interim
     (Item : Call; To : Part; Async_Id : SMB.QWord; Grant : SMB.Word)
      return SMB.Bytes
   is
      Packet : SMB.Bytes (0 .. 71) := (others => 0);
   begin
      SMB.Wire.Initialize_Header
        (Packet, (if Is_Read (Item) then 8 else 9), To.Message_Id, 0,
         Session_Id, Credit => Grant);
      SMB.Wire.Put_U32 (Packet, 8, SMB.Status_Pending);
      SMB.Wire.Put_U32 (Packet, 16, 3);
      SMB.Wire.Put_U64 (Packet, 32, Async_Id);
      SMB.Wire.Put_U16 (Packet, 64, 9);
      return Packet;
   end Interim;

   --  The part at Index gets an interim answer, which changes nothing in
   --  the call.
   procedure Take_Interim
     (Item : in out Call; Index : Positive; Grant : SMB.Word := 1)
   is
      Async_Id : constant SMB.QWord :=
        1_000 + Item.Parts (Index).Message_Id;
      Packet : SMB.Bytes :=
        Interim (Item, Item.Parts (Index), Async_Id, Grant);
      Before : constant Windows.Window := Window_Of (Item.Value);
      Data : constant SMB.Bytes := Item.Data;
      Is_Final : Boolean;
      Status : SMB.Core_Status;
   begin
      Arrive (Item, Packet, Is_Final, Status, Is_Signed => False);
      Check
        (Status = SMB.Ok and then not Is_Final
         and then not SMB.Engine.Has_Pending_Request (Item.State)
         and then Window_Of (Item.Value) = Before
         and then Item.Data = Data,
         "an interim answer to a part: " & Status'Image);
      Item.Parts (Index).Async_Id := Async_Id;
   end Take_Interim;

   --  Packet ends the connection with this status. What the call knew
   --  before stays.
   procedure Reject
     (Item : Call;
      Packet : in out SMB.Bytes;
      Expected : SMB.Core_Status;
      Label : String;
      Is_Signed : Boolean := True)
   is
      Copy : Call := Item;
      Is_Final : Boolean;
      Status : SMB.Core_Status;
   begin
      Arrive (Copy, Packet, Is_Final, Status, Is_Signed);
      Check
        (Status = Expected
         and then SMB.Engine.Current_Phase (Copy.State) =
           SMB.Engine.Disconnected
         and then not SMB.Engine.Has_Pending_Request (Copy.State)
         and then not SMB.Engine.Has_Requests_In_Flight (Copy.State)
         and then Window_Of (Copy.Value) = Window_Of (Item.Value)
         and then Copy.Data = Item.Data,
         Label & " ends the connection: " & Status'Image);
   end Reject;

   procedure Reject
     (Item : Call;
      Packet : Bytes_Access;
      Expected : SMB.Core_Status;
      Label : String)
   is
      Copy : Bytes_Access := Packet;
   begin
      Reject (Item, Copy.all, Expected, Label);
      Free (Copy);
   end Reject;

   --  What the call does next
   procedure Expect
     (Item : in out Call;
      Wanted : Windows.Step;
      Wanted_Length : Natural;
      Label : String)
   is
      Next : Windows.Step;
      Length : Natural;
   begin
      Decide (Item.Value, Item.State, Next, Length);
      Check (Next = Wanted and then Length = Wanted_Length,
             Label & ": " & Next'Image & Length'Image);
   end Expect;

   procedure Send_All (Item : in out Call) is
      Next : Windows.Step;
      Length : Natural;
   begin
      loop
         Decide (Item.Value, Item.State, Next, Length);
         exit when Next /= Windows.Send;
         Send (Item, Length);
      end loop;
   end Send_All;

   --  Four parts, answered in every order
   procedure Test_Orders (Kind : Transfer_Kind) is
      Sent : Call (350);
   begin
      Open (Sent, Kind);
      Send_All (Sent);
      Check (Sent.Count = 4 and then Sent.Parts (4).Length = 50,
             "four parts in flight");
      for Code in 0 .. 4 * 3 * 2 - 1 loop
         declare
            Item : Call := Sent;
            Rest : Natural := Code;
         begin
            for Left in reverse 1 .. 4 loop
               Expect (Item, Windows.Wait, 0, "wait for the answers");
               Take (Item, 1 + Rest mod Left,
                     Item.Parts (1 + Rest mod Left).Length);
               Rest := Rest / Left;
            end loop;
            Expect (Item, Windows.Finish, 0, "all answers are there");
            Check
              (Got (Item) = 350 and then Reason (Item) = Windows.No_Reason
               and then
                 (for all Place in Item.Data'Range =>
                    Item.Data (Place) = Content (Place)),
               "a whole call, order" & Code'Image);
         end;
      end loop;
   end Test_Orders;

   --  Parts of 960 KiB
   procedure Test_Large (Kind : Transfer_Kind) is
      type Call_Access is access Call;
      procedure Free is new Ada.Unchecked_Deallocation (Call, Call_Access);
      Item : Call_Access := new Call (3 * Windows.Maximum_Part_Length + 5);
   begin
      Open (Item.all, Kind, Largest => Windows.Maximum_Part_Length);
      Send_All (Item.all);
      Check (Item.Count = 4 and then Item.Parts (4).Length = 5,
             "three large parts and a small one in flight");
      for Index in reverse 1 .. 4 loop
         Take (Item.all, Index, Item.Parts (Index).Length);
      end loop;
      Expect (Item.all, Windows.Finish, 0, "large parts");
      Check
        (Got (Item.all) = Item.Total
         and then
           (for all Place in Item.Data'Range =>
              Item.Data (Place) = Content (Place)),
         "a large call");
      Free (Item);
   end Test_Large;

   --  Whole calls against random servers: with a file of any size, a byte
   --  that they refuse, short and interim answers, few credits
   procedure Test_Random (Session : Protection; Turns : Positive) is
      package Numbers is new Ada.Numerics.Discrete_Random (Natural);
      Source : Numbers.Generator;
      function Up_To (Last : Natural) return Natural is
        (Numbers.Random (Source) mod (Last + 1));

      Space : constant := 700;

      procedure Run_Call (Item : in out Call; Largest : Positive) is
         Size : constant Natural := Up_To (Space);
         Locked : constant Positive := 1 + Up_To (3 * Space);
         Is_Short : constant Boolean := Up_To (2) = 0;
         Written : array (1 .. Item.Total) of Boolean := (others => False);
         Next : Windows.Step;
         Length, Index, Count : Natural;
      begin
         loop
            Decide (Item.Value, Item.State, Next, Length);
            case Next is
               when Windows.Send =>
                  Send (Item, Length);
               when Windows.Wait =>
                  Index := 1 + Up_To (Item.Count - 1);
                  declare
                     To : constant Part := Item.Parts (Index);
                     --  Not even the last answer that can grant credits may
                     --  leave the client without any.
                     Grant : constant SMB.Word :=
                       (if SMB.Engine.Current_Credits (Item.State) = 0
                          and then
                            (for all Other in 1 .. Item.Count =>
                               Other = Index
                               or else Item.Parts (Other).Async_Id /= 0)
                        then 1 else SMB.Word (Up_To (2)));
                  begin
                     if Up_To (3) = 0 then
                        if To.Async_Id = 0 then
                           Take_Interim (Item, Index, Grant);
                        end if;
                     elsif Locked in To.First + 1 .. To.First + To.Length then
                        Take (Item, Index, 0, Refusal, Grant);
                     else
                        Count :=
                          (if Is_Read (Item)
                           then Natural'Max
                             (0, Integer'Min (To.Length, Size - To.First))
                           else To.Length);
                        if Is_Short and then Count > 1 then
                           Count := 1 + Up_To (Count - 1);
                        end if;
                        for Place in To.First + 1 .. To.First + Count loop
                           Written (Place) := True;
                        end loop;
                        if Count = 0 and then Up_To (1) = 0 then
                           Take (Item, Index, 0, SMB.Status_End_Of_File,
                                 Grant);
                        else
                           Take (Item, Index, Count, SMB.Success, Grant);
                        end if;
                     end if;
                  end;
               when Windows.Finish =>
                  exit;
            end case;
         end loop;
         Check
           (Item.Count = 0
            and then not SMB.Engine.Has_Requests_In_Flight (Item.State)
            and then
              (for all Place in 1 .. Got (Item) =>
                 Written (Place) and then Item.Data (Place) = Content (Place)),
            "a random call");
         case Reason (Item) is
            when Windows.No_Reason =>
               Check (Got (Item) = Item.Total, "a random call is whole");
            when Windows.File_End =>
               Check (Is_Read (Item) and then Got (Item) = Size,
                      "a random call ends with the file");
            when Windows.Refused =>
               Check
                 (Locked in Got (Item) + 1 .. Got (Item) + Largest
                  and then Windows.Status_Of (Window_Of (Item.Value)) =
                    Refusal,
                  "a random call that the server refuses");
            when others =>
               Check (not Windows.Goes_On (Window_Of (Item.Value))
                      and then Is_Read (Item),
                      "a random call that does not go on");
         end case;
      end Run_Call;
   begin
      Numbers.Reset (Source, 2027);
      for Turn in 1 .. Turns loop
         declare
            Item : Call (Up_To (Space));
            Largest : constant Positive := 1 + Up_To (199);
            Kind : constant Transfer_Kind :=
              (if Up_To (1) = 0 then Read_Transfer else Write_Transfer);
         begin
            Open
              (Item, Kind, Largest,
               Go_On => Kind = Write_Transfer or else Up_To (3) > 0,
               Credits => SMB.Word (1 + Up_To (3)), Session => Session);
            Run_Call (Item, Largest);
         end;
      end loop;
   end Test_Random;

   --  Answers that end the connection
   procedure Test_Wrong_Answers (Kind : Transfer_Kind) is
      Item : Call (300);
      Another : Part;
      --  What tells a READ that the file ends refuses a WRITE.
      Error : constant SMB.DWord :=
        (if Kind = Read_Transfer then Refusal else SMB.Status_End_Of_File);
   begin
      Open (Item, Kind);
      Send_All (Item);
      Another := Item.Parts (1);
      Another.Message_Id := Item.Parts (3).Message_Id + 1;
      Reject (Item, Answer (Item, Another, 100), SMB.Invalid_Protocol,
              "an answer to a request that was never sent");
      Reject (Item, Answer (Item, Item.Parts (2), 101), SMB.Invalid_Value,
              "more bytes than the part has");
      declare
         Packet : SMB.Bytes := Answer (Item, Item.Parts (1), 100).all;
      begin
         SMB.Wire.Put_U32 (Packet, 16, 9);
         SMB.Wire.Sign (Packet, Key);
         SMB.Wire.Put_U64 (Packet, 24, Item.Parts (2).Message_Id);
         Reject (Item, Packet, SMB.Signature_Error,
                 "another request's MessageId", Is_Signed => False);
      end;
      declare
         Packet : SMB.Bytes (0 .. 62) := (others => 0);
      begin
         Reject (Item, Packet, SMB.Invalid_Protocol, "a piece of a header",
                 Is_Signed => False);
      end;
      if Kind = Write_Transfer then
         Reject (Item, Answer (Item, Item.Parts (1), 0), SMB.Invalid_Protocol,
                 "a WRITE that wrote nothing");
      end if;
      declare
         Packet : SMB.Bytes := Interim (Item, Item.Parts (1), 0, 1);
      begin
         Reject (Item, Packet, SMB.Correlation_Error,
                 "an interim answer without an AsyncId", Is_Signed => False);
      end;
      Another := Item.Parts (1);
      Take_Interim (Item, 1);
      Another.Async_Id := 7;
      Reject (Item, Answer (Item, Another, 100), SMB.Correlation_Error,
              "a final answer with another AsyncId");
      Another := Item.Parts (2);
      Take (Item, 2, 0, Error);
      Reject (Item, Answer (Item, Another, 100), SMB.Invalid_Protocol,
              "a second answer");
      Check
        (Reason (Item) = Windows.Refused
         and then Windows.Status_Of (Window_Of (Item.Value)) = Error
         and then Got (Item) = 100,
         "the server's refusal is kept");
   end Test_Wrong_Answers;

   --  A request in flight that is not this call's
   procedure Test_Foreign_Requests is
      Item : Call (300);
      Foreign : Part;
      Expected : SMB.Engine.Request_Expectation;
      Status : SMB.Core_Status;

      procedure Try (Command : SMB.Core_Wire.Command_Code; Label : String) is
         Copy : Call := Item;
      begin
         SMB.Engine.Begin_Request
           (Copy.State, Command, True, True,
            Foreign.Message_Id, Expected, Status, Request_Amount => 100);
         SMB.Engine.Park_Request (Copy.State, Status);
         Assert (Status = SMB.Ok, "a foreign request");
         declare
            Packet : Bytes_Access := Answer (Copy, Foreign, 100);
         begin
            SMB.Wire.Put_U16 (Packet.all, 12, SMB.Word (Command));
            Reject (Copy, Packet.all, SMB.Invalid_State_Status, Label);
            Free (Packet);
         end;
      end Try;
   begin
      Open (Item, Read_Transfer);
      Send_All (Item);
      Try (8, "an answer to another call's READ");
      Try (9, "an answer to another call's WRITE");
   end Test_Foreign_Requests;

   --  What Start refuses, and calls without data
   procedure Test_Start is
      State : SMB.Engine.Engine_State;
      Value : Transfer;
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      Status : SMB.Core_Status;
      To_Read, To_Write, Folder : SMB.Engine.Handle_Token;

      procedure Try
        (Kind : Transfer_Kind;
         Token : SMB.Engine.Handle_Token;
         Offset : SMB.QWord;
         Total : Natural;
         Wanted : SMB.Core_Status;
         Label : String) is
      begin
         Start (Value, State, Kind, Token, Offset, Total, True, Status);
         Check
           (Status = Wanted
            and then
              (if Wanted /= SMB.Ok
               then Windows.Total_Of (Window_Of (Value)) = 0),
            Label & ": " & Status'Image);
      end Try;
   begin
      Setup_Share (State, Message_Id, Expected, Status, Credits => 3);
      Open_Handle (State, To_Read, SMB.Engine.Read_Only);
      Open_Handle (State, To_Write, SMB.Engine.Write_Only);
      Open_Handle (State, Folder, SMB.Engine.Read_Only, Directory => True);
      Try (Read_Transfer, To_Write, 0, 1, SMB.Invalid_Handle_Status,
           "a READ on a file that is open for writing");
      Try (Write_Transfer, To_Read, 0, 0, SMB.Invalid_Handle_Status,
           "a WRITE on a file that is open for reading");
      Try (Read_Transfer, (others => 0), 0, 0, SMB.Invalid_Handle_Status,
           "no handle");
      Try (Read_Transfer, Folder, 0, 1, SMB.Invalid_Value, "a directory");
      Try (Read_Transfer, To_Read, SMB.QWord'Last - 5, 6, SMB.Invalid_Offset,
           "a range past the largest offset");
      Try (Write_Transfer, To_Write, SMB.QWord'Last - 5, 5, SMB.Ok,
           "a range up to the largest offset");
      Try (Read_Transfer, To_Read, SMB.QWord'Last, 0, SMB.Ok,
           "no bytes at the largest offset");
      declare
         Next : Windows.Step;
         Length : Natural;
      begin
         Decide (Value, State, Next, Length);
         Check (Next = Windows.Finish and then Length = 0
                and then Windows.Reason_Of (Window_Of (Value)) =
                  Windows.No_Reason,
                "a call without data sends nothing");
      end;
      Try (Write_Transfer, To_Write, 0, 5, SMB.Ok,
           "a call before the ones that fail");
      SMB.Engine.Begin_Request
        (State, 8, True, True, Message_Id, Expected, Status,
         Request_Amount => 1);
      Try (Read_Transfer, To_Read, 0, 1, SMB.Invalid_State_Status,
           "a request that is pending");
      SMB.Engine.Park_Request (State, Status);
      Try (Read_Transfer, To_Read, 0, 1, SMB.Invalid_State_Status,
           "a request in flight");
      SMB.Engine.Invalidate (State, Status);
      Try (Read_Transfer, To_Read, 0, 1, SMB.Invalid_Handle_Status,
           "no connection");
      declare
         Data : constant SMB.Bytes := (5 .. 7 => 0);
      begin
         Check
           (Has_Length (Data, 3)
            and then not Has_Length (Data, 2)
            and then not Has_Length (Data, 4),
            "the length of a call's data");
      end;
   end Test_Start;

   --  With too few credits the engine begins no request, and nothing has
   --  changed. The next part goes when an answer brings some.
   procedure Test_Credits (Kind : Transfer_Kind) is
      Item : Call (250);
      Status : SMB.Core_Status;
   begin
      Open (Item, Kind, Credits => 1);
      Expect (Item, Windows.Send, 100, "the only credit");
      Send (Item, 100);
      Expect (Item, Windows.Wait, 0, "no credit for the second part");
      declare
         Before : constant Call := Item;
         Packet : SMB.Bytes
           (1 .. (if Kind = Read_Transfer then Read_Size
                  else Write_Size (100)));
      begin
         if Kind = Read_Transfer then
            Prepare_Read (Item.Value, Item.State, 100, Packet, Status);
         else
            Prepare_Write
              (Item.Value, Item.State, Item.Data, 100, Packet, Status);
         end if;
         Check
           (Status = SMB.Resource_Limit
            and then Item.State = Before.State
            and then Window_Of (Item.Value) = Window_Of (Before.Value),
            "a part that no credit pays for: " & Status'Image);
      end;
      Take_Interim (Item, 1, Grant => 1);
      Expect (Item, Windows.Send, 100, "a credit from an interim answer");
      Send (Item, 100);
      Take (Item, 1, 100);
      Take (Item, 1, 100, Grant => 2);
      Expect (Item, Windows.Send, 50, "the last part");
      Send (Item, 50);
      Take (Item, 1, 50);
      Expect (Item, Windows.Finish, 0, "a call with few credits");
   end Test_Credits;

   procedure Run is
   begin
      for Kind in Transfer_Kind loop
         Test_Orders (Kind);
         Test_Large (Kind);
         Test_Wrong_Answers (Kind);
         Test_Credits (Kind);
      end loop;
      Test_Foreign_Requests;
      Test_Start;
      Test_Random (SMB_2_1, 500);
      Test_Random ((Signing => SMB.Core_Negotiate.AES_CMAC, others => <>),
                   100);
      Test_Random ((Signing => SMB.Core_Negotiate.AES_GMAC, others => <>),
                   100);
      Test_Random
        ((SMB.Core_Negotiate.AES_CMAC, SMB.Core_Negotiate.AES_128_GCM), 100);
      Test_Random
        ((SMB.Core_Negotiate.AES_CMAC, SMB.Core_Negotiate.AES_256_CCM), 100);
      Ada.Text_IO.Put_Line
        ("Calls part by part:" & Natural'Image (Checks) & " checks passed");
   end Run;
end Core_Transfer_Tests;
