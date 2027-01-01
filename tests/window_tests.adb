with Ada.Numerics.Discrete_Random;
with Ada.Text_IO;
with SMB.Core_Window;

package body Window_Tests is
   use SMB.Core_Window;
   use type SMB.DWord;
   use type SMB.QWord;

   Refusal : constant SMB.DWord := 16#C000_0022#;

   Checks : Natural := 0;

   procedure Check (Condition : Boolean; Message : String) is
   begin
      Checks := Checks + 1;
      if not Condition then
         raise Program_Error with Message;
      end if;
   end Check;

   Space : constant := 60;
   subtype Place is Natural range 0 .. Space;
   type Length_Table is array (Place) of Natural;
   type Flag_Table is array (Place) of Boolean;

   --  A file of Size bytes. A request gets no more than Most says for the
   --  place where it starts, and is refused if Refuses says so.
   type Server is record
      Size : Place := Space;
      Most : Length_Table := (others => Space);
      Refuses : Flag_Table := (others => False);
   end record;

   procedure Ask
     (Host : Server;
      First, Length : Natural;
      Count : out Natural;
      Is_Refused : out Boolean) is
   begin
      Is_Refused := Host.Refuses (First);
      Count :=
        (if Is_Refused or else First >= Host.Size then 0
         else Natural'Min
           (Natural'Min (Length, Host.Size - First), Host.Most (First)));
   end Ask;

   --  Where a client gets that sends one request at a time, and why
   procedure One_At_A_Time
     (Host : Server;
      Total : Place;
      Largest : Positive;
      Go_On : Boolean;
      Got : out Natural;
      Reason : out Stop_Reason)
   is
      Length, Count : Natural;
      Is_Refused : Boolean;
   begin
      Got := 0;
      while Got < Total loop
         Length := Natural'Min (Largest, Total - Got);
         Ask (Host, Got, Length, Count, Is_Refused);
         Got := Got + Count;
         if Is_Refused then
            Reason := Refused;
            return;
         elsif Count = 0 then
            Reason := File_End;
            return;
         elsif Count < Length and then not Go_On then
            Reason := Cut_Short;
            return;
         end if;
      end loop;
      Reason := No_Reason;
   end One_At_A_Time;

   type Part is record
      Message_Id : SMB.QWord;
      First, Length : Natural;
   end record;
   type Part_Array is array (Positive range <>) of Part;
   --  The first Count of Items, from the lowest place on
   type Part_List is record
      Count : Natural := 0;
      Items : Part_Array (1 .. Maximum_Parts);
   end record;

   --  Runs a call as SMB.Client does, and checks every step. Pick says
   --  which of the parts in flight is answered next, Affordable what the
   --  credits on hand pay for, and Change may change the server at any time.
   generic
      with function Pick (Parts : Part_List) return Positive;
      with function Affordable return Natural;
      with procedure Change (Host : in out Server);
   procedure Call
     (Host : in out Server;
      Total : Place;
      Largest : Part_Length;
      Go_On : Boolean;
      Got : out Natural;
      Reason : out Stop_Reason);

   procedure Call
     (Host : in out Server;
      Total : Place;
      Largest : Part_Length;
      Go_On : Boolean;
      Got : out Natural;
      Reason : out Stop_Reason)
   is
      Item : Window := Start (Total, Largest, Go_On);
      Parts : Part_List;
      Next_Id : SMB.QWord := 1;
      --  The caller's array: where in the file each byte is from
      Data : array (Place) of Integer := (others => -1);
      Sent : Natural := 0;
      Stopped, Single : Boolean := False;
      Room : constant Positive :=
        Natural'Min (Maximum_Parts, Maximum_Bytes / Largest);
      Next : Step;
      Length, Wanted, Paid : Natural;
      Before : Window;
   begin
      loop
         Change (Host);
         Paid := Affordable;
         Before := Item;
         Decide (Item, Paid, Next, Length);
         pragma Assert
           (Same_Call (Before, Item) and then Same_Parts (Before, Item),
            "a decision changes no part");
         if Stopped and then Parts.Count = 0 and then Next /= Finish then
            --  It goes on from the lowest place that fell short.
            Check (Go_On, "a call that does not go on");
            Sent := End_Of (Item);
            Stopped := False;
            Single := True;
         end if;
         Wanted := Natural'Min (Largest, Total - Sent);
         case Next is
            when Send =>
               Check (not Stopped and then End_Of (Item) = Sent,
                      "a part from the next byte on");
               Check (Length = Wanted and then Length > 0,
                      "a part as long as it can be");
               Check
                 (Parts.Count = 0
                  or else (not Single
                           and then Length <= Paid
                           and then Parts.Count < Room),
                  "no more parts than there may be");
               Before := Item;
               Add_Part (Item, Next_Id, Length);
               pragma Assert
                 (Was_Alone (Item, Next_Id) = (Parts.Count = 0)
                  and then Same_Other_Parts (Before, Item, Next_Id)
                  and then not Same_Other_Parts (Before, Item, Next_Id + 1)
                  and then not Same_Parts (Before, Item),
                  "a part more");
               Data (Sent .. Sent + Length - 1) := (others => -1);
               Check
                 (Is_In_Flight (Item, Next_Id)
                  and then First_Of (Item, Next_Id) = Sent
                  and then Length_Of (Item, Next_Id) = Length,
                  "the part is in flight");
               Parts.Count := Parts.Count + 1;
               Parts.Items (Parts.Count) := (Next_Id, Sent, Length);
               Sent := Sent + Length;
               Next_Id := Next_Id + SMB.QWord (Length);
            when Wait =>
               Check
                 (Length = 0
                  and then Parts.Count > 0
                  and then
                    (Stopped
                     or else Single
                     or else Wanted = 0
                     or else Wanted > Paid
                     or else Parts.Count = Room),
                  "wait only if nothing can be sent");
               declare
                  Index : constant Positive := Pick (Parts);
                  Answered : constant Part := Parts.Items (Index);
                  Count : Natural;
                  Is_Refused : Boolean;
               begin
                  Parts.Items (Index .. Parts.Count - 1) :=
                    Parts.Items (Index + 1 .. Parts.Count);
                  Parts.Count := Parts.Count - 1;
                  Ask (Host, Answered.First, Answered.Length, Count,
                       Is_Refused);
                  for Byte in Answered.First .. Answered.First + Count - 1
                  loop
                     Data (Byte) := Byte;
                  end loop;
                  Before := Item;
                  Take_Answer
                    (Item, Answered.Message_Id, Count, Is_Refused,
                     (if Is_Refused then Refusal else SMB.Success));
                  pragma Assert
                    (Same_Other_Parts (Before, Item, Answered.Message_Id)
                     and then not Same_Parts (Before, Item),
                     "a part less");
                  Check (not Is_In_Flight (Item, Answered.Message_Id),
                         "a part that has its answer");
                  if Count < Answered.Length then
                     Stopped := True;
                  else
                     Single := False;
                  end if;
               end;
            when Finish =>
               Check (Length = 0 and then Parts.Count = 0
                      and then not Has_Parts_In_Flight (Item),
                      "finish only without parts in flight");
               exit;
         end case;
         Check
           (Has_Parts_In_Flight (Item) = (Parts.Count > 0)
            and then
              (for all Waiting of Parts.Items (1 .. Parts.Count) =>
                 Is_In_Flight (Item, Waiting.Message_Id)
                 and then First_Of (Item, Waiting.Message_Id) =
                   Waiting.First
                 and then Length_Of (Item, Waiting.Message_Id) =
                   Waiting.Length),
            "the parts in flight");
         pragma Assert
           ((for all Byte in Place =>
               Is_Done (Item, Byte) =
                 (Byte < End_Of (Item) and then Data (Byte) = Byte)),
            "the bytes that the call has");
      end loop;
      Got := End_Of (Item);
      Reason := Reason_Of (Item);
      Check
        (Got <= Total
         and then (for all Byte in 0 .. Got - 1 => Data (Byte) = Byte),
         "every byte up to the end is there");
      Check
        (Total_Of (Item) = Total
         and then Largest_Of (Item) = Largest
         and then Goes_On (Item) = Go_On
         and then
           Status_Of (Item) =
             (if Reason = Refused then Refusal else SMB.Success),
         "the call and its status");
      Check
        ((if Reason = No_Reason then Got = Total
          else Got < Total
            and then (if Go_On then Reason in File_End | Refused)),
         "the reason to finish: " & Reason'Image);
   end Call;

   --  A call that does not go on cannot tell whether the file ends where a
   --  part got nothing that was sent with others. Only an empty result means
   --  that it does.
   function Is_As_Expected
     (Got : Natural;
      Reason : Stop_Reason;
      Expected : Natural;
      Expected_Reason : Stop_Reason;
      Go_On : Boolean) return Boolean
   is
     (Got = Expected
      and then
        (Reason = Expected_Reason
         or else (not Go_On
                  and then Got > 0
                  and then Reason = Empty
                  and then Expected_Reason = File_End)));

   function Enough return Natural is (Maximum_Part_Length);
   procedure Keep (Host : in out Server) is null;

   --  Four parts, whose answers come in every order. Each brings all, one or
   --  two of its three bytes, none, or an error.
   procedure Test_Orders is
      type Order is array (Positive range 1 .. 4) of Positive;
      type Outcome is range 0 .. 4;
      Priority : Order := (1, 2, 3, 4);

      function Pick (Parts : Part_List) return Positive is
         Best : Positive := 1;
         function Rank (Item : Part) return Positive is
           (Priority (Item.First / 3 mod 4 + 1));
      begin
         for Index in 2 .. Parts.Count loop
            if Rank (Parts.Items (Index)) < Rank (Parts.Items (Best)) then
               Best := Index;
            end if;
         end loop;
         return Best;
      end Pick;

      procedure Try is new Call (Pick, Enough, Keep);

      procedure Try_Outcomes is
         Host : Server;
         Got, Expected : Natural;
         Reason, Expected_Reason : Stop_Reason;
      begin
         for Code in 0 .. 5 ** 4 - 1 loop
            Host := (others => <>);
            for Index in 0 .. 3 loop
               case Outcome (Code / 5 ** Index mod 5) is
                  when 0 => null;
                  when 1 | 2 =>
                     Host.Most (3 * Index) := Code / 5 ** Index mod 5;
                  when 3 => Host.Most (3 * Index) := 0;
                  when 4 => Host.Refuses (3 * Index) := True;
               end case;
            end loop;
            for Go_On in Boolean loop
               One_At_A_Time
                 (Host, 12, 3, Go_On, Expected, Expected_Reason);
               Try (Host, 12, 3, Go_On, Got, Reason);
               Check
                 (Is_As_Expected
                    (Got, Reason, Expected, Expected_Reason, Go_On),
                  "not what one request at a time gives: outcomes"
                  & Code'Image);
            end loop;
         end loop;
      end Try_Outcomes;
   begin
      for A in 1 .. 4 loop
         for B in 1 .. 4 loop
            for C in 1 .. 4 loop
               if A /= B and then A /= C and then B /= C then
                  Priority := (A, B, C, 10 - A - B - C);
                  Try_Outcomes;
               end if;
            end loop;
         end loop;
      end loop;
   end Test_Orders;

   --  Calls of any length, with servers that fall short anywhere, answers
   --  in any order and few credits. A server that does not change gives what
   --  it gives to one request at a time. With one whose file grows, a call
   --  ends early only where the file ended after everything before had come.
   procedure Test_Random is
      package Numbers is new Ada.Numerics.Discrete_Random (Natural);
      Source : Numbers.Generator;
      function Up_To (Last : Natural) return Natural is
        (Numbers.Random (Source) mod (Last + 1));

      Few : Boolean := False;
      Grows : Boolean := False;
      Ends : Flag_Table := (others => False);

      function Pick (Parts : Part_List) return Positive is
        (1 + Up_To (Parts.Count - 1));
      function Affordable return Natural is
        (if Few then Up_To (8) else Maximum_Part_Length);
      procedure Change (Host : in out Server) is
      begin
         if Grows and then Host.Size < Space and then Up_To (7) = 0 then
            Host.Size := Host.Size + 1 + Up_To (Space - Host.Size - 1);
            Ends (Host.Size) := True;
         end if;
      end Change;

      procedure Try is new Call (Pick, Affordable, Change);

      Host : Server;
      Total : Place;
      Largest : Part_Length;
      Go_On : Boolean;
      Got, Expected : Natural;
      Reason, Expected_Reason : Stop_Reason;
      Early : Natural := 0;
   begin
      Numbers.Reset (Source, 2027);
      for Turn in 1 .. 3_000 loop
         Total := Up_To (Space);
         Largest := 1 + Up_To (9);
         Go_On := Up_To (3) > 0;
         Few := Up_To (1) = 0;
         Host := (others => <>);
         Host.Size := Up_To (Space);
         for Byte in Place loop
            if Up_To (5) = 0 then
               Host.Most (Byte) := 1 + Up_To (4);
            end if;
         end loop;
         if Up_To (2) = 0 then
            Host.Refuses (Up_To (Space)) := True;
         end if;
         Grows := False;
         One_At_A_Time (Host, Total, Largest, Go_On, Expected,
                        Expected_Reason);
         Try (Host, Total, Largest, Go_On, Got, Reason);
         Check
           (Is_As_Expected (Got, Reason, Expected, Expected_Reason, Go_On),
            "not what one request at a time gives, turn" & Turn'Image);
         Grows := True;
         Ends := (others => False);
         Ends (Host.Size) := True;
         Try (Host, Total, Largest, Go_On, Got, Reason);
         Check
           ((if Reason = File_End then Ends (Got))
            and then (if Reason = Refused then Host.Refuses (Got)),
            "a file that grows, turn" & Turn'Image);
         if Reason = File_End then
            Early := Early + 1;
         end if;
      end loop;
      Check (Early > 100, "calls that end where the file ends");
   end Test_Random;

   --  How much is in flight, and what few credits allow
   procedure Test_Limits is
      procedure Fill
        (Largest : Part_Length; Expected : Positive; Last_Paid : Boolean)
      is
         Item : Window := Start (Natural'Last, Largest, True);
         Next : Step;
         Length : Natural;
         Count : Natural := 0;
      begin
         loop
            Decide (Item, Maximum_Part_Length, Next, Length);
            exit when Next /= Send;
            Check (Length = Largest and then Can_Send (Item, Length),
                   "a whole part");
            Add_Part (Item, SMB.QWord (Count), Length);
            Count := Count + 1;
         end loop;
         Check
           (Next = Wait and then Length = 0
            and then Count = Expected
            and then Count * Largest <= Maximum_Bytes
            and then not Can_Send (Item, 1),
            "parts of" & Largest'Image & " bytes in flight:" & Count'Image);
         --  The place of a part that has its answer is free again.
         Take_Answer (Item, 2, Largest, False, SMB.Success);
         if Last_Paid then
            Decide (Item, Largest - 1, Next, Length);
            Check (Next = Wait, "credits for less than the next part");
         end if;
         Decide (Item, Largest, Next, Length);
         Check (Next = Send and then Length = Largest
                and then End_Of (Item) = Count * Largest,
                "credits for just the next part");
      end Fill;

      procedure Alone (Total, Affordable, Expected : Natural) is
         Item : Window := Start (Total, Maximum_Part_Length, True);
         Next : Step;
         Length : Natural;
      begin
         Decide (Item, Affordable, Next, Length);
         Check
           (Next = (if Total = 0 then Finish else Send)
            and then Length = Expected,
            "the first part:" & Total'Image & Affordable'Image);
      end Alone;
   begin
      Fill (Maximum_Part_Length, 8, True);
      Fill (Maximum_Part_Length - 1, 8, True);
      Fill (Maximum_Bytes / 9 + 1, 8, True);
      Fill (Maximum_Bytes / 9, 9, True);
      Fill (65_536, 32, True);
      Fill (Maximum_Bytes / 32 + 1, 31, True);
      Fill (Maximum_Bytes / 32, 32, True);
      Fill (1, 32, True);

      Alone (0, Maximum_Part_Length, 0);
      Alone (1, 0, 1);
      Alone (1, Maximum_Part_Length, 1);
      Alone (65_536, 0, 65_536);
      Alone (65_537, 0, 65_536);
      Alone (65_537, 65_536, 65_536);
      Alone (65_537, 2 * 65_536, 65_537);
      Alone (Natural'Last, 3 * 65_536, 3 * 65_536);
      Alone (Natural'Last, Maximum_Part_Length, Maximum_Part_Length);
   end Test_Limits;

   --  An error behind a short answer does not count, whichever comes first,
   --  and the status is that of the answer that decides.
   procedure Test_Status is
      Item : Window;
      Next : Step;
      Length : Natural;

      procedure Send_Three (Go_On : Boolean) is
      begin
         Item := Start (30, 10, Go_On);
         for Id in SMB.QWord range 1 .. 3 loop
            Decide (Item, 10, Next, Length);
            Add_Part (Item, Id, Length);
         end loop;
      end Send_Three;
   begin
      Check
        (Status_Of (Item) = SMB.Success and then Reason_Of (Item) = No_Reason
         and then Total_Of (Item) = 0 and then not Has_Parts_In_Flight (Item),
         "a window without a call");
      Send_Three (Go_On => True);
      Take_Answer (Item, 3, 0, True, Refusal);
      Check
        (End_Of (Item) = 20 and then Reason_Of (Item) = Refused
         and then Status_Of (Item) = Refusal,
         "an error at the third part");
      Take_Answer (Item, 2, 0, False, SMB.Status_End_Of_File);
      Check
        (End_Of (Item) = 10 and then Reason_Of (Item) = Empty
         and then Status_Of (Item) = SMB.Status_End_Of_File,
         "no bytes for the second part");
      Decide (Item, 10, Next, Length);
      Check (Next = Wait and then Reason_Of (Item) = Empty,
             "wait for the first part");
      Take_Answer (Item, 1, 9, False, SMB.Success);
      Check
        (End_Of (Item) = 9 and then Reason_Of (Item) = Cut_Short
         and then Status_Of (Item) = SMB.Success,
         "nine bytes for the first part");
      Decide (Item, 10, Next, Length);
      Check
        (Next = Send and then Length = 10 and then End_Of (Item) = 9
         and then Reason_Of (Item) = No_Reason
         and then Status_Of (Item) = SMB.Success,
         "the call goes on from there");
      Add_Part (Item, 4, Length);
      Decide (Item, 10, Next, Length);
      Check (Next = Wait, "one part at a time");
      Take_Answer (Item, 4, 0, False, SMB.Status_End_Of_File);
      Check
        (End_Of (Item) = 9 and then Reason_Of (Item) = File_End
         and then Status_Of (Item) = SMB.Status_End_Of_File,
         "the file ends there");
      Decide (Item, 10, Next, Length);
      Check
        (Next = Finish and then Length = 0 and then End_Of (Item) = 9
         and then Status_Of (Item) = SMB.Status_End_Of_File,
         "the call ends there");

      --  After a whole part several are in flight again.
      Send_Three (Go_On => True);
      Take_Answer (Item, 1, 10, False, SMB.Success);
      Take_Answer (Item, 2, 1, False, SMB.Success);
      Take_Answer (Item, 3, 10, False, SMB.Success);
      Decide (Item, 10, Next, Length);
      Check (Next = Send and then End_Of (Item) = 11 and then Length = 10,
             "on from the second part");
      Add_Part (Item, 4, Length);
      Take_Answer (Item, 4, 10, False, SMB.Success);
      Decide (Item, 10, Next, Length);
      Check (Next = Send and then End_Of (Item) = 21 and then Length = 9,
             "the last part");

      --  The function Read does not go on.
      Send_Three (Go_On => False);
      Take_Answer (Item, 2, 0, False, SMB.Status_End_Of_File);
      Take_Answer (Item, 1, 10, False, SMB.Success);
      Take_Answer (Item, 3, 0, True, Refusal);
      Decide (Item, 10, Next, Length);
      Check
        (Next = Finish and then End_Of (Item) = 10
         and then Reason_Of (Item) = Empty,
         "a call that does not go on");
   end Test_Status;

   procedure Run is
   begin
      Test_Orders;
      Test_Random;
      Test_Limits;
      Test_Status;
      Ada.Text_IO.Put_Line
        ("Parts of a call:" & Natural'Image (Checks) & " checks passed");
   end Run;
end Window_Tests;
