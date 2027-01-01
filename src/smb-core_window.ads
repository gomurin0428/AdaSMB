--  The parts of one call of Read or Write: which of them are in flight, how
--  far the call has come, and what it does next.
--
--  A call's data is cut into parts, and each part is one request. They go
--  out from the lowest offset to the highest, several at a time, and their
--  answers come in any order. An answer can fall short: it brings fewer
--  bytes than its part has, or none, or an error. Then no more parts go out,
--  and once all answers are there the lowest such place decides: the server
--  has refused that part, or the file ends there, or the call goes on from
--  there, one part at a time until one is answered in full. What the parts
--  behind that place got does not count.
--
--  This unit knows nothing of files and packets. It counts bytes from the
--  start of the call's data.
package SMB.Core_Window
  with SPARK_Mode
is
   pragma Unevaluated_Use_Of_Old (Allow);
   use type SMB.DWord;
   use type SMB.QWord;

   Maximum_Parts : constant := 32;
   Maximum_Part_Length : constant := 983_040;
   --  The most bytes in flight
   Maximum_Bytes : constant := 8 * Maximum_Part_Length;
   --  What one credit pays for
   Credit_Length : constant := 65_536;

   subtype Part_Length is Positive range 1 .. Maximum_Part_Length;

   type Window is private;

   type Step is (Send, Wait, Finish);

   --  Why End_Of is where it is:
   --  * No_Reason: no answer has fallen short,
   --  * Cut_Short: the part there got fewer bytes than it asked for,
   --  * Empty: it got none, but was sent when others were in flight,
   --  * File_End: it got none, and everything before it had come when it was
   --    sent,
   --  * Refused: the server refused it.
   type Stop_Reason is (No_Reason, Cut_Short, Empty, File_End, Refused);

   function Total_Of (Item : Window) return Natural;
   function Largest_Of (Item : Window) return Part_Length;
   --  Whether the call goes on after an answer that is Cut_Short or Empty
   function Goes_On (Item : Window) return Boolean;

   --  The lowest place where an answer fell short, or else the first byte
   --  that no part has been sent for
   function End_Of (Item : Window) return Natural
   with Post => End_Of'Result <= Total_Of (Item);
   function Reason_Of (Item : Window) return Stop_Reason;
   --  The status of the answer that fell short there, or Success
   function Status_Of (Item : Window) return SMB.DWord;

   function Has_Parts_In_Flight (Item : Window) return Boolean;
   function Is_In_Flight
     (Item : Window; Message_Id : SMB.QWord) return Boolean
   with Post => (if Is_In_Flight'Result then Has_Parts_In_Flight (Item));
   function First_Of (Item : Window; Message_Id : SMB.QWord) return Natural
   with Pre => Is_In_Flight (Item, Message_Id);
   function Length_Of
     (Item : Window; Message_Id : SMB.QWord) return Part_Length
   with
     Pre => Is_In_Flight (Item, Message_Id),
     Post =>
       Length_Of'Result <= Largest_Of (Item)
       and then First_Of (Item, Message_Id) <=
         Total_Of (Item) - Length_Of'Result;

   --  Whether the call has the byte at Index: an answer has brought it
   --  (READ) or confirmed it (WRITE), and none before it fell short.
   function Is_Done (Item : Window; Index : Natural) return Boolean
   with
     Ghost,
     Post => (if Is_Done'Result then Index < End_Of (Item));

   --  Whether nothing else was in flight when the part was sent. Then the
   --  call had everything before it.
   function Was_Alone (Item : Window; Message_Id : SMB.QWord) return Boolean
   with
     Ghost,
     Pre => Is_In_Flight (Item, Message_Id),
     Post =>
       (if Was_Alone'Result then
          (for all Index in 0 .. First_Of (Item, Message_Id) - 1 =>
             Is_Done (Item, Index)));

   function Same_Parts (Left, Right : Window) return Boolean
   with Ghost;
   --  The same parts are in flight, but for the one with Message_Id.
   function Same_Other_Parts
     (Left, Right : Window; Message_Id : SMB.QWord) return Boolean
   with Ghost;

   function Same_Call (Left, Right : Window) return Boolean is
     (Total_Of (Left) = Total_Of (Right)
      and then Largest_Of (Left) = Largest_Of (Right)
      and then Goes_On (Left) = Goes_On (Right))
   with Ghost;

   --  A part of Length bytes can go out: the call has not stopped, and there
   --  is room for it.
   function Can_Send (Item : Window; Length : Part_Length) return Boolean;

   --  The next functions say what the operations below do, for their
   --  contracts and those of SMB.Core_Transfer.

   function Is_Decided
     (Before, After : Window;
      Affordable : Natural;
      Next : Step;
      Length : Natural) return Boolean
   is
     (Same_Call (Before, After)
      and then Same_Parts (Before, After)
      and then Has_Parts_In_Flight (After) = Has_Parts_In_Flight (Before)
      and then End_Of (After) = End_Of (Before)
      --  It goes on from where an answer fell short only if the file may
      --  have more there, and once all other answers have come.
      and then
        (if Reason_Of (After) /= Reason_Of (Before) then
           Next = Send
           and then Goes_On (Before)
           and then not Has_Parts_In_Flight (Before)
           and then Reason_Of (Before) in Cut_Short | Empty
           and then Reason_Of (After) = No_Reason)
      and then
        (for all Index in Natural =>
           Is_Done (After, Index) = Is_Done (Before, Index))
      and then
        (case Next is
            when Send =>
              Length in Part_Length
              and then Can_Send (After, Length)
              and then Length <=
                (if Has_Parts_In_Flight (After) then Affordable
                 else Natural'Max (Affordable, Credit_Length)),
            when Wait =>
              Length = 0 and then Has_Parts_In_Flight (After),
            when Finish =>
              Length = 0
              and then not Has_Parts_In_Flight (After)
              and then Reason_Of (After) = Reason_Of (Before)
              and then Status_Of (After) = Status_Of (Before)
              and then
                (if Reason_Of (After) = No_Reason
                 then End_Of (After) = Total_Of (After)
                 elsif Goes_On (After)
                 then Reason_Of (After) in File_End | Refused)
              and then
                (for all Index in 0 .. End_Of (After) - 1 =>
                   Is_Done (After, Index))))
   with Ghost;

   function Is_Part_Added
     (Before, After : Window;
      Message_Id : SMB.QWord;
      Length : Part_Length) return Boolean
   is
     (Same_Call (Before, After)
      and then Is_In_Flight (After, Message_Id)
      and then First_Of (After, Message_Id) = End_Of (Before)
      and then Length_Of (After, Message_Id) = Length
      and then Was_Alone (After, Message_Id) =
        not Has_Parts_In_Flight (Before)
      and then Same_Other_Parts (Before, After, Message_Id)
      and then Reason_Of (After) = No_Reason
      and then Status_Of (After) = SMB.Success
      and then End_Of (After) = End_Of (Before) + Length
      and then
        (for all Index in Natural =>
           Is_Done (After, Index) = Is_Done (Before, Index)))
   with
     Ghost,
     Pre => End_Of (Before) <= Natural'Last - Length;

   --  The answer to the part with Message_Id has brought or confirmed its
   --  first Count bytes.
   function Is_Answer_Taken
     (Before, After : Window;
      Message_Id : SMB.QWord;
      Count : Natural;
      Is_Refused : Boolean;
      Status : SMB.DWord) return Boolean
   is
     (Same_Call (Before, After)
      and then not Is_In_Flight (After, Message_Id)
      and then Same_Other_Parts (Before, After, Message_Id)
      and then
        (if Count < Length_Of (Before, Message_Id)
           and then First_Of (Before, Message_Id) + Count < End_Of (Before)
         then
           End_Of (After) = First_Of (Before, Message_Id) + Count
           and then Reason_Of (After) =
             (if Is_Refused then Refused
              elsif Count > 0 then Cut_Short
              elsif Was_Alone (Before, Message_Id) then File_End
              else Empty)
           and then Status_Of (After) = Status
         else
           End_Of (After) = End_Of (Before)
           and then Reason_Of (After) = Reason_Of (Before)
           and then Status_Of (After) = Status_Of (Before))
      and then
        (for all Index in Natural =>
           Is_Done (After, Index) =
             (Index < End_Of (After)
              and then
                (Is_Done (Before, Index)
                 or else
                   (Index >= First_Of (Before, Message_Id)
                    and then Index - First_Of (Before, Message_Id) <
                      Count)))))
   with
     Ghost,
     Pre =>
       Is_In_Flight (Before, Message_Id)
       and then Count <= Length_Of (Before, Message_Id);

   --  No build runs these contracts, because they speak of every byte.
   pragma Assertion_Policy (Post => Ignore);

   --  A call for Total bytes, with a server that takes Largest at a time
   function Start
     (Total : Natural; Largest : Part_Length; Go_On : Boolean) return Window
   with
     Post =>
       Total_Of (Start'Result) = Total
       and then Largest_Of (Start'Result) = Largest
       and then Goes_On (Start'Result) = Go_On
       and then End_Of (Start'Result) = 0
       and then not Has_Parts_In_Flight (Start'Result)
       and then Reason_Of (Start'Result) = No_Reason
       and then Status_Of (Start'Result) = SMB.Success;

   --  What the call does next. Affordable is how many bytes the credits on
   --  hand pay for. Length is that of the part to send, which begins at
   --  End_Of. With nothing in flight the client has a credit whatever
   --  Affordable says, so the part may be as long as one pays for.
   procedure Decide
     (Item : in out Window;
      Affordable : Natural;
      Next : out Step;
      Length : out Natural)
   with Post => Is_Decided (Item'Old, Item, Affordable, Next, Length);

   --  The part of Length bytes at End_Of goes out as the request with
   --  Message_Id.
   procedure Add_Part
     (Item : in out Window;
      Message_Id : SMB.QWord;
      Length : Part_Length)
   with
     Pre =>
       Can_Send (Item, Length) and then not Is_In_Flight (Item, Message_Id),
     Post => Is_Part_Added (Item'Old, Item, Message_Id, Length);

   --  The final answer to the part with Message_Id has come: Count bytes, or
   --  an error. Status is what its header says.
   procedure Take_Answer
     (Item : in out Window;
      Message_Id : SMB.QWord;
      Count : Natural;
      Is_Refused : Boolean;
      Status : SMB.DWord)
   with
     Pre =>
       Is_In_Flight (Item, Message_Id)
       and then Count <= Length_Of (Item, Message_Id)
       and then (if Is_Refused then Count = 0),
     Post =>
       Is_Answer_Taken
         (Item'Old, Item, Message_Id, Count, Is_Refused, Status);

private

   subtype Slot_Index is Positive range 1 .. Maximum_Parts;

   type Part is record
      Active : Boolean := False;
      Message_Id : SMB.QWord := 0;
      First : Natural := 0;
      Length : Part_Length := 1;
      Alone : Boolean := False;
   end record;
   type Part_Table is array (Slot_Index) of Part;

   type Window is record
      Total : Natural := 0;
      Largest : Part_Length := 1;
      Go_On : Boolean := False;
      --  A part has been sent for every byte before Sent.
      Sent : Natural := 0;
      --  The lowest place where an answer fell short, unless No_Reason
      Stop : Natural := 0;
      Reason : Stop_Reason := No_Reason;
      Status : SMB.DWord := SMB.Success;
      --  Send one part at a time.
      Single : Boolean := False;
      Parts : Part_Table;
   end record
   with Type_Invariant => Is_Valid (Window);

   --  How many parts of Largest bytes may be in flight. They are in the
   --  first places of the table.
   function Room_For (Largest : Part_Length) return Slot_Index is
     (Natural'Min (Maximum_Parts, Maximum_Bytes / Largest));

   function Apart (Left, Right : Part) return Boolean is
     (Left.Message_Id /= Right.Message_Id
      and then
        (if Left.First <= Right.First
         then Right.First - Left.First >= Left.Length
         else Left.First - Right.First >= Right.Length));

   --  The parts in flight lie inside the call's data, do not overlap and
   --  have MessageIds of their own. The place that decides is before Sent,
   --  and in none of them. One that was sent alone is the first of them.
   function Is_Valid (Item : Window) return Boolean is
     (Item.Sent <= Item.Total
      and then
        (if Item.Reason = No_Reason
         then Item.Status = SMB.Success
         else Item.Stop < Item.Sent)
      and then
        (for all Slot in Slot_Index =>
           (if Item.Parts (Slot).Active then
              Slot <= Room_For (Item.Largest)
              and then Item.Parts (Slot).Length <= Item.Largest
              and then Item.Parts (Slot).Length <= Item.Sent
              and then Item.Parts (Slot).First <=
                Item.Sent - Item.Parts (Slot).Length
              and then
                (if Item.Parts (Slot).Alone and then Item.Reason /= No_Reason
                 then Item.Stop >=
                   Item.Parts (Slot).First + Item.Parts (Slot).Length)
              and then
                (for all Other in Slot_Index =>
                   (if Other /= Slot and then Item.Parts (Other).Active then
                      Apart (Item.Parts (Slot), Item.Parts (Other))
                      and then
                        (if Item.Parts (Slot).Alone
                         then Item.Parts (Slot).First <
                           Item.Parts (Other).First))))));

   function Total_Of (Item : Window) return Natural is (Item.Total);
   function Largest_Of (Item : Window) return Part_Length is (Item.Largest);
   function Goes_On (Item : Window) return Boolean is (Item.Go_On);
   function End_Of (Item : Window) return Natural is
     (if Item.Reason = No_Reason then Item.Sent else Item.Stop);
   function Reason_Of (Item : Window) return Stop_Reason is (Item.Reason);
   function Status_Of (Item : Window) return SMB.DWord is (Item.Status);

   function Has_Parts_In_Flight (Item : Window) return Boolean is
     (for some Candidate of Item.Parts => Candidate.Active);
   function Is_In_Flight
     (Item : Window; Message_Id : SMB.QWord) return Boolean
   is
     (for some Candidate of Item.Parts =>
        Candidate.Active and then Candidate.Message_Id = Message_Id);

   function Covers (Item : Part; Index : Natural) return Boolean is
     (Item.Active
      and then Index >= Item.First
      and then Index - Item.First < Item.Length);
   function Is_Done (Item : Window; Index : Natural) return Boolean is
     (Index < End_Of (Item)
      and then
        (for all Candidate of Item.Parts => not Covers (Candidate, Index)));

   function Same_Parts (Left, Right : Window) return Boolean is
     (Left.Parts = Right.Parts);
   function Same_Other_Parts
     (Left, Right : Window; Message_Id : SMB.QWord) return Boolean
   is
     (for all Slot in Slot_Index =>
        (if (Left.Parts (Slot).Active
             and then Left.Parts (Slot).Message_Id /= Message_Id)
           or else
             (Right.Parts (Slot).Active
              and then Right.Parts (Slot).Message_Id /= Message_Id)
         then Left.Parts (Slot) = Right.Parts (Slot)));

   function Has_Room (Item : Window) return Boolean is
     (for some Slot in 1 .. Room_For (Item.Largest) =>
        not Item.Parts (Slot).Active);
   function Can_Send (Item : Window; Length : Part_Length) return Boolean is
     (Item.Reason = No_Reason
      and then Has_Room (Item)
      and then Length <= Item.Largest
      and then Length <= Item.Total - Item.Sent);
end SMB.Core_Window;
