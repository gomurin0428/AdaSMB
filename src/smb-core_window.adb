package body SMB.Core_Window
  with SPARK_Mode
is
   function Slot_Of
     (Item : Window; Message_Id : SMB.QWord) return Slot_Index
   with
     Pre => Is_Valid (Item) and then Is_In_Flight (Item, Message_Id),
     Post =>
       Item.Parts (Slot_Of'Result).Active
       and then Item.Parts (Slot_Of'Result).Message_Id = Message_Id
   is
      Slot : Slot_Index := Slot_Index'First;
   begin
      while not Item.Parts (Slot).Active
        or else Item.Parts (Slot).Message_Id /= Message_Id
      loop
         pragma Loop_Invariant
           (for all Seen in Slot_Index'First .. Slot =>
              not Item.Parts (Seen).Active
              or else Item.Parts (Seen).Message_Id /= Message_Id);
         pragma Loop_Variant (Increases => Slot);
         Slot := Slot + 1;
      end loop;
      return Slot;
   end Slot_Of;

   function First_Of (Item : Window; Message_Id : SMB.QWord) return Natural
   is (Item.Parts (Slot_Of (Item, Message_Id)).First);

   function Length_Of
     (Item : Window; Message_Id : SMB.QWord) return Part_Length
   is (Item.Parts (Slot_Of (Item, Message_Id)).Length);

   function Was_Alone (Item : Window; Message_Id : SMB.QWord) return Boolean
   is (Item.Parts (Slot_Of (Item, Message_Id)).Alone);

   function Start
     (Total : Natural; Largest : Part_Length; Go_On : Boolean) return Window
   is
     (Total => Total, Largest => Largest, Go_On => Go_On, others => <>);

   procedure Decide
     (Item : in out Window;
      Affordable : Natural;
      Next : out Step;
      Length : out Natural)
   is
      In_Flight : constant Boolean := Has_Parts_In_Flight (Item);
      Wanted : Natural;
   begin
      Next := Wait;
      Length := 0;
      if Item.Reason /= No_Reason then
         if In_Flight then
            return;
         elsif not Item.Go_On or else Item.Reason in File_End | Refused then
            Next := Finish;
            return;
         end if;
         --  Go on from there.
         Item.Sent := Item.Stop;
         Item.Reason := No_Reason;
         Item.Status := SMB.Success;
         Item.Single := True;
         pragma Assert (Item.Sent < Item.Total);
      end if;
      Wanted := Natural'Min (Item.Largest, Item.Total - Item.Sent);
      if not In_Flight then
         if Wanted = 0 then
            Next := Finish;
         else
            pragma Assert (not Item.Parts (Slot_Index'First).Active);
            Next := Send;
            Length :=
              Natural'Min (Wanted, Natural'Max (Affordable, Credit_Length));
         end if;
      elsif Wanted > 0
        and then Wanted <= Affordable
        and then not Item.Single
        and then Has_Room (Item)
      then
         Next := Send;
         Length := Wanted;
      end if;
   end Decide;

   procedure Add_Part
     (Item : in out Window;
      Message_Id : SMB.QWord;
      Length : Part_Length)
   is
      Alone : constant Boolean := not Has_Parts_In_Flight (Item);
      Slot : Slot_Index := Slot_Index'First;
   begin
      while Item.Parts (Slot).Active loop
         pragma Loop_Invariant (Slot < Room_For (Item.Largest));
         pragma Loop_Invariant
           (for all Taken in Slot_Index'First .. Slot =>
              Item.Parts (Taken).Active);
         pragma Loop_Variant (Increases => Slot);
         Slot := Slot + 1;
      end loop;
      Item.Parts (Slot) :=
        (Active => True,
         Message_Id => Message_Id,
         First => Item.Sent,
         Length => Length,
         Alone => Alone);
      Item.Sent := Item.Sent + Length;
   end Add_Part;

   procedure Take_Answer
     (Item : in out Window;
      Message_Id : SMB.QWord;
      Count : Natural;
      Is_Refused : Boolean;
      Status : SMB.DWord)
   is
      Slot : constant Slot_Index := Slot_Of (Item, Message_Id);
      Answered : constant Part := Item.Parts (Slot);
   begin
      Item.Parts (Slot) := (others => <>);
      if Count = Answered.Length then
         Item.Single := False;
      elsif Item.Reason = No_Reason
        or else Answered.First + Count < Item.Stop
      then
         Item.Stop := Answered.First + Count;
         Item.Reason :=
           (if Is_Refused then Refused
            elsif Count > 0 then Cut_Short
            elsif Answered.Alone then File_End
            else Empty);
         Item.Status := Status;
      end if;
   end Take_Answer;
end SMB.Core_Window;
