package body SMB.Core_DER is
   pragma SPARK_Mode (On);

   --  The first element in Rest. Without one, or with one that is malformed
   --  or longer than Rest, Item is not Present and Rest is empty.
   procedure Read
     (Data : SMB.Bytes;
      Rest : in out Part;
      Tag : out SMB.Byte;
      Item : out Part)
     with Pre => Is_Message (Data) and then Inside (Rest, Data),
       Post => Inside (Rest, Data)
         and then Inside (Item, Data)
         and then Rest.First + Rest.Length = Rest'Old.First + Rest'Old.Length
         and then
           (if Item.Present then
              Item.First >= Rest'Old.First + 2
              and then Item.First + Item.Length = Rest.First)
   is
      Stop : constant Natural := Rest.First + Rest.Length;
      First : Natural := Rest.First;
      Length : Natural;
      Length_Bytes : Natural;
   begin
      Tag := 0;
      Item := Missing;
      if Rest.Length < 2 then
         Rest := (Present => True, First => Stop, Length => 0);
         return;
      end if;
      Tag := Data (First);
      Length := Natural (Data (First + 1));
      First := First + 2;
      Rest := (Present => True, First => Stop, Length => 0);
      if Length >= 128 then
         Length_Bytes := Length - 128;
         --  None means the indefinite form.
         if Length_Bytes = 0 or else Length_Bytes > Stop - First then
            return;
         end if;
         Length := 0;
         for I in First .. First + Length_Bytes - 1 loop
            if Length > Maximum_Message / 256 then
               return;
            end if;
            Length := Length * 256 + Natural (Data (I));
         end loop;
         First := First + Length_Bytes;
      end if;
      if Length <= Stop - First then
         Item := (Present => True, First => First, Length => Length);
         Rest := (Present => True,
                  First => First + Length,
                  Length => Stop - First - Length);
      end if;
   end Read;

   function Element
     (Data : SMB.Bytes; Parent : Part; Tag : SMB.Byte) return Part
   is
      Rest : Part := Parent;
      Found : SMB.Byte;
      Item : Part;
   begin
      loop
         pragma Loop_Invariant
           (Inside (Rest, Data)
            and then Rest.First >= Parent.First
            and then Rest.First + Rest.Length = Parent.First + Parent.Length);
         pragma Loop_Variant (Increases => Rest.First);
         Read (Data, Rest, Found, Item);
         if not Item.Present or else Found = Tag then
            return Item;
         end if;
      end loop;
   end Element;

   procedure Next
     (Data : SMB.Bytes;
      Rest : in out Part;
      Tag : SMB.Byte;
      Item : out Part)
   is
      Stop : constant Natural := Rest.First + Rest.Length;
      First : Natural;
   begin
      Item := Element (Data, Rest, Tag);
      First := (if Item.Present then Item.First + Item.Length else Stop);
      Rest := (Present => True, First => First, Length => Stop - First);
   end Next;

   function Number (Data : SMB.Bytes; Item : Part) return Integer is
      Value : Natural := 0;
   begin
      if Item.Length = 0 or else Data (Item.First) >= 128 then
         return -1;
      end if;
      for I in Item.First .. Item.First + Item.Length - 1 loop
         if Value > Natural'Last / 256 then
            return -1;
         end if;
         Value := Value * 256 + Natural (Data (I));
      end loop;
      return Value;
   end Number;

   procedure Put
     (Buffer : in out SMB.Bytes; Room : in out Space; Value : SMB.Bytes) is
   begin
      if Room.Enough and then Value'Length <= Room.Free then
         Room.Free := Room.Free - Value'Length;
         Buffer (Room.Free .. Room.Free + (Value'Length - 1)) := Value;
      else
         Room.Enough := False;
      end if;
   end Put;

   procedure Wrap
     (Buffer : in out SMB.Bytes;
      Room : in out Space;
      Tag : SMB.Byte;
      Before : Natural)
   is
      Length : constant Natural := Before - Room.Free;
   begin
      if Length < 128 then
         Put (Buffer, Room, (Tag, SMB.Byte (Length)));
      elsif Length < 256 then
         Put (Buffer, Room, (Tag, 16#81#, SMB.Byte (Length)));
      elsif Length < 65_536 then
         Put (Buffer, Room,
              (Tag, 16#82#, SMB.Byte (Length / 256),
               SMB.Byte (Length mod 256)));
      else
         Put (Buffer, Room,
              (Tag, 16#83#, SMB.Byte (Length / 65_536),
               SMB.Byte (Length / 256 mod 256), SMB.Byte (Length mod 256)));
      end if;
   end Wrap;

   procedure Put_Field
     (Buffer : in out SMB.Bytes;
      Room : in out Space;
      Number : Tag_Number;
      Tag : SMB.Byte;
      Value : SMB.Bytes)
   is
      Before : constant Natural := Room.Free;
   begin
      Put (Buffer, Room, Value);
      Wrap (Buffer, Room, Tag, Before);
      Wrap (Buffer, Room, Context (Number), Before);
   end Put_Field;

   function Integer_Content (Value : Natural) return SMB.Bytes is
      All_Bytes : constant SMB.Bytes (0 .. 3) :=
        (SMB.Byte (Value / 2**24), SMB.Byte (Value / 2**16 mod 256),
         SMB.Byte (Value / 2**8 mod 256), SMB.Byte (Value mod 256));
      --  The top bit of the first byte is the sign.
      Length : constant Positive range 1 .. 4 :=
        (if Value < 2**7 then 1 elsif Value < 2**15 then 2
         elsif Value < 2**23 then 3 else 4);
      Result : SMB.Bytes (0 .. Length - 1);
   begin
      Result := All_Bytes (4 - Length .. 3);
      return Result;
   end Integer_Content;
end SMB.Core_DER;
