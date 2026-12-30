--  The part of DER (X.690) that the messages of Kerberos and SPNEGO need:
--  tags of one byte and definite lengths.
--
--  The reader copies nothing: it gives the parts of a message as offsets into
--  it. A missing element, a malformed one and anything looked for inside
--  either are the same to the caller: not Present. It accepts lengths in more
--  bytes than DER allows, as other implementations do.
--
--  The writer fills a buffer from its end to its start, so that the length of
--  an element is known when its header is written.
package SMB.Core_DER is
   pragma SPARK_Mode (On);
   use type SMB.Byte;

   Maximum_Message : constant := 131_072;

   --  Every message starts at index 0, so that an offset is an index.
   function Is_Message (Data : SMB.Bytes) return Boolean is
     (Data'First = 0 and then Data'Last < Maximum_Message);

   Integer_Tag : constant SMB.Byte := 16#02#;
   Bit_String_Tag : constant SMB.Byte := 16#03#;
   Octet_String_Tag : constant SMB.Byte := 16#04#;
   Object_Identifier_Tag : constant SMB.Byte := 16#06#;
   Enumerated_Tag : constant SMB.Byte := 16#0A#;
   Generalized_Time_Tag : constant SMB.Byte := 16#18#;
   General_String_Tag : constant SMB.Byte := 16#1B#;
   Sequence_Tag : constant SMB.Byte := 16#30#;

   subtype Tag_Number is Natural range 0 .. 30;

   function Application (Number : Tag_Number) return SMB.Byte is
     (16#60# + SMB.Byte (Number));

   function Context (Number : Tag_Number) return SMB.Byte is
     (16#A0# + SMB.Byte (Number));

   --  Reading

   type Part is record
      Present : Boolean := False;
      First : Natural := 0;
      Length : Natural := 0;
   end record;

   Missing : constant Part := (Present => False, First => 0, Length => 0);

   function Inside (Item : Part; Data : SMB.Bytes) return Boolean is
     (Item.First <= Data'Length
      and then Item.Length <= Data'Length - Item.First
      and then (if not Item.Present then Item.Length = 0))
   with Pre => Is_Message (Data);

   function Whole (Data : SMB.Bytes) return Part is
     (Present => True, First => 0, Length => Data'Length)
   with Pre => Is_Message (Data),
     Post => Inside (Whole'Result, Data);

   function Content (Data : SMB.Bytes; Item : Part) return SMB.Bytes is
     (Data (Item.First .. Item.First + Item.Length - 1))
   with Pre => Is_Message (Data) and then Inside (Item, Data);

   --  The content of the first element in Parent that has Tag.
   function Element
     (Data : SMB.Bytes; Parent : Part; Tag : SMB.Byte) return Part
   with Pre => Is_Message (Data) and then Inside (Parent, Data),
     Post => Inside (Element'Result, Data)
       and then
         (if Element'Result.Present then
            Element'Result.First >= Parent.First + 2
            and then Element'Result.First + Element'Result.Length <=
              Parent.First + Parent.Length);

   --  The same for the elements of a list: Rest becomes what follows Item, or
   --  nothing if there was no such element.
   procedure Next
     (Data : SMB.Bytes;
      Rest : in out Part;
      Tag : SMB.Byte;
      Item : out Part)
   with Pre => Is_Message (Data) and then Inside (Rest, Data),
     Post => Inside (Rest, Data)
       and then Inside (Item, Data)
       and then (if Item.Present then Rest.Length < Rest.Length'Old);

   --  The same for an element inside the context tag [Number].
   function Field
     (Data : SMB.Bytes; Parent : Part; Number : Tag_Number; Tag : SMB.Byte)
      return Part
   is
     (Element (Data, Element (Data, Parent, Context (Number)), Tag))
   with Pre => Is_Message (Data) and then Inside (Parent, Data),
     Post => Inside (Field'Result, Data);

   --  The value of an INTEGER or ENUMERATED, or -1 if it is not Present,
   --  negative or above Natural'Last: Kerberos needs no other number here.
   function Number (Data : SMB.Bytes; Item : Part) return Integer
   with Pre => Is_Message (Data) and then Inside (Item, Data),
     Post => Number'Result >= -1;

   --  Writing

   --  The first Free bytes of the buffer are not written yet. What does not
   --  fit is left out, and Enough is False from then on.
   type Space is record
      Free : Natural := 0;
      Enough : Boolean := False;
   end record;

   function Can_Write (Buffer : SMB.Bytes; Room : Space) return Boolean is
     (Is_Message (Buffer) and then Room.Free <= Buffer'Length);

   procedure Put
     (Buffer : in out SMB.Bytes; Room : in out Space; Value : SMB.Bytes)
   with Pre => Can_Write (Buffer, Room)
       and then Value'Length <= Maximum_Message,
     Post => Can_Write (Buffer, Room)
       and then
         (if Room.Enough then
            Room'Old.Enough
            and then Room.Free = Room'Old.Free - Value'Length
          else Room.Free = Room'Old.Free);

   --  The header in front of everything written since Before bytes were free.
   procedure Wrap
     (Buffer : in out SMB.Bytes;
      Room : in out Space;
      Tag : SMB.Byte;
      Before : Natural)
   with Pre => Can_Write (Buffer, Room)
       and then Before in Room.Free .. Buffer'Length,
     Post => Can_Write (Buffer, Room)
       and then Room.Free <= Room'Old.Free
       and then (if Room.Enough then Room'Old.Enough);

   --  An element with Tag and Value inside the context tag [Number].
   procedure Put_Field
     (Buffer : in out SMB.Bytes;
      Room : in out Space;
      Number : Tag_Number;
      Tag : SMB.Byte;
      Value : SMB.Bytes)
   with Pre => Can_Write (Buffer, Room)
       and then Value'Length <= Maximum_Message,
     Post => Can_Write (Buffer, Room)
       and then Room.Free <= Room'Old.Free
       and then (if Room.Enough then Room'Old.Enough);

   --  The content of an INTEGER.
   function Integer_Content (Value : Natural) return SMB.Bytes
   with Post => Integer_Content'Result'First = 0
     and then Integer_Content'Result'Length in 1 .. 4;
end SMB.Core_DER;
