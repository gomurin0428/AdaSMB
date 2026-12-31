pragma Ada_2022;  --  A caller's build may set Ada 2012.

with SMB.Core_Framing;

package body SMB.Core_Transport with SPARK_Mode is
   --  GNATprove still proves these invariants; runtime prefix scans are quadratic.
   pragma Assertion_Policy (Loop_Invariant => Ignore);

   --  The bytes of a stream have another type than those of a packet, so a
   --  slice of one cannot be assigned to the other. Whole blocks are
   --  converted instead: their length is fixed, so the compiler needs no
   --  check for each byte and copies many at a time.
   Block_Length : constant := 64;
   subtype Packet_Block is SMB.Bytes (0 .. Block_Length - 1);
   subtype Stream_Block is
     Ada.Streams.Stream_Element_Array (0 .. Block_Length - 1);

   function To_Stream (Value : Packet_Block) return Stream_Block is
     (for I in Stream_Block'Range =>
        Ada.Streams.Stream_Element (Value (Natural (I))));

   function To_Packet (Value : Stream_Block) return Packet_Block is
     (for I in Packet_Block'Range =>
        SMB.Byte (Value (Ada.Streams.Stream_Element_Offset (I))));

   procedure Build_Frame
     (Packet : SMB.Bytes;
      Frame : out Ada.Streams.Stream_Element_Array;
      Status : out SMB.Core_Status) is
      Header : SMB.Core_Framing.Frame_Header;
      Done : Natural := 0;
   begin
      Frame := (others => 0);
      if Packet'Length < 64 or else Frame'Length /= Packet'Length + 4 then
         Status := SMB.Invalid_Length;
         return;
      end if;
      SMB.Core_Framing.Encode (Packet'Length, Header, Status);
      for I in Header'Range loop
         Frame (Frame'First + Ada.Streams.Stream_Element_Offset (I)) :=
           Ada.Streams.Stream_Element (Header (I));
         pragma Loop_Invariant
           (for all J in 0 .. I =>
              Frame (Frame'First + Ada.Streams.Stream_Element_Offset (J)) =
                Ada.Streams.Stream_Element (Header (J)));
      end loop;
      while Packet'Length - Done >= Block_Length loop
         declare
            To : constant Ada.Streams.Stream_Element_Offset :=
              Frame'First + 4 + Ada.Streams.Stream_Element_Offset (Done);
            From : constant Natural := Packet'First + Done;
         begin
            Frame (To .. To + (Block_Length - 1)) :=
              To_Stream (Packet (From .. From + (Block_Length - 1)));
         end;
         Done := Done + Block_Length;
         pragma Loop_Invariant (Done <= Packet'Length);
         pragma Loop_Invariant
           (for all J in 0 .. 3 =>
              Frame (Frame'First + Ada.Streams.Stream_Element_Offset (J)) =
                Ada.Streams.Stream_Element (Header (J)));
         pragma Loop_Invariant
           (for all J in 0 .. Done - 1 =>
              Frame (Frame'First + 4 + Ada.Streams.Stream_Element_Offset (J)) =
                Ada.Streams.Stream_Element (Packet (Packet'First + J)));
         pragma Loop_Variant (Increases => Done);
      end loop;
      for I in Done .. Packet'Length - 1 loop
         Frame (Frame'First + 4 + Ada.Streams.Stream_Element_Offset (I)) :=
           Ada.Streams.Stream_Element (Packet (Packet'First + I));
         pragma Loop_Invariant
           (for all J in 0 .. 3 =>
              Frame (Frame'First + Ada.Streams.Stream_Element_Offset (J)) =
                Ada.Streams.Stream_Element (Header (J)));
         pragma Loop_Invariant
           (for all J in 0 .. I =>
              Frame (Frame'First + 4 + Ada.Streams.Stream_Element_Offset (J)) =
                Ada.Streams.Stream_Element (Packet (Packet'First + J)));
      end loop;
   end Build_Frame;

   procedure Receive_Chunk
     (Chunk : Ada.Streams.Stream_Element_Array;
      Last : Ada.Streams.Stream_Element_Offset;
      Buffer : in out SMB.Bytes;
      Position : in out Natural;
      Status : out SMB.Core_Status) is
      Count : Natural;
      Done : Natural := 0;
   begin
      if Position >= Buffer'Length then
         Status := SMB.Invalid_Offset;
         return;
      end if;
      if Last not in Chunk'Range then
         Status := SMB.Invalid_Length;
         return;
      end if;
      Count := Natural (Last - Chunk'First) + 1;
      if Count > Buffer'Length - Position then
         Status := SMB.Invalid_Length;
         return;
      end if;
      while Count - Done >= Block_Length loop
         declare
            To : constant Natural := Buffer'First + Position + Done;
            From : constant Ada.Streams.Stream_Element_Offset :=
              Chunk'First + Ada.Streams.Stream_Element_Offset (Done);
         begin
            Buffer (To .. To + (Block_Length - 1)) :=
              To_Packet (Chunk (From .. From + (Block_Length - 1)));
         end;
         Done := Done + Block_Length;
         pragma Loop_Invariant (Done <= Count);
         pragma Loop_Invariant
           (for all J in 0 .. Done - 1 =>
              Buffer (Buffer'First + Position + J) =
                SMB.Byte (Chunk (Chunk'First + Ada.Streams.Stream_Element_Offset (J))));
         pragma Loop_Invariant
           (for all J in Buffer'Range =>
              (if J - Buffer'First < Position
                 or else J - Buffer'First >= Position + Done
               then Buffer (J) = Buffer'Loop_Entry (J)));
         pragma Loop_Variant (Increases => Done);
      end loop;
      for I in Done .. Count - 1 loop
         Buffer (Buffer'First + Position + I) :=
           SMB.Byte (Chunk (Chunk'First + Ada.Streams.Stream_Element_Offset (I)));
         pragma Loop_Invariant
           (for all J in 0 .. I =>
              Buffer (Buffer'First + Position + J) =
                SMB.Byte (Chunk (Chunk'First + Ada.Streams.Stream_Element_Offset (J))));
         pragma Loop_Invariant
           (for all J in Buffer'Range =>
              (if J - Buffer'First < Position
                 or else J - Buffer'First > Position + I
               then Buffer (J) = Buffer'Loop_Entry (J)));
      end loop;
      Position := Position + Count;
      Status := SMB.Ok;
   end Receive_Chunk;

   procedure Prepare_Write
     (Data : Ada.Streams.Stream_Element_Array;
      Position : Natural;
      First : out Ada.Streams.Stream_Element_Offset;
      Status : out SMB.Core_Status) is
   begin
      First := Data'First;
      if Position >= Data'Length then
         Status := SMB.Invalid_Offset;
         return;
      end if;
      First := Data'First + Ada.Streams.Stream_Element_Offset (Position);
      Status := SMB.Ok;
   end Prepare_Write;

   procedure Advance_Write
     (Data : Ada.Streams.Stream_Element_Array;
      Last : Ada.Streams.Stream_Element_Offset;
      Position : in out Natural;
      Status : out SMB.Core_Status) is
      First : Ada.Streams.Stream_Element_Offset;
   begin
      Prepare_Write (Data, Position, First, Status);
      if Status /= SMB.Ok then
         return;
      end if;
      if Last < First or else Last > Data'Last then
         Status := SMB.Invalid_Length;
         return;
      end if;
      --  Status is still Ok from Prepare_Write.
      Position := Natural (Last - Data'First) + 1;
   end Advance_Write;
end SMB.Core_Transport;
