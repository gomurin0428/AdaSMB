with SMB.Crypto;

package body SMB.AES.GCM is
   pragma SPARK_Mode (On);

   use type Interfaces.Unsigned_32;

   --  Every helper has a contract, if only Post => True, so that GNATprove
   --  proves it once and its callers see only the contract (see SMB.AES).

   subtype Word is Interfaces.Unsigned_32;
   subtype Word_Index is Natural range 0 .. 3;

   --  A bit of a word, counted from the top bit as 0.
   subtype Bit_Index is Natural range 0 .. 31;

   --  An element of GF(2^128): a block read as four big-endian 32-bit words.
   --  In GCM's bit order, bit I of word W is the coefficient of
   --  x**(32 * W + I).
   type Element is array (Word_Index) of Word;

   function "xor" (Left, Right : Element) return Element is
     (Left (0) xor Right (0), Left (1) xor Right (1),
      Left (2) xor Right (2), Left (3) xor Right (3))
     with Post => True;

   --  The four bytes of Value from First on, read big-endian.
   function Word_At (Value : Block; First : Natural) return Word is
     (Interfaces.Shift_Left (Word (Value (First)), 24)
      or Interfaces.Shift_Left (Word (Value (First + 1)), 16)
      or Interfaces.Shift_Left (Word (Value (First + 2)), 8)
      or Word (Value (First + 3)))
     with Pre => First <= 12,
       Post => True;

   function To_Element (Value : Block) return Element is
     (Word_At (Value, 0), Word_At (Value, 4),
      Word_At (Value, 8), Word_At (Value, 12))
     with Post => True;

   --  Byte Index of Value, counting from the top byte as 0.
   function Byte_Of (Value : Word; Index : Natural) return SMB.Byte is
     (SMB.Byte (Interfaces.Shift_Right (Value, 24 - 8 * Index) mod 2**8))
     with Pre => Index <= 3,
       Post => True;

   function To_Block (Value : Element) return Block is
     (Byte_Of (Value (0), 0), Byte_Of (Value (0), 1),
      Byte_Of (Value (0), 2), Byte_Of (Value (0), 3),
      Byte_Of (Value (1), 0), Byte_Of (Value (1), 1),
      Byte_Of (Value (1), 2), Byte_Of (Value (1), 3),
      Byte_Of (Value (2), 0), Byte_Of (Value (2), 1),
      Byte_Of (Value (2), 2), Byte_Of (Value (2), 3),
      Byte_Of (Value (3), 0), Byte_Of (Value (3), 1),
      Byte_Of (Value (3), 2), Byte_Of (Value (3), 3))
     with Post => True;

   --  Value times x: every coefficient moves on by one place. What leaves
   --  the last place is x**128, which is 1 + x + x**2 + x**7 in GCM's field.
   function Times_X (Value : Element) return Element is
     (Interfaces.Shift_Right (Value (0), 1)
        xor (16#E100_0000# and (0 - (Value (3) and 1))),
      Interfaces.Shift_Right (Value (1), 1)
        or Interfaces.Shift_Left (Value (0), 31),
      Interfaces.Shift_Right (Value (2), 1)
        or Interfaces.Shift_Left (Value (1), 31),
      Interfaces.Shift_Right (Value (3), 1)
        or Interfaces.Shift_Left (Value (2), 31))
     with Post => True;

   --  An element times x**0 to x**127. (C, W, I) is word C of the product
   --  with x**(32 * W + I), so that the words which Multiply adds up lie next
   --  to each other, as vector instructions want them.
   type Multiples is array (Word_Index, Word_Index, Bit_Index) of Word;

   function Multiples_Of (Value : Element) return Multiples
     with Post => True
   is
      Product : Element := Value;
   begin
      return Table : Multiples do
         for W in Word_Index loop
            for I in Bit_Index loop
               for C in Word_Index loop
                  Table (C, W, I) := Product (C);
               end loop;
               Product := Times_X (Product);
            end loop;
         end loop;
      end return;
   end Multiples_Of;

   --  Bit (I) has only bit I set.
   type Word_List is array (Bit_Index) of Word;
   Bit : constant Word_List :=
     (16#8000_0000#, 16#4000_0000#, 16#2000_0000#, 16#1000_0000#,
      16#0800_0000#, 16#0400_0000#, 16#0200_0000#, 16#0100_0000#,
      16#0080_0000#, 16#0040_0000#, 16#0020_0000#, 16#0010_0000#,
      16#0008_0000#, 16#0004_0000#, 16#0002_0000#, 16#0001_0000#,
      16#0000_8000#, 16#0000_4000#, 16#0000_2000#, 16#0000_1000#,
      16#0000_0800#, 16#0000_0400#, 16#0000_0200#, 16#0000_0100#,
      16#0000_0080#, 16#0000_0040#, 16#0000_0020#, 16#0000_0010#,
      16#0000_0008#, 16#0000_0004#, 16#0000_0002#, 16#0000_0001#);

   --  All ones if bit I of Value is set, else zero. The xor turns the bit
   --  round; only from zero does "- 1" set the top bit, which the shift then
   --  copies to all the others. There is no comparison, of which a compiler
   --  may make a branch, and no shift by I, which not every processor has as
   --  a vector instruction.
   function Bit_Mask (Value : Word; I : Bit_Index) return Word is
     (Interfaces.Shift_Right_Arithmetic
        (((Value and Bit (I)) xor Bit (I)) - 1, 31))
     with Post => True;

   --  X times the element whose multiples H has: the sum of those for the
   --  bits set in X (SP 800-38D section 6.3). It reads all of them, and
   --  takes or drops each with a mask made from the bit.
   function Multiply (X : Element; H : Multiples) return Element
     with Post => True
   is
      P0, P1, P2, P3 : Word := 0;
      M0, M1, M2, M3 : Word;
   begin
      for I in Bit_Index loop
         M0 := Bit_Mask (X (0), I);
         M1 := Bit_Mask (X (1), I);
         M2 := Bit_Mask (X (2), I);
         M3 := Bit_Mask (X (3), I);
         P0 := P0 xor (H (0, 0, I) and M0) xor (H (0, 1, I) and M1)
           xor (H (0, 2, I) and M2) xor (H (0, 3, I) and M3);
         P1 := P1 xor (H (1, 0, I) and M0) xor (H (1, 1, I) and M1)
           xor (H (1, 2, I) and M2) xor (H (1, 3, I) and M3);
         P2 := P2 xor (H (2, 0, I) and M0) xor (H (2, 1, I) and M1)
           xor (H (2, 2, I) and M2) xor (H (2, 3, I) and M3);
         P3 := P3 xor (H (3, 0, I) and M0) xor (H (3, 1, I) and M1)
           xor (H (3, 2, I) and M2) xor (H (3, 3, I) and M3);
      end loop;
      return (P0, P1, P2, P3);
   end Multiply;

   --  One GHASH step: State := (State xor Chunk) * H.
   procedure Absorb (State : in out Element; H : Multiples; Chunk : Block)
     with Post => True
   is
   begin
      State := Multiply (State xor To_Element (Chunk), H);
   end Absorb;

   --  GHASH over Data, the last block padded with zeros.
   procedure Absorb_Bytes
     (State : in out Element; H : Multiples; Data : SMB.Bytes)
     with Pre => Data'Length <= SMB.Maximum_Frame_Size,
       Post => True
   is
      Chunk : Block;
      Offset : Natural := 0;
      Count : Natural;
   begin
      while Offset < Data'Length loop
         Count := Natural'Min (Block'Length, Data'Length - Offset);
         Chunk := (others => 0);
         for J in 0 .. Count - 1 loop
            Chunk (J) := Data (Data'First + Offset + J);
         end loop;
         Absorb (State, H, Chunk);
         Offset := Offset + Count;
         pragma Loop_Invariant (Offset <= Data'Length);
         pragma Loop_Variant (Increases => Offset);
      end loop;
   end Absorb_Bytes;

   --  A counter block: the nonce, then Value as a four-byte big-endian
   --  number. Value is below 2**24, so its top byte is zero.
   function Counter_Block (Nonce : Nonce_96; Value : Natural) return Block is
     (Nonce (0), Nonce (1), Nonce (2), Nonce (3), Nonce (4), Nonce (5),
      Nonce (6), Nonce (7), Nonce (8), Nonce (9), Nonce (10), Nonce (11),
      0, SMB.Byte (Value / 2**16), SMB.Byte (Value / 2**8 mod 2**8),
      SMB.Byte (Value mod 2**8))
     with Pre => Value < 2**24,
       Post => True;

   --  The encrypted counter blocks First to First + 3.
   function Key_Stream
     (Schedule : Key_Schedule; Nonce : Nonce_96; First : Natural)
      return Four_Blocks
     with Pre => Ready (Schedule) and then First < 2**24 - 3,
       Post => True
   is
      Blocks : Four_Blocks :=
        (Counter_Block (Nonce, First), Counter_Block (Nonce, First + 1),
         Counter_Block (Nonce, First + 2), Counter_Block (Nonce, First + 3));
   begin
      Encrypt_Four (Schedule, Blocks);
      return Blocks;
   end Key_Stream;

   --  Encrypts or decrypts Data in place with the counter blocks from 2 on,
   --  and returns the tag: GHASH of the associated data, the ciphertext
   --  (Data after encryption, or before decryption) and their lengths in
   --  bits, masked with the encrypted counter block 1 (J0). A length takes
   --  64 bits, of which the upper 32 are zero up to Maximum_Frame_Size.
   procedure Transform
     (Schedule : Key_Schedule;
      Nonce : Nonce_96;
      AAD : SMB.Bytes;
      Data : in out SMB.Bytes;
      Decrypt : Boolean;
      Tag : out Tag_128)
     with Pre => Ready (Schedule)
       and then AAD'Length <= SMB.Maximum_Frame_Size
       and then Data'Length <= SMB.Maximum_Frame_Size,
       Post => True
   is
      H : constant Multiples :=
        Multiples_Of (To_Element (Encrypt (Schedule, (others => 0))));
      State : Element := (others => 0);
      --  Counter block Counter is Stream ((Counter - 1) mod 4).
      Stream : Four_Blocks := Key_Stream (Schedule, Nonce, 1);
      Mask : constant Block := Stream (0);
      Cipher : Block;
      Offset : Natural := 0;
      Counter : Natural := 2;
      Count : Natural;
      Input : SMB.Byte;
      Output : SMB.Byte;
   begin
      Absorb_Bytes (State, H, AAD);
      while Offset < Data'Length loop
         Count := Natural'Min (Block'Length, Data'Length - Offset);
         if (Counter - 1) mod 4 = 0 then
            Stream := Key_Stream (Schedule, Nonce, Counter);
         end if;
         --  GHASH pads the last block of ciphertext with zeros.
         Cipher := (others => 0);
         for J in 0 .. Count - 1 loop
            Input := Data (Data'First + Offset + J);
            Output := Input xor Stream ((Counter - 1) mod 4) (J);
            Data (Data'First + Offset + J) := Output;
            Cipher (J) := (if Decrypt then Input else Output);
         end loop;
         Absorb (State, H, Cipher);
         Offset := Offset + Count;
         Counter := Counter + 1;
         pragma Loop_Invariant (Offset <= Data'Length);
         pragma Loop_Invariant (Counter <= Offset + 2);
         pragma Loop_Variant (Increases => Offset);
      end loop;
      Absorb
        (State, H,
         To_Block ((0, 8 * Word (AAD'Length), 0, 8 * Word (Data'Length))));
      Tag := To_Block (State xor To_Element (Mask));
   end Transform;

   procedure Seal
     (Key : SMB.Bytes;
      Nonce : Nonce_96;
      AAD : SMB.Bytes;
      Data : in out SMB.Bytes;
      Tag : out Tag_128)
   is
      Schedule : Key_Schedule;
   begin
      Expand_Key (Key, Schedule);
      Transform (Schedule, Nonce, AAD, Data, False, Tag);
   end Seal;

   procedure Open
     (Key : SMB.Bytes;
      Nonce : Nonce_96;
      AAD : SMB.Bytes;
      Data : in out SMB.Bytes;
      Tag : Tag_128;
      Authentic : out Boolean)
   is
      Schedule : Key_Schedule;
      Expected : Tag_128;
   begin
      Expand_Key (Key, Schedule);
      Transform (Schedule, Nonce, AAD, Data, True, Expected);
      Authentic := SMB.Crypto.Constant_Time_Equal (Expected, Tag);
      if not Authentic then
         Data := (others => 0);
      end if;
   end Open;

   procedure Start
     (Context : out MAC_Context;
      Key : SMB.Bytes;
      Nonce : Nonce_96)
   is
      Schedule : Key_Schedule;
   begin
      Expand_Key (Key, Schedule);
      Context :=
        (Subkey => Encrypt (Schedule, (others => 0)),
         Hash => (others => 0),
         Mask => Encrypt (Schedule, Counter_Block (Nonce, 1)),
         Total => 0,
         Started => True);
   end Start;

   procedure Update (Context : in out MAC_Context; Message : SMB.Bytes) is
      State : Element := To_Element (Context.Hash);
   begin
      Absorb_Bytes
        (State, Multiples_Of (To_Element (Context.Subkey)), Message);
      Context.Hash := To_Block (State);
      Context.Total := Context.Total + Message'Length;
   end Update;

   --  The tag of the message so far: GHASH of the length block, which holds
   --  the message's length in bits and a zero data length, masked with the
   --  encrypted counter block 1.
   function Final_Tag (Context : MAC_Context) return Tag_128
     with Post => True
   is
      State : Element := To_Element (Context.Hash);
   begin
      Absorb
        (State, Multiples_Of (To_Element (Context.Subkey)),
         To_Block ((0, 8 * Word (Context.Total), 0, 0)));
      return To_Block (State xor To_Element (Context.Mask));
   end Final_Tag;

   procedure Finish (Context : in out MAC_Context; Tag : out Tag_128) is
   begin
      Tag := Final_Tag (Context);
      Context := Cleared;
      pragma Inspection_Point (Context);  --  or -O2 may drop the wipe
   end Finish;

   function MAC
     (Key : SMB.Bytes;
      Nonce : Nonce_96;
      Message : SMB.Bytes) return Tag_128
   is
      Context : MAC_Context;
   begin
      Start (Context, Key, Nonce);
      Update (Context, Message);
      return Final_Tag (Context);
   end MAC;

end SMB.AES.GCM;
