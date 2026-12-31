with SMB.Crypto;

package body SMB.AES.GCM is
   pragma SPARK_Mode (On);

   use type Interfaces.Unsigned_64;

   --  Every helper has a contract, if only Post => True, so that GNATprove
   --  proves it once and its callers see only the contract (see SMB.AES).

   subtype Word is Interfaces.Unsigned_64;

   --  An element of GF(2^128): a block read as two big-endian 64-bit words.
   --  In GCM's bit order the first bit of the block, the top bit of High,
   --  is the coefficient of x**0, and the last, the low bit of Low, that of
   --  x**127.
   type Element is record
      High : Word;
      Low : Word;
   end record;

   function "xor" (Left, Right : Element) return Element is
     ((Left.High xor Right.High, Left.Low xor Right.Low))
     with Post => True;

   --  The eight bytes of Value from First on, read big-endian.
   function Word_At (Value : Block; First : Natural) return Word is
     (Interfaces.Shift_Left (Word (Value (First)), 56)
      or Interfaces.Shift_Left (Word (Value (First + 1)), 48)
      or Interfaces.Shift_Left (Word (Value (First + 2)), 40)
      or Interfaces.Shift_Left (Word (Value (First + 3)), 32)
      or Interfaces.Shift_Left (Word (Value (First + 4)), 24)
      or Interfaces.Shift_Left (Word (Value (First + 5)), 16)
      or Interfaces.Shift_Left (Word (Value (First + 6)), 8)
      or Word (Value (First + 7)))
     with Pre => First in 0 | 8,
       Post => True;

   function To_Element (Value : Block) return Element is
     ((Word_At (Value, 0), Word_At (Value, 8)))
     with Post => True;

   --  Byte Index of Value, counting from the top byte as 0.
   function Byte_Of (Value : Word; Index : Natural) return SMB.Byte is
     (SMB.Byte (Interfaces.Shift_Right (Value, 56 - 8 * Index) mod 2**8))
     with Pre => Index <= 7,
       Post => True;

   function To_Block (Value : Element) return Block is
     (Byte_Of (Value.High, 0), Byte_Of (Value.High, 1),
      Byte_Of (Value.High, 2), Byte_Of (Value.High, 3),
      Byte_Of (Value.High, 4), Byte_Of (Value.High, 5),
      Byte_Of (Value.High, 6), Byte_Of (Value.High, 7),
      Byte_Of (Value.Low, 0), Byte_Of (Value.Low, 1),
      Byte_Of (Value.Low, 2), Byte_Of (Value.Low, 3),
      Byte_Of (Value.Low, 4), Byte_Of (Value.Low, 5),
      Byte_Of (Value.Low, 6), Byte_Of (Value.Low, 7))
     with Post => True;

   --  Value with its bits in the opposite order: neighbours change places,
   --  then pairs of bits, then groups of 4, 8, 16 and 32.
   function Reversed (Value : Word) return Word
     with Post => True
   is
      V : Word := Value;
   begin
      V := (Interfaces.Shift_Right (V, 1) and 16#5555_5555_5555_5555#)
        or Interfaces.Shift_Left (V and 16#5555_5555_5555_5555#, 1);
      V := (Interfaces.Shift_Right (V, 2) and 16#3333_3333_3333_3333#)
        or Interfaces.Shift_Left (V and 16#3333_3333_3333_3333#, 2);
      V := (Interfaces.Shift_Right (V, 4) and 16#0F0F_0F0F_0F0F_0F0F#)
        or Interfaces.Shift_Left (V and 16#0F0F_0F0F_0F0F_0F0F#, 4);
      V := (Interfaces.Shift_Right (V, 8) and 16#00FF_00FF_00FF_00FF#)
        or Interfaces.Shift_Left (V and 16#00FF_00FF_00FF_00FF#, 8);
      V := (Interfaces.Shift_Right (V, 16) and 16#0000_FFFF_0000_FFFF#)
        or Interfaces.Shift_Left (V and 16#0000_FFFF_0000_FFFF#, 16);
      return Interfaces.Shift_Right (V, 32) or Interfaces.Shift_Left (V, 32);
   end Reversed;

   --  The product of two polynomials over GF(2), bit I of a word being the
   --  coefficient of x**I here: its terms up to x**63. An integer
   --  multiplication adds the same shifted copies of Left, but with
   --  carries. So each word is split into four that hold every fourth bit.
   --  At most 15 bits then meet at one place of a product, and the three
   --  places above it are free for the carries, which the last masks drop.
   --  (From place 60 on, 16 can meet, but their carry leaves the word.)
   --  The method is that of BearSSL's ghash_ctmul64 by T. Pornin.
   function Low_Terms (Left, Right : Word) return Word
     with Post => True
   is
      M0 : constant Word := 16#1111_1111_1111_1111#;
      M1 : constant Word := 16#2222_2222_2222_2222#;
      M2 : constant Word := 16#4444_4444_4444_4444#;
      M3 : constant Word := 16#8888_8888_8888_8888#;
      L0 : constant Word := Left and M0;
      L1 : constant Word := Left and M1;
      L2 : constant Word := Left and M2;
      L3 : constant Word := Left and M3;
      R0 : constant Word := Right and M0;
      R1 : constant Word := Right and M1;
      R2 : constant Word := Right and M2;
      R3 : constant Word := Right and M3;
   begin
      return
        (((L0 * R0) xor (L1 * R3) xor (L2 * R2) xor (L3 * R1)) and M0)
        or (((L0 * R1) xor (L1 * R0) xor (L2 * R3) xor (L3 * R2)) and M1)
        or (((L0 * R2) xor (L1 * R1) xor (L2 * R0) xor (L3 * R3)) and M2)
        or (((L0 * R3) xor (L1 * R2) xor (L2 * R1) xor (L3 * R0)) and M3);
   end Low_Terms;

   --  A factor with, beside its two words, each of them reversed.
   type Factor is record
      Plain : Element;
      Mirror : Element;
   end record;

   function To_Factor (Value : Element) return Factor is
     ((Value, (Reversed (Value.High), Reversed (Value.Low))))
     with Post => True;

   --  The product of two words in GCM's bit order, the top bit being the
   --  coefficient of x**0, from the words and their mirror images. The
   --  mirror images give the terms up to x**63, and the words those from
   --  x**64 on, since what x**I is to the one is x**(126 - I) to the other.
   function Word_Product
     (Left, Right, Left_Mirror, Right_Mirror : Word) return Element is
     ((High => Reversed (Low_Terms (Left_Mirror, Right_Mirror)),
       Low => Interfaces.Shift_Left (Low_Terms (Left, Right), 1)))
     with Post => True;

   --  Value * x**128, which is Value * (1 + x + x**2 + x**7) in GCM's field.
   function Reduced (Value : Word) return Element is
     ((High =>
         Value
         xor Interfaces.Shift_Right (Value, 1)
         xor Interfaces.Shift_Right (Value, 2)
         xor Interfaces.Shift_Right (Value, 7),
       Low =>
         Interfaces.Shift_Left (Value, 63)
         xor Interfaces.Shift_Left (Value, 62)
         xor Interfaces.Shift_Left (Value, 57)))
     with Post => True;

   --  X times Y in GF(2^128), SP 800-38D section 6.3.
   function Multiply (X, Y : Factor) return Element
     with Post => True
   is
      High : constant Element :=
        Word_Product
          (X.Plain.High, Y.Plain.High, X.Mirror.High, Y.Mirror.High);
      Low : constant Element :=
        Word_Product (X.Plain.Low, Y.Plain.Low, X.Mirror.Low, Y.Mirror.Low);
      --  High * Low + Low * High, from one product instead of two (Karatsuba)
      Middle : constant Element :=
        Word_Product
          (X.Plain.High xor X.Plain.Low, Y.Plain.High xor Y.Plain.Low,
           X.Mirror.High xor X.Mirror.Low, Y.Mirror.High xor Y.Mirror.Low)
        xor High xor Low;
      --  The terms from x**192 on, brought down by 128, and then those from
      --  x**128 to x**191
      Upper : constant Element := Reduced (Low.Low);
      Lower : constant Element :=
        Reduced (Low.High xor Middle.Low xor Upper.Low);
   begin
      return
        (High => High.High xor Lower.High,
         Low => High.Low xor Middle.High xor Upper.High xor Lower.Low);
   end Multiply;

   --  One GHASH step: State := (State xor Chunk) * H.
   procedure Absorb (State : in out Element; H : Factor; Chunk : Block)
     with Post => True
   is
   begin
      State := Multiply (To_Factor (State xor To_Element (Chunk)), H);
   end Absorb;

   --  GHASH over Data, the last block padded with zeros.
   procedure Absorb_Bytes
     (State : in out Element; H : Factor; Data : SMB.Bytes)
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
   --  bits, masked with the encrypted counter block 1 (J0).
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
      H : constant Factor :=
        To_Factor (To_Element (Encrypt (Schedule, (others => 0))));
      State : Element := (0, 0);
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
         To_Block ((8 * Word (AAD'Length), 8 * Word (Data'Length))));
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
      Absorb_Bytes (State, To_Factor (To_Element (Context.Subkey)), Message);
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
        (State, To_Factor (To_Element (Context.Subkey)),
         To_Block ((8 * Word (Context.Total), 0)));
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
