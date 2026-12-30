with Interfaces;

package body SMB.SHA1 is
   pragma SPARK_Mode (On);

   use type SMB.Byte;
   subtype U32 is Interfaces.Unsigned_32;
   use type U32;

   Block_Size : constant := 64;
   subtype Block_Bytes is SMB.Bytes (0 .. Block_Size - 1);

   type Hash_State is array (Natural range 0 .. 4) of U32;
   type Schedule is array (Natural range 0 .. 79) of U32;

   --  FIPS 180-4 5.3.1.
   Initial_State : constant Hash_State :=
     (16#6745_2301#, 16#EFCD_AB89#, 16#98BA_DCFE#, 16#1032_5476#,
      16#C3D2_E1F0#);

   --  Each helper has a contract, if only Post => True, so that GNATprove
   --  proves it once and not again in every caller.

   function Rol (Value : U32; Amount : Natural) return U32 is
     (Interfaces.Rotate_Left (Value, Amount))
   with Pre => Amount <= 31;

   --  FIPS 180-4 6.1.2, for one block.
   procedure Compress (H : in out Hash_State; Block : Block_Bytes)
     with Post => True
   is
      W : Schedule := (others => 0);
      A : U32 := H (0);
      B : U32 := H (1);
      C : U32 := H (2);
      D : U32 := H (3);
      E : U32 := H (4);
      F, K, Next : U32;
   begin
      for T in 0 .. 15 loop
         W (T) := Interfaces.Shift_Left (U32 (Block (4 * T)), 24)
           or Interfaces.Shift_Left (U32 (Block (4 * T + 1)), 16)
           or Interfaces.Shift_Left (U32 (Block (4 * T + 2)), 8)
           or U32 (Block (4 * T + 3));
      end loop;
      for T in 16 .. 79 loop
         W (T) := Rol
           (W (T - 3) xor W (T - 8) xor W (T - 14) xor W (T - 16), 1);
      end loop;
      for T in W'Range loop
         case T is
            when 0 .. 19 =>
               F := (B and C) xor ((not B) and D);
               K := 16#5A82_7999#;
            when 20 .. 39 =>
               F := B xor C xor D;
               K := 16#6ED9_EBA1#;
            when 40 .. 59 =>
               F := (B and C) xor (B and D) xor (C and D);
               K := 16#8F1B_BCDC#;
            when 60 .. 79 =>
               F := B xor C xor D;
               K := 16#CA62_C1D6#;
         end case;
         Next := Rol (A, 5) + F + E + K + W (T);
         E := D;
         D := C;
         C := Rol (B, 30);
         B := A;
         A := Next;
      end loop;
      H := (H (0) + A, H (1) + B, H (2) + C, H (3) + D, H (4) + E);
   end Compress;

   --  The digest of a message whose first Taken bytes Start already holds,
   --  none or one block, and whose others are Rest.
   function Finish
     (Start : Hash_State; Taken : Natural; Rest : SMB.Bytes)
      return Digest_160
     with Pre => (Taken = 0 or else Taken = Block_Size)
       and then Rest'Length <= Maximum_Input,
       Post => True
   is
      --  The bytes after the last whole block of Rest.
      Tail : constant Natural := Rest'Length mod Block_Size;
      --  At most 2**24, so the upper half of the length field stays zero.
      Bits : constant U32 := U32 (Taken + Rest'Length) * 8;
      H : Hash_State := Start;
      Block : Block_Bytes := (others => 0);
      Digest : Digest_160;
   begin
      for N in 1 .. Rest'Length / Block_Size loop
         --  The parentheses keep the last index within Natural when Rest ends
         --  at Natural'Last.
         Compress
           (H, Rest (Rest'First + (N - 1) * Block_Size ..
                     Rest'First + (N - 1) * Block_Size + (Block_Size - 1)));
      end loop;
      if Tail > 0 then
         Block (0 .. Tail - 1) := Rest (Rest'Last - Tail + 1 .. Rest'Last);
      end if;
      Block (Tail) := 16#80#;
      if Tail >= Block_Size - 8 then
         Compress (H, Block);
         Block := (others => 0);
      end if;
      for I in 0 .. 3 loop
         Block (Block_Size - 4 + I) :=
           SMB.Byte (Interfaces.Shift_Right (Bits, 8 * (3 - I)) and 16#FF#);
      end loop;
      Compress (H, Block);
      for I in Digest'Range loop
         Digest (I) := SMB.Byte
           (Interfaces.Shift_Right (H (I / 4), 8 * (3 - I mod 4)) and 16#FF#);
      end loop;
      return Digest;
   end Finish;

   function Hash (Message : SMB.Bytes) return Digest_160 is
     (Finish (Initial_State, 0, Message));

   --  What a key contributes to HMAC: the inner and the outer hash after the
   --  first block, which is the key with the pad. PBKDF2 needs them for
   --  every iteration and computes them once.
   type Key_State is record
      Inner, Outer : Hash_State;
   end record;

   function Prepare (Key : SMB.Bytes) return Key_State
     with Pre => Key'Length <= Maximum_Input,
       Post => True
   is
      Padded : Block_Bytes := (others => 0);
      Block : Block_Bytes;
      Result : Key_State := (others => Initial_State);
   begin
      if Key'Length > Block_Size then
         Padded (Digest_160'Range) := Hash (Key);
      elsif Key'Length > 0 then
         Padded (0 .. Key'Length - 1) := Key;
      end if;
      for I in Block'Range loop
         Block (I) := Padded (I) xor 16#36#;
      end loop;
      Compress (Result.Inner, Block);
      for I in Block'Range loop
         Block (I) := Padded (I) xor 16#5C#;
      end loop;
      Compress (Result.Outer, Block);
      return Result;
   end Prepare;

   function MAC (Key : Key_State; Message : SMB.Bytes) return Digest_160 is
     (Finish (Key.Outer, Block_Size, Finish (Key.Inner, Block_Size, Message)))
   with Pre => Message'Length <= Maximum_Input;

   function HMAC (Key, Message : SMB.Bytes) return Digest_160 is
     (MAC (Prepare (Key), Message));

   procedure PBKDF2
     (Password, Salt : SMB.Bytes;
      Iterations : Positive;
      Key : out SMB.Bytes)
   is
      State : constant Key_State := Prepare (Password);
      --  The salt and the number of the output block, 32 bits big-endian.
      First : SMB.Bytes (0 .. Maximum_Salt + 3) := (others => 0);
      Last : constant Natural := Salt'Length + 3;
   begin
      Key := (others => 0);
      if Salt'Length > 0 then
         First (0 .. Salt'Length - 1) := Salt;
      end if;
      for Number in 1 .. (Key'Length + 19) / 20 loop
         First (Last) := SMB.Byte (Number);
         declare
            U : Digest_160 := MAC (State, First (0 .. Last));
            Sum : Digest_160 := U;
            Done : constant Natural := 20 * (Number - 1);
         begin
            for J in 2 .. Iterations loop
               U := MAC (State, U);
               for I in Sum'Range loop
                  Sum (I) := Sum (I) xor U (I);
               end loop;
            end loop;
            for I in Done .. Natural'Min (Done + 19, Key'Length - 1) loop
               Key (Key'First + I) := Sum (I - Done);
            end loop;
         end;
      end loop;
   end PBKDF2;
end SMB.SHA1;
