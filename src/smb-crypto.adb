pragma Ada_2022;  --  A caller's build may set Ada 2012.

with SMB.Spec.MD5.Lemmas;
with SMB.Spec.SHA2.Lemmas;

package body SMB.Crypto is
   pragma SPARK_Mode (On);
   package SHA2 renames SMB.Spec.SHA2;
   package SHA2_Lemmas renames SMB.Spec.SHA2.Lemmas;
   package MD5_Spec renames SMB.Spec.MD5;
   package MD5_Lemmas renames SMB.Spec.MD5.Lemmas;
   package MD4_Spec renames SMB.Spec.MD4;
   use type SHA2.Words_32;
   use type SHA2.Working_32;
   use type SHA2.State_256;
   use type SHA2.Words_64;
   use type SHA2.Working_64;
   use type MD5_Spec.Buffer;
   use type MD5_Spec.State;
   subtype U32 is Interfaces.Unsigned_32;
   subtype U64 is Interfaces.Unsigned_64;
   use type SMB.Byte;
   use type U32;
   use type U64;

   type Word_Array is array (Natural range <>) of U32;
   type Block_Words is array (Natural range 0 .. 15) of U32;
   type Round_Constants is array (Natural range <>) of U32;
   subtype Shift_Count is Natural range 0 .. 31;
   type Round_Shifts is array (Natural range <>) of Shift_Count;

   function Rol (Value : U32; Amount : Shift_Count) return U32 is
     (Interfaces.Shift_Left (Value, Amount)
      or Interfaces.Shift_Right (Value, 32 - Amount));

   function Ror (Value : U32; Amount : Shift_Count) return U32 is
     (Interfaces.Shift_Right (Value, Amount)
      or Interfaces.Shift_Left (Value, 32 - Amount));

   --  MD5's definitions unfolded once, the code's word indices and shifts
   --  against the RFC's tables and the specification's bytes (one case
   --  each), as SHA-256's above.
   pragma Assertion_Policy (Ghost => Ignore);

   procedure Lemma_MD5_Operations_Start
     (V : MD5_Spec.Buffer; B : MD5_Spec.Block)
   with Ghost, Global => null,
     Post => MD5_Spec.Operations (V, B, 0) = V;

   procedure Lemma_MD5_Operations_Start
     (V : MD5_Spec.Buffer; B : MD5_Spec.Block) is null;

   procedure Lemma_MD5_Operations_Step
     (V : MD5_Spec.Buffer; B : MD5_Spec.Block; N : Natural)
   with Ghost, Global => null,
     Pre => N in 1 .. 64,
     Post => MD5_Spec.Operations (V, B, N) =
       MD5_Spec.Operation
         (MD5_Spec.Operations (V, B, N - 1), N - 1,
          MD5_Spec.Block_Word (B, MD5_Spec.K_Index (N - 1)));

   procedure Lemma_MD5_Operations_Step
     (V : MD5_Spec.Buffer; B : MD5_Spec.Block; N : Natural) is null;

   --  RFC 1321's word for each operation, as the code computes it.
   procedure Lemma_MD5_Index (I : Natural)
   with Ghost, Global => null,
     Pre => I < 64,
     Post => MD5_Spec.K_Index (I) =
       (if I < 16 then I
        elsif I < 32 then (5 * I + 1) mod 16
        elsif I < 48 then (3 * I + 5) mod 16
        else (7 * I) mod 16);

   procedure Lemma_MD5_Index (I : Natural) is
   begin
      case I is
         when 0 =>
            null;
         when 1 =>
            null;
         when 2 =>
            null;
         when 3 =>
            null;
         when 4 =>
            null;
         when 5 =>
            null;
         when 6 =>
            null;
         when 7 =>
            null;
         when 8 =>
            null;
         when 9 =>
            null;
         when 10 =>
            null;
         when 11 =>
            null;
         when 12 =>
            null;
         when 13 =>
            null;
         when 14 =>
            null;
         when 15 =>
            null;
         when 16 =>
            null;
         when 17 =>
            null;
         when 18 =>
            null;
         when 19 =>
            null;
         when 20 =>
            null;
         when 21 =>
            null;
         when 22 =>
            null;
         when 23 =>
            null;
         when 24 =>
            null;
         when 25 =>
            null;
         when 26 =>
            null;
         when 27 =>
            null;
         when 28 =>
            null;
         when 29 =>
            null;
         when 30 =>
            null;
         when 31 =>
            null;
         when 32 =>
            null;
         when 33 =>
            null;
         when 34 =>
            null;
         when 35 =>
            null;
         when 36 =>
            null;
         when 37 =>
            null;
         when 38 =>
            null;
         when 39 =>
            null;
         when 40 =>
            null;
         when 41 =>
            null;
         when 42 =>
            null;
         when 43 =>
            null;
         when 44 =>
            null;
         when 45 =>
            null;
         when 46 =>
            null;
         when 47 =>
            null;
         when 48 =>
            null;
         when 49 =>
            null;
         when 50 =>
            null;
         when 51 =>
            null;
         when 52 =>
            null;
         when 53 =>
            null;
         when 54 =>
            null;
         when 55 =>
            null;
         when 56 =>
            null;
         when 57 =>
            null;
         when 58 =>
            null;
         when 59 =>
            null;
         when 60 =>
            null;
         when 61 =>
            null;
         when 62 =>
            null;
         when 63 =>
            null;
         when others =>
            null;
      end case;
   end Lemma_MD5_Index;

   procedure Lemma_LE_Length_Byte (Bits : U64; Length : Natural; I : Natural)
   with Ghost, Global => null,
     Pre => Length <= Maximum_Hash_Input and then Bits = U64 (Length) * 8
       and then I < 8,
     Post => SMB.Byte (Interfaces.Shift_Right (Bits, I * 8) and 16#FF#) =
       MD5_Spec.Length_Byte (Length, I);

   procedure Lemma_LE_Length_Byte (Bits : U64; Length : Natural; I : Natural)
   is
   begin
      case I is
         when 0 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (Bits, 0) and 16#FF#) =
                 MD5_Spec.Length_Byte (Length, 0));
         when 1 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (Bits, 8) and 16#FF#) =
                 MD5_Spec.Length_Byte (Length, 1));
         when 2 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (Bits, 16) and 16#FF#) =
                 MD5_Spec.Length_Byte (Length, 2));
         when 3 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (Bits, 24) and 16#FF#) =
                 MD5_Spec.Length_Byte (Length, 3));
         when 4 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (Bits, 32) and 16#FF#) =
                 MD5_Spec.Length_Byte (Length, 4));
         when 5 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (Bits, 40) and 16#FF#) =
                 MD5_Spec.Length_Byte (Length, 5));
         when 6 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (Bits, 48) and 16#FF#) =
                 MD5_Spec.Length_Byte (Length, 6));
         when 7 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (Bits, 56) and 16#FF#) =
                 MD5_Spec.Length_Byte (Length, 7));
         when others =>
            null;
      end case;
   end Lemma_LE_Length_Byte;

   procedure Lemma_LE_Word_Byte (X : U32; J : Natural)
   with Ghost, Global => null,
     Pre => J < 4,
     Post => SMB.Byte (Interfaces.Shift_Right (X, J * 8) and 16#FF#) =
       MD5_Spec.Word_Byte (X, J);

   procedure Lemma_LE_Word_Byte (X : U32; J : Natural) is
   begin
      case J is
         when 0 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (X, 0) and 16#FF#) =
                 MD5_Spec.Word_Byte (X, 0));
         when 1 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (X, 8) and 16#FF#) =
                 MD5_Spec.Word_Byte (X, 1));
         when 2 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (X, 16) and 16#FF#) =
                 MD5_Spec.Word_Byte (X, 2));
         when 3 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (X, 24) and 16#FF#) =
                 MD5_Spec.Word_Byte (X, 3));
         when others =>
            null;
      end case;
   end Lemma_LE_Word_Byte;

   procedure Lemma_LE_Word (X : U32)
   with Ghost, Global => null,
     Post =>
       (for all J in 0 .. 3 =>
          SMB.Byte (Interfaces.Shift_Right (X, J * 8) and 16#FF#) =
            MD5_Spec.Word_Byte (X, J));

   procedure Lemma_LE_Word (X : U32) is
   begin
      Lemma_LE_Word_Byte (X, 0);
      Lemma_LE_Word_Byte (X, 1);
      Lemma_LE_Word_Byte (X, 2);
      Lemma_LE_Word_Byte (X, 3);
   end Lemma_LE_Word;

   --  3.5's digest, from its sixteen bytes; alone, where the same goal
   --  took 233k steps in MD5_Finish.
   procedure Lemma_MD5_Digest (D : MD5_Spec.Digest; V : MD5_Spec.Buffer)
   with Ghost, Global => null,
     Pre =>
       (for all J in 0 .. 3 =>
          D (J) = MD5_Spec.Word_Byte (V.A, J)
          and then D (4 + J) = MD5_Spec.Word_Byte (V.B, J)
          and then D (8 + J) = MD5_Spec.Word_Byte (V.C, J)
          and then D (12 + J) = MD5_Spec.Word_Byte (V.D, J)),
     Post => D = MD5_Spec.Digest_Of (V);

   procedure Lemma_MD5_Digest (D : MD5_Spec.Digest; V : MD5_Spec.Buffer)
   is null;

   procedure Lemma_MD5_Final
     (Before, After : MD5_Spec.Buffer;
      B : MD5_Spec.Block;
      V : MD5_Spec.Buffer)
   with Ghost, Global => null,
     Pre => V = MD5_Spec.Operations (Before, B, 64)
       and then After.A = Before.A + V.A and then After.B = Before.B + V.B
       and then After.C = Before.C + V.C and then After.D = Before.D + V.D,
     Post => After = MD5_Spec.Compress (Before, B);

   procedure Lemma_MD5_Final
     (Before, After : MD5_Spec.Buffer;
      B : MD5_Spec.Block;
      V : MD5_Spec.Buffer) is null;

   pragma Assertion_Policy (Ghost => Check);

   function Padded_Length (Length : Natural) return Natural
     with Pre => Length <= Maximum_Hash_Input,
       Post => Padded_Length'Result >= Length + 9
         and then Padded_Length'Result <= Length + 72
         and then Padded_Length'Result mod 64 = 0
         and then Padded_Length'Result = MD5_Spec.Padded_Length (Length);

   function Padded_Length (Length : Natural) return Natural is
      pragma Assertion_Policy (Assert => Ignore);
   begin
      pragma Assert
        (if Length mod 64 <= 55
         then MD5_Spec.Zero_Bytes (Length) = 55 - Length mod 64
         else MD5_Spec.Zero_Bytes (Length) = 119 - Length mod 64);
      return ((Length + 72) / 64) * 64;
   end Padded_Length;

   --  MD4 padding: the message, 16#80#, zeros, and the bit length in
   --  little-endian order.
   function Padded (Message : SMB.Bytes) return SMB.Bytes
     with Pre => Message'Length <= Maximum_Hash_Input,
       Post => Padded'Result'First = 0
         and then Padded'Result'Length = Padded_Length (Message'Length)
         and then
           (for all I in Padded'Result'Range =>
              Padded'Result (I) = MD5_Spec.Padded_Byte (Message, I));

   function Padded (Message : SMB.Bytes) return SMB.Bytes is
      pragma Assertion_Policy (Assert => Ignore, Loop_Invariant => Ignore);
      Length : constant Natural := Message'Length;
      Total  : constant Natural := Padded_Length (Length);
      Result : SMB.Bytes (0 .. Total - 1) := (others => 0);
      Bits   : constant U64 := U64 (Length) * 8;
   begin
      if Length > 0 then
         Result (0 .. Length - 1) := Message;
      end if;
      Result (Length) := 16#80#;
      --  Proof steps only (they would read the whole message on each run).
      pragma Assert
        (for all I in 0 .. Total - 9 =>
           Result (I) = MD5_Spec.Padded_Byte (Message, I));
      for I in 0 .. 7 loop
         Result (Total - 8 + I) :=
           SMB.Byte (Interfaces.Shift_Right (Bits, I * 8) and 16#FF#);
         declare
            pragma Assertion_Policy (Ghost => Ignore);
         begin
            Lemma_LE_Length_Byte (Bits, Length, I);
         end;
         pragma Loop_Invariant
           (for all J in 0 .. Total - 8 + I =>
              Result (J) = MD5_Spec.Padded_Byte (Message, J));
      end loop;
      return Result;
   end Padded;

   --  The little-endian word at Offset, as RFC 1320 and 1321 read one.
   function Get_Le (Data : SMB.Bytes; Offset : Natural) return U32
     with Pre => Data'Length <= Maximum_Hash_Input + 72
       and then Offset <= Data'Length and then Data'Length - Offset >= 4,
       Post => Get_Le'Result =
         U32 (Data (Data'First + Offset))
         + U32 (Data (Data'First + Offset + 1)) * 2 ** 8
         + U32 (Data (Data'First + Offset + 2)) * 2 ** 16
         + U32 (Data (Data'First + Offset + 3)) * 2 ** 24;

   function Get_Le (Data : SMB.Bytes; Offset : Natural) return U32 is
   begin
      return U32 (Data (Data'First + Offset))
        or Interfaces.Shift_Left (U32 (Data (Data'First + Offset + 1)), 8)
        or Interfaces.Shift_Left (U32 (Data (Data'First + Offset + 2)), 16)
        or Interfaces.Shift_Left (U32 (Data (Data'First + Offset + 3)), 24);
   end Get_Le;

   procedure Store_Le (Data : in out SMB.Bytes; Offset : Natural; Value : U32)
     with Pre => Data'Length <= Maximum_Hash_Input + 72
       and then Offset <= Data'Length and then Data'Length - Offset >= 4,
       Post =>
         (for all I in 0 .. 3 =>
            Data (Data'First + Offset + I) =
              SMB.Byte (Interfaces.Shift_Right (Value, I * 8) and 16#FF#))
         and then
           (for all I in Data'Range =>
              (if I - Data'First not in Offset .. Offset + 3
               then Data (I) = Data'Old (I)));

   procedure Store_Le (Data : in out SMB.Bytes; Offset : Natural; Value : U32) is
      --  The invariants are steps of the proof only.
      pragma Assertion_Policy (Loop_Invariant => Ignore);
   begin
      for I in 0 .. 3 loop
         Data (Data'First + Offset + I) :=
           SMB.Byte (Interfaces.Shift_Right (Value, I * 8) and 16#FF#);
         pragma Loop_Invariant
           (for all J in 0 .. I =>
              Data (Data'First + Offset + J) =
                SMB.Byte (Interfaces.Shift_Right (Value, J * 8) and 16#FF#));
         pragma Loop_Invariant
           (for all J in Data'Range =>
              (if J - Data'First not in Offset .. Offset + 3
               then Data (J) = Data'Loop_Entry (J)));
      end loop;
   end Store_Le;

   --  MD4's definitions unfolded once, and its word indices against RFC
   --  1320's table.
   pragma Assertion_Policy (Ghost => Ignore);

   procedure Lemma_MD4_Operations_Start
     (V : MD5_Spec.Buffer; B : MD5_Spec.Block)
   with Ghost, Global => null,
     Post => MD4_Spec.Operations (V, B, 0) = V;

   procedure Lemma_MD4_Operations_Start
     (V : MD5_Spec.Buffer; B : MD5_Spec.Block) is null;

   procedure Lemma_MD4_Operations_Step
     (V : MD5_Spec.Buffer; B : MD5_Spec.Block; N : Natural)
   with Ghost, Global => null,
     Pre => N in 1 .. 48,
     Post => MD4_Spec.Operations (V, B, N) =
       MD4_Spec.Operation
         (MD4_Spec.Operations (V, B, N - 1), N - 1,
          MD5_Spec.Block_Word (B, MD4_Spec.K_Index (N - 1)));

   procedure Lemma_MD4_Operations_Step
     (V : MD5_Spec.Buffer; B : MD5_Spec.Block; N : Natural) is null;

   procedure Lemma_MD4_Final
     (Before, After : MD5_Spec.Buffer;
      B : MD5_Spec.Block;
      V : MD5_Spec.Buffer)
   with Ghost, Global => null,
     Pre => V = MD4_Spec.Operations (Before, B, 48)
       and then After.A = V.A + Before.A and then After.B = V.B + Before.B
       and then After.C = V.C + Before.C and then After.D = V.D + Before.D,
     Post => After = MD4_Spec.Compress (Before, B);

   procedure Lemma_MD4_Final
     (Before, After : MD5_Spec.Buffer;
      B : MD5_Spec.Block;
      V : MD5_Spec.Buffer) is null;

   procedure Lemma_MD4_Blocks_Step (Message : SMB.Bytes; N : Natural)
   with Ghost, Global => null,
     Pre => Message'Length <= MD5_Spec.Maximum_Length
       and then N in 1 .. MD5_Spec.Padded_Length (Message'Length) / 64,
     Post => MD4_Spec.Hash_Blocks (Message, N) =
       MD4_Spec.Compress
         (MD4_Spec.Hash_Blocks (Message, N - 1),
          MD5_Spec.Padded_Block (Message, N - 1));

   procedure Lemma_MD4_Blocks_Step (Message : SMB.Bytes; N : Natural)
   is null;

   procedure Lemma_MD4_Blocks_Start (Message : SMB.Bytes)
   with Ghost, Global => null,
     Pre => Message'Length <= MD5_Spec.Maximum_Length,
     Post => MD4_Spec.Hash_Blocks (Message, 0) = MD5_Spec.Initial;

   procedure Lemma_MD4_Blocks_Start (Message : SMB.Bytes) is null;

   pragma Assertion_Policy (Ghost => Check);

   function MD4 (Message : SMB.Bytes) return Digest_128 is
      --  The proof's steps: the buffer against the specification block by
      --  block and operation by operation; none of them runs.
      pragma Assertion_Policy (Loop_Invariant => Ignore, Assert => Ignore);
      Input : constant SMB.Bytes := Padded (Message);
      A, B, C, D : U32;
      AA, BB, CC, DD : U32;
      F1 : constant Round_Shifts (0 .. 15) :=
        (3, 7, 11, 19, 3, 7, 11, 19, 3, 7, 11, 19, 3, 7, 11, 19);
      F2 : constant Round_Shifts (0 .. 15) :=
        (3, 5, 9, 13, 3, 5, 9, 13, 3, 5, 9, 13, 3, 5, 9, 13);
      F3 : constant Round_Shifts (0 .. 15) :=
        (3, 9, 11, 15, 3, 9, 11, 15, 3, 9, 11, 15, 3, 9, 11, 15);
      Orders_2 : constant Round_Shifts (0 .. 15) :=
        (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15);
      Orders_3 : constant Round_Shifts (0 .. 15) :=
        (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15);
      State : Digest_128 := (others => 0);
   begin
      A := 16#67452301#;
      B := 16#EFCDAB89#;
      C := 16#98BADCFE#;
      D := 16#10325476#;
      declare
         pragma Assertion_Policy (Ghost => Ignore);
      begin
         Lemma_MD4_Blocks_Start (Message);
      end;
      for Block in 0 .. Input'Length / 64 - 1 loop
         pragma Loop_Invariant
           (MD5_Spec.Buffer'(A, B, C, D) =
              MD4_Spec.Hash_Blocks (Message, Block));
         declare
            pragma Assertion_Policy (Ghost => Ignore);
            PB : constant MD5_Spec.Block :=
              MD5_Spec.Padded_Block (Message, Block)
            with Ghost;
            V0 : constant MD5_Spec.Buffer := (A, B, C, D) with Ghost;
            X : Block_Words := (others => 0);
            function F (X1, X2, X3 : U32) return U32 is
              ((X1 and X2) or ((not X1) and X3));
            function G (X1, X2, X3 : U32) return U32 is
              ((X1 and X2) or (X1 and X3) or (X2 and X3));
            function H (X1, X2, X3 : U32) return U32 is (X1 xor X2 xor X3);
            T : U32;
            Index : Natural;
         begin
            for I in X'Range loop
               X (I) := Get_Le (Input, Block * 64 + I * 4);
               pragma Loop_Invariant
                 (for all J in 0 .. I => X (J) = MD5_Spec.Block_Word (PB, J));
            end loop;
            AA := A; BB := B; CC := C; DD := D;
            Lemma_MD4_Operations_Start (V0, PB);
            for I in 0 .. 15 loop
               pragma Loop_Invariant
                 (MD5_Spec.Buffer'(A, B, C, D) =
                    MD4_Spec.Operations (V0, PB, I));
               pragma Assert
                 (MD4_Spec.K_Index (I) = I and then F1 (I) = MD4_Spec.Shift (I));
               pragma Assert
                 (Rol (A + F (B, C, D) + X (I), F1 (I)) =
                    MD5_Spec.Rotate_Left
                      (A + MD4_Spec.Round_Value (I, B, C, D)
                       + MD5_Spec.Block_Word (PB, MD4_Spec.K_Index (I)),
                       MD4_Spec.Shift (I)));
               Lemma_MD4_Operations_Step (V0, PB, I + 1);
               T := Rol (A + F (B, C, D) + X (I), F1 (I));
               pragma Assert
                 (T =
                    MD5_Spec.Rotate_Left
                      (A + MD4_Spec.Round_Value (I, B, C, D)
                       + MD5_Spec.Block_Word (PB, MD4_Spec.K_Index (I)),
                       MD4_Spec.Shift (I)));
               A := D; D := C; C := B; B := T;
               pragma Assert
                 (MD5_Spec.Buffer'(A, B, C, D) =
                    MD4_Spec.Operations (V0, PB, I + 1));
            end loop;
            for I in 0 .. 15 loop
               pragma Loop_Invariant
                 (MD5_Spec.Buffer'(A, B, C, D) =
                    MD4_Spec.Operations (V0, PB, 16 + I));
               Index := Orders_2 (I);
               pragma Assert
                 (Index = MD4_Spec.K_Index (16 + I)
                  and then F2 (I) = MD4_Spec.Shift (16 + I));
               declare
                  Sum : constant U32 := A + G (B, C, D) + X (Index) + 16#5A827999#
                  with Ghost;
               begin
                  pragma Assert
                    (Sum =
                       A + MD4_Spec.Round_Value (16 + I, B, C, D)
                       + MD5_Spec.Block_Word (PB, MD4_Spec.K_Index (16 + I)));
                  pragma Assert
                    (Rol (Sum, F2 (I)) =
                       MD5_Spec.Rotate_Left (Sum, MD4_Spec.Shift (16 + I)));
               end;
               Lemma_MD4_Operations_Step (V0, PB, 16 + I + 1);
               T := Rol (A + G (B, C, D) + X (Index) + 16#5A827999#, F2 (I));
               pragma Assert
                 (T =
                    MD5_Spec.Rotate_Left
                      (A + MD4_Spec.Round_Value (16 + I, B, C, D)
                       + MD5_Spec.Block_Word (PB, MD4_Spec.K_Index (16 + I)),
                       MD4_Spec.Shift (16 + I)));
               A := D; D := C; C := B; B := T;
               pragma Assert
                 (MD5_Spec.Buffer'(A, B, C, D) =
                    MD4_Spec.Operations (V0, PB, 16 + I + 1));
            end loop;
            for I in 0 .. 15 loop
               pragma Loop_Invariant
                 (MD5_Spec.Buffer'(A, B, C, D) =
                    MD4_Spec.Operations (V0, PB, 32 + I));
               Index := Orders_3 (I);
               pragma Assert
                 (Index = MD4_Spec.K_Index (32 + I)
                  and then F3 (I) = MD4_Spec.Shift (32 + I));
               declare
                  Sum : constant U32 := A + H (B, C, D) + X (Index) + 16#6ED9EBA1#
                  with Ghost;
               begin
                  pragma Assert
                    (Sum =
                       A + MD4_Spec.Round_Value (32 + I, B, C, D)
                       + MD5_Spec.Block_Word (PB, MD4_Spec.K_Index (32 + I)));
                  pragma Assert
                    (Rol (Sum, F3 (I)) =
                       MD5_Spec.Rotate_Left (Sum, MD4_Spec.Shift (32 + I)));
               end;
               Lemma_MD4_Operations_Step (V0, PB, 32 + I + 1);
               T := Rol (A + H (B, C, D) + X (Index) + 16#6ED9EBA1#, F3 (I));
               pragma Assert
                 (T =
                    MD5_Spec.Rotate_Left
                      (A + MD4_Spec.Round_Value (32 + I, B, C, D)
                       + MD5_Spec.Block_Word (PB, MD4_Spec.K_Index (32 + I)),
                       MD4_Spec.Shift (32 + I)));
               A := D; D := C; C := B; B := T;
               pragma Assert
                 (MD5_Spec.Buffer'(A, B, C, D) =
                    MD4_Spec.Operations (V0, PB, 32 + I + 1));
            end loop;
            declare
               V48 : constant MD5_Spec.Buffer := (A, B, C, D) with Ghost;
            begin
               A := A + AA; B := B + BB; C := C + CC; D := D + DD;
               Lemma_MD4_Final (V0, (A, B, C, D), PB, V48);
            end;
            Lemma_MD4_Blocks_Step (Message, Block + 1);
         end;
         pragma Assert
           (MD5_Spec.Buffer'(A, B, C, D) =
              MD4_Spec.Hash_Blocks (Message, Block + 1));
      end loop;
      declare
         pragma Assertion_Policy (Ghost => Ignore);
      begin
         Lemma_LE_Word (A);
         Lemma_LE_Word (B);
         Lemma_LE_Word (C);
         Lemma_LE_Word (D);
      end;
      Store_Le (State, 0, A);
      pragma Assert
        (for all J in 0 .. 3 => State (J) = MD5_Spec.Word_Byte (A, J));
      Store_Le (State, 4, B);
      pragma Assert
        (for all J in 0 .. 3 =>
           State (J) = MD5_Spec.Word_Byte (A, J)
           and then State (4 + J) = MD5_Spec.Word_Byte (B, J));
      Store_Le (State, 8, C);
      pragma Assert
        (for all J in 0 .. 3 =>
           State (J) = MD5_Spec.Word_Byte (A, J)
           and then State (4 + J) = MD5_Spec.Word_Byte (B, J)
           and then State (8 + J) = MD5_Spec.Word_Byte (C, J));
      Store_Le (State, 12, D);
      pragma Assert
        (for all J in 0 .. 3 =>
           State (J) = MD5_Spec.Word_Byte (A, J)
           and then State (4 + J) = MD5_Spec.Word_Byte (B, J)
           and then State (8 + J) = MD5_Spec.Word_Byte (C, J)
           and then State (12 + J) = MD5_Spec.Word_Byte (D, J));
      declare
         pragma Assertion_Policy (Ghost => Ignore);
      begin
         Lemma_MD5_Digest (State, (A, B, C, D));
      end;
      return State;
   end MD4;

   SHA256_K : constant Round_Constants (0 .. 63) :=
     (16#428A2F98#, 16#71374491#, 16#B5C0FBCF#, 16#E9B5DBA5#,
      16#3956C25B#, 16#59F111F1#, 16#923F82A4#, 16#AB1C5ED5#,
      16#D807AA98#, 16#12835B01#, 16#243185BE#, 16#550C7DC3#,
      16#72BE5D74#, 16#80DEB1FE#, 16#9BDC06A7#, 16#C19BF174#,
      16#E49B69C1#, 16#EFBE4786#, 16#0FC19DC6#, 16#240CA1CC#,
      16#2DE92C6F#, 16#4A7484AA#, 16#5CB0A9DC#, 16#76F988DA#,
      16#983E5152#, 16#A831C66D#, 16#B00327C8#, 16#BF597FC7#,
      16#C6E00BF3#, 16#D5A79147#, 16#06CA6351#, 16#14292967#,
      16#27B70A85#, 16#2E1B2138#, 16#4D2C6DFC#, 16#53380D13#,
      16#650A7354#, 16#766A0ABB#, 16#81C2C92E#, 16#92722C85#,
      16#A2BFE8A1#, 16#A81A664B#, 16#C24B8B70#, 16#C76C51A3#,
      16#D192E819#, 16#D6990624#, 16#F40E3585#, 16#106AA070#,
      16#19A4C116#, 16#1E376C08#, 16#2748774C#, 16#34B0BCB5#,
      16#391C0CB3#, 16#4ED8AA4A#, 16#5B9CCA4F#, 16#682E6FF3#,
      16#748F82EE#, 16#78A5636F#, 16#84C87814#, 16#8CC70208#,
      16#90BEFFFA#, 16#A4506CEB#, 16#BEF9A3F7#, 16#C67178F2#);
   SHA256_IV : constant Hash_State :=
     (16#6A09E667#, 16#BB67AE85#, 16#3C6EF372#, 16#A54FF53A#,
      16#510E527F#, 16#9B05688C#, 16#1F83D9AB#, 16#5BE0CD19#);

   subtype Block_Bytes is SMB.Bytes (0 .. 63);

   --  From here on, the postconditions state results as the specifications
   --  compute them (SMB.Spec.SHA2), whose schedule and rounds recurse, and
   --  the stack check rejects recursion reachable from SMB.Client in every
   --  build. GNATprove proves them, and no build runs them;
   --  tests/spec_test.adb runs the specifications on published vectors.
   pragma Assertion_Policy (Post => Ignore);

   --  The specification's definitions unfolded once (Compress_256's after
   --  the loops). Proved here, each in its own context: in a loop's, among
   --  the facts about the code, the provers do not find the unfolding. Only
   --  ignored code calls them, and no build compiles them.
   pragma Assertion_Policy (Ghost => Ignore);

   procedure Lemma_Schedule_Start (Block : SHA2.Block_256)
   with Ghost, Global => null,
     Post => SHA2.Schedule_Prefix_256 (Block, 16) =
       (for J in SHA2.Schedule_256'Range =>
          (if J < 16 then SHA2.Block_Word (Block, J) else 0));

   procedure Lemma_Schedule_Start (Block : SHA2.Block_256) is null;

   procedure Lemma_Schedule_Step (Block : SHA2.Block_256; T : Natural)
   with Ghost, Global => null,
     Pre => T in 17 .. 64,
     Post =>
       (declare
           W : constant SHA2.Schedule_256 :=
             SHA2.Schedule_Prefix_256 (Block, T - 1);
        begin
           (for all J in SHA2.Schedule_256'Range =>
              SHA2.Schedule_Prefix_256 (Block, T) (J) =
                (if J = T - 1
                 then SHA2.Small_Sigma_1 (W (T - 3)) + W (T - 8)
                      + SHA2.Small_Sigma_0 (W (T - 16)) + W (T - 17)
                 else W (J))));

   procedure Lemma_Schedule_Step (Block : SHA2.Block_256; T : Natural)
   is null;

   procedure Lemma_Rounds_Start
     (H : SHA2.Hash_Value_256; W : SHA2.Schedule_256)
   with Ghost, Global => null,
     Post => SHA2.Rounds_256 (H, W, 0) =
       (H (0), H (1), H (2), H (3), H (4), H (5), H (6), H (7));

   procedure Lemma_Rounds_Start
     (H : SHA2.Hash_Value_256; W : SHA2.Schedule_256) is null;

   procedure Lemma_Rounds_Step
     (H : SHA2.Hash_Value_256; W : SHA2.Schedule_256; T : Natural)
   with Ghost, Global => null,
     Pre => T in 1 .. 64,
     Post => SHA2.Rounds_256 (H, W, T) =
       SHA2.Round_256
         (SHA2.Rounds_256 (H, W, T - 1), SHA2.K_256 (T - 1), W (T - 1));

   procedure Lemma_Rounds_Step
     (H : SHA2.Hash_Value_256; W : SHA2.Schedule_256; T : Natural) is null;

   --  6.2.2 step 4, from the working variables after the 64 rounds.
   procedure Lemma_Compress
     (H : SHA2.Hash_Value_256; Block : SHA2.Block_256; V : SHA2.Working_32)
   with Ghost, Global => null,
     Pre => V = SHA2.Rounds_256 (H, SHA2.Message_Schedule_256 (Block), 64),
     Post => SHA2.Compress_256 (H, Block) =
       (V.A + H (0), V.B + H (1), V.C + H (2), V.D + H (3),
        V.E + H (4), V.F + H (5), V.G + H (6), V.H + H (7));

   procedure Lemma_Compress
     (H : SHA2.Hash_Value_256; Block : SHA2.Block_256; V : SHA2.Working_32)
   is null;

   --  The code's shifts give the specification's bytes, which it states
   --  as quotients: one case per byte, where each shift is by a constant.
   procedure Lemma_Length_Byte (Bits : U64; Length : Natural; I : Natural)
   with Ghost, Global => null,
     Pre => Length <= Maximum_Hash_Input and then Bits = U64 (Length) * 8
       and then I < 8,
     Post => SMB.Byte (Interfaces.Shift_Right (Bits, (7 - I) * 8) and 16#FF#)
       = SHA2.Length_Byte (Length, I);

   procedure Lemma_Length_Byte (Bits : U64; Length : Natural; I : Natural) is
   begin
      case I is
         when 0 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (Bits, 56) and 16#FF#) =
                 SHA2.Length_Byte (Length, 0));
         when 1 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (Bits, 48) and 16#FF#) =
                 SHA2.Length_Byte (Length, 1));
         when 2 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (Bits, 40) and 16#FF#) =
                 SHA2.Length_Byte (Length, 2));
         when 3 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (Bits, 32) and 16#FF#) =
                 SHA2.Length_Byte (Length, 3));
         when 4 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (Bits, 24) and 16#FF#) =
                 SHA2.Length_Byte (Length, 4));
         when 5 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (Bits, 16) and 16#FF#) =
                 SHA2.Length_Byte (Length, 5));
         when 6 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (Bits, 8) and 16#FF#) =
                 SHA2.Length_Byte (Length, 6));
         when 7 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (Bits, 0) and 16#FF#) =
                 SHA2.Length_Byte (Length, 7));
         when others =>
            null;
      end case;
   end Lemma_Length_Byte;

   procedure Lemma_Word_Byte (X : U32; J : Natural)
   with Ghost, Global => null,
     Pre => J < 4,
     Post => SMB.Byte (Interfaces.Shift_Right (X, (3 - J) * 8) and 16#FF#) =
       SHA2.Word_Byte (X, J);

   procedure Lemma_Word_Byte (X : U32; J : Natural) is
   begin
      case J is
         when 0 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (X, 24) and 16#FF#) =
                 SHA2.Word_Byte (X, 0));
         when 1 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (X, 16) and 16#FF#) =
                 SHA2.Word_Byte (X, 1));
         when 2 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (X, 8) and 16#FF#) =
                 SHA2.Word_Byte (X, 2));
         when 3 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (X, 0) and 16#FF#) =
                 SHA2.Word_Byte (X, 3));
         when others =>
            null;
      end case;
   end Lemma_Word_Byte;

   pragma Assertion_Policy (Ghost => Check);

   --  FIPS 180-4 6.2.2, for one block.
   procedure SHA256_Compress (H : in out Hash_State; Block : Block_Bytes)
     with Global => null,
       Post => SHA2.Hash_Value_256 (H) =
         SHA2.Compress_256 (SHA2.Hash_Value_256 (H'Old), Block)
   is
      --  The invariants recompute the specification's schedule and rounds,
      --  and the assertions are steps of the proof: none of them runs.
      pragma Assertion_Policy (Loop_Invariant => Ignore, Assert => Ignore);
      W : Word_Array (0 .. 63) := (others => 0);
   begin
      for I in 0 .. 15 loop
         W (I) := Interfaces.Shift_Left (U32 (Block (I * 4)), 24)
           or Interfaces.Shift_Left (U32 (Block (I * 4 + 1)), 16)
           or Interfaces.Shift_Left (U32 (Block (I * 4 + 2)), 8)
           or U32 (Block (I * 4 + 3));
         pragma Loop_Invariant
           (for all J in 0 .. I => W (J) = SHA2.Block_Word (Block, J));
         pragma Loop_Invariant (for all J in I + 1 .. 63 => W (J) = 0);
      end loop;
      declare
         pragma Assertion_Policy (Ghost => Ignore);
      begin
         Lemma_Schedule_Start (Block);
      end;
      pragma Assert
        (for all J in W'Range =>
           W (J) = SHA2.Schedule_Prefix_256 (Block, 16) (J));
      for I in 16 .. 63 loop
         declare
            S0 : constant U32 := Ror (W (I - 15), 7)
              xor Ror (W (I - 15), 18)
              xor Interfaces.Shift_Right (W (I - 15), 3);
            S1 : constant U32 := Ror (W (I - 2), 17)
              xor Ror (W (I - 2), 19)
              xor Interfaces.Shift_Right (W (I - 2), 10);
         begin
            pragma Assert (S0 = SHA2.Small_Sigma_0 (W (I - 15)));
            pragma Assert (S1 = SHA2.Small_Sigma_1 (W (I - 2)));
            W (I) := W (I - 16) + S0 + W (I - 7) + S1;
         end;
         pragma Assert
           (W (I) = SHA2.Small_Sigma_1 (W (I - 2)) + W (I - 7)
              + SHA2.Small_Sigma_0 (W (I - 15)) + W (I - 16));
         declare
            pragma Assertion_Policy (Ghost => Ignore);
         begin
            Lemma_Schedule_Step (Block, I + 1);
         end;
         pragma Loop_Invariant
           (for all J in W'Range =>
              W (J) = SHA2.Schedule_Prefix_256 (Block, I + 1) (J));
      end loop;
      --  The rounds below name the schedule as the specification computes
      --  it, which W holds.
      pragma Assert
        (for all J in W'Range =>
           W (J) = SHA2.Message_Schedule_256 (Block) (J));
      declare
         A : U32 := H (0); B : U32 := H (1);
         C : U32 := H (2); D : U32 := H (3);
         E : U32 := H (4); F : U32 := H (5);
         G : U32 := H (6); HH : U32 := H (7);
         T1, T2 : U32;
      begin
         declare
            pragma Assertion_Policy (Ghost => Ignore);
         begin
            Lemma_Rounds_Start
              (SHA2.Hash_Value_256 (H), SHA2.Message_Schedule_256 (Block));
         end;
         for I in 0 .. 63 loop
            pragma Loop_Invariant
              (SHA2.Working_32'(A, B, C, D, E, F, G, HH) =
                 SHA2.Rounds_256
                   (SHA2.Hash_Value_256 (H),
                    SHA2.Message_Schedule_256 (Block), I));
            declare
               pragma Assertion_Policy (Ghost => Ignore);
               Before : constant SHA2.Working_32 := (A, B, C, D, E, F, G, HH)
               with Ghost;
            begin
               T1 := HH + (Ror (E, 6) xor Ror (E, 11) xor Ror (E, 25))
                 + ((E and F) xor ((not E) and G)) + SHA256_K (I) + W (I);
               T2 := (Ror (A, 2) xor Ror (A, 13) xor Ror (A, 22))
                 + ((A and B) xor (A and C) xor (B and C));
               pragma Assert (SHA256_K (I) = SHA2.K_256 (I));
               pragma Assert
                 (T1 = Before.H + SHA2.Big_Sigma_1 (Before.E)
                    + SHA2.Ch (Before.E, Before.F, Before.G)
                    + SHA2.K_256 (I) + W (I));
               pragma Assert
                 (T2 = SHA2.Big_Sigma_0 (Before.A)
                    + SHA2.Maj (Before.A, Before.B, Before.C));
               HH := G; G := F; F := E; E := D + T1;
               D := C; C := B; B := A; A := T1 + T2;
               pragma Assert
                 (SHA2.Working_32'(A, B, C, D, E, F, G, HH) =
                    SHA2.Round_256 (Before, SHA2.K_256 (I), W (I)));
               Lemma_Rounds_Step
                 (SHA2.Hash_Value_256 (H), SHA2.Message_Schedule_256 (Block),
                  I + 1);
            end;
            pragma Assert
              (SHA2.Working_32'(A, B, C, D, E, F, G, HH) =
                 SHA2.Rounds_256
                   (SHA2.Hash_Value_256 (H),
                    SHA2.Message_Schedule_256 (Block), I + 1));
         end loop;
         declare
            pragma Assertion_Policy (Ghost => Ignore);
         begin
            Lemma_Compress
              (SHA2.Hash_Value_256 (H), Block, (A, B, C, D, E, F, G, HH));
         end;
         H (0) := H (0) + A; H (1) := H (1) + B;
         H (2) := H (2) + C; H (3) := H (3) + D;
         H (4) := H (4) + E; H (5) := H (5) + F;
         H (6) := H (6) + G; H (7) := H (7) + HH;
      end;
   end SHA256_Compress;

   --  The context as SMB.Spec.SHA2's model of a message hashed in pieces.
   function SHA256_State (Context : SHA256_Context) return SHA2.State_256 is
     ((H => SHA2.Hash_Value_256 (Context.H),
       Block => Context.Block,
       Used => Context.Used))
   with Ghost;

   procedure SHA256_Start (Context : out SHA256_Context)
     with Post => SHA256_State (Context) = SHA2.Start_256
       and then Context.Total = 0
   is
   begin
      Context :=
        (H => SHA256_IV,
         Block => (others => 0),
         Used => 0,
         Total => 0);
   end SHA256_Start;

   procedure SHA256_Update (Context : in out SHA256_Context; Message : SMB.Bytes)
     with Pre => Message'Length <= Maximum_Hash_Input
       and then Context.Total <= Maximum_Hash_Input - Message'Length,
       Post => SHA256_State (Context) =
           SHA2.Absorb_256 (SHA256_State (Context'Old), Message)
         and then Context.Total = Context.Total'Old + Message'Length
   is
      --  The ghost code and the invariants restate the model; none of them
      --  runs.
      pragma Assertion_Policy
        (Ghost => Ignore, Assert => Ignore, Loop_Invariant => Ignore);
      Start : constant SHA2.State_256 := SHA256_State (Context) with Ghost;
   begin
      SHA2_Lemmas.Lemma_Absorb_None (Start, Message);
      for I in Message'Range loop
         pragma Loop_Invariant (Context.Total = Context.Total'Loop_Entry);
         pragma Loop_Invariant
           (SHA256_State (Context) =
              SHA2.Absorb_Prefix_256 (Start, Message, I - Message'First));
         declare
            Before : constant SHA2.State_256 := SHA256_State (Context)
            with Ghost;
         begin
            Context.Block (Context.Used) := Message (I);
            pragma Assert
              (Context.Block =
                 SHA2.Put_256 (Before.Block, Before.Used, Message (I)));
            if Context.Used = Block_Position'Last then
               SHA256_Compress (Context.H, Context.Block);
               SHA2_Lemmas.Lemma_Compress_Equal
                 (Before.H, Before.H, Context.Block,
                  SHA2.Put_256 (Before.Block, Before.Used, Message (I)));
               Context.Used := 0;
            else
               Context.Used := Context.Used + 1;
            end if;
            pragma Assert
              (SHA256_State (Context) =
                 SHA2.Absorb_Byte_256 (Before, Message (I)));
            SHA2_Lemmas.Lemma_Absorb_Unfold
              (Start, Message, I - Message'First + 1);
            SHA2_Lemmas.Lemma_Absorb_Byte_Equal
              (Before,
               SHA2.Absorb_Prefix_256 (Start, Message, I - Message'First),
               Message (I));
         end;
         pragma Assert
           (SHA256_State (Context) =
              SHA2.Absorb_Prefix_256 (Start, Message, I - Message'First + 1));
      end loop;
      Context.Total := Context.Total + Message'Length;
   end SHA256_Update;

   procedure SHA256_Finish
     (Context : in out SHA256_Context; Digest : out Digest_256)
     with Pre => Context.Total <= Maximum_Hash_Input,
       Post => Digest =
         SHA2.Finish_256 (SHA256_State (Context'Old), Context.Total'Old)
   is
      pragma Assertion_Policy
        (Ghost => Ignore, Assert => Ignore, Loop_Invariant => Ignore);
      S : constant SHA2.State_256 := SHA256_State (Context) with Ghost;
      Bits : constant U64 := U64 (Context.Total) * 8;
   begin
      Context.Block (Context.Used) := 16#80#;
      Context.Block (Context.Used + 1 .. 63) := (others => 0);
      pragma Assert (Context.Block = SHA2.Pad_Block_256 (S));
      if Context.Used >= 56 then
         SHA256_Compress (Context.H, Context.Block);
         SHA2_Lemmas.Lemma_Compress_Equal
           (S.H, S.H, Context.Block, SHA2.Pad_Block_256 (S));
         Context.Block := (others => 0);
      end if;
      pragma Assert
        (SHA2.Hash_Value_256 (Context.H) = SHA2.Before_Length_256 (S));
      for I in 0 .. 7 loop
         Context.Block (56 + I) :=
           SMB.Byte (Interfaces.Shift_Right (Bits, (7 - I) * 8) and 16#FF#);
         Lemma_Length_Byte (Bits, Context.Total, I);
         pragma Loop_Invariant
           (for all J in 0 .. 56 + I =>
              Context.Block (J) =
                SHA2.Length_Block_256 (S, Context.Total) (J));
      end loop;
      pragma Assert
        (Context.Block = SHA2.Length_Block_256 (S, Context.Total));
      declare
         Before : constant SHA2.Hash_Value_256 :=
           SHA2.Hash_Value_256 (Context.H)
         with Ghost;
      begin
         SHA256_Compress (Context.H, Context.Block);
         SHA2_Lemmas.Lemma_Compress_Equal
           (Before, SHA2.Before_Length_256 (S),
            Context.Block, SHA2.Length_Block_256 (S, Context.Total));
      end;
      Digest := (others => 0);
      for I in 0 .. 7 loop
         for J in 0 .. 3 loop
            Digest (I * 4 + J) := SMB.Byte
              (Interfaces.Shift_Right (Context.H (I), (3 - J) * 8) and 16#FF#);
            Lemma_Word_Byte (Context.H (I), J);
            pragma Assert ((I * 4 + J) / 4 = I and then (I * 4 + J) mod 4 = J);
            pragma Loop_Invariant
              (for all K in Digest'Range =>
                 (if K <= I * 4 + J
                  then Digest (K) =
                    SHA2.Word_Byte (Context.H (K / 4), K mod 4)));
         end loop;
         pragma Loop_Invariant
           (for all K in Digest'Range =>
              (if K <= I * 4 + 3
               then Digest (K) =
                 SHA2.Word_Byte (Context.H (K / 4), K mod 4)));
      end loop;
      pragma Assert
        (Digest = SHA2.Digest_Of_256 (SHA2.Hash_Value_256 (Context.H)));
   end SHA256_Finish;

   function SHA256 (Message : SMB.Bytes) return Digest_256 is
      pragma Assertion_Policy (Ghost => Ignore);
      Context : SHA256_Context;
      Digest : Digest_256;
   begin
      SHA256_Start (Context);
      declare
         Start : constant SHA2.State_256 := SHA256_State (Context)
         with Ghost;
      begin
         SHA256_Update (Context, Message);
         SHA2_Lemmas.Lemma_Absorb_Equal
           (Start, SHA2.Start_256, Message, Message'Length);
      end;
      declare
         Absorbed : constant SHA2.State_256 := SHA256_State (Context)
         with Ghost;
      begin
         SHA256_Finish (Context, Digest);
         SHA2_Lemmas.Lemma_Finish_Equal
           (Absorbed, SHA2.Absorb_256 (SHA2.Start_256, Message),
            Message'Length);
      end;
      SHA2_Lemmas.Lemma_Finish (Message);
      return Digest;
   end SHA256;

   type Word64_Array is array (Natural range <>) of U64;
   subtype Shift_Count_64 is Natural range 1 .. 63;

   function Ror64 (Value : U64; Amount : Shift_Count_64) return U64 is
     (Interfaces.Shift_Right (Value, Amount)
      or Interfaces.Shift_Left (Value, 64 - Amount));

   SHA512_K : constant Word64_Array (0 .. 79) :=
     (16#428A2F98D728AE22#, 16#7137449123EF65CD#, 16#B5C0FBCFEC4D3B2F#,
      16#E9B5DBA58189DBBC#, 16#3956C25BF348B538#, 16#59F111F1B605D019#,
      16#923F82A4AF194F9B#, 16#AB1C5ED5DA6D8118#, 16#D807AA98A3030242#,
      16#12835B0145706FBE#, 16#243185BE4EE4B28C#, 16#550C7DC3D5FFB4E2#,
      16#72BE5D74F27B896F#, 16#80DEB1FE3B1696B1#, 16#9BDC06A725C71235#,
      16#C19BF174CF692694#, 16#E49B69C19EF14AD2#, 16#EFBE4786384F25E3#,
      16#0FC19DC68B8CD5B5#, 16#240CA1CC77AC9C65#, 16#2DE92C6F592B0275#,
      16#4A7484AA6EA6E483#, 16#5CB0A9DCBD41FBD4#, 16#76F988DA831153B5#,
      16#983E5152EE66DFAB#, 16#A831C66D2DB43210#, 16#B00327C898FB213F#,
      16#BF597FC7BEEF0EE4#, 16#C6E00BF33DA88FC2#, 16#D5A79147930AA725#,
      16#06CA6351E003826F#, 16#142929670A0E6E70#, 16#27B70A8546D22FFC#,
      16#2E1B21385C26C926#, 16#4D2C6DFC5AC42AED#, 16#53380D139D95B3DF#,
      16#650A73548BAF63DE#, 16#766A0ABB3C77B2A8#, 16#81C2C92E47EDAEE6#,
      16#92722C851482353B#, 16#A2BFE8A14CF10364#, 16#A81A664BBC423001#,
      16#C24B8B70D0F89791#, 16#C76C51A30654BE30#, 16#D192E819D6EF5218#,
      16#D69906245565A910#, 16#F40E35855771202A#, 16#106AA07032BBD1B8#,
      16#19A4C116B8D2D0C8#, 16#1E376C085141AB53#, 16#2748774CDF8EEB99#,
      16#34B0BCB5E19B48A8#, 16#391C0CB3C5C95A63#, 16#4ED8AA4AE3418ACB#,
      16#5B9CCA4F7763E373#, 16#682E6FF3D6B2B8A3#, 16#748F82EE5DEFB2FC#,
      16#78A5636F43172F60#, 16#84C87814A1F0AB72#, 16#8CC702081A6439EC#,
      16#90BEFFFA23631E28#, 16#A4506CEBDE82BDE9#, 16#BEF9A3F7B2C67915#,
      16#C67178F2E372532B#, 16#CA273ECEEA26619C#, 16#D186B8C721C0C207#,
      16#EADA7DD6CDE0EB1E#, 16#F57D4F7FEE6ED178#, 16#06F067AA72176FBA#,
      16#0A637DC5A2C898A6#, 16#113F9804BEF90DAE#, 16#1B710B35131C471B#,
      16#28DB77F523047D84#, 16#32CAAB7B40C72493#, 16#3C9EBE0A15C9BEBC#,
      16#431D67C49C100D4C#, 16#4CC5D4BECB3E42B6#, 16#597F299CFC657E2A#,
      16#5FCB6FAB3AD6FAEC#, 16#6C44198C4A475817#);
   SHA512_IV : constant Hash_State_64 :=
     (16#6A09E667F3BCC908#, 16#BB67AE8584CAA73B#, 16#3C6EF372FE94F82B#,
      16#A54FF53A5F1D36F1#, 16#510E527FADE682D1#, 16#9B05688C2B3E6C1F#,
      16#1F83D9ABFB41BD6B#, 16#5BE0CD19137E2179#);

   subtype Block_Bytes_128 is SMB.Bytes (0 .. 127);

   --  SHA-512's definitions unfolded once, and the code's shifts against
   --  the specification's bytes, as SHA-256's above.
   pragma Assertion_Policy (Ghost => Ignore);

   procedure Lemma_Schedule_Start_512 (Block : SHA2.Block_512)
   with Ghost, Global => null,
     Post => SHA2.Schedule_Prefix_512 (Block, 16) =
       (for J in SHA2.Schedule_512'Range =>
          (if J < 16 then SHA2.Block_Word_64 (Block, J) else 0));

   procedure Lemma_Schedule_Start_512 (Block : SHA2.Block_512) is null;

   procedure Lemma_Schedule_Step_512 (Block : SHA2.Block_512; T : Natural)
   with Ghost, Global => null,
     Pre => T in 17 .. 80,
     Post =>
       (declare
           W : constant SHA2.Schedule_512 :=
             SHA2.Schedule_Prefix_512 (Block, T - 1);
        begin
           (for all J in SHA2.Schedule_512'Range =>
              SHA2.Schedule_Prefix_512 (Block, T) (J) =
                (if J = T - 1
                 then SHA2.Small_Sigma_1 (W (T - 3)) + W (T - 8)
                      + SHA2.Small_Sigma_0 (W (T - 16)) + W (T - 17)
                 else W (J))));

   procedure Lemma_Schedule_Step_512 (Block : SHA2.Block_512; T : Natural)
   is null;

   procedure Lemma_Rounds_Start_512
     (H : SHA2.Hash_Value_512; W : SHA2.Schedule_512)
   with Ghost, Global => null,
     Post => SHA2.Rounds_512 (H, W, 0) =
       (H (0), H (1), H (2), H (3), H (4), H (5), H (6), H (7));

   procedure Lemma_Rounds_Start_512
     (H : SHA2.Hash_Value_512; W : SHA2.Schedule_512) is null;

   procedure Lemma_Rounds_Step_512
     (H : SHA2.Hash_Value_512; W : SHA2.Schedule_512; T : Natural)
   with Ghost, Global => null,
     Pre => T in 1 .. 80,
     Post => SHA2.Rounds_512 (H, W, T) =
       SHA2.Round_512
         (SHA2.Rounds_512 (H, W, T - 1), SHA2.K_512 (T - 1), W (T - 1));

   procedure Lemma_Rounds_Step_512
     (H : SHA2.Hash_Value_512; W : SHA2.Schedule_512; T : Natural) is null;

   procedure Lemma_Compress_512
     (H : SHA2.Hash_Value_512; Block : SHA2.Block_512; V : SHA2.Working_64)
   with Ghost, Global => null,
     Pre => V = SHA2.Rounds_512 (H, SHA2.Message_Schedule_512 (Block), 80),
     Post => SHA2.Compress_512 (H, Block) =
       (V.A + H (0), V.B + H (1), V.C + H (2), V.D + H (3),
        V.E + H (4), V.F + H (5), V.G + H (6), V.H + H (7));

   procedure Lemma_Compress_512
     (H : SHA2.Hash_Value_512; Block : SHA2.Block_512; V : SHA2.Working_64)
   is null;

   --  Step 4 from Lemma_Compress_512's terms: the code's sums are the
   --  compression's result. Alone, out of the procedure's context, where
   --  the same goal took 158k steps.
   procedure Lemma_Final_512
     (Before, After : SHA2.Hash_Value_512;
      Block : SHA2.Block_512;
      V : SHA2.Working_64)
   with Ghost, Global => null,
     Pre => V = SHA2.Rounds_512
         (Before, SHA2.Message_Schedule_512 (Block), 80)
       and then After (0) = Before (0) + V.A
       and then After (1) = Before (1) + V.B
       and then After (2) = Before (2) + V.C
       and then After (3) = Before (3) + V.D
       and then After (4) = Before (4) + V.E
       and then After (5) = Before (5) + V.F
       and then After (6) = Before (6) + V.G
       and then After (7) = Before (7) + V.H,
     Post => After = SHA2.Compress_512 (Before, Block);

   procedure Lemma_Final_512
     (Before, After : SHA2.Hash_Value_512;
      Block : SHA2.Block_512;
      V : SHA2.Working_64)
   is
   begin
      Lemma_Compress_512 (Before, Block, V);
      pragma Assert
        (After = (V.A + Before (0), V.B + Before (1), V.C + Before (2),
                  V.D + Before (3), V.E + Before (4), V.F + Before (5),
                  V.G + Before (6), V.H + Before (7)));
   end Lemma_Final_512;

   procedure Lemma_Word_Byte_64 (X : U64; J : Natural)
   with Ghost, Global => null,
     Pre => J < 8,
     Post => SMB.Byte (Interfaces.Shift_Right (X, (7 - J) * 8) and 16#FF#) =
       SHA2.Word_Byte (X, J);

   procedure Lemma_Word_Byte_64 (X : U64; J : Natural) is
   begin
      case J is
         when 0 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (X, 56) and 16#FF#) =
                 SHA2.Word_Byte (X, 0));
         when 1 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (X, 48) and 16#FF#) =
                 SHA2.Word_Byte (X, 1));
         when 2 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (X, 40) and 16#FF#) =
                 SHA2.Word_Byte (X, 2));
         when 3 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (X, 32) and 16#FF#) =
                 SHA2.Word_Byte (X, 3));
         when 4 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (X, 24) and 16#FF#) =
                 SHA2.Word_Byte (X, 4));
         when 5 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (X, 16) and 16#FF#) =
                 SHA2.Word_Byte (X, 5));
         when 6 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (X, 8) and 16#FF#) =
                 SHA2.Word_Byte (X, 6));
         when 7 =>
            pragma Assert
              (SMB.Byte (Interfaces.Shift_Right (X, 0) and 16#FF#) =
                 SHA2.Word_Byte (X, 7));
         when others =>
            null;
      end case;
   end Lemma_Word_Byte_64;

   pragma Assertion_Policy (Ghost => Check);

   --  FIPS 180-4 6.4.2, for one block.
   procedure SHA512_Compress (H : in out Hash_State_64; Block : Block_Bytes_128)
     with Global => null,
       Post => SHA2.Hash_Value_512 (H) =
         SHA2.Compress_512 (SHA2.Hash_Value_512 (H'Old), Block)
   is
      --  As SHA256_Compress's, none of the proof's steps runs.
      pragma Assertion_Policy (Loop_Invariant => Ignore, Assert => Ignore);
      W : Word64_Array (0 .. 79) := (others => 0);
   begin
      for I in 0 .. 15 loop
         --  GNATprove unrolls this loop, which has no invariant.
         for J in 0 .. 7 loop
            W (I) := Interfaces.Shift_Left (W (I), 8) or U64 (Block (I * 8 + J));
         end loop;
         pragma Assert (W (I) = SHA2.Block_Word_64 (Block, I));
         pragma Loop_Invariant
           (for all J in 0 .. I => W (J) = SHA2.Block_Word_64 (Block, J));
         pragma Loop_Invariant (for all J in I + 1 .. 79 => W (J) = 0);
      end loop;
      declare
         pragma Assertion_Policy (Ghost => Ignore);
      begin
         Lemma_Schedule_Start_512 (Block);
      end;
      pragma Assert
        (for all J in W'Range =>
           W (J) = SHA2.Schedule_Prefix_512 (Block, 16) (J));
      for I in 16 .. 79 loop
         declare
            S0 : constant U64 := Ror64 (W (I - 15), 1)
              xor Ror64 (W (I - 15), 8)
              xor Interfaces.Shift_Right (W (I - 15), 7);
            S1 : constant U64 := Ror64 (W (I - 2), 19)
              xor Ror64 (W (I - 2), 61)
              xor Interfaces.Shift_Right (W (I - 2), 6);
         begin
            pragma Assert (S0 = SHA2.Small_Sigma_0 (W (I - 15)));
            pragma Assert (S1 = SHA2.Small_Sigma_1 (W (I - 2)));
            W (I) := W (I - 16) + S0 + W (I - 7) + S1;
         end;
         pragma Assert
           (W (I) = SHA2.Small_Sigma_1 (W (I - 2)) + W (I - 7)
              + SHA2.Small_Sigma_0 (W (I - 15)) + W (I - 16));
         declare
            pragma Assertion_Policy (Ghost => Ignore);
         begin
            Lemma_Schedule_Step_512 (Block, I + 1);
         end;
         pragma Loop_Invariant
           (for all J in W'Range =>
              W (J) = SHA2.Schedule_Prefix_512 (Block, I + 1) (J));
      end loop;
      pragma Assert
        (for all J in W'Range =>
           W (J) = SHA2.Message_Schedule_512 (Block) (J));
      declare
         A : U64 := H (0); B : U64 := H (1);
         C : U64 := H (2); D : U64 := H (3);
         E : U64 := H (4); F : U64 := H (5);
         G : U64 := H (6); HH : U64 := H (7);
         T1, T2 : U64;
      begin
         declare
            pragma Assertion_Policy (Ghost => Ignore);
         begin
            Lemma_Rounds_Start_512
              (SHA2.Hash_Value_512 (H), SHA2.Message_Schedule_512 (Block));
         end;
         for I in 0 .. 79 loop
            pragma Loop_Invariant
              (SHA2.Working_64'(A, B, C, D, E, F, G, HH) =
                 SHA2.Rounds_512
                   (SHA2.Hash_Value_512 (H),
                    SHA2.Message_Schedule_512 (Block), I));
            declare
               pragma Assertion_Policy (Ghost => Ignore);
               Before : constant SHA2.Working_64 := (A, B, C, D, E, F, G, HH)
               with Ghost;
            begin
               T1 := HH + (Ror64 (E, 14) xor Ror64 (E, 18) xor Ror64 (E, 41))
                 + ((E and F) xor ((not E) and G)) + SHA512_K (I) + W (I);
               T2 := (Ror64 (A, 28) xor Ror64 (A, 34) xor Ror64 (A, 39))
                 + ((A and B) xor (A and C) xor (B and C));
               pragma Assert (SHA512_K (I) = SHA2.K_512 (I));
               pragma Assert
                 (T1 = Before.H + SHA2.Big_Sigma_1 (Before.E)
                    + SHA2.Ch (Before.E, Before.F, Before.G)
                    + SHA2.K_512 (I) + W (I));
               pragma Assert
                 (T2 = SHA2.Big_Sigma_0 (Before.A)
                    + SHA2.Maj (Before.A, Before.B, Before.C));
               HH := G; G := F; F := E; E := D + T1;
               D := C; C := B; B := A; A := T1 + T2;
               pragma Assert
                 (SHA2.Working_64'(A, B, C, D, E, F, G, HH) =
                    SHA2.Round_512 (Before, SHA2.K_512 (I), W (I)));
               Lemma_Rounds_Step_512
                 (SHA2.Hash_Value_512 (H), SHA2.Message_Schedule_512 (Block),
                  I + 1);
            end;
            pragma Assert
              (SHA2.Working_64'(A, B, C, D, E, F, G, HH) =
                 SHA2.Rounds_512
                   (SHA2.Hash_Value_512 (H),
                    SHA2.Message_Schedule_512 (Block), I + 1));
         end loop;
         declare
            pragma Assertion_Policy (Ghost => Ignore);
            Before : constant SHA2.Hash_Value_512 := SHA2.Hash_Value_512 (H)
            with Ghost;
         begin
            pragma Assert
              (SHA2.Working_64'(A, B, C, D, E, F, G, HH) =
                 SHA2.Rounds_512
                   (Before, SHA2.Message_Schedule_512 (Block), 80));
            H (0) := H (0) + A; H (1) := H (1) + B;
            H (2) := H (2) + C; H (3) := H (3) + D;
            H (4) := H (4) + E; H (5) := H (5) + F;
            H (6) := H (6) + G; H (7) := H (7) + HH;
            pragma Assert
              (SHA2.Hash_Value_512 (H) (0) = Before (0) + A
               and then SHA2.Hash_Value_512 (H) (1) = Before (1) + B
               and then SHA2.Hash_Value_512 (H) (2) = Before (2) + C
               and then SHA2.Hash_Value_512 (H) (3) = Before (3) + D
               and then SHA2.Hash_Value_512 (H) (4) = Before (4) + E
               and then SHA2.Hash_Value_512 (H) (5) = Before (5) + F
               and then SHA2.Hash_Value_512 (H) (6) = Before (6) + G
               and then SHA2.Hash_Value_512 (H) (7) = Before (7) + HH);
            Lemma_Final_512
              (Before, SHA2.Hash_Value_512 (H), Block,
               (A, B, C, D, E, F, G, HH));
         end;
      end;
   end SHA512_Compress;

   procedure SHA512_Start (Context : out SHA512_Context) is
   begin
      Context :=
        (H => SHA512_IV,
         Block => (others => 0),
         Used => 0,
         Total => 0,
         Active => True);
   end SHA512_Start;

   procedure SHA512_Update
     (Context : in out SHA512_Context;
      Message : SMB.Bytes)
   is
      --  As SHA256_Update's, none of the proof's steps runs.
      pragma Assertion_Policy
        (Ghost => Ignore, Assert => Ignore, Loop_Invariant => Ignore);
      Start : constant SHA2.State_512 := SHA512_State (Context) with Ghost;
   begin
      SHA2_Lemmas.Lemma_Absorb_None_512 (Start, Message);
      for I in Message'Range loop
         pragma Loop_Invariant (Context.Total = Context.Total'Loop_Entry);
         pragma Loop_Invariant (Context.Active);
         pragma Loop_Invariant
           (SHA512_State (Context) =
              SHA2.Absorb_Prefix_512 (Start, Message, I - Message'First));
         declare
            Before : constant SHA2.State_512 := SHA512_State (Context)
            with Ghost;
         begin
            Context.Block (Context.Used) := Message (I);
            pragma Assert
              (Context.Block =
                 SHA2.Put_512 (Before.Block, Before.Used, Message (I)));
            if Context.Used = Block_Position_128'Last then
               SHA512_Compress (Context.H, Context.Block);
               SHA2_Lemmas.Lemma_Compress_Equal_512
                 (Before.H, Before.H, Context.Block,
                  SHA2.Put_512 (Before.Block, Before.Used, Message (I)));
               Context.Used := 0;
            else
               Context.Used := Context.Used + 1;
            end if;
            pragma Assert
              (SHA512_State (Context) =
                 SHA2.Absorb_Byte_512 (Before, Message (I)));
            SHA2_Lemmas.Lemma_Absorb_Unfold_512
              (Start, Message, I - Message'First + 1);
            SHA2_Lemmas.Lemma_Absorb_Byte_Equal_512
              (Before,
               SHA2.Absorb_Prefix_512 (Start, Message, I - Message'First),
               Message (I));
         end;
         pragma Assert
           (SHA512_State (Context) =
              SHA2.Absorb_Prefix_512 (Start, Message, I - Message'First + 1));
      end loop;
      Context.Total := Context.Total + Message'Length;
   end SHA512_Update;

   procedure SHA512_Finish
     (Context : in out SHA512_Context;
      Digest : out Digest_512)
   is
      pragma Assertion_Policy
        (Ghost => Ignore, Assert => Ignore, Loop_Invariant => Ignore);
      S : constant SHA2.State_512 := SHA512_State (Context) with Ghost;
      Bits : constant U64 := U64 (Context.Total) * 8;
   begin
      Context.Block (Context.Used) := 16#80#;
      Context.Block (Context.Used + 1 .. 127) := (others => 0);
      pragma Assert (Context.Block = SHA2.Pad_Block_512 (S));
      if Context.Used >= 112 then
         SHA512_Compress (Context.H, Context.Block);
         SHA2_Lemmas.Lemma_Compress_Equal_512
           (S.H, S.H, Context.Block, SHA2.Pad_Block_512 (S));
         Context.Block := (others => 0);
      end if;
      pragma Assert
        (SHA2.Hash_Value_512 (Context.H) = SHA2.Before_Length_512 (S));
      --  The length field is the last 16 bytes. Its upper half stays zero
      --  for every input this package accepts.
      for I in 0 .. 7 loop
         Context.Block (120 + I) :=
           SMB.Byte (Interfaces.Shift_Right (Bits, (7 - I) * 8) and 16#FF#);
         Lemma_Length_Byte (Bits, Context.Total, I);
         pragma Loop_Invariant
           (for all J in 0 .. 120 + I =>
              Context.Block (J) =
                SHA2.Length_Block_512 (S, Context.Total) (J));
      end loop;
      declare
         Before : constant SHA2.Hash_Value_512 :=
           SHA2.Hash_Value_512 (Context.H)
         with Ghost;
      begin
         SHA512_Compress (Context.H, Context.Block);
         SHA2_Lemmas.Lemma_Compress_Equal_512
           (Before, SHA2.Before_Length_512 (S),
            Context.Block, SHA2.Length_Block_512 (S, Context.Total));
      end;
      Digest := (others => 0);
      for I in 0 .. 7 loop
         for J in 0 .. 7 loop
            Digest (I * 8 + J) := SMB.Byte
              (Interfaces.Shift_Right (Context.H (I), (7 - J) * 8) and 16#FF#);
            Lemma_Word_Byte_64 (Context.H (I), J);
            pragma Assert ((I * 8 + J) / 8 = I and then (I * 8 + J) mod 8 = J);
            pragma Loop_Invariant
              (for all K in Digest'Range =>
                 (if K <= I * 8 + J
                  then Digest (K) =
                    SHA2.Word_Byte (Context.H (K / 8), K mod 8)));
         end loop;
         pragma Loop_Invariant
           (for all K in Digest'Range =>
              (if K <= I * 8 + 7
               then Digest (K) =
                 SHA2.Word_Byte (Context.H (K / 8), K mod 8)));
      end loop;
      pragma Assert
        (Digest = SHA2.Digest_Of_512 (SHA2.Hash_Value_512 (Context.H)));
      Context.Active := False;
   end SHA512_Finish;

   function SHA512 (Message : SMB.Bytes) return Digest_512 is
      pragma Assertion_Policy (Ghost => Ignore);
      Context : SHA512_Context;
      Digest : Digest_512;
   begin
      SHA512_Start (Context);
      declare
         Start : constant SHA2.State_512 := SHA512_State (Context)
         with Ghost;
      begin
         SHA512_Update (Context, Message);
         SHA2_Lemmas.Lemma_Absorb_Equal_512
           (Start, SHA2.Start_512, Message, Message'Length);
      end;
      declare
         Absorbed : constant SHA2.State_512 := SHA512_State (Context)
         with Ghost;
      begin
         SHA512_Finish (Context, Digest);
         SHA2_Lemmas.Lemma_Finish_Equal_512
           (Absorbed, SHA2.Absorb_512 (SHA2.Start_512, Message),
            Message'Length);
      end;
      SHA2_Lemmas.Lemma_Finish_512 (Message);
      return Digest;
   end SHA512;

   MD5_K : constant Round_Constants (0 .. 63) :=
     (16#D76AA478#, 16#E8C7B756#, 16#242070DB#, 16#C1BDCEEE#,
      16#F57C0FAF#, 16#4787C62A#, 16#A8304613#, 16#FD469501#,
      16#698098D8#, 16#8B44F7AF#, 16#FFFF5BB1#, 16#895CD7BE#,
      16#6B901122#, 16#FD987193#, 16#A679438E#, 16#49B40821#,
      16#F61E2562#, 16#C040B340#, 16#265E5A51#, 16#E9B6C7AA#,
      16#D62F105D#, 16#02441453#, 16#D8A1E681#, 16#E7D3FBC8#,
      16#21E1CDE6#, 16#C33707D6#, 16#F4D50D87#, 16#455A14ED#,
      16#A9E3E905#, 16#FCEFA3F8#, 16#676F02D9#, 16#8D2A4C8A#,
      16#FFFA3942#, 16#8771F681#, 16#6D9D6122#, 16#FDE5380C#,
      16#A4BEEA44#, 16#4BDECFA9#, 16#F6BB4B60#, 16#BEBFBC70#,
      16#289B7EC6#, 16#EAA127FA#, 16#D4EF3085#, 16#04881D05#,
      16#D9D4D039#, 16#E6DB99E5#, 16#1FA27CF8#, 16#C4AC5665#,
      16#F4292244#, 16#432AFF97#, 16#AB9423A7#, 16#FC93A039#,
      16#655B59C3#, 16#8F0CCC92#, 16#FFEFF47D#, 16#85845DD1#,
      16#6FA87E4F#, 16#FE2CE6E0#, 16#A3014314#, 16#4E0811A1#,
      16#F7537E82#, 16#BD3AF235#, 16#2AD7D2BB#, 16#EB86D391#);
   MD5_S : constant Round_Shifts (0 .. 63) :=
     (7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
      5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
      4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
      6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21);
   MD5_IV : constant MD5_State :=
     (16#67452301#, 16#EFCDAB89#, 16#98BADCFE#, 16#10325476#);

   --  The buffer as SMB.Spec.MD5 names its words.
   function MD5_Buffer (H : MD5_State) return MD5_Spec.Buffer is
     ((A => H (0), B => H (1), C => H (2), D => H (3)))
   with Ghost;


   --  RFC 1321 3.4, for one block.
   procedure MD5_Compress (H : in out MD5_State; Block : Block_Bytes)
     with Global => null,
       Post => MD5_Buffer (H) = MD5_Spec.Compress (MD5_Buffer (H'Old), Block)
   is
      --  As SHA256_Compress's, none of the proof's steps runs.
      pragma Assertion_Policy (Loop_Invariant => Ignore, Assert => Ignore);
      --  Set before the loop that fills it, which its invariant reads.
      X : Block_Words := (others => 0);
      A : U32 := H (0); B : U32 := H (1);
      C : U32 := H (2); D : U32 := H (3);
      Fv, T : U32;
      Index : Natural;
   begin
      for I in X'Range loop
         X (I) := Get_Le (Block, I * 4);
         pragma Loop_Invariant
           (for all J in 0 .. I => X (J) = MD5_Spec.Block_Word (Block, J));
      end loop;
      declare
         pragma Assertion_Policy (Ghost => Ignore);
      begin
         Lemma_MD5_Operations_Start (MD5_Buffer (H), Block);
      end;
      for I in 0 .. 63 loop
         pragma Loop_Invariant
           (MD5_Spec.Buffer'(A, B, C, D) =
              MD5_Spec.Operations (MD5_Buffer (H), Block, I));
         declare
            pragma Assertion_Policy (Ghost => Ignore);
            Before : constant MD5_Spec.Buffer := (A, B, C, D) with Ghost;
         begin
            if I < 16 then
               Fv := (B and C) or ((not B) and D); Index := I;
            elsif I < 32 then
               Fv := (D and B) or ((not D) and C);
               Index := (5 * I + 1) mod 16;
            elsif I < 48 then
               Fv := B xor C xor D; Index := (3 * I + 5) mod 16;
            else
               Fv := C xor (B or (not D)); Index := (7 * I) mod 16;
            end if;
            pragma Assert
              (Fv = MD5_Spec.Round_Function (I, Before.B, Before.C, Before.D));
            Lemma_MD5_Index (I);
            pragma Assert (Index = MD5_Spec.K_Index (I));
            pragma Assert
              (MD5_K (I) = MD5_Spec.T (I) and then MD5_S (I) = MD5_Spec.Shift (I));
            declare
               Sum : constant U32 := A + Fv + MD5_K (I) + X (Index)
               with Ghost;
            begin
               pragma Assert
                 (Sum =
                    Before.A + MD5_Spec.Round_Function
                      (I, Before.B, Before.C, Before.D)
                    + MD5_Spec.Block_Word (Block, MD5_Spec.K_Index (I))
                    + MD5_Spec.T (I));
               pragma Assert
                 (Rol (Sum, MD5_S (I)) =
                    MD5_Spec.Rotate_Left (Sum, MD5_Spec.Shift (I)));
            end;
            T := D;
            D := C; C := B;
            B := B + Rol (A + Fv + MD5_K (I) + X (Index), MD5_S (I));
            A := T;
            pragma Assert
              (MD5_Spec.Buffer'(A, B, C, D) =
                 MD5_Spec.Operation
                   (Before, I,
                    MD5_Spec.Block_Word (Block, MD5_Spec.K_Index (I))));
            Lemma_MD5_Operations_Step (MD5_Buffer (H), Block, I + 1);
         end;
         pragma Assert
           (MD5_Spec.Buffer'(A, B, C, D) =
              MD5_Spec.Operations (MD5_Buffer (H), Block, I + 1));
      end loop;
      declare
         pragma Assertion_Policy (Ghost => Ignore);
         Before : constant MD5_Spec.Buffer := MD5_Buffer (H) with Ghost;
      begin
         H (0) := H (0) + A; H (1) := H (1) + B;
         H (2) := H (2) + C; H (3) := H (3) + D;
         Lemma_MD5_Final (Before, MD5_Buffer (H), Block, (A, B, C, D));
      end;
   end MD5_Compress;

   --  The context as SMB.Spec.MD5's model of a message hashed in pieces.
   function MD5_Model (Context : MD5_Context) return MD5_Spec.State is
     ((Value => MD5_Buffer (Context.H),
       Pending => Context.Block,
       Used => Context.Used))
   with Ghost;

   procedure MD5_Start (Context : out MD5_Context)
     with Post => MD5_Model (Context) = MD5_Spec.Start
       and then Context.Total = 0
   is
   begin
      Context :=
        (H => MD5_IV,
         Block => (others => 0),
         Used => 0,
         Total => 0);
   end MD5_Start;

   procedure MD5_Update (Context : in out MD5_Context; Message : SMB.Bytes)
     with Pre => Message'Length <= Maximum_Hash_Input
       and then Context.Total <= Maximum_Hash_Input - Message'Length,
       Post => MD5_Model (Context) =
           MD5_Spec.Absorb (MD5_Model (Context'Old), Message)
         and then Context.Total = Context.Total'Old + Message'Length
   is
      --  As SHA256_Update's, none of the proof's steps runs.
      pragma Assertion_Policy
        (Ghost => Ignore, Assert => Ignore, Loop_Invariant => Ignore);
      Start : constant MD5_Spec.State := MD5_Model (Context) with Ghost;
   begin
      MD5_Lemmas.Lemma_Absorb_None (Start, Message);
      for I in Message'Range loop
         pragma Loop_Invariant (Context.Total = Context.Total'Loop_Entry);
         pragma Loop_Invariant
           (MD5_Model (Context) =
              MD5_Spec.Absorb_Prefix (Start, Message, I - Message'First));
         declare
            Before : constant MD5_Spec.State := MD5_Model (Context)
            with Ghost;
         begin
            Context.Block (Context.Used) := Message (I);
            pragma Assert
              (Context.Block =
                 MD5_Spec.Put (Before.Pending, Before.Used, Message (I)));
            if Context.Used = Block_Position'Last then
               MD5_Compress (Context.H, Context.Block);
               MD5_Lemmas.Lemma_Compress_Equal
                 (Before.Value, Context.Block,
                  MD5_Spec.Put (Before.Pending, Before.Used, Message (I)));
               Context.Used := 0;
            else
               Context.Used := Context.Used + 1;
            end if;
            pragma Assert
              (MD5_Model (Context) = MD5_Spec.Absorb_Byte (Before, Message (I)));
            MD5_Lemmas.Lemma_Absorb_Unfold
              (Start, Message, I - Message'First + 1);
            MD5_Lemmas.Lemma_Absorb_Byte_Equal
              (Before,
               MD5_Spec.Absorb_Prefix (Start, Message, I - Message'First),
               Message (I));
         end;
         pragma Assert
           (MD5_Model (Context) =
              MD5_Spec.Absorb_Prefix (Start, Message, I - Message'First + 1));
      end loop;
      Context.Total := Context.Total + Message'Length;
   end MD5_Update;

   procedure MD5_Finish
     (Context : in out MD5_Context; Digest : out Digest_128)
     with Pre => Context.Total <= Maximum_Hash_Input,
       Post => Digest =
         MD5_Spec.Finish (MD5_Model (Context'Old), Context.Total'Old)
   is
      pragma Assertion_Policy
        (Ghost => Ignore, Assert => Ignore, Loop_Invariant => Ignore);
      S : constant MD5_Spec.State := MD5_Model (Context) with Ghost;
      Bits : constant U64 := U64 (Context.Total) * 8;
   begin
      Context.Block (Context.Used) := 16#80#;
      Context.Block (Context.Used + 1 .. 63) := (others => 0);
      pragma Assert (Context.Block = MD5_Spec.Pad_Block (S));
      if Context.Used >= 56 then
         MD5_Compress (Context.H, Context.Block);
         MD5_Lemmas.Lemma_Compress_Equal
           (S.Value, Context.Block, MD5_Spec.Pad_Block (S));
         Context.Block := (others => 0);
      end if;
      pragma Assert (MD5_Buffer (Context.H) = MD5_Spec.Before_Length (S));
      for I in 0 .. 7 loop
         Context.Block (56 + I) :=
           SMB.Byte (Interfaces.Shift_Right (Bits, I * 8) and 16#FF#);
         Lemma_LE_Length_Byte (Bits, Context.Total, I);
         pragma Loop_Invariant
           (for all J in 0 .. 56 + I =>
              Context.Block (J) = MD5_Spec.Length_Block (S, Context.Total) (J));
      end loop;
      declare
         Before : constant MD5_Spec.Buffer := MD5_Buffer (Context.H)
         with Ghost;
      begin
         MD5_Compress (Context.H, Context.Block);
         MD5_Lemmas.Lemma_Compress_Equal
           (Before, Context.Block, MD5_Spec.Length_Block (S, Context.Total));
      end;
      Digest := (others => 0);
      Lemma_LE_Word (Context.H (0));
      Lemma_LE_Word (Context.H (1));
      Lemma_LE_Word (Context.H (2));
      Lemma_LE_Word (Context.H (3));
      Store_Le (Digest, 0, Context.H (0));
      pragma Assert
        (for all J in 0 .. 3 =>
           Digest (J) = MD5_Spec.Word_Byte (Context.H (0), J));
      Store_Le (Digest, 4, Context.H (1));
      pragma Assert
        (for all J in 0 .. 3 =>
           Digest (J) = MD5_Spec.Word_Byte (Context.H (0), J)
           and then Digest (4 + J) = MD5_Spec.Word_Byte (Context.H (1), J));
      Store_Le (Digest, 8, Context.H (2));
      pragma Assert
        (for all J in 0 .. 3 =>
           Digest (J) = MD5_Spec.Word_Byte (Context.H (0), J)
           and then Digest (4 + J) = MD5_Spec.Word_Byte (Context.H (1), J)
           and then Digest (8 + J) = MD5_Spec.Word_Byte (Context.H (2), J));
      Store_Le (Digest, 12, Context.H (3));
      pragma Assert
        (for all J in 0 .. 3 =>
           Digest (J) = MD5_Spec.Word_Byte (Context.H (0), J)
           and then Digest (4 + J) = MD5_Spec.Word_Byte (Context.H (1), J)
           and then Digest (8 + J) = MD5_Spec.Word_Byte (Context.H (2), J)
           and then Digest (12 + J) = MD5_Spec.Word_Byte (Context.H (3), J));
      Lemma_MD5_Digest (Digest, MD5_Buffer (Context.H));
   end MD5_Finish;

   function MD5 (Message : SMB.Bytes) return Digest_128 is
      pragma Assertion_Policy (Ghost => Ignore);
      Context : MD5_Context;
      Digest : Digest_128;
   begin
      MD5_Start (Context);
      declare
         Start : constant MD5_Spec.State := MD5_Model (Context) with Ghost;
      begin
         MD5_Update (Context, Message);
         MD5_Lemmas.Lemma_Absorb_Equal
           (Start, MD5_Spec.Start, Message, Message'Length);
      end;
      declare
         Absorbed : constant MD5_Spec.State := MD5_Model (Context)
         with Ghost;
      begin
         MD5_Finish (Context, Digest);
         MD5_Lemmas.Lemma_Finish_Equal
           (Absorbed, MD5_Spec.Absorb (MD5_Spec.Start, Message),
            Message'Length);
      end;
      MD5_Lemmas.Lemma_Finish (Message);
      return Digest;
   end MD5;

   procedure HMAC_MD5_Start
     (Context : out HMAC_MD5_Context;
      Key : SMB.Bytes)
   is
      K0 : SMB.Bytes (0 .. 63) := (others => 0);
      Inner_Pad : SMB.Bytes (0 .. 63) := (others => 0);
   begin
      if Key'Length > 64 then
         K0 (0 .. 15) := MD5 (Key);
      elsif Key'Length > 0 then
         K0 (0 .. Key'Length - 1) := Key;
      end if;
      Context.Outer_Pad := (others => 0);
      for I in 0 .. 63 loop
         Inner_Pad (I) := K0 (I) xor 16#36#;
         Context.Outer_Pad (I) := K0 (I) xor 16#5C#;
      end loop;
      MD5_Start (Context.Inner);
      MD5_Update (Context.Inner, Inner_Pad);
      Context.Length := 0;
   end HMAC_MD5_Start;

   procedure HMAC_MD5_Update
     (Context : in out HMAC_MD5_Context;
      Message : SMB.Bytes)
   is
   begin
      MD5_Update (Context.Inner, Message);
      Context.Length := Context.Length + Message'Length;
   end HMAC_MD5_Update;

   procedure HMAC_MD5_Finish
     (Context : in out HMAC_MD5_Context;
      Digest : out Digest_128)
   is
      Inner_Digest : Digest_128;
      Outer : MD5_Context;
   begin
      MD5_Finish (Context.Inner, Inner_Digest);
      MD5_Start (Outer);
      MD5_Update (Outer, Context.Outer_Pad);
      MD5_Update (Outer, Inner_Digest);
      MD5_Finish (Outer, Digest);
      --  The wipe only clears secrets: nothing reads them afterwards.
      Context :=
        (Inner =>
           (H => (others => 0), Block => (others => 0), Used => 0, Total => 0),
         Outer_Pad => (others => 0),
         Length => 0);
      pragma Inspection_Point (Context);  --  or -O2 may drop the wipe
   end HMAC_MD5_Finish;

   function HMAC_MD5 (Key, Message : SMB.Bytes) return Digest_128 is
      Context : HMAC_MD5_Context;
      Digest : Digest_128;
   begin
      HMAC_MD5_Start (Context, Key);
      HMAC_MD5_Update (Context, Message);
      HMAC_MD5_Finish (Context, Digest);
      return Digest;
   end HMAC_MD5;

   procedure HMAC_SHA256_Start
     (Context : out HMAC_SHA256_Context;
      Key : SMB.Bytes)
   is
      K0 : SMB.Bytes (0 .. 63) := (others => 0);
      Inner_Pad : SMB.Bytes (0 .. 63) := (others => 0);
   begin
      if Key'Length > 64 then
         K0 (0 .. 31) := SHA256 (Key);
      elsif Key'Length > 0 then
         K0 (0 .. Key'Length - 1) := Key;
      end if;
      Context.Outer_Pad := (others => 0);
      for I in 0 .. 63 loop
         Inner_Pad (I) := K0 (I) xor 16#36#;
         Context.Outer_Pad (I) := K0 (I) xor 16#5C#;
      end loop;
      SHA256_Start (Context.Inner);
      SHA256_Update (Context.Inner, Inner_Pad);
      Context.Length := 0;
   end HMAC_SHA256_Start;

   procedure HMAC_SHA256_Update
     (Context : in out HMAC_SHA256_Context;
      Message : SMB.Bytes)
   is
   begin
      SHA256_Update (Context.Inner, Message);
      Context.Length := Context.Length + Message'Length;
   end HMAC_SHA256_Update;

   procedure HMAC_SHA256_Finish
     (Context : in out HMAC_SHA256_Context;
      Digest : out Digest_256)
   is
      Inner_Digest : Digest_256;
      Outer : SHA256_Context;
   begin
      SHA256_Finish (Context.Inner, Inner_Digest);
      SHA256_Start (Outer);
      SHA256_Update (Outer, Context.Outer_Pad);
      SHA256_Update (Outer, Inner_Digest);
      SHA256_Finish (Outer, Digest);
      --  The wipe only clears secrets: nothing reads them afterwards.
      Context :=
        (Inner =>
           (H => (others => 0), Block => (others => 0), Used => 0, Total => 0),
         Outer_Pad => (others => 0),
         Length => 0);
      pragma Inspection_Point (Context);  --  or -O2 may drop the wipe
   end HMAC_SHA256_Finish;

   function HMAC_SHA256 (Key, Message : SMB.Bytes) return Digest_256 is
      Context : HMAC_SHA256_Context;
      Digest : Digest_256;
   begin
      HMAC_SHA256_Start (Context, Key);
      HMAC_SHA256_Update (Context, Message);
      HMAC_SHA256_Finish (Context, Digest);
      return Digest;
   end HMAC_SHA256;

   function Constant_Time_Equal (Left, Right : SMB.Bytes) return Boolean is
      pragma Assertion_Policy (Loop_Invariant => Ignore);
      Difference : SMB.Byte := 0;
   begin
      if Left'Length /= Right'Length then
         return False;
      end if;
      if Left'Length > 0 then
         for I in 0 .. Left'Length - 1 loop
            Difference := Difference or
              (Left (Left'First + I) xor Right (Right'First + I));
            pragma Loop_Invariant
              ((Difference = 0) =
                 (for all J in 0 .. I =>
                    Left (Left'First + J) = Right (Right'First + J)));
         end loop;
      end if;
      return Difference = 0;
   end Constant_Time_Equal;
end SMB.Crypto;
