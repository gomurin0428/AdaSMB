package body SMB.AES is
   pragma SPARK_Mode (On);

   use type Interfaces.Unsigned_8;
   use type Interfaces.Unsigned_64;

   subtype U8 is Interfaces.Unsigned_8;
   subtype U64 is Interfaces.Unsigned_64;

   subtype Four_Bytes is SMB.Bytes (0 .. 3);

   All_Ones : constant U64 := U64'Last;

   --  Each helper has a contract, if only Post => True, so that GNATprove
   --  proves it once on its own and its callers see only the contract.
   --  Without one, GNATprove inlines a local subprogram into every call,
   --  and the proof of the callers grew beyond any limit.

   --  Between bytes and planes the bytes pass through words of eight:
   --  byte 2 * R + H of word N + 4 * G is the byte in row R and column
   --  G + 2 * H of block N, that is byte K = 4 * (G + 2 * H) + R. Transpose
   --  then turns these words into planes, or planes into these words.

   function Word_Of (K : Natural) return Natural is (4 * (K / 4 mod 2))
     with Pre => K in Block'Range,
       Post => Word_Of'Result in 0 | 4;

   function Place_Of (K : Natural) return Natural is
     (16 * (K mod 4) + 8 * (K / 8))
     with Pre => K in Block'Range,
       Post => Place_Of'Result <= 56;

   --  Puts Value into the words of block N, which must be zero.
   procedure Load (State : in out Planes; N : Natural; Value : Block)
     with Pre => N in Four_Blocks'Range,
       Post => True
   is
   begin
      for K in Block'Range loop
         State (N + Word_Of (K)) := State (N + Word_Of (K))
           or Interfaces.Shift_Left (U64 (Value (K)), Place_Of (K));
      end loop;
   end Load;

   function Stored (State : Planes; N : Natural) return Block
     with Pre => N in Four_Blocks'Range,
       Post => True
   is
      Result : Block;
   begin
      for K in Block'Range loop
         Result (K) := U8 (Interfaces.Shift_Right
           (State (N + Word_Of (K)), Place_Of (K)) and 16#FF#);
      end loop;
      return Result;
   end Stored;

   --  Exchanges the bits of State (Right) that Mask selects with those of
   --  State (Left) that lie Distance places higher.
   procedure Swap_Bits
     (State : in out Planes;
      Left, Right : Natural;
      Mask : U64;
      Distance : Natural)
     with Pre => Left in Planes'Range and then Right in Planes'Range,
       Post => True
   is
      Difference : constant U64 :=
        (Interfaces.Shift_Right (State (Left), Distance) xor State (Right))
        and Mask;
   begin
      State (Right) := State (Right) xor Difference;
      State (Left) := State (Left)
        xor Interfaces.Shift_Left (Difference, Distance);
   end Swap_Bits;

   --  In each byte place, exchanges bit I of word K with bit K of word I.
   --  Its own inverse.
   procedure Transpose (State : in out Planes)
     with Post => True
   is
      Odd_Bits : constant U64 := 16#5555_5555_5555_5555#;
      Odd_Pairs : constant U64 := 16#3333_3333_3333_3333#;
      Low_Halves : constant U64 := 16#0F0F_0F0F_0F0F_0F0F#;
   begin
      Swap_Bits (State, 0, 1, Odd_Bits, 1);
      Swap_Bits (State, 2, 3, Odd_Bits, 1);
      Swap_Bits (State, 4, 5, Odd_Bits, 1);
      Swap_Bits (State, 6, 7, Odd_Bits, 1);
      Swap_Bits (State, 0, 2, Odd_Pairs, 2);
      Swap_Bits (State, 1, 3, Odd_Pairs, 2);
      Swap_Bits (State, 4, 6, Odd_Pairs, 2);
      Swap_Bits (State, 5, 7, Odd_Pairs, 2);
      Swap_Bits (State, 0, 4, Low_Halves, 4);
      Swap_Bits (State, 1, 5, Low_Halves, 4);
      Swap_Bits (State, 2, 6, Low_Halves, 4);
      Swap_Bits (State, 3, 7, Low_Halves, 4);
   end Transpose;

   --  The S-box as the circuit of J. Boyar and R. Peralta, "A New
   --  Combinational Logic Minimization Technique with Applications to
   --  Cryptology" (SEA 2010), with their names: 32 products and 83 sums
   --  in GF(2), here for 64 bytes at once. X0 and S0 are the top bits.
   procedure Sub_Bytes (State : in out Planes)
     with Post => True
   is
      X0 : constant U64 := State (7);
      X1 : constant U64 := State (6);
      X2 : constant U64 := State (5);
      X3 : constant U64 := State (4);
      X4 : constant U64 := State (3);
      X5 : constant U64 := State (2);
      X6 : constant U64 := State (1);
      X7 : constant U64 := State (0);

      --  The linear layer before the products.
      Y14 : constant U64 := X3 xor X5;
      Y13 : constant U64 := X0 xor X6;
      Y9 : constant U64 := X0 xor X3;
      Y8 : constant U64 := X0 xor X5;
      T0 : constant U64 := X1 xor X2;
      Y1 : constant U64 := T0 xor X7;
      Y4 : constant U64 := Y1 xor X3;
      Y12 : constant U64 := Y13 xor Y14;
      Y2 : constant U64 := Y1 xor X0;
      Y5 : constant U64 := Y1 xor X6;
      Y3 : constant U64 := Y5 xor Y8;
      T1 : constant U64 := X4 xor Y12;
      Y15 : constant U64 := T1 xor X5;
      Y20 : constant U64 := T1 xor X1;
      Y6 : constant U64 := Y15 xor X7;
      Y10 : constant U64 := Y15 xor T0;
      Y11 : constant U64 := Y20 xor Y9;
      Y7 : constant U64 := X7 xor Y11;
      Y17 : constant U64 := Y10 xor Y11;
      Y19 : constant U64 := Y10 xor Y8;
      Y16 : constant U64 := T0 xor Y11;
      Y21 : constant U64 := Y13 xor Y16;
      Y18 : constant U64 := X0 xor Y16;

      --  The products: the inversion in GF(2^8).
      T2 : constant U64 := Y12 and Y15;
      T3 : constant U64 := Y3 and Y6;
      T4 : constant U64 := T3 xor T2;
      T5 : constant U64 := Y4 and X7;
      T6 : constant U64 := T5 xor T2;
      T7 : constant U64 := Y13 and Y16;
      T8 : constant U64 := Y5 and Y1;
      T9 : constant U64 := T8 xor T7;
      T10 : constant U64 := Y2 and Y7;
      T11 : constant U64 := T10 xor T7;
      T12 : constant U64 := Y9 and Y11;
      T13 : constant U64 := Y14 and Y17;
      T14 : constant U64 := T13 xor T12;
      T15 : constant U64 := Y8 and Y10;
      T16 : constant U64 := T15 xor T12;
      T17 : constant U64 := T4 xor T14;
      T18 : constant U64 := T6 xor T16;
      T19 : constant U64 := T9 xor T14;
      T20 : constant U64 := T11 xor T16;
      T21 : constant U64 := T17 xor Y20;
      T22 : constant U64 := T18 xor Y19;
      T23 : constant U64 := T19 xor Y21;
      T24 : constant U64 := T20 xor Y18;
      T25 : constant U64 := T21 xor T22;
      T26 : constant U64 := T21 and T23;
      T27 : constant U64 := T24 xor T26;
      T28 : constant U64 := T25 and T27;
      T29 : constant U64 := T28 xor T22;
      T30 : constant U64 := T23 xor T24;
      T31 : constant U64 := T22 xor T26;
      T32 : constant U64 := T31 and T30;
      T33 : constant U64 := T32 xor T24;
      T34 : constant U64 := T23 xor T33;
      T35 : constant U64 := T27 xor T33;
      T36 : constant U64 := T24 and T35;
      T37 : constant U64 := T36 xor T34;
      T38 : constant U64 := T27 xor T36;
      T39 : constant U64 := T29 and T38;
      T40 : constant U64 := T25 xor T39;
      T41 : constant U64 := T40 xor T37;
      T42 : constant U64 := T29 xor T33;
      T43 : constant U64 := T29 xor T40;
      T44 : constant U64 := T33 xor T37;
      T45 : constant U64 := T42 xor T41;
      Z0 : constant U64 := T44 and Y15;
      Z1 : constant U64 := T37 and Y6;
      Z2 : constant U64 := T33 and X7;
      Z3 : constant U64 := T43 and Y16;
      Z4 : constant U64 := T40 and Y1;
      Z5 : constant U64 := T29 and Y7;
      Z6 : constant U64 := T42 and Y11;
      Z7 : constant U64 := T45 and Y17;
      Z8 : constant U64 := T41 and Y10;
      Z9 : constant U64 := T44 and Y12;
      Z10 : constant U64 := T37 and Y3;
      Z11 : constant U64 := T33 and Y4;
      Z12 : constant U64 := T43 and Y13;
      Z13 : constant U64 := T40 and Y5;
      Z14 : constant U64 := T29 and Y2;
      Z15 : constant U64 := T42 and Y9;
      Z16 : constant U64 := T45 and Y14;
      Z17 : constant U64 := T41 and Y8;

      --  The linear layer after them.
      T46 : constant U64 := Z15 xor Z16;
      T47 : constant U64 := Z10 xor Z11;
      T48 : constant U64 := Z5 xor Z13;
      T49 : constant U64 := Z9 xor Z10;
      T50 : constant U64 := Z2 xor Z12;
      T51 : constant U64 := Z2 xor Z5;
      T52 : constant U64 := Z7 xor Z8;
      T53 : constant U64 := Z0 xor Z3;
      T54 : constant U64 := Z6 xor Z7;
      T55 : constant U64 := Z16 xor Z17;
      T56 : constant U64 := Z12 xor T48;
      T57 : constant U64 := T50 xor T53;
      T58 : constant U64 := Z4 xor T46;
      T59 : constant U64 := Z3 xor T54;
      T60 : constant U64 := T46 xor T57;
      T61 : constant U64 := Z14 xor T57;
      T62 : constant U64 := T52 xor T58;
      T63 : constant U64 := T49 xor T58;
      T64 : constant U64 := Z4 xor T59;
      T65 : constant U64 := T61 xor T62;
      T66 : constant U64 := Z1 xor T63;
      T67 : constant U64 := T64 xor T65;
      S3 : constant U64 := T53 xor T66;
   begin
      State (7) := T59 xor T63;
      State (6) := T64 xor S3 xor All_Ones;
      State (5) := T55 xor T67 xor All_Ones;
      State (4) := S3;
      State (3) := T51 xor T66;
      State (2) := T47 xor T65;
      State (1) := T56 xor T62 xor All_Ones;
      State (0) := T48 xor T60 xor All_Ones;
   end Sub_Bytes;

   --  The inverse of the affine step that ends the S-box.
   procedure Inverse_Affine (State : in out Planes)
     with Post => True
   is
      S : constant Planes := State;
   begin
      for I in Planes'Range loop
         State (I) := S ((I + 2) mod 8) xor S ((I + 5) mod 8)
           xor S ((I + 7) mod 8);
      end loop;
      --  The constant 16#05#.
      State (0) := State (0) xor All_Ones;
      State (2) := State (2) xor All_Ones;
   end Inverse_Affine;

   --  The S-box is an inversion in GF(2^8), then the affine step. Without
   --  that step before and after it, it is the inversion of the bytes that
   --  the affine step had made: the inverse S-box.
   procedure Inverse_Sub_Bytes (State : in out Planes)
     with Post => True
   is
   begin
      Inverse_Affine (State);
      Sub_Bytes (State);
      Inverse_Affine (State);
   end Inverse_Sub_Bytes;

   --  Row R has bits 16 * R to 16 * R + 15 of a plane, four for each column.

   --  Moves rows 2 and 3 two columns.
   function Two_Columns (Plane : U64) return U64 is
     ((Plane and 16#0000_0000_FFFF_FFFF#)
      or (Interfaces.Shift_Right (Plane, 8) and 16#00FF_00FF_0000_0000#)
      or (Interfaces.Shift_Left (Plane, 8) and 16#FF00_FF00_0000_0000#))
     with Post => True;

   --  Row R moves R columns left: rows 2 and 3 two, then 1 and 3 one.
   procedure Shift_Rows (State : in out Planes)
     with Post => True
   is
   begin
      for Plane of State loop
         Plane := Two_Columns (Plane);
         Plane := (Plane and 16#0000_FFFF_0000_FFFF#)
           or (Interfaces.Shift_Right (Plane, 4)
               and 16#0FFF_0000_0FFF_0000#)
           or (Interfaces.Shift_Left (Plane, 12)
               and 16#F000_0000_F000_0000#);
      end loop;
   end Shift_Rows;

   --  Row R moves R columns right.
   procedure Inverse_Shift_Rows (State : in out Planes)
     with Post => True
   is
   begin
      for Plane of State loop
         Plane := Two_Columns (Plane);
         Plane := (Plane and 16#0000_FFFF_0000_FFFF#)
           or (Interfaces.Shift_Left (Plane, 4)
               and 16#FFF0_0000_FFF0_0000#)
           or (Interfaces.Shift_Right (Plane, 12)
               and 16#000F_0000_000F_0000#);
      end loop;
   end Inverse_Shift_Rows;

   --  Twice every byte in GF(2^8): x^8 = x^4 + x^3 + x + 1.
   function Times_2 (Value : Planes) return Planes is
     (Value (7),
      Value (0) xor Value (7),
      Value (1),
      Value (2) xor Value (7),
      Value (3) xor Value (7),
      Value (4),
      Value (5),
      Value (6))
     with Post => True;

   --  In each column, row R becomes 2 * A (R) + 3 * A (R + 1) + A (R + 2)
   --  + A (R + 3), which is A (R) + Sum (R) + Sum (R + 2) + 2 * Sum (R) with
   --  Sum (R) = A (R) + A (R + 1). A rotation by 16 places brings row R + 1
   --  to row R.
   procedure Mix_Columns (State : in out Planes)
     with Post => True
   is
      Sum, Twice : Planes;
   begin
      for I in Planes'Range loop
         Sum (I) := State (I) xor Interfaces.Rotate_Right (State (I), 16);
      end loop;
      Twice := Times_2 (Sum);
      for I in Planes'Range loop
         State (I) := State (I) xor Sum (I)
           xor Interfaces.Rotate_Right (Sum (I), 32) xor Twice (I);
      end loop;
   end Mix_Columns;

   --  The inverse polynomial 11 x^3 + 13 x^2 + 9 x + 14 is MixColumns'
   --  3 x^3 + x^2 + x + 2 times 4 x^2 + 5, so each A (R) first becomes
   --  5 * A (R) + 4 * A (R + 2) = A (R) + 4 * (A (R) + A (R + 2)).
   procedure Inverse_Mix_Columns (State : in out Planes)
     with Post => True
   is
      Sum : Planes;
   begin
      for I in Planes'Range loop
         Sum (I) := State (I) xor Interfaces.Rotate_Right (State (I), 32);
      end loop;
      Sum := Times_2 (Times_2 (Sum));
      for I in Planes'Range loop
         State (I) := State (I) xor Sum (I);
      end loop;
      Mix_Columns (State);
   end Inverse_Mix_Columns;

   procedure Add_Round_Key (State : in out Planes; Round_Key : Planes)
     with Post => True
   is
   begin
      for I in Planes'Range loop
         State (I) := State (I) xor Round_Key (I);
      end loop;
   end Add_Round_Key;

   Round_Constants : constant SMB.Bytes (1 .. 10) :=
     (16#01#, 16#02#, 16#04#, 16#08#, 16#10#,
      16#20#, 16#40#, 16#80#, 16#1B#, 16#36#);

   --  SubWord: SubBytes of a block that starts with the word.
   function Sub_Word (Value : Four_Bytes) return Four_Bytes
     with Post => True
   is
      State : Planes := (others => 0);
   begin
      Load
        (State, 0,
         (Value (0), Value (1), Value (2), Value (3), others => 0));
      Transpose (State);
      Sub_Bytes (State);
      Transpose (State);
      return Stored (State, 0) (0 .. 3);
   end Sub_Word;

   --  The planes of a round key, the same for each of the four blocks.
   function Round_Key_Planes (Round_Key : Block) return Planes
     with Post => True
   is
      Result : Planes := (others => 0);
   begin
      for N in Four_Blocks'Range loop
         Load (Result, N, Round_Key);
      end loop;
      Transpose (Result);
      return Result;
   end Round_Key_Planes;

   --  FIPS 197 5.2, word by word: word I is word I - Nk xor a function of
   --  word I - 1, where Nk is the key's length in words, 4 or 8. Every
   --  Nk-th word takes SubWord (RotWord (word I - 1)) xor a round constant,
   --  and with AES-256 each word halfway between takes SubWord (word I - 1).
   --  The branches depend on the key's length, not on its bytes.
   procedure Expand_Key (Key : SMB.Bytes; Schedule : out Key_Schedule) is
      Long : constant Boolean := Key'Length = 32;
      Key_Words : constant Positive := (if Long then 8 else 4);
      Rounds : constant Round_Count := (if Long then 14 else 10);
      W : SMB.Bytes (0 .. 239) := (others => 0);
   begin
      W (0 .. Key'Length - 1) := Key;
      for I in Key_Words .. 4 * Rounds + 3 loop
         declare
            Previous : constant Four_Bytes := W (4 * I - 4 .. 4 * I - 1);
            Position : constant Natural := (if Long then I mod 8 else I mod 4);
            Temp : Four_Bytes := Previous;
         begin
            if Position = 0 then
               Temp := Sub_Word
                 ((Previous (1), Previous (2), Previous (3), Previous (0)));
               Temp (0) := Temp (0)
                 xor Round_Constants (if Long then I / 8 else I / 4);
            elsif Long and then Position = 4 then
               Temp := Sub_Word (Previous);
            end if;
            for K in Temp'Range loop
               W (4 * I + K) := W (4 * (I - Key_Words) + K) xor Temp (K);
            end loop;
         end;
      end loop;
      Schedule := (Rounds => Rounds, others => <>);
      for Round in 0 .. Rounds loop
         Schedule.Round_Keys (Round) :=
           Round_Key_Planes (W (16 * Round .. 16 * Round + 15));
      end loop;
   end Expand_Key;

   procedure Encrypt_Planes
     (Schedule : Key_Schedule; State : in out Planes)
     with Pre => Ready (Schedule),
       Post => True
   is
   begin
      Transpose (State);
      Add_Round_Key (State, Schedule.Round_Keys (0));
      for Round in 1 .. Schedule.Rounds - 1 loop
         Sub_Bytes (State);
         Shift_Rows (State);
         Mix_Columns (State);
         Add_Round_Key (State, Schedule.Round_Keys (Round));
      end loop;
      Sub_Bytes (State);
      Shift_Rows (State);
      Add_Round_Key (State, Schedule.Round_Keys (Schedule.Rounds));
      Transpose (State);
   end Encrypt_Planes;

   function Encrypt (Schedule : Key_Schedule; Plain : Block) return Block is
      State : Planes := (others => 0);
   begin
      Load (State, 0, Plain);
      Encrypt_Planes (Schedule, State);
      return Stored (State, 0);
   end Encrypt;

   procedure Encrypt_Four
     (Schedule : Key_Schedule; Blocks : in out Four_Blocks)
   is
      State : Planes := (others => 0);
   begin
      for N in Four_Blocks'Range loop
         Load (State, N, Blocks (N));
      end loop;
      Encrypt_Planes (Schedule, State);
      for N in Four_Blocks'Range loop
         Blocks (N) := Stored (State, N);
      end loop;
   end Encrypt_Four;

   --  FIPS 197 5.3: the steps of Encrypt undone, from the last to the first.
   function Decrypt (Schedule : Key_Schedule; Cipher : Block) return Block is
      State : Planes := (others => 0);
   begin
      Load (State, 0, Cipher);
      Transpose (State);
      Add_Round_Key (State, Schedule.Round_Keys (Schedule.Rounds));
      for Round in reverse 1 .. Schedule.Rounds - 1 loop
         Inverse_Shift_Rows (State);
         Inverse_Sub_Bytes (State);
         Add_Round_Key (State, Schedule.Round_Keys (Round));
         Inverse_Mix_Columns (State);
      end loop;
      Inverse_Shift_Rows (State);
      Inverse_Sub_Bytes (State);
      Add_Round_Key (State, Schedule.Round_Keys (0));
      Transpose (State);
      return Stored (State, 0);
   end Decrypt;

end SMB.AES;
