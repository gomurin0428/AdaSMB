with Interfaces;
with SMB.Crypto;

package body SMB.Kerberos_Crypto is
   pragma SPARK_Mode (On);

   use type SMB.Word;

   --  Each helper has a contract, if only Post => True, so that GNATprove
   --  proves it once and not again in every caller.

   subtype Block is SMB.AES.Block;
   Block_Size : constant := Block'Length;

   function "xor" (Left, Right : Block) return Block
     with Post => True
   is
      Result : Block;
   begin
      for I in Block'Range loop
         Result (I) := Left (I) xor Right (I);
      end loop;
      return Result;
   end "xor";

   procedure N_Fold (Data : SMB.Bytes; Result : out SMB.Bytes) is
      Length : constant Positive := Data'Length;
      Bits : constant Positive := 8 * Length;
      --  The copies whose total length is a multiple of Result's.
      Copies : Positive range 1 .. Maximum_Fold := 1;
      Sum : SMB.Word := 0;
   begin
      Result := (others => 0);
      while Copies < Result'Length
        and then Copies * Length mod Result'Length /= 0
      loop
         Copies := Copies + 1;
         pragma Loop_Variant (Increases => Copies);
      end loop;
      --  From the last byte to the first. Sum carries from one byte to the
      --  one before it, and from the first byte of a piece to the last of
      --  the piece before: that is the ones' complement's carry.
      for I in reverse 0 .. Copies * Length - 1 loop
         declare
            --  Byte I starts at this bit of Data.
            From : constant Natural :=
              (8 * (I mod Length) + (Bits - 13 * (I / Length) mod Bits))
              mod Bits;
            Left : constant SMB.Word :=
              SMB.Word (Data (Data'First + From / 8));
            Right : constant SMB.Word :=
              SMB.Word (Data (Data'First + (From / 8 + 1) mod Length));
            At_Byte : constant Natural := Result'First + I mod Result'Length;
         begin
            Sum := Sum + SMB.Word (Result (At_Byte))
              + (Interfaces.Shift_Right (256 * Left + Right, 8 - From mod 8)
                 and 16#FF#);
            Result (At_Byte) := SMB.Byte (Sum and 16#FF#);
            Sum := Interfaces.Shift_Right (Sum, 8);
         end;
      end loop;
      --  The first piece's carry. It cannot carry out of the first byte once
      --  more: that takes a sum of all ones and a carry, which every piece
      --  before would have had to leave too, and the start is zeros.
      for I in reverse Result'Range loop
         Sum := Sum + SMB.Word (Result (I));
         Result (I) := SMB.Byte (Sum and 16#FF#);
         Sum := Interfaces.Shift_Right (Sum, 8);
      end loop;
   end N_Fold;

   procedure Expand
     (Key : Protocol_Key; Schedule : out SMB.AES.Key_Schedule)
     with Post => SMB.AES.Ready (Schedule)
   is
   begin
      SMB.AES.Expand_Key
        (Key.Value (0 .. Key_Length (Key.Kind) - 1), Schedule);
   end Expand;

   --  RFC 3961 5.1 and 5.3: DK. AES takes any bytes as a key, so the key is
   --  what DR gives: the folded constant encrypted, and that encrypted
   --  again.
   function Derive
     (Key : Protocol_Key; Purpose : SMB.Bytes) return Protocol_Key
     with Pre => Purpose'Length in 1 .. Maximum_Fold,
       Post => Derive'Result.Kind = Key.Kind
   is
      Schedule : SMB.AES.Key_Schedule;
      Part : Block;
      Result : Protocol_Key := (Kind => Key.Kind, Value => (others => 0));
   begin
      N_Fold (Purpose, Part);
      Expand (Key, Schedule);
      Part := SMB.AES.Encrypt (Schedule, Part);
      Result.Value (0 .. 15) := Part;
      if Key.Kind = AES_256 then
         Result.Value (16 .. 31) := SMB.AES.Encrypt (Schedule, Part);
      end if;
      return Result;
   end Derive;

   --  RFC 3961 5.3: the last byte of what the key of one usage is derived
   --  with.
   For_Encryption : constant SMB.Byte := 16#AA#;
   For_Integrity : constant SMB.Byte := 16#55#;
   For_Checksum : constant SMB.Byte := 16#99#;

   function Usage_Key
     (Key : Protocol_Key; Usage : Key_Usage; Purpose : SMB.Byte)
      return Protocol_Key
   is
     (Derive (Key, (0, 0, 0, SMB.Byte (Usage), Purpose)));

   function MAC (Key : Protocol_Key; Message : SMB.Bytes) return Checksum_96
     with Pre => Message'Length <= Maximum_Length,
       Post => True
   is
      Digest : constant SMB.SHA1.Digest_160 :=
        SMB.SHA1.HMAC (Key.Value (0 .. Key_Length (Key.Kind) - 1), Message);
   begin
      return Digest (Checksum_96'Range);
   end MAC;

   function Checksum
     (Key : Protocol_Key;
      Usage : Key_Usage;
      Message : SMB.Bytes) return Checksum_96
   is
     (MAC (Usage_Key (Key, Usage, For_Checksum), Message));

   --  "kerberos"
   String_To_Key_Constant : constant SMB.Bytes (0 .. 7) :=
     (16#6B#, 16#65#, 16#72#, 16#62#, 16#65#, 16#72#, 16#6F#, 16#73#);

   function String_To_Key
     (Kind : Encryption_Type;
      Password, Salt : SMB.Bytes;
      Iterations : Positive) return Protocol_Key
   is
      Key : Protocol_Key := (Kind => Kind, Value => (others => 0));
   begin
      SMB.SHA1.PBKDF2
        (Password, Salt, Iterations, Key.Value (0 .. Key_Length (Kind) - 1));
      return Derive (Key, String_To_Key_Constant);
   end String_To_Key;

   --  Block N of Data, counted from 0.
   function Block_Of (Data : SMB.Bytes; N : Natural) return Block is
     (Data (Data'First + Block_Size * N ..
            Data'First + Block_Size * N + (Block_Size - 1)))
   with Pre => Data'Length <= Maximum_Length
     and then N < Data'Length / Block_Size;

   procedure Put_Block (Data : in out SMB.Bytes; N : Natural; Value : Block)
     with Pre => Data'Length <= Maximum_Length
       and then N < Data'Length / Block_Size,
       Post => True
   is
   begin
      Data (Data'First + Block_Size * N ..
            Data'First + Block_Size * N + (Block_Size - 1)) := Value;
   end Put_Block;

   procedure Encrypt_CTS (Key : Protocol_Key; Data : in out SMB.Bytes) is
      --  The blocks before the last one, which has 1 to 16 bytes.
      Before : constant Natural := (Data'Length - 1) / Block_Size;
      Schedule : SMB.AES.Key_Schedule;
      Chain : Block := (others => 0);
      Last : Block;
   begin
      Expand (Key, Schedule);
      for N in 0 .. Before - 1 loop
         Chain := SMB.AES.Encrypt (Schedule, Chain xor Block_Of (Data, N));
         Put_Block (Data, N, Chain);
      end loop;
      --  The last block, filled up with zeros. What it encrypts to takes
      --  the place of the block before it, whose first bytes take its own.
      Last := Chain;
      for I in Block_Size * Before .. Data'Length - 1 loop
         Last (I mod Block_Size) :=
           Last (I mod Block_Size) xor Data (Data'First + I);
         Data (Data'First + I) := Chain (I mod Block_Size);
      end loop;
      Last := SMB.AES.Encrypt (Schedule, Last);
      Put_Block (Data, (if Before > 0 then Before - 1 else 0), Last);
   end Encrypt_CTS;

   procedure Decrypt_CTS (Key : Protocol_Key; Data : in out SMB.Bytes) is
      Before : constant Natural := (Data'Length - 1) / Block_Size;
      Schedule : SMB.AES.Key_Schedule;
      Chain : Block := (others => 0);
      Cipher, Last : Block;
   begin
      Expand (Key, Schedule);
      if Before = 0 then
         Put_Block (Data, 0, SMB.AES.Decrypt (Schedule, Block_Of (Data, 0)));
         return;
      end if;
      for N in 0 .. Before - 2 loop
         Cipher := Block_Of (Data, N);
         Put_Block (Data, N, SMB.AES.Decrypt (Schedule, Cipher) xor Chain);
         Chain := Cipher;
      end loop;
      --  The last block's plain text, filled up with zeros, xor the block
      --  before it as that was encrypted. Its first bytes are at the end of
      --  Data, and the others show here where the zeros were.
      Last := SMB.AES.Decrypt (Schedule, Block_Of (Data, Before - 1));
      for I in Block_Size * Before .. Data'Length - 1 loop
         declare
            Stolen : constant SMB.Byte := Data (Data'First + I);
         begin
            Data (Data'First + I) := Last (I mod Block_Size) xor Stolen;
            Last (I mod Block_Size) := Stolen;
         end;
      end loop;
      Put_Block
        (Data, Before - 1, SMB.AES.Decrypt (Schedule, Last) xor Chain);
   end Decrypt_CTS;

   procedure Seal
     (Key : Protocol_Key;
      Usage : Key_Usage;
      Random : Confounder;
      Data : in out SMB.Bytes)
   is
      Encrypted_Last : constant Natural :=
        Data'Last - Checksum_96'Length;
      Tag : Checksum_96;
   begin
      Put_Block (Data, 0, Random);
      Tag := MAC
        (Usage_Key (Key, Usage, For_Integrity),
         Data (Data'First .. Encrypted_Last));
      Encrypt_CTS
        (Usage_Key (Key, Usage, For_Encryption),
         Data (Data'First .. Encrypted_Last));
      Data (Encrypted_Last + 1 .. Data'Last) := Tag;
   end Seal;

   procedure Open
     (Key : Protocol_Key;
      Usage : Key_Usage;
      Data : in out SMB.Bytes;
      Authentic : out Boolean)
   is
      Encrypted_Last : constant Natural :=
        Data'Last - Checksum_96'Length;
   begin
      Decrypt_CTS
        (Usage_Key (Key, Usage, For_Encryption),
         Data (Data'First .. Encrypted_Last));
      Authentic := SMB.Crypto.Constant_Time_Equal
        (MAC (Usage_Key (Key, Usage, For_Integrity),
              Data (Data'First .. Encrypted_Last)),
         Data (Encrypted_Last + 1 .. Data'Last));
      if not Authentic then
         Data := (others => 0);
      end if;
   end Open;
end SMB.Kerberos_Crypto;
