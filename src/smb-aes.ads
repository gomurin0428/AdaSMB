with Interfaces;

--  AES-128 and AES-256 (FIPS 197), the block cipher under SMB 3.1.1's
--  AES-CMAC signing and AES-CCM/AES-GCM encryption, which never run it
--  backwards, and under Kerberos' encryption, whose CBC mode does.
--
--  The bytes of four blocks are kept as eight 64-bit words, one for each bit
--  of a byte, and every step is made of shifts, "and", "or" and "xor" on
--  whole words, so no table index or branch depends on the key or the data.
--  That is a coding rule, not a proved property: the proof covers run-time
--  safety, and the known-answer and differential tests cover the results.
--
--  Four blocks take less than twice as long as one. A mode that knows its
--  blocks beforehand, as counter mode does, uses Encrypt_Four.
package SMB.AES is
   pragma SPARK_Mode (On);

   subtype Block is SMB.Bytes (0 .. 15);
   type Four_Blocks is array (0 .. 3) of Block;
   subtype Key_128 is SMB.Bytes (0 .. 15);
   subtype Key_256 is SMB.Bytes (0 .. 31);

   --  The round keys of one key: eleven for AES-128, fifteen for AES-256.
   --  A schedule is Ready only once Expand_Key has filled it, so Encrypt
   --  never runs on the zero default.
   type Key_Schedule is private;

   function Ready (Schedule : Key_Schedule) return Boolean;

   --  A 16-byte key selects AES-128 and a 32-byte key AES-256.
   procedure Expand_Key (Key : SMB.Bytes; Schedule : out Key_Schedule)
   with Pre => Key'Length = 16 or else Key'Length = 32,
     Post => Ready (Schedule);

   function Encrypt (Schedule : Key_Schedule; Plain : Block) return Block
   with Pre => Ready (Schedule);

   --  Encrypts each of the four blocks on its own, as Encrypt does.
   procedure Encrypt_Four
     (Schedule : Key_Schedule; Blocks : in out Four_Blocks)
   with Pre => Ready (Schedule);

   function Decrypt (Schedule : Key_Schedule; Cipher : Block) return Block
   with Pre => Ready (Schedule);

private
   --  The state of four blocks: bit 16 * R + 4 * C + N of Planes (I) is bit I
   --  of the byte in row R and column C, byte 4 * C + R, of block N.
   type Planes is array (0 .. 7) of Interfaces.Unsigned_64;

   --  0 until Expand_Key runs, then 10 or 14.
   subtype Round_Count is Natural range 0 .. 14;
   type Round_Key_Array is array (Round_Count) of Planes;

   --  Every round key stands four times in its planes, once for each block.
   type Key_Schedule is record
      Round_Keys : Round_Key_Array := (others => (others => 0));
      Rounds : Round_Count := 0;
   end record;

   function Ready (Schedule : Key_Schedule) return Boolean is
     (Schedule.Rounds = 10 or else Schedule.Rounds = 14);
end SMB.AES;
