with SMB.AES;
with SMB.SHA1;

--  Kerberos' encryption types 17 and 18, aes128-cts-hmac-sha1-96 and
--  aes256-cts-hmac-sha1-96 (RFC 3961 and RFC 3962): the password's key, and
--  the encryption and the checksums of the protocol's messages.
--
--  A protocol key encrypts nothing itself. Each use of it (Key_Usage, RFC
--  4120 7.5.1) derives keys of its own from it, so that a part of one
--  message cannot pass for a part of another.
--
--  The proof covers run-time safety and all-zero data after a rejected
--  checksum. The vectors of the two RFCs cover n-fold, the password's key
--  and ciphertext stealing. They have none for the keys of a usage, a whole
--  message or a checksum: the vectors of MIT krb5's own tests cover those.
--  The comparison with Python extends both to other lengths and values.
--
--  Nothing else is wiped: not the derived keys in the body's frames, and not
--  the copies the compiler leaves on the stack. A rejected Open also leaves
--  there the checksum that the forged message would have needed.
package SMB.Kerberos_Crypto is
   pragma SPARK_Mode (On);
   use type SMB.Byte;

   type Encryption_Type is (AES_128, AES_256);

   function Key_Length (Kind : Encryption_Type) return Positive is
     (if Kind = AES_128 then 16 else 32);

   --  An AES-128 key is the first 16 bytes of Value, and the others are not
   --  used.
   type Protocol_Key is record
      Kind : Encryption_Type;
      Value : SMB.AES.Key_256;
   end record;

   subtype Key_Usage is Positive range 1 .. 255;

   --  Every encrypted part starts with a random block, the confounder, and
   --  ends with a checksum.
   subtype Confounder is SMB.AES.Block;
   subtype Checksum_96 is SMB.Bytes (0 .. 11);
   Overhead : constant := Confounder'Length + Checksum_96'Length;
   Maximum_Length : constant := SMB.SHA1.Maximum_Input;

   function String_To_Key
     (Kind : Encryption_Type;
      Password, Salt : SMB.Bytes;
      Iterations : Positive) return Protocol_Key
   with Pre => Password'Length <= SMB.SHA1.Maximum_Input
     and then Salt'Length <= SMB.SHA1.Maximum_Salt,
     Post => String_To_Key'Result.Kind = Kind;

   --  Encrypts in place. Data has room for the confounder, then the plain
   --  text, then room for the checksum.
   procedure Seal
     (Key : Protocol_Key;
      Usage : Key_Usage;
      Random : Confounder;
      Data : in out SMB.Bytes)
   with Pre => Data'Length in Overhead .. Maximum_Length;

   --  Decrypts in place, and leaves the plain text where Seal takes it.
   procedure Open
     (Key : Protocol_Key;
      Usage : Key_Usage;
      Data : in out SMB.Bytes;
      Authentic : out Boolean)
   with Pre => Data'Length in Overhead .. Maximum_Length,
     Post => (if not Authentic then (for all B of Data => B = 0));

   --  The checksum types 15 (AES-128) and 16 (AES-256).
   function Checksum
     (Key : Protocol_Key;
      Usage : Key_Usage;
      Message : SMB.Bytes) return Checksum_96
   with Pre => Message'Length <= Maximum_Length;

   --  What the above is made of, visible for the RFCs' vectors.

   --  RFC 3961 5.1: Data repeated, each time rotated 13 bits further to the
   --  right, and the pieces as long as Result added in ones' complement.
   Maximum_Fold : constant := 64;

   procedure N_Fold (Data : SMB.Bytes; Result : out SMB.Bytes)
   with Pre => Data'Length in 1 .. Maximum_Fold
     and then Result'Length in 1 .. Maximum_Fold;

   --  CBC mode with a zero initial vector and ciphertext stealing: the last
   --  two blocks change places, and the last is cut to the length of the
   --  plain text's.
   procedure Encrypt_CTS (Key : Protocol_Key; Data : in out SMB.Bytes)
   with Pre => Data'Length in SMB.AES.Block'Length .. Maximum_Length;

   procedure Decrypt_CTS (Key : Protocol_Key; Data : in out SMB.Bytes)
   with Pre => Data'Length in SMB.AES.Block'Length .. Maximum_Length;
end SMB.Kerberos_Crypto;
