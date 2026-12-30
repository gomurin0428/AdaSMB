--  SHA-1 (FIPS 180-4), HMAC-SHA1 (RFC 2104) and PBKDF2 with HMAC-SHA1
--  (RFC 8018 5.2), which Kerberos' AES encryption types are made of
--  (RFC 3962): HMAC-SHA1, cut to 96 bits, protects every encrypted part, and
--  PBKDF2 turns a password into a key. SHA-1 is broken as a
--  collision-resistant hash, which neither of the two relies on; nothing
--  else in the library uses it.
--
--  The proof covers run-time safety. The published vectors and the
--  comparison with Python cover the values. Nothing is wiped: not the
--  states that stand for a key in the body's frames, and not the copies the
--  compiler leaves on the stack.
package SMB.SHA1 is
   pragma SPARK_Mode (On);

   Maximum_Input : constant := SMB.Maximum_Frame_Size;

   subtype Digest_160 is SMB.Bytes (0 .. 19);

   function Hash (Message : SMB.Bytes) return Digest_160
   with Pre => Message'Length <= Maximum_Input;

   function HMAC (Key, Message : SMB.Bytes) return Digest_160
   with Pre => Key'Length <= Maximum_Input
     and then Message'Length <= Maximum_Input;

   --  A Kerberos salt is the realm and the user's name.
   Maximum_Salt : constant := 1_024;
   --  Kerberos takes 16 or 32 bytes.
   Maximum_Derived_Key : constant := 64;

   --  Fills Key. The time it takes grows with Iterations, which the caller
   --  bounds when it comes from the network, and with every 20 bytes of Key.
   procedure PBKDF2
     (Password, Salt : SMB.Bytes;
      Iterations : Positive;
      Key : out SMB.Bytes)
   with Pre => Password'Length <= Maximum_Input
     and then Salt'Length <= Maximum_Salt
     and then Key'Length in 1 .. Maximum_Derived_Key;
end SMB.SHA1;
