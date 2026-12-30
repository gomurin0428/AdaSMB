with Ada.Text_IO;
with Ada.Unchecked_Deallocation;
with SMB.SHA1;

package body Kerberos_Crypto_Tests is
   use type SMB.Bytes;

   Checks : Natural := 0;

   procedure Check (Actual, Expected : SMB.Bytes; Name : String) is
   begin
      Checks := Checks + 1;
      if Actual /= Expected then
         raise Program_Error with Name;
      end if;
   end Check;

   function ASCII (Value : String) return SMB.Bytes is
      Result : SMB.Bytes (0 .. Value'Length - 1);
   begin
      for I in Result'Range loop
         Result (I) := SMB.Byte (Character'Pos (Value (Value'First + I)));
      end loop;
      return Result;
   end ASCII;

   function Hex (Value : String) return SMB.Bytes is
      Result : SMB.Bytes (0 .. Value'Length / 2 - 1);
   begin
      for I in Result'Range loop
         Result (I) := SMB.Byte'Value
           ("16#" & Value (Value'First + 2 * I .. Value'First + 2 * I + 1)
            & "#");
      end loop;
      return Result;
   end Hex;

   --  The examples of FIPS 180-4, one million "a", and the digest of the
   --  digests of every length from 0 to 200 bytes, which passes the padding's
   --  boundaries (55 and 56 bytes, 63 and 64) three times. The last value
   --  comes from Python's hashlib.
   procedure Test_Hash is
      type Bytes_Access is access SMB.Bytes;
      procedure Free is new Ada.Unchecked_Deallocation
        (SMB.Bytes, Bytes_Access);
      Million : Bytes_Access :=
        new SMB.Bytes'(0 .. 999_999 => SMB.Byte (Character'Pos ('a')));
      Digests : SMB.Bytes (0 .. 201 * 20 - 1);
   begin
      Check
        (SMB.SHA1.Hash (ASCII ("")),
         Hex ("da39a3ee5e6b4b0d3255bfef95601890afd80709"), "SHA-1 empty");
      Check
        (SMB.SHA1.Hash (ASCII ("abc")),
         Hex ("a9993e364706816aba3e25717850c26c9cd0d89d"), "SHA-1 abc");
      Check
        (SMB.SHA1.Hash
           (ASCII ("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
         Hex ("84983e441c3bd26ebaae4aa1f95129e5e54670f1"),
         "SHA-1 448-bit message");
      Check
        (SMB.SHA1.Hash (Million.all),
         Hex ("34aa973cd4c4daa4f61eeb2bdbad27316534016f"),
         "SHA-1 one million a");
      Free (Million);
      for Length in 0 .. 200 loop
         declare
            Message : SMB.Bytes (1 .. Length);
         begin
            for I in Message'Range loop
               Message (I) := SMB.Byte ((I * 7 + Length) mod 256);
            end loop;
            Digests (20 * Length .. 20 * Length + 19) :=
              SMB.SHA1.Hash (Message);
         end;
      end loop;
      Check
        (SMB.SHA1.Hash (Digests),
         Hex ("d42d0d2690968d269408317432b058e873d9e2f1"),
         "SHA-1 of the digests of lengths 0 to 200");
   end Test_Hash;

   --  RFC 2202 section 3.
   procedure Test_HMAC is
      Repeated_AA : constant SMB.Bytes (1 .. 80) := (others => 16#AA#);
   begin
      Check
        (SMB.SHA1.HMAC ((1 .. 20 => 16#0B#), ASCII ("Hi There")),
         Hex ("b617318655057264e28bc0b6fb378c8ef146be00"), "HMAC-SHA1 1");
      Check
        (SMB.SHA1.HMAC
           (ASCII ("Jefe"), ASCII ("what do ya want for nothing?")),
         Hex ("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"), "HMAC-SHA1 2");
      Check
        (SMB.SHA1.HMAC ((1 .. 20 => 16#AA#), (1 .. 50 => 16#DD#)),
         Hex ("125d7342b9ac11cd91a39af48aa17b4f63f175d3"), "HMAC-SHA1 3");
      Check
        (SMB.SHA1.HMAC
           (Hex ("0102030405060708090a0b0c0d0e0f10111213141516171819"),
            (1 .. 50 => 16#CD#)),
         Hex ("4c9007f4026250c6bc8414f9bf50c86c2d7235da"), "HMAC-SHA1 4");
      Check
        (SMB.SHA1.HMAC ((1 .. 20 => 16#0C#), ASCII ("Test With Truncation")),
         Hex ("4c1a03424b55e07fe7f27be1d58bb9324a9a5a04"), "HMAC-SHA1 5");
      Check
        (SMB.SHA1.HMAC
           (Repeated_AA,
            ASCII ("Test Using Larger Than Block-Size Key - Hash Key First")),
         Hex ("aa4ae5e15272d00e95705637ce8a3b55ed402112"), "HMAC-SHA1 6");
      Check
        (SMB.SHA1.HMAC
           (Repeated_AA,
            ASCII ("Test Using Larger Than Block-Size Key and Larger Than One "
                   & "Block-Size Data")),
         Hex ("e8e99d0f45237d786d6bbaa7965c7808bbff1a91"), "HMAC-SHA1 7");
   end Test_HMAC;

   --  RFC 6070 without its case of 16,777,216 iterations, and the PBKDF2
   --  outputs of RFC 3962 appendix B.
   procedure Test_PBKDF2 is
      procedure Check_Key
        (Password, Salt : SMB.Bytes;
         Iterations : Positive;
         Expected : String;
         Name : String)
      is
         Key : SMB.Bytes (1 .. Expected'Length / 2);
      begin
         SMB.SHA1.PBKDF2 (Password, Salt, Iterations, Key);
         Check (Key, Hex (Expected), Name);
      end Check_Key;

      --  The 128-bit output is the first half of the 256-bit one.
      procedure Check_RFC_3962
        (Password, Salt : SMB.Bytes;
         Iterations : Positive;
         Expected : String;
         Name : String) is
      begin
         Check_Key (Password, Salt, Iterations, Expected, Name & ", 256 bits");
         Check_Key
           (Password, Salt, Iterations,
            Expected (Expected'First .. Expected'First + 31),
            Name & ", 128 bits");
      end Check_RFC_3962;

      Raeburn : constant SMB.Bytes := ASCII ("ATHENA.MIT.EDUraeburn");
   begin
      Check_Key
        (ASCII ("password"), ASCII ("salt"), 1,
         "0c60c80f961f0e71f3a9b524af6012062fe037a6", "RFC 6070, 1 iteration");
      Check_Key
        (ASCII ("password"), ASCII ("salt"), 2,
         "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957", "RFC 6070, 2 iterations");
      Check_Key
        (ASCII ("password"), ASCII ("salt"), 4096,
         "4b007901b765489abead49d926f721d065a429c1",
         "RFC 6070, 4,096 iterations");
      Check_Key
        (ASCII ("passwordPASSWORDpassword"),
         ASCII ("saltSALTsaltSALTsaltSALTsaltSALTsalt"), 4096,
         "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038",
         "RFC 6070, 25 bytes");
      Check_Key
        (ASCII ("pass" & Character'Val (0) & "word"),
         ASCII ("sa" & Character'Val (0) & "lt"), 4096,
         "56fa6aa75548099dcc37d7f03425e0c3", "RFC 6070, embedded NUL");

      Check_RFC_3962
        (ASCII ("password"), Raeburn, 1,
         "cdedb5281bb2f801565a1122b2563515"
         & "0ad1f7a04bb9f3a333ecc0e2e1f70837", "RFC 3962, 1 iteration");
      Check_RFC_3962
        (ASCII ("password"), Raeburn, 2,
         "01dbee7f4a9e243e988b62c73cda935d"
         & "a05378b93244ec8f48a99e61ad799d86", "RFC 3962, 2 iterations");
      Check_RFC_3962
        (ASCII ("password"), Raeburn, 1200,
         "5c08eb61fdf71e4e4ec3cf6ba1f5512b"
         & "a7e52ddbc5e5142f708a31e2e62b1e13", "RFC 3962, 1,200 iterations");
      Check_RFC_3962
        (ASCII ("password"), Hex ("1234567878563412"), 5,
         "d1daa78615f287e6a1c8b120d7062a49"
         & "3f98d203e6be49a6adf4fa574b6e64ee", "RFC 3962, binary salt");
      Check_RFC_3962
        ((1 .. 64 => SMB.Byte (Character'Pos ('X'))),
         ASCII ("pass phrase equals block size"), 1200,
         "139c30c0966bc32ba55fdbf212530ac9"
         & "c5ec59f1a452f5cc9ad940fea0598ed1", "RFC 3962, 64 characters");
      Check_RFC_3962
        ((1 .. 65 => SMB.Byte (Character'Pos ('X'))),
         ASCII ("pass phrase exceeds block size"), 1200,
         "9ccad6d468770cd51b10e6a68721be61"
         & "1a8b4d282601db3b36be9246915ec82a", "RFC 3962, 65 characters");
      Check_RFC_3962
        (Hex ("f09d849e"), ASCII ("EXAMPLE.COMpianist"), 50,
         "6b9cf26d45455a43a5b8bb276a403b39"
         & "e7fe37a0c41e02c281ff3069e1e94f52", "RFC 3962, a G clef");
   end Test_PBKDF2;

   procedure Run is
   begin
      Checks := 0;
      Test_Hash;
      Test_HMAC;
      Test_PBKDF2;
      Ada.Text_IO.Put_Line
        ("Kerberos primitives:" & Checks'Image & " known answers passed");
   end Run;
end Kerberos_Crypto_Tests;
