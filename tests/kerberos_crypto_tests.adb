with Ada.Text_IO;
with Ada.Unchecked_Deallocation;
with SMB.AES;
with SMB.Kerberos_Crypto;
with SMB.SHA1;

package body Kerberos_Crypto_Tests is
   use type SMB.Byte;
   use type SMB.Bytes;

   package Kerberos renames SMB.Kerberos_Crypto;
   use type Kerberos.Encryption_Type;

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

   --  RFC 3961 A.1.
   procedure Test_N_Fold is
      procedure Check_Fold (Data : SMB.Bytes; Expected, Name : String) is
         Result : SMB.Bytes (1 .. Expected'Length / 2);
      begin
         Kerberos.N_Fold (Data, Result);
         Check (Result, Hex (Expected), "n-fold of " & Name);
      end Check_Fold;
   begin
      Check_Fold (ASCII ("012345"), "be072631276b1955", "012345");
      Check_Fold (ASCII ("password"), "78a07b6caf85fa", "password, 56 bits");
      Check_Fold
        (ASCII ("Rough Consensus, and Running Code"), "bb6ed30870b7f0e0",
         "33 bytes");
      Check_Fold
        (ASCII ("password"), "59e4a8ca7c0385c3c37b3f6d2000247cb6e6bd5b3e",
         "password, 168 bits");
      Check_Fold
        (ASCII ("MASSACHVSETTS INSTITVTE OF TECHNOLOGY"),
         "db3b0d8f0b061e603282b308a50841229ad798fab9540c1b", "37 bytes");
      Check_Fold
        (ASCII ("Q"), "518a54a215a8452a518a54a215a8452a518a54a215", "Q");
      Check_Fold
        (ASCII ("ba"), "fb25d531ae8974499f52fd92ea9857c4ba24cf297e", "ba");
      Check_Fold (ASCII ("kerberos"), "6b65726265726f73", "64 bits");
      Check_Fold
        (ASCII ("kerberos"), "6b65726265726f737b9b5b2b93132b93", "128 bits");
      Check_Fold
        (ASCII ("kerberos"), "8372c236344e5f1550cd0747e15d62ca7a5a3bcea4",
         "168 bits");
      Check_Fold
        (ASCII ("kerberos"),
         "6b65726265726f737b9b5b2b93132b935c9bdcdad95c9899c4cae4dee6d6cae4",
         "256 bits");
      --  In ones' complement zero has two forms. This sum carries out of the
      --  first byte: ff + ff is ff, not fe.
      Check_Fold ((1 .. 4 => 16#FF#), "ffff", "ones");
      Check_Fold ((1 .. 4 => 0), "0000", "zeros");
   end Test_N_Fold;

   --  The AES keys of RFC 3962 appendix B.
   procedure Test_String_To_Key is
      procedure Check_Keys
        (Password, Salt : SMB.Bytes;
         Iterations : Positive;
         Expected_128, Expected_256 : String;
         Name : String)
      is
         Key : Kerberos.Protocol_Key;
      begin
         Key := Kerberos.String_To_Key
           (Kerberos.AES_128, Password, Salt, Iterations);
         Check (Key.Value (0 .. 15), Hex (Expected_128), Name & ", AES-128");
         Key := Kerberos.String_To_Key
           (Kerberos.AES_256, Password, Salt, Iterations);
         Check (Key.Value, Hex (Expected_256), Name & ", AES-256");
      end Check_Keys;

      Password : constant SMB.Bytes := ASCII ("password");
      Raeburn : constant SMB.Bytes := ASCII ("ATHENA.MIT.EDUraeburn");
   begin
      Check_Keys
        (Password, Raeburn, 1, "42263c6e89f4fc28b8df68ee09799f15",
         "fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161",
         "1 iteration");
      Check_Keys
        (Password, Raeburn, 2, "c651bf29e2300ac27fa469d693bdda13",
         "a2e16d16b36069c135d5e9d2e25f896102685618b95914b467c67622225824ff",
         "2 iterations");
      Check_Keys
        (Password, Raeburn, 1200, "4c01cd46d632d01e6dbe230a01ed642a",
         "55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a",
         "1,200 iterations");
      Check_Keys
        (Password, Hex ("1234567878563412"), 5,
         "e9b23d52273747dd5c35cb55be619d8e",
         "97a4e786be20d81a382d5ebc96d5909cabcdadc87ca48f574504159f16c36e31",
         "binary salt");
      Check_Keys
        ((1 .. 64 => SMB.Byte (Character'Pos ('X'))),
         ASCII ("pass phrase equals block size"), 1200,
         "59d1bb789a828b1aa54ef9c2883f69ed",
         "89adee3608db8bc71f1bfbfe459486b05618b70cbae22092534e56c553ba4b34",
         "64 characters");
      Check_Keys
        ((1 .. 65 => SMB.Byte (Character'Pos ('X'))),
         ASCII ("pass phrase exceeds block size"), 1200,
         "cb8005dc5f90179a7f02104c0018751d",
         "d78c5c9cb872a8c9dad4697f0bb5b2d21496c82beb2caeda2112fceea057401b",
         "65 characters");
      Check_Keys
        (Hex ("f09d849e"), ASCII ("EXAMPLE.COMpianist"), 50,
         "f149c1f2e154a73452d43e7fe62a56e5",
         "4b6d9839f84406df1f09cc166db4b83c571848b784a3d6bdc346589a3e393f9e",
         "a G clef");
   end Test_String_To_Key;

   --  The ciphertext stealing vectors of RFC 3962 appendix B, which take the
   --  first bytes of one text, both ways; and one block, which the RFC gives
   --  none for: there is nothing to steal, so it is plain AES.
   procedure Test_CTS is
      Key : Kerberos.Protocol_Key :=
        (Kind => Kerberos.AES_128, Value => (others => 16#A5#));
      Text : constant SMB.Bytes := ASCII
        ("I would like the General Gau's Chicken, please, and wonton soup.");

      procedure Check_Text (Length : Positive; Expected : String) is
         Data : SMB.Bytes (1 .. Length) := Text (0 .. Length - 1);
      begin
         Kerberos.Encrypt_CTS (Key, Data);
         Check (Data, Hex (Expected), "CTS of" & Length'Image & " bytes");
         Kerberos.Decrypt_CTS (Key, Data);
         Check
           (Data, Text (0 .. Length - 1),
            "CTS back from" & Length'Image & " bytes");
      end Check_Text;

      First : constant String := "97687268d6ecccc0c07b25e25ecfe584";
      Second : constant String := "39312523a78662d5be7fcbcc98ebf5a8";
      Third : constant String := "9dad8bbb96c4cdc03bc103e1a194bbd8";
   begin
      Key.Value (0 .. 15) := ASCII ("chicken teriyaki");
      Check_Text (16, First);
      Check_Text (17, "c6353568f2bf8cb4d8a580362da7ff7f97");
      Check_Text
        (31, "fc00783e0efdb2c1d445d4c8eff7ed22"
         & First (First'First .. First'Last - 2));
      Check_Text (32, Second & First);
      Check_Text
        (47, First & "b3fffd940c16a18c1b5549d2f838029e"
         & Second (Second'First .. Second'Last - 2));
      Check_Text (48, First & Third & Second);
      Check_Text (64, First & Second & "4807efe836ee89a526730dbc2f7bc840"
                  & Third);
   end Test_CTS;

   --  A sealed message opens with its key and usage and nothing else, and a
   --  message that does not open leaves only zeros.
   procedure Test_Encryption is
      Random : constant Kerberos.Confounder :=
        Hex ("000102030405060708090a0b0c0d0e0f");
      Plain : constant SMB.Bytes := ASCII ("twenty bytes of text");
      subtype Message is SMB.Bytes (0 .. Kerberos.Overhead + Plain'Length - 1);
      subtype Text_Range is Natural range 16 .. 16 + Plain'Length - 1;

      procedure Check_Rejected
        (Key : Kerberos.Protocol_Key;
         Usage : Kerberos.Key_Usage;
         Sealed : SMB.Bytes;
         Name : String)
      is
         Data : SMB.Bytes := Sealed;
         Authentic : Boolean;
      begin
         Kerberos.Open (Key, Usage, Data, Authentic);
         Checks := Checks + 1;
         if Authentic or else (for some B of Data => B /= 0) then
            raise Program_Error with "accepted " & Name;
         end if;
      end Check_Rejected;
   begin
      for Kind in Kerberos.Encryption_Type loop
         declare
            Key : constant Kerberos.Protocol_Key := Kerberos.String_To_Key
              (Kind, ASCII ("password"), ASCII ("ATHENA.MIT.EDUraeburn"), 1);
            Other : Kerberos.Protocol_Key := Key;
            Sealed, Data : Message := (others => 0);
            Authentic : Boolean;
         begin
            Sealed (Text_Range) := Plain;
            Kerberos.Seal (Key, 7, Random, Sealed);
            Data := Sealed;
            Kerberos.Open (Key, 7, Data, Authentic);
            Checks := Checks + 1;
            if not Authentic then
               raise Program_Error with "a sealed message does not open";
            end if;
            Check (Data (Text_Range), Plain, "opened text");
            Check (Data (0 .. 15), Random, "opened confounder");

            for I in Message'Range loop
               Data := Sealed;
               Data (I) := Data (I) xor 16#01#;
               Check_Rejected (Key, 7, Data, "a changed byte" & I'Image);
            end loop;
            Check_Rejected
              (Key, 7, Sealed (0 .. Sealed'Last - 1), "a shorter message");
            Check_Rejected (Key, 8, Sealed, "another usage");
            Other.Value (0) := Other.Value (0) xor 16#80#;
            Check_Rejected (Other, 7, Sealed, "another key");
            Other := Key;
            Other.Kind :=
              (if Kind = Kerberos.AES_128 then Kerberos.AES_256
               else Kerberos.AES_128);
            Check_Rejected (Other, 7, Sealed, "another encryption type");
            Check_Rejected
              (Key, 7, (0 .. Kerberos.Overhead - 1 => 0), "zeros");
         end;
      end loop;
      --  The bytes after an AES-128 key are not part of it.
      declare
         Key : constant Kerberos.Protocol_Key :=
           (Kind => Kerberos.AES_128, Value => (0 .. 15 => 1, others => 2));
         Same : constant Kerberos.Protocol_Key :=
           (Kind => Kerberos.AES_128, Value => (0 .. 15 => 1, others => 3));
         Left, Right : Message := (others => 0);
      begin
         Kerberos.Seal (Key, 1, Random, Left);
         Kerberos.Seal (Same, 1, Random, Right);
         Check (Left, Right, "bytes after an AES-128 key");
         Check
           (Kerberos.Checksum (Key, 6, Plain),
            Kerberos.Checksum (Same, 6, Plain),
            "bytes after an AES-128 checksum key");
      end;
   end Test_Encryption;

   --  Whole messages and checksums from the tests of MIT krb5
   --  (src/lib/crypto/crypto_tests, t_decrypt.c and t_cksums.c): the RFCs give
   --  none, nor any key of a usage. Random is the confounder that the
   --  published message decrypts to.
   procedure Test_Published_Messages is
      function Protocol_Key (Value : String) return Kerberos.Protocol_Key is
         Key : constant SMB.Bytes := Hex (Value);
         Result : Kerberos.Protocol_Key :=
           (Kind => (if Key'Length = 16 then Kerberos.AES_128
                     else Kerberos.AES_256),
            Value => (others => 16#A5#));
      begin
         Result.Value (Key'Range) := Key;
         return Result;
      end Protocol_Key;

      procedure Check_Message
        (Key : String;
         Usage : Kerberos.Key_Usage;
         Plain, Random, Sealed : String)
      is
         Data : SMB.Bytes := Hex (Sealed);
         Authentic : Boolean;
      begin
         Kerberos.Open (Protocol_Key (Key), Usage, Data, Authentic);
         Checks := Checks + 1;
         if not Authentic then
            raise Program_Error with "a published message does not open";
         end if;
         Check (Data (0 .. Data'Last - 12), Hex (Random) & ASCII (Plain),
                "published message opened");
         Kerberos.Seal (Protocol_Key (Key), Usage, Hex (Random), Data);
         Check (Data, Hex (Sealed), "published message sealed");
      end Check_Message;
   begin
      Check_Message
        ("98450e3f3baa13f5c99beb936981b06f", 1, "1",
         "ad7323404be6a6050419afeea869e71d",
         "f86742f537b35dc2174a4dbaa920faf9042090b065e1ebb1cad9a65394");
      Check_Message
        ("9062430c8cda3388922e6d6a509f5b7a", 2, "9 bytesss",
         "94b491f481485b9a0678cd3c4ea386ad",
         "68fb9679601f45c78857b2bf820fd6e53eca8d42fd4b1d7024a09205abb7cd2e"
         & "c26c355d2f");
      Check_Message
        ("033ee6502c54fd23e27791e987983827", 3, "13 bytes byte",
         "0f3cd5bca51793d06cf4cbf968ff4c09",
         "ec366d0327a933bf49330e650e49bc6b974637fe80bf532fe51795b4809718e6"
         & "194724db948d1fd637");
      Check_Message
        ("dceeb70b3de76562e689226c76429148", 4,
         "30 bytes bytes bytes bytes byt", "bd251a0c5c1da48d996e66536ed9d8b8",
         "c96081032d5d8eeb7e32b4089f789d0faa481dea74c0f97cbf3146ddfcf8e800"
         & "156ecb532fc203e30ff600b63b350939fece510f02d7ff1e7bac");
      Check_Message
        ("b9477e1ff0329c0050e20ce6c72d2dff27e8fe541ab0954429a9cb5b4f7b1e2a",
         1, "1", "f0ad2bfa4f8793778c7c696984f26cdf",
         "406150b97aeb76d43b36b62cc1ecdfbe6f40e95755e0beb5c27825f3a4");
      Check_Message
        ("b1ae4cd8462aff1677053cc9279aac30b796fb81ce21474dd3ddbcfea4ec76d7",
         2, "9 bytesss", "99201e21f348a16c5a0b13a70e7ce5b2",
         "09957aa25fcaf88f7b39e4406e633012d5fea21853f6478da7065caef41fd454"
         & "a40824eec5");
      Check_Message
        ("e5a72be9b7926c1225bafef9c1872e7ba4cdb2b17893d84abd90acdd8764d966",
         3, "13 bytes byte", "303c559dca743b6a2e4482adf2c4a86c",
         "d8f1aafeec84587cc3e700a774e56651a6d693e174ec4473b5e6d96f80297a65"
         & "3fb818ad893e719f96");
      Check_Message
        ("f1c795e9248a09338d82c3f8d5b567040b0110736845041347235b1404231398",
         4, "30 bytes bytes bytes bytes byt",
         "e45ca518b42e266ad98e165e706ffb60",
         "d1137a4d634cfece924dbc3bf6790648bd5cff7de0e7b99460211d0daef3d79a"
         & "295c688858f3b34b9cbd6eebae81daf6b734d4d498b6714f1c1d");
      Check
        (Kerberos.Checksum
           (Protocol_Key ("9062430c8cda3388922e6d6a509f5b7a"), 3,
            ASCII ("eight nine ten eleven twelve thirteen")),
         Hex ("01a4b088d45628f6946614e3"), "published AES-128 checksum");
      Check
        (Kerberos.Checksum
           (Protocol_Key
              ("b1ae4cd8462aff1677053cc9279aac30"
               & "b796fb81ce21474dd3ddbcfea4ec76d7"), 4, ASCII ("fourteen")),
         Hex ("e08739e3279e2903ec8e3836"), "published AES-256 checksum");
   end Test_Published_Messages;

   --  A message without text: only the confounder, as one block, and the
   --  checksum. The longest message is left to the comparison with Python.
   procedure Test_Empty_Text is
      Key : Kerberos.Protocol_Key;
      Data : SMB.Bytes (1 .. Kerberos.Overhead);
      Authentic : Boolean;
   begin
      for Kind in Kerberos.Encryption_Type loop
         Key := (Kind => Kind, Value => (others => 1));
         Data := (others => 0);
         Kerberos.Seal (Key, 1, (others => 16#C3#), Data);
         Kerberos.Open (Key, 1, Data, Authentic);
         Checks := Checks + 1;
         if not Authentic then
            raise Program_Error with "an empty message does not open";
         end if;
         Check (Data (1 .. 16), (1 .. 16 => 16#C3#), "empty text");
      end loop;
   end Test_Empty_Text;

   --  FIPS 197 appendix B and C, backwards; then 1,000 blocks each way under
   --  keys that change with every block.
   procedure Test_AES_Decryption is
      Schedule : SMB.AES.Key_Schedule;
   begin
      SMB.AES.Expand_Key (Hex ("2b7e151628aed2a6abf7158809cf4f3c"), Schedule);
      Check
        (SMB.AES.Decrypt (Schedule, Hex ("3925841d02dc09fbdc118597196a0b32")),
         Hex ("3243f6a8885a308d313198a2e0370734"), "AES-128 B backwards");
      SMB.AES.Expand_Key (Hex ("000102030405060708090a0b0c0d0e0f"), Schedule);
      Check
        (SMB.AES.Decrypt (Schedule, Hex ("69c4e0d86a7b0430d8cdb78070b4c55a")),
         Hex ("00112233445566778899aabbccddeeff"), "AES-128 C.1 backwards");
      SMB.AES.Expand_Key
        (Hex ("000102030405060708090a0b0c0d0e0f"
              & "101112131415161718191a1b1c1d1e1f"), Schedule);
      Check
        (SMB.AES.Decrypt (Schedule, Hex ("8ea2b7ca516745bfeafc49904b496089")),
         Hex ("00112233445566778899aabbccddeeff"), "AES-256 C.3 backwards");
      declare
         Key : SMB.Bytes (0 .. 31) := (others => 0);
         Text, Cipher : SMB.AES.Block := (others => 0);
      begin
         for Round in 1 .. 1_000 loop
            SMB.AES.Expand_Key
              ((if Round mod 2 = 0 then Key else Key (0 .. 15)), Schedule);
            Cipher := SMB.AES.Encrypt (Schedule, Text);
            if SMB.AES.Decrypt (Schedule, Cipher) /= Text then
               raise Program_Error with "AES does not come back";
            end if;
            for I in Text'Range loop
               Key (I) := Key (I) xor Text (I);
               Key (16 + I) := Key (16 + I) xor Cipher (I);
            end loop;
            Text := Cipher;
         end loop;
         Checks := Checks + 1;
      end;
   end Test_AES_Decryption;

   procedure Run is
   begin
      Checks := 0;
      Test_Hash;
      Test_HMAC;
      Test_PBKDF2;
      Test_AES_Decryption;
      Test_N_Fold;
      Test_String_To_Key;
      Test_CTS;
      Test_Encryption;
      Test_Published_Messages;
      Test_Empty_Text;
      Ada.Text_IO.Put_Line
        ("Kerberos encryption:" & Checks'Image & " checks passed");
   end Run;
end Kerberos_Crypto_Tests;
