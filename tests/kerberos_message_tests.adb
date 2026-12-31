with Ada.Text_IO;
with Kerberos_Recorded;
with SMB.Core_Clock;
with SMB.Core_DER;
with SMB.Core_Kerberos;
with SMB.Kerberos_Crypto;
with SMB.SHA1;
with Test_Bytes;

package body Kerberos_Message_Tests is
   use type SMB.Byte;
   use type SMB.Bytes;
   use type SMB.DWord;
   use type SMB.QWord;
   use type SMB.Core_DER.Part;
   use type SMB.Core_DER.Space;
   use type SMB.Kerberos_Crypto.Encryption_Type;

   package Crypto renames SMB.Kerberos_Crypto;
   package DER renames SMB.Core_DER;
   package Kerberos renames SMB.Core_Kerberos;

   function ASCII (Value : String) return SMB.Bytes renames Test_Bytes.ASCII;
   function Hex (Value : String) return SMB.Bytes renames Test_Bytes.Hex;

   Checks : Natural := 0;

   procedure Check (Condition : Boolean; Name : String) is
   begin
      Checks := Checks + 1;
      if not Condition then
         raise Program_Error with Name;
      end if;
   end Check;

   function Holds
     (Data : SMB.Bytes; Item : DER.Part; Expected : SMB.Bytes) return Boolean
   is (Item.Present and then Test_Bytes.Content (Data, Item) = Expected);

   function Key (Value : String) return Crypto.Protocol_Key is
      Data : constant SMB.Bytes := Hex (Value);
      Result : Crypto.Protocol_Key :=
        (Kind => (if Data'Length = 16 then Crypto.AES_128 else Crypto.AES_256),
         Value => (others => 0));
   begin
      Result.Value (Data'Range) := Data;
      return Result;
   end Key;

   function Is_Key
     (Found : Kerberos.Optional_Key; Expected : String) return Boolean is
     (Found.Present
      and then Found.Key.Kind = Key (Expected).Kind
      and then Found.Key.Value = Key (Expected).Value);

   procedure Test_Reader is
      --  Whether the element at the start of the message Header & Content,
      --  which has the tag of an OCTET STRING, is read as Content.
      function Reads
        (Header : String; Content : SMB.Bytes; After : SMB.Bytes := (0, 0))
         return Boolean
      is
         Data : constant SMB.Bytes := Hex (Header) & Content & After;
      begin
         return Holds
           (Data,
            DER.Element (Data, DER.Whole (Data), DER.Octet_String_Tag),
            Content);
      end Reads;

      function Number (Content : String) return Integer is
         Data : constant SMB.Bytes := Hex (Content);
      begin
         return DER.Number (Data, DER.Whole (Data));
      end Number;

      Content : constant SMB.Bytes (1 .. 300) := (others => 7);
      Headers : constant array (1 .. 5) of String (1 .. 6) :=
        ("040000", "048100", "048200", "048201", "0483ff");
   begin
      Check (Reads ("0400", Content (1 .. 0)), "empty element");
      Check (Reads ("047f", Content (1 .. 127)), "127 bytes");
      Check (Reads ("048180", Content (1 .. 128)), "128 bytes");
      Check (Reads ("0482012c", Content), "300 bytes");
      Check (Reads ("0482012c", Content, Content (1 .. 0)), "to the end");
      Check (Reads ("048301fffb", (1 .. 131_067 => 7), Content (1 .. 0)),
             "the longest message");
      Check (Reads ("048500000000" & "03", Content (1 .. 3)),
             "a length in more bytes than necessary");
      Check (Reads ("020105" & "a000" & "0401", Content (1 .. 1)),
             "after other elements");
      Check (Reads ("0401", Content (1 .. 1), Hex ("040109")),
             "the first of two");

      Check (not Reads ("0480", Content (1 .. 3)), "indefinite length");
      Check (not Reads ("0201", Content (1 .. 1)), "another tag");
      Check (not Reads ("0205" & "0401", Content (1 .. 1), Content (1 .. 0)),
             "after an element that is too long");
      Check (not Reads ("0404", Content (1 .. 3), Content (1 .. 0)),
             "one byte too long");
      Check (not Reads ("0484ffffffff", Content (1 .. 3)), "a huge length");
      Check (not Reads ("0489010000000000000003", Content (1 .. 3)),
             "a length that wraps around");

      for Header of Headers loop
         for Length in 0 .. 2 loop
            declare
               Data : constant SMB.Bytes := Hex (Header (1 .. 2 * Length));
            begin
               Check
                 (DER.Element
                    (Data, DER.Whole (Data), DER.Octet_String_Tag).Present
                  = (Length = 2 and then Header (3 .. 4) = "00"),
                  "a truncated header");
            end;
         end loop;
      end loop;

      --  What is longer than its parent is malformed, even if the message
      --  goes on.
      declare
         Data : constant SMB.Bytes := Hex ("a0040403" & "0102" & "03");
      begin
         Check
           (DER.Field (Data, DER.Whole (Data), 0, DER.Octet_String_Tag)
            = DER.Missing, "longer than its parent");
      end;

      declare
         Data : constant SMB.Bytes := Hex ("1b0161" & "0400" & "1b026263");
         Rest : DER.Part := DER.Whole (Data);
         Item : DER.Part;
      begin
         DER.Next (Data, Rest, DER.General_String_Tag, Item);
         Check (Holds (Data, Item, ASCII ("a")), "first of a list");
         Check (Holds (Data, Rest, Data (3 .. 8)), "rest of a list");
         DER.Next (Data, Rest, DER.General_String_Tag, Item);
         Check (Holds (Data, Item, ASCII ("bc")), "second of a list");
         DER.Next (Data, Rest, DER.General_String_Tag, Item);
         Check (Item = DER.Missing and then Rest.Length = 0, "end of a list");
      end;

      Check (Number ("") = -1, "no number");
      Check (Number ("00") = 0, "0");
      Check (Number ("7f") = 127, "127");
      Check (Number ("80") = -1, "-128");
      Check (Number ("0080") = 128, "128");
      Check (Number ("7fffff00") = 2**31 - 256, "2**31 - 256");
      Check (Number ("7fffffff") = Integer'Last, "2**31 - 1");
      Check (Number ("0080000000") = -1, "2**31");
      Check (Number ("0100000000") = -1, "2**32");
      Check (Number ("00000000000005") = 5, "leading zeros");
   end Test_Reader;

   procedure Test_Writer is
      Content : constant SMB.Bytes (1 .. 65_536) := (others => 7);

      procedure Check_Header (Length : Natural; Header : String) is
         Buffer : SMB.Bytes (0 .. Length + Header'Length / 2 + 2) :=
           (others => 9);
         Room : DER.Space := (Free => Buffer'Length - 1, Enough => True);
      begin
         DER.Put (Buffer, Room, Content (1 .. Length));
         DER.Wrap (Buffer, Room, DER.Octet_String_Tag, Buffer'Length - 1);
         Check
           (Room = (Free => 2, Enough => True)
            and then Buffer =
              (9, 9) & Hex (Header) & Content (1 .. Length) & 9,
            "header for" & Length'Image);
      end Check_Header;

      function Integer_Is (Value : Natural; Expected : String) return Boolean is
        (DER.Integer_Content (Value) = Hex (Expected));
   begin
      Check_Header (0, "0400");
      Check_Header (127, "047f");
      Check_Header (128, "048180");
      Check_Header (255, "0481ff");
      Check_Header (256, "04820100");
      Check_Header (65_535, "0482ffff");
      Check_Header (65_536, "0483010000");

      Check (Integer_Is (0, "00"), "write 0");
      Check (Integer_Is (127, "7f"), "write 127");
      Check (Integer_Is (128, "0080"), "write 128");
      Check (Integer_Is (32_767, "7fff"), "write 2**15 - 1");
      Check (Integer_Is (32_768, "008000"), "write 2**15");
      Check (Integer_Is (8_388_607, "7fffff"), "write 2**23 - 1");
      Check (Integer_Is (8_388_608, "00800000"), "write 2**23");
      Check (Integer_Is (Natural'Last, "7fffffff"), "write 2**31 - 1");

      declare
         Buffer : SMB.Bytes (0 .. 9) := (others => 9);
         Room : DER.Space := (Free => 6, Enough => True);
      begin
         DER.Put_Field (Buffer, Room, 5, DER.Integer_Tag, (1, 2));
         Check
           (Room = (Free => 0, Enough => True)
            and then Buffer = Hex ("a50402020102" & "09090909"),
            "a field that just fits");
         Room := (Free => 3, Enough => True);
         DER.Put (Buffer, Room, Content (1 .. 4));
         DER.Put (Buffer, Room, Content (1 .. 1));
         Check
           (Room = (Free => 3, Enough => False)
            and then Buffer = Hex ("a50402020102" & "09090909"),
            "nothing is written after what did not fit");
      end;
   end Test_Writer;

   procedure Test_Times is
      function Time (Text : String) return SMB.QWord is
         Data : constant SMB.Bytes := ASCII (Text);
      begin
         return Kerberos.To_Time (Data, DER.Whole (Data));
      end Time;

      Text : constant String := "20261230142045Z";
      Value : constant SMB.QWord := 134_431_140_450_000_000;
      Not_Times : constant array (Positive range <>) of String (1 .. 15) :=
        ("20250229000000Z", "20261301000000Z", "20260001000000Z",
         "20260100000000Z", "20260132000000Z", "20261230240000Z",
         "20261230006000Z", "20261230000060Z", "16001231235959Z",
         "202612301420450", "20261230142045z");
   begin
      Check (Time (Text) = Value, "a time");
      Check (Kerberos.To_Text (Value) = ASCII (Text), "a time as text");
      Check (Kerberos.To_Text (Value + 9_999_999) = ASCII (Text),
             "a time with a fraction");
      Check (Kerberos.To_Text (0) = ASCII ("16010101000000Z"), "first time");
      Check (Kerberos.To_Text (SMB.Core_Clock.Filetime_Limit - 1)
             = ASCII ("99991231235959Z"), "last time");
      Check (Time ("99991231235959Z")
             = SMB.Core_Clock.Filetime_Limit - 10_000_000, "last second");
      Check (Time ("20240229235959Z") = 133_537_247_990_000_000, "leap day");

      for Bad of Not_Times loop
         Check (Time (Bad) = 0, Bad);
      end loop;
      Check (Time ("20261230142045") = 0, "without Z");
      Check (Time ("20261230142045ZZ") = 0, "with two Z");
      Check (Time ("20261230142045.5Z") = 0, "with a fraction");
      Check (Kerberos.To_Time (ASCII (Text), DER.Missing) = 0, "no time");
      for I in 1 .. 14 loop
         for Bad of String'("/:") loop
            declare
               Changed : String := Text;
            begin
               Changed (I) := Bad;
               Check (Time (Changed) = 0, Changed);
            end;
         end loop;
      end loop;
   end Test_Times;

   --  Every message of the recorded logon, read and decrypted
   procedure Test_Recorded_Logon is
      procedure Test_Error is
         Data : constant SMB.Bytes :=
           Hex (Kerberos_Recorded.Preauthentication_Error);
         Error : constant Kerberos.Error_Message :=
           Kerberos.Read_Error (Data, DER.Whole (Data));
         Description : constant Kerberos.Key_Description :=
           Kerberos.Read_Key_Description (Data, Error.Methods);
      begin
         Check (Error.Code = Kerberos.Preauthentication_Required
                and then Error.Nt_Status = 0, "error 25");
         Check (Error.Server_Time = 134_431_220_460_000_000, "server's time");
         Check
           (Holds
              (Data, Error.Client_Realm, ASCII (Kerberos_Recorded.Realm)),
            "realm in the error");
         Check
           (Description.Present
            and then Description.Kind = Crypto.AES_256
            and then Description.Iterations = 4_096
            and then Holds
              (Data, Description.Salt,
               ASCII (Kerberos_Recorded.Realm & Kerberos_Recorded.User)),
            "key description");
         Check
           (Crypto.String_To_Key
              (Description.Kind, ASCII (Kerberos_Recorded.Password),
               Test_Bytes.Content (Data, Description.Salt),
               Description.Iterations).Value
            = Hex (Kerberos_Recorded.Password_Key), "password's key");
      end Test_Error;

      --  An AS-REP or a TGS-REP, opened with Secret_Key
      procedure Test_Reply
        (Message, Secret_Key, Session_Key : String;
         Kind : Kerberos.Reply_Kind;
         Usage : Crypto.Key_Usage;
         Nonce : Natural;
         Service, Instance, Confirmation : String)
      is
         Data : SMB.Bytes := Hex (Message);
         Reply : constant Kerberos.Reply_Message :=
           Kerberos.Read_Reply (Data, Kind);
         Other : constant Kerberos.Reply_Message :=
           Kerberos.Read_Reply
             (Data, Kerberos.Reply_Kind'Val
                      (1 - Kerberos.Reply_Kind'Pos (Kind)));
         Plain : DER.Part;
         Details : Kerberos.Reply_Details;
      begin
         Check
           (not Other.Ticket.Present
            and then not Other.Secret.Cipher.Present, "the other reply");
         Check
           (Holds
              (Data, Reply.Client_Realm,
               Hex ("1b0b") & ASCII (Kerberos_Recorded.Realm)),
            "client's realm");
         Check
           (Holds
              (Data, Reply.Client_Name,
               Hex ("3013a003020101a10c300a1b08")
               & ASCII (Kerberos_Recorded.User)), "client's name");
         --  A ticket is [APPLICATION 1].
         Check
           (Reply.Ticket.Present and then Data (Reply.Ticket.First) = 16#61#,
            "ticket");
         Check
           (Reply.Secret.Kind = Crypto.AES_256
            and then Reply.Secret.Cipher.Present, "encrypted part");
         Check
           (Kerberos.Read_Key_Description (Data, Reply.Methods).Present
            = (Kind in Kerberos.Realm_Reply), "key description in a reply");

         Kerberos.Decrypt
           (Data, Reply.Secret, Key (Secret_Key), Usage, Plain);
         Check (Plain.Present, "decrypted");
         Details := Kerberos.Read_Details (Data, Plain);
         Check (Is_Key (Details.Key, Session_Key), "session key");
         Check (Details.Nonce = Nonce, "nonce");
         Check
           (Details.Authentication_Time = 134_431_220_460_000_000,
            "authentication time");
         Check
           (Holds (Data, Details.Realm, ASCII (Kerberos_Recorded.Realm)),
            "service's realm");
         Check
           (Holds
              (Data, Kerberos.Name (Data, Details.Names, 0), ASCII (Service))
            and then Holds
              (Data, Kerberos.Name (Data, Details.Names, 1), ASCII (Instance))
            and then not Kerberos.Name (Data, Details.Names, 2).Present
            and then not Kerberos.Name (Data, Details.Names, 9).Present,
            "service's name");
         Check
           (Details.Confirms = (Kind in Kerberos.Realm_Reply)
            and then Test_Bytes.Content (Data, Details.Confirmation)
              = Hex (Confirmation), "confirmation of the request");
      end Test_Reply;

      procedure Test_Logon is
         Data : SMB.Bytes := Hex (Kerberos_Recorded.Logon_Answer);
         Answer : constant Kerberos.Logon_Answer :=
           Kerberos.Read_Logon_Answer (Data);
         Plain : DER.Part;
         Details : Kerberos.Logon_Details;
      begin
         Check (Answer.State = Kerberos.Accept_Completed, "logon accepted");
         Check (Answer.Error_Code = -1, "logon without error");
         Check
           (Answer.Secret.Kind = Crypto.AES_256,
            "encryption type of the answer");
         Kerberos.Decrypt
           (Data, Answer.Secret, Key (Kerberos_Recorded.Service_Key), 12,
            Plain);
         Check (Plain.Present, "answer decrypted");
         Details := Kerberos.Read_Logon_Details (Data, Plain);
         Check
           (Holds (Data, Details.Time, ASCII (Kerberos_Recorded.Logon_Time))
            and then Details.Microsecond =
              Kerberos_Recorded.Logon_Microseconds, "time returned");
         Check
           (Details.Has_Subkey
            and then Is_Key (Details.Subkey, Kerberos_Recorded.Logon_Subkey),
            "server's subkey");
      end Test_Logon;

      procedure Test_Logon_Error is
         Data : constant SMB.Bytes := Hex (Kerberos_Recorded.Logon_Error);
         Answer : constant Kerberos.Logon_Answer :=
           Kerberos.Read_Logon_Answer (Data);
      begin
         Check
           (Answer.State = 1 and then Answer.Error_Code = 37
            and then not Answer.Secret.Cipher.Present, "clock too far ahead");
      end Test_Logon_Error;
   begin
      Test_Error;
      Test_Reply
        (Kerberos_Recorded.Realm_Answer, Kerberos_Recorded.Password_Key,
         Kerberos_Recorded.Realm_Key, Kerberos.Realm_Reply, 3, 16#1122_3344#,
         "krbtgt", Kerberos_Recorded.Realm, "5d66734a6b8c92e4b6ce7d1a");
      Test_Reply
        (Kerberos_Recorded.Service_Answer, Kerberos_Recorded.Realm_Key,
         Kerberos_Recorded.Service_Key, Kerberos.Service_Reply, 8,
         16#5566_7788#, "cifs", Kerberos_Recorded.Host, "");
      Test_Logon;
      Test_Logon_Error;
   end Test_Recorded_Logon;

   --  A token that ends where the message should begin
   procedure Test_Short_Token is
      Answer : constant Kerberos.Logon_Answer := Kerberos.Read_Logon_Answer
        (Hex ("a1133011a20f040d600b06092a864886f712010202"));
   begin
      Check
        (Answer.State = -1 and then Answer.Error_Code = -1
         and then not Answer.Secret.Cipher.Present, "only the mechanism");
   end Test_Short_Token;

   --  Truncated and changed messages. With the contracts checked, reading
   --  them must neither fail nor give a part outside the message. All of a
   --  message lies in one element, so a truncated one gives nothing.
   procedure Test_Damage is
      procedure Read (Data : SMB.Bytes; Found : out Boolean) is
         Error : constant Kerberos.Error_Message :=
           Kerberos.Read_Error (Data, DER.Whole (Data));
         Description : constant Kerberos.Key_Description :=
           Kerberos.Read_Key_Description (Data, Error.Methods);
         Realm_Reply : constant Kerberos.Reply_Message :=
           Kerberos.Read_Reply (Data, Kerberos.Realm_Reply);
         Service_Reply : constant Kerberos.Reply_Message :=
           Kerberos.Read_Reply (Data, Kerberos.Service_Reply);
         Answer : constant Kerberos.Logon_Answer :=
           Kerberos.Read_Logon_Answer (Data);
         Details : constant Kerberos.Reply_Details :=
           Kerberos.Read_Details (Data, DER.Whole (Data));
         Logon : constant Kerberos.Logon_Details :=
           Kerberos.Read_Logon_Details (Data, DER.Whole (Data));
      begin
         Found := Error.Code >= 0 or else Description.Present
           or else Realm_Reply.Ticket.Present
           or else Service_Reply.Ticket.Present
           or else Answer.State >= 0
           or else Details.Nonce >= 0 or else Details.Realm.Present
           or else Kerberos.Name (Data, Details.Names, 1).Present
           or else Logon.Time.Present;
      end Read;

      procedure Test (Message : SMB.Bytes) is
         Changed : SMB.Bytes := Message;
         Found : Boolean;
         Any_Found : Boolean := False;
      begin
         Read (Message, Found);
         Check (Found, "a sound message");
         for Length in 0 .. Message'Length - 1 loop
            Read (Message (0 .. Length - 1), Found);
            Check (not Found, "a truncated message");
         end loop;
         for I in Message'Range loop
            for Mask of SMB.Bytes'(1, 16#80#, 16#FF#) loop
               Changed (I) := Message (I) xor Mask;
               Read (Changed, Found);
               Any_Found := Any_Found or Found;
            end loop;
            Changed (I) := Message (I);
         end loop;
         Check (Any_Found, "a changed message");
      end Test;

      --  The plain text of a reply
      function Plain
        (Message, Secret_Key : String;
         Kind : Kerberos.Reply_Kind;
         Usage : Crypto.Key_Usage) return SMB.Bytes
      is
         Data : SMB.Bytes := Hex (Message);
         Result : DER.Part;
      begin
         Kerberos.Decrypt
           (Data, Kerberos.Read_Reply (Data, Kind).Secret, Key (Secret_Key),
            Usage, Result);
         return
           Moved : constant SMB.Bytes (0 .. Result.Length - 1) :=
             Test_Bytes.Content (Data, Result);
      end Plain;
   begin
      Test (Hex (Kerberos_Recorded.Preauthentication_Error));
      Test (Hex (Kerberos_Recorded.Realm_Answer));
      Test (Hex (Kerberos_Recorded.Logon_Answer));
      Test (Hex (Kerberos_Recorded.Logon_Error));
      Test
        (Plain
           (Kerberos_Recorded.Service_Answer, Kerberos_Recorded.Realm_Key,
            Kerberos.Service_Reply, 8));
   end Test_Damage;

   --  Only the right key and usage open an encrypted part, and only if no
   --  byte has changed.
   procedure Test_Decrypt is
      Message : constant SMB.Bytes := Hex (Kerberos_Recorded.Realm_Answer);
      Sealed : constant Kerberos.Encrypted_Data := Kerberos.Read_Reply
        (Message, Kerberos.Realm_Reply).Secret;
      Cipher : DER.Part renames Sealed.Cipher;

      procedure Rejects
        (Changed : SMB.Bytes; Secret_Key : String; Usage : Crypto.Key_Usage;
         Name : String)
      is
         Data : SMB.Bytes := Changed;
         Plain : DER.Part;
         Expected : SMB.Bytes := Message;
      begin
         Kerberos.Decrypt (Data, Sealed, Key (Secret_Key), Usage, Plain);
         for I in Cipher.First .. Cipher.First + Cipher.Length - 1 loop
            Expected (I) := 0;
         end loop;
         Check (Plain = DER.Missing and then Data = Expected, Name);
      end Rejects;

      Changed : SMB.Bytes := Message;
   begin
      Rejects (Message, Kerberos_Recorded.Realm_Key, 3, "another key");
      Rejects (Message, Kerberos_Recorded.Password_Key, 8, "another usage");
      for I in Cipher.First .. Cipher.First + Cipher.Length - 1 loop
         if I mod 16 = 0 or else I = Cipher.First + Cipher.Length - 1 then
            Changed (I) := Changed (I) xor 16#10#;
            Rejects
              (Changed, Kerberos_Recorded.Password_Key, 3, "a changed byte");
            Changed (I) := Message (I);
         end if;
      end loop;

      --  Both types. What Plain was before the call does not count.
      for Kind in Crypto.Encryption_Type loop
         declare
            Secret_Key : constant Crypto.Protocol_Key :=
              (Kind => Kind, Value => (others => 3));
            Data : SMB.Bytes (0 .. 28) := (16 => 77, others => 0);
            Secret : constant Kerberos.Encrypted_Data :=
              (Kind => Kind, Cipher => DER.Whole (Data));
            Plain : DER.Part := DER.Missing;
         begin
            Crypto.Seal (Secret_Key, 9, (others => 1), Data);
            Kerberos.Decrypt (Data, Secret, Secret_Key, 9, Plain);
            Check (Holds (Data, Plain, (1 => 77)), "decrypted " & Kind'Image);
            Kerberos.Decrypt (Data, Secret, Secret_Key, 9, Plain);
            Check (Plain = DER.Missing, "decrypted twice " & Kind'Image);
         end;
      end loop;

      --  A key for the other type is not tried.
      declare
         Data : SMB.Bytes := Message;
         Plain : DER.Part;
      begin
         Kerberos.Decrypt
           (Data, (Crypto.AES_128, Cipher),
            Key (Kerberos_Recorded.Password_Key), 3, Plain);
         Check
           (Plain = DER.Missing and then Data = Message, "another key type");
      end;

      --  The shortest encrypted part holds nothing.
      for Length in 0 .. 28 loop
         declare
            Secret : SMB.Bytes (0 .. 27) := (others => 5);
            Plain : DER.Part;
         begin
            Crypto.Seal
              (Key (Kerberos_Recorded.Realm_Key), 9, (others => 1), Secret);
            Kerberos.Decrypt
              (Secret,
               (Kind => Crypto.AES_256,
                Cipher => (Present => True, First => 0, Length => Length)),
               Key (Kerberos_Recorded.Realm_Key), 9, Plain);
            Check
              (Plain =
                 (if Length = 28
                  then (Present => True, First => 16, Length => 0)
                  else DER.Missing), "length of an encrypted part");
         end;
      end loop;
   end Test_Decrypt;

   procedure Test_Key_Descriptions is
      --  The description in the only ETYPE-INFO2 with these entries
      procedure Check_Entries
        (Entries : String; Expected : Kerberos.Key_Description; Name : String)
      is
         function Wrapped (Tag : String; Content : SMB.Bytes) return SMB.Bytes
         is (Hex (Tag) & SMB.Byte (Content'Length) & Content);

         Data : constant SMB.Bytes :=
           Hex ("3009a103020102a2020400")
           & Wrapped
               ("30",
                Hex ("a103020113")
                & Wrapped
                    ("a2", Wrapped ("04", Wrapped ("30", Hex (Entries)))));
         Found : constant Kerberos.Key_Description :=
           Kerberos.Read_Key_Description (Data, DER.Whole (Data));
      begin
         Check
           (Found.Present = Expected.Present
            and then Found.Kind = Expected.Kind
            and then Found.Salt.Present = Expected.Salt.Present
            and then Found.Salt.Length = Expected.Salt.Length
            and then Found.Iterations = Expected.Iterations, Name);
      end Check_Entries;

      Salt : constant DER.Part := (Present => True, First => 0, Length => 1);
   begin
      Check_Entries ("", (others => <>), "no entry");
      Check_Entries ("3005a003020117", (others => <>), "RC4 only");
      Check_Entries
        ("3005a003020117" & "3005a003020111" & "3005a003020112",
         (True, Crypto.AES_128, DER.Missing, 4_096), "the first of two");
      Check_Entries
        ("3012a003020112a1031b0173a206040400008000",
         (True, Crypto.AES_256, Salt, 32_768), "salt and iteration count");
      Check_Entries
        ("300da003020112a20604047fffffff",
         (True, Crypto.AES_256, DER.Missing, Natural'Last), "2**31 - 1");
      Check_Entries
        ("300da003020112a20604047f000000",
         (True, Crypto.AES_256, DER.Missing, 16#7F00_0000#), "127 * 2**24");
      Check_Entries
        ("300da003020112a206040480000000",
         (True, Crypto.AES_256, DER.Missing, Natural'Last), "2**31");
      Check_Entries
        ("300ca003020112a2050403001000",
         (True, Crypto.AES_256, DER.Missing, 0), "a count of three bytes");
   end Test_Key_Descriptions;

   procedure Test_Names is
      function Same (Left, Right : String) return Boolean is
        (Kerberos.Same_Name (ASCII (Left), ASCII (Right)));
   begin
      Check (Same ("", ""), "empty names");
      Check (Same ("DC1.AZ.test", "dc1.az.TEST"), "letter case");
      Check (not Same ("dc1", "dc12") and then not Same ("dc12", "dc1"),
             "names of different lengths");
      Check (not Same ("dc1", "dc2"), "different names");
      Check (not Same ("@[", "`{"), "what only looks like a letter");
      Check (not Kerberos.Same_Name ((1 => 16#C3#), (1 => 16#E3#)),
             "no letter case outside ASCII");
      Check (Kerberos.Same_Name ((3 => 65, 4 => 66), (0 => 97, 1 => 98)),
             "names with different bounds");
   end Test_Names;

   --  The requests for the recorded answers, against digests of what
   --  kerberos_reference.py writes; kerberos_message_conformance.py compares
   --  many more. A buffer that is too short is never exceeded.
   procedure Test_Requests is
      Realm_Answer : constant SMB.Bytes :=
        Hex (Kerberos_Recorded.Realm_Answer);
      Service_Answer : constant SMB.Bytes :=
        Hex (Kerberos_Recorded.Service_Answer);
      Realm_Reply : constant Kerberos.Reply_Message :=
        Kerberos.Read_Reply (Realm_Answer, Kerberos.Realm_Reply);
      Service_Reply : constant Kerberos.Reply_Message :=
        Kerberos.Read_Reply (Service_Answer, Kerberos.Service_Reply);
      Random : Kerberos.Random_Bytes;
      Time : constant Kerberos.Time_Text :=
        ASCII (Kerberos_Recorded.Logon_Time);
      Host : constant SMB.Bytes := ASCII (Kerberos_Recorded.Host);
      Short_Key : constant String := "000102030405060708090a0b0c0d0e0f";

      type Request_Kind is (First, Timed, Service, Logon);

      procedure Put
        (Kind : Request_Kind; Secret_Key, User : String;
         Buffer : in out SMB.Bytes; Room : in out DER.Space) is
      begin
         case Kind is
            when First | Timed =>
               Kerberos.Put_Realm_Request
                 (Buffer, Room, ASCII (User),
                  ASCII (Kerberos_Recorded.Realm), Random,
                  Kind = Timed, Key (Secret_Key), Time);
            when Service =>
               Kerberos.Put_Service_Request
                 (Buffer, Room, Realm_Answer, Realm_Reply,
                  ASCII (Kerberos_Recorded.Realm), Host, Key (Secret_Key),
                  Random, Time);
            when Logon =>
               Kerberos.Put_Logon_Token
                 (Buffer, Room, Service_Answer, Service_Reply,
                  Key (Secret_Key), Random, Time);
         end case;
      end Put;

      procedure Check_Request
        (Kind : Request_Kind; Secret_Key : String; Length : Positive;
         Digest : String; User : String := Kerberos_Recorded.User)
      is
         Buffer : SMB.Bytes (0 .. Length - 1) := (others => 0);
         Room : DER.Space := (Free => Length, Enough => True);
      begin
         Put (Kind, Secret_Key, User, Buffer, Room);
         Check
           (Room = (Free => 0, Enough => True)
            and then SMB.SHA1.Hash (Buffer) = Hex (Digest),
            "request " & Kind'Image & Room.Free'Image & Room.Enough'Image);
         for Size in 0 .. Length - 1 loop
            Room := (Free => Size, Enough => True);
            Put (Kind, Secret_Key, User, Buffer, Room);
            Check (not Room.Enough, "request in" & Size'Image & " bytes");
         end loop;
      end Check_Request;
   begin
      for I in Random'Range loop
         Random (I) := SMB.Byte (200 + I);
      end loop;
      Check (Kerberos.Nonce_Of (Random) = 16#58D9_DADB#, "nonce");
      Check (Kerberos.Microseconds_Of (Random) = 16#DC_DDDE# mod 1_000_000,
             "microseconds");
      Check
        (Kerberos.Subkey_Of (Random, Crypto.AES_256).Value = Random (23 .. 54),
         "subkey");
      Check
        (Kerberos.Subkey_Of (Random, Crypto.AES_128).Value =
           Random (23 .. 38) & (1 .. 16 => 0), "subkey of 16 bytes");
      Check_Request
        (First, Short_Key, 154,
         "dad7d50ebccefec0259d47a0f8c7ca59fb3c2e6c");
      Check_Request
        (First, Short_Key, 164,
         "98142b561807e3ba9e20fbeafac11a80ab6fae61", "alice@example.com");
      Check_Request
        (Timed, Kerberos_Recorded.Password_Key, 232,
         "ae5e1341e26cbcc7c3444c3e12cf9c7406f4a888");
      Check_Request
        (Timed, Short_Key, 232,
         "dfc223bc8bb8876ed148d91d7198c51f5018d25d");
      Check_Request
        (Service, Kerberos_Recorded.Realm_Key, 1_487,
         "e78d37dfd8edf0db9dc86cc003b23e98d8ffaff6");
      Check_Request
        (Service, Short_Key, 1_487,
         "acf6793fe9b92ef280bf2672ad936cbe240731ff");
      Check_Request
        (Logon, Kerberos_Recorded.Service_Key, 1_497,
         "380809e09a6bc3ccc2e4772894bd31abe7b50a3c");
      Check_Request
        (Logon, Short_Key, 1_481,
         "ff39c79d0c791eb032ac9877889882dfb8546d8e");
   end Test_Requests;

   procedure Run is
   begin
      Checks := 0;
      Test_Reader;
      Test_Writer;
      Test_Times;
      Test_Recorded_Logon;
      Test_Short_Token;
      Test_Damage;
      Test_Decrypt;
      Test_Key_Descriptions;
      Test_Names;
      Test_Requests;
      Ada.Text_IO.Put_Line
        ("Kerberos messages:" & Checks'Image & " checks passed");
   end Run;
end Kerberos_Message_Tests;
