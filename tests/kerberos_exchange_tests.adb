with Ada.Text_IO;
with Ada.Unchecked_Deallocation;
with Kerberos_Recorded;
with SMB.Core_DER;
with SMB.Core_KDC;
with SMB.Core_Kerberos;
with SMB.Kerberos_Crypto;
with Test_Bytes;

package body Kerberos_Exchange_Tests is
   use type SMB.Byte;
   use type SMB.Bytes;
   use type SMB.DWord;
   use type SMB.Core_KDC.Failure;
   use type SMB.Core_KDC.Stage;

   package Crypto renames SMB.Kerberos_Crypto;
   package DER renames SMB.Core_DER;
   package KDC renames SMB.Core_KDC;
   package Kerberos renames SMB.Core_Kerberos;

   function ASCII (Value : String) return SMB.Bytes renames Test_Bytes.ASCII;
   function Hex (Value : String) return SMB.Bytes renames Test_Bytes.Hex;

   type Exchange_Access is access KDC.Exchange;
   procedure Free is new Ada.Unchecked_Deallocation
     (KDC.Exchange, Exchange_Access);

   --  The client's clock stands still at the start of 1970. The recorded
   --  answers are from 2026.
   Clock : constant SMB.QWord := 116_444_736_000_000_000;

   Checks : Natural := 0;

   procedure Check (Condition : Boolean; Name : String) is
   begin
      Checks := Checks + 1;
      if not Condition then
         raise Program_Error with Name;
      end if;
   end Check;

   function Key (Value : String) return Crypto.Protocol_Key is
     (Kind => Crypto.AES_256, Value => Hex (Value));

   --  Data with New_Part in the place of Old, which occurs once.
   function Replaced
     (Data : SMB.Bytes; Old, New_Part : SMB.Bytes) return SMB.Bytes
   is
      Result : SMB.Bytes := Data;
      Found : Natural := 0;
   begin
      for First in Data'First .. Data'Last - Old'Length + 1 loop
         if Data (First .. First + Old'Length - 1) = Old then
            Result (First .. First + Old'Length - 1) := New_Part;
            Found := Found + 1;
         end if;
      end loop;
      Check (Found = 1, "the part to be changed occurs" & Found'Image);
      return Result;
   end Replaced;

   --  Answer with such a change inside what is encrypted
   function Resealed
     (Answer : SMB.Bytes;
      Secret : Kerberos.Encrypted_Data;
      Secret_Key : String;
      Usage : Crypto.Key_Usage;
      Old, New_Part : SMB.Bytes) return SMB.Bytes
   is
      Data : SMB.Bytes := Answer;
      Plain : DER.Part;
      Last : constant Natural := Secret.Cipher.First + Secret.Cipher.Length - 1;
   begin
      Kerberos.Decrypt (Data, Secret, Key (Secret_Key), Usage, Plain);
      Data (Secret.Cipher.First .. Last) :=
        Replaced (Data (Secret.Cipher.First .. Last), Old, New_Part);
      Crypto.Seal
        (Key (Secret_Key), Usage, (others => 7),
         Data (Secret.Cipher.First .. Last));
      return Data;
   end Resealed;

   --  The recorded answers
   Error : constant SMB.Bytes :=
     Hex (Kerberos_Recorded.Preauthentication_Error);
   Locked : constant SMB.Bytes := Hex (Kerberos_Recorded.Locked_Error);
   Realm_Answer : constant SMB.Bytes := Hex (Kerberos_Recorded.Realm_Answer);
   Service_Answer : constant SMB.Bytes :=
     Hex (Kerberos_Recorded.Service_Answer);
   Logon_Answer : constant SMB.Bytes := Hex (Kerberos_Recorded.Logon_Answer);

   function Changed_Realm_Answer
     (Answer, Old, New_Part : SMB.Bytes) return SMB.Bytes
   is
     (Resealed
        (Answer, Kerberos.Read_Reply (Answer, Kerberos.Realm_Reply).Secret,
         Kerberos_Recorded.Password_Key, 3, Old, New_Part));

   function Realm_Answer_With (Old, New_Part : SMB.Bytes) return SMB.Bytes is
     (Changed_Realm_Answer (Realm_Answer, Old, New_Part));

   --  The answer of a KDC that cannot confirm a request: without the flag
   --  enc-pa-rep, and with another number for the PA-DATA
   Unconfirmed : constant SMB.Bytes :=
     Changed_Realm_Answer
       (Realm_Answer_With (Hex ("0305000061"), Hex ("0305000060")),
        Hex ("a10402020095"), Hex ("a10402020096"));

   function Service_Answer_With (Old, New_Part : SMB.Bytes) return SMB.Bytes
   is
     (Resealed
        (Service_Answer,
         Kerberos.Read_Reply (Service_Answer, Kerberos.Service_Reply).Secret,
         Kerberos_Recorded.Realm_Key, 8, Old, New_Part));

   function Logon_Answer_With (Old, New_Part : SMB.Bytes) return SMB.Bytes is
     (Resealed
        (Logon_Answer, Kerberos.Read_Logon_Answer (Logon_Answer).Secret,
         Kerberos_Recorded.Service_Key, 12, Old, New_Part));

   --  What the recorded client drew: the nonces, and the microseconds of the
   --  logon
   function Random (Stage : KDC.Stage) return Kerberos.Random_Bytes is
     (0 .. 15 => 9,
      16 => (if Stage = KDC.Service_Request then 16#55# else 16#11#),
      17 => (if Stage = KDC.Service_Request then 16#66# else 16#22#),
      18 => (if Stage = KDC.Service_Request then 16#77# else 16#33#),
      19 => (if Stage = KDC.Service_Request then 16#88# else 16#44#),
      20 => 16#0C#, 21 => 16#05#, 22 => 16#FC#,
      23 .. 54 => 16#A5#);

   --  Neither a name nor an answer has to begin at a certain index.
   function Moved (Name : String) return String is
      Result : constant String (7 .. Name'Length + 6) := Name;
   begin
      return Result;
   end Moved;

   procedure Start (Item : in out KDC.Exchange) is
   begin
      KDC.Start
        (Item, Moved (Kerberos_Recorded.User),
         Moved (Kerberos_Recorded.Password), Moved (Kerberos_Recorded.Realm),
         Moved (Kerberos_Recorded.Host));
   end Start;

   procedure Send (Item : in out KDC.Exchange; Size : Natural := 4_000) is
      Buffer : SMB.Bytes (0 .. Size - 1) := (others => 16#5A#);
      First : Natural;
   begin
      KDC.Put_Request
        (Item, Random (KDC.Stage_Of (Item)), Clock, Buffer, First);
      Check (First <= Size, "start of the request");
   end Send;

   procedure Take (Item : in out KDC.Exchange; Answer : SMB.Bytes) is
      Moved : constant SMB.Bytes (7 .. Answer'Length + 6) := Answer;
   begin
      KDC.Take_Answer (Item, Moved, Clock);
      Check (not KDC.Is_Waiting (Item), "waiting after an answer");
   end Take;

   --  The recorded logon up to the stage at which it has sent the request
   procedure Go_To (Item : in out KDC.Exchange; Stage : KDC.Stage) is
   begin
      Start (Item);
      Send (Item);
      if Stage > KDC.First_Request then
         Take (Item, Error);
         Send (Item);
      end if;
      if Stage > KDC.Timed_Request then
         Take (Item, Realm_Answer);
         Send (Item);
      end if;
      if Stage > KDC.Service_Request then
         Take (Item, Service_Answer);
         Send (Item);
      end if;
      Check
        (KDC.Stage_Of (Item) = Stage and then KDC.Is_Waiting (Item)
         and then KDC.Failure_Of (Item) = KDC.None,
         "the way to " & Stage'Image);
   end Go_To;

   procedure Test_Recorded_Logon (Item : in out KDC.Exchange) is
      procedure Check_Stage (Stage : KDC.Stage) is
      begin
         Check
           (KDC.Stage_Of (Item) = Stage
            and then KDC.Failure_Of (Item) = KDC.None
            and then not KDC.Is_Waiting (Item)
            and then KDC.Error_Code (Item) = 0
            and then KDC.Error_Status (Item) = 0
            and then KDC.Named_Realm (Item) = "",
            "recorded logon at " & Stage'Image);
      end Check_Stage;
   begin
      Start (Item);
      Check_Stage (KDC.First_Request);
      Send (Item);
      Take (Item, Error);
      Check_Stage (KDC.Timed_Request);
      Send (Item);
      Take (Item, Realm_Answer);
      Check_Stage (KDC.Service_Request);
      Send (Item);
      Take (Item, Service_Answer);
      Check_Stage (KDC.Logon);
      Send (Item);
      Take (Item, Logon_Answer);
      Check_Stage (KDC.Finished);
      Check
        (KDC.Session_Key (Item).Value = Hex (Kerberos_Recorded.Logon_Subkey),
         "session key");

      --  Without a subkey in the answer the client's own counts. Field 8
      --  means nothing.
      Go_To (Item, KDC.Logon);
      Take
        (Item,
         Logon_Answer_With (Hex ("a22b3029a003020112"),
                            Hex ("a82b3029a003020112")));
      Check_Stage (KDC.Finished);
      Check
        (KDC.Session_Key (Item).Value = (1 .. 32 => 16#A5#),
         "the client's subkey");

      --  Without a confirmation the names decide.
      Go_To (Item, KDC.Timed_Request);
      Take (Item, Unconfirmed);
      Check_Stage (KDC.Service_Request);
   end Test_Recorded_Logon;

   procedure Test_Failures (Item : in out KDC.Exchange) is
      procedure Check_Failure
        (Stage : KDC.Stage; Answer : SMB.Bytes; Failure : KDC.Failure;
         Code : Natural := 0; Realm : String := "";
         Nt_Status : SMB.DWord := 0) is
      begin
         Go_To (Item, Stage);
         Take (Item, Answer);
         Check
           (KDC.Stage_Of (Item) = Stage
            and then KDC.Failure_Of (Item) = Failure
            and then KDC.Error_Code (Item) = Code
            and then KDC.Error_Status (Item) = Nt_Status
            and then KDC.Named_Realm (Item) = Realm,
            Stage'Image & " ends with " & KDC.Failure_Of (Item)'Image
            & KDC.Error_Code (Item)'Image & KDC.Error_Status (Item)'Image
            & " instead of " & Failure'Image);
      end Check_Failure;

      Empty : constant SMB.Bytes (1 .. 0) := (others => 0);
      Too_Large : constant SMB.Bytes (0 .. DER.Maximum_Message) :=
        (others => 0);
   begin
      for Stage in KDC.First_Request .. KDC.Logon loop
         Check_Failure (Stage, Empty, KDC.Malformed);
         Check_Failure (Stage, Too_Large, KDC.Malformed);
      end loop;

      --  The error's number, and the number of the AES-256 entry
      Check_Failure
        (KDC.First_Request,
         Replaced (Error, Hex ("a603020119"), Hex ("a603020106")),
         KDC.Refused, 6);
      Check_Failure
        (KDC.First_Request, Locked, KDC.Refused, 18,
         Nt_Status => 16#C000_0234#);
      --  The number of KERB_ERR_TYPE_EXTENDED
      Check_Failure
        (KDC.First_Request,
         Replaced (Locked, Hex ("a103020103a2"), Hex ("a103020102a2")),
         KDC.Refused, 18);
      Check_Failure
        (KDC.First_Request,
         Replaced (Error, Hex ("a003020112a1"), Hex ("a003020117a1")),
         KDC.No_AES_Key);
      --  The number of AES-256 for what is encrypted in the AS-REP
      for Stage in KDC.First_Request .. KDC.Timed_Request loop
         Check_Failure
           (Stage,
            Replaced (Realm_Answer, Hex ("a003020112a103020102a2820131"),
                      Hex ("a003020117a103020102a2820131")), KDC.No_AES_Key);
      end loop;
      Check_Failure
        (KDC.First_Request,
         Replaced (Error, Hex ("040400001000"), Hex ("040400000fff")),
         KDC.Iterations);
      Check_Failure (KDC.Timed_Request, Error, KDC.Refused, 25);

      --  A byte of the checksum
      Check_Failure
        (KDC.Timed_Request,
         Realm_Answer (Realm_Answer'First .. Realm_Answer'Last - 1)
         & (Realm_Answer (Realm_Answer'Last) xor 1), KDC.Not_Decrypted);
      Check_Failure
        (KDC.Timed_Request,
         Realm_Answer_With (Hex ("020411223344"), Hex ("020411223345")),
         KDC.Mismatched);
      Check_Failure
        (KDC.Timed_Request,
         Realm_Answer_With (ASCII ("krbtgt"), ASCII ("krbtgs")),
         KDC.Mismatched);
      Check_Failure (KDC.Timed_Request, Service_Answer, KDC.Malformed);
      --  A checksum that is not the request's, and none although the KDC
      --  says that it can confirm one
      Check_Failure
        (KDC.Timed_Request,
         Realm_Answer_With (Hex ("5d66734a6b"), Hex ("5d66734a6c")),
         KDC.Mismatched);
      Check_Failure
        (KDC.Timed_Request,
         Realm_Answer_With (Hex ("a10402020095"), Hex ("a10402020096")),
         KDC.Mismatched);
      --  Another user and another realm. The first is not encrypted.
      Check_Failure
        (KDC.Timed_Request,
         Replaced (Unconfirmed, Hex ("a10c300a1b08") & ASCII ("recorded"),
                   Hex ("a10c300a1b08") & ASCII ("recorder")),
         KDC.Other_User);
      Check_Failure
        (KDC.Timed_Request,
         Changed_Realm_Answer
           (Changed_Realm_Answer
              (Unconfirmed, Hex ("a90d1b0b") & ASCII ("ADASMB.TEST"),
               Hex ("a90d1b0b") & ASCII ("OTHERS.TEST")),
            ASCII ("krbtgt") & Hex ("1b0b") & ASCII ("ADASMB.TEST"),
            ASCII ("krbtgt") & Hex ("1b0b") & ASCII ("OTHERS.TEST")),
         KDC.Other_Realm, Realm => "OTHERS.TEST");

      Check_Failure (KDC.Service_Request, Realm_Answer, KDC.Malformed);
      Check_Failure
        (KDC.Service_Request,
         Service_Answer_With (Hex ("020455667788"), Hex ("020455667789")),
         KDC.Mismatched);
      Check_Failure
        (KDC.Service_Request,
         Service_Answer_With (ASCII ("cifs"), ASCII ("host")),
         KDC.Mismatched);
      Check_Failure
        (KDC.Service_Request,
         Service_Answer_With
           (Hex ("1b04") & ASCII ("cifs") & Hex ("1b0f")
            & ASCII (Kerberos_Recorded.Host),
            Hex ("1b06") & ASCII ("krbtgt") & Hex ("1b0d")
            & ASCII ("BERLIN.AZTEST")),
         KDC.Other_Realm, Realm => "BERLIN.AZTEST");
      Check_Failure
        (KDC.Service_Request,
         Service_Answer_With (Hex ("a90d1b0b") & ASCII ("ADASMB.TEST"),
                              Hex ("a90d1b0b") & ASCII ("OTHERS.TEST")),
         KDC.Mismatched);

      Check_Failure
        (KDC.Logon, Hex (Kerberos_Recorded.Logon_Error), KDC.Refused, 37);
      Check_Failure
        (KDC.Logon, Replaced (Logon_Answer, Hex ("a0030a0100"),
                              Hex ("a0030a0101")), KDC.Another_Round);
      Check_Failure
        (KDC.Logon, Replaced (Logon_Answer, Hex ("a0030a0100"),
                              Hex ("a0030a0102")), KDC.Refused);
      Check_Failure
        (KDC.Logon,
         Logon_Answer_With (Hex ("02030c05fc"), Hex ("02030c05fb")),
         KDC.Mismatched);
      Check_Failure
        (KDC.Logon,
         Logon_Answer_With (ASCII (Kerberos_Recorded.Logon_Time),
                            ASCII ("20261230163407Z")), KDC.Mismatched);
      Check_Failure
        (KDC.Logon,
         Logon_Answer_With (Hex ("a22b3029a003020112"),
                            Hex ("a22b3029a003020117")), KDC.Malformed);
   end Test_Failures;

   --  A request that does not fit leaves nothing in its buffer.
   procedure Test_Buffers (Item : in out KDC.Exchange) is
      procedure Check_Short
        (Stage : KDC.Stage; Answer : SMB.Bytes; Size, Needed : Natural)
      is
         Buffer : SMB.Bytes (0 .. Size - 1) := (others => 16#5A#);
         First : Natural;
      begin
         if Stage = KDC.First_Request then
            Start (Item);
         else
            Go_To (Item, KDC.Stage'Pred (Stage));
            Take (Item, Answer);
         end if;
         KDC.Put_Request (Item, Random (Stage), Clock, Buffer, First);
         Check
           (KDC.Stage_Of (Item) = Stage
            and then KDC.Is_Waiting (Item) = (Size >= Needed)
            and then KDC.Failure_Of (Item) =
              (if Size >= Needed then KDC.None else KDC.Too_Long)
            and then
              (if Size >= Needed then First = Size - Needed
               else (for all B of Buffer => B = 0)),
            Stage'Image & " in" & Size'Image & " bytes");
      end Check_Short;
   begin
      for Size in 0 .. 156 loop
         Check_Short (KDC.First_Request, Error, Size, 154);
      end loop;
      for Size in 231 .. 232 loop
         Check_Short (KDC.Timed_Request, Error, Size, 232);
      end loop;
      for Size in 1_486 .. 1_487 loop
         Check_Short (KDC.Service_Request, Realm_Answer, Size, 1_487);
      end loop;
      for Size in 1_496 .. 1_497 loop
         Check_Short (KDC.Logon, Service_Answer, Size, 1_497);
      end loop;
   end Test_Buffers;

   --  Which secrets the memory of Item holds, and that Erase leaves nothing of
   --  an error
   procedure Test_Erase (Item : in out KDC.Exchange) is
      Memory : SMB.Bytes (0 .. Item'Size / 8 - 1)
      with Import, Volatile, Address => Item'Address;

      function Holds (Secret : SMB.Bytes) return Boolean is
        (for some First in 0 .. Memory'Last - Secret'Length + 1 =>
           Memory (First) = Secret (Secret'First)
           and then Memory (First .. First + Secret'Length - 1) = Secret);

      Password : constant SMB.Bytes := ASCII (Kerberos_Recorded.Password);
      Subkey : constant SMB.Bytes (1 .. 32) := (others => 16#A5#);

      --  Four letters of the password in UTF-16, to which it is converted to
      --  see whether it is UTF-8
      function Holds_UTF16 return Boolean is
        (for some First in Password'First .. Password'Last - 3 =>
           Holds ((Password (First), 0, Password (First + 1), 0,
                   Password (First + 2), 0, Password (First + 3), 0)));

      function Holds_Names return Boolean is
        (Holds (ASCII (Kerberos_Recorded.User))
         or else Holds (ASCII (Kerberos_Recorded.Realm))
         or else Holds (ASCII (Kerberos_Recorded.Host)));
   begin
      Start (Item);
      Check (Holds (Password) and then not Holds_UTF16, "password after Start");
      KDC.Erase (Item);
      Check (not Holds (Password) and then not Holds_Names,
             "names after Erase");

      Go_To (Item, KDC.Timed_Request);
      Check (Holds (Hex (Kerberos_Recorded.Password_Key)), "password's key");
      Take (Item, Realm_Answer);
      Check
        (not Holds (Password)
         and then not Holds (Hex (Kerberos_Recorded.Password_Key)),
         "password after its last use");
      Check (Holds (Hex (Kerberos_Recorded.Realm_Key)), "realm's key");
      KDC.Erase (Item);
      Check (not Holds_Names, "names in the messages after Erase");

      --  An account for which the KDC does not ask for the encrypted time
      Go_To (Item, KDC.First_Request);
      Check (Holds (Password), "password until the first answer");
      Take (Item, Unconfirmed);
      Check
        (KDC.Stage_Of (Item) = KDC.Service_Request
         and then KDC.Failure_Of (Item) = KDC.None
         and then not Holds (Password)
         and then not Holds (Hex (Kerberos_Recorded.Password_Key)),
         "password after the first answer");

      Go_To (Item, KDC.Logon);
      Check
        (Holds (Hex (Kerberos_Recorded.Service_Key)) and then Holds (Subkey)
         and then not Holds (Hex (Kerberos_Recorded.Realm_Key)),
         "server's key");
      Take (Item, Logon_Answer);
      Check
        (Holds (Hex (Kerberos_Recorded.Logon_Subkey))
         and then not Holds (Hex (Kerberos_Recorded.Service_Key)),
         "session key");
      KDC.Erase (Item);
      Check
        (KDC.Stage_Of (Item) = KDC.Not_Started
         and then not Holds (Hex (Kerberos_Recorded.Service_Key))
         and then not Holds (Hex (Kerberos_Recorded.Logon_Subkey))
         and then not Holds (Subkey), "keys after Erase");

      Go_To (Item, KDC.First_Request);
      Take (Item, Locked);
      Check
        (KDC.Error_Code (Item) = 18
         and then KDC.Error_Status (Item) = 16#C000_0234#, "an error");
      KDC.Erase (Item);
      Check
        (KDC.Error_Code (Item) = 0 and then KDC.Error_Status (Item) = 0,
         "an error after Erase");
   end Test_Erase;

   procedure Run is
      Item : Exchange_Access := new KDC.Exchange;
   begin
      Checks := 0;
      Check
        (KDC.Stage_Of (Item.all) = KDC.Not_Started
         and then KDC.Failure_Of (Item.all) = KDC.None, "a new exchange");
      Test_Recorded_Logon (Item.all);
      Test_Failures (Item.all);
      Test_Buffers (Item.all);
      Test_Erase (Item.all);
      Free (Item);
      Ada.Text_IO.Put_Line
        ("Kerberos exchange:" & Checks'Image & " checks passed");
   end Run;
end Kerberos_Exchange_Tests;
