with SMB.Core_Wire;

package body SMB.Core_Kerberos is
   pragma SPARK_Mode (On);

   --  Application tags of the messages, which are also their msg-type
   AS_Request : constant := 10;
   AS_Reply : constant := 11;
   TGS_Request : constant := 12;
   TGS_Reply : constant := 13;
   AP_Request : constant := 14;
   AP_Reply : constant := 15;
   Error_Reply : constant := 30;

   --  Application tags of the encrypted parts
   Authenticator_Part : constant := 2;
   AS_Reply_Part : constant := 25;
   TGS_Reply_Part : constant := 26;
   AP_Reply_Part : constant := 27;

   --  Key usages (RFC 4120 7.5.1)
   Time_Usage : constant := 1;
   Request_Checksum_Usage : constant := 6;
   Request_Authenticator_Usage : constant := 7;
   Logon_Authenticator_Usage : constant := 11;

   --  Types of PA-DATA
   Request_Method : constant := 1;
   Time_Method : constant := 2;
   Key_Description_Method : constant := 19;
   Confirmation_Method : constant := 149;

   --  KERB_ERR_TYPE_EXTENDED (MS-KILE 2.2.2)
   Extended_Error : constant := 3;

   function Type_Number (Kind : Crypto.Encryption_Type) return Natural is
     (if Kind = Crypto.AES_128 then 17 else 18);

   function Subkey_Of
     (Random : Random_Bytes; Kind : Crypto.Encryption_Type)
      return Crypto.Protocol_Key
   is
      Result : Crypto.Protocol_Key := (Kind => Kind, Value => (others => 0));
      Last : constant Natural := Crypto.Key_Length (Kind) - 1;
   begin
      Result.Value (0 .. Last) := Random (23 .. 23 + Last);
      return Result;
   end Subkey_Of;

   --  Times

   function Digit (Value : Natural) return SMB.Byte is
     (SMB.Byte (Character'Pos ('0') + Value mod 10))
   with Post => True;

   function To_Text (Time : SMB.QWord) return Time_Text is
      Year, Month, Day, Seconds : Integer;
      Hour, Minute, Second : Natural;
   begin
      SMB.Core_Clock.From_Filetime (Time, Year, Month, Day, Seconds);
      Hour := Seconds / 3_600;
      Minute := Seconds / 60 mod 60;
      Second := Seconds mod 60;
      return
        (Digit (Year / 1_000), Digit (Year / 100), Digit (Year / 10),
         Digit (Year), Digit (Month / 10), Digit (Month), Digit (Day / 10),
         Digit (Day), Digit (Hour / 10), Digit (Hour), Digit (Minute / 10),
         Digit (Minute), Digit (Second / 10), Digit (Second),
         SMB.Byte (Character'Pos ('Z')));
   end To_Text;

   function To_Time (Data : SMB.Bytes; Item : DER.Part) return SMB.QWord is
      --  The two digits at Item.First + At_Byte
      function Two_Digits (At_Byte : Natural) return Natural is
        (10 * Natural (Data (Item.First + At_Byte) and 16#0F#)
         + Natural (Data (Item.First + At_Byte + 1) and 16#0F#))
      with Pre => At_Byte <= 12 and then DER.Is_Message (Data)
          and then DER.Inside (Item, Data) and then Item.Length = 15,
        Post => Two_Digits'Result <= 165;

      Hour, Minute, Second : Natural;
      Result : SMB.QWord;
      Status : SMB.Core_Status;
   begin
      if Item.Length /= 15
        or else Data (Item.First + 14) /= Character'Pos ('Z')
        or else (for some I in Item.First .. Item.First + 13 =>
                   Data (I) not in Character'Pos ('0') .. Character'Pos ('9'))
      then
         return 0;
      end if;
      Hour := Two_Digits (8);
      Minute := Two_Digits (10);
      Second := Two_Digits (12);
      if Hour > 23 or else Minute > 59 or else Second > 59 then
         return 0;
      end if;
      SMB.Core_Clock.To_Filetime
        (Year => 100 * Two_Digits (0) + Two_Digits (2),
         Month => Two_Digits (4),
         Day => Two_Digits (6),
         Seconds => SMB.Core_Clock.Seconds_Of_Day (Hour, Minute, Second, False),
         Ticks => 0,
         Value => Result,
         Status => Status);
      return
        (if Status = SMB.Ok and then Result < SMB.Core_Clock.Filetime_Limit
         then Result else 0);
   end To_Time;

   --  Reading

   --  The fields of the message [APPLICATION Kind] in Within
   function Message
     (Data : SMB.Bytes; Within : DER.Part; Kind : DER.Tag_Number)
      return DER.Part
   is
     (DER.Element
        (Data, DER.Element (Data, Within, DER.Application (Kind)),
         DER.Sequence_Tag))
   with Pre => DER.Is_Message (Data) and then DER.Inside (Within, Data),
     Post => DER.Inside (Message'Result, Data);

   function Number_Field
     (Data : SMB.Bytes; Parent : DER.Part; Number : DER.Tag_Number)
      return Integer
   is
     (DER.Number (Data, DER.Field (Data, Parent, Number, DER.Integer_Tag)))
   with Pre => DER.Is_Message (Data) and then DER.Inside (Parent, Data);

   function Time_Field
     (Data : SMB.Bytes; Parent : DER.Part; Number : DER.Tag_Number)
      return SMB.QWord
   is
     (To_Time
        (Data, DER.Field (Data, Parent, Number, DER.Generalized_Time_Tag)))
   with Pre => DER.Is_Message (Data) and then DER.Inside (Parent, Data);

   --  The AES encryption type with this number
   procedure To_Kind
     (Number : Integer; Kind : out Crypto.Encryption_Type; Known : out Boolean)
     with Post => Known = (Number in 17 .. 18)
       and then (if Known then Type_Number (Kind) = Number)
   is
   begin
      Kind := (if Number = 17 then Crypto.AES_128 else Crypto.AES_256);
      Known := Number in 17 .. 18;
   end To_Kind;

   --  The EncryptedData in field Number of Parent
   function Secret_Field
     (Data : SMB.Bytes; Parent : DER.Part; Number : DER.Tag_Number)
      return Encrypted_Data
     with Pre => DER.Is_Message (Data) and then DER.Inside (Parent, Data),
       Post => DER.Inside (Secret_Field'Result.Cipher, Data)
   is
      Fields : constant DER.Part :=
        DER.Field (Data, Parent, Number, DER.Sequence_Tag);
      Result : Encrypted_Data;
      Known : Boolean;
   begin
      To_Kind (Number_Field (Data, Fields, 0), Result.Kind, Known);
      if Known then
         Result.Cipher := DER.Field (Data, Fields, 2, DER.Octet_String_Tag);
      end if;
      return Result;
   end Secret_Field;

   --  The NTSTATUS at the start of a KERB-EXT-ERROR (MS-KILE 2.2.1), if that
   --  is what the KERB-ERROR-DATA with these Fields has, otherwise 0
   function Extended_Status
     (Data : SMB.Bytes; Fields : DER.Part) return SMB.DWord
     with Pre => DER.Is_Message (Data) and then DER.Inside (Fields, Data)
   is
      Value : constant DER.Part :=
        DER.Field (Data, Fields, 2, DER.Octet_String_Tag);
   begin
      return
        (if Number_Field (Data, Fields, 1) = Extended_Error
           and then Value.Length = 12
         then SMB.Core_Wire.Encoded_U32 (Data, Value.First) else 0);
   end Extended_Status;

   function Read_Error
     (Data : SMB.Bytes; Within : DER.Part) return Error_Message
   is
      Fields : constant DER.Part := Message (Data, Within, Error_Reply);
      Details : constant DER.Part := DER.Element
        (Data, DER.Field (Data, Fields, 12, DER.Octet_String_Tag),
         DER.Sequence_Tag);
   begin
      return
        (Code => Number_Field (Data, Fields, 6),
         Nt_Status => Extended_Status (Data, Details),
         Server_Time => Time_Field (Data, Fields, 4),
         Client_Realm =>
           DER.Field (Data, Fields, 7, DER.General_String_Tag),
         Methods => Details);
   end Read_Error;

   function Read_Reply
     (Data : SMB.Bytes; Kind : Reply_Kind) return Reply_Message
   is
      Fields : constant DER.Part := Message
        (Data, DER.Whole (Data),
         (if Kind = Realm_Reply then AS_Reply else TGS_Reply));
   begin
      return
        (Methods => DER.Field (Data, Fields, 2, DER.Sequence_Tag),
         Client_Realm => DER.Element (Data, Fields, DER.Context (3)),
         Client_Name => DER.Element (Data, Fields, DER.Context (4)),
         Ticket => DER.Element (Data, Fields, DER.Context (5)),
         Secret => Secret_Field (Data, Fields, 6));
   end Read_Reply;

   --  The iteration count in s2kparams: four bytes, big-endian. Counts above
   --  2**31 - 1 are given as that.
   function Iterations (Data : SMB.Bytes; Parameters : DER.Part) return Natural
     with Pre => DER.Is_Message (Data) and then DER.Inside (Parameters, Data)
   is
      At_Byte : constant Natural := Parameters.First;
   begin
      if not Parameters.Present then
         return Default_Iterations;
      elsif Parameters.Length /= 4 then
         return 0;
      elsif Data (At_Byte) >= 128 then
         return Natural'Last;
      end if;
      return Natural (Data (At_Byte)) * 2**24
        + Natural (Data (At_Byte + 1)) * 2**16
        + Natural (Data (At_Byte + 2)) * 2**8 + Natural (Data (At_Byte + 3));
   end Iterations;

   --  The value of the first PA-DATA of this Kind in a list
   function Method_Value
     (Data : SMB.Bytes; Methods : DER.Part; Kind : Natural) return DER.Part
     with Pre => DER.Is_Message (Data) and then DER.Inside (Methods, Data),
       Post => DER.Inside (Method_Value'Result, Data)
   is
      Rest : DER.Part := Methods;
      Item : DER.Part;
   begin
      loop
         pragma Loop_Invariant (DER.Inside (Rest, Data));
         pragma Loop_Variant (Decreases => Rest.Length);
         DER.Next (Data, Rest, DER.Sequence_Tag, Item);
         exit when not Item.Present
           or else Number_Field (Data, Item, 1) = Kind;
      end loop;
      return DER.Field (Data, Item, 2, DER.Octet_String_Tag);
   end Method_Value;

   function Read_Key_Description
     (Data : SMB.Bytes; Methods : DER.Part) return Key_Description
   is
      Entries : DER.Part := DER.Element
        (Data, Method_Value (Data, Methods, Key_Description_Method),
         DER.Sequence_Tag);
      Item : DER.Part;
      Kind : Crypto.Encryption_Type;
      Known : Boolean;
   begin
      loop
         pragma Loop_Invariant (DER.Inside (Entries, Data));
         pragma Loop_Variant (Decreases => Entries.Length);
         DER.Next (Data, Entries, DER.Sequence_Tag, Item);
         exit when not Item.Present;
         To_Kind (Number_Field (Data, Item, 0), Kind, Known);
         if Known then
            return
              (Present => True,
               Kind => Kind,
               Salt => DER.Field (Data, Item, 1, DER.General_String_Tag),
               Iterations => Iterations
                 (Data, DER.Field (Data, Item, 2, DER.Octet_String_Tag)));
         end if;
      end loop;
      return (others => <>);
   end Read_Key_Description;

   procedure Decrypt
     (Data : in out SMB.Bytes;
      Secret : Encrypted_Data;
      Key : Crypto.Protocol_Key;
      Usage : Crypto.Key_Usage;
      Plain : out DER.Part)
   is
      Cipher : constant DER.Part := Secret.Cipher;
      Authentic : Boolean;
   begin
      Plain := DER.Missing;
      if Secret.Kind /= Key.Kind or else Cipher.Length < Crypto.Overhead then
         return;
      end if;
      Crypto.Open
        (Key, Usage,
         Data (Cipher.First .. Cipher.First + Cipher.Length - 1), Authentic);
      if Authentic then
         Plain :=
           (Present => True,
            First => Cipher.First + Crypto.Confounder'Length,
            Length => Cipher.Length - Crypto.Overhead);
      end if;
   end Decrypt;

   function Read_Key
     (Data : SMB.Bytes; Parent : DER.Part; Number : DER.Tag_Number)
      return Optional_Key
     with Pre => DER.Is_Message (Data) and then DER.Inside (Parent, Data)
   is
      Fields : constant DER.Part :=
        DER.Field (Data, Parent, Number, DER.Sequence_Tag);
      Value : constant DER.Part :=
        DER.Field (Data, Fields, 1, DER.Octet_String_Tag);
      Key : Crypto.Protocol_Key;
      Known : Boolean;
   begin
      To_Kind (Number_Field (Data, Fields, 0), Key.Kind, Known);
      if not Known or else Value.Length /= Crypto.Key_Length (Key.Kind) then
         return (Present => False);
      end if;
      Key.Value := (others => 0);
      Key.Value (0 .. Value.Length - 1) :=
        Data (Value.First .. Value.First + Value.Length - 1);
      return (Present => True, Key => Key);
   end Read_Key;

   --  Whether the TicketFlags in field 4 have enc-pa-rep, bit 15. The first
   --  byte of a BIT STRING says how many bits at its end are not used.
   function Has_Confirmation_Flag
     (Data : SMB.Bytes; Fields : DER.Part) return Boolean
     with Pre => DER.Is_Message (Data) and then DER.Inside (Fields, Data)
   is
      Flags : constant DER.Part :=
        DER.Field (Data, Fields, 4, DER.Bit_String_Tag);
   begin
      return Flags.Length > 2 and then Data (Flags.First + 2) mod 2 = 1;
   end Has_Confirmation_Flag;

   function Read_Details
     (Data : SMB.Bytes; Plain : DER.Part) return Reply_Details
   is
      As_Realm_Reply : constant DER.Part :=
        Message (Data, Plain, AS_Reply_Part);
      --  Some KDCs give an AS-REP the tag of a TGS-REP (RFC 4120 5.4.2).
      Fields : constant DER.Part :=
        (if As_Realm_Reply.Present then As_Realm_Reply
         else Message (Data, Plain, TGS_Reply_Part));
   begin
      return
        (Key => Read_Key (Data, Fields, 0),
         Nonce => Number_Field (Data, Fields, 2),
         Authentication_Time => Time_Field (Data, Fields, 5),
         Realm => DER.Field (Data, Fields, 9, DER.General_String_Tag),
         Names => DER.Field
           (Data, DER.Field (Data, Fields, 10, DER.Sequence_Tag), 1,
            DER.Sequence_Tag),
         Confirms => Has_Confirmation_Flag (Data, Fields),
         Confirmation => DER.Field
           (Data,
            DER.Element
              (Data,
               Method_Value
                 (Data, DER.Field (Data, Fields, 12, DER.Sequence_Tag),
                  Confirmation_Method), DER.Sequence_Tag), 1,
            DER.Octet_String_Tag));
   end Read_Details;

   function Upper (Value : SMB.Byte) return SMB.Byte is
     (if Value in Character'Pos ('a') .. Character'Pos ('z') then Value - 32
      else Value);

   function Same_Name (Left, Right : SMB.Bytes) return Boolean is
     (Left'Length = Right'Length
      and then (for all I in 0 .. Left'Length - 1 =>
                  Upper (Left (Left'First + I)) =
                    Upper (Right (Right'First + I))));

   function Name
     (Data : SMB.Bytes; Names : DER.Part; I : Natural) return DER.Part
   is
      Rest : DER.Part := Names;
      Item : DER.Part := DER.Missing;
   begin
      for J in 0 .. I loop
         pragma Loop_Invariant (DER.Inside (Rest, Data));
         DER.Next (Data, Rest, DER.General_String_Tag, Item);
         exit when not Item.Present;
      end loop;
      return Item;
   end Name;

   function Read_Logon_Answer (Data : SMB.Bytes) return Logon_Answer is
      Fields : constant DER.Part :=
        DER.Field (Data, DER.Whole (Data), 1, DER.Sequence_Tag);
      --  RFC 4121 4.1: the mechanism, two bytes for the type of the token,
      --  and the message.
      Token : DER.Part := DER.Element
        (Data, DER.Field (Data, Fields, 2, DER.Octet_String_Tag),
         DER.Application (0));
      Mechanism : DER.Part;
   begin
      DER.Next (Data, Token, DER.Object_Identifier_Tag, Mechanism);
      if Mechanism.Present and then Token.Length > 2 then
         Token :=
           (Present => True,
            First => Token.First + 2,
            Length => Token.Length - 2);
      end if;
      return
        (State => DER.Number
           (Data, DER.Field (Data, Fields, 0, DER.Enumerated_Tag)),
         Error_Code => Read_Error (Data, Token).Code,
         Secret => Secret_Field (Data, Message (Data, Token, AP_Reply), 2));
   end Read_Logon_Answer;

   function Read_Logon_Details
     (Data : SMB.Bytes; Plain : DER.Part) return Logon_Details
   is
      Fields : constant DER.Part := Message (Data, Plain, AP_Reply_Part);
   begin
      return
        (Time => DER.Field (Data, Fields, 0, DER.Generalized_Time_Tag),
         Microsecond => Number_Field (Data, Fields, 1),
         Has_Subkey => DER.Element (Data, Fields, DER.Context (2)).Present,
         Subkey => Read_Key (Data, Fields, 2));
   end Read_Logon_Details;

   --  Writing. Everything is written from the end to the start, so the last
   --  field of a SEQUENCE comes first.

   procedure Put_Number
     (Buffer : in out SMB.Bytes;
      Room : in out DER.Space;
      Field : DER.Tag_Number;
      Value : Natural)
     with Pre => DER.Can_Write (Buffer, Room),
       Post => DER.Can_Write (Buffer, Room)
         and then Room.Free <= Room'Old.Free
         and then (if Room.Enough then Room'Old.Enough)
   is
   begin
      DER.Put_Field
        (Buffer, Room, Field, DER.Integer_Tag, DER.Integer_Content (Value));
   end Put_Number;

   --  The type of a PrincipalName (RFC 4120 6.2): NT-SRV-INST for Service and
   --  Name, and without a Service NT-PRINCIPAL for the user Name. One with an
   --  @ is a user principal name, which a KDC finds only as an NT-ENTERPRISE
   --  name (RFC 6806 5).
   function Name_Type (Service, Name : SMB.Bytes) return Natural is
     (if Service'Length > 0 then 2
      elsif (for some Value of Name => Value = Character'Pos ('@')) then 10
      else 1);

   --  PrincipalName: Service and Name, or without a Service the user Name
   procedure Put_Name
     (Buffer : in out SMB.Bytes;
      Room : in out DER.Space;
      Field : DER.Tag_Number;
      Service, Name : SMB.Bytes)
     with Pre => DER.Can_Write (Buffer, Room)
         and then Service'Length <= DER.Maximum_Message
         and then Name'Length <= DER.Maximum_Message,
       Post => DER.Can_Write (Buffer, Room)
         and then Room.Free <= Room'Old.Free
         and then (if Room.Enough then Room'Old.Enough)
   is
      Before : constant Natural := Room.Free;
      Before_Service : Natural;
   begin
      DER.Put (Buffer, Room, Name);
      DER.Wrap (Buffer, Room, DER.General_String_Tag, Before);
      if Service'Length > 0 then
         Before_Service := Room.Free;
         DER.Put (Buffer, Room, Service);
         DER.Wrap (Buffer, Room, DER.General_String_Tag, Before_Service);
      end if;
      DER.Wrap (Buffer, Room, DER.Sequence_Tag, Before);
      DER.Wrap (Buffer, Room, DER.Context (1), Before);
      Put_Number (Buffer, Room, 0, Name_Type (Service, Name));
      DER.Wrap (Buffer, Room, DER.Sequence_Tag, Before);
      DER.Wrap (Buffer, Room, DER.Context (Field), Before);
   end Put_Name;

   --  KDC-REQ-BODY, without a User for a TGS-REQ. The time 1970 asks for the
   --  longest lifetime that the KDC allows (RFC 4120 5.4.1).
   procedure Put_Body
     (Buffer : in out SMB.Bytes;
      Room : in out DER.Space;
      User, Realm, Service, Host : SMB.Bytes;
      Nonce : Natural)
     with Pre => DER.Can_Write (Buffer, Room)
         and then User'Length <= DER.Maximum_Message
         and then Realm'Length <= DER.Maximum_Message
         and then Service'Length <= DER.Maximum_Message
         and then Host'Length <= DER.Maximum_Message,
       Post => DER.Can_Write (Buffer, Room)
         and then Room.Free <= Room'Old.Free
         and then (if Room.Enough then Room'Old.Enough)
   is
      Before : constant Natural := Room.Free;
      --  [8] SEQUENCE of the INTEGERs 18 and 17
      Encryption_Types : constant SMB.Bytes (0 .. 9) :=
        (16#A8#, 8, 16#30#, 6, 2, 1, 18, 2, 1, 17);
      --  No unused bits, then the flag canonicalize
      Options : constant SMB.Bytes (0 .. 4) := (0, 0, 1, 0, 0);
   begin
      DER.Put (Buffer, Room, Encryption_Types);
      Put_Number (Buffer, Room, 7, Nonce);
      DER.Put_Field
        (Buffer, Room, 5, DER.Generalized_Time_Tag,
         To_Text (116_444_736_000_000_000));
      Put_Name (Buffer, Room, 3, Service, Host);
      DER.Put_Field (Buffer, Room, 2, DER.General_String_Tag, Realm);
      if User'Length > 0 then
         Put_Name (Buffer, Room, 1, SMB.Bytes'(1 .. 0 => 0), User);
      end if;
      DER.Put_Field (Buffer, Room, 0, DER.Bit_String_Tag, Options);
      DER.Wrap (Buffer, Room, DER.Sequence_Tag, Before);
   end Put_Body;

   --  The start of a KDC-REQ. What has been written since Before_Methods is
   --  its list of PA-DATA.
   procedure Put_Request_Head
     (Buffer : in out SMB.Bytes;
      Room : in out DER.Space;
      Kind : DER.Tag_Number;
      Before_Methods, Before : Natural)
     with Pre => DER.Can_Write (Buffer, Room)
         and then Before_Methods in Room.Free .. Buffer'Length
         and then Before in Room.Free .. Buffer'Length,
       Post => DER.Can_Write (Buffer, Room)
         and then Room.Free <= Room'Old.Free
         and then (if Room.Enough then Room'Old.Enough)
   is
   begin
      DER.Wrap (Buffer, Room, DER.Sequence_Tag, Before_Methods);
      DER.Wrap (Buffer, Room, DER.Context (3), Before_Methods);
      Put_Number (Buffer, Room, 2, Kind);
      Put_Number (Buffer, Room, 1, 5);
      DER.Wrap (Buffer, Room, DER.Sequence_Tag, Before);
      DER.Wrap (Buffer, Room, DER.Application (Kind), Before);
   end Put_Request_Head;

   --  A PA-DATA whose value is everything written since Before
   procedure Wrap_Method
     (Buffer : in out SMB.Bytes;
      Room : in out DER.Space;
      Kind : Natural;
      Before : Natural)
     with Pre => DER.Can_Write (Buffer, Room)
         and then Before in Room.Free .. Buffer'Length,
       Post => DER.Can_Write (Buffer, Room)
         and then Room.Free <= Room'Old.Free
         and then (if Room.Enough then Room'Old.Enough)
   is
   begin
      DER.Wrap (Buffer, Room, DER.Octet_String_Tag, Before);
      DER.Wrap (Buffer, Room, DER.Context (2), Before);
      Put_Number (Buffer, Room, 1, Kind);
      DER.Wrap (Buffer, Room, DER.Sequence_Tag, Before);
   end Wrap_Method;

   --  EncryptedData: leaves room for the checksum, and after the plain text
   --  has been written, encrypts everything since Before.
   procedure Begin_Secret
     (Buffer : in out SMB.Bytes; Room : in out DER.Space)
     with Pre => DER.Can_Write (Buffer, Room),
       Post => DER.Can_Write (Buffer, Room)
         and then Room.Free <= Room'Old.Free
         and then
           (if Room.Enough then
              Room'Old.Enough
              and then Room.Free = Room'Old.Free - Crypto.Checksum_96'Length)
   is
   begin
      DER.Put (Buffer, Room, Crypto.Checksum_96'(others => 0));
   end Begin_Secret;

   procedure End_Secret
     (Buffer : in out SMB.Bytes;
      Room : in out DER.Space;
      Key : Crypto.Protocol_Key;
      Usage : Crypto.Key_Usage;
      Random : Random_Bytes;
      Before : Natural)
     with Pre => DER.Can_Write (Buffer, Room)
         and then Before in Room.Free .. Buffer'Length
         and then (if Room.Enough then
                     Before - Room.Free >= Crypto.Checksum_96'Length),
       Post => DER.Can_Write (Buffer, Room)
         and then Room.Free <= Room'Old.Free
         and then (if Room.Enough then Room'Old.Enough)
   is
   begin
      DER.Put (Buffer, Room, Crypto.Confounder'(others => 0));
      if Room.Enough then
         Crypto.Seal
           (Key, Usage, Random (0 .. 15), Buffer (Room.Free .. Before - 1));
      end if;
      DER.Wrap (Buffer, Room, DER.Octet_String_Tag, Before);
      DER.Wrap (Buffer, Room, DER.Context (2), Before);
      Put_Number (Buffer, Room, 0, Type_Number (Key.Kind));
      DER.Wrap (Buffer, Room, DER.Sequence_Tag, Before);
   end End_Secret;

   procedure Put_Realm_Request
     (Buffer : in out SMB.Bytes;
      Room : in out DER.Space;
      User, Realm : SMB.Bytes;
      Random : Random_Bytes;
      With_Time : Boolean;
      Key : Crypto.Protocol_Key;
      Time : Time_Text)
   is
      Before : constant Natural := Room.Free;
      Before_Methods, Before_Method : Natural;
   begin
      Put_Body
        (Buffer, Room, User, Realm, Realm_Service, Realm, Nonce_Of (Random));
      DER.Wrap (Buffer, Room, DER.Context (4), Before);
      Before_Methods := Room.Free;
      Wrap_Method (Buffer, Room, Confirmation_Method, Before_Methods);
      if With_Time then
         Before_Method := Room.Free;
         --  PA-ENC-TS-ENC
         Begin_Secret (Buffer, Room);
         declare
            Before_Fields : constant Natural := Room.Free;
         begin
            Put_Number (Buffer, Room, 1, Microseconds_Of (Random));
            DER.Put_Field
              (Buffer, Room, 0, DER.Generalized_Time_Tag, Time);
            DER.Wrap (Buffer, Room, DER.Sequence_Tag, Before_Fields);
         end;
         End_Secret (Buffer, Room, Key, Time_Usage, Random, Before_Method);
         Wrap_Method (Buffer, Room, Time_Method, Before_Method);
      end if;
      Put_Request_Head (Buffer, Room, AS_Request, Before_Methods, Before);
   end Put_Realm_Request;

   --  AP-REQ with the ticket of Reply. With_Subkey also asks for mutual
   --  authentication and gives a sequence number.
   procedure Put_AP_Request
     (Buffer : in out SMB.Bytes;
      Room : in out DER.Space;
      Answer : SMB.Bytes;
      Reply : Reply_Message;
      Key : Crypto.Protocol_Key;
      Usage : Crypto.Key_Usage;
      Random : Random_Bytes;
      Time : Time_Text;
      Checksum_Kind : Natural;
      Checksum : SMB.Bytes;
      With_Subkey : Boolean)
     with Pre => DER.Can_Write (Buffer, Room)
         and then DER.Is_Message (Answer)
         and then Inside (Reply, Answer)
         and then Checksum'Length <= DER.Maximum_Message,
       Post => DER.Can_Write (Buffer, Room)
         and then Room.Free <= Room'Old.Free
         and then (if Room.Enough then Room'Old.Enough)
   is
      Subkey : constant Crypto.Protocol_Key := Subkey_Of (Random, Key.Kind);
      Before : constant Natural := Room.Free;
      Before_Fields : Natural;
      Before_Field : Natural;

      --  Element Item of Answer as field Number
      procedure Take_Over (Number : DER.Tag_Number; Item : DER.Part)
        with Pre => DER.Can_Write (Buffer, Room)
            and then DER.Is_Message (Answer)
            and then DER.Inside (Item, Answer),
          Post => DER.Can_Write (Buffer, Room)
            and then Room.Free <= Room'Old.Free
            and then (if Room.Enough then Room'Old.Enough)
      is
         Before_Item : constant Natural := Room.Free;
      begin
         DER.Put
           (Buffer, Room, Answer (Item.First .. Item.First + Item.Length - 1));
         DER.Wrap (Buffer, Room, DER.Context (Number), Before_Item);
      end Take_Over;
   begin
      --  Authenticator
      Begin_Secret (Buffer, Room);
      Before_Fields := Room.Free;
      if With_Subkey then
         Put_Number (Buffer, Room, 7, Nonce_Of (Random));
         Before_Field := Room.Free;
         DER.Put_Field
           (Buffer, Room, 1, DER.Octet_String_Tag,
            Subkey.Value (0 .. Crypto.Key_Length (Subkey.Kind) - 1));
         Put_Number (Buffer, Room, 0, Type_Number (Subkey.Kind));
         DER.Wrap (Buffer, Room, DER.Sequence_Tag, Before_Field);
         DER.Wrap (Buffer, Room, DER.Context (6), Before_Field);
      end if;
      DER.Put_Field (Buffer, Room, 5, DER.Generalized_Time_Tag, Time);
      Put_Number (Buffer, Room, 4, Microseconds_Of (Random));
      Before_Field := Room.Free;
      DER.Put_Field (Buffer, Room, 1, DER.Octet_String_Tag, Checksum);
      Put_Number (Buffer, Room, 0, Checksum_Kind);
      DER.Wrap (Buffer, Room, DER.Sequence_Tag, Before_Field);
      DER.Wrap (Buffer, Room, DER.Context (3), Before_Field);
      Take_Over (2, Reply.Client_Name);
      Take_Over (1, Reply.Client_Realm);
      Put_Number (Buffer, Room, 0, 5);
      DER.Wrap (Buffer, Room, DER.Sequence_Tag, Before_Fields);
      DER.Wrap
        (Buffer, Room, DER.Application (Authenticator_Part), Before_Fields);
      End_Secret (Buffer, Room, Key, Usage, Random, Before);
      DER.Wrap (Buffer, Room, DER.Context (4), Before);

      Take_Over (3, Reply.Ticket);
      --  No unused bits, then the flag mutual-required or none
      DER.Put_Field
        (Buffer, Room, 2, DER.Bit_String_Tag,
         (0, (if With_Subkey then 16#20# else 0), 0, 0, 0));
      Put_Number (Buffer, Room, 1, AP_Request);
      Put_Number (Buffer, Room, 0, 5);
      DER.Wrap (Buffer, Room, DER.Sequence_Tag, Before);
      DER.Wrap (Buffer, Room, DER.Application (AP_Request), Before);
   end Put_AP_Request;

   procedure Put_Service_Request
     (Buffer : in out SMB.Bytes;
      Room : in out DER.Space;
      Answer : SMB.Bytes;
      Reply : Reply_Message;
      Realm, Host : SMB.Bytes;
      Key : Crypto.Protocol_Key;
      Random : Random_Bytes;
      Time : Time_Text)
   is
      Before : constant Natural := Room.Free;
      Before_Methods : Natural;
      Checksum : Crypto.Checksum_96;
   begin
      Put_Body
        (Buffer, Room, SMB.Bytes'(1 .. 0 => 0), Realm, File_Service, Host,
         Nonce_Of (Random));
      Checksum := Crypto.Checksum
        (Key, Request_Checksum_Usage, Buffer (Room.Free .. Before - 1));
      DER.Wrap (Buffer, Room, DER.Context (4), Before);
      Before_Methods := Room.Free;
      Put_AP_Request
        (Buffer, Room, Answer, Reply, Key, Request_Authenticator_Usage,
         Random, Time,
         Checksum_Kind => (if Key.Kind = Crypto.AES_128 then 15 else 16),
         Checksum => Checksum, With_Subkey => False);
      Wrap_Method (Buffer, Room, Request_Method, Before_Methods);
      Put_Request_Head (Buffer, Room, TGS_Request, Before_Methods, Before);
   end Put_Service_Request;

   --  Object identifiers, as whole elements: SPNEGO, and the two of Kerberos,
   --  1.2.840.48018.1.2.2 (Microsoft's) and 1.2.840.113554.1.2.2
   SPNEGO_Identifier : constant SMB.Bytes (0 .. 7) :=
     (16#06#, 16#06#, 16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#02#);
   Microsoft_Kerberos_Identifier : constant SMB.Bytes (0 .. 10) :=
     (16#06#, 16#09#, 16#2A#, 16#86#, 16#48#, 16#82#, 16#F7#, 16#12#,
      16#01#, 16#02#, 16#02#);
   Kerberos_Identifier : constant SMB.Bytes (0 .. 10) :=
     (16#06#, 16#09#, 16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#12#,
      16#01#, 16#02#, 16#02#);

   procedure Put_Logon_Token
     (Buffer : in out SMB.Bytes;
      Room : in out DER.Space;
      Answer : SMB.Bytes;
      Reply : Reply_Message;
      Key : Crypto.Protocol_Key;
      Random : Random_Bytes;
      Time : Time_Text)
   is
      Before : constant Natural := Room.Free;
      Before_List : Natural;
      --  RFC 4121 4.1.1: a length of 16, no channel binding, and the flags
      --  mutual, replay, sequence, confidentiality and integrity
      Checksum : constant SMB.Bytes (0 .. 23) :=
        (0 => 16, 20 => 16#3E#, others => 0);
   begin
      --  RFC 4121 4.1: the mechanism, 01 00 for an AP-REQ, and the message
      Put_AP_Request
        (Buffer, Room, Answer, Reply, Key, Logon_Authenticator_Usage, Random,
         Time, Checksum_Kind => 16#8003#, Checksum => Checksum,
         With_Subkey => True);
      DER.Put (Buffer, Room, (1, 0));
      DER.Put (Buffer, Room, Kerberos_Identifier);
      DER.Wrap (Buffer, Room, DER.Application (0), Before);
      --  RFC 4178 4.2.1: the mechanisms and the token of the first one
      DER.Wrap (Buffer, Room, DER.Octet_String_Tag, Before);
      DER.Wrap (Buffer, Room, DER.Context (2), Before);
      Before_List := Room.Free;
      DER.Put (Buffer, Room, Kerberos_Identifier);
      DER.Put (Buffer, Room, Microsoft_Kerberos_Identifier);
      DER.Wrap (Buffer, Room, DER.Sequence_Tag, Before_List);
      DER.Wrap (Buffer, Room, DER.Context (0), Before_List);
      DER.Wrap (Buffer, Room, DER.Sequence_Tag, Before);
      DER.Wrap (Buffer, Room, DER.Context (0), Before);
      DER.Put (Buffer, Room, SPNEGO_Identifier);
      DER.Wrap (Buffer, Room, DER.Application (0), Before);
   end Put_Logon_Token;
end SMB.Core_Kerberos;
