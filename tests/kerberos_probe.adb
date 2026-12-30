with Ada.Text_IO;
with Ada.Unchecked_Deallocation;
with SMB.Core_Clock;
with SMB.Core_DER;
with SMB.Core_Kerberos;
with SMB.Kerberos_Crypto;
with Test_Bytes;

--  Checks the Kerberos messages against the records that
--  kerberos_message_conformance.py makes. A field is hex or a number; "-"
--  stands for a part that is missing, "." for one that is empty.
procedure Kerberos_Probe is
   use type SMB.Byte;
   use type SMB.Bytes;
   use type SMB.QWord;
   use type SMB.Kerberos_Crypto.Encryption_Type;

   package DER renames SMB.Core_DER;
   package Crypto renames SMB.Kerberos_Crypto;
   package Kerberos renames SMB.Core_Kerberos;

   type String_Access is access String;
   type Bytes_Access is access SMB.Bytes;
   procedure Free is new Ada.Unchecked_Deallocation (String, String_Access);
   procedure Free is new Ada.Unchecked_Deallocation (SMB.Bytes, Bytes_Access);

   Line : String_Access;
   Next_Field : Positive;

   --  The next field of the line
   function Field return String is
      First : constant Positive := Next_Field;
   begin
      if First > Line'Last then
         raise Program_Error with "missing fixture field";
      end if;
      while Next_Field <= Line'Last and then Line (Next_Field) /= ' ' loop
         Next_Field := Next_Field + 1;
      end loop;
      Next_Field := Next_Field + 1;
      return Line (First .. Next_Field - 2);
   end Field;

   function Hex (Value : String) return SMB.Bytes is
      function Digit (C : Character) return Natural is
        (case C is
            when '0' .. '9' => Character'Pos (C) - Character'Pos ('0'),
            when 'a' .. 'f' => Character'Pos (C) - Character'Pos ('a') + 10,
            when others => raise Program_Error with "invalid fixture hex");
   begin
      if Value = "-" or else Value = "." then
         return SMB.Bytes'(0 .. -1 => 0);
      elsif Value'Length mod 2 /= 0 then
         raise Program_Error with "invalid fixture length";
      end if;
      return Result : SMB.Bytes (0 .. Value'Length / 2 - 1) do
         for I in Result'Range loop
            Result (I) := SMB.Byte
              (16 * Digit (Value (Value'First + 2 * I))
               + Digit (Value (Value'First + 2 * I + 1)));
         end loop;
      end return;
   end Hex;

   procedure Check (Condition : Boolean; Name : String) is
   begin
      if not Condition then
         raise Program_Error with Name & " mismatch";
      end if;
   end Check;

   --  Item against the next field
   procedure Check_Part (Data : SMB.Bytes; Item : DER.Part; Name : String) is
      Expected : constant String := Field;
   begin
      Check
        (Item.Present = (Expected /= "-")
         and then Test_Bytes.Content (Data, Item) = Hex (Expected), Name);
   end Check_Part;

   procedure Check_Number (Value : Integer; Name : String) is
   begin
      Check (Value = Integer'Value (Field), Name);
   end Check_Number;

   procedure Check_Time (Value : SMB.QWord; Name : String) is
   begin
      Check (Value = SMB.QWord'Value (Field), Name);
   end Check_Time;

   function To_Kind (Number : String) return Crypto.Encryption_Type is
     (if Number = "17" then Crypto.AES_128
      elsif Number = "18" then Crypto.AES_256
      else raise Program_Error with "invalid fixture encryption type");

   function To_Key (Value : SMB.Bytes) return Crypto.Protocol_Key is
      Result : Crypto.Protocol_Key :=
        (Kind => (if Value'Length = 16 then Crypto.AES_128
                  else Crypto.AES_256),
         Value => (others => 0));
   begin
      Result.Value (0 .. Value'Length - 1) := Value;
      return Result;
   end To_Key;

   procedure Check_Key (Key : Kerberos.Optional_Key; Name : String) is
      Expected : constant String := Field;
   begin
      Check
        (Key.Present = (Expected /= "-")
         and then
           (if Key.Present then
              Key.Key.Value (0 .. Crypto.Key_Length (Key.Key.Kind) - 1) =
                Hex (Expected)), Name);
   end Check_Key;

   procedure Check_Secret (Data : SMB.Bytes; Secret : Kerberos.Encrypted_Data)
   is
      Kind : constant String := Field;
   begin
      Check (Secret.Cipher.Present = (Kind /= "-"), "presence of a cipher");
      if Secret.Cipher.Present then
         Check (Secret.Kind = To_Kind (Kind), "encryption type");
      end if;
      Check_Part (Data, Secret.Cipher, "cipher");
   end Check_Secret;

   --  Checks a written message: in a buffer of its size, in a larger one,
   --  whose first bytes stay as they are, and in one that is a byte short.
   generic
      with procedure Write
        (Buffer : in out SMB.Bytes; Room : in out DER.Space);
   procedure Check_Written (Expected : SMB.Bytes; Name : String);

   procedure Check_Written (Expected : SMB.Bytes; Name : String) is
   begin
      for Extra in -1 .. 9 loop
         if Extra in -1 | 0 | 9 then
            declare
               Buffer : Bytes_Access := new SMB.Bytes'
                 (0 .. Expected'Length + Extra - 1 => 16#5A#);
               Room : DER.Space :=
                 (Free => Buffer'Length, Enough => True);
            begin
               Write (Buffer.all, Room);
               if Extra = -1 then
                  Check (not Room.Enough, Name & " room");
               else
                  Check
                    (Room.Enough
                     and then Room.Free = Extra
                     and then (for all I in 0 .. Extra - 1 =>
                                 Buffer (I) = 16#5A#)
                     and then Buffer (Extra .. Buffer'Last) = Expected, Name);
               end if;
               Free (Buffer);
            end;
         end if;
      end loop;
   end Check_Written;

   --  T filetime text
   procedure Check_Time_Text is
      Time : constant SMB.QWord := SMB.QWord'Value (Field);
      Text : constant SMB.Bytes := Hex (Field);
   begin
      Check (Kerberos.To_Text (Time) = Text, "time text");
      Check
        (Kerberos.To_Time (Text, DER.Whole (Text)) =
           Time - Time mod SMB.Core_Clock.Ticks_Per_Second, "time");
   end Check_Time_Text;

   --  E message code time realm (- | kind salt iterations)
   procedure Check_Error is
      Data : constant SMB.Bytes := Hex (Field);
      Message : constant Kerberos.Error_Message :=
        Kerberos.Read_Error (Data, DER.Whole (Data));
   begin
      Check_Number (Message.Code, "error code");
      Check_Time (Message.Server_Time, "server time");
      Check_Part (Data, Message.Client_Realm, "client realm");
      declare
         Description : constant Kerberos.Key_Description :=
           Kerberos.Read_Key_Description (Data, Message.Methods);
         Kind : constant String := Field;
      begin
         Check (Description.Present = (Kind /= "-"), "key description");
         if Description.Present then
            Check (Description.Kind = To_Kind (Kind), "key type");
            Check_Part (Data, Description.Salt, "salt");
            Check_Number (Description.Iterations, "iterations");
         end if;
      end;
   end Check_Error;

   --  RR or RS message methods realm name ticket kind cipher
   procedure Check_Reply (Kind : Kerberos.Reply_Kind) is
      Data : constant SMB.Bytes := Hex (Field);
      Reply : constant Kerberos.Reply_Message :=
        Kerberos.Read_Reply (Data, Kind);
   begin
      Check_Part (Data, Reply.Methods, "methods");
      Check_Part (Data, Reply.Client_Realm, "client realm");
      Check_Part (Data, Reply.Client_Name, "client name");
      Check_Part (Data, Reply.Ticket, "ticket");
      Check_Secret (Data, Reply.Secret);
   end Check_Reply;

   --  RD plain-text key nonce time realm name*
   procedure Check_Details is
      Data : constant SMB.Bytes := Hex (Field);
      Details : constant Kerberos.Reply_Details :=
        Kerberos.Read_Details (Data, DER.Whole (Data));
      Count : Natural := 0;
   begin
      Check_Key (Details.Key, "session key");
      Check_Number (Details.Nonce, "nonce");
      Check_Time (Details.Authentication_Time, "authentication time");
      Check_Part (Data, Details.Realm, "realm");
      while Next_Field <= Line'Last loop
         Check_Part
           (Data, Kerberos.Name (Data, Details.Names, Count), "service name");
         Count := Count + 1;
      end loop;
      Check
        (not Kerberos.Name (Data, Details.Names, Count).Present,
         "number of names");
   end Check_Details;

   --  LA token state code kind cipher
   procedure Check_Logon_Answer is
      Data : constant SMB.Bytes := Hex (Field);
      Answer : constant Kerberos.Logon_Answer :=
        Kerberos.Read_Logon_Answer (Data);
   begin
      Check_Number (Answer.State, "state");
      Check_Number (Answer.Error_Code, "error code");
      Check_Secret (Data, Answer.Secret);
   end Check_Logon_Answer;

   --  LD plain-text time microseconds has-subkey subkey
   procedure Check_Logon_Details is
      Data : constant SMB.Bytes := Hex (Field);
      Details : constant Kerberos.Logon_Details :=
        Kerberos.Read_Logon_Details (Data, DER.Whole (Data));
   begin
      Check_Part (Data, Details.Time, "time");
      Check_Number (Details.Microsecond, "microseconds");
      Check (Details.Has_Subkey = Boolean'Value (Field), "presence of subkey");
      Check_Key (Details.Subkey, "subkey");
   end Check_Logon_Details;

   --  WR user realm (key | -) random time message
   procedure Check_Realm_Request is
      User : constant SMB.Bytes := Hex (Field);
      Realm : constant SMB.Bytes := Hex (Field);
      Key : constant SMB.Bytes := Hex (Field);
      Random : constant SMB.Bytes := Hex (Field);
      Time : constant SMB.QWord := SMB.QWord'Value (Field);

      procedure Write (Buffer : in out SMB.Bytes; Room : in out DER.Space) is
      begin
         Kerberos.Put_Realm_Request
           (Buffer, Room, User, Realm, Random,
            With_Time => Key'Length > 0,
            Key => (if Key'Length > 0 then To_Key (Key)
                    else (Crypto.AES_256, (others => 0))),
            Time => Kerberos.To_Text (Time));
      end Write;
      procedure Check is new Check_Written (Write);
   begin
      Check (Hex (Field), "realm request");
   end Check_Realm_Request;

   --  WS answer realm host key random time message
   procedure Check_Service_Request is
      Answer : constant SMB.Bytes := Hex (Field);
      Realm : constant SMB.Bytes := Hex (Field);
      Host : constant SMB.Bytes := Hex (Field);
      Key : constant SMB.Bytes := Hex (Field);
      Random : constant SMB.Bytes := Hex (Field);
      Time : constant SMB.QWord := SMB.QWord'Value (Field);
      Reply : constant Kerberos.Reply_Message :=
        Kerberos.Read_Reply (Answer, Kerberos.Realm_Reply);

      procedure Write (Buffer : in out SMB.Bytes; Room : in out DER.Space) is
      begin
         Kerberos.Put_Service_Request
           (Buffer, Room, Answer, Reply, Realm, Host, To_Key (Key), Random,
            Kerberos.To_Text (Time));
      end Write;
      procedure Check is new Check_Written (Write);
   begin
      Check (Kerberos.Has_Ticket (Reply), "realm's ticket");
      Check (Hex (Field), "service request");
   end Check_Service_Request;

   --  WL answer key random time message
   procedure Check_Logon_Token is
      Answer : constant SMB.Bytes := Hex (Field);
      Key : constant SMB.Bytes := Hex (Field);
      Random : constant SMB.Bytes := Hex (Field);
      Time : constant SMB.QWord := SMB.QWord'Value (Field);
      Reply : constant Kerberos.Reply_Message :=
        Kerberos.Read_Reply (Answer, Kerberos.Service_Reply);

      procedure Write (Buffer : in out SMB.Bytes; Room : in out DER.Space) is
      begin
         Kerberos.Put_Logon_Token
           (Buffer, Room, Answer, Reply, To_Key (Key), Random,
            Kerberos.To_Text (Time));
      end Write;
      procedure Check is new Check_Written (Write);
   begin
      Check (Kerberos.Has_Ticket (Reply), "server's ticket");
      Check (Hex (Field), "logon token");
   end Check_Logon_Token;

   Count : Natural := 0;
begin
   while not Ada.Text_IO.End_Of_File loop
      Line := new String'(Ada.Text_IO.Get_Line);
      Next_Field := 1;
      declare
         Kind : constant String := Field;
      begin
         if Kind = "T" then
            Check_Time_Text;
         elsif Kind = "E" then
            Check_Error;
         elsif Kind = "RR" then
            Check_Reply (Kerberos.Realm_Reply);
         elsif Kind = "RS" then
            Check_Reply (Kerberos.Service_Reply);
         elsif Kind = "RD" then
            Check_Details;
         elsif Kind = "LA" then
            Check_Logon_Answer;
         elsif Kind = "LD" then
            Check_Logon_Details;
         elsif Kind = "WR" then
            Check_Realm_Request;
         elsif Kind = "WS" then
            Check_Service_Request;
         elsif Kind = "WL" then
            Check_Logon_Token;
         else
            raise Program_Error with "invalid fixture operation";
         end if;
      end;
      Check (Next_Field > Line'Last, "number of fields");
      Free (Line);
      Count := Count + 1;
   end loop;
   Ada.Text_IO.Put_Line ("PASS" & Natural'Image (Count));
end Kerberos_Probe;
