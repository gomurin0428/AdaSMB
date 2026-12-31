with SMB.Core_Text;
with SMB.SHA1;

package body SMB.Core_KDC is
   pragma SPARK_Mode (On);

   --  Key usages of the answers (RFC 4120 7.5.1, RFC 6806 11)
   Realm_Reply_Usage : constant := 3;
   Service_Reply_Usage : constant := 8;
   Logon_Answer_Usage : constant := 12;
   Confirmation_Usage : constant := 56;

   --  KDC_ERR_WRONG_REALM
   Wrong_Realm : constant := 68;

   function Stage_Of (Item : Exchange) return Stage is (Item.Step);
   function Failure_Of (Item : Exchange) return Failure is (Item.Problem);
   function Is_Waiting (Item : Exchange) return Boolean is (Item.Waiting);
   function Error_Code (Item : Exchange) return Natural is (Item.Code);
   function Error_Status (Item : Exchange) return SMB.DWord is
     (Item.Nt_Status);
   function Session_Key (Item : Exchange) return Crypto.Protocol_Key is
     (Item.Key);

   function Has_Names (Item : Exchange) return Boolean is
     (Item.User_Size > 0 and then Item.Realm_Size > 0
      and then Item.Host_Size > 0);

   function Parts_Inside (Item : Exchange) return Boolean is
     (Kerberos.Inside (Item.Reply, Item.Answer (0 .. Item.Answer_Size - 1))
      and then DER.Inside
        (Item.Shown_Realm, Item.Answer (0 .. Item.Answer_Size - 1)));

   --  What the next request takes from the last answer is there.
   function Is_Sound (Item : Exchange) return Boolean is
     (Parts_Inside (Item)
      and then (if Item.Waiting then Item.Problem = None)
      and then
        (case Item.Step is
            when Not_Started | Finished => not Item.Waiting,
            when First_Request .. Logon =>
              (if Item.Problem /= Unusable_Name then Has_Names (Item)))
      and then
        (if Item.Step in Service_Request .. Logon
           and then Item.Problem = None
         then Kerberos.Has_Ticket (Item.Reply)));

   function Named_Realm (Item : Exchange) return String is
      First : constant Natural := Item.Shown_Realm.First;
      Size : constant Natural :=
        Natural'Min (Item.Shown_Realm.Length, Realm_Length'Last);
   begin
      return Result : String (1 .. Size) := (others => '?') do
         for I in Result'Range loop
            if Item.Answer (First + (I - 1)) in 16#21# .. 16#7E# then
               Result (I) := Character'Val (Item.Answer (First + (I - 1)));
            end if;
         end loop;
      end return;
   end Named_Realm;

   procedure Erase (Item : out Exchange) is
   begin
      Item.Step := Not_Started;
      Item.Problem := None;
      Item.Waiting := False;
      Item.Code := 0;
      Item.Nt_Status := 0;
      Item.User := (others => 0);
      Item.User_Size := 0;
      Item.Password := (others => 0);
      Item.Password_Size := 0;
      Item.Realm := (others => 0);
      Item.Realm_Size := 0;
      Item.Host := (others => 0);
      Item.Host_Size := 0;
      Item.Key := No_Key;
      Item.Difference := 0;
      Item.Request := (others => 0);
      Item.Request_Size := 0;
      Item.Nonce := 0;
      Item.Time := (others => 0);
      Item.Microsecond := 0;
      Item.Subkey := No_Key;
      Item.Answer := (others => 0);
      Item.Answer_Size := 0;
      Item.Reply := (others => <>);
      Item.Shown_Realm := DER.Missing;
      pragma Inspection_Point (Item);  --  or -O2 may drop the wipe
   end Erase;

   --  Sets a key to zero that nobody needs any more. (Present => False)
   --  would leave its bytes as they are.
   procedure Erase (Key : in out Kerberos.Optional_Key)
     with Pre => not Key'Constrained, Post => Key.Present
   is
   begin
      Key := (Present => True, Key => No_Key);
      pragma Inspection_Point (Key);  --  or -O2 may drop the wipe
   end Erase;

   --  Copies Text to Value if it fits and is UTF-8 without a NUL, otherwise
   --  Size is 0. Scratch takes its UTF-16, which nobody needs.
   procedure Take_Text
     (Text : String;
      Value : in out SMB.Bytes;
      Size : out Natural;
      Scratch : in out SMB.Bytes)
     with Pre => Value'First = 0
         and then Value'Length <= Maximum_Password
         and then Scratch'Length = DER.Maximum_Message,
       Post => Size <= Value'Length
   is
      UTF16_Size : Natural;
      Status : SMB.Core_Status;
   begin
      Size := 0;
      if Text'Length > Value'Length then
         return;
      end if;
      SMB.Core_Text.UTF8_To_UTF16 (Text, Scratch, UTF16_Size, Status);
      if Status = SMB.Ok then
         for I in 1 .. Text'Length loop
            Value (I - 1) := Character'Pos (Text (Text'First + (I - 1)));
         end loop;
         Size := Text'Length;
      end if;
   end Take_Text;

   procedure Start
     (Item : out Exchange; User, Password, Realm, Host : String)
   is
   begin
      Erase (Item);
      Item.Step := First_Request;
      Take_Text (User, Item.User, Item.User_Size, Item.Answer);
      Take_Text (Realm, Item.Realm, Item.Realm_Size, Item.Answer);
      Take_Text (Host, Item.Host, Item.Host_Size, Item.Answer);
      Take_Text (Password, Item.Password, Item.Password_Size, Item.Answer);
      Item.Answer := (others => 0);
      --  Only the password may be empty.
      if Item.User_Size = 0 or else Item.Realm_Size = 0
        or else Item.Host_Size = 0
        or else Item.Password_Size /= Password'Length
      then
         Item.Problem := Unusable_Name;
      end if;
   end Start;

   procedure Put_Request
     (Item : in out Exchange;
      Random : SMB.Core_Kerberos.Random_Bytes;
      Clock : SMB.QWord;
      Buffer : in out SMB.Bytes;
      First : out Natural)
   is
      Last : constant Integer := Item.Answer_Size - 1;
      Corrected : constant SMB.QWord := Clock + Item.Difference;
      Time : constant Kerberos.Time_Text := Kerberos.To_Text
        (if Corrected < SMB.Core_Clock.Filetime_Limit then Corrected
         else Clock);
      Room : DER.Space := (Free => Buffer'Length, Enough => True);
   begin
      if Item.Step in First_Request .. Timed_Request then
         Kerberos.Put_Realm_Request
           (Buffer, Room, Item.User (0 .. Item.User_Size - 1),
            Item.Realm (0 .. Item.Realm_Size - 1), Random,
            With_Time => Item.Step = Timed_Request,
            Key => Item.Key, Time => Time);
      elsif Item.Step = Service_Request then
         Kerberos.Put_Service_Request
           (Buffer, Room, Item.Answer (0 .. Last), Item.Reply,
            Item.Realm (0 .. Item.Realm_Size - 1),
            Item.Host (0 .. Item.Host_Size - 1), Item.Key, Random, Time);
      else
         Kerberos.Put_Logon_Token
           (Buffer, Room, Item.Answer (0 .. Last), Item.Reply, Item.Key,
            Random, Time);
      end if;
      Item.Nonce := Kerberos.Nonce_Of (Random);
      Item.Time := Time;
      Item.Microsecond := Kerberos.Microseconds_Of (Random);
      Item.Subkey := Kerberos.Subkey_Of (Random, Item.Key.Kind);
      First := Room.Free;
      if Room.Enough then
         Item.Request_Size := Buffer'Length - First;
         Item.Request (0 .. Item.Request_Size - 1) :=
           Buffer (First .. Buffer'Last);
         Item.Waiting := True;
      else
         --  A part may not be encrypted yet.
         Buffer := (others => 0);
         Item.Problem := Too_Long;
      end if;
   end Put_Request;

   function Problem_Of
     (Description : Kerberos.Key_Description) return Failure
   is
     (if not Description.Present then No_AES_Key
      elsif Description.Iterations not in
        Minimum_Iterations .. Maximum_Iterations then Iterations
      elsif Description.Salt.Length > SMB.SHA1.Maximum_Salt then Malformed
      else None)
   with Post => Problem_Of'Result in
     None | No_AES_Key | Iterations | Malformed;

   --  The password's key, by a Description from Item.Answer. If that has no
   --  salt, the names in Item have to be the account's own.
   function Password_Key
     (Item : Exchange; Description : Kerberos.Key_Description)
      return Crypto.Protocol_Key
     with Pre => Problem_Of (Description) = None
         and then DER.Inside
           (Description.Salt, Item.Answer (0 .. Item.Answer_Size - 1))
   is
      Salt : DER.Part renames Description.Salt;
      Default : SMB.Bytes (0 .. Realm_Length'Last + User_Length'Last - 1) :=
        (others => 0);
      Size : constant Natural := Item.Realm_Size + Item.User_Size;
   begin
      if Salt.Present then
         return Crypto.String_To_Key
           (Description.Kind, Item.Password (0 .. Item.Password_Size - 1),
            Item.Answer (Salt.First .. Salt.First + Salt.Length - 1),
            Description.Iterations);
      end if;
      Default (0 .. Item.Realm_Size - 1) :=
        Item.Realm (0 .. Item.Realm_Size - 1);
      Default (Item.Realm_Size .. Size - 1) :=
        Item.User (0 .. Item.User_Size - 1);
      return Crypto.String_To_Key
        (Description.Kind, Item.Password (0 .. Item.Password_Size - 1),
         Default (0 .. Size - 1), Description.Iterations);
   end Password_Key;

   --  Whether Item is Expected, which is not empty, in any letter case
   function Is_Name
     (Data : SMB.Bytes; Item : DER.Part; Expected : SMB.Bytes) return Boolean
   is
     (Kerberos.Same_Name
        (Data (Item.First .. Item.First + Item.Length - 1), Expected))
   with Pre => DER.Is_Message (Data) and then DER.Inside (Item, Data)
       and then Expected'Length in 1 .. DER.Maximum_Message;

   --  Whether Names are Service and Instance and no more
   function Is_Service
     (Data : SMB.Bytes; Names : DER.Part; Service, Instance : SMB.Bytes)
      return Boolean
   is
     (Is_Name (Data, Kerberos.Name (Data, Names, 0), Service)
      and then Is_Name (Data, Kerberos.Name (Data, Names, 1), Instance)
      and then not Kerberos.Name (Data, Names, 2).Present)
   with Pre => DER.Is_Message (Data) and then DER.Inside (Names, Data)
       and then Service'Length in 1 .. DER.Maximum_Message
       and then Instance'Length in 1 .. DER.Maximum_Message;

   --  Decrypts Secret and looks for what both replies must have, the
   --  request's nonce and a session key.
   procedure Open_Reply
     (Answer : in out SMB.Bytes;
      Secret : Kerberos.Encrypted_Data;
      Key : Crypto.Protocol_Key;
      Usage : Crypto.Key_Usage;
      Nonce : Natural;
      Details : out Kerberos.Reply_Details;
      Problem : out Failure)
     with Pre => DER.Is_Message (Answer)
         and then DER.Inside (Secret.Cipher, Answer),
       Post => DER.Inside (Details.Realm, Answer)
         and then DER.Inside (Details.Names, Answer)
         and then DER.Inside (Details.Confirmation, Answer)
         and then Problem /= Unusable_Name
         and then (if Problem = None then Details.Key.Present)
   is
      Plain : DER.Part;
   begin
      Kerberos.Decrypt (Answer, Secret, Key, Usage, Plain);
      Details := Kerberos.Read_Details (Answer, Plain);
      Problem :=
        (if not Plain.Present then Not_Decrypted
         elsif Details.Nonce /= Nonce then Mismatched
         elsif not Details.Key.Present then Malformed
         else None);
   end Open_Reply;

   --  An answer has arrived, and nothing is wrong with it so far.
   function Is_Open (Item : Exchange) return Boolean is
     (Parts_Inside (Item) and then Has_Names (Item)
      and then not Item.Waiting and then Item.Problem = None);

   --  Whether the client of an AS-REP is the user who was asked for
   function Is_For_User (Item : Exchange) return Boolean is
     (Is_Name
        (Item.Answer (0 .. Item.Answer_Size - 1),
         Kerberos.Client_Realm
           (Item.Answer (0 .. Item.Answer_Size - 1), Item.Reply),
         Item.Realm (0 .. Item.Realm_Size - 1))
      and then Is_Name
        (Item.Answer (0 .. Item.Answer_Size - 1),
         Kerberos.Name
           (Item.Answer (0 .. Item.Answer_Size - 1),
            Kerberos.Client_Names
              (Item.Answer (0 .. Item.Answer_Size - 1), Item.Reply), 0),
         Item.User (0 .. Item.User_Size - 1))
      and then not Kerberos.Name
        (Item.Answer (0 .. Item.Answer_Size - 1),
         Kerberos.Client_Names
           (Item.Answer (0 .. Item.Answer_Size - 1), Item.Reply), 1).Present)
   with Pre => Parts_Inside (Item) and then Has_Names (Item);

   --  What is wrong with the names in an AS-REP that Item.Key has opened. The
   --  user's is not encrypted, but whoever forges it only makes the logon
   --  fail: the KDC compares it with the one in the ticket.
   function Name_Problem
     (Item : Exchange; Details : Kerberos.Reply_Details) return Failure
     with Pre => Parts_Inside (Item) and then Has_Names (Item)
         and then DER.Inside
           (Details.Realm, Item.Answer (0 .. Item.Answer_Size - 1))
         and then DER.Inside
           (Details.Names, Item.Answer (0 .. Item.Answer_Size - 1))
         and then DER.Inside
           (Details.Confirmation, Item.Answer (0 .. Item.Answer_Size - 1)),
       Post => Name_Problem'Result in
           None | Mismatched | Other_Realm | Other_User
         and then
           (if Name_Problem'Result = None then
              Details.Realm.Length in 1 .. Realm_Length'Last)
   is
      Last : constant Integer := Item.Answer_Size - 1;
      Realm : DER.Part renames Details.Realm;
      Confirmation : DER.Part renames Details.Confirmation;
   begin
      if Realm.Length not in 1 .. Realm_Length'Last
        or else not Is_Service
          (Item.Answer (0 .. Last), Details.Names, Kerberos.Realm_Service,
           Item.Answer (Realm.First .. Realm.First + Realm.Length - 1))
      then
         return Mismatched;
      elsif Details.Confirms or else Confirmation.Present then
         --  This KDC proves which request it has received.
         return
           (if Item.Answer (Confirmation.First ..
                              Confirmation.First + Confirmation.Length - 1)
              = Crypto.Checksum
                  (Item.Key, Confirmation_Usage,
                   Item.Request (0 .. Item.Request_Size - 1))
            then None else Mismatched);
      elsif not Is_Name
        (Item.Answer (0 .. Last), Realm,
         Item.Realm (0 .. Item.Realm_Size - 1))
      then
         return Other_Realm;
      elsif not Is_For_User (Item) then
         return Other_User;
      else
         return None;
      end if;
   end Name_Problem;

   --  AS-REP
   procedure Take_Realm_Reply (Item : in out Exchange; Clock : SMB.QWord)
     with Pre => Is_Open (Item)
         and then Kerberos.Has_Ticket (Item.Reply)
         and then Item.Step in First_Request .. Timed_Request,
       Post => Is_Sound (Item) and then not Item.Waiting
         and then Item.Problem /= Unusable_Name
         and then Item.Step =
           (if Item.Problem = None then Service_Request else Item.Step'Old)
   is
      Last : constant Integer := Item.Answer_Size - 1;
      Description : Kerberos.Key_Description :=
        Kerberos.Read_Key_Description
          (Item.Answer (0 .. Last), Item.Reply.Methods);
      Details : Kerberos.Reply_Details;
   begin
      if not Description.Present and then Item.Step = First_Request then
         --  Nothing has described the key: everything is the default.
         Description :=
           (Present => True,
            Kind => Item.Reply.Secret.Kind,
            Salt => DER.Missing,
            Iterations => Kerberos.Default_Iterations);
      end if;
      if Description.Present then
         Item.Problem := Problem_Of (Description);
         if Item.Problem /= None then
            return;
         end if;
         Item.Key := Password_Key (Item, Description);
      end if;

      Open_Reply
        (Item.Answer (0 .. Last), Item.Reply.Secret, Item.Key,
         Realm_Reply_Usage, Item.Nonce, Details, Item.Problem);
      if Item.Problem = None then
         Item.Problem := Name_Problem (Item, Details);
      end if;
      if Item.Problem = Other_Realm then
         Item.Shown_Realm := Details.Realm;
      elsif Item.Problem /= None then
         null;
      elsif Details.Authentication_Time = 0 then
         Item.Problem := Malformed;
      else
         Item.Key := Details.Key.Key;
         Item.Difference := Details.Authentication_Time - Clock;
         Item.Realm_Size := Details.Realm.Length;
         Item.Realm (0 .. Item.Realm_Size - 1) :=
           Item.Answer (Details.Realm.First ..
                          Details.Realm.First + Item.Realm_Size - 1);
         Item.Password := (others => 0);
         Item.Password_Size := 0;
         Item.Step := Service_Request;
      end if;
      Erase (Details.Key);
   end Take_Realm_Reply;

   --  TGS-REP
   procedure Take_Service_Reply (Item : in out Exchange)
     with Pre => Is_Open (Item)
         and then Kerberos.Has_Ticket (Item.Reply)
         and then Item.Step = Service_Request,
       Post => Is_Sound (Item) and then not Item.Waiting
         and then Item.Problem /= Unusable_Name
         and then Item.Step =
           (if Item.Problem = None then Logon else Service_Request)
   is
      Last : constant Integer := Item.Answer_Size - 1;
      Details : Kerberos.Reply_Details;
   begin
      Open_Reply
        (Item.Answer (0 .. Last), Item.Reply.Secret, Item.Key,
         Service_Reply_Usage, Item.Nonce, Details, Item.Problem);
      if Item.Problem /= None then
         null;
      elsif Is_Name
        (Item.Answer (0 .. Last),
         Kerberos.Name (Item.Answer (0 .. Last), Details.Names, 0),
         Kerberos.Realm_Service)
      then
         --  A ticket for another realm, whose KDC would know the server
         Item.Problem := Other_Realm;
         Item.Shown_Realm :=
           Kerberos.Name (Item.Answer (0 .. Last), Details.Names, 1);
      elsif not Is_Service
        (Item.Answer (0 .. Last), Details.Names, Kerberos.File_Service,
         Item.Host (0 .. Item.Host_Size - 1))
        or else not Is_Name
          (Item.Answer (0 .. Last), Details.Realm,
           Item.Realm (0 .. Item.Realm_Size - 1))
      then
         Item.Problem := Mismatched;
      else
         Item.Key := Details.Key.Key;
         Item.Step := Logon;
      end if;
      Erase (Details.Key);
   end Take_Service_Reply;

   procedure Take_KDC_Answer (Item : in out Exchange; Clock : SMB.QWord)
     with Pre => Is_Open (Item)
         and then Item.Step in First_Request .. Service_Request,
       Post => Is_Sound (Item) and then not Item.Waiting
         and then Item.Problem /= Unusable_Name
         and then
           (if Item.Problem = None then
              Item.Step > Item.Step'Old and then Item.Step /= Finished
            else Item.Step = Item.Step'Old)
   is
      Last : constant Integer := Item.Answer_Size - 1;
      Error : constant Kerberos.Error_Message := Kerberos.Read_Error
        (Item.Answer (0 .. Last), DER.Whole (Item.Answer (0 .. Last)));
      Description : Kerberos.Key_Description;
   begin
      if Error.Code = Kerberos.Preauthentication_Required
        and then Item.Step = First_Request
      then
         Description := Kerberos.Read_Key_Description
           (Item.Answer (0 .. Last), Error.Methods);
         Item.Problem :=
           (if Error.Server_Time = 0 then Malformed
            else Problem_Of (Description));
         if Item.Problem = None then
            Item.Key := Password_Key (Item, Description);
            Item.Difference := Error.Server_Time - Clock;
            Item.Step := Timed_Request;
         end if;
         return;
      elsif Error.Code >= 0 then
         Item.Problem := Refused;
         Item.Code := Error.Code;
         Item.Nt_Status := Error.Nt_Status;
         if Error.Code = Wrong_Realm then
            Item.Shown_Realm := Error.Client_Realm;
         end if;
         return;
      end if;

      Item.Reply := Kerberos.Read_Reply
        (Item.Answer (0 .. Last),
         (if Item.Step = Service_Request then Kerberos.Service_Reply
          else Kerberos.Realm_Reply));
      if not Kerberos.Has_Ticket (Item.Reply) then
         Item.Problem := Malformed;
      elsif not Item.Reply.Secret.Cipher.Present then
         --  Windows encrypts an AS-REP without preauthentication with RC4,
         --  whatever the request says, unless the account is marked for AES.
         Item.Problem :=
           (if Item.Step = Service_Request then Malformed else No_AES_Key);
      elsif Item.Step = Service_Request then
         Take_Service_Reply (Item);
      else
         Take_Realm_Reply (Item, Clock);
      end if;
   end Take_KDC_Answer;

   --  The server's token
   procedure Take_Logon_Answer (Item : in out Exchange)
     with Pre => Is_Open (Item) and then Item.Step = Logon,
       Post => Is_Sound (Item) and then not Item.Waiting
         and then Item.Problem /= Unusable_Name
         and then Item.Step =
           (if Item.Problem = None then Finished else Logon)
   is
      Last : constant Integer := Item.Answer_Size - 1;
      Answer : constant Kerberos.Logon_Answer :=
        Kerberos.Read_Logon_Answer (Item.Answer (0 .. Last));
      Plain : DER.Part;
      Details : Kerberos.Logon_Details;
   begin
      if Answer.Error_Code >= 0 then
         Item.Problem := Refused;
         Item.Code := Answer.Error_Code;
         return;
      elsif Answer.State /= Kerberos.Accept_Completed then
         Item.Problem :=
           (case Answer.State is
               when Kerberos.Reject => Refused,
               when Kerberos.Accept_Incomplete | Kerberos.Request_MIC =>
                 Another_Round,
               when others => Malformed);
         return;
      elsif not Answer.Secret.Cipher.Present then
         Item.Problem := Malformed;
         return;
      end if;
      Kerberos.Decrypt
        (Item.Answer (0 .. Last), Answer.Secret, Item.Key, Logon_Answer_Usage,
         Plain);
      Details := Kerberos.Read_Logon_Details (Item.Answer (0 .. Last), Plain);
      if not Plain.Present then
         Item.Problem := Not_Decrypted;
      elsif Details.Microsecond /= Item.Microsecond
        or else Item.Answer
          (Details.Time.First ..
             Details.Time.First + Details.Time.Length - 1) /= Item.Time
      then
         Item.Problem := Mismatched;
      elsif Details.Subkey.Present then
         Item.Key := Details.Subkey.Key;
         Item.Step := Finished;
      elsif Details.Has_Subkey then
         Item.Problem := Malformed;
      else
         Item.Key := Item.Subkey;
         Item.Step := Finished;
      end if;
      Erase (Details.Subkey);
   end Take_Logon_Answer;

   procedure Take_Answer
     (Item : in out Exchange; Answer : SMB.Bytes; Clock : SMB.QWord)
   is
   begin
      Item.Waiting := False;
      Item.Reply := (others => <>);
      Item.Shown_Realm := DER.Missing;
      Item.Answer := (others => 0);
      Item.Answer_Size := 0;
      if Answer'Length > Message_Length'Last then
         Item.Problem := Malformed;
         return;
      end if;
      Item.Answer (0 .. Answer'Length - 1) := Answer;
      Item.Answer_Size := Answer'Length;
      if Item.Step = Logon then
         Take_Logon_Answer (Item);
      else
         Take_KDC_Answer (Item, Clock);
      end if;
   end Take_Answer;
end SMB.Core_KDC;
