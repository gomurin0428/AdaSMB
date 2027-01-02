with Ada.Environment_Variables;
with Ada.Exceptions;
with Ada.Text_IO;
with Authentication_Test_Support;
with SMB;
with SMB.Client;
with Test_Dialects;
with Test_Logon;

--  Logs on and prints how that ended, for kerberos_integration.py,
--  ntlm_integration.py and the tests against Samba and Windows: "logged on",
--  or the exception and what the connection says about it. It then goes on to
--  SMB_TEST_SHARE, if there is one. If SMB_TEST_PAUSE is set, it waits there
--  for a line of input and lists the share. At the end it connects again, and
--  logs on again if the session has expired.
procedure Kerberos_Client is
   use type SMB.DWord;

   function Env (Name : String; Default : String := "") return String is
     (if Ada.Environment_Variables.Exists (Name)
      then Ada.Environment_Variables.Value (Name) else Default);

   procedure Assert (Condition : Boolean; Message : String) is
   begin
      if not Condition then
         raise Program_Error with Message;
      end if;
   end Assert;

   --  Text with a byte in the place of each % and two hex digits. Windows
   --  gives the environment in the system's code page, which lacks letters.
   function Decoded (Text : String) return String is
     (if Text = "" then ""
      elsif Text (Text'First) /= '%'
      then Text (Text'First) & Decoded (Text (Text'First + 1 .. Text'Last))
      else Character'Val
          (Natural'Value
             ("16#" & Text (Text'First + 1 .. Text'First + 2) & "#"))
        & Decoded (Text (Text'First + 3 .. Text'Last)));

   User : constant String := Decoded (Env ("SMB_TEST_USER"));
   Password : constant String := Decoded (Env ("SMB_TEST_PASSWORD"));
   Share : constant String := Env ("SMB_TEST_SHARE");
   --  Which call of the entropy source fails. Connect makes the first, and
   --  each request of the logon the next.
   Entropy_Call : constant String := Env ("SMB_TEST_ENTROPY_CALL");

   Client : SMB.Client.Connection;

   procedure Connect is
   begin
      SMB.Client.Connect
        (Client, Env ("SMB_TEST_HOST"),
         Positive'Value (Env ("SMB_TEST_PORT")),
         Timeout_Seconds => Duration'Value (Env ("SMB_TEST_TIMEOUT", "10.0")),
         Entropy =>
           (if Entropy_Call = "" then null
            else Authentication_Test_Support.Generate'Access),
         Dialects => Test_Dialects.Policy);
   end Connect;

   procedure Print (Name, Value : String) is
   begin
      Ada.Text_IO.Put_Line (Name & ": " & Value);
   end Print;

   procedure Print (Failure : Ada.Exceptions.Exception_Occurrence) is
   begin
      Print ("exception", Ada.Exceptions.Exception_Name (Failure));
      Print ("message", Ada.Exceptions.Exception_Message (Failure));
      Print
        ("Kerberos error",
         Natural'Image (SMB.Client.Last_Kerberos_Error (Client)));
      Print
        ("unverified status",
         SMB.DWord'Image
           (SMB.Client.Last_Unverified_Authentication_Status (Client)));
      Print ("status", SMB.DWord'Image (SMB.Client.Last_NT_Status (Client)));
      Print
        ("connected", Boolean'Image (SMB.Client.Is_Connected (Client)));
   end Print;

   procedure Log_On (Label : String) is
   begin
      Test_Logon.Log_On (Client, User, Password);
      Print
        (Label,
         (if SMB.Client.Is_Encrypted (Client) then "encrypted" else "signed"));
   end Log_On;

   --  Names that cannot be right are refused before anything is sent.
   procedure Check_Refused_Names is
      procedure Refuse (User, Realm, Service_Host : String) is
      begin
         SMB.Client.Authenticate_Kerberos
           (Client, User, Password, Realm, KDC => "kdc.invalid",
            Service_Host => Service_Host);
         raise Program_Error with "an unusable name was accepted";
      exception
         when E : SMB.Authentication_Error =>
            Assert
              (Ada.Exceptions.Exception_Message (E) =
                 "the user, password, realm or service host is empty, too "
                 & "long or not UTF-8"
               and then SMB.Client.Is_Connected (Client)
               and then SMB.Client.Last_Kerberos_Error (Client) = 0,
               "an unusable name ended the connection");
      end Refuse;
      procedure Refuse_With_NTLM (Service_Host : String) is
      begin
         SMB.Client.Authenticate
           (Client, User, Password, Service_Host => Service_Host);
         raise Program_Error with "an unusable name was accepted";
      exception
         when SMB.Authentication_Error =>
            Assert
              (SMB.Client.Is_Connected (Client),
               "an unusable name ended the connection");
      end Refuse_With_NTLM;
      Not_UTF8 : constant String := (1 => Character'Val (16#FF#));
   begin
      Refuse ("", "REALM", "server");
      Refuse (Not_UTF8, "REALM", "server");
      Refuse ("user", "", "server");
      Refuse ("user", Not_UTF8, "server");
      Refuse ("user", "REALM", Not_UTF8);
      Refuse_With_NTLM (Not_UTF8);
   end Check_Refused_Names;

   --  A logon is refused where none is due, and that changes nothing.
   procedure Check_Misplaced_Logon is
      Was_Connected : constant Boolean := SMB.Client.Is_Connected (Client);
   begin
      Test_Logon.Log_On (Client, User, Password);
      raise Program_Error with "a logon was accepted where none is due";
   exception
      when SMB.Invalid_State =>
         Assert
           (SMB.Client.Is_Connected (Client) = Was_Connected,
            "a misplaced logon ended the connection");
   end Check_Misplaced_Logon;

   procedure List_Share is
      Entries : constant SMB.Client.Directory_Entry_Array :=
        SMB.Client.List_Directory (Client, "");
   begin
      Print ("entries", Natural'Image (Entries'Length));
   end List_Share;

   --  A failed logon has ended the connection. Other calls are refused then,
   --  and what the connection says about the failure stays.
   procedure Check_Failure_Is_Kept is
      type Call is
        (Logon_Call, Share_Call, Open_Call, List_Call, Make_Call,
         Remove_File_Call, Remove_Directory_Call, Rename_Call, Read_Call,
         Read_Function_Call, Write_Call, Query_Call, Size_Call, Close_Call);
      Kerberos_Error : constant Natural :=
        SMB.Client.Last_Kerberos_Error (Client);
      Status : constant SMB.DWord :=
        SMB.Client.Last_Unverified_Authentication_Status (Client);
      File : SMB.Client.Handle;
      Data : SMB.Bytes (0 .. 9) := (others => 0);
      Count : Natural;

      procedure Check (Name : String) is
      begin
         Assert
           (SMB.Client.Last_Kerberos_Error (Client) = Kerberos_Error
            and then SMB.Client.Last_Unverified_Authentication_Status
                       (Client) = Status,
            Name & " forgot why the logon failed");
      end Check;
   begin
      for Item in Call loop
         begin
            case Item is
               when Logon_Call =>
                  Test_Logon.Log_On (Client, User, Password);
               when Share_Call =>
                  SMB.Client.Connect_Share (Client, "share");
               when Open_Call =>
                  declare
                     Opened : SMB.Client.Handle :=
                       SMB.Client.Open_File (Client, "file");
                  begin
                     SMB.Client.Close (Client, Opened);
                  end;
               when List_Call =>
                  List_Share;
               when Make_Call =>
                  SMB.Client.Make_Directory (Client, "directory");
               when Remove_File_Call =>
                  SMB.Client.Remove_File (Client, "file");
               when Remove_Directory_Call =>
                  SMB.Client.Remove_Directory (Client, "directory");
               when Rename_Call =>
                  SMB.Client.Rename (Client, "file", "other");
               when Read_Call =>
                  SMB.Client.Read (Client, File, 0, Data, Count);
               when Read_Function_Call =>
                  Print
                    ("read",
                     Natural'Image
                       (SMB.Client.Read (Client, File, 0, 10)'Length));
               when Write_Call =>
                  SMB.Client.Write (Client, File, 0, Data);
               when Query_Call =>
                  Print
                    ("size",
                     SMB.QWord'Image
                       (SMB.Client.Query_Information (Client, File).Size));
               when Size_Call =>
                  SMB.Client.Set_Size (Client, File, 0);
               when Close_Call =>
                  SMB.Client.Close (Client, File);
            end case;
            raise Program_Error with
              Call'Image (Item) & " was accepted without a connection";
         exception
            when SMB.Invalid_State =>
               null;
         end;
         Check (Call'Image (Item));
      end loop;
      --  This one does nothing without a connection.
      SMB.Client.Disconnect_Share (Client);
      Check ("DISCONNECT_SHARE");
   end Check_Failure_Is_Kept;

   --  Disconnect must forget a failure, and so must Connect without it.
   procedure Connect_Again is
      procedure Check_No_Failure is
      begin
         Assert
           (SMB.Client.Last_Kerberos_Error (Client) = 0
            and then SMB.Client.Last_Unverified_Authentication_Status
                       (Client) = 0,
            "the connection kept the last failure");
      end Check_No_Failure;
   begin
      if SMB.Client.Is_Connected (Client)
        or else SMB.Client.Last_Kerberos_Error (Client) mod 2 = 0
      then
         begin
            SMB.Client.Disconnect (Client);
         exception
            when SMB.NT_Status_Error =>
               Print
                 ("disconnect",
                  SMB.DWord'Image (SMB.Client.Last_NT_Status (Client)));
         end;
         Check_No_Failure;
      end if;
      Connect;
      Check_No_Failure;
   end Connect_Again;
begin
   if Entropy_Call /= "" then
      Authentication_Test_Support.Configure
        (Positive'Value (Entropy_Call),
         Authentication_Test_Support.Unexpected_Failure);
   end if;
   Check_Misplaced_Logon;
   Connect;
   Check_Refused_Names;
   begin
      Log_On ("logged on");
      Check_Misplaced_Logon;
      if Share /= "" then
         SMB.Client.Connect_Share (Client, Share);
         Print ("share", Share);
      end if;
      if Env ("SMB_TEST_PAUSE") /= "" then
         Ada.Text_IO.Flush;
         Ada.Text_IO.Skip_Line;
         List_Share;
      end if;
   exception
      when E : SMB.Authentication_Error | SMB.Protocol_Error
         | SMB.Transport_Error | SMB.NT_Status_Error | SMB.Invalid_State =>
         Print (E);
         if not SMB.Client.Is_Connected (Client) then
            Check_Failure_Is_Kept;
         end if;
   end;
   declare
      Expired : constant Boolean :=
        SMB.Client.Last_NT_Status (Client) =
          SMB.Status_Network_Session_Expired;
   begin
      Connect_Again;
      if Expired then
         Log_On ("logged on again");
      end if;
   end;
   SMB.Client.Disconnect (Client);
end Kerberos_Client;
