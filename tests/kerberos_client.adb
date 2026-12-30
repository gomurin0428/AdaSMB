with Ada.Environment_Variables;
with Ada.Exceptions;
with Ada.Text_IO;
with SMB;
with SMB.Client;
with Test_Dialects;
with Test_Logon;

--  Logs on with Kerberos and prints how that ended, for
--  kerberos_integration.py and samba_dc_integration.py: "logged on", or the
--  exception and what the connection says about it. It then goes on to
--  SMB_TEST_SHARE, if there is one. If the failure closed the connection, it
--  connects again, which must forget that failure.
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

   User : constant String := Env ("SMB_TEST_USER");
   Password : constant String := Env ("SMB_TEST_PASSWORD");
   Share : constant String := Env ("SMB_TEST_SHARE");

   Client : SMB.Client.Connection;

   procedure Connect is
   begin
      SMB.Client.Connect
        (Client, Env ("SMB_TEST_HOST"),
         Positive'Value (Env ("SMB_TEST_PORT")),
         Timeout_Seconds => Duration'Value (Env ("SMB_TEST_TIMEOUT", "10.0")),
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

   --  Names that cannot be right are refused before anything is sent.
   procedure Check_Refused_Names is
      procedure Refuse (User, Realm, Service_Host : String) is
      begin
         SMB.Client.Authenticate_Kerberos
           (Client, User, Password, Realm, KDC => "kdc.invalid",
            Service_Host => Service_Host);
         raise Program_Error with "an unusable name was accepted";
      exception
         when SMB.Authentication_Error =>
            Assert
              (SMB.Client.Is_Connected (Client)
               and then SMB.Client.Last_Kerberos_Error (Client) = 0,
               "an unusable name ended the connection");
      end Refuse;
      Not_UTF8 : constant String := (1 => Character'Val (16#FF#));
   begin
      Refuse ("", "REALM", "server");
      Refuse (Not_UTF8, "REALM", "server");
      Refuse ("user", "", "server");
      Refuse ("user", Not_UTF8, "server");
      Refuse ("user", "REALM", Not_UTF8);
   end Check_Refused_Names;

   --  A second logon on the same connection is refused, and it goes on.
   procedure Check_Repeated_Logon is
   begin
      Test_Logon.Log_On (Client, User, Password);
      raise Program_Error with "a second logon was accepted";
   exception
      when SMB.Invalid_State =>
         Assert
           (SMB.Client.Is_Connected (Client),
            "a second logon ended the connection");
   end Check_Repeated_Logon;
begin
   Connect;
   Check_Refused_Names;
   begin
      Test_Logon.Log_On (Client, User, Password);
      Print
        ("logged on",
         (if SMB.Client.Is_Encrypted (Client) then "encrypted" else "signed"));
      Check_Repeated_Logon;
      if Share /= "" then
         SMB.Client.Connect_Share (Client, Share);
         Print ("share", Share);
      end if;
   exception
      when E : SMB.Authentication_Error | SMB.Protocol_Error
         | SMB.Transport_Error | SMB.NT_Status_Error | SMB.Invalid_State =>
         Print (E);
   end;
   if not SMB.Client.Is_Connected (Client) then
      Connect;
      Assert
        (SMB.Client.Last_Kerberos_Error (Client) = 0
         and then SMB.Client.Last_Unverified_Authentication_Status (Client) =
           0,
         "the next connection kept the last failure");
   end if;
   SMB.Client.Disconnect (Client);
end Kerberos_Client;
