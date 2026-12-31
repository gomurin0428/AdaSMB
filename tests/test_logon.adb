with Ada.Environment_Variables;

package body Test_Logon is
   function Env (Name : String) return String is
     (if Ada.Environment_Variables.Exists (Name)
      then Ada.Environment_Variables.Value (Name) else "");

   function Uses_Kerberos return Boolean is (Env ("SMB_TEST_REALM") /= "");

   procedure Log_On
     (Client : in out SMB.Client.Connection; User, Password : String) is
   begin
      if not Uses_Kerberos then
         SMB.Client.Authenticate
           (Client, User, Password, Env ("SMB_TEST_DOMAIN"),
            Service_Host => Env ("SMB_TEST_SERVICE_HOST"));
      elsif Env ("SMB_TEST_KDC_PORT") = "" then
         SMB.Client.Authenticate_Kerberos
           (Client, User, Password, Env ("SMB_TEST_REALM"),
            KDC => Env ("SMB_TEST_KDC"),
            Service_Host => Env ("SMB_TEST_SERVICE_HOST"));
      else
         SMB.Client.Authenticate_Kerberos
           (Client, User, Password, Env ("SMB_TEST_REALM"),
            KDC => Env ("SMB_TEST_KDC"),
            KDC_Port => Positive'Value (Env ("SMB_TEST_KDC_PORT")),
            Service_Host => Env ("SMB_TEST_SERVICE_HOST"));
      end if;
   end Log_On;
end Test_Logon;
