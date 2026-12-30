with SMB.Client;

--  How the integration clients log on: with Kerberos if SMB_TEST_REALM names
--  a realm, otherwise with NTLM. SMB_TEST_KDC, SMB_TEST_KDC_PORT and
--  SMB_TEST_SERVICE_HOST replace the defaults of Authenticate_Kerberos.
package Test_Logon is
   function Uses_Kerberos return Boolean;
   procedure Log_On
     (Client : in out SMB.Client.Connection; User, Password : String);
end Test_Logon;
