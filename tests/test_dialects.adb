with Ada.Environment_Variables;

package body Test_Dialects is
   function Policy return SMB.Client.Dialect_Policy is
     (if Ada.Environment_Variables.Exists ("SMB_TEST_DIALECTS")
        and then Ada.Environment_Variables.Value ("SMB_TEST_DIALECTS") = "311"
      then SMB.Client.SMB_311_Only
      else SMB.Client.SMB_311_Or_21);

   function Encryption return String is
     (if Ada.Environment_Variables.Exists ("SMB_TEST_ENCRYPTION")
      then Ada.Environment_Variables.Value ("SMB_TEST_ENCRYPTION")
      else "off");

   function Encrypted return Boolean is
     (Encryption = "on" or else Encryption = "required");

   function Required return Boolean is (Encryption = "required");

   function Signing return SMB.Client.Signing_Policy is
     (if Ada.Environment_Variables.Exists ("SMB_TEST_ALLOW_GMAC")
        and then Ada.Environment_Variables.Value ("SMB_TEST_ALLOW_GMAC") = "1"
      then SMB.Client.AES_CMAC_Or_GMAC
      else SMB.Client.AES_CMAC_Only);
end Test_Dialects;
