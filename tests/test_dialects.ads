with SMB.Client;

--  The dialect policy of the integration clients: SMB_311_Only when
--  SMB_TEST_DIALECTS is "311", for the 3.1.1-only Samba run, and
--  SMB_311_Or_21 otherwise, for the 2.1 Samba that the proxy tests use.
--  SMB_TEST_ENCRYPTION is "on" for a 3.1.1 Samba run that negotiates a
--  cipher, and "required" for one that also requires encryption, where the
--  integration client passes Require_Encryption. Encrypted is True for
--  both: the client then encrypts everything after authentication.
--  SMB_TEST_ALLOW_GMAC is "1" for a run that allows AES-GMAC signing, where
--  Signing is AES_CMAC_Or_GMAC; otherwise it is Connect's default,
--  AES_CMAC_Only.
package Test_Dialects is
   function Policy return SMB.Client.Dialect_Policy;
   function Encrypted return Boolean;
   function Required return Boolean;
   function Signing return SMB.Client.Signing_Policy;
end Test_Dialects;
