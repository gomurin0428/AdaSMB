--  The SESSION_SETUP of a Kerberos logon (SMB.Core_Logon, and what
--  SMB.Engine does for it): the recorded server's token in responses that
--  these tests sign as the server would, under both dialects and with every
--  cipher, and in ones with something wrong.
package Kerberos_Logon_Tests is
   procedure Run;
end Kerberos_Logon_Tests;
