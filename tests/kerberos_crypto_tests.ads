--  Published test vectors for Kerberos' AES encryption types and what they
--  are made of (SMB.SHA1, SMB.Kerberos_Crypto), and what no vector covers:
--  a changed message, another key or usage, and the limits of the lengths.
package Kerberos_Crypto_Tests is
   procedure Run;
end Kerberos_Crypto_Tests;
