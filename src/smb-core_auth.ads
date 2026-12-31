with SMB.Crypto;

package SMB.Core_Auth is
   pragma SPARK_Mode (On);
   use type SMB.Byte;

   Maximum_Credential_Bytes : constant := 4_096;
   Maximum_Host_Bytes : constant := 255;
   Maximum_Security_Token : constant := 65_535;

   function Storage_Bounded
     (Data : SMB.Bytes; Limit : Natural) return Boolean is
     (Data'Last < Data'First
      or else Data'Last - Data'First < Limit);

   function Storage_Bounded
     (Data : String; Limit : Natural) return Boolean is
     (Data'Last < Data'First
      or else Data'Last - Data'First < Limit);

   procedure Validate_Credentials
     (User, Password, Domain, Host : String;
      Status : out SMB.Core_Status)
   with
     Global => null,
     Post =>
       (if Status = SMB.Ok then
          User'Length > 0
          and then Host'Length > 0
          and then Storage_Bounded (User, Maximum_Credential_Bytes)
          and then Storage_Bounded (Password, Maximum_Credential_Bytes)
          and then Storage_Bounded (Domain, Maximum_Credential_Bytes)
          and then Storage_Bounded (Host, Maximum_Host_Bytes));

   procedure Build_Negotiate_Token
     (Output : in out SMB.Bytes;
      Used : out Natural;
      Status : out SMB.Core_Status)
   with
     Pre => Storage_Bounded (Output, Maximum_Security_Token),
     Post => Used <= Output'Length
       and then (if Status /= SMB.Ok then Used = 0)
       and then (for all Index in Output'Range =>
          (if Index - Output'First >= Used then Output (Index) = 0));

   --  The answer to the challenge in Server_Token. It names the server that
   --  the client wants, cifs/Host.
   procedure Authenticate
     (User, Password, Domain, Host : String;
      Nonce : SMB.Bytes;
      Server_Token : SMB.Bytes;
      Current_Filetime : SMB.QWord;
      Output : in out SMB.Bytes;
      Used : out Natural;
      Session_Key : out SMB.Crypto.Digest_128;
      Status : out SMB.Core_Status)
   with
     Pre =>
       Storage_Bounded (User, Maximum_Credential_Bytes)
       and then Storage_Bounded (Password, Maximum_Credential_Bytes)
       and then Storage_Bounded (Domain, Maximum_Credential_Bytes)
       and then Storage_Bounded (Host, Maximum_Host_Bytes)
       and then Storage_Bounded (Nonce, 8)
       and then Nonce'Length = 8
       and then Storage_Bounded (Server_Token, Maximum_Security_Token)
       and then Storage_Bounded (Output, Maximum_Security_Token),
     Post =>
       Used <= Output'Length
       and then
         (if Status /= SMB.Ok then
            Used = 0 and Session_Key = (Session_Key'Range => 0))
       and then (for all Index in Output'Range =>
          (if Index - Output'First >= Used then Output (Index) = 0));
end SMB.Core_Auth;
