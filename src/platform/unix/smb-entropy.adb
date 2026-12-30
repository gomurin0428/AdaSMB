with GNAT.OS_Lib;

package body SMB.Entropy is
   --  The random bytes go straight into Output. Stream_IO would leave a copy
   --  of them in a buffer that it frees.
   procedure Generate (Output : out SMB.Bytes) is
      use GNAT.OS_Lib;
      File : constant File_Descriptor := Open_Read ("/dev/urandom", Binary);
      Count : Integer;
   begin
      if File = Invalid_FD then
         raise SMB.Authentication_Error with
           "cannot open the operating-system entropy source: "
           & Errno_Message;
      end if;
      Count := Read (File, Output'Address, Output'Length);
      Close (File);
      if Count /= Output'Length then
         Output := (others => 0);
         raise SMB.Authentication_Error with
           "operating-system entropy source failed";
      end if;
   end Generate;

end SMB.Entropy;
