with Ada.Command_Line;
with Ada.Environment_Variables;
with Ada.Text_IO;
with SMB;
with SMB.Client;

procedure SMB_Example is
   use type SMB.Client.Access_Mode;
   use type SMB.QWord;

   function Environment (Name, Default : String := "") return String is
   begin
      if Ada.Environment_Variables.Exists (Name) then
         return Ada.Environment_Variables.Value (Name);
      end if;
      return Default;
   end Environment;

   Host : constant String :=
     (if Ada.Command_Line.Argument_Count >= 1
      then Ada.Command_Line.Argument (1) else "127.0.0.1");
   Share : constant String :=
     (if Ada.Command_Line.Argument_Count >= 2
      then Ada.Command_Line.Argument (2) else "public");
   Path : constant String :=
     (if Ada.Command_Line.Argument_Count >= 3
      then Ada.Command_Line.Argument (3) else "README.txt");
   User : constant String := Environment ("SMB_USER");
   Domain : constant String := Environment ("SMB_DOMAIN", "WORKGROUP");
   Password : constant String := Environment ("SMB_PASSWORD");
   --  With a realm, the logon is with Kerberos.
   Realm : constant String := Environment ("SMB_REALM");

   type Bytes_Access is access SMB.Bytes;
begin
   if User'Length = 0 or else Password'Length = 0 then
      raise Program_Error with "SMB_USER and SMB_PASSWORD must be set";
   end if;

   declare
      Client : SMB.Client.Connection;
   begin
      SMB.Client.Connect (Client, Host);
      if Realm = "" then
         SMB.Client.Authenticate (Client, User, Password, Domain);
      else
         SMB.Client.Authenticate_Kerberos
           (Client, User, Password, Realm, KDC => Environment ("SMB_KDC"));
      end if;
      SMB.Client.Connect_Share (Client, Share);
      declare
         File : SMB.Client.Handle :=
           SMB.Client.Open_File (Client, Path, SMB.Client.Read_Only);
         --  A call for 8 MiB is fast, because it has several requests in
         --  flight. So much data belongs on the heap.
         Data : constant Bytes_Access :=
           new SMB.Bytes (0 .. 8 * 1_024 * 1_024 - 1);
         Offset : SMB.QWord := 0;
         Count : Natural;
      begin
         loop
            SMB.Client.Read (Client, File, Offset, Data.all, Count);
            for Byte of Data (0 .. Count - 1) loop
               Ada.Text_IO.Put (Character'Val (Integer (Byte)));
            end loop;
            exit when Count < Data'Length;  --  the end of the file
            Offset := Offset + SMB.QWord (Count);
         end loop;
         SMB.Client.Close (Client, File);
      end;
      SMB.Client.Disconnect (Client);
   end;
end SMB_Example;
