with Ada.Command_Line;
with Ada.Environment_Variables;
with Ada.Exceptions;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with SMB;
with SMB.Client;
with Test_Dialects;
with Test_Logon;

--  Makes the calls of SMB.Client that take a path, for links_integration.py
--  and windows_integration.py. Each call has two arguments: what it does and
--  the path. "/" is the share itself, and "rename" has two paths, "old>new".
--  "open" also reads the file and closes it. "delete-tree" deletes a directory
--  with all that is in it, but nothing that is behind a link.
--
--  The program prints a line on each call: how it ended, the last NTSTATUS and
--  whether the connection is still there. A listing ends as its names, sorted,
--  with a "/" after a directory and a "@" after a link.
procedure Path_Client is
   use Ada.Strings.Unbounded;
   use type SMB.DWord;

   function Env (Name : String; Default : String := "") return String is
     (if Ada.Environment_Variables.Exists (Name)
      then Ada.Environment_Variables.Value (Name) else Default);

   Client : SMB.Client.Connection;

   function Is_Directory
     (Item : SMB.Client.Directory_Entry) return Boolean is
     ((Item.Attributes and 16#10#) /= 0);

   function Listed (Path : String) return String is
      Entries : SMB.Client.Directory_Entry_Array :=
        SMB.Client.List_Directory (Client, Path);
      Result : Unbounded_String;
   begin
      for First in Entries'Range loop
         for Other in First + 1 .. Entries'Last loop
            if Entries (Other).Name < Entries (First).Name then
               declare
                  Item : constant SMB.Client.Directory_Entry :=
                    Entries (First);
               begin
                  Entries (First) := Entries (Other);
                  Entries (Other) := Item;
               end;
            end if;
         end loop;
         Append
           (Result,
            (if First = Entries'First then "" else " ")
            & Entries (First).Name
            & (if Is_Directory (Entries (First)) then "/" else "")
            & (if Entries (First).Is_Link then "@" else ""));
      end loop;
      return To_String (Result);
   end Listed;

   function Contents (Path : String) return String is
      File : SMB.Client.Handle := SMB.Client.Open_File (Client, Path);
      Data : constant SMB.Bytes := SMB.Client.Read (Client, File, 0, 64);
      Result : String (1 .. Data'Length);
   begin
      for Place in Result'Range loop
         Result (Place) :=
           Character'Val (Data (Data'First + Place - 1));
      end loop;
      SMB.Client.Close (Client, File);
      return Result;
   end Contents;

   --  Deletes a directory and what is in it, as SMB.Client advises. Only a
   --  directory that is not empty is entered. A link is not: Remove_Directory
   --  removes it, or a Samba server says that it is no directory.
   procedure Delete_Tree (Path : String) is
      Directory_Not_Empty : constant := 16#C000_0101#;
      Not_A_Directory : constant := 16#C000_0103#;
   begin
      SMB.Client.Remove_Directory (Client, Path);
   exception
      when SMB.NT_Status_Error =>
         case SMB.Client.Last_NT_Status (Client) is
            when Directory_Not_Empty =>
               for Item of SMB.Client.List_Directory (Client, Path) loop
                  declare
                     Name : constant String :=
                       Path & "\" & To_String (Item.Name);
                  begin
                     if Is_Directory (Item) then
                        Delete_Tree (Name);
                     else
                        SMB.Client.Remove_File (Client, Name);
                     end if;
                  end;
               end loop;
               SMB.Client.Remove_Directory (Client, Path);
            when Not_A_Directory =>
               SMB.Client.Remove_File (Client, Path);
            when others =>
               raise;
         end case;
   end Delete_Tree;

   --  The call, and what there is to say about it if it ends well
   function Called (Kind, Argument : String) return String is
      Path : constant String := (if Argument = "/" then "" else Argument);
   begin
      if Kind = "list" then
         return Listed (Path);
      elsif Kind = "open" then
         return Contents (Path);
      end if;
      if Kind = "make-directory" then
         SMB.Client.Make_Directory (Client, Path);
      elsif Kind = "remove-file" then
         SMB.Client.Remove_File (Client, Path);
      elsif Kind = "remove-directory" then
         SMB.Client.Remove_Directory (Client, Path);
      elsif Kind = "delete-tree" then
         Delete_Tree (Path);
      elsif Kind = "rename" then
         for Place in Path'Range loop
            if Path (Place) = '>' then
               SMB.Client.Rename
                 (Client, Path (Path'First .. Place - 1),
                  Path (Place + 1 .. Path'Last));
            end if;
         end loop;
      else
         raise Program_Error with "unknown call " & Kind;
      end if;
      return "done";
   end Called;

   procedure Call (Kind, Argument : String) is
      procedure Print (Outcome : String) is
      begin
         Ada.Text_IO.Put_Line
           (Outcome & ", status"
            & SMB.DWord'Image (SMB.Client.Last_NT_Status (Client)) & ", "
            & (if SMB.Client.Is_Connected (Client)
               then "connected" else "disconnected"));
      end Print;
   begin
      Print (Called (Kind, Argument));
   exception
      when E : SMB.Protocol_Error | SMB.Transport_Error | SMB.NT_Status_Error
         | SMB.Invalid_State =>
         Print
           (Ada.Exceptions.Exception_Name (E) & " ("
            & Ada.Exceptions.Exception_Message (E) & ")");
   end Call;
begin
   SMB.Client.Connect
     (Client, Env ("SMB_TEST_HOST"), Positive'Value (Env ("SMB_TEST_PORT")),
      Timeout_Seconds => Duration'Value (Env ("SMB_TEST_TIMEOUT", "10.0")),
      Dialects => Test_Dialects.Policy);
   Test_Logon.Log_On
     (Client, Env ("SMB_TEST_USER"), Env ("SMB_TEST_PASSWORD"));
   SMB.Client.Connect_Share (Client, Env ("SMB_TEST_SHARE"));
   for Number in 1 .. Ada.Command_Line.Argument_Count / 2 loop
      Call (Ada.Command_Line.Argument (2 * Number - 1),
            Ada.Command_Line.Argument (2 * Number));
   end loop;
   SMB.Client.Disconnect (Client);
end Path_Client;
