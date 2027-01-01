with Ada.Command_Line;
with Ada.Containers.Indefinite_Ordered_Maps;
with Ada.Environment_Variables;
with Ada.Exceptions;
with Ada.Finalization;
with Ada.Strings.Fixed;
with Ada.Strings.Unbounded;
with Ada.Text_IO;
with SMB;
with SMB.Client;
with SMB.Client.Leave_Request;
with Test_Aborts;
with Test_Dialects;
with Test_Logon;

--  Makes calls of SMB.Client, for links_integration.py, shares_integration.py
--  and the tests with real servers. Each call has two arguments: what it does
--  and what it is for. The program prints a line on each: how it ended, the
--  last NTSTATUS and whether the connection is still there.
--
--  Calls with a path: "list", "make-directory", "remove-file",
--  "remove-directory", "rename" with two paths, "old>new", "open", which also
--  reads the file and closes it, and "delete-tree", which deletes a directory
--  with all that is in it, but nothing that is behind a link. "/" is the share
--  itself. A listing ends as its names, sorted, with a "/" after a directory
--  and a "@" after a link.
--
--  They are for the default share. Without SMB_TEST_SHARE there is none at the
--  beginning. A path that begins with "a:" is for the share a.
--
--  Shares: "connect-share" has "a:name", or only the name for the default
--  share. "disconnect-share" has "a:", or "/" for the default share.
--  "copy-share" has "b:a" and makes b a copy of a.
--
--  Files that stay open: "open-file" has "1:path" or "1:a:path", to read and
--  to write the file 1. "create-file" has the same, and makes the file if it
--  is not there. "read-file" and "fill-file" have "1:number of bytes",
--  "file-size" and "close-file" have "1:", and "set-size" has "1:size".
--  "fill-file" writes only "x". "read-file" ends as what it has read, or if
--  that is more than 64 bytes as their number, and then all must be "x".
--
--  Connections: "connect" and "disconnect" have "/". "use-connection" has 1 or
--  2, which the program does not connect by itself. "abort" has another call,
--  which it makes in a task that it aborts half a second later. "abort-at"
--  has a number before that call: the task is aborted at this one of the
--  places where it can be, and if there is none, the call ends as usual.
--  "leave-request" has "/" and begins a request that never goes out. "pause"
--  has "/" and waits for a line from the standard input. "leave" has "a:" and
--  is the last call: a is disconnected after the connections' finalization.
procedure Path_Client is
   use Ada.Strings.Unbounded;
   use type SMB.Byte;
   use type SMB.Client.Share;
   use type SMB.DWord;

   function Env (Name : String; Default : String := "") return String is
     (if Ada.Environment_Variables.Exists (Name)
      then Ada.Environment_Variables.Value (Name) else Default);

   procedure Print (Client : SMB.Client.Connection; Outcome : String) is
   begin
      Ada.Text_IO.Put_Line
        (Outcome & ", status"
         & SMB.DWord'Image (SMB.Client.Last_NT_Status (Client)) & ", "
         & (if SMB.Client.Is_Connected (Client)
            then "connected" else "disconnected"));
      Ada.Text_IO.Flush;
   end Print;

   function Message (E : Ada.Exceptions.Exception_Occurrence) return String is
     (Ada.Exceptions.Exception_Name (E) & " ("
      & Ada.Exceptions.Exception_Message (E) & ")");

   --  It is declared before the connections, and so finalized after them.
   type Last_Call is new Ada.Finalization.Limited_Controlled with record
      Client : access SMB.Client.Connection;
      Item : SMB.Client.Share;
   end record;
   overriding procedure Finalize (Self : in out Last_Call);

   overriding procedure Finalize (Self : in out Last_Call) is
   begin
      if Self.Client /= null then
         SMB.Client.Disconnect_Share (Self.Client.all, Self.Item);
         Print (Self.Client.all, "done");
      end if;
   exception
      when E : others =>
         Print (Self.Client.all, Message (E));
   end Finalize;

   --  These tables, too, have to be right after a call that is aborted.
   pragma Suppress (Tampering_Check);
   type Handle_Access is access SMB.Client.Handle;
   package Share_Maps is new Ada.Containers.Indefinite_Ordered_Maps
     (String, SMB.Client.Share);
   package File_Maps is new Ada.Containers.Indefinite_Ordered_Maps
     (String, Handle_Access);

   Last : Last_Call;
   Clients : array (1 .. 2) of aliased SMB.Client.Connection;
   Current : Positive := 1;
   Shares : Share_Maps.Map;
   Files : File_Maps.Map;

   procedure Connect (Client : in out SMB.Client.Connection) is
   begin
      SMB.Client.Connect
        (Client, Env ("SMB_TEST_HOST"), Positive'Value (Env ("SMB_TEST_PORT")),
         Timeout_Seconds => Duration'Value (Env ("SMB_TEST_TIMEOUT", "10.0")),
         Dialects => Test_Dialects.Policy);
      Test_Logon.Log_On
        (Client, Env ("SMB_TEST_USER"), Env ("SMB_TEST_PASSWORD"));
   end Connect;

   --  Where the first Mark is in Text, or 0
   function Place_Of (Mark : Character; Text : String) return Natural is
     (Ada.Strings.Fixed.Index (Text, [1 => Mark]));

   function Before (Mark : Character; Text : String) return String is
     (Text (Text'First .. Place_Of (Mark, Text) - 1));

   --  All of Text if Mark is not there
   function After (Mark : Character; Text : String) return String is
     (if Place_Of (Mark, Text) = 0 then Text
      else Text (Place_Of (Mark, Text) + 1 .. Text'Last));

   --  A share that never was connected if there is none with this name
   function Share_Of (Name : String) return SMB.Client.Share is
      None : SMB.Client.Share;
   begin
      return (if Shares.Contains (Name) then Shares (Name) else None);
   end Share_Of;

   function Text_Of (Data : SMB.Bytes) return String is
      Result : String (1 .. Data'Length);
   begin
      for Place in Result'Range loop
         Result (Place) := Character'Val (Data (Data'First + Place - 1));
      end loop;
      return Result;
   end Text_Of;

   function Is_Directory
     (Item : SMB.Client.Directory_Entry) return Boolean is
     ((Item.Attributes and 16#10#) /= 0);

   --  A call with a path, and what there is to say about it if it ends well
   function With_Path
     (Client : in out SMB.Client.Connection; Kind, Argument : String)
      return String
   is
      Is_Default : constant Boolean := Place_Of (':', Argument) = 0;
      On : constant SMB.Client.Share := Share_Of (Before (':', Argument));
      Given : constant String := After (':', Argument);

      function Listed
        (Path : String) return SMB.Client.Directory_Entry_Array is
        (if Is_Default then SMB.Client.List_Directory (Client, Path)
         else SMB.Client.List_Directory (Client, On, Path));

      procedure Remove_File (Path : String) is
      begin
         if Is_Default then
            SMB.Client.Remove_File (Client, Path);
         else
            SMB.Client.Remove_File (Client, On, Path);
         end if;
      end Remove_File;

      procedure Remove_Directory (Path : String) is
      begin
         if Is_Default then
            SMB.Client.Remove_Directory (Client, Path);
         else
            SMB.Client.Remove_Directory (Client, On, Path);
         end if;
      end Remove_Directory;

      function Listing (Path : String) return String is
         Entries : SMB.Client.Directory_Entry_Array := Listed (Path);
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
      end Listing;

      function Contents (Path : String) return String is
         File : SMB.Client.Handle :=
           (if Is_Default then SMB.Client.Open_File (Client, Path)
            else SMB.Client.Open_File (Client, On, Path));
         Data : constant SMB.Bytes := SMB.Client.Read (Client, File, 0, 64);
      begin
         SMB.Client.Close (Client, File);
         return Text_Of (Data);
      end Contents;

      --  Deletes a directory and what is in it, as SMB.Client advises. Only a
      --  directory that is not empty is entered. A link is not:
      --  Remove_Directory removes it, or a Samba server says that it is no
      --  directory.
      procedure Delete_Tree (Path : String) is
         Directory_Not_Empty : constant := 16#C000_0101#;
         Not_A_Directory : constant := 16#C000_0103#;
      begin
         Remove_Directory (Path);
      exception
         when SMB.NT_Status_Error =>
            case SMB.Client.Last_NT_Status (Client) is
               when Directory_Not_Empty =>
                  for Item of Listed (Path) loop
                     declare
                        Name : constant String :=
                          Path & "\" & To_String (Item.Name);
                     begin
                        if Is_Directory (Item) then
                           Delete_Tree (Name);
                        else
                           Remove_File (Name);
                        end if;
                     end;
                  end loop;
                  Remove_Directory (Path);
               when Not_A_Directory =>
                  Remove_File (Path);
               when others =>
                  raise;
            end case;
      end Delete_Tree;
   begin
      if Kind = "list" then
         return Listing (if Given = "/" then "" else Given);
      elsif Kind = "open" then
         return Contents (Given);
      elsif Kind = "make-directory" then
         if Is_Default then
            SMB.Client.Make_Directory (Client, Given);
         else
            SMB.Client.Make_Directory (Client, On, Given);
         end if;
      elsif Kind = "remove-file" then
         Remove_File (Given);
      elsif Kind = "remove-directory" then
         Remove_Directory (Given);
      elsif Kind = "delete-tree" then
         Delete_Tree (Given);
      elsif Kind = "rename" then
         if Is_Default then
            SMB.Client.Rename
              (Client, Before ('>', Given), After ('>', Given));
         else
            SMB.Client.Rename
              (Client, On, Before ('>', Given), After ('>', Given));
         end if;
      else
         raise Program_Error with "unknown call " & Kind;
      end if;
      return "done";
   end With_Path;

   --  A call with a file that stays open
   function With_File
     (Client : in out SMB.Client.Connection; Kind, Name, Value : String)
      return String
   is
      Disposition : constant SMB.Client.Create_Disposition :=
        (if Kind = "create-file" then SMB.Client.Open_Or_Create
         else SMB.Client.Open_Existing);

      function Opened return SMB.Client.Handle is
        (if Place_Of (':', Value) = 0
         then SMB.Client.Open_File
           (Client, Value, SMB.Client.Read_Write, Disposition)
         else SMB.Client.Open_File
           (Client, Share_Of (Before (':', Value)), After (':', Value),
            SMB.Client.Read_Write, Disposition));
   begin
      if Kind in "open-file" | "create-file" then
         Files.Include (Name, new SMB.Client.Handle'(Opened));
      elsif Kind = "close-file" then
         SMB.Client.Close (Client, Files (Name).all);
      elsif Kind = "file-size" then
         return SMB.QWord'Image
           (SMB.Client.Query_Information (Client, Files (Name).all).Size);
      elsif Kind = "set-size" then
         SMB.Client.Set_Size
           (Client, Files (Name).all, SMB.QWord'Value (Value));
      else
         declare
            type Bytes_Access is access SMB.Bytes;
            Data : constant Bytes_Access :=
              new SMB.Bytes'
                (1 .. Natural'Value (Value) =>
                   Character'Pos (if Kind = "fill-file" then 'x' else '-'));
            Count : Natural;
         begin
            if Kind = "fill-file" then
               SMB.Client.Write (Client, Files (Name).all, 0, Data.all);
            elsif Kind = "read-file" then
               SMB.Client.Read
                 (Client, Files (Name).all, 0, Data.all, Count);
               return
                 (if Count <= 64 then Text_Of (Data (1 .. Count))
                  elsif (for some Byte of Data (1 .. Count) =>
                           Byte /= Character'Pos ('x'))
                  then "other data"
                  else Natural'Image (Count) & " bytes");
            else
               raise Program_Error with "unknown call " & Kind;
            end if;
         end;
      end if;
      return "done";
   end With_File;

   function Called
     (Client : in out SMB.Client.Connection; Kind, Argument : String)
      return String
   is
      Name : constant String := Before (':', Argument);
      Value : constant String := After (':', Argument);
   begin
      if Kind = "connect" then
         Connect (Client);
      elsif Kind = "disconnect" then
         SMB.Client.Disconnect (Client);
      elsif Kind = "leave-request" then
         SMB.Client.Leave_Request (Client);
      elsif Kind = "connect-share" and then Name = "" then
         SMB.Client.Connect_Share (Client, Value);
      elsif Kind = "connect-share" then
         Shares.Include (Name, SMB.Client.Connect_Share (Client, Value));
      elsif Kind = "disconnect-share" and then Name = "" then
         SMB.Client.Disconnect_Share (Client);
      elsif Kind = "disconnect-share" then
         SMB.Client.Disconnect_Share (Client, Share_Of (Name));
      elsif Kind = "copy-share" then
         Shares.Include (Name, Share_Of (Value));
      elsif Kind in "open-file" | "create-file" | "close-file" | "file-size"
        | "set-size" | "fill-file" | "read-file"
      then
         return With_File (Client, Kind, Name, Value);
      else
         return With_Path (Client, Kind, Argument);
      end if;
      return "done";
   end Called;

   procedure Call_And_Abort (Kind, Argument : String) is
      task Caller;
      task body Caller is
      begin
         Print
           (Clients (Current), Called (Clients (Current), Kind, Argument));
      end Caller;
   begin
      delay 0.5;
      abort Caller;
   end Call_And_Abort;

   procedure Call_And_Abort_At (Place, Kind, Argument : String) is
      Has_Ended : Boolean := False;
   begin
      declare
         task Caller;
         task body Caller is
         begin
            Test_Aborts.Abort_At (Positive'Value (Place));
            declare
               Outcome : constant String :=
                 Called (Clients (Current), Kind, Argument);
            begin
               Test_Aborts.Stop;
               Has_Ended := True;
               Print (Clients (Current), Outcome);
            end;
         exception
            when E : others =>
               Test_Aborts.Stop;
               Has_Ended := True;
               Print (Clients (Current), Message (E));
         end Caller;
      begin
         null;
      end;
      if not Has_Ended then
         Print (Clients (Current), "aborted");
      end if;
   end Call_And_Abort_At;

   procedure Call (Kind, Argument : String) is
   begin
      if Kind = "use-connection" then
         Current := Positive'Value (Argument);
      elsif Kind = "abort" then
         Call_And_Abort (Before (' ', Argument), After (' ', Argument));
      elsif Kind = "abort-at" then
         declare
            Call : constant String := After (' ', Argument);
         begin
            Call_And_Abort_At
              (Before (' ', Argument), Before (' ', Call), After (' ', Call));
         end;
         return;
      elsif Kind = "leave" then
         Last.Item := Share_Of (Before (':', Argument));
         Last.Client := Clients (Current)'Unchecked_Access;
      elsif Kind /= "pause" then
         Print
           (Clients (Current), Called (Clients (Current), Kind, Argument));
         return;
      end if;
      Print (Clients (Current), "done");
      if Kind = "pause" then
         Ada.Text_IO.Skip_Line;
      end if;
   exception
      when E : SMB.Protocol_Error | SMB.Transport_Error | SMB.NT_Status_Error
         | SMB.Invalid_State =>
         Print (Clients (Current), Message (E));
   end Call;
begin
   Connect (Clients (1));
   if Env ("SMB_TEST_SHARE") /= "" then
      SMB.Client.Connect_Share (Clients (1), Env ("SMB_TEST_SHARE"));
   end if;
   for Number in 1 .. Ada.Command_Line.Argument_Count / 2 loop
      Call (Ada.Command_Line.Argument (2 * Number - 1),
            Ada.Command_Line.Argument (2 * Number));
   end loop;
   if Last.Client = null then
      for Client of Clients loop
         SMB.Client.Disconnect (Client);
      end loop;
   end if;
end Path_Client;
