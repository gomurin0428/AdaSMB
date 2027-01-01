with Ada.Command_Line;
with Ada.Environment_Variables;
with Ada.Exceptions;
with Ada.Text_IO;
with Ada.Unchecked_Deallocation;
with SMB;
with SMB.Client;
with Test_Dialects;
with Test_Logon;

--  Opens the share's file and makes calls of Read and Write, for
--  transfer_integration.py. Each call has three arguments: "read", "write" or
--  "function" (the function Read), the offset in the file and the length.
--  "abort-read" and "abort-write" make the call in a task that is aborted a
--  moment later. The program prints a line on each call: how it ended, the
--  last NTSTATUS and whether the connection is still there. "wait" is no call.
--  It waits for as many milliseconds as the length says.
--
--  The byte at each offset of the file depends only on that offset.
--
--  At last the program waits for a line of input. Its end closes every
--  connection, and the server must see that the library has done so before.
procedure Transfer_Client is
   use type SMB.Byte;
   use type SMB.QWord;

   type Bytes_Access is access SMB.Bytes;
   procedure Free is new Ada.Unchecked_Deallocation (SMB.Bytes, Bytes_Access);

   function Env (Name : String; Default : String := "") return String is
     (if Ada.Environment_Variables.Exists (Name)
      then Ada.Environment_Variables.Value (Name) else Default);

   function Byte_At (Position : SMB.QWord) return SMB.Byte is
     (SMB.Byte (Position mod 253 * 7 mod 253));

   --  How long a task runs before it is aborted
   Patience : constant Duration := 1.0;

   Client : SMB.Client.Connection;

   procedure Print (Outcome : String) is
      Status : constant String :=
        SMB.DWord'Image (SMB.Client.Last_NT_Status (Client));
   begin
      Ada.Text_IO.Put_Line
        (Outcome & ", status" & Status & ", "
         & (if SMB.Client.Is_Connected (Client)
            then "connected" else "disconnected"));
      Ada.Text_IO.Flush;
   end Print;

   function Matches
     (Data : SMB.Bytes; Offset : SMB.QWord) return Boolean
   is
     (for all Index in Data'Range =>
        Data (Index) = Byte_At (Offset + SMB.QWord (Index - Data'First)));

   function Described
     (Data : SMB.Bytes; Offset : SMB.QWord) return String
   is
     (Integer'Image (Data'Length) (2 .. Integer'Image (Data'Length)'Last)
      & " bytes"
      & (if Matches (Data, Offset) then "" else ", not the file's"));

   procedure Call
     (File : SMB.Client.Handle;
      Kind : String;
      Offset : SMB.QWord;
      Length : Natural;
      Data : in out SMB.Bytes)
   is
      Count : Natural;
   begin
      if Kind = "write" then
         for Index in Data'Range loop
            Data (Index) :=
              Byte_At (Offset + SMB.QWord (Index - Data'First));
         end loop;
         SMB.Client.Write (Client, File, Offset, Data);
         Print ("written");
      elsif Kind = "read" then
         SMB.Client.Read (Client, File, Offset, Data, Count);
         Print
           (Described (Data (Data'First .. Data'First + Count - 1), Offset));
      else
         declare
            Result : constant SMB.Bytes :=
              SMB.Client.Read (Client, File, Offset, Length);
         begin
            Print
              (Described (Result, Offset)
               & (if Result'First = (if Result'Length = 0 then 1 else 0)
                  then "" else ", with other bounds than before"));
         end;
      end if;
   exception
      when E : SMB.Protocol_Error | SMB.Transport_Error | SMB.NT_Status_Error
         | SMB.Invalid_State =>
         Print
           (Ada.Exceptions.Exception_Name (E) & " ("
            & Ada.Exceptions.Exception_Message (E) & ")");
   end Call;

   procedure Call_And_Abort
     (File : SMB.Client.Handle;
      Kind : String;
      Offset : SMB.QWord;
      Length : Natural;
      Data : in out SMB.Bytes)
   is
      task Caller with Storage_Size => 16 * 1_024 * 1_024;
      task body Caller is
      begin
         Call (File, Kind, Offset, Length, Data);
      end Caller;
   begin
      delay Patience;
      abort Caller;
   end Call_And_Abort;

   procedure Make_Calls (File : SMB.Client.Handle) is
   begin
      for Number in 1 .. Ada.Command_Line.Argument_Count / 3 loop
         declare
            function Argument (Place : Positive) return String is
              (Ada.Command_Line.Argument (3 * (Number - 1) + Place));
            Kind : constant String := Argument (1);
            Aborted : constant String := "abort-";
            Offset : constant SMB.QWord := SMB.QWord'Value (Argument (2));
            Length : constant Natural := Natural'Value (Argument (3));
            Data : Bytes_Access := new SMB.Bytes'(1 .. Length => 16#FF#);
         begin
            if Kind = "wait" then
               delay Duration (Length) / 1_000;
            elsif Kind'Length > Aborted'Length
              and then Kind (Kind'First .. Kind'First + Aborted'Length - 1) =
                Aborted
            then
               Call_And_Abort
                 (File, Kind (Kind'First + Aborted'Length .. Kind'Last),
                  Offset, Length, Data.all);
               Print ("aborted");
            else
               Call (File, Kind, Offset, Length, Data.all);
            end if;
            Free (Data);
         end;
      end loop;
   end Make_Calls;
begin
   SMB.Client.Connect
     (Client, Env ("SMB_TEST_HOST"), Positive'Value (Env ("SMB_TEST_PORT")),
      Timeout_Seconds => Duration'Value (Env ("SMB_TEST_TIMEOUT", "10.0")),
      Dialects => Test_Dialects.Policy);
   Test_Logon.Log_On
     (Client, Env ("SMB_TEST_USER"), Env ("SMB_TEST_PASSWORD"));
   SMB.Client.Connect_Share (Client, Env ("SMB_TEST_SHARE"));
   declare
      File : SMB.Client.Handle :=
        SMB.Client.Open_File (Client, "file.bin", SMB.Client.Read_Write);
   begin
      Make_Calls (File);
      if SMB.Client.Is_Connected (Client) then
         SMB.Client.Close (Client, File);
         SMB.Client.Disconnect (Client);
      end if;
   end;
   Ada.Text_IO.Skip_Line;
end Transfer_Client;
