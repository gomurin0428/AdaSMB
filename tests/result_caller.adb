with SMB;
with SMB.Client;

--  Never run: "make stack-check" compiles it and looks at its frames. Each
--  subprogram keeps or passes on the result of a function of SMB.Client, as a
--  program may. Such a result can have several megabytes, so it belongs on the
--  secondary stack. A copy in the caller's own frame would give that frame a
--  size that is not fixed.
procedure Result_Caller
  (Client : in out SMB.Client.Connection;
   File : SMB.Client.Handle;
   Total : out Natural)
is
   function Kept_Data return Natural is
      Data : constant SMB.Bytes := SMB.Client.Read (Client, File, 0, 1_048_576);
   begin
      return Data'Length;
   end Kept_Data;

   function Changed_Data return SMB.Byte is
      Data : SMB.Bytes := SMB.Client.Read (Client, File, 0, 1_048_576);
   begin
      Data (Data'First) := 1;
      return Data (Data'Last);
   end Changed_Data;

   function Kept_List return Natural is
      Found : constant SMB.Client.Directory_Entry_Array :=
        SMB.Client.List_Directory (Client);
   begin
      return Found'Length;
   end Kept_List;

   function Passed_On return SMB.Client.Directory_Entry_Array is
   begin
      return SMB.Client.List_Directory (Client);
   end Passed_On;
begin
   Total := Kept_Data + Natural (Changed_Data) + Kept_List + Passed_On'Length;
end Result_Caller;
