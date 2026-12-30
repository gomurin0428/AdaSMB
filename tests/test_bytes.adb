package body Test_Bytes is
   function ASCII (Value : String) return SMB.Bytes is
      Result : SMB.Bytes (0 .. Value'Length - 1);
   begin
      for I in Result'Range loop
         Result (I) := SMB.Byte (Character'Pos (Value (Value'First + I)));
      end loop;
      return Result;
   end ASCII;

   function Hex (Value : String) return SMB.Bytes is
      Result : SMB.Bytes (0 .. Value'Length / 2 - 1);
   begin
      for I in Result'Range loop
         Result (I) := SMB.Byte'Value
           ("16#" & Value (Value'First + 2 * I .. Value'First + 2 * I + 1)
            & "#");
      end loop;
      return Result;
   end Hex;
end Test_Bytes;
