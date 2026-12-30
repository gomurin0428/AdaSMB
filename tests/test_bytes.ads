with SMB;

--  Bytes from the text of a test
package Test_Bytes is
   function ASCII (Value : String) return SMB.Bytes;
   function Hex (Value : String) return SMB.Bytes;
end Test_Bytes;
