with SMB.Core_DER;

--  Bytes from the text of a test, and from a part of a message
package Test_Bytes is
   function ASCII (Value : String) return SMB.Bytes;
   function Hex (Value : String) return SMB.Bytes;

   function Content
     (Data : SMB.Bytes; Item : SMB.Core_DER.Part) return SMB.Bytes
   is (Data (Item.First .. Item.First + Item.Length - 1));
end Test_Bytes;
