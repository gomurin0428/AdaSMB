pragma Ada_2022;  --  A caller's project may be Ada 2012.

with SMB.AES;
with SMB.Core_Negotiate;
with SMB.Core_Wire;
with SMB.Engine;
with SMB.Spec.SMB2;

--  The two steps that finish a request whose body is in place: writing its
--  header from the engine's expectation, and signing it where that says so.
--  SMB.Core_Query, SMB.Core_Resize and SMB.Core_Transfer call Finish, which
--  does both, and SMB.Core_Logon, whose request is not signed, Prepare_Header
--  alone; SMB.Core_Client and SMB.Core_Connection keep copies of their own.
package SMB.Core_Request
  with SPARK_Mode
is
   use type SMB.Word;
   use type SMB.DWord;
   use type SMB.QWord;
   use type SMB.Byte;

   Header_Length : constant Natural := SMB.Core_Wire.Header_Size;

   --  Packet starts with the header that Expected describes, as the
   --  specification gives this client's request. The Signature is zero, but
   --  in a signed request it may be anything.
   function Has_Header
     (Packet : SMB.Bytes;
      Expected : SMB.Engine.Request_Expectation) return Boolean is
     (Packet'Length >= Header_Length
      and then SMB.Spec.SMB2.Is_Sync_Header
        (Packet,
         (SMB.Spec.SMB2.Request_Header
            (Command => SMB.Word (Expected.Command),
             Credit_Charge => Expected.Credit_Charge,
             Credit_Request => Expected.Credit_Request,
             Flags =>
               (if Expected.Request_Signed
                then SMB.Spec.SMB2.Flags_Signed else 0),
             Message_Id => Expected.Message_Id,
             Tree_Id => Expected.Tree_Id,
             Session_Id => Expected.Session_Id)
          with delta Signature =>
            (if Expected.Request_Signed
             then Packet (Packet'First + 48 .. Packet'First + 63)
             else SMB.Spec.SMB2.Signature_Field'(others => 0)))))
   with Ghost, Pre => Packet'Length <= SMB.Maximum_Frame_Size;

   procedure Prepare_Header
     (Packet : in out SMB.Bytes;
      Expected : SMB.Engine.Request_Expectation;
      Status : out SMB.Core_Status)
   with Pre => Packet'Length <= SMB.Maximum_Frame_Size,
     Post =>
       Status =
         (if Packet'Length >= Header_Length then SMB.Ok
          else SMB.Invalid_Length)
       and then (if Status = SMB.Ok then
          SMB.Spec.SMB2.Is_Sync_Header
            (Packet,
             SMB.Spec.SMB2.Request_Header
               (Command => SMB.Word (Expected.Command),
                Credit_Charge => Expected.Credit_Charge,
                Credit_Request => Expected.Credit_Request,
                Flags =>
                  (if Expected.Request_Signed
                   then SMB.Spec.SMB2.Flags_Signed else 0),
                Message_Id => Expected.Message_Id,
                Tree_Id => Expected.Tree_Id,
                Session_Id => Expected.Session_Id))
          and then SMB.Core_Wire.Encoded_U16 (Packet, 4) =
            SMB.Word (Header_Length)
          and then SMB.Core_Wire.Encoded_U16 (Packet, 6) =
            Expected.Credit_Charge
          and then SMB.Core_Wire.Encoded_U16 (Packet, 12) =
            SMB.Word (Expected.Command)
          and then SMB.Core_Wire.Encoded_U16 (Packet, 14) =
            Expected.Credit_Request
          and then SMB.Core_Wire.Encoded_U32 (Packet, 16) =
            (if Expected.Request_Signed then 8 else 0)
          and then SMB.Core_Wire.Encoded_U64 (Packet, 24) =
            Expected.Message_Id
          and then SMB.Core_Wire.Encoded_U32 (Packet, 36) =
            Expected.Tree_Id
          and then SMB.Core_Wire.Encoded_U64 (Packet, 40) =
            Expected.Session_Id
          and then
            (for all Index in Packet'Range =>
               (if Index - Packet'First >= Header_Length then
                  Packet (Index) = Packet'Old (Index)))
        else Packet = Packet'Old);

   --  Writes the header and signs the first Used bytes, if Expected says
   --  that the request is signed. Otherwise the signature stays zero. No
   --  build runs the postcondition: it would copy the packet to the stack,
   --  and a WRITE's has up to 960 KiB.
   pragma Assertion_Policy (Post => Ignore);
   procedure Finish
     (Packet : in out SMB.Bytes;
      Used : Natural;
      Expected : SMB.Engine.Request_Expectation;
      Key : SMB.Bytes;
      Signing : SMB.Core_Negotiate.Signing_Id;
      SMB3_Key : SMB.AES.Key_128)
   with Pre =>
     Packet'Length <= SMB.Maximum_Frame_Size
     and then Key'Length > 0
     and then Key'Length <= SMB.Maximum_Frame_Size
     and then Used <= Packet'Length
     and then Used >= Header_Length,
     Post =>
       Has_Header (Packet, Expected)
       and then SMB.Core_Wire.Encoded_U16 (Packet, 4) =
         SMB.Word (Header_Length)
       and then SMB.Core_Wire.Encoded_U16 (Packet, 12) =
         SMB.Word (Expected.Command)
       and then SMB.Core_Wire.Encoded_U32 (Packet, 16) =
         (if Expected.Request_Signed then 8 else 0)
       and then SMB.Core_Wire.Encoded_U64 (Packet, 24) = Expected.Message_Id
       and then SMB.Core_Wire.Encoded_U32 (Packet, 36) = Expected.Tree_Id
       and then SMB.Core_Wire.Encoded_U64 (Packet, 40) = Expected.Session_Id
       and then
         (for all Index in Packet'Range =>
            (if Index - Packet'First >= Header_Length then
               Packet (Index) = Packet'Old (Index)));
end SMB.Core_Request;
