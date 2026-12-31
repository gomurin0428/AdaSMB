pragma Ada_2022;  --  A caller's build may set Ada 2012.

package body SMB.Core_Request
  with SPARK_Mode
is
   procedure Prepare_Header
     (Packet : in out SMB.Bytes;
      Expected : SMB.Engine.Request_Expectation;
      Status : out SMB.Core_Status) is
      Field_Status : SMB.Core_Status;
      --  The header Initialize_Header writes, before the Flags.
      Unsigned : constant SMB.Spec.SMB2.Sync_Header :=
        SMB.Spec.SMB2.Request_Header
          (Command => SMB.Word (Expected.Command),
           Credit_Charge => Expected.Credit_Charge,
           Credit_Request => Expected.Credit_Request,
           Flags => 0,
           Message_Id => Expected.Message_Id,
           Tree_Id => Expected.Tree_Id,
           Session_Id => Expected.Session_Id)
      with Ghost;
   begin
      if Packet'Length < Header_Length then
         Status := SMB.Invalid_Length;
         return;
      end if;
      SMB.Core_Wire.Initialize_Header
        (Packet, Expected.Command, Expected.Message_Id,
         Expected.Tree_Id, Expected.Session_Id, Expected.Credit_Request,
         Field_Status, Charge => Expected.Credit_Charge);
      if Field_Status /= SMB.Ok then
         Status := Field_Status;
         return;
      end if;
      pragma Assert (SMB.Spec.SMB2.Is_Sync_Header (Packet, Unsigned));
      if Expected.Request_Signed then
         SMB.Core_Wire.Write_U32 (Packet, 16, 8, Field_Status);
         if Field_Status /= SMB.Ok then
            Status := Field_Status;
            return;
         end if;
         --  Only the Flags changed.
         pragma Assert
           (SMB.Spec.SMB2.Is_Sync_Header
              (Packet,
               (Unsigned with delta Flags => SMB.Spec.SMB2.Flags_Signed)));
      end if;
      Status := SMB.Ok;
   end Prepare_Header;

   --  Signs the first Used bytes of Packet with HMAC-SHA256 and Key for
   --  SMB 2.1, and with AES-128-CMAC or AES-128-GMAC, as Signing says, and
   --  SMB3_Key for 3.1.1. Only the signature field changes.
   procedure Sign_Packet
     (Packet : in out SMB.Bytes;
      Used : Natural;
      Key : SMB.Bytes;
      Signing : SMB.Core_Negotiate.Signing_Id;
      SMB3_Key : SMB.AES.Key_128;
      Status : out SMB.Core_Status)
   with Pre =>
     Packet'Length <= SMB.Maximum_Frame_Size
     and then Key'Length > 0
     and then Key'Length <= SMB.Maximum_Frame_Size
     and then Used <= Packet'Length
     and then Used >= Header_Length,
     Post =>
       Status = SMB.Ok
       and then
         (for all Index in Packet'Range =>
            (if Index < Packet'First + 48
               or else Index > Packet'First + 63
             then Packet (Index) = Packet'Old (Index)))
       and then SMB.Core_Wire.Encoded_U16 (Packet, 4) =
         SMB.Core_Wire.Encoded_U16 (Packet'Old, 4)
       and then SMB.Core_Wire.Encoded_U16 (Packet, 12) =
         SMB.Core_Wire.Encoded_U16 (Packet'Old, 12)
       and then SMB.Core_Wire.Encoded_U32 (Packet, 16) =
         SMB.Core_Wire.Encoded_U32 (Packet'Old, 16)
       and then SMB.Core_Wire.Encoded_U64 (Packet, 24) =
         SMB.Core_Wire.Encoded_U64 (Packet'Old, 24)
       and then SMB.Core_Wire.Encoded_U32 (Packet, 36) =
         SMB.Core_Wire.Encoded_U32 (Packet'Old, 36)
       and then SMB.Core_Wire.Encoded_U64 (Packet, 40) =
         SMB.Core_Wire.Encoded_U64 (Packet'Old, 40);

   procedure Sign_Packet
     (Packet : in out SMB.Bytes;
      Used : Natural;
      Key : SMB.Bytes;
      Signing : SMB.Core_Negotiate.Signing_Id;
      SMB3_Key : SMB.AES.Key_128;
      Status : out SMB.Core_Status) is
   begin
      case Signing is
         when SMB.Core_Negotiate.HMAC_SHA256 =>
            SMB.Core_Wire.Sign
              (Packet
                 (Packet'First .. Packet'First + (Used - 1)), Key, Status);
         when SMB.Core_Negotiate.AES_CMAC | SMB.Core_Negotiate.AES_GMAC =>
            SMB.Core_Wire.Sign_SMB3
              (Packet
                 (Packet'First .. Packet'First + (Used - 1)), SMB3_Key,
               Signing, Status);
      end case;
   end Sign_Packet;

   procedure Finish
     (Packet : in out SMB.Bytes;
      Used : Natural;
      Expected : SMB.Engine.Request_Expectation;
      Key : SMB.Bytes;
      Signing : SMB.Core_Negotiate.Signing_Id;
      SMB3_Key : SMB.AES.Key_128)
   is
      Status : SMB.Core_Status;
   begin
      Prepare_Header (Packet, Expected, Status);
      pragma Assert (Status = SMB.Ok);
      if Expected.Request_Signed then
         Sign_Packet (Packet, Used, Key, Signing, SMB3_Key, Status);
         pragma Assert (Status = SMB.Ok);
      end if;
   end Finish;
end SMB.Core_Request;
