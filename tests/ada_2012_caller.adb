--  Names every public unit of the library in Ada 2012, GNAT's default and so
--  the mode of a caller's project that asks for no other (smb_tests.gpr
--  compiles this file so). The compiler reads the specs of the units a
--  caller names in the caller's mode, not in smb.gpr's, so a spec that uses
--  Ada 2022 has to say so itself, with pragma Ada_2022. check_sources.py
--  keeps the list complete.
pragma Warnings (Off);  --  The units are named, not used.
with SMB;
with SMB.AES;
with SMB.AES.CCM;
with SMB.AES.CMAC;
with SMB.AES.GCM;
with SMB.Client;
with SMB.Clock;
with SMB.Core_Auth;
with SMB.Core_Client;
with SMB.Core_Clock;
with SMB.Core_Connection;
with SMB.Core_Framing;
with SMB.Core_Negotiate;
with SMB.Core_NTLM;
with SMB.Core_Preauth;
with SMB.Core_Protocol;
with SMB.Core_Query;
with SMB.Core_Request;
with SMB.Core_Resize;
with SMB.Core_Text;
with SMB.Core_Transform;
with SMB.Core_Transport;
with SMB.Core_Wire;
with SMB.Crypto;
with SMB.Engine;
with SMB.Entropy;
with SMB.KDF;
with SMB.NTLM;
with SMB.Spec;
with SMB.Spec.Encoding;
with SMB.Spec.FSCC;
with SMB.Spec.MD4;
with SMB.Spec.MD5;
with SMB.Spec.MD5.Lemmas;
with SMB.Spec.SHA2;
with SMB.Spec.SHA2.Lemmas;
with SMB.Spec.SMB2;
with SMB.Spec.SMB2.Negotiation;
with SMB.Spec.SMB2.Transform;
with SMB.Spec.Unicode;
with SMB.Text;
with SMB.Transport;
with SMB.Wire;

procedure Ada_2012_Caller is
begin
   null;
end Ada_2012_Caller;
