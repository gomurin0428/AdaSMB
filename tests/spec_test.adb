--  The specification packages (SMB.Spec.*) run on their own, on published
--  vectors and on properties that follow from the standards. GNATprove ties
--  the core's code to the specifications; this program ties the
--  specifications to the standards. It uses nothing from the implementation.
--
--  Ghost functions can be called only from ghost code and assertions, so each
--  check is a pragma Assert (checked: this program needs the assertion
--  policy Check), followed by Passed, which counts it.
pragma Assertion_Policy (Assert => Check, Ghost => Check);

with Ada.Strings.UTF_Encoding.Wide_Wide_Strings;
with Ada.Streams;
with Ada.Text_IO;
with GNAT.SHA256;
with GNAT.MD5;
with GNAT.SHA512;
with Interfaces;
with SMB;
with SMB.Spec.Encoding;
with SMB.Spec.FSCC;
with SMB.Spec.SMB2;
with SMB.Spec.SMB2.Negotiation;
with SMB.Spec.MD4;
with SMB.Spec.MD5;
with SMB.Spec.SHA2;
with SMB.Spec.SMB2.Transform;
with SMB.Spec.Unicode;

procedure Spec_Test is
   use type Interfaces.Unsigned_8;
   use type Interfaces.Unsigned_16;
   use type Interfaces.Unsigned_32;
   use type Interfaces.Unsigned_64;

   Checks : Natural := 0;

   procedure Passed is
   begin
      Checks := Checks + 1;
   end Passed;

   --  MS-SMB2 and MS-DTYP: little-endian unsigned integers.
   procedure Test_Encoding is
      package E renames SMB.Spec.Encoding;
      --  The header of the WRITE request in Microsoft's "SMB 3.1.1
      --  Encryption in Windows 10" blog, appendix A.2 (the message
      --  test_suite decrypts): ProtocolId FE 'S' 'M' 'B', StructureSize 64,
      --  CreditCharge 1, Status 0, Command WRITE (9), CreditRequest 1, Flags
      --  SMB2_FLAGS_SIGNED, NextCommand 0, MessageId 5, Reserved 0xFEFF,
      --  TreeId 1, SessionId 0x0000100000000021, Signature 0.
      Header : constant SMB.Bytes :=
        (16#FE#, 16#53#, 16#4D#, 16#42#, 16#40#, 16#00#, 16#01#, 16#00#,
         16#00#, 16#00#, 16#00#, 16#00#, 16#09#, 16#00#, 16#01#, 16#00#,
         16#08#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#05#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#FF#, 16#FE#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#,
         16#21#, 16#00#, 16#00#, 16#00#, 16#00#, 16#10#, 16#00#, 16#00#,
         16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#);
      Shifted : constant SMB.Bytes (100 .. 163) := Header;
      Values : constant array (Positive range <>) of SMB.QWord :=
        (0, 1, 16#FF#, 16#100#, 16#FFFF#, 16#1_0000#, 16#FFFF_FFFF#,
         16#1_0000_0000#, 16#0123_4567_89AB_CDEF#, 16#8000_0000_0000_0000#,
         SMB.QWord'Last);
      Encoded : SMB.Bytes (0 .. 7) with Ghost;

      procedure Encode (Value : SMB.QWord) with Ghost is
      begin
         for Index in Encoded'Range loop
            Encoded (Index) := E.LE_Byte (Value, Index);
         end loop;
      end Encode;
   begin
      pragma Assert (E.LE32 (Header, 0) = 16#424D_53FE#, "ProtocolId");
      Passed;
      pragma Assert (E.LE16 (Header, 4) = 64, "StructureSize");
      Passed;
      pragma Assert (E.LE16 (Header, 6) = 1, "CreditCharge");
      Passed;
      pragma Assert (E.LE32 (Header, 8) = 0, "Status");
      Passed;
      pragma Assert (E.LE16 (Header, 12) = 9, "Command");
      Passed;
      pragma Assert (E.LE16 (Header, 14) = 1, "CreditRequest");
      Passed;
      pragma Assert (E.LE32 (Header, 16) = 8, "Flags");
      Passed;
      pragma Assert (E.LE64 (Header, 24) = 5, "MessageId");
      Passed;
      pragma Assert (E.LE32 (Header, 32) = 16#FEFF#, "Reserved");
      Passed;
      pragma Assert (E.LE32 (Header, 36) = 1, "TreeId");
      Passed;
      pragma Assert
        (E.LE64 (Header, 40) = 16#0000_1000_0000_0021#, "SessionId");
      Passed;
      --  Offsets count from Data'First, whatever it is.
      pragma Assert
        (E.LE16 (Shifted, 4) = 64
         and then E.LE64 (Shifted, 40) = 16#0000_1000_0000_0021#,
         "offsets from Data'First");
      Passed;
      --  LE_Byte is the inverse of LE64, and shorter reads give the low bits.
      for Value of Values loop
         Encode (Value);
         pragma Assert (E.LE64 (Encoded, 0) = Value, "LE_Byte then LE64");
         Passed;
         pragma Assert
           (E.LE32 (Encoded, 0) = SMB.DWord (Value mod 2 ** 32)
            and then E.LE16 (Encoded, 0) = SMB.Word (Value mod 2 ** 16),
            "shorter reads are the low bits");
         Passed;
      end loop;
   end Test_Encoding;
   --  MS-SMB2 2.2.1.2: the SYNC header, on published messages: the WRITE
   --  request and READ response of Microsoft's "SMB 3.1.1 Encryption in
   --  Windows 10" blog (appendix A.2), and SESSION_SETUP messages of its
   --  appendix A.1, whose fields differ where those agree (CreditCharge
   --  and CreditRequest, Status, Flags, a Signature that is not zero); the
   --  same messages as test_suite's. Where no published message has a
   --  value (NextCommand), a published one is changed.
   procedure Test_SMB2_Header is
      package S renames SMB.Spec.SMB2;
      use type S.Sync_Header;
      Write_Request : constant SMB.Bytes :=
        (16#FE#, 16#53#, 16#4D#, 16#42#, 16#40#, 16#00#, 16#01#, 16#00#,
         16#00#, 16#00#, 16#00#, 16#00#, 16#09#, 16#00#, 16#01#, 16#00#,
         16#08#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#05#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#FF#, 16#FE#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#,
         16#21#, 16#00#, 16#00#, 16#00#, 16#00#, 16#10#, 16#00#, 16#00#,
         16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         --  The start of the WRITE request's body: StructureSize 49.
         16#31#, 16#00#);
      Read_Response : constant SMB.Bytes (1000 .. 1063) :=
        (16#FE#, 16#53#, 16#4D#, 16#42#, 16#40#, 16#00#, 16#01#, 16#00#,
         16#00#, 16#00#, 16#00#, 16#00#, 16#08#, 16#00#, 16#01#, 16#00#,
         16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#06#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#FF#, 16#FE#, 16#00#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#,
         16#21#, 16#00#, 16#00#, 16#00#, 16#00#, 16#10#, 16#00#, 16#00#,
         16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#);
      --  The first SESSION_SETUP request: CreditRequest 0x80.
      Setup_Request : constant SMB.Bytes :=
        (16#FE#, 16#53#, 16#4D#, 16#42#, 16#40#, 16#00#, 16#01#, 16#00#,
         16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#80#, 16#00#,
         16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#FF#, 16#FE#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#);
      --  The first SESSION_SETUP response: Status
      --  STATUS_MORE_PROCESSING_REQUIRED.
      Setup_Response_1 : constant SMB.Bytes :=
        (16#FE#, 16#53#, 16#4D#, 16#42#, 16#40#, 16#00#, 16#01#, 16#00#,
         16#16#, 16#00#, 16#00#, 16#C0#, 16#01#, 16#00#, 16#01#, 16#00#,
         16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#01#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#FF#, 16#FE#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#25#, 16#00#, 16#00#, 16#00#, 16#00#, 16#10#, 16#00#, 16#00#,
         16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#);
      --  The final SESSION_SETUP response, signed: Flags
      --  SERVER_TO_REDIR | SIGNED and its Signature.
      Setup_Response_2 : constant SMB.Bytes :=
        (16#FE#, 16#53#, 16#4D#, 16#42#, 16#40#, 16#00#, 16#01#, 16#00#,
         16#00#, 16#00#, 16#00#, 16#00#, 16#01#, 16#00#, 16#80#, 16#00#,
         16#09#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#02#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#FF#, 16#FE#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
         16#25#, 16#00#, 16#00#, 16#00#, 16#00#, 16#10#, 16#00#, 16#00#,
         16#6B#, 16#85#, 16#A4#, 16#51#, 16#9A#, 16#0F#, 16#3E#, 16#EA#,
         16#35#, 16#BA#, 16#94#, 16#6D#, 16#D3#, 16#AF#, 16#E6#, 16#B8#);
      Setup_Request_Header : constant S.Sync_Header :=
        (Credit_Charge => 1, Status => 0, Command => S.Session_Setup,
         Credits => 16#80#, Flags => 0, Next_Command => 0, Message_Id => 1,
         Reserved => 16#FEFF#, Tree_Id => 0, Session_Id => 0,
         Signature => (others => 0))
      with Ghost;
      Setup_Response_1_Header : constant S.Sync_Header :=
        (Setup_Request_Header with delta
           Status => 16#C000_0016#, Credits => 1,
           Flags => S.Flags_Server_To_Redir,
           Session_Id => 16#0000_1000_0000_0025#)
      with Ghost;
      Setup_Response_2_Header : constant S.Sync_Header :=
        (Setup_Request_Header with delta
           Flags => S.Flags_Server_To_Redir + S.Flags_Signed,
           Message_Id => 2, Session_Id => 16#0000_1000_0000_0025#,
           Signature =>
             (16#6B#, 16#85#, 16#A4#, 16#51#, 16#9A#, 16#0F#, 16#3E#, 16#EA#,
              16#35#, 16#BA#, 16#94#, 16#6D#, 16#D3#, 16#AF#, 16#E6#, 16#B8#))
      with Ghost;
      Write_Header : constant S.Sync_Header :=
        (Credit_Charge => 1, Status => 0, Command => S.Write, Credits => 1,
         Flags => S.Flags_Signed, Next_Command => 0, Message_Id => 5,
         Reserved => 16#FEFF#, Tree_Id => 1,
         Session_Id => 16#0000_1000_0000_0021#, Signature => (others => 0))
      with Ghost;
      Read_Header : constant S.Sync_Header :=
        (Write_Header with delta
           Command => S.Read, Flags => S.Flags_Server_To_Redir,
           Message_Id => 6)
      with Ghost;
   begin
      pragma Assert (S.Is_Sync_Header (Write_Request, Write_Header),
                     "the WRITE request's header");
      Passed;
      pragma Assert (S.Is_Sync_Header (Read_Response, Read_Header),
                     "the READ response's header, at other bounds");
      Passed;
      pragma Assert
        (S.Is_Sync_Header (Setup_Request, Setup_Request_Header),
         "the first SESSION_SETUP request's header");
      Passed;
      pragma Assert
        (S.Is_Sync_Header (Setup_Response_1, Setup_Response_1_Header),
         "the first SESSION_SETUP response's header");
      Passed;
      pragma Assert
        (S.Is_Sync_Header (Setup_Response_2, Setup_Response_2_Header),
         "the signed SESSION_SETUP response's header");
      Passed;
      --  NextCommand, which no published message here sets: the WRITE
      --  request as the first of a compound whose next request is 0x70
      --  bytes on.
      declare
         Compounded : SMB.Bytes := Write_Request;
      begin
         Compounded (Compounded'First + 20) := 16#70#;
         pragma Assert
           (S.Is_Sync_Header
              (Compounded, (Write_Header with delta Next_Command => 16#70#))
            and then not S.Is_Sync_Header (Compounded, Write_Header),
            "NextCommand");
         Passed;
      end;
      --  ProtocolId and StructureSize are part of the header.
      declare
         Changed : SMB.Bytes := Write_Request;
      begin
         Changed (Changed'First + 3) := 16#43#;
         pragma Assert (not S.Is_Sync_Header (Changed, Write_Header),
                        "ProtocolId");
         Passed;
         Changed := Write_Request;
         Changed (Changed'First + 4) := 16#41#;
         pragma Assert (not S.Is_Sync_Header (Changed, Write_Header),
                        "StructureSize");
         Passed;
      end;
      --  Each value of the record is matched against its own field: a
      --  change to any one value no longer matches.
      pragma Assert
        (not S.Is_Sync_Header
           (Write_Request, (Write_Header with delta Credit_Charge => 2))
         and then not S.Is_Sync_Header
           (Write_Request, (Write_Header with delta Status => 1))
         and then not S.Is_Sync_Header
           (Write_Request, (Write_Header with delta Command => S.Read))
         and then not S.Is_Sync_Header
           (Write_Request, (Write_Header with delta Credits => 2))
         and then not S.Is_Sync_Header
           (Write_Request, (Write_Header with delta Flags => 0))
         and then not S.Is_Sync_Header
           (Write_Request, (Write_Header with delta Next_Command => 64))
         and then not S.Is_Sync_Header
           (Write_Request, (Write_Header with delta Message_Id => 2 ** 32 + 5))
         and then not S.Is_Sync_Header
           (Write_Request, (Write_Header with delta Reserved => 0))
         and then not S.Is_Sync_Header
           (Write_Request, (Write_Header with delta Tree_Id => 2))
         and then not S.Is_Sync_Header
           (Write_Request, (Write_Header with delta Session_Id => 16#21#))
         and then not S.Is_Sync_Header
           (Write_Request,
            (Write_Header with delta Signature => (15 => 1, others => 0))),
         "each field");
      Passed;
      --  A header needs all 64 bytes.
      pragma Assert
        (not S.Is_Sync_Header
           (Write_Request (Write_Request'First .. Write_Request'First + 62),
            Write_Header),
         "63 bytes");
      Passed;
      --  The command codes and flags of 2.2.1.2's tables.
      pragma Assert
        (S.Negotiate = 0 and then S.Session_Setup = 1 and then S.Logoff = 2
         and then S.Tree_Connect = 3 and then S.Tree_Disconnect = 4
         and then S.Create = 5 and then S.Close = 6 and then S.Flush = 7
         and then S.Read = 8 and then S.Write = 9 and then S.Lock = 16#A#
         and then S.Ioctl = 16#B# and then S.Cancel = 16#C#
         and then S.Echo = 16#D# and then S.Query_Directory = 16#E#
         and then S.Change_Notify = 16#F# and then S.Query_Info = 16#10#
         and then S.Set_Info = 16#11# and then S.Oplock_Break = 16#12#,
         "command codes");
      Passed;
      pragma Assert
        (S.Flags_Server_To_Redir = 16#0000_0001#
         and then S.Flags_Async_Command = 16#0000_0002#
         and then S.Flags_Related_Operations = 16#0000_0004#
         and then S.Flags_Signed = 16#0000_0008#
         and then S.Flags_Priority_Mask = 16#0000_0070#
         and then S.Flags_DFS_Operations = 16#1000_0000#
         and then S.Flags_Replay_Operation = 16#2000_0000#,
         "flags");
      Passed;
      --  A client's own request: no status, NextCommand or Reserved, and
      --  the Signature zero until signing fills it in.
      pragma Assert
        (S.Request_Header
           (Command => S.Write, Credit_Charge => 1, Credit_Request => 1,
            Flags => S.Flags_Signed, Message_Id => 5, Tree_Id => 1,
            Session_Id => 16#0000_1000_0000_0021#)
         = (Write_Header with delta Reserved => 0)
         and then
           S.Request_Header
             (Command => S.Session_Setup, Credit_Charge => 1,
              Credit_Request => 16#80#, Flags => 0, Message_Id => 1,
              Tree_Id => 0, Session_Id => 0)
         = (Setup_Request_Header with delta Reserved => 0),
         "Request_Header");
      Passed;
   end Test_SMB2_Header;
   --  MS-SMB2 2.2.15, 2.2.19 and 2.2.21: the CLOSE, READ and WRITE
   --  requests. The READ and WRITE are the bodies of the blog's A.2
   --  messages above (test_suite decrypts them); where their fields are all
   --  zero, a READ with every field set tells the fields apart, and a CLOSE,
   --  of which no message is published here, is built from the layout.
   procedure Test_SMB2_Transfer is
      package S renames SMB.Spec.SMB2;
      use type SMB.Bytes;
      File_Id : constant SMB.Bytes (0 .. 15) :=
        (16#05#, 16#00#, 16#00#, 16#00#, 16#04#, 16#00#, 16#00#, 16#00#,
         16#01#, 16#00#, 16#00#, 16#00#, 16#04#, 16#00#, 16#00#, 16#00#);
      Read_Body : constant SMB.Bytes :=
        (16#31#, 16#00#, 16#00#, 16#00#, 16#17#, 16#00#, 16#00#, 16#00#,
         16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#)
        & File_Id
        & (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
           16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
           16#00#);
      Payload : constant SMB.Bytes :=
        (16#53#, 16#6D#, 16#62#, 16#33#, 16#20#, 16#65#, 16#6E#, 16#63#,
         16#72#, 16#79#, 16#70#, 16#74#, 16#69#, 16#6F#, 16#6E#, 16#20#,
         16#74#, 16#65#, 16#73#, 16#74#, 16#69#, 16#6E#, 16#67#);
      Write_Body : constant SMB.Bytes :=
        (16#31#, 16#00#, 16#70#, 16#00#, 16#17#, 16#00#, 16#00#, 16#00#,
         16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#)
        & File_Id
        & (16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
           16#70#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#)
        & Payload;
      --  Every READ field set, each to a value of its own whose bytes all
      --  differ, so that a field read at the wrong offset or width differs.
      Full_Read : constant SMB.Bytes (10 .. 58) :=
        (16#31#, 16#00#, 16#50#, 16#01#, 16#04#, 16#03#, 16#02#, 16#01#,
         16#08#, 16#07#, 16#06#, 16#05#, 16#04#, 16#03#, 16#02#, 16#01#)
        & File_Id
        & (16#14#, 16#13#, 16#12#, 16#11#, 16#24#, 16#23#, 16#22#, 16#21#,
           16#34#, 16#33#, 16#32#, 16#31#, 16#42#, 16#41#, 16#52#, 16#51#,
           16#AA#);
      --  The same for WRITE, with its data 8 bytes after the fields
      --  (DataOffset 120), the gap zero.
      Full_Write : constant SMB.Bytes (100 .. 158) :=
        (16#31#, 16#00#, 16#78#, 16#00#, 16#03#, 16#00#, 16#00#, 16#00#,
         16#18#, 16#17#, 16#16#, 16#15#, 16#14#, 16#13#, 16#12#, 16#11#)
        & File_Id
        & (16#24#, 16#23#, 16#22#, 16#21#, 16#34#, 16#33#, 16#32#, 16#31#,
           16#42#, 16#41#, 16#52#, 16#51#, 16#64#, 16#63#, 16#62#, 16#61#,
           0, 0, 0, 0, 0, 0, 0, 0,
           16#AA#, 16#BB#, 16#CC#);
      Full_Payload : constant SMB.Bytes := (16#AA#, 16#BB#, 16#CC#);
      Close_Body : constant SMB.Bytes :=
        (16#18#, 16#00#, 16#02#, 16#01#, 16#00#, 16#00#, 16#00#, 16#00#)
        & File_Id;
      --  The blog's client sends the READ's Padding as 0, not the 0x50 that
      --  MS-SMB2 3.2.4.6 recommends, and a WRITE's WriteChannelInfoOffset as
      --  112, where this client sends 0x50 and 0.
      Blog_Read : constant S.Read_Request :=
        (S.Client_Read (File_Id, 0, 23) with delta Padding => 0)
      with Ghost;
      Blog_Write : constant S.Write_Request :=
        (S.Client_Write (File_Id, 0, 23)
         with delta Write_Channel_Info_Offset => 112)
      with Ghost;
      Full_Read_Request : constant S.Read_Request :=
        (Padding => 16#50#, Flags => 1, Length => 16#0102_0304#,
         Offset => 16#0102_0304_0506_0708#, File_Id => File_Id,
         Minimum_Count => 16#1112_1314#, Channel => 16#2122_2324#,
         Remaining_Bytes => 16#3132_3334#,
         Read_Channel_Info_Offset => 16#4142#,
         Read_Channel_Info_Length => 16#5152#, Buffer => 16#AA#)
      with Ghost;
      Full_Write_Request : constant S.Write_Request :=
        (Data_Offset => 120, Length => 3,
         Offset => 16#1112_1314_1516_1718#, File_Id => File_Id,
         Channel => 16#2122_2324#, Remaining_Bytes => 16#3132_3334#,
         Write_Channel_Info_Offset => 16#4142#,
         Write_Channel_Info_Length => 16#5152#, Flags => 16#6162_6364#)
      with Ghost;
      Full_Close_Request : constant S.Close_Request :=
        (Flags => 16#0102#, File_Id => File_Id)
      with Ghost;
   begin
      pragma Assert (S.Is_Read_Request (Read_Body, Blog_Read),
                     "the blog's READ request");
      Passed;
      pragma Assert
        (not S.Is_Read_Request (Read_Body, S.Client_Read (File_Id, 0, 23))
         and then S.Client_Read (File_Id, 0, 23).Padding = 16#50#
         and then S.Client_Read (File_Id, 0, 23).Buffer = 0,
         "this client's READ: Padding 0x50, Buffer byte 0");
      Passed;
      pragma Assert (S.Is_Read_Request (Full_Read, Full_Read_Request),
                     "a READ with every field set, at other bounds");
      Passed;
      pragma Assert
        (not S.Is_Read_Request
           (Full_Read, (Full_Read_Request with delta Padding => 16#51#))
         and then not S.Is_Read_Request
           (Full_Read, (Full_Read_Request with delta Flags => 0))
         and then not S.Is_Read_Request
           (Full_Read, (Full_Read_Request with delta Length => 1))
         and then not S.Is_Read_Request
           (Full_Read, (Full_Read_Request with delta Offset => 16#0708#))
         and then not S.Is_Read_Request
           (Full_Read,
            (Full_Read_Request with delta
               File_Id => (15 => 5, others => 0)))
         and then not S.Is_Read_Request
           (Full_Read, (Full_Read_Request with delta Minimum_Count => 3))
         and then not S.Is_Read_Request
           (Full_Read, (Full_Read_Request with delta Channel => 0))
         and then not S.Is_Read_Request
           (Full_Read, (Full_Read_Request with delta Remaining_Bytes => 1))
         and then not S.Is_Read_Request
           (Full_Read,
            (Full_Read_Request with delta Read_Channel_Info_Offset => 16#4152#))
         and then not S.Is_Read_Request
           (Full_Read,
            (Full_Read_Request with delta Read_Channel_Info_Length => 16#4142#))
         and then not S.Is_Read_Request
           (Full_Read (10 .. 57), Full_Read_Request),
         "each READ field");
      Passed;
      pragma Assert
        (S.Is_Write_Request (Full_Write, Full_Write_Request, Full_Payload),
         "a WRITE with every field set, its data after a gap");
      Passed;
      pragma Assert
        (S.Is_Close_Request (Close_Body, Full_Close_Request),
         "a CLOSE with Flags set");
      Passed;
      --  Every byte is fixed: changing any one breaks the match. A field
      --  read at another offset or width, a check left out, the gap or the
      --  data read elsewhere, all fail here.
      for Index in Full_Read'Range loop
         declare
            Changed : SMB.Bytes := Full_Read;
         begin
            Changed (Index) := Changed (Index) xor 16#01#;
            pragma Assert
              (not S.Is_Read_Request (Changed, Full_Read_Request),
               "every READ byte");
         end;
      end loop;
      Passed;
      for Index in Full_Write'Range loop
         declare
            Changed : SMB.Bytes := Full_Write;
         begin
            Changed (Index) := Changed (Index) xor 16#01#;
            pragma Assert
              (not S.Is_Write_Request
                 (Changed, Full_Write_Request, Full_Payload),
               "every WRITE byte");
         end;
      end loop;
      Passed;
      for Index in Close_Body'Range loop
         declare
            Changed : SMB.Bytes := Close_Body;
         begin
            Changed (Index) := Changed (Index) xor 16#01#;
            pragma Assert
              (not S.Is_Close_Request (Changed, Full_Close_Request),
               "every CLOSE byte");
         end;
      end loop;
      Passed;
      --  The data starts after the fields, never inside them.
      pragma Assert
        (not S.Is_Write_Request
           (Write_Body (0 .. 47) & Payload,
            (Blog_Write with delta Data_Offset => 64 + 40),
            Write_Body (40 .. 47) & Payload),
         "data inside the fields");
      Passed;
      pragma Assert (S.Is_Write_Request (Write_Body, Blog_Write, Payload),
                     "the blog's WRITE request");
      Passed;
      pragma Assert
        (S.Is_Write_Fields (Write_Body, Blog_Write)
         and then not S.Is_Write_Request
           (Write_Body, S.Client_Write (File_Id, 0, 23), Payload)
         and then not S.Is_Write_Request
           (Write_Body, Blog_Write, Payload (1 .. 22))
         and then not S.Is_Write_Request
           (Write_Body, (Blog_Write with delta Data_Offset => 113), Payload)
         and then not S.Is_Write_Request
           (Write_Body, (Blog_Write with delta Length => 22), Payload)
         and then not S.Is_Write_Request
           (Write_Body, (Blog_Write with delta Offset => 1), Payload)
         and then not S.Is_Write_Request
           (Write_Body, (Blog_Write with delta Flags => 1), Payload),
         "the WRITE's fields and data");
      Passed;
      pragma Assert
        (S.Close_Flag_Postquery_Attrib = 1
         and then not S.Is_Close_Request
           (Close_Body,
            (Flags => S.Close_Flag_Postquery_Attrib, File_Id => File_Id))
         and then not S.Is_Close_Request
           (Close_Body (Close_Body'First .. Close_Body'Last - 1),
            Full_Close_Request),
         "a CLOSE request");
      Passed;
      pragma Assert
        (S.Read_Request_Size = 49 and then S.Write_Request_Size = 49
         and then S.Close_Request_Size = 24
         and then S.Client_Write (File_Id, 0, 0).Data_Offset = 112,
         "structure sizes");
      Passed;
   end Test_SMB2_Transfer;
   --  MS-SMB2 2.2.5, 2.2.9, 2.2.7 and 2.2.11: SESSION_SETUP, TREE_CONNECT,
   --  LOGOFF and TREE_DISCONNECT. The SESSION_SETUP is the first request of
   --  the blog's A.1 (test_suite's A1_Setup_Request_1); the TREE_CONNECT is
   --  MS-SMB2 4.1's, to \\smb2server\IPC$, which the standard gives field by
   --  field; LOGOFF is 4.7's. Requests whose fields all hold distinct
   --  multi-byte values, every byte flipped in turn, fix every byte.
   procedure Test_SMB2_Session is
      package S renames SMB.Spec.SMB2;
      use type SMB.Bytes;
      use type S.Session_Setup_Request;
      Token : constant SMB.Bytes :=
        (16#60#, 16#48#, 16#06#, 16#06#, 16#2B#, 16#06#, 16#01#, 16#05#,
        16#05#, 16#02#, 16#A0#, 16#3E#, 16#30#, 16#3C#, 16#A0#, 16#0E#,
        16#30#, 16#0C#, 16#06#, 16#0A#, 16#2B#, 16#06#, 16#01#, 16#04#,
        16#01#, 16#82#, 16#37#, 16#02#, 16#02#, 16#0A#, 16#A2#, 16#2A#,
        16#04#, 16#28#, 16#4E#, 16#54#, 16#4C#, 16#4D#, 16#53#, 16#53#,
        16#50#, 16#00#, 16#01#, 16#00#, 16#00#, 16#00#, 16#97#, 16#82#,
        16#08#, 16#E2#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
        16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
        16#00#, 16#00#, 16#06#, 16#03#, 16#80#, 16#25#, 16#00#, 16#00#,
        16#00#, 16#0F#);
      Setup_Body : constant SMB.Bytes :=
        (16#19#, 16#00#, 16#00#, 16#01#, 16#01#, 16#00#, 16#00#, 16#00#,
        16#00#, 16#00#, 16#00#, 16#00#, 16#58#, 16#00#, 16#4A#, 16#00#,
        16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#)
        & Token;
      Path : constant SMB.Bytes :=
        (16#5C#, 16#00#, 16#5C#, 16#00#, 16#73#, 16#00#, 16#6D#, 16#00#,
        16#62#, 16#00#, 16#32#, 16#00#, 16#73#, 16#00#, 16#65#, 16#00#,
        16#72#, 16#00#, 16#76#, 16#00#, 16#65#, 16#00#, 16#72#, 16#00#,
        16#5C#, 16#00#, 16#49#, 16#00#, 16#50#, 16#00#, 16#43#, 16#00#,
        16#24#, 16#00#);
      Tree_Body : constant SMB.Bytes (200 .. 207) :=
        (16#09#, 16#00#, 16#00#, 16#00#, 16#48#, 16#00#, 16#22#, 16#00#);
      Logoff_Body : constant SMB.Bytes := (16#04#, 16#00#, 16#00#, 16#00#);
      --  SecurityBufferOffset 92 leaves 4 bytes between the fields and the
      --  token; PathOffset 76 leaves 4 before the path.
      Full_Setup : constant SMB.Bytes (300 .. 330) :=
        (16#19#, 16#00#, 16#81#, 16#42#, 16#14#, 16#13#, 16#12#, 16#11#,
        16#24#, 16#23#, 16#22#, 16#21#, 16#5C#, 16#00#, 16#03#, 16#00#,
        16#38#, 16#37#, 16#36#, 16#35#, 16#34#, 16#33#, 16#32#, 16#31#)
        & (16#00#, 16#00#, 16#00#, 16#00#)
        & (16#AA#, 16#BB#, 16#CC#);
      Full_Token : constant SMB.Bytes := (16#AA#, 16#BB#, 16#CC#);
      Full_Tree : constant SMB.Bytes :=
        (16#09#, 16#00#, 16#52#, 16#51#, 16#4C#, 16#00#, 16#04#, 16#00#)
        & (16#00#, 16#00#, 16#00#, 16#00#)
        & (16#41#, 16#00#, 16#42#, 16#00#);
      Full_Path : constant SMB.Bytes := (16#41#, 16#00#, 16#42#, 16#00#);
      Blog_Setup : constant S.Session_Setup_Request :=
        (Flags => 0, Security_Mode => S.Negotiate_Signing_Enabled,
         Capabilities => 1, Channel => 0, Security_Buffer_Offset => 88,
         Security_Buffer_Length => 16#4A#, Previous_Session_Id => 0)
      with Ghost;
      Full_Setup_Request : constant S.Session_Setup_Request :=
        (Flags => 16#81#, Security_Mode => 16#42#,
         Capabilities => 16#1112_1314#, Channel => 16#2122_2324#,
         Security_Buffer_Offset => 92, Security_Buffer_Length => 3,
         Previous_Session_Id => 16#3132_3334_3536_3738#)
      with Ghost;
      Full_Tree_Request : constant S.Tree_Connect_Request :=
        (Flags => 16#5152#, Path_Offset => 76, Path_Length => 4)
      with Ghost;
   begin
      pragma Assert
        (S.Is_Session_Setup_Request (Setup_Body, Blog_Setup, Token)
         and then not S.Is_Session_Setup_Request
           (Setup_Body, S.Client_Session_Setup (16#4A#), Token),
         "the blog's SESSION_SETUP request");
      Passed;
      --  This client: signing required and enabled, no DFS, the token at 88.
      pragma Assert
        (S.Client_Session_Setup (16#4A#)
         = (Blog_Setup with delta
              Security_Mode =>
                S.Negotiate_Signing_Enabled + S.Negotiate_Signing_Required,
              Capabilities => 0),
         "this client's SESSION_SETUP");
      Passed;
      pragma Assert
        (S.Is_Tree_Connect_Request
           (Tree_Body & Path, S.Client_Tree_Connect (34), Path)
         and then not S.Is_Tree_Connect_Request
           (Tree_Body & Path, S.Client_Tree_Connect (34),
            Path (Path'First .. Path'Last - 2)),
         "MS-SMB2 4.1's TREE_CONNECT request");
      Passed;
      pragma Assert
        (S.Is_Logoff_Request (Logoff_Body)
         and then S.Is_Tree_Disconnect_Request (Logoff_Body)
         and then not S.Is_Logoff_Request
           (Logoff_Body (Logoff_Body'First .. Logoff_Body'Last - 1)),
         "MS-SMB2 4.7's LOGOFF request");
      Passed;
      pragma Assert
        (S.Is_Session_Setup_Request (Full_Setup, Full_Setup_Request, Full_Token)
         and then S.Is_Tree_Connect_Request
           (Full_Tree, Full_Tree_Request, Full_Path),
         "requests with every field set");
      Passed;
      --  SecurityBufferLength is the token's length, and an offset never
      --  points into the fields.
      declare
         Overlap : SMB.Bytes := Full_Setup;
         Tree_Overlap : SMB.Bytes := Full_Tree;
      begin
         Overlap (Overlap'First + 12) := 16#50#;
         Tree_Overlap (Tree_Overlap'First + 4) := 16#42#;
         pragma Assert
           (not S.Is_Session_Setup_Request
              (Setup_Body, Blog_Setup, Token (Token'First .. Token'Last - 1))
            and then not S.Is_Session_Setup_Request
              (Overlap,
               (Full_Setup_Request with delta Security_Buffer_Offset => 80),
               SMB.Bytes'(16#38#, 16#37#, 16#36#))
            and then not S.Is_Tree_Connect_Request
              (Tree_Overlap,
               (Full_Tree_Request with delta Path_Offset => 66),
               SMB.Bytes'(16#52#, 16#51#, 16#42#, 16#00#)),
            "SecurityBufferLength, and offsets into the fields");
      end;
      Passed;
      for Index in Full_Setup'Range loop
         declare
            Changed : SMB.Bytes := Full_Setup;
         begin
            Changed (Index) := Changed (Index) xor 16#01#;
            --  The 4 bytes before the token are not part of the request.
            pragma Assert
              (Index in Full_Setup'First + 24 .. Full_Setup'First + 27
               or else not S.Is_Session_Setup_Request
                 (Changed, Full_Setup_Request, Full_Token),
               "every SESSION_SETUP byte");
         end;
      end loop;
      Passed;
      for Index in Full_Tree'Range loop
         declare
            Changed : SMB.Bytes := Full_Tree;
         begin
            Changed (Index) := Changed (Index) xor 16#01#;
            pragma Assert
              (Index in Full_Tree'First + 8 .. Full_Tree'First + 11
               or else not S.Is_Tree_Connect_Request
                 (Changed, Full_Tree_Request, Full_Path),
               "every TREE_CONNECT byte");
         end;
      end loop;
      Passed;
      for Index in Logoff_Body'Range loop
         declare
            Changed : SMB.Bytes := Logoff_Body;
         begin
            Changed (Index) := Changed (Index) xor 16#01#;
            pragma Assert
              (not S.Is_Logoff_Request (Changed)
               and then not S.Is_Tree_Disconnect_Request (Changed),
               "every LOGOFF byte");
         end;
      end loop;
      Passed;
      pragma Assert
        (S.Session_Setup_Request_Size = 25 and then S.Tree_Connect_Request_Size = 9
         and then S.Logoff_Request_Size = 4
         and then S.Tree_Disconnect_Request_Size = 4
         and then S.Negotiate_Signing_Enabled = 1
         and then S.Negotiate_Signing_Required = 2,
         "structure sizes and security modes");
      Passed;
   end Test_SMB2_Session;
   --  MS-SMB2 2.2.13 and 2.2.33: CREATE and QUERY_DIRECTORY. No message is
   --  published here for either, so the vectors are built from the layout,
   --  every field a distinct multi-byte value, the name and the pattern
   --  after a 4-byte gap; every byte flipped in turn (but the gap's) breaks
   --  the match.
   procedure Test_SMB2_Create is
      package S renames SMB.Spec.SMB2;
      use type SMB.Bytes;
      use type S.Create_Request;
      use type S.Query_Directory_Request;
      File_Id : constant SMB.Bytes (0 .. 15) :=
        (16#05#, 16#00#, 16#00#, 16#00#, 16#04#, 16#00#, 16#00#, 16#00#,
        16#01#, 16#00#, 16#00#, 16#00#, 16#04#, 16#00#, 16#00#, 16#00#);
      Name : constant SMB.Bytes := (16#41#, 16#00#, 16#42#, 16#00#);
      Full_Create : constant SMB.Bytes (400 .. 467) :=
        (16#39#, 16#00#, 16#81#, 16#42#, 16#14#, 16#13#, 16#12#, 16#11#,
        16#28#, 16#27#, 16#26#, 16#25#, 16#24#, 16#23#, 16#22#, 16#21#,
        16#38#, 16#37#, 16#36#, 16#35#, 16#34#, 16#33#, 16#32#, 16#31#,
        16#44#, 16#43#, 16#42#, 16#41#, 16#54#, 16#53#, 16#52#, 16#51#,
        16#64#, 16#63#, 16#62#, 16#61#, 16#74#, 16#73#, 16#72#, 16#71#,
        16#84#, 16#83#, 16#82#, 16#81#, 16#80#, 16#00#, 16#04#, 16#00#,
        16#94#, 16#93#, 16#92#, 16#91#, 16#A4#, 16#A3#, 16#A2#, 16#A1#)
        & (0, 0, 0, 0, 0, 0, 0, 0) & Name;
      Full_Query : constant SMB.Bytes :=
        (16#21#, 16#00#, 16#26#, 16#05#, 16#14#, 16#13#, 16#12#, 16#11#,
        16#05#, 16#00#, 16#00#, 16#00#, 16#04#, 16#00#, 16#00#, 16#00#,
        16#01#, 16#00#, 16#00#, 16#00#, 16#04#, 16#00#, 16#00#, 16#00#,
        16#64#, 16#00#, 16#02#, 16#00#, 16#24#, 16#23#, 16#22#, 16#21#)
        & (0, 0, 0, 0) & (16#2A#, 16#00#);
      Full_Create_Request : constant S.Create_Request :=
        (Security_Flags => 16#81#, Requested_Oplock_Level => 16#42#,
         Impersonation_Level => 16#1112_1314#,
         Smb_Create_Flags => 16#2122_2324_2526_2728#,
         Reserved => 16#3132_3334_3536_3738#,
         Desired_Access => 16#4142_4344#, File_Attributes => 16#5152_5354#,
         Share_Access => 16#6162_6364#, Create_Disposition => 16#7172_7374#,
         Create_Options => 16#8182_8384#, Name_Offset => 128,
         Name_Length => 4, Create_Contexts_Offset => 16#9192_9394#,
         Create_Contexts_Length => 16#A1A2_A3A4#)
      with Ghost;
      Full_Query_Request : constant S.Query_Directory_Request :=
        (File_Information_Class => 16#26#, Flags => 16#05#,
         File_Index => 16#1112_1314#, File_Id => File_Id,
         File_Name_Offset => 100, File_Name_Length => 2,
         Output_Buffer_Length => 16#2122_2324#)
      with Ghost;
   begin
      pragma Assert
        (S.Is_Create_Request (Full_Create, Full_Create_Request, Name)
         and then S.Is_Query_Directory_Request
           (Full_Query, Full_Query_Request, S.Every_Name),
         "CREATE and QUERY_DIRECTORY with every field set");
      Passed;
      for Index in Full_Create'Range loop
         declare
            Changed : SMB.Bytes := Full_Create;
         begin
            Changed (Index) := Changed (Index) xor 16#01#;
            pragma Assert
              (Index in Full_Create'First + 56 .. Full_Create'First + 63
               or else not S.Is_Create_Request
                 (Changed, Full_Create_Request, Name),
               "every CREATE byte");
         end;
      end loop;
      Passed;
      for Index in Full_Query'Range loop
         declare
            Changed : SMB.Bytes := Full_Query;
         begin
            Changed (Index) := Changed (Index) xor 16#01#;
            pragma Assert
              (Index in Full_Query'First + 32 .. Full_Query'First + 35
               or else not S.Is_Query_Directory_Request
                 (Changed, Full_Query_Request, S.Every_Name),
               "every QUERY_DIRECTORY byte");
         end;
      end loop;
      Passed;
      --  NameLength and FileNameLength are the lengths of what follows; an
      --  offset into the fields is refused even when the data says so and
      --  the bytes there are the name; the name is 8-byte aligned; Buffer
      --  has at least one byte; with no pattern, FileNameOffset and
      --  FileNameLength are 0.
      declare
         Create_Overlap : SMB.Bytes := Full_Create;
         Unaligned : SMB.Bytes := Full_Create;
         Query_Overlap : SMB.Bytes := Full_Query;
         No_Pattern : SMB.Bytes := Full_Query (Full_Query'First .. Full_Query'First + 31);
         Short_Create : SMB.Bytes :=
           Full_Create (Full_Create'First .. Full_Create'First + 55);
         Empty : constant SMB.Bytes (1 .. 0) := (others => 0);
      begin
         Create_Overlap (Create_Overlap'First + 44) := 16#70#;
         Unaligned (Unaligned'First + 44) := 16#84#;
         Query_Overlap (Query_Overlap'First + 24) := 16#5C#;
         No_Pattern (No_Pattern'First + 24) := 0;
         No_Pattern (No_Pattern'First + 26) := 0;
         Short_Create (Short_Create'First + 44) := 16#78#;
         Short_Create (Short_Create'First + 46) := 0;
         pragma Assert
           (not S.Is_Create_Request
              (Full_Create, Full_Create_Request,
               Name (Name'First .. Name'Last - 2))
            and then not S.Is_Create_Request
              (Create_Overlap,
               (Full_Create_Request with delta Name_Offset => 112),
               SMB.Bytes'(16#94#, 16#93#, 16#92#, 16#91#))
            and then not S.Is_Create_Request
              (Unaligned, (Full_Create_Request with delta Name_Offset => 132),
               SMB.Bytes'(0, 0, 0, 0))
            and then S.Is_Create_Request
              (Short_Create & (0 => 0),
               (Full_Create_Request with delta
                  Name_Offset => 120, Name_Length => 0), Empty)
            and then not S.Is_Create_Request
              (Short_Create,
               (Full_Create_Request with delta
                  Name_Offset => 120, Name_Length => 0), Empty)
            and then not S.Is_Query_Directory_Request
              (Full_Query & (0, 0), Full_Query_Request,
               SMB.Bytes'(16#2A#, 16#00#, 0, 0))
            and then not S.Is_Query_Directory_Request
              (Query_Overlap,
               (Full_Query_Request with delta File_Name_Offset => 92),
               SMB.Bytes'(16#24#, 16#23#))
            and then S.Is_Query_Directory_Request
              (No_Pattern,
               (Full_Query_Request with delta
                  File_Name_Offset => 0, File_Name_Length => 0), Empty)
            and then not S.Is_Query_Directory_Request
              (Full_Query (Full_Query'First .. Full_Query'First + 31),
               (Full_Query_Request with delta File_Name_Length => 0), Empty),
            "lengths, offsets into the fields, alignment, empty parts");
      end;
      Passed;
      --  This client's CREATE: a file and a directory.
      pragma Assert
        (S.Client_Create (16#0012_0089#, S.File_Open_If, False, 4)
         = (Security_Flags => 0, Requested_Oplock_Level => S.Oplock_Level_None,
            Impersonation_Level => S.Impersonation, Smb_Create_Flags => 0,
            Reserved => 0, Desired_Access => 16#0012_0089#,
            File_Attributes => 0, Share_Access => 7,
            Create_Disposition => 3, Create_Options => 16#40#,
            Name_Offset => 120, Name_Length => 4,
            Create_Contexts_Offset => 0, Create_Contexts_Length => 0)
         and then S.Client_Create (16#0010_0080#, S.File_Create, True, 6)
           = (Security_Flags => 0, Requested_Oplock_Level => 0,
              Impersonation_Level => 2, Smb_Create_Flags => 0, Reserved => 0,
              Desired_Access => 16#0010_0080#, File_Attributes => 16#10#,
              Share_Access => 7, Create_Disposition => 2,
              Create_Options => 1, Name_Offset => 120, Name_Length => 6,
              Create_Contexts_Offset => 0, Create_Contexts_Length => 0),
         "this client's CREATE");
      Passed;
      --  With DELETE access it opens a link itself.
      pragma Assert
        (S.Client_Create (16#0011_0080#, S.File_Open, False, 4)
         = (S.Client_Create (16#0011_0080#, S.File_Open, False, 4) with delta
              Create_Options => 16#0020_0040#)
         and then S.Client_Create (16#0011_0080#, S.File_Open, True, 4)
           = (S.Client_Create (16#0011_0080#, S.File_Open, True, 4) with delta
                Create_Options => 16#0020_0001#)
         and then
           (for all Directory in Boolean =>
              (S.Client_Create
                 (not S.Delete_Access, S.File_Open, Directory, 4)
                 .Create_Options and S.File_Open_Reparse_Point) = 0),
         "this client's CREATE of a link itself");
      Passed;
      pragma Assert
        (S.Client_Query_Directory (File_Id, True)
         = (File_Information_Class => 16#25#, Flags => 1, File_Index => 0,
            File_Id => File_Id, File_Name_Offset => 96,
            File_Name_Length => 2, Output_Buffer_Length => 65_536)
         and then S.Client_Query_Directory (File_Id, False).Flags = 0,
         "this client's QUERY_DIRECTORY");
      Passed;
      pragma Assert
        (S.Create_Request_Size = 57 and then S.Query_Directory_Request_Size = 33
         and then S.Impersonation = 2 and then S.File_Open = 1
         and then S.File_Create = 2 and then S.File_Open_If = 3
         and then S.File_Directory_File = 1
         and then S.File_Non_Directory_File = 16#40#
         and then S.File_Open_Reparse_Point = 16#20_0000#
         and then S.Delete_Access = 16#1_0000#
         and then S.File_Attribute_Directory = 16#10#
         and then S.File_Id_Both_Directory_Information = 16#25#
         and then S.Restart_Scans = 1 and then S.Oplock_Level_None = 0,
         "structure sizes and constants");
      Passed;
   end Test_SMB2_Create;
   --  MS-SMB2 2.2.37 and 2.2.39 (QUERY_INFO, SET_INFO) and the MS-FSCC 2.4
   --  structures this client sends. The SET_INFO is MS-SMB2 4.6's, which
   --  sets FileEndOfFileInformation and gives every field (EndOfFile
   --  0x2F000 on FileId 0x19, 0xFFFFFFFF00000005); the others are built
   --  from the layouts, every field a distinct multi-byte value, every byte
   --  flipped in turn.
   procedure Test_SMB2_Info is
      package S renames SMB.Spec.SMB2;
      package F renames SMB.Spec.FSCC;
      use type SMB.Bytes;
      use type S.Query_Info_Request;
      use type S.Set_Info_Request;
      End_Of_File_Body : constant SMB.Bytes :=
        (16#21#, 16#00#, 16#01#, 16#14#, 16#08#, 16#00#, 16#00#, 16#00#,
        16#60#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
        16#19#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
        16#05#, 16#00#, 16#00#, 16#00#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
        16#00#, 16#F0#, 16#02#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#);
      Id_461 : constant SMB.Bytes (0 .. 15) :=
        (16#19#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#, 16#00#,
        16#05#, 16#00#, 16#00#, 16#00#, 16#FF#, 16#FF#, 16#FF#, 16#FF#);
      File_Id : constant SMB.Bytes (0 .. 15) :=
        (16#05#, 16#00#, 16#00#, 16#00#, 16#04#, 16#00#, 16#00#, 16#00#,
        16#01#, 16#00#, 16#00#, 16#00#, 16#04#, 16#00#, 16#00#, 16#00#);
      Full_Query : constant SMB.Bytes (500 .. 540) :=
        (16#29#, 16#00#, 16#02#, 16#22#, 16#14#, 16#13#, 16#12#, 16#11#,
        16#22#, 16#21#, 16#32#, 16#31#, 16#44#, 16#43#, 16#42#, 16#41#,
        16#54#, 16#53#, 16#52#, 16#51#, 16#64#, 16#63#, 16#62#, 16#61#,
        16#05#, 16#00#, 16#00#, 16#00#, 16#04#, 16#00#, 16#00#, 16#00#,
        16#01#, 16#00#, 16#00#, 16#00#, 16#04#, 16#00#, 16#00#, 16#00#,
        16#AA#);
      --  BufferOffset 104: 8 bytes between the fields and the information.
      Full_Set : constant SMB.Bytes :=
        (16#21#, 16#00#, 16#02#, 16#0A#, 16#03#, 16#00#, 16#00#, 16#00#,
        16#68#, 16#00#, 16#72#, 16#71#, 16#84#, 16#83#, 16#82#, 16#81#,
        16#05#, 16#00#, 16#00#, 16#00#, 16#04#, 16#00#, 16#00#, 16#00#,
        16#01#, 16#00#, 16#00#, 16#00#, 16#04#, 16#00#, 16#00#, 16#00#)
        & (0, 0, 0, 0, 0, 0, 0, 0) & (16#41#, 16#42#, 16#43#);
      Full_Query_Request : constant S.Query_Info_Request :=
        (Info_Type => 2, File_Info_Class => 16#22#,
         Output_Buffer_Length => 16#1112_1314#,
         Input_Buffer_Offset => 16#2122#, Reserved => 16#3132#,
         Input_Buffer_Length => 16#4142_4344#,
         Additional_Information => 16#5152_5354#, Flags => 16#6162_6364#,
         File_Id => File_Id)
      with Ghost;
      Full_Set_Request : constant S.Set_Info_Request :=
        (Info_Type => 2, File_Info_Class => 16#0A#, Buffer_Length => 3,
         Buffer_Offset => 104, Reserved => 16#7172#,
         Additional_Information => 16#8182_8384#, File_Id => File_Id)
      with Ghost;
      --  FILE_RENAME_INFORMATION_TYPE_2 for the one-character name "b":
      --  20 bytes, the name, 2 bytes of padding.
      Rename_B : constant SMB.Bytes :=
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         16#02#, 0, 0, 0, 16#62#, 0, 0, 0);
      Rename_Long : constant SMB.Bytes :=
        (1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         16#06#, 0, 0, 0, 16#61#, 0, 16#62#, 0, 16#63#, 0);
      --  The same bytes at indices that do not start at 0, as the
      --  predicates must read from Data'First.
      End_Of_File_High : constant SMB.Bytes (300 .. 339) := End_Of_File_Body;
      Rename_B_High : constant SMB.Bytes (700 .. 723) := Rename_B;
   begin
      pragma Assert
        (S.Is_Set_Info_Request
           (End_Of_File_Body,
            S.Client_Set_Info (F.File_End_Of_File_Information, 8, Id_461),
            End_Of_File_Body (32 .. 39))
         and then F.Is_End_Of_File_Information
           (End_Of_File_Body (32 .. 39), 16#2_F000#),
         "MS-SMB2 4.6's SET_INFO FileEndOfFileInformation");
      Passed;
      pragma Assert
        (S.Is_Set_Info_Request
           (End_Of_File_High,
            S.Client_Set_Info (F.File_End_Of_File_Information, 8, Id_461),
            End_Of_File_High (332 .. 339))
         and then F.Is_End_Of_File_Information
           (End_Of_File_High (332 .. 339), 16#2_F000#)
         and then F.Is_Rename_Information
           (Rename_B_High, False, SMB.Bytes'(16#62#, 0)),
         "SET_INFO and its information at high indices");
      Passed;
      pragma Assert
        (S.Is_Query_Info_Request (Full_Query, Full_Query_Request)
         and then S.Is_Set_Info_Request
           (Full_Set, Full_Set_Request,
            SMB.Bytes'(16#41#, 16#42#, 16#43#)),
         "QUERY_INFO and SET_INFO with every field set");
      Passed;
      for Index in Full_Query'Range loop
         declare
            Changed : SMB.Bytes := Full_Query;
         begin
            Changed (Index) := Changed (Index) xor 16#01#;
            --  The byte of Buffer is not part of the request's fields.
            pragma Assert
              (Index = Full_Query'Last
               or else not S.Is_Query_Info_Request
                 (Changed, Full_Query_Request),
               "every QUERY_INFO byte");
         end;
      end loop;
      Passed;
      --  The byte of Buffer that StructureSize counts is not required.
      pragma Assert
        (S.Is_Query_Info_Request (Full_Query (500 .. 539), Full_Query_Request)
         and then not S.Is_Query_Info_Request
           (Full_Query (500 .. 538), Full_Query_Request),
         "QUERY_INFO: 40 bytes of fields");
      Passed;
      for Index in Full_Set'Range loop
         declare
            Changed : SMB.Bytes := Full_Set;
         begin
            Changed (Index) := Changed (Index) xor 16#01#;
            pragma Assert
              (Index in Full_Set'First + 32 .. Full_Set'First + 39
               or else not S.Is_Set_Info_Request
                 (Changed, Full_Set_Request,
                  SMB.Bytes'(16#41#, 16#42#, 16#43#)),
               "every SET_INFO byte");
         end;
      end loop;
      Passed;
      --  BufferLength is the information's length, and BufferOffset never
      --  points into the fields.
      declare
         Overlap : SMB.Bytes := Full_Set;
      begin
         Overlap (Overlap'First + 8) := 16#5C#;
         pragma Assert
           (not S.Is_Set_Info_Request
              (Full_Set, Full_Set_Request, SMB.Bytes'(16#41#, 16#42#))
            and then not S.Is_Set_Info_Request
              (Overlap, (Full_Set_Request with delta Buffer_Offset => 92),
               SMB.Bytes'(16#04#, 16#00#, 16#00#)),
            "BufferLength, and an offset into the fields");
      end;
      Passed;
      --  The information structures.
      pragma Assert
        (F.Is_Disposition_Information (SMB.Bytes'(0 => 1), True)
         and then F.Is_Disposition_Information (SMB.Bytes'(0 => 0), False)
         and then not F.Is_Disposition_Information (SMB.Bytes'(0 => 1), False)
         and then not F.Is_Disposition_Information (SMB.Bytes'(0, 0), False),
         "FileDispositionInformation");
      Passed;
      pragma Assert
        (F.Is_End_Of_File_Information
           (SMB.Bytes'(16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#, 16#FF#,
                       16#FF#, 16#7F#), 2 ** 63 - 1)
         and then not F.Is_End_Of_File_Information
           (SMB.Bytes'(0, 0, 0, 0, 0, 0, 0, 16#80#), 2 ** 63)
         and then not F.Is_End_Of_File_Information
           (SMB.Bytes'(0, 16#F0#, 2, 0, 0, 0, 0), 16#2_F000#)
         and then not F.Is_End_Of_File_Information
           (SMB.Bytes'(0, 16#F0#, 2, 0, 0, 0, 0, 0, 0), 16#2_F000#),
         "FileEndOfFileInformation: signed, 8 bytes");
      Passed;
      pragma Assert
        (F.Is_Rename_Information (Rename_B, False, SMB.Bytes'(16#62#, 0))
         and then not F.Is_Rename_Information
           (Rename_B (Rename_B'First .. Rename_B'Last - 2), False,
            SMB.Bytes'(16#62#, 0))
         and then F.Is_Rename_Information
           (Rename_Long, True, SMB.Bytes'(16#61#, 0, 16#62#, 0, 16#63#, 0))
         and then not F.Is_Rename_Information
           (Rename_Long, False, SMB.Bytes'(16#61#, 0, 16#62#, 0, 16#63#, 0))
         and then F.Rename_Information_Length (2) = 24
         and then F.Rename_Information_Length (6) = 26,
         "FILE_RENAME_INFORMATION_TYPE_2, padded to 24 bytes");
      Passed;
      --  No more padding than 24 bytes need (the standard's MUST; older
      --  Windows clients sent up to 4 more, endnote <161>), and any nonzero
      --  ReplaceIfExists is TRUE (MS-FSCC 2.1.8).
      pragma Assert
        (not F.Is_Rename_Information
           (Rename_Long & SMB.Bytes'(0, 0), True,
            SMB.Bytes'(16#61#, 0, 16#62#, 0, 16#63#, 0))
         and then not F.Is_Rename_Information
           (Rename_B & SMB.Bytes'(0, 0), False, SMB.Bytes'(16#62#, 0))
         and then F.Is_Rename_Information
           (SMB.Bytes'(0 => 2) & Rename_Long (Rename_Long'First + 1
                                               .. Rename_Long'Last),
            True, SMB.Bytes'(16#61#, 0, 16#62#, 0, 16#63#, 0)),
         "FILE_RENAME_INFORMATION_TYPE_2: exact padding, a Boolean");
      Passed;
      --  Links in a listing, by the tags of MS-FSCC 2.1.2.1: a junction, a
      --  symbolic link, a directory of Azure File Sync, and an EaSize that
      --  is no tag.
      pragma Assert
        (F.Is_Link (16#410#, 16#A000_0003#)
         and then F.Is_Link (16#420#, 16#A000_000C#)
         and then not F.Is_Link (16#410#, 16#9000_0027#)
         and then not F.Is_Link (16#10#, 16#A000_0003#)
         and then F.File_Attribute_Reparse_Point = 16#400#
         and then F.Name_Surrogate = 16#2000_0000#,
         "links in a listing");
      Passed;
      for Index in Rename_Long'Range loop
         declare
            Changed : SMB.Bytes := Rename_Long;
         begin
            Changed (Index) := Changed (Index) xor 16#01#;
            --  The Reserved bytes "can contain any value".
            pragma Assert
              (Index in Rename_Long'First + 1 .. Rename_Long'First + 7
               or else not F.Is_Rename_Information
                 (Changed, True, SMB.Bytes'(16#61#, 0, 16#62#, 0, 16#63#, 0)),
               "every FILE_RENAME_INFORMATION byte");
         end;
      end loop;
      Passed;
      --  This client's requests and the classes.
      pragma Assert
        (S.Client_Query_Info (34, 56, File_Id)
         = (Info_Type => 1, File_Info_Class => 34, Output_Buffer_Length => 56,
            Input_Buffer_Offset => 0, Reserved => 0, Input_Buffer_Length => 0,
            Additional_Information => 0, Flags => 0, File_Id => File_Id)
         and then S.Client_Set_Info (13, 1, File_Id)
           = (Info_Type => 1, File_Info_Class => 13, Buffer_Length => 1,
              Buffer_Offset => 96, Reserved => 0, Additional_Information => 0,
              File_Id => File_Id)
         and then S.Info_File = 1
         and then S.Query_Info_Request_Size = 41
         and then S.Set_Info_Request_Size = 33
         and then F.File_Disposition_Information = 13
         and then F.File_End_Of_File_Information = 20
         and then F.File_Rename_Information = 10
         and then F.File_Network_Open_Information = 34
         and then F.Network_Open_Information_Size = 56,
         "this client's QUERY_INFO and SET_INFO, and the classes");
      Passed;
   end Test_SMB2_Info;

   --  The bytes a string of hexadecimal digits spells, from index 0.
   function Hex (Text : String) return SMB.Bytes is
      function Digit (Char : Character) return SMB.Byte is
        (case Char is
            when '0' .. '9' =>
              SMB.Byte (Character'Pos (Char) - Character'Pos ('0')),
            when 'A' .. 'F' =>
              SMB.Byte (Character'Pos (Char) - Character'Pos ('A') + 10),
            when others => raise Program_Error);
      Result : SMB.Bytes (0 .. Text'Length / 2 - 1);
   begin
      for Index in Result'Range loop
         Result (Index) :=
           Digit (Text (Text'First + 2 * Index)) * 16
           + Digit (Text (Text'First + 2 * Index + 1));
      end loop;
      return Result;
   end Hex;

   --  MS-SMB2 2.2.3 and 2.2.3.1: the NEGOTIATE request and its contexts.
   procedure Test_SMB2_Negotiate is
      package N renames SMB.Spec.SMB2.Negotiation;
      use type SMB.Bytes;
      use type N.Word_List;
      use type N.Negotiate_Request;
      --  The NEGOTIATE requests of the test client in "SMB 3.1.1
      --  Pre-authentication integrity in Windows 10" (Microsoft Open
      --  Specifications blog, 2015), appendices A.1 (with Windows 10's
      --  contexts), A.2 and B, after the 64-byte header: five dialects,
      --  SecurityMode 0, Capabilities 0x3F, the contexts at offset 0x70.
      Windows_Fields : constant String :=
        "24000500000000003F000000";
      Body_A1 : constant SMB.Bytes :=
        Hex (Windows_Fields & "ECD86F326276024F9F7752B89BB33F3A"
             & "70000000" & "0200" & "0000" & "02021002000302031103" & "0000"
             & "0100260000000000" & "010020000100"
             & "FA49E6578F1F3A9F4CD3E9CC14A67AA8"
             & "84B3D05844E0E5A118225C15887F32FF"
             & "0000"
             & "0200060000000000" & "020002000100");
      Body_A2 : constant SMB.Bytes :=
        Hex (Windows_Fields & "C318232F0EDFFB4D99991F725DA93B3E"
             & "70000000" & "0200" & "0000" & "02021002000302031103" & "0000"
             & "0100260000000000" & "010020000100"
             & "BE43C3C288C4D3992CD82559E382F0AA"
             & "CEB5A1D936A1BFF07AD1E0C18DB0CA86"
             & "0000"
             & "0200040000000000" & "01000100");
      Body_B : constant SMB.Bytes :=
        Hex (Windows_Fields & "4C3DB6FB51377A45AB915E5700F9D91B"
             & "70000000" & "0100" & "0000" & "02021002000302031103" & "0000"
             & "0100260000000000" & "010020000100"
             & "E2D024DB75ED67B6323EDB6BD24FC4C9"
             & "7ECD893481CE1BEFDBD1DE3D09DF9DB5");
      Windows_Request : constant N.Negotiate_Request :=
        (Dialect_Count => 5, Security_Mode => 0, Capabilities => 16#3F#,
         Negotiate_Context_Offset => 16#70#, Negotiate_Context_Count => 2)
      with Ghost;
      Windows_Dialect_List : constant N.Word_List :=
        (N.Dialect_0202, N.Dialect_0210, N.Dialect_0300, N.Dialect_0302,
         N.Dialect_0311)
      with Ghost;

      --  This client's request, with a GUID and a salt whose bytes all
      --  differ: 3.1.1 alone or with 2.1, and AES-CMAC signing alone or with
      --  AES-GMAC.
      Guid : constant SMB.Bytes := Hex ("101112131415161718191A1B1C1D1E1F");
      Salt : constant SMB.Bytes :=
        Hex ("202122232425262728292A2B2C2D2E2F"
             & "303132333435363738393A3B3C3D3E3F");
      function Client_Body
        (Allow_21 : Boolean; Allow_GMAC : Boolean := False)
         return SMB.Bytes is
        (Hex ("2400" & (if Allow_21 then "0200" else "0100") & "0300"
              & "0000" & "44000000")
         & Guid
         & Hex ("68000000" & "0300" & "0000" & "1103"
                & (if Allow_21 then "1002" else "0000")
                & "0100260000000000" & "010020000100")
         & Salt
         & Hex ("0000"
                & (if Allow_GMAC
                   then "0800" & "0600" & "00000000" & "0200" & "0100"
                        & "0200" & "0000"
                   else "0800" & "0400" & "00000000" & "0100" & "0100"
                        & "00000000")
                & "0200" & "0A00" & "00000000" & "0400" & "0200" & "0100"
                & "0400" & "0300"));
      Client_Only_311 : constant SMB.Bytes := Client_Body (False);
      Client_With_21 : constant SMB.Bytes := Client_Body (True);
      Client_With_GMAC : constant SMB.Bytes := Client_Body (False, True);
      Client_High : constant SMB.Bytes (1000 .. 1121) := Client_Only_311;
      --  0.3.0's and 0.4.0's request, which offers AES-GMAC, then AES-CMAC,
      --  after the ciphers, whoever the caller.
      Client_0_4_0 : constant SMB.Bytes :=
        Client_Only_311 (0 .. 87)
        & Hex ("0200" & "0A00" & "00000000" & "0400" & "0200" & "0100"
               & "0400" & "0300" & "000000000000"
               & "0800" & "0600" & "00000000" & "0200" & "0200" & "0100");
   begin
      pragma Assert
        (Body_A1'Length = 110
         and then N.Is_Negotiate_Request
           (Body_A1, Windows_Request, Body_A1 (12 .. 27),
            Windows_Dialect_List)
         and then N.First_Context (5) = 48
         and then Natural (Windows_Request.Negotiate_Context_Offset) =
           SMB.Spec.SMB2.Header_Size + 48
         and then N.Is_Zero (Body_A1, 46, 48)
         and then N.Is_Negotiate_Context
           (Body_A1, 48, N.Preauth_Integrity_Capabilities, 38)
         and then N.Is_Preauth_Integrity_Capabilities
           (N.Context_Data (Body_A1, 48, 38), (0 => N.SHA_512),
            Body_A1 (62 .. 93))
         and then N.Next_Context (48, 38) = 96
         and then N.Is_Zero (Body_A1, 94, 96)
         and then N.Is_Negotiate_Context
           (Body_A1, 96, N.Encryption_Capabilities, 6)
         and then N.Is_Encryption_Capabilities
           (N.Context_Data (Body_A1, 96, 6),
            (N.AES_128_GCM, N.AES_128_CCM))
         and then Body_A1'Length = 96 + 8 + 6,
         "the blog's NEGOTIATE, appendix A.1");
      Passed;
      pragma Assert
        (Body_A2'Length = 108
         and then N.Is_Negotiate_Request
           (Body_A2, Windows_Request, Body_A2 (12 .. 27),
            Windows_Dialect_List)
         and then N.Is_Negotiate_Context
           (Body_A2, 48, N.Preauth_Integrity_Capabilities, 38)
         and then N.Is_Preauth_Integrity_Capabilities
           (N.Context_Data (Body_A2, 48, 38), (0 => N.SHA_512),
            Body_A2 (62 .. 93))
         and then N.Is_Negotiate_Context
           (Body_A2, 96, N.Encryption_Capabilities, 4)
         and then N.Is_Encryption_Capabilities
           (N.Context_Data (Body_A2, 96, 4), (0 => N.AES_128_CCM))
         and then Body_A2'Length = 96 + 8 + 4
         and then Body_B'Length = 94
         and then N.Is_Negotiate_Request
           (Body_B, (Windows_Request with delta Negotiate_Context_Count => 1),
            Body_B (12 .. 27), Windows_Dialect_List)
         and then N.Is_Negotiate_Context
           (Body_B, 48, N.Preauth_Integrity_Capabilities, 38)
         and then N.Is_Preauth_Integrity_Capabilities
           (N.Context_Data (Body_B, 48, 38), (0 => N.SHA_512),
            Body_B (62 .. 93))
         and then Body_B'Length = 48 + 8 + 38,
         "the blog's NEGOTIATE, appendices A.2 and B");
      Passed;
      for Index in Body_A1'Range loop
         declare
            Changed : SMB.Bytes := Body_A1;
         begin
            Changed (Index) := Changed (Index) xor 16#01#;
            --  The padding bytes have no value in the standard.
            pragma Assert
              (Index in 46 .. 47 | 94 .. 95
               or else not
                 (N.Is_Negotiate_Request
                    (Changed, Windows_Request, Body_A1 (12 .. 27),
                     Windows_Dialect_List)
                  and then N.Is_Negotiate_Context
                    (Changed, 48, N.Preauth_Integrity_Capabilities, 38)
                  and then N.Is_Preauth_Integrity_Capabilities
                    (N.Context_Data (Changed, 48, 38), (0 => N.SHA_512),
                     Body_A1 (62 .. 93))
                  and then N.Is_Negotiate_Context
                    (Changed, 96, N.Encryption_Capabilities, 6)
                  and then N.Is_Encryption_Capabilities
                    (N.Context_Data (Changed, 96, 6),
                     (N.AES_128_GCM, N.AES_128_CCM))),
               "every byte of the blog's NEGOTIATE");
         end;
      end loop;
      Passed;
      --  Without 3.1.1 the 8 bytes are ClientStartTime, which is 0; there
      --  is at least one dialect; and a list of algorithms is never empty.
      declare
         Only_21 : constant SMB.Bytes :=
           Hex ("2400" & "0200" & "0100" & "0000" & "00000000")
           & Guid & Hex ("0000000000000000" & "0202" & "1002");
         Started : SMB.Bytes := Only_21;
         No_Dialect : SMB.Bytes := Only_21 (0 .. 35);
         Unknown : SMB.Bytes := Only_21 (0 .. 37);
         One_Known : SMB.Bytes := Only_21;
         Unaligned : SMB.Bytes := Body_A1;
      begin
         Started (30) := 1;
         No_Dialect (2) := 0;
         --  One dialect, 0x0201, which 2.2.3 does not define.
         Unknown (2) := 1;
         Unknown (36) := 1;
         One_Known (38) := 1;
         Unaligned (28) := 16#71#;
         pragma Assert
           (N.Is_Negotiate_Request
              (Only_21, (2, 1, 0, 0, 0), Guid,
               (N.Dialect_0202, N.Dialect_0210))
            and then not N.Offers_0311 ((N.Dialect_0202, N.Dialect_0210))
            --  NegotiateContextOffset and NegotiateContextCount do not
            --  exist without 3.1.1.
            and then N.Is_Negotiate_Request
              (Only_21, (2, 1, 0, 16#70#, 2), Guid,
               (N.Dialect_0202, N.Dialect_0210))
            and then not N.Is_Negotiate_Request
              (Started, (2, 1, 0, 0, 0), Guid,
               (N.Dialect_0202, N.Dialect_0210))
            and then not N.Is_Negotiate_Request
              (No_Dialect, (0, 1, 0, 0, 0), Guid, (1 .. 0 => 0))
            --  DialectCount is the number of dialects, ClientGuid 16 bytes.
            and then not N.Is_Negotiate_Request
              (Only_21, (2, 1, 0, 0, 0), Guid, (0 => N.Dialect_0202))
            and then not N.Is_Negotiate_Request
              (Only_21, (2, 1, 0, 0, 0), Guid (Guid'First .. Guid'Last - 1),
               (N.Dialect_0202, N.Dialect_0210))
            --  At least one dialect 2.2.3 defines.
            and then not N.Is_Negotiate_Request
              (Unknown, (1, 1, 0, 0, 0), Guid, (0 => 16#0201#))
            and then N.Is_Negotiate_Request
              (One_Known, (2, 1, 0, 0, 0), Guid, (N.Dialect_0202, 16#0201#))
            --  The first context is 8-byte aligned.
            and then not N.Is_Negotiate_Request
              (Unaligned,
               (Windows_Request with delta Negotiate_Context_Offset => 16#71#),
               Body_A1 (12 .. 27), Windows_Dialect_List)
            and then not N.Is_Encryption_Capabilities
              (Hex ("0000"), (1 .. 0 => 0))
            and then not N.Is_Signing_Capabilities
              (Hex ("0000"), (1 .. 0 => 0))
            and then not N.Is_Preauth_Integrity_Capabilities
              (Hex ("00000000"), (1 .. 0 => 0), Hex (""))
            --  A context's data is exactly its fields.
            and then N.Is_Encryption_Capabilities
              (Hex ("01000100"), (0 => N.AES_128_CCM))
            and then not N.Is_Encryption_Capabilities
              (Hex ("0100010000"), (0 => N.AES_128_CCM))
            and then N.Is_Signing_Capabilities
              (Hex ("01000100"), (0 => N.AES_CMAC))
            and then not N.Is_Signing_Capabilities
              (Hex ("0100010000"), (0 => N.AES_CMAC))
            and then N.Is_Preauth_Integrity_Capabilities
              (Hex ("010001000100AB"), (0 => N.SHA_512), Hex ("AB"))
            and then not N.Is_Preauth_Integrity_Capabilities
              (Hex ("010001000100AB00"), (0 => N.SHA_512), Hex ("AB")),
            "ClientStartTime, no empty lists, exact context data");
      end;
      Passed;
      --  Every byte of ClientStartTime.
      for Index in 28 .. 35 loop
         declare
            Only_21 : SMB.Bytes :=
              Hex ("2400" & "0200" & "0100" & "0000" & "00000000")
              & Guid & Hex ("0000000000000000" & "0202" & "1002");
         begin
            Only_21 (Index) := 1;
            pragma Assert
              (not N.Is_Negotiate_Request
                 (Only_21, (2, 1, 0, 0, 0), Guid,
                  (N.Dialect_0202, N.Dialect_0210)),
               "every byte of ClientStartTime");
         end;
      end loop;
      Passed;
      --  Alignment: each context at the first multiple of 8 after the one
      --  before; a context that ends aligned is followed at once.
      pragma Assert
        (N.First_Context (1) = 40 and then N.First_Context (2) = 40
         and then N.First_Context (3) = 48
         and then N.Next_Context (40, 38) = 88
         and then N.Next_Context (88, 4) = 104
         and then N.Next_Context (88, 6) = 104
         and then N.Next_Context (88, 8) = 104
         and then N.Next_Context (88, 10) = 112
         and then N.Align_8 (0) = 0 and then N.Align_8 (1) = 8,
         "negotiate context alignment");
      Passed;
      pragma Assert
        (Client_Only_311'Length = 122
         and then Client_With_GMAC'Length = 122
         and then N.Is_Client_Negotiate_Request
           (Client_Only_311, Guid, Salt, False, False)
         and then N.Is_Client_Negotiate_Request
           (Client_With_21, Guid, Salt, True, False)
         and then N.Is_Client_Negotiate_Request
           (Client_With_GMAC, Guid, Salt, False, True)
         and then N.Is_Client_Negotiate_Request
           (Client_High, Guid, Salt, False, False)
         and then not N.Is_Client_Negotiate_Request
           (Client_Only_311, Guid, Salt, True, False)
         and then not N.Is_Client_Negotiate_Request
           (Client_With_21, Guid, Salt, False, False)
         and then not N.Is_Client_Negotiate_Request
           (Client_Only_311 & Hex ("00"), Guid, Salt, False, False)
         and then not N.Is_Client_Negotiate_Request
           (Client_Only_311, Guid, Guid & Guid, False, False),
         "this client's NEGOTIATE");
      Passed;
      --  AES-GMAC is offered exactly when it is allowed, and never first.
      pragma Assert
        (not N.Is_Client_Negotiate_Request
           (Client_With_GMAC, Guid, Salt, False, False)
         and then not N.Is_Client_Negotiate_Request
           (Client_Only_311, Guid, Salt, False, True)
         and then not N.Is_Client_Negotiate_Request
           (Client_0_4_0, Guid, Salt, False, False)
         and then not N.Is_Client_Negotiate_Request
           (Client_0_4_0, Guid, Salt, False, True),
         "AES-GMAC in this client's NEGOTIATE");
      Passed;
      for Allow_21 in Boolean loop
         for Allow_GMAC in Boolean loop
            pragma Assert
              (N.Is_Client_Negotiate_Request
                 (Client_Body (Allow_21, Allow_GMAC), Guid, Salt, Allow_21,
                  Allow_GMAC),
               "this client's NEGOTIATE under every policy");
            for Index in Client_Only_311'Range loop
               declare
                  Changed : SMB.Bytes := Client_Body (Allow_21, Allow_GMAC);
               begin
                  Changed (Index) := Changed (Index) xor 16#01#;
                  pragma Assert
                    (not N.Is_Client_Negotiate_Request
                       (Changed, Guid, Salt, Allow_21, Allow_GMAC),
                     "every byte of this client's NEGOTIATE");
               end;
            end loop;
         end loop;
      end loop;
      Passed;
      pragma Assert
        (N.Client_Negotiate (False)
         = (Dialect_Count => 1, Security_Mode => 3, Capabilities => 16#44#,
            Negotiate_Context_Offset => 104, Negotiate_Context_Count => 3)
         and then N.Client_Negotiate (True).Dialect_Count = 2
         and then N.Client_Negotiate (True).Negotiate_Context_Offset = 104
         and then N.Client_Ciphers = (2, 1, 4, 3)
         and then N.Client_Signing_Algorithms (False) = (0 => 1)
         and then N.Client_Signing_Algorithms (True) = (1, 2)
         and then N.HMAC_SHA256 = 0
         and then N.AES_CMAC = 1
         and then N.AES_GMAC = 2
         and then N.Client_Hash_Algorithms = (0 => 1)
         and then N.Preauth_Integrity_Capabilities = 1
         and then N.Encryption_Capabilities = 2
         and then N.Signing_Capabilities = 8
         and then N.Dialect_0311 = 16#0311#
         and then N.Global_Cap_Encryption = 16#40#
         and then N.Global_Cap_Large_MTU = 4,
         "this client's NEGOTIATE fields, and the constants");
      Passed;
   end Test_SMB2_Negotiate;

   --  MS-SMB2 2.2.41: the TRANSFORM_HEADER.
   procedure Test_SMB2_Transform is
      package T renames SMB.Spec.SMB2.Transform;
      package N renames SMB.Spec.SMB2.Negotiation;
      use type SMB.Bytes;
      use type T.Transform_Header;
      --  The transform headers of "SMB 3.1.1 Encryption in Windows 10"
      --  (Microsoft Open Specifications blog), appendices A.2 (AES-128-CCM)
      --  and A.1 (AES-128-GCM): a WRITE request and response and a READ
      --  request and response with each cipher. A Signature, Nonce,
      --  OriginalMessageSize, Reserved, Flags and SessionId each.
      type Vector is record
         Cipher : SMB.Word;
         Header : SMB.Bytes (0 .. 51);
         Message_Size : SMB.DWord;
         Session_Id : SMB.QWord;
      end record;
      --  AES-128-CCM and AES-128-GCM (2.2.3.1.2), as numbers: the
      --  specification's constants are ghost.
      CCM : constant SMB.Word := 16#0001#;
      GCM : constant SMB.Word := 16#0002#;
      CCM_Session : constant SMB.QWord := 16#0000_1000_0000_0021#;
      GCM_Session : constant SMB.QWord := 16#0000_1000_0000_0025#;
      function Header (Signature, Nonce, Size, Session : String)
        return SMB.Bytes is
        (Hex ("FD534D42" & Signature & Nonce & Size & "0000" & "0100"
              & Session));
      Vectors : constant array (1 .. 8) of Vector :=
        ((CCM,
          Header ("E89551D666DAB8993488F5A97103116C",
                  "9F6F1EAAD7E9F24AACD38F0000000000", "87000000",
                  "2100000000100000"), 16#87#, CCM_Session),
         (CCM,
          Header ("DD33EC41A927DD51476FE887C2D3C136",
                  "D96831DD2E8EB7B40000000000000000", "50000000",
                  "2100000000100000"), 16#50#, CCM_Session),
         (CCM,
          Header ("35BF9600C841F0CDA9BD1BC3727B7E36",
                  "A0F92E964EDC3049B86E190000000000", "71000000",
                  "2100000000100000"), 16#71#, CCM_Session),
         (CCM,
          Header ("E241A13C7E1EE42ECF1FD69F3B8668C6",
                  "DA6831DD2E8EB7B40000000000000000", "67000000",
                  "2100000000100000"), 16#67#, CCM_Session),
         (GCM,
          Header ("BD73D97D2BC9001BCAFAC0FDFF5FEEBC",
                  "C7D6822D269CAF48904C664C00000000", "87000000",
                  "2500000000100000"), 16#87#, GCM_Session),
         (GCM,
          Header ("ACBE1CB7ED343ADF1725EF144D90D4B0",
                  "E06831DD2E8EB7B40000000000000000", "50000000",
                  "2500000000100000"), 16#50#, GCM_Session),
         (GCM,
          Header ("6DAC0B6FD85A3ED42BB917DA38FE0386",
                  "D7AA8C6D36859243B715E0A600000000", "71000000",
                  "2500000000100000"), 16#71#, GCM_Session),
         (GCM,
          Header ("7F714B3B9D8FA1198584E71C2BAA1CB6",
                  "E16831DD2E8EB7B40000000000000000", "67000000",
                  "2500000000100000"), 16#67#, GCM_Session));

      --  Each vector's header as this client would build it (3.1.4.3 and
      --  2.2.41). The responses are a Windows server's, which the client's
      --  rules do not bind, but it happened to send zeros in the Reserved
      --  fields too.
      function Built (V : Vector) return T.Transform_Header is
        (T.Client_Transform
           (V.Cipher, V.Header (20 .. 35), V.Message_Size, V.Session_Id))
      with Ghost;

      --  A header whose fields all differ, at indices from 300, followed by
      --  8 bytes of message.
      Full : constant SMB.Bytes (300 .. 359) :=
        Hex ("FD534D42" & "000102030405060708090A0B0C0D0E0F"
             & "101112131415161718191A1B1C1D1E1F" & "20212223" & "2425"
             & "2627" & "28292A2B2C2D2E2F" & "3031323334353637");
      Full_Header : constant T.Transform_Header :=
        (Nonce => Hex ("101112131415161718191A1B1C1D1E1F"),
         Original_Message_Size => 16#2322_2120#, Reserved => 16#2524#,
         Flags => 16#2726#, Session_Id => 16#2F2E_2D2C_2B2A_2928#)
      with Ghost;
   begin
      for V of Vectors loop
         pragma Assert
           (T.Is_Transform_Header (V.Header, Built (V))
            and then Built (V).Flags = T.Flags_Encrypted
            and then Built (V).Reserved = 0
            and then not T.Is_Transform_Header (V.Header (0 .. 50), Built (V)),
            "the blog's transform headers");
      end loop;
      Passed;
      pragma Assert (T.Is_Transform_Header (Full, Full_Header),
                     "a transform header whose fields all differ");
      Passed;
      for Index in Full'Range loop
         declare
            Changed : SMB.Bytes := Full;
         begin
            Changed (Index) := Changed (Index) xor 16#01#;
            --  The Signature is the cipher's (phase 6), and the message is
            --  not the header's.
            pragma Assert
              ((Index in Full'First + 4 .. Full'First + 19
                or else Index >= Full'First + 52)
               = T.Is_Transform_Header (Changed, Full_Header),
               "every transform header byte");
         end;
      end loop;
      Passed;
      --  The nonce: 11 bytes with CCM, 12 with GCM, and the Reserved bytes
      --  after it zero in the header this client builds.
      declare
         CCM_Twelve : SMB.Bytes := Vectors (1).Header;
         GCM_Twelve : SMB.Bytes := Vectors (5).Header;
         GCM_Thirteen : SMB.Bytes := Vectors (5).Header;
      begin
         CCM_Twelve (20 + 11) := 1;
         GCM_Twelve (20 + 11) := 1;
         GCM_Thirteen (20 + 12) := 1;
         pragma Assert
           (T.Nonce_Size (N.AES_128_CCM) = 11
            and then T.Nonce_Size (N.AES_256_CCM) = 11
            and then T.Nonce_Size (N.AES_128_GCM) = 12
            and then T.Nonce_Size (N.AES_256_GCM) = 12
            and then not T.Is_Transform_Header
              (CCM_Twelve,
               T.Client_Transform
                 (N.AES_128_CCM, CCM_Twelve (20 .. 35), 16#87#, CCM_Session))
            and then T.Is_Transform_Header
              (GCM_Twelve,
               T.Client_Transform
                 (N.AES_128_GCM, GCM_Twelve (20 .. 35), 16#87#, GCM_Session))
            and then not T.Is_Transform_Header
              (GCM_Thirteen,
               T.Client_Transform
                 (N.AES_128_GCM, GCM_Thirteen (20 .. 35), 16#87#,
                  GCM_Session))
            --  The same with the AES-256 ciphers.
            and then not T.Is_Transform_Header
              (CCM_Twelve,
               T.Client_Transform
                 (N.AES_256_CCM, CCM_Twelve (20 .. 35), 16#87#, CCM_Session))
            and then T.Is_Transform_Header
              (GCM_Twelve,
               T.Client_Transform
                 (N.AES_256_GCM, GCM_Twelve (20 .. 35), 16#87#, GCM_Session))
            and then not T.Is_Transform_Header
              (GCM_Thirteen,
               T.Client_Transform
                 (N.AES_256_GCM, GCM_Thirteen (20 .. 35), 16#87#,
                  GCM_Session))
            and then not T.Is_Cipher (0)
            and then not T.Is_Cipher (5),
            "the nonce's length for each cipher");
      end;
      Passed;
      pragma Assert
        (T.Transform_Header_Size = 52
         and then CCM = N.AES_128_CCM and then GCM = N.AES_128_GCM
         and then T.Flags_Encrypted = 1
         and then T.Transform_Protocol_Id_Byte (0) = 16#FD#
         and then T.Transform_Protocol_Id_Byte (1) = 16#53#
         and then T.Transform_Protocol_Id_Byte (2) = 16#4D#
         and then T.Transform_Protocol_Id_Byte (3) = 16#42#
         and then T.Client_Transform
           (N.AES_128_GCM, Full_Header.Nonce, 7, 9)
         = (Nonce => Hex ("101112131415161718191A1B00000000"),
            Original_Message_Size => 7, Reserved => 0, Flags => 1,
            Session_Id => 9),
         "the transform header's constants and this client's header");
      Passed;
   end Test_SMB2_Transform;

   --  The Unicode Standard 16.0, section 3.9: UTF-8 and UTF-16.
   procedure Test_Unicode is
      package U renames SMB.Spec.Unicode;
      package W renames Ada.Strings.UTF_Encoding.Wide_Wide_Strings;
      use type SMB.Bytes;

      --  A String of the bytes a string of hexadecimal digits spells.
      function Text (Digits_Text : String) return String is
         Bytes : constant SMB.Bytes := Hex (Digits_Text);
         Result : String (1 .. Bytes'Length);
      begin
         for Index in Bytes'Range loop
            Result (Result'First + Index) := Character'Val (Bytes (Index));
         end loop;
         return Result;
      end Text;

      --  D90 to D92's example, <004D, 0430, 4E8C, 10302>: in UTF-8
      --  <4D D0 B0 E4 BA 8C F0 90 8C 82>, in UTF-16 <004D 0430 4E8C D800
      --  DF02>.
      Example_8 : constant String := Text ("4DD0B0E4BA8CF0908C82");
      Example_16 : constant SMB.Bytes := Hex ("4D0030048C4E00D802DF");
      Example_Scalars : constant array (0 .. 3) of Natural :=
        (16#4D#, 16#430#, 16#4E8C#, 16#10302#);
      Example_Starts : constant array (0 .. 3) of Natural := (0, 1, 3, 6);

      --  A row of Table 3-7: its first and last sequences decode to its
      --  first and last scalars.
      procedure Check_Row
        (First_Hex, Last_Hex : String; First, Last : Natural) is
         First_Text : constant String := Text (First_Hex);
         Last_Text : constant String := Text (Last_Hex);
      begin
         pragma Assert
           (U.UTF8_Length (First_Text, 0) = First_Text'Length
            and then U.UTF8_Scalar (First_Text, 0) = First
            and then U.UTF8_Length (Last_Text, 0) = Last_Text'Length
            and then U.UTF8_Scalar (Last_Text, 0) = Last,
            "Table 3-7, " & First_Hex & " .. " & Last_Hex);
      end Check_Row;

      --  Not a well-formed sequence at the start.
      function Ill_Formed (Hex_Text : String) return Boolean is
        (U.UTF8_Length (Text (Hex_Text), 0) = 0)
      with Ghost;
   begin
      pragma Assert
        (U.Is_Client_UTF8 (Example_8)
         and then (for all K in Example_Starts'Range =>
                     U.Valid_UTF8_At (Example_8, Example_Starts (K))
                     and then U.UTF8_Scalar (Example_8, Example_Starts (K))
                       = Example_Scalars (K))
         and then U.UTF16_Run_Size (Example_8, 0) = Example_16'Length
         and then (for all K in Example_16'Range =>
                     U.UTF16_Run_Byte (Example_8, 0, K) = Example_16 (K)),
         "D90 to D92's example in UTF-8 and UTF-16");
      Passed;
      --  Is_UTF16_Run, the converter's claim about its bytes: the example's
      --  bytes and no others; a run whose surrogate pair is not the last
      --  scalar.
      declare
         Changed : SMB.Bytes := Example_16;
         Pair_First : constant String := Text ("F0908C824D");
         Pair_First_16 : constant SMB.Bytes := Hex ("00D802DF4D00");
      begin
         Changed (4) := Changed (4) xor 16#01#;
         pragma Assert
           (U.Is_UTF16_Run (Example_8, 0, Example_16, 0)
            and then not U.Is_UTF16_Run (Example_8, 0, Changed, 0)
            and then not U.Is_UTF16_Run
              (Example_8, 0, Example_16 & SMB.Bytes'(0 => 0), 0)
            and then not U.Is_UTF16_Run
              (Example_8, 0, Example_16 (0 .. Example_16'Last - 1), 0)
            and then U.Is_UTF16_Run (Example_8, 1, Example_16 (2 .. 9), 0)
            and then U.Is_UTF16_Run (Pair_First, 0, Pair_First_16, 0)
            and then U.UTF16_Run_Size (Pair_First, 0) = 6
            and then (for all K in Pair_First_16'Range =>
                        U.UTF16_Run_Byte (Pair_First, 0, K) =
                          Pair_First_16 (K))
            and then not U.Is_Client_UTF8 (Example_8 & Text ("C0")),
            "Is_UTF16_Run");
      end;
      Passed;
      Check_Row ("00", "7F", 16#0#, 16#7F#);
      Check_Row ("C280", "DFBF", 16#80#, 16#7FF#);
      Check_Row ("E0A080", "E0BFBF", 16#800#, 16#FFF#);
      Check_Row ("E18080", "ECBFBF", 16#1000#, 16#CFFF#);
      Check_Row ("ED8080", "ED9FBF", 16#D000#, 16#D7FF#);
      Check_Row ("EE8080", "EFBFBF", 16#E000#, 16#FFFF#);
      Check_Row ("F0908080", "F0BFBFBF", 16#10000#, 16#3FFFF#);
      Check_Row ("F1808080", "F3BFBFBF", 16#40000#, 16#FFFFF#);
      Check_Row ("F4808080", "F48FBFBF", 16#100000#, 16#10FFFF#);
      Passed;
      --  Section 3.9's ill-formed examples, <C0 AF> and <E0 9F 80>; a
      --  surrogate <ED A0 80> (Table 3-9's discussion); C1, F5 to FF,
      --  overlong four bytes, past 10FFFF, a lone continuation byte, and
      --  sequences cut short or broken.
      pragma Assert
        (Ill_Formed ("C0AF") and then Ill_Formed ("E09F80")
         and then Ill_Formed ("EDA080") and then Ill_Formed ("C1BF")
         and then Ill_Formed ("F5808080") and then Ill_Formed ("FF")
         and then Ill_Formed ("F08FBFBF") and then Ill_Formed ("F4908080")
         and then Ill_Formed ("80") and then Ill_Formed ("C2")
         and then Ill_Formed ("E4BA") and then Ill_Formed ("F0908C")
         and then Ill_Formed ("C241") and then Ill_Formed ("E4BA41")
         and then Ill_Formed ("F0908C41"),
         "ill-formed UTF-8");
      Passed;
      --  Every scalar as GNAT's encoder writes it: its UTF-8 bytes decode
      --  to it, and its UTF-16 units are the specification's.
      --  GNAT's encoder refuses the noncharacters U+FFFE and U+FFFF, which
      --  are scalars all the same (D76): they are checked by hand.
      pragma Assert
        (U.Is_Scalar (16#FFFE#) and then U.Is_Scalar (16#FFFF#)
         and then U.UTF8_Scalar (Text ("EFBFBE"), 0) = 16#FFFE#
         and then U.UTF8_Scalar (Text ("EFBFBF"), 0) = 16#FFFF#
         and then U.UTF16_Units (16#FFFE#) = 1
         and then U.UTF16_Units (16#FFFF#) = 1
         and then U.UTF16_Units (16#10000#) = 2
         and then U.UTF16_Unit (16#FFFF#, 0) = 16#FFFF#,
         "U+FFFE and U+FFFF");
      for Scalar in 0 .. 16#10FFFF# loop
         if Scalar in 16#D800# .. 16#DFFF# then
            pragma Assert (not U.Is_Scalar (Scalar), "surrogate code points");
         elsif Scalar in 16#FFFE# .. 16#FFFF# then
            null;
         else
            declare
               Item : constant Wide_Wide_String :=
                 (1 => Wide_Wide_Character'Val (Scalar));
               In_8 : constant String := W.Encode (Item);
               In_16 : constant Wide_String := W.Encode (Item);
            begin
               pragma Assert
                 (U.Is_Scalar (Scalar)
                  and then U.Valid_UTF8_At (In_8, 0) = (Scalar /= 0)
                  and then U.UTF8_Length (In_8, 0) = In_8'Length
                  and then U.UTF8_Scalar (In_8, 0) = Scalar
                  and then U.UTF16_Units (Scalar) = In_16'Length
                  and then
                    (for all K in 0 .. In_16'Length - 1 =>
                       U.UTF16_Unit (Scalar, K) =
                         Wide_Character'Pos (In_16 (In_16'First + K)))
                  --  The other way: the UTF-16 decodes to it, and its UTF-8
                  --  is the specification's.
                  and then U.UTF8_Size (Scalar) = In_8'Length
                  and then
                    (for all J in 0 .. In_8'Length - 1 =>
                       U.UTF8_Byte (Scalar, J) =
                         Character'Pos (In_8 (In_8'First + J))),
                  "every scalar in UTF-8 and UTF-16");
               declare
                  Units : SMB.Bytes (0 .. 2 * In_16'Length - 1);
               begin
                  for K in 0 .. In_16'Length - 1 loop
                     Units (2 * K) := SMB.Byte
                       (Wide_Character'Pos (In_16 (In_16'First + K)) mod 256);
                     Units (2 * K + 1) := SMB.Byte
                       (Wide_Character'Pos (In_16 (In_16'First + K)) / 256);
                  end loop;
                  pragma Assert
                    (U.UTF16_Length (Units, 0) = In_16'Length
                     and then U.UTF16_Scalar (Units, 0) = Scalar
                     and then U.Valid_UTF16_At (Units, 0) = (Scalar /= 0),
                     "every scalar read back from UTF-16");
               end;
            end;
         end if;
      end loop;
      Passed;
      --  Every sequence of two and three bytes, and of four with each later
      --  byte at the edges of 80..BF: what the specification accepts at its
      --  start is the encoding of the scalar it decodes to (the loop above
      --  shows it accepts every encoding).
      declare
         Edges : constant array (1 .. 4) of Natural :=
           (16#7F#, 16#80#, 16#BF#, 16#C0#);
         procedure Check (Sequence : String) is
         begin
            pragma Assert
              (U.UTF8_Length (Sequence, 0) = 0
               or else U.UTF8_Scalar (Sequence, 0) in 16#FFFE# .. 16#FFFF#
               or else
                 W.Encode
                   ((1 => Wide_Wide_Character'Val
                      (U.UTF8_Scalar (Sequence, 0))))
                 = Sequence
                     (Sequence'First
                      .. Sequence'First + U.UTF8_Length (Sequence, 0) - 1),
               "UTF-8 sequence " & Natural'Image (Sequence'Length));
         end Check;
      begin
         for B1 in 16#80# .. 16#FF# loop
            for B2 in 0 .. 16#FF# loop
               Check ((Character'Val (B1), Character'Val (B2)));
               for B3 in 0 .. 16#FF# loop
                  Check
                    ((Character'Val (B1), Character'Val (B2),
                      Character'Val (B3)));
               end loop;
               if B1 >= 16#F0# then
                  for B3 of Edges loop
                     for B4 of Edges loop
                        Check
                          ((Character'Val (B1), Character'Val (B2),
                            Character'Val (B3), Character'Val (B4)));
                     end loop;
                  end loop;
               end if;
            end loop;
         end loop;
      end;
      Passed;
      --  UTF-16 read back (D91): the example; every unit alone, which is a
      --  scalar unless it is a surrogate; a high surrogate needs a low one
      --  right after it.
      pragma Assert
        (U.Is_Client_UTF16 (Example_16)
         and then (for all K in 0 .. 3 =>
                     U.Valid_UTF16_At (Example_16, (if K < 3 then K else 3))
                     and then U.UTF16_Scalar
                       (Example_16, (if K < 3 then K else 3))
                       = Example_Scalars (K))
         and then U.UTF16_Length (Example_16, 3) = 2
         and then U.UTF8_Run_Size (Example_16, 0) = Example_8'Length
         and then (for all J in 0 .. Example_8'Length - 1 =>
                     U.UTF8_Run_Byte (Example_16, 0, J) =
                       Character'Pos (Example_8 (Example_8'First + J)))
         and then U.Is_UTF8_Run (Example_16, 0, Example_8, 0)
         and then not U.Is_UTF8_Run
           (Example_16, 0, Example_8 & Text ("00"), 0)
         and then not U.Is_UTF8_Run
           (Example_16, 0,
            Example_8 (Example_8'First .. Example_8'Last - 1), 0)
         and then not U.Is_UTF8_Run
           (Example_16, 0, Text ("4DD0B0E4BA8CF0908C83"), 0)
         and then U.Is_UTF8_Run
           (Hex ("00D802DF4D00"), 0, Text ("F0908C824D"), 0)
         and then U.Code_Unit (Hex ("3412"), 0) = 16#1234#,
         "UTF-16 read back, and its run in UTF-8");
      Passed;
      --  The output predicates catch a change in any byte, and the UTF-8
      --  run's bytes go on past a surrogate pair.
      for Index in Example_8'Range loop
         declare
            Changed_8 : String := Example_8;
         begin
            --  The byte's low bit flipped.
            Changed_8 (Index) :=
              Character'Val
                (if Character'Pos (Changed_8 (Index)) mod 2 = 0
                 then Character'Pos (Changed_8 (Index)) + 1
                 else Character'Pos (Changed_8 (Index)) - 1);
            pragma Assert
              (not U.Is_UTF8_Run (Example_16, 0, Changed_8, 0),
               "every byte of Is_UTF8_Run");
         end;
      end loop;
      for Index in Example_16'Range loop
         declare
            Changed_16 : SMB.Bytes := Example_16;
         begin
            Changed_16 (Index) := Changed_16 (Index) xor 16#01#;
            pragma Assert
              (not U.Is_UTF16_Run (Example_8, 0, Changed_16, 0),
               "every byte of Is_UTF16_Run");
         end;
      end loop;
      pragma Assert
        ((for all J in 0 .. 4 =>
            U.UTF8_Run_Byte (Hex ("00D802DF4D00"), 0, J) =
              Character'Pos (Text ("F0908C824D") (J + 1))),
         "UTF8_Run_Byte past a surrogate pair");
      Passed;
      for Unit in 0 .. 16#FFFF# loop
         declare
            Alone : constant SMB.Bytes :=
              (SMB.Byte (Unit mod 256), SMB.Byte (Unit / 256));
         begin
            pragma Assert
              (U.UTF16_Length (Alone, 0) =
                 (if Unit in 16#D800# .. 16#DFFF# then 0 else 1),
               "every unit alone");
         end;
      end loop;
      Passed;
      pragma Assert
        (U.UTF16_Length (Hex ("00D8"), 0) = 0
         and then U.UTF16_Length (Hex ("00D84100"), 0) = 0
         and then U.UTF16_Length (Hex ("00DC00D8"), 0) = 0
         and then U.UTF16_Length (Hex ("FFDBFFDF"), 0) = 2
         and then U.UTF16_Scalar (Hex ("FFDBFFDF"), 0) = 16#10FFFF#
         and then U.UTF16_Scalar (Hex ("00D800DC"), 0) = 16#10000#
         and then U.UTF16_Length (Hex ("00D800E0"), 0) = 0
         and then U.UTF16_Length (Hex ("00D8FFDB"), 0) = 0
         and then not U.Valid_UTF16_At (Hex ("0000"), 0)
         and then not U.Is_Client_UTF16 (Hex ("410000D8"))
         and then U.Valid_UTF16_Run (Hex ("410000D84200"), 0) = 1
         and then U.UTF8_Run_Size (Hex ("410000D84200"), 0) = 1
         and then not U.Is_Client_UTF16 (Hex ("4100FF"))
         and then U.Is_Client_UTF16 (SMB.Bytes'(1 .. 0 => 0)),
         "ill-formed UTF-16, and runs");
      Passed;
      --  U+0000 is well-formed but not a scalar this client converts; a run
      --  stops before the first sequence it refuses.
      pragma Assert
        (U.UTF8_Length (Text ("00"), 0) = 1
         and then not U.Valid_UTF8_At (Text ("00"), 0)
         and then not U.Is_Client_UTF8 (Text ("410042"))
         and then U.Valid_UTF8_Run (Text ("41C0AF42"), 0) = 1
         and then U.UTF16_Run_Size (Text ("41C0AF42"), 0) = 2
         and then U.Valid_UTF8_Run (Text ("41E4BA"), 0) = 1
         and then U.Is_Client_UTF8 ("")
         and then U.UTF16_Run_Size ("", 0) = 0
         and then U.Valid_UTF8_Run (Example_8 & Text ("C0"), 0) =
           Example_8'Length,
         "runs of valid sequences");
      Passed;
   end Test_Unicode;
   --  FIPS 180-4: SHA-256 on NIST's examples (csrc.nist.gov, "Examples with
   --  Intermediate Values"): SHA256.pdf's "abc", with its padded block,
   --  schedule and working variables, and its two-block message;
   --  SHA2_Additional.pdf's SHA-256 messages #1 to #9, which include the
   --  padding's boundaries. Then the empty message and FIPS's 896-bit
   --  example for SHA-384 and SHA-512, with digests from Python's hashlib;
   --  the padded length on its own; and GNAT.SHA256, an implementation
   --  independent of ours, on every length up to 300 bytes and on lengths
   --  whose 64-bit length field has more bytes set.
   procedure Test_SHA256 is
      package S renames SMB.Spec.SHA2;
      use type SMB.Bytes;
      use type S.Working_32;
      use type S.State_256;

      function Text (Value : String) return SMB.Bytes is
         Result : SMB.Bytes (0 .. Value'Length - 1);
      begin
         for Index in Result'Range loop
            Result (Index) := Character'Pos (Value (Value'First + Index));
         end loop;
         return Result;
      end Text;

      function Fill (Length : Natural; Value : SMB.Byte) return SMB.Bytes
      is (SMB.Bytes'(0 .. Length - 1 => Value));

      Abc : constant SMB.Bytes := Text ("abc");
      Block : constant S.Block_256 := S.Padded_Block_256 (Abc, 0)
      with Ghost;
      W : constant S.Schedule_256 := S.Message_Schedule_256 (Block)
      with Ghost;
      Lengths : constant array (Natural range <>) of Natural :=
        [for Index in 0 .. 303 =>
           (if Index <= 300 then Index
            elsif Index = 301 then 8_191
            elsif Index = 302 then 8_192
            else 70_000)];
   begin
      --  5.1.1's example: "abc" is followed by the bit 1, 423 zero bits
      --  and the length 24 as 64 bits.
      pragma Assert (S.Padded_Length_256 (3) = 64);
      Passed;
      pragma Assert
        (SMB.Bytes (Block) =
           Hex ("61626380" & (1 .. 2 * 52 => '0') & "0000000000000018"));
      Passed;
      pragma Assert
        (W (0) = 16#6162_6380# and then W (15) = 16#18#
         and then W (16) = 16#6162_6380# and then W (63) = 16#12B1_EDEB#);
      Passed;
      pragma Assert
        (S.Rounds_256 (S.H0_256, W, 1) =
           (16#5D6AEBCD#, 16#6A09E667#, 16#BB67AE85#, 16#3C6EF372#,
            16#FA2A4622#, 16#510E527F#, 16#9B05688C#, 16#1F83D9AB#));
      Passed;
      pragma Assert
        (S.Rounds_256 (S.H0_256, W, 64) =
           (16#506E3058#, 16#D39A2165#, 16#04D24D6C#, 16#B85E2CE9#,
            16#5EF50F24#, 16#FB121210#, 16#948D25B6#, 16#961F4894#));
      Passed;
      pragma Assert
        (S.SHA256 (Abc) =
           Hex ("BA7816BF8F01CFEA414140DE5DAE2223"
                & "B00361A396177A9CB410FF61F20015AD"));
      Passed;
      pragma Assert
        (S.SHA256 ((1 .. 0 => 0)) =
           Hex ("E3B0C44298FC1C149AFBF4C8996FB924"
                & "27AE41E4649B934CA495991B7852B855"));
      Passed;
      --  Two blocks: 448 bits leave no room for the length in the first.
      pragma Assert
        (S.Padded_Length_256 (56) = 128
         and then S.SHA256
           (Text ("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"))
           = Hex ("248D6A61D20638B8E5C026930C3E6039"
                  & "A33CE45964FF2167F6ECEDD419DB06C1"));
      Passed;
      --  SHA2_Additional.pdf, SHA-256 #1 to #9.
      pragma Assert
        (S.SHA256 (Hex ("BD")) =
           Hex ("68325720AABD7C82F30F554B313D0570"
                & "C95ACCBB7DC4B5AAE11204C08FFE732B"));
      Passed;
      pragma Assert
        (S.SHA256 (Hex ("C98C8E55")) =
           Hex ("7ABC22C0AE5AF26CE93DBB94433A0E0B"
                & "2E119D014F8E7F65BD56C61CCCCD9504"));
      Passed;
      pragma Assert
        (S.SHA256 (Fill (55, 0)) =
           Hex ("02779466CDEC163811D078815C633F21"
                & "901413081449002F24AA3E80F0B88EF7"));
      Passed;
      pragma Assert
        (S.SHA256 (Fill (56, 0)) =
           Hex ("D4817AA5497628E7C77E6B606107042B"
                & "BBA3130888C5F47A375E6179BE789FBB"));
      Passed;
      pragma Assert
        (S.SHA256 (Fill (57, 0)) =
           Hex ("65A16CB7861335D5ACE3C60718B5052E"
                & "44660726DA4CD13BB745381B235A1785"));
      Passed;
      pragma Assert
        (S.SHA256 (Fill (64, 0)) =
           Hex ("F5A5FD42D16A20302798EF6ED309979B"
                & "43003D2320D9F0E8EA9831A92759FB4B"));
      Passed;
      pragma Assert
        (S.SHA256 (Fill (1_000, 0)) =
           Hex ("541B3E9DAA09B20BF85FA273E5CBD3E8"
                & "0185AA4EC298E765DB87742B70138A53"));
      Passed;
      pragma Assert
        (S.SHA256 (Fill (1_000, 16#41#)) =
           Hex ("C2E686823489CED2017F6059B8B23931"
                & "8B6364F6DCD835D0A519105A1EADD6E4"));
      Passed;
      pragma Assert
        (S.SHA256 (Fill (1_005, 16#55#)) =
           Hex ("F4D62DDEC0F3DD90EA1380FA16A5FF8D"
                & "C4C54B21740650F24AFC4120903552B0"));
      Passed;
      pragma Assert
        (S.SHA256
           (Text ("abcdefghbcdefghicdefghijdefghijkefghijklfghijklm"
                  & "ghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrs"
                  & "mnopqrstnopqrstu"))
           = Hex ("CF5B16A778AF8380036CE59E7B049237"
                  & "0B249B11E8F07A51AFAC45037AFEE9D1"));
      Passed;
      --  The padding: the smallest multiple of 64 bytes that holds the
      --  message, the byte 16#80# and the 8-byte length.
      pragma Assert
        (S.Padded_Length_256 (0) = 64 and then S.Padded_Length_256 (55) = 64
         and then S.Padded_Length_256 (63) = 128
         and then S.Padded_Length_256 (64) = 128
         and then S.Padded_Length_256 (119) = 128
         and then S.Padded_Length_256 (120) = 192);
      Passed;
      for Length in 0 .. 1_000 loop
         pragma Assert
           (S.Padded_Length_256 (Length) mod 64 = 0
            and then S.Padded_Length_256 (Length) >= Length + 9
            and then S.Padded_Length_256 (Length) - 64 < Length + 9);
      end loop;
      Passed;
      --  8,192 bytes are the shortest message that sets the length field's
      --  byte 5 (counting from the most significant, 0), the highest any
      --  input of the core sets; 70,000 bytes set bytes 5 to 7 together.
      for Length of Lengths loop
         declare
            Message : constant SMB.Bytes (0 .. Length - 1) :=
              (for Index in 0 .. Length - 1 =>
                 SMB.Byte ((Index * 7 + Length * 13) mod 256));
            Stream : constant Ada.Streams.Stream_Element_Array :=
              (for Index in 1 .. Ada.Streams.Stream_Element_Offset (Length) =>
                 Ada.Streams.Stream_Element
                   (Message (Natural (Index) - 1)));
            Reference : constant GNAT.SHA256.Binary_Message_Digest :=
              GNAT.SHA256.Digest (Stream);
            Expected : constant SMB.Bytes (0 .. 31) :=
              (for Index in 0 .. 31 =>
                 SMB.Byte (Reference (Ada.Streams.Stream_Element_Offset
                   (Index + 1))));
         begin
            pragma Assert (S.SHA256 (Message) = Expected);
         end;
      end loop;
      Passed;

      --  The model of a message hashed in pieces: finishing what absorbed
      --  it gives its digest, wherever it is split in two, and absorbing
      --  the two pieces in turn is absorbing them joined.
      for Length in 0 .. 130 loop
         declare
            Message : constant SMB.Bytes (10 .. 9 + Length) :=
              (for Index in 10 .. 9 + Length =>
                 SMB.Byte ((Index * 11 + 3) mod 256));
         begin
            for Split in 10 .. 10 + Length loop
               pragma Assert
                 (S.Finish_256
                    (S.Absorb_256
                       (S.Absorb_256
                          (S.Start_256, Message (Message'First .. Split - 1)),
                        Message (Split .. Message'Last)),
                     Length) = S.SHA256 (Message));
               pragma Assert
                 (S.Absorb_256
                    (S.Absorb_256
                       (S.Start_256, Message (Message'First .. Split - 1)),
                     Message (Split .. Message'Last)) =
                  S.Absorb_256 (S.Start_256, Message));
            end loop;
         end;
      end loop;
      Passed;
   end Test_SHA256;

   --  FIPS 180-4: SHA-512 on NIST's example (SHA512.pdf, "Examples with
   --  Intermediate Values"): "abc" and the 896-bit two-block message; the
   --  empty message and the padding's boundaries (111, 112, 113, 127 and
   --  128 zero bytes), with digests from Python's hashlib; the padded
   --  length on its own; GNAT.SHA512, an implementation independent of
   --  ours, on every length up to 300 bytes and on 16,384 and 70,000
   --  bytes; and the model of a message hashed in pieces on every split.
   procedure Test_SHA512 is
      package S renames SMB.Spec.SHA2;
      use type SMB.Bytes;
      use type S.State_512;

      function Text (Value : String) return SMB.Bytes is
         Result : SMB.Bytes (0 .. Value'Length - 1);
      begin
         for Index in Result'Range loop
            Result (Index) := Character'Pos (Value (Value'First + Index));
         end loop;
         return Result;
      end Text;

      function Zeros (Length : Natural) return SMB.Bytes
      is (SMB.Bytes'(0 .. Length - 1 => 0));

      Lengths : constant array (Natural range <>) of Natural :=
        [for Index in 0 .. 302 =>
           (if Index <= 300 then Index
            elsif Index = 301 then 16_384
            else 70_000)];
   begin
      pragma Assert
        (S.SHA512 (Text ("abc")) =
           Hex ("DDAF35A193617ABACC417349AE204131"
                & "12E6FA4E89A97EA20A9EEEE64B55D39A"
                & "2192992A274FC1A836BA3C23A3FEEBBD"
                & "454D4423643CE80E2A9AC94FA54CA49F"));
      Passed;
      pragma Assert
        (S.Padded_Length_512 (112) = 256
         and then S.SHA512
           (Text ("abcdefghbcdefghicdefghijdefghijkefghijklfghijklm"
                  & "ghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrs"
                  & "mnopqrstnopqrstu"))
           = Hex ("8E959B75DAE313DA8CF4F72814FC143F"
                  & "8F7779C6EB9F7FA17299AEADB6889018"
                  & "501D289E4900F7E4331B99DEC4B5433A"
                  & "C7D329EEB6DD26545E96E55B874BE909"));
      Passed;
      pragma Assert
        (S.SHA512 (Zeros (0)) =
           Hex ("CF83E1357EEFB8BDF1542850D66D8007"
                & "D620E4050B5715DC83F4A921D36CE9CE"
                & "47D0D13C5D85F2B0FF8318D2877EEC2F"
                & "63B931BD47417A81A538327AF927DA3E"));
      Passed;
      pragma Assert
        (S.SHA512 (Zeros (111)) =
           Hex ("77DDD3A542E530FD047B8977C657BA6C"
                & "E72F1492E360B2B2212CD264E75EC038"
                & "82E4FF0525517AB4207D14C70C2259BA"
                & "88D4D335EE0E7E20543D22102AB1788C"));
      Passed;
      pragma Assert
        (S.SHA512 (Zeros (112)) =
           Hex ("2BE2E788C8A8ADEAA9C89A7F78904CAC"
                & "EA6E39297D75E0573A73C756234534D6"
                & "627AB4156B48A6657B29AB8BEB733340"
                & "40AD39EAD81446BB09C70704EC707952"));
      Passed;
      pragma Assert
        (S.SHA512 (Zeros (113)) =
           Hex ("0E67910BCF0F9CCDE5464C63B9C850A1"
                & "2A759227D16B040D98986D54253F9F34"
                & "322318E56B8FEB86C5FB2270ED87F312"
                & "52F7F68493EE759743909BD75E4BB544"));
      Passed;
      pragma Assert
        (S.SHA512 (Zeros (127)) =
           Hex ("876FEE26A8DC66D652341B4951D4A96F"
                & "4F2652803231ED5EC625BBE0D5C49EA7"
                & "0941F5299D775A1ACE2291FC33B26016"
                & "F73C81ACDE83B3C495BE55B6916890A1"));
      Passed;
      pragma Assert
        (S.SHA512 (Zeros (128)) =
           Hex ("AB942F526272E456ED68A979F5020290"
                & "5CA903A141ED98443567B11EF0BF25A5"
                & "52D639051A01BE58558122C58E3DE07D"
                & "749EE59DED36ACF0C55CD91924D6BA11"));
      Passed;
      --  The padding: the smallest multiple of 128 bytes that holds the
      --  message, the byte 16#80# and the 16-byte length.
      for Length in 0 .. 1_000 loop
         pragma Assert
           (S.Padded_Length_512 (Length) mod 128 = 0
            and then S.Padded_Length_512 (Length) >= Length + 17
            and then S.Padded_Length_512 (Length) - 128 < Length + 17);
      end loop;
      Passed;
      --  16,384 bytes set the length field's byte 13 (counting from the
      --  most significant, 0), the highest any input of the core sets.
      for Length of Lengths loop
         declare
            Message : constant SMB.Bytes (0 .. Length - 1) :=
              (for Index in 0 .. Length - 1 =>
                 SMB.Byte ((Index * 7 + Length * 13) mod 256));
            Stream : constant Ada.Streams.Stream_Element_Array :=
              (for Index in 1 .. Ada.Streams.Stream_Element_Offset (Length) =>
                 Ada.Streams.Stream_Element
                   (Message (Natural (Index) - 1)));
            Reference : constant GNAT.SHA512.Binary_Message_Digest :=
              GNAT.SHA512.Digest (Stream);
            Expected : constant SMB.Bytes (0 .. 63) :=
              (for Index in 0 .. 63 =>
                 SMB.Byte (Reference (Ada.Streams.Stream_Element_Offset
                   (Index + 1))));
         begin
            pragma Assert (S.SHA512 (Message) = Expected);
         end;
      end loop;
      Passed;
      for Length in 0 .. 260 loop
         declare
            Message : constant SMB.Bytes (10 .. 9 + Length) :=
              (for Index in 10 .. 9 + Length =>
                 SMB.Byte ((Index * 11 + 3) mod 256));
         begin
            for Split in 10 .. 10 + Length loop
               pragma Assert
                 (S.Finish_512
                    (S.Absorb_512
                       (S.Absorb_512
                          (S.Start_512, Message (Message'First .. Split - 1)),
                        Message (Split .. Message'Last)),
                     Length) = S.SHA512 (Message));
               pragma Assert
                 (S.Absorb_512
                    (S.Absorb_512
                       (S.Start_512, Message (Message'First .. Split - 1)),
                     Message (Split .. Message'Last)) =
                  S.Absorb_512 (S.Start_512, Message));
            end loop;
         end;
      end loop;
      Passed;
   end Test_SHA512;

   --  RFC 1321: MD5 on its test suite (appendix A.5); the padded length;
   --  GNAT.MD5, an implementation independent of ours, on every length up
   --  to 300 bytes and on 8,192 and 70,000 bytes; and the model of a
   --  message hashed in pieces on every split of every message up to 130
   --  bytes.
   procedure Test_MD5 is
      package S renames SMB.Spec.MD5;
      use type SMB.Bytes;
      use type S.State;

      function Text (Value : String) return SMB.Bytes is
         Result : SMB.Bytes (0 .. Value'Length - 1);
      begin
         for Index in Result'Range loop
            Result (Index) := Character'Pos (Value (Value'First + Index));
         end loop;
         return Result;
      end Text;

      Lengths : constant array (Natural range <>) of Natural :=
        [for Index in 0 .. 302 =>
           (if Index <= 300 then Index
            elsif Index = 301 then 8_192
            else 70_000)];
   begin
      pragma Assert
        (S.MD5 (Text ("")) = Hex ("D41D8CD98F00B204E9800998ECF8427E"));
      Passed;
      pragma Assert
        (S.MD5 (Text ("a")) = Hex ("0CC175B9C0F1B6A831C399E269772661"));
      Passed;
      pragma Assert
        (S.MD5 (Text ("abc")) = Hex ("900150983CD24FB0D6963F7D28E17F72"));
      Passed;
      pragma Assert
        (S.MD5 (Text ("message digest")) =
           Hex ("F96B697D7CB7938D525A2F31AAF161D0"));
      Passed;
      pragma Assert
        (S.MD5 (Text ("abcdefghijklmnopqrstuvwxyz")) =
           Hex ("C3FCD3D76192E4007DFB496CCA67E13B"));
      Passed;
      pragma Assert
        (S.MD5
           (Text ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                  & "0123456789")) =
           Hex ("D174AB98D277D9F5A5611C2C9F419D9F"));
      Passed;
      pragma Assert
        (S.MD5
           (Text ("1234567890123456789012345678901234567890"
                  & "1234567890123456789012345678901234567890")) =
           Hex ("57EDF4A22BE3C955AC49DA2E2107B67A"));
      Passed;
      for Length in 0 .. 1_000 loop
         pragma Assert
           (S.Padded_Length (Length) mod 64 = 0
            and then S.Padded_Length (Length) >= Length + 9
            and then S.Padded_Length (Length) - 64 < Length + 9);
      end loop;
      Passed;
      for Length of Lengths loop
         declare
            Message : constant SMB.Bytes (0 .. Length - 1) :=
              (for Index in 0 .. Length - 1 =>
                 SMB.Byte ((Index * 7 + Length * 13) mod 256));
            Stream : constant Ada.Streams.Stream_Element_Array :=
              (for Index in 1 .. Ada.Streams.Stream_Element_Offset (Length) =>
                 Ada.Streams.Stream_Element
                   (Message (Natural (Index) - 1)));
            Reference : constant GNAT.MD5.Binary_Message_Digest :=
              GNAT.MD5.Digest (Stream);
            Expected : constant SMB.Bytes (0 .. 15) :=
              (for Index in 0 .. 15 =>
                 SMB.Byte (Reference (Ada.Streams.Stream_Element_Offset
                   (Index + 1))));
         begin
            pragma Assert (S.MD5 (Message) = Expected);
         end;
      end loop;
      Passed;
      for Length in 0 .. 130 loop
         declare
            Message : constant SMB.Bytes (10 .. 9 + Length) :=
              (for Index in 10 .. 9 + Length =>
                 SMB.Byte ((Index * 11 + 3) mod 256));
         begin
            for Split in 10 .. 10 + Length loop
               pragma Assert
                 (S.Finish
                    (S.Absorb
                       (S.Absorb
                          (S.Start, Message (Message'First .. Split - 1)),
                        Message (Split .. Message'Last)),
                     Length) = S.MD5 (Message));
               pragma Assert
                 (S.Absorb
                    (S.Absorb (S.Start, Message (Message'First .. Split - 1)),
                     Message (Split .. Message'Last)) =
                  S.Absorb (S.Start, Message));
            end loop;
         end;
      end loop;
      Passed;
   end Test_MD5;

   --  RFC 1320: MD4 on its test suite (appendix A.5), and MS-NLMP's
   --  NTOWFv1 example (4.2.2.1.2), MD4 of "Password" in UTF-16LE.
   procedure Test_MD4 is
      package S renames SMB.Spec.MD4;
      use type SMB.Bytes;

      function Text (Value : String) return SMB.Bytes is
         Result : SMB.Bytes (0 .. Value'Length - 1);
      begin
         for Index in Result'Range loop
            Result (Index) := Character'Pos (Value (Value'First + Index));
         end loop;
         return Result;
      end Text;
   begin
      pragma Assert
        (S.MD4 (Text ("")) = Hex ("31D6CFE0D16AE931B73C59D7E0C089C0"));
      Passed;
      pragma Assert
        (S.MD4 (Text ("a")) = Hex ("BDE52CB31DE33E46245E05FBDBD6FB24"));
      Passed;
      pragma Assert
        (S.MD4 (Text ("abc")) = Hex ("A448017AAF21D8525FC10AE87AA6729D"));
      Passed;
      pragma Assert
        (S.MD4 (Text ("message digest")) =
           Hex ("D9130A8164549FE818874806E1C7014B"));
      Passed;
      pragma Assert
        (S.MD4 (Text ("abcdefghijklmnopqrstuvwxyz")) =
           Hex ("D79E1C308AA5BBCDEEA8ED63DF412DA9"));
      Passed;
      pragma Assert
        (S.MD4
           (Text ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                  & "0123456789")) =
           Hex ("043F8582F241DB351CE627E153E7F0E4"));
      Passed;
      pragma Assert
        (S.MD4
           (Text ("1234567890123456789012345678901234567890"
                  & "1234567890123456789012345678901234567890")) =
           Hex ("E33B4DDC9C38F2199C3E7B164FCC0536"));
      Passed;
      pragma Assert
        (S.MD4 (Hex ("500061007300730077006F0072006400")) =
           Hex ("A4F49C406510BDCAB6824EE7C30FD852"));
      Passed;
   end Test_MD4;

begin
   Test_Encoding;
   Test_SMB2_Header;
   Test_SMB2_Transfer;
   Test_SMB2_Session;
   Test_SMB2_Create;
   Test_SMB2_Info;
   Test_SMB2_Negotiate;
   Test_SMB2_Transform;
   Test_Unicode;
   Test_SHA256;
   Test_SHA512;
   Test_MD5;
   Test_MD4;
   Ada.Text_IO.Put_Line
     ("specification tests passed:" & Natural'Image (Checks) & " checks");
end Spec_Test;
