with SMB.Core_Text;
with SMB.Spec.Encoding;

package body SMB.Core_Protocol with SPARK_Mode is
   Negotiate_Command : constant SMB.Core_Wire.Command_Code := 0;
   Session_Setup_Command : constant SMB.Core_Wire.Command_Code := 1;
   Logoff_Command : constant SMB.Core_Wire.Command_Code := 2;
   Tree_Connect_Command : constant SMB.Core_Wire.Command_Code := 3;
   Tree_Disconnect_Command : constant SMB.Core_Wire.Command_Code := 4;
   Create_Command : constant SMB.Core_Wire.Command_Code := 5;
   Close_Command : constant SMB.Core_Wire.Command_Code := 6;
   Read_Command : constant SMB.Core_Wire.Command_Code := 8;
   Write_Command : constant SMB.Core_Wire.Command_Code := 9;
   Query_Directory_Command : constant SMB.Core_Wire.Command_Code := 14;
   Query_Info_Command : constant SMB.Core_Wire.Command_Code := 16;
   Set_Info_Command : constant SMB.Core_Wire.Command_Code := 17;

   procedure Clear (Output : out SMB.Bytes)
   with Post =>
     (for all Index in Output'Range => Output (Index) = 0)
   is
   begin
      Output := (others => 0);
   end Clear;

   procedure Put_Byte
     (Output : in out SMB.Bytes;
      Position : Natural;
      Value : SMB.Byte;
      Status : in out SMB.Core_Status)
   with Pre => Output'Length <= SMB.Maximum_Frame_Size,
        Post =>
          (if Status = SMB.Ok then
             Position < Output'Length
             and then Output (Output'First + Position) = Value
             and then
               (if Position > 0 then
                  Output (Output'First .. Output'First + (Position - 1)) =
                    Output'Old
                      (Output'First .. Output'First + (Position - 1)))
             and then
               (for all Index in Output'Range =>
                  (if Index - Output'First /= Position
                   then Output (Index) = Output'Old (Index)))
           else Output = Output'Old)
          and then
            (if Status'Old /= SMB.Ok then Status = Status'Old)
          and then
            (if Status'Old = SMB.Ok
               and then Position < Output'Length
             then Status = SMB.Ok);

   procedure Put_Byte
     (Output : in out SMB.Bytes;
      Position : Natural;
      Value : SMB.Byte;
      Status : in out SMB.Core_Status) is
   begin
      if Status = SMB.Ok then
         if Position >= Output'Length then
            Status := SMB.Resource_Limit;
         else
            Output (Output'First + Position) := Value;
         end if;
      end if;
   end Put_Byte;

   procedure Copy
     (Output : in out SMB.Bytes;
      Position : Natural;
      Value : SMB.Bytes;
      Status : out SMB.Core_Status)
   with Pre =>
     Output'Length <= SMB.Maximum_Frame_Size
     and then Value'Length <= SMB.Maximum_Frame_Size,
     Post =>
       Status =
         (if Position <= Output'Length
            and then Value'Length <= Output'Length - Position
          then SMB.Ok else SMB.Resource_Limit)
       and then
       (if Status = SMB.Ok then
          Position <= Output'Length
          and then Value'Length <= Output'Length - Position
          and then
            (if Value'Length > 0 then
               Output (Output'First + Position ..
                       Output'Last -
                         (Output'Length - Position - Value'Length)) = Value)
          and then
          (if Position >= 8 and then Output'Length >= 8 then
             SMB.Core_Wire.Encoded_U32 (Output, 4) =
               SMB.Core_Wire.Encoded_U32 (Output'Old, 4))
          and then
          (if Value'Length > 0 then
             (for all Index in 0 .. Value'Length - 1 =>
                Output (Output'First + Position + Index) =
                  Value (Value'First + Index))
           else Position <= Output'Length)
          and then
            (for all Index in Output'Range =>
               (if Value'Length = 0
                  or else Index - Output'First < Position
                  or else Index - Output'First >= Position + Value'Length
                then Output (Index) = Output'Old (Index)))
          and then
            (if Position > 0 then
               Output (Output'First .. Output'First + (Position - 1)) =
                 Output'Old
                   (Output'First .. Output'First + (Position - 1))
               and then
               (for all Index in 0 .. Position - 1 =>
                  Output (Output'First + Index) =
                    Output'Old (Output'First + Index)))
        else Output = Output'Old);

   procedure Copy
     (Output : in out SMB.Bytes;
      Position : Natural;
      Value : SMB.Bytes;
      Status : out SMB.Core_Status) is
   begin
      if Position > Output'Length
        or else Value'Length > Output'Length - Position
      then
         Status := SMB.Resource_Limit;
         return;
      end if;
      if Value'Length > 0 then
         Output (Output'First + Position
                   .. Output'Last - (Output'Length - Position - Value'Length))
           := Value;
      end if;
      Status := SMB.Ok;
   end Copy;

   procedure Put_U16
     (Output : in out SMB.Bytes;
      Position : Natural;
      Value : SMB.Word;
      Status : in out SMB.Core_Status)
   with Pre => Output'Length <= SMB.Maximum_Frame_Size,
        Post =>
          (if Status = SMB.Ok then
             SMB.Core_Wire.Encoded_U16 (Output, Position) = Value
             and then
               (if Position >= 8 and then Output'Length >= 8 then
                  SMB.Core_Wire.Encoded_U32 (Output, 4) =
                    SMB.Core_Wire.Encoded_U32 (Output'Old, 4))
             and then
               (for all Index in Output'Range =>
                  (if Index - Output'First < Position
                     or else Index - Output'First >= Position + 2
                   then Output (Index) = Output'Old (Index)))
           else Output = Output'Old)
          and then
            (if Status'Old /= SMB.Ok then Status = Status'Old)
          and then
            (if Status'Old = SMB.Ok
               and then Position <= Output'Length
                 and then Output'Length - Position >= 2
             then Status = SMB.Ok)
   is
   begin
      if Status = SMB.Ok then
         SMB.Core_Wire.Write_U16 (Output, Position, Value, Status);
      end if;
   end Put_U16;

   procedure Put_U32
     (Output : in out SMB.Bytes;
      Position : Natural;
      Value : SMB.DWord;
      Status : in out SMB.Core_Status)
   with Pre => Output'Length <= SMB.Maximum_Frame_Size,
        Post =>
          (if Status = SMB.Ok then
             SMB.Core_Wire.Encoded_U32 (Output, Position) = Value
             and then
               (if Position >= 8 and then Output'Length >= 8 then
                  SMB.Core_Wire.Encoded_U32 (Output, 4) =
                    SMB.Core_Wire.Encoded_U32 (Output'Old, 4))
             and then
               (for all Byte_Index in 0 .. 3 =>
                  Output
                    (Output'First + Position + Byte_Index) =
                    SMB.Core_Wire.U32_Byte (Value, Byte_Index))
             and then
               (for all Index in Output'Range =>
                  (if Index - Output'First < Position
                     or else Index - Output'First >= Position + 4
                   then Output (Index) = Output'Old (Index)))
           else Output = Output'Old)
          and then
            (if Status'Old /= SMB.Ok then Status = Status'Old)
          and then
            (if Status'Old = SMB.Ok
               and then Position <= Output'Length
                 and then Output'Length - Position >= 4
             then Status = SMB.Ok)
   is
   begin
      if Status = SMB.Ok then
         SMB.Core_Wire.Write_U32 (Output, Position, Value, Status);
      end if;
   end Put_U32;

   procedure Put_U64
     (Output : in out SMB.Bytes;
      Position : Natural;
      Value : SMB.QWord;
      Status : in out SMB.Core_Status)
   with Pre => Output'Length <= SMB.Maximum_Frame_Size,
        Post =>
          (if Status = SMB.Ok then
             SMB.Core_Wire.Encoded_U64 (Output, Position) = Value
             and then
               (for all Byte_Index in 0 .. 7 =>
                  Output (Output'First + Position + Byte_Index) =
                    SMB.Core_Wire.U64_Byte (Value, Byte_Index))
             and then
               (for all Index in Output'Range =>
                  (if Index - Output'First < Position
                     or else Index - Output'First >= Position + 8
                   then Output (Index) = Output'Old (Index)))
           else Output = Output'Old)
          and then
            (if Status'Old /= SMB.Ok then Status = Status'Old)
          and then
            (if Status'Old = SMB.Ok
               and then Position <= Output'Length
                 and then Output'Length - Position >= 8
             then Status = SMB.Ok)
   is
   begin
      if Status = SMB.Ok then
         SMB.Core_Wire.Write_U64 (Output, Position, Value, Status);
      end if;
   end Put_U64;

   procedure Begin_Build
     (Output : out SMB.Bytes;
      Required : Natural;
      Status : out SMB.Core_Status)
   with Pre => Output'Length <= SMB.Maximum_Frame_Size,
        Post =>
          Status =
            (if Required <= Output'Length then SMB.Ok
             else SMB.Resource_Limit)
          and then
            (if Status = SMB.Ok then Required <= Output'Length
             else Required > Output'Length)
          and then
            (for all Index in Output'Range => Output (Index) = 0)
   is
   begin
      Status := SMB.Ok;
      Clear (Output);
      if Required > Output'Length then
         Status := SMB.Resource_Limit;
      end if;
   end Begin_Build;

   procedure Finish
     (Required : Natural;
      Capacity : Natural;
      Used : out Natural;
      Status : in out SMB.Core_Status)
   with Pre => Capacity <= SMB.Maximum_Frame_Size,
        Post =>
          Used <= Capacity
          and then
            (if Status = SMB.Ok
             then Used = Required and then Required <= Capacity
             else Used = 0)
          and then
            Status =
              (if Status'Old /= SMB.Ok then Status'Old
               elsif Required <= Capacity then SMB.Ok
               else SMB.Resource_Limit)
   is
   begin
      if Status = SMB.Ok and then Required <= Capacity then
         Used := Required;
      else
         if Status = SMB.Ok then
            Status := SMB.Resource_Limit;
         end if;
         Used := 0;
      end if;
   end Finish;

   procedure Build_Session_Setup
     (Token : SMB.Bytes;
      Output : out SMB.Bytes;
      Used : out Natural;
      Status : out SMB.Core_Status) is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         SMB.Spec.SMB2.Is_Session_Setup_Request);
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Zero_After);
      Required : constant Natural := 24 + Token'Length;
   begin
      Begin_Build (Output, Required, Status);
      Put_U16 (Output, 0, 25, Status);
      --  Flags 0, then SecurityMode SMB2_NEGOTIATE_SIGNING_ENABLED |
      --  SMB2_NEGOTIATE_SIGNING_REQUIRED (MS-SMB2 3.2.4.2.3).
      Put_Byte (Output, 3, 3, Status);
      --  Capabilities, Channel and PreviousSessionId stay zero.
      Put_U16 (Output, 12, 88, Status);
      --  The precondition keeps the token's length a Word.
      Put_U16 (Output, 14, SMB.Word (Token'Length), Status);
      if Status = SMB.Ok then
         Copy (Output, 24, Token, Status);
      end if;
      Finish (Required, Output'Length, Used, Status);
   end Build_Session_Setup;

   procedure Build_Tree_Connect
     (Name : SMB.Bytes;
      Output : out SMB.Bytes;
      Used : out Natural;
      Status : out SMB.Core_Status) is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         SMB.Spec.SMB2.Is_Tree_Connect_Request);
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Zero_After);
      Required : constant Natural := 8 + Name'Length;
   begin
      --  A path that is not UTF-16 is refused before anything is written,
      --  so that a failure leaves the whole buffer zero.
      if Name'Length mod 2 /= 0 then
         Clear (Output);
         Used := 0;
         Status := SMB.Invalid_Length;
         return;
      end if;
      Begin_Build (Output, Required, Status);
      Put_U16 (Output, 0, 9, Status);
      --  Flags stay zero.
      Put_U16 (Output, 4, 72, Status);
      --  Maximum_Name_Bytes keeps the length a Word.
      Put_U16 (Output, 6, SMB.Word (Name'Length), Status);
      if Status = SMB.Ok then
         Copy (Output, 8, Name, Status);
      end if;
      Finish (Required, Output'Length, Used, Status);
   end Build_Tree_Connect;

   --  The 56 bytes of a CREATE's fields (MS-SMB2 2.2.13), as Client_Create
   --  gives them; Build_Create puts the name after them.
   procedure Build_Create_Fields
     (Access_Mask, Disposition : SMB.DWord;
      Directory : Boolean;
      Name_Length : SMB.Word;
      Output : out SMB.Bytes;
      Status : out SMB.Core_Status)
   with Pre =>
     Output'Length = 56
     and then Disposition <= 5
     and then (if Directory then Disposition in 1 .. 3),
     Post =>
       Status = SMB.Ok
       and then SMB.Spec.SMB2.Is_Create_Fields
         (Output,
          SMB.Spec.SMB2.Client_Create
            (Desired_Access => Access_Mask,
             Disposition => Disposition,
             Directory => Directory,
             Name_Length => Name_Length))
       and then
         (for all Byte_Index in 0 .. 3 =>
            Output (Output'First + 24 + Byte_Index) =
              SMB.Core_Wire.U32_Byte (Access_Mask, Byte_Index))
       and then
         (for all Byte_Index in 0 .. 3 =>
            Output (Output'First + 28 + Byte_Index) =
              SMB.Core_Wire.U32_Byte
                ((if Directory then 16#10# else 0), Byte_Index))
       and then
         (for all Byte_Index in 0 .. 3 =>
            Output (Output'First + 36 + Byte_Index) =
              SMB.Core_Wire.U32_Byte (Disposition, Byte_Index))
       and then
         (for all Byte_Index in 0 .. 3 =>
            Output (Output'First + 40 + Byte_Index) =
              SMB.Core_Wire.U32_Byte
                (Create_Options (Access_Mask, Directory), Byte_Index))
       and then
         (for all Byte_Index in 0 .. 1 =>
            Output (Output'First + 46 + Byte_Index) =
              SMB.Core_Wire.U16_Byte (Name_Length, Byte_Index))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         SMB.Spec.SMB2.Is_Create_Fields);

      --  The fields that stay as Begin_Build cleared them: SecurityFlags,
      --  RequestedOplockLevel, SmbCreateFlags, Reserved and the create
      --  contexts' offset and length. Checked after each write, so that
      --  each check follows from one write's frame.
      function Zero_Fields_Hold return Boolean is
        (Output (Output'First + 2) = 0
         and then Output (Output'First + 3) = 0
         and then (for all I in 8 .. 23 => Output (Output'First + I) = 0)
         and then (for all I in 48 .. 55 => Output (Output'First + I) = 0))
      with Ghost,
        Pre => Output'Length = 56;
   begin
      Begin_Build (Output, 56, Status);
      pragma Assert (Zero_Fields_Hold);
      Put_U16 (Output, 0, 57, Status);
      pragma Assert (Zero_Fields_Hold);
      Put_U32 (Output, 4, 2, Status);
      pragma Assert (Zero_Fields_Hold);
      Put_U32 (Output, 24, Access_Mask, Status);
      pragma Assert (Zero_Fields_Hold);
      Put_U32 (Output, 28, (if Directory then 16#10# else 0), Status);
      pragma Assert (Zero_Fields_Hold);
      Put_U32 (Output, 32, 7, Status);
      pragma Assert (Zero_Fields_Hold);
      Put_U32 (Output, 36, Disposition, Status);
      pragma Assert (Zero_Fields_Hold);
      Put_U32 (Output, 40, Create_Options (Access_Mask, Directory), Status);
      pragma Assert (Zero_Fields_Hold);
      Put_U16 (Output, 44, 120, Status);
      pragma Assert (Zero_Fields_Hold);
      Output (Output'First + 46 .. Output'First + 47) :=
        (SMB.Core_Wire.U16_Byte (Name_Length, 0),
         SMB.Core_Wire.U16_Byte (Name_Length, 1));
      pragma Assert (Zero_Fields_Hold);
   end Build_Create_Fields;

   procedure Build_Create
     (Name : SMB.Bytes;
      Access_Mask, Disposition : SMB.DWord;
      Directory : Boolean;
      Output : out SMB.Bytes;
      Used : out Natural;
      Status : out SMB.Core_Status) is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         SMB.Spec.SMB2.Is_Create_Fields);
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         SMB.Spec.SMB2.Is_Create_Request);
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Zero_After);
      Required : constant Natural := 56 + Natural'Max (1, Name'Length);
      Request : constant SMB.Spec.SMB2.Create_Request :=
        SMB.Spec.SMB2.Client_Create
          (Desired_Access => Access_Mask,
           Disposition => Disposition,
           Directory => Directory,
           Name_Length => SMB.Word (Name'Length))
      with Ghost;
   begin
      --  A name that is not UTF-16 is refused before anything is written,
      --  so that a failure leaves the whole buffer zero.
      if Name'Length mod 2 /= 0 then
         Clear (Output);
         Used := 0;
         Status := SMB.Invalid_Length;
         return;
      end if;
      Begin_Build (Output, Required, Status);
      if Status /= SMB.Ok then
         Used := 0;
         return;
      end if;
      pragma Assert (Required <= Output'Length);
      --  The fields go into their own 56 bytes (it always succeeds there),
      --  the name straight after them; with no name, the one byte of
      --  Buffer stays zero.
      Build_Create_Fields
        (Access_Mask, Disposition, Directory, SMB.Word (Name'Length),
         Output (Output'First .. Output'First + 55), Status);
      --  The fields, proved on the slice, hold in the whole buffer.
      pragma Assert
        (SMB.Spec.SMB2.Is_Create_Fields
           (Output (Output'First .. Output'First + 55), Request));
      pragma Assert (SMB.Spec.SMB2.Is_Create_Fields (Output, Request));
      if Name'Length > 0 then
         Output (Output'First + 56 .. Output'First + 55 + Name'Length) :=
           Name;
      end if;
      pragma Assert (SMB.Spec.SMB2.Is_Create_Fields (Output, Request));
      Used := Required;
   end Build_Create;

   procedure Build_Read
     (File_Id : SMB.Bytes;
      Offset : SMB.QWord;
      Amount : Natural;
      Output : out SMB.Bytes;
      Used : out Natural;
      Status : out SMB.Core_Status) is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", SMB.Spec.SMB2.Is_Read_Request);
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Zero_After);
   begin
      Begin_Build (Output, 49, Status);
      Put_U16 (Output, 0, 49, Status);
      --  Padding: "SHOULD be set to 0x50" (MS-SMB2 3.2.4.6).
      Put_Byte (Output, 2, 16#50#, Status);
      Put_Byte
        (Output, 4, SMB.Core_Wire.U32_Byte (SMB.DWord (Amount), 0), Status);
      pragma Assert
        (if Status = SMB.Ok then
           Output (Output'First + 4) =
             SMB.Core_Wire.U32_Byte (SMB.DWord (Amount), 0));
      Put_Byte
        (Output, 5, SMB.Core_Wire.U32_Byte (SMB.DWord (Amount), 1), Status);
      pragma Assert
        (if Status = SMB.Ok then
           Output (Output'First + 5) =
             SMB.Core_Wire.U32_Byte (SMB.DWord (Amount), 1));
      Put_Byte
        (Output, 6, SMB.Core_Wire.U32_Byte (SMB.DWord (Amount), 2), Status);
      pragma Assert
        (if Status = SMB.Ok then
           Output (Output'First + 6) =
             SMB.Core_Wire.U32_Byte (SMB.DWord (Amount), 2));
      Put_Byte
        (Output, 7, SMB.Core_Wire.U32_Byte (SMB.DWord (Amount), 3), Status);
      pragma Assert
        (if Status = SMB.Ok then
           Output (Output'First + 7) =
             SMB.Core_Wire.U32_Byte (SMB.DWord (Amount), 3));
      Put_U64 (Output, 8, Offset, Status);
      if Status = SMB.Ok then
         Output (Output'First + 16 .. Output'First + 31) := File_Id;
      end if;
      pragma Assert
        (if Status = SMB.Ok then
           (for all Index in 0 .. 15 =>
              Output (Output'First + 16 + Index) =
                File_Id (File_Id'First + Index)));
      --  MinimumCount 0, and the first byte of Buffer, which "MUST be set to
      --  0" (3.2.4.6), stay as Begin_Build cleared them.
      Finish (49, Output'Length, Used, Status);
   end Build_Read;

   --  The 48 bytes before a WRITE's data: StructureSize, DataOffset,
   --  Length, Offset and FileId, the rest zero.
   procedure Build_Write_Fixed
     (File_Id : SMB.Bytes;
      Offset : SMB.QWord;
      Length : Natural;
      Output : out SMB.Bytes;
      Status : out SMB.Core_Status)
   with Pre => File_Id'Length = 16
     and then Length <= Maximum_Write_Chunk
     and then Output'Length = 48,
     Post =>
       Status = SMB.Ok
       and then SMB.Spec.SMB2.Is_Write_Fields
         (Output,
          SMB.Spec.SMB2.Client_Write
            (File_Id => File_Id,
             Offset => Offset,
             Length => SMB.DWord (Length)))
       and then
       (if Status = SMB.Ok then
          Output (Output'First + 4) =
            SMB.Core_Wire.U32_Byte (SMB.DWord (Length), 0)
          and then Output (Output'First + 5) =
            SMB.Core_Wire.U32_Byte (SMB.DWord (Length), 1)
          and then Output (Output'First + 6) =
            SMB.Core_Wire.U32_Byte (SMB.DWord (Length), 2)
          and then Output (Output'First + 7) =
            SMB.Core_Wire.U32_Byte (SMB.DWord (Length), 3)
          and then SMB.Core_Wire.Encoded_U64 (Output, 8) = Offset
          and then
            (for all Byte_Index in 0 .. 7 =>
               Output (Output'First + 8 + Byte_Index) =
                 SMB.Core_Wire.U64_Byte (Offset, Byte_Index))
          and then
            (for all Index in 0 .. 15 =>
               Output (Output'First + 16 + Index) =
                 File_Id (File_Id'First + Index)))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", SMB.Spec.SMB2.Is_Write_Fields);
   begin
      Begin_Build (Output, 48, Status);
      Put_U16 (Output, 0, 49, Status);
      Put_U16 (Output, 2, 112, Status);
      Put_Byte
        (Output, 4, SMB.Core_Wire.U32_Byte (SMB.DWord (Length), 0), Status);
      pragma Assert
        (if Status = SMB.Ok then
           Output (Output'First + 4) =
             SMB.Core_Wire.U32_Byte (SMB.DWord (Length), 0));
      Put_Byte
        (Output, 5, SMB.Core_Wire.U32_Byte (SMB.DWord (Length), 1), Status);
      pragma Assert
        (if Status = SMB.Ok then
           Output (Output'First + 5) =
             SMB.Core_Wire.U32_Byte (SMB.DWord (Length), 1));
      Put_Byte
        (Output, 6, SMB.Core_Wire.U32_Byte (SMB.DWord (Length), 2), Status);
      pragma Assert
        (if Status = SMB.Ok then
           Output (Output'First + 6) =
             SMB.Core_Wire.U32_Byte (SMB.DWord (Length), 2));
      Put_Byte
        (Output, 7, SMB.Core_Wire.U32_Byte (SMB.DWord (Length), 3), Status);
      pragma Assert
        (if Status = SMB.Ok then
           Output (Output'First + 7) =
             SMB.Core_Wire.U32_Byte (SMB.DWord (Length), 3));
      Put_U64 (Output, 8, Offset, Status);
      if Status = SMB.Ok then
         Copy (Output, 16, File_Id, Status);
      end if;
      --  Bytes 44 to 47 (Flags) stay zero, as Begin_Build cleared them.
   end Build_Write_Fixed;

   --  Build_Write's request: its fields, then the data right after them,
   --  is the specification's WRITE. Proved here, apart from Build_Write's
   --  context, where it took 464,000 steps; a proof aid only, never run (an
   --  assertion would read up to 960 KiB of data on every WRITE).
   pragma Assertion_Policy (Ghost => Ignore);
   procedure Lemma_Write_Request
     (Output : SMB.Bytes;
      Request : SMB.Spec.SMB2.Write_Request;
      Data : SMB.Bytes)
     with Ghost,
       Pre => Output'Length <= SMB.Maximum_Frame_Size
         and then Data'Length <= Maximum_Write_Chunk
         and then SMB.Spec.SMB2.Write_Fields_Size + Data'Length <=
           Output'Length
         and then Natural (Request.Data_Offset) =
           SMB.Spec.SMB2.Header_Size + SMB.Spec.SMB2.Write_Fields_Size
         and then SMB.QWord (Request.Length) = SMB.QWord (Data'Length)
         and then SMB.Spec.SMB2.Is_Write_Fields (Output, Request)
         and then
           (for all Index in 0 .. Data'Length - 1 =>
              Output (Output'First + 48 + Index) = Data (Data'First + Index)),
       Post => SMB.Spec.SMB2.Is_Write_Request (Output, Request, Data);

   procedure Lemma_Write_Request
     (Output : SMB.Bytes;
      Request : SMB.Spec.SMB2.Write_Request;
      Data : SMB.Bytes)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         SMB.Spec.SMB2.Is_Write_Request);
   begin
      pragma Assert (SMB.Spec.SMB2.Has_Bytes (Output, 48, Data));
      pragma Assert
        (SMB.Spec.SMB2.Is_Write_Request (Output, Request, Data));
   end Lemma_Write_Request;
   pragma Assertion_Policy (Ghost => Check);

   procedure Build_Write
     (File_Id : SMB.Bytes;
      Offset : SMB.QWord;
      Data : SMB.Bytes;
      Output : out SMB.Bytes;
      Used : out Natural;
      Status : out SMB.Core_Status) is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", SMB.Spec.SMB2.Is_Write_Fields);
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", SMB.Spec.SMB2.Is_Write_Request);
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Zero_After);
      Required : constant Natural := 48 + Data'Length;
      Request : constant SMB.Spec.SMB2.Write_Request :=
        SMB.Spec.SMB2.Client_Write
          (File_Id => File_Id,
           Offset => Offset,
           Length => SMB.DWord (Data'Length))
      with Ghost;
   begin
      Begin_Build (Output, Required, Status);
      if Status /= SMB.Ok then
         Used := 0;
         return;
      end if;
      pragma Assert (Required <= Output'Length);
      --  The fields go into their own 48 bytes, and the data, up to
      --  960 KiB, straight after them: the field steps' postconditions,
      --  checked at run time, then copy only those 48 bytes for 'Old.
      --  It always succeeds on 48 bytes.
      Build_Write_Fixed
        (File_Id, Offset, Data'Length,
         Output (Output'First .. Output'First + 47), Status);
      --  The fields, proved on the slice, hold in the whole buffer.
      pragma Assert
        (SMB.Spec.SMB2.Is_Write_Fields
           (Output (Output'First .. Output'First + 47), Request));
      pragma Assert (SMB.Spec.SMB2.Is_Write_Fields (Output, Request));
      if Data'Length > 0 then
         Output (Output'First + 48 .. Output'First + 47 + Data'Length) :=
           Data;
      end if;
      pragma Assert (SMB.Spec.SMB2.Is_Write_Fields (Output, Request));
      --  The bytes at fixed places, as the postcondition states them
      --  (constant cost; the data's own clause follows from the copy).
      pragma Assert
        (Output (Output'First + 4) =
           SMB.Core_Wire.U32_Byte (SMB.DWord (Data'Length), 0)
         and then Output (Output'First + 5) =
           SMB.Core_Wire.U32_Byte (SMB.DWord (Data'Length), 1)
         and then Output (Output'First + 6) =
           SMB.Core_Wire.U32_Byte (SMB.DWord (Data'Length), 2)
         and then Output (Output'First + 7) =
           SMB.Core_Wire.U32_Byte (SMB.DWord (Data'Length), 3));
      pragma Assert
        ((for all Byte_Index in 0 .. 7 =>
            Output (Output'First + 8 + Byte_Index) =
              SMB.Core_Wire.U64_Byte (Offset, Byte_Index))
         and then SMB.Core_Wire.Encoded_U64 (Output, 8) = Offset);
      pragma Assert
        (for all Byte_Index in 0 .. 15 =>
           Output (Output'First + 16 + Byte_Index) =
             File_Id (File_Id'First + Byte_Index));
      Used := Required;
      declare
         pragma Assertion_Policy (Ghost => Ignore);
      begin
         Lemma_Write_Request (Output, Request, Data);
      end;
   end Build_Write;

   procedure Build_Close
     (File_Id : SMB.Bytes;
      Output : out SMB.Bytes;
      Used : out Natural;
      Status : out SMB.Core_Status) is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         SMB.Spec.SMB2.Is_Close_Request);
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Zero_After);
   begin
      if Output'Length < 24 then
         Clear (Output);
         Used := 0;
         Status := SMB.Resource_Limit;
         return;
      end if;
      Begin_Build (Output, 24, Status);
      Put_U16 (Output, 0, 24, Status);
      Finish (24, Output'Length, Used, Status);
      if Status = SMB.Ok then
         Output (Output'First + 8 .. Output'First + 23) := File_Id;
      end if;
   end Build_Close;

   procedure Build_Query_Directory
     (File_Id : SMB.Bytes;
      Restart : Boolean;
      Output : out SMB.Bytes;
      Used : out Natural;
      Status : out SMB.Core_Status) is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         SMB.Spec.SMB2.Is_Query_Directory_Request);
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Zero_After);
      Required : constant Natural := 34;
   begin
      Begin_Build (Output, Required, Status);
      Put_U16 (Output, 0, 33, Status);
      if Status = SMB.Ok then
         Put_Byte (Output, 2, 37, Status);
         Put_Byte (Output, 3, (if Restart then 1 else 0), Status);
      end if;
      if Status = SMB.Ok then
         Output (Output'First + 8 .. Output'First + 23) := File_Id;
      end if;
      Put_U16 (Output, 24, 96, Status);
      Put_U16 (Output, 26, 2, Status);
      Put_U32 (Output, 28, Maximum_IO_Chunk, Status);
      if Status = SMB.Ok then
         Put_Byte (Output, 32, 16#2A#, Status);
         Put_Byte (Output, 33, 0, Status);
      end if;
      Finish (Required, Output'Length, Used, Status);
   end Build_Query_Directory;

   procedure Build_Disposition
     (File_Id : SMB.Bytes;
      Delete_File : Boolean;
      Output : out SMB.Bytes;
      Used : out Natural;
      Status : out SMB.Core_Status) is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         SMB.Spec.SMB2.Is_Set_Info_Request);
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         Zero_After);
   begin
      Begin_Build (Output, 33, Status);
      Put_U16 (Output, 0, 33, Status);
      if Status = SMB.Ok then
         Put_Byte (Output, 2, 1, Status);
         Put_Byte (Output, 3, 13, Status);
      end if;
      Put_U32 (Output, 4, 1, Status);
      Put_U16 (Output, 8, 96, Status);
      if Status = SMB.Ok then
         Copy (Output, 16, File_Id, Status);
         Put_Byte
           (Output, 32, (if Delete_File then 1 else 0), Status);
      end if;
      Finish (33, Output'Length, Used, Status);
   end Build_Disposition;

   procedure Build_Query_Information
     (File_Id : SMB.Bytes;
      Output : out SMB.Bytes;
      Used : out Natural;
      Status : out SMB.Core_Status) is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         SMB.Spec.SMB2.Is_Query_Info_Request);
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         Zero_After);
   begin
      Begin_Build (Output, 41, Status);
      Put_U16 (Output, 0, 41, Status);
      if Status = SMB.Ok then
         Put_Byte (Output, 2, 1, Status);
         Put_Byte (Output, 3, Network_Open_Information_Class, Status);
      end if;
      Put_U32 (Output, 4, Network_Open_Information_Size, Status);
      if Status = SMB.Ok then
         Copy (Output, 24, File_Id, Status);
      end if;
      Finish (41, Output'Length, Used, Status);
   end Build_Query_Information;

   procedure Build_End_Of_File
     (File_Id : SMB.Bytes;
      Size : SMB.QWord;
      Output : out SMB.Bytes;
      Used : out Natural;
      Status : out SMB.Core_Status) is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         SMB.Spec.SMB2.Is_Set_Info_Request);
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         Zero_After);
   begin
      Begin_Build (Output, 40, Status);
      Put_U16 (Output, 0, 33, Status);
      if Status = SMB.Ok then
         Put_Byte (Output, 2, 1, Status);
         Put_Byte (Output, 3, End_Of_File_Information_Class, Status);
      end if;
      Put_U32 (Output, 4, 8, Status);
      Put_U16 (Output, 8, 96, Status);
      if Status = SMB.Ok then
         Copy (Output, 16, File_Id, Status);
      end if;
      Put_U64 (Output, 32, Size, Status);
      Finish (40, Output'Length, Used, Status);
   end Build_End_Of_File;

   --  The 52 bytes before the name: SET_INFO's fields and the rename
   --  structure's header. Written on their own slice, as Build_Write_Fixed
   --  does, so that the proof does not carry each byte through every write
   --  to the whole buffer (that took Build_Rename's proof past the provers'
   --  limit on GitHub's runners).
   procedure Build_Rename_Fields
     (File_Id : SMB.Bytes;
      Name_Length : Natural;
      Output : out SMB.Bytes;
      Status : out SMB.Core_Status)
   with Pre => File_Id'Length = 16
     and then Name_Length <= Maximum_Name_Bytes
     and then Output'Length = 52,
     Post =>
       Status = SMB.Ok
       and then SMB.Core_Wire.Encoded_U16 (Output, 0) = 33
       and then Output (Output'First + 2) = 1
       and then Output (Output'First + 3) = 10
       and then SMB.Core_Wire.Encoded_U32 (Output, 4) =
         SMB.DWord (Rename_Information_Length (Name_Length))
       and then SMB.Core_Wire.Encoded_U16 (Output, 8) = 96
       and then
         (for all Index in 10 .. 15 => Output (Output'First + Index) = 0)
       and then
         (for all Index in 0 .. 15 =>
            Output (Output'First + 16 + Index) =
              File_Id (File_Id'First + Index))
       and then
         (for all Index in 32 .. 47 => Output (Output'First + Index) = 0)
       and then SMB.Core_Wire.Encoded_U32 (Output, 48) =
         SMB.DWord (Name_Length)
   is
   begin
      Begin_Build (Output, 52, Status);
      Put_U16 (Output, 0, 33, Status);
      Put_Byte (Output, 2, 1, Status);
      Put_Byte (Output, 3, 10, Status);
      --  Maximum_Name_Bytes keeps the length a DWord.
      Put_U32
        (Output, 4, SMB.DWord (Rename_Information_Length (Name_Length)),
         Status);
      Put_U16 (Output, 8, 96, Status);
      Copy (Output, 16, File_Id, Status);
      Put_U32 (Output, 48, SMB.DWord (Name_Length), Status);
      --  Bytes 10 to 15 and 32 to 47 stay zero, as Begin_Build cleared
      --  them.
   end Build_Rename_Fields;

   --  Build_Rename's request, from its bytes to the specifications, a step at
   --  a time and apart from Build_Rename's large context: as part of its
   --  postcondition this took 860,000 of the provers' 1,000,000 steps on
   --  the Mac and more than that on GitHub's runners. A proof aid only,
   --  never run.
   pragma Assertion_Policy (Ghost => Ignore);
   procedure Lemma_Rename_Request
     (Output : SMB.Bytes;
      Used : Natural;
      File_Id : SMB.Bytes;
      Name : SMB.Bytes)
     with Ghost,
       Pre => File_Id'Length = 16
         and then Name'Length <= Maximum_Name_Bytes
         and then Name'Length mod 2 = 0
         and then Output'Length <= SMB.Maximum_Frame_Size
         and then Used = Rename_Request_Length (Name'Length)
         and then Used <= Output'Length
         and then SMB.Core_Wire.Encoded_U16 (Output, 0) = 33
         and then Output (Output'First + 2) = 1
         and then Output (Output'First + 3) = 10
         and then SMB.Core_Wire.Encoded_U32 (Output, 4) =
           SMB.DWord (Rename_Information_Length (Name'Length))
         and then SMB.Core_Wire.Encoded_U16 (Output, 8) = 96
         and then
           (for all Index in 10 .. 15 => Output (Output'First + Index) = 0)
         and then
           (for all Index in 0 .. 15 =>
              Output (Output'First + 16 + Index) =
                File_Id (File_Id'First + Index))
         and then
           (for all Index in 32 .. 47 => Output (Output'First + Index) = 0)
         and then SMB.Core_Wire.Encoded_U32 (Output, 48) =
           SMB.DWord (Name'Length)
         and then
           (for all Index in 0 .. Name'Length - 1 =>
              Output (Output'First + 52 + Index) = Name (Name'First + Index))
         and then
           (for all Index in 52 + Name'Length .. Used - 1 =>
              Output (Output'First + Index) = 0),
       Post =>
         SMB.Spec.SMB2.Is_Set_Info_Request
           (Output,
            SMB.Spec.SMB2.Client_Set_Info
              (SMB.Spec.FSCC.File_Rename_Information,
               SMB.DWord (Rename_Information_Length (Name'Length)),
               File_Id),
            Output (Output'First + 32 .. Output'First + (Used - 1)))
         and then SMB.Spec.FSCC.Is_Rename_Information
           (Output (Output'First + 32 .. Output'First + (Used - 1)),
            False, Name);

   procedure Lemma_Rename_Request
     (Output : SMB.Bytes;
      Used : Natural;
      File_Id : SMB.Bytes;
      Name : SMB.Bytes)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         SMB.Spec.SMB2.Is_Set_Info_Request);
      Info : constant SMB.Bytes :=
        Output (Output'First + 32 .. Output'First + (Used - 1));
      Request : constant SMB.Spec.SMB2.Set_Info_Request :=
        SMB.Spec.SMB2.Client_Set_Info
          (SMB.Spec.FSCC.File_Rename_Information,
           SMB.DWord (Rename_Information_Length (Name'Length)), File_Id);
   begin
      pragma Assert (SMB.Spec.Encoding.LE16 (Output, 0) = 33);
      pragma Assert
        (SMB.Spec.Encoding.LE32 (Output, 4) = Request.Buffer_Length);
      pragma Assert (SMB.Spec.Encoding.LE16 (Output, 8) = 96);
      pragma Assert (SMB.Spec.Encoding.LE16 (Output, 10) = 0);
      pragma Assert (SMB.Spec.Encoding.LE32 (Output, 12) = 0);
      pragma Assert (SMB.Spec.SMB2.Has_Bytes (Output, 16, Request.File_Id));
      pragma Assert
        (for all Index in 0 .. Info'Length - 1 =>
           Output (Output'First + 32 + Index) = Info (Info'First + Index));
      pragma Assert (SMB.Spec.SMB2.Has_Bytes (Output, 32, Info));
      pragma Assert
        (SMB.Spec.SMB2.Has_Bytes_At_Offset (Output, 32, 96, Info));
      pragma Assert
        (SMB.Spec.SMB2.Is_Set_Info_Request (Output, Request, Info));
      pragma Assert
        (Info'Length = SMB.Spec.FSCC.Rename_Information_Length (Name'Length));
      pragma Assert (Info (Info'First) = 0);
      pragma Assert (SMB.Spec.Encoding.LE64 (Info, 8) = 0);
      pragma Assert
        (SMB.Spec.Encoding.LE32 (Info, 16) = SMB.DWord (Name'Length));
      pragma Assert
        (for all Index in 0 .. Name'Length - 1 =>
           Info (Info'First + 20 + Index) = Name (Name'First + Index));
      pragma Assert (SMB.Spec.FSCC.Is_Rename_Information (Info, False, Name));
   end Lemma_Rename_Request;
   pragma Assertion_Policy (Ghost => Check);

   procedure Build_Rename
     (File_Id : SMB.Bytes;
      Name : SMB.Bytes;
      Output : out SMB.Bytes;
      Used : out Natural;
      Status : out SMB.Core_Status) is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         SMB.Spec.SMB2.Is_Set_Info_Request);
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Zero_After);
      --  The padding after a short name stays as Begin_Build cleared it.
      Required : constant Natural := Rename_Request_Length (Name'Length);
   begin
      --  A name that is not UTF-16 is refused before anything is written,
      --  so that a failure leaves the whole buffer zero.
      if Name'Length mod 2 /= 0 then
         Clear (Output);
         Used := 0;
         Status := SMB.Invalid_Length;
         return;
      end if;
      Begin_Build (Output, Required, Status);
      if Status /= SMB.Ok then
         Used := 0;
         return;
      end if;
      Build_Rename_Fields
        (File_Id, Name'Length, Output (Output'First .. Output'First + 51),
         Status);
      pragma Assert
        (for all Index in 0 .. 15 =>
           Output (Output'First + 16 + Index) =
             File_Id (File_Id'First + Index));
      if Name'Length > 0 then
         Output (Output'First + 52 .. Output'First + 51 + Name'Length) :=
           Name;
      end if;
      pragma Assert
        (for all Index in 0 .. 15 =>
           Output (Output'First + 16 + Index) =
             File_Id (File_Id'First + Index));
      pragma Assert
        ((for all Index in 10 .. 15 => Output (Output'First + Index) = 0)
         and then
           (for all Index in 32 .. 47 => Output (Output'First + Index) = 0));
      pragma Assert
        (Output (Output'First + 10 .. Output'First + 15) =
           SMB.Bytes'(10 .. 15 => 0)
         and then Output (Output'First + 32 .. Output'First + 47) =
           SMB.Bytes'(32 .. 47 => 0));
      Used := Required;
      if Status = SMB.Ok then
         declare
            pragma Assertion_Policy (Ghost => Ignore);
         begin
            Lemma_Rename_Request (Output, Used, File_Id, Name);
         end;
      end if;
   end Build_Rename;

   procedure Build_Simple
     (Output : out SMB.Bytes;
      Used : out Natural;
      Status : out SMB.Core_Status) is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         SMB.Spec.SMB2.Is_Logoff_Request);
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         SMB.Spec.SMB2.Is_Tree_Disconnect_Request);
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Zero_After);
   begin
      Begin_Build (Output, 4, Status);
      Put_U16 (Output, 0, 4, Status);
      --  Reserved stays zero.
      Finish (4, Output'Length, Used, Status);
   end Build_Simple;

   function Fits
     (Value : SMB.DWord; Available : Natural) return Boolean is
     (SMB.QWord (Value) <= SMB.QWord (Available));

   procedure Read_U16
     (Packet : SMB.Bytes; Offset : Natural; Value : out SMB.Word;
      Status : in out SMB.Core_Status)
   with Pre => Packet'Length <= SMB.Maximum_Frame_Size,
        Post =>
          (if Status = SMB.Ok then
             Offset <= Packet'Length
             and then Packet'Length - Offset >= 2
             and then
             Value = SMB.Core_Wire.Encoded_U16 (Packet, Offset)
           else Value = 0)
   is
   begin
      Value := 0;
      if Status = SMB.Ok then
         SMB.Core_Wire.Read_U16 (Packet, Offset, Value, Status);
      end if;
   end Read_U16;

   procedure Read_U32
     (Packet : SMB.Bytes; Offset : Natural; Value : out SMB.DWord;
      Status : in out SMB.Core_Status)
   with Pre => Packet'Length <= SMB.Maximum_Frame_Size,
        Post =>
          (if Status = SMB.Ok then
             Offset <= Packet'Length
             and then Packet'Length - Offset >= 4
             and then Value = SMB.Core_Wire.Encoded_U32 (Packet, Offset))
   is
   begin
      Value := 0;
      if Status = SMB.Ok then
         if Offset > Packet'Length
           or else Packet'Length - Offset < 4
         then
            Status := SMB.Invalid_Offset;
         else
            SMB.Core_Wire.Read_U32 (Packet, Offset, Value, Status);
         end if;
      end if;
   end Read_U32;

   procedure Read_U64
     (Packet : SMB.Bytes; Offset : Natural; Value : out SMB.QWord;
      Status : in out SMB.Core_Status)
   with Pre => Packet'Length <= SMB.Maximum_Frame_Size,
        Post =>
          (if Status = SMB.Ok then
             Offset <= Packet'Length
             and then Packet'Length - Offset >= 8
             and then Value = SMB.Core_Wire.Encoded_U64 (Packet, Offset))
   is
   begin
      Value := 0;
      if Status = SMB.Ok then
         SMB.Core_Wire.Read_U64 (Packet, Offset, Value, Status);
      end if;
   end Read_U64;

   procedure Parse_Error
      (Packet : SMB.Bytes;
      Info : out Response_Info;
      Status : out SMB.Core_Status)
   with Pre => Packet'Length <= SMB.Maximum_Frame_Size,
        Post =>
     (if Status = SMB.Ok then
        Info.Data_Offset <= Packet'Length
        and then Info.Data_Length <= Packet'Length - Info.Data_Offset);

   procedure Parse_Error
     (Packet : SMB.Bytes;
      Info : out Response_Info;
      Status : out SMB.Core_Status) is
      Count : SMB.Word := 0;
      Byte_Count : SMB.DWord := 0;
      Available : Natural := 0;
   begin
      Info := (others => <>);
      Status := SMB.Ok;
      if Packet'Length < 72 then
         Status := SMB.Invalid_Length;
         return;
      end if;
      Available := Packet'Length - 72;
      --  ErrorContextCount is not looked at, nor is ErrorData: nothing here
      --  needs the details of an error.
      Read_U16 (Packet, 64, Count, Status);
      if Count /= 9 then
         Status := SMB.Invalid_Protocol;
         return;
      end if;
      Read_U32 (Packet, 68, Byte_Count, Status);
      if Status /= SMB.Ok
        or else not Fits (Byte_Count, Available)
      then
         Status := SMB.Invalid_Offset;
      end if;
   end Parse_Error;

   --  A TREE_CONNECT response without an error. This is apart from
   --  Parse_Response only for the proof, which did not get through that
   --  one's postcondition otherwise.
   procedure Parse_Tree_Connect
     (Packet : SMB.Bytes;
      Info : out Response_Info;
      Status : out SMB.Core_Status)
   with Pre => Packet'Length <= SMB.Maximum_Frame_Size,
        Post =>
     (if Status = SMB.Ok then
        Packet'Length >= 80
        and then Info.Data_Offset = 0
        and then Info.Data_Length = 0
        and then Info.Tree_Id /= 0
        and then Info.Tree_Id = SMB.Core_Wire.Encoded_U32 (Packet, 36)
        and then Info.Is_Disk = (Packet (Packet'First + 66) = Disk_Share)
        and then Info.Encrypt_Data =
          ((SMB.Core_Wire.Encoded_U32 (Packet, 68)
              and Share_Encrypt_Data) /= 0));

   procedure Parse_Tree_Connect
     (Packet : SMB.Bytes;
      Info : out Response_Info;
      Status : out SMB.Core_Status) is
   begin
      Info := (others => <>);
      if Packet'Length < 80 then
         Status := SMB.Invalid_Length;
         return;
      end if;
      Info.Tree_Id := SMB.Core_Wire.Encoded_U32 (Packet, 36);
      if SMB.Core_Wire.Encoded_U16 (Packet, 64) /= 16
        or else Packet (Packet'First + 66) not in
          Disk_Share | Pipe_Share | Printer_Share
        or else Info.Tree_Id = 0
      then
         Status := SMB.Invalid_Protocol;
         return;
      end if;
      Info.Is_Disk := Packet (Packet'First + 66) = Disk_Share;
      Info.Encrypt_Data :=
        (SMB.Core_Wire.Encoded_U32 (Packet, 68)
           and Share_Encrypt_Data) /= 0;
      Status := SMB.Ok;
   end Parse_Tree_Connect;

   procedure Parse_Response
     (Packet : SMB.Bytes;
      Command : SMB.Core_Wire.Command_Code;
      Nt_Status : SMB.DWord;
      Info : out Response_Info;
      Status : out SMB.Core_Status) is
      Structure : SMB.Word := 0;
      Word_Value : SMB.Word := 0;
      DWord_Value : SMB.DWord := 0;
      Offset : Natural;
      Length : Natural;
      Header_Status : SMB.Core_Status := SMB.Ok;
   begin
      Info := (others => <>);
      Status := SMB.Ok;
      case Command is
         when Negotiate_Command | Session_Setup_Command | Logoff_Command
            | Tree_Connect_Command | Tree_Disconnect_Command
            | Create_Command | Close_Command | Read_Command | Write_Command
            | Query_Directory_Command | Query_Info_Command
            | Set_Info_Command =>
            null;
         when others =>
            Status := SMB.Unsupported_Feature;
            return;
      end case;
      if Nt_Status /= SMB.Success
        and then not (Command = Session_Setup_Command
                      and then Nt_Status = SMB.Status_More_Processing_Required)
      then
         Parse_Error (Packet, Info, Status);
         return;
      end if;
      if Packet'Length < 64 then
         Status := SMB.Invalid_Length;
         return;
      end if;
      if Command = Negotiate_Command then
         if Packet'Length < 128 then
            Status := SMB.Invalid_Length;
            return;
         end if;
         Read_U16 (Packet, 64, Structure, Header_Status);
         Read_U16 (Packet, 66, Word_Value, Header_Status);
         if Structure /= 65
           or else (Word_Value and 1) = 0
         then
            Status := SMB.Invalid_Protocol;
            return;
         end if;
         Read_U16 (Packet, 68, Info.Dialect, Header_Status);
         if Info.Dialect /= SMB.SMB2_Dialect_0210
           and then Info.Dialect /= SMB.SMB2_Dialect_0311
         then
            Status := SMB.Unsupported_Feature;
            return;
         end if;
         Read_U64 (Packet, 40, Info.Session_Id, Header_Status);
         Read_U32 (Packet, 36, Info.Tree_Id, Header_Status);
         Read_U32 (Packet, 88, DWord_Value, Header_Status);
         Info.Large_MTU :=
           (SMB.Core_Wire.Encoded_U32 (Packet, 88)
              and Large_MTU_Capability) /= 0;
         --  Multichannel, persistent handles, directory leasing and
         --  encryption (16#78#) are SMB 3 capabilities: a 2.1 server must
         --  not claim them, and a 3.1.1 server may, though we use none.
         if Info.Session_Id /= 0 or else Info.Tree_Id /= 0
           or else (Info.Dialect = SMB.SMB2_Dialect_0210
                    and then (DWord_Value and 16#78#) /= 0)
         then
            Status := SMB.Invalid_Protocol;
            return;
         end if;
         DWord_Value := SMB.Core_Wire.Encoded_U32 (Packet, 96);
         if DWord_Value = 0 then
            Status := SMB.Invalid_Value;
            return;
         end if;
         Info.Max_Read :=
           Natural (SMB.DWord'Min
             ((if Info.Large_MTU then Maximum_Read_Chunk
               else Maximum_IO_Chunk),
              DWord_Value));
         DWord_Value := SMB.Core_Wire.Encoded_U32 (Packet, 100);
         if DWord_Value = 0 then
            Status := SMB.Invalid_Value;
            return;
         end if;
         Info.Max_Write :=
           Natural (SMB.DWord'Min
             ((if Info.Large_MTU then Maximum_Write_Chunk
               else Maximum_IO_Chunk),
              DWord_Value));
         Read_U16 (Packet, 120, Word_Value, Header_Status);
         Read_U16 (Packet, 122, Structure, Header_Status);
         if Header_Status /= SMB.Ok then
            Status := Header_Status;
            return;
         end if;
         --  An offset past the end is wrong even for an empty token, which
         --  the final bounds check never sees.
         if SMB.QWord (Word_Value) > SMB.QWord (Packet'Length)
           or else SMB.QWord (Structure) >
             SMB.QWord (Packet'Length) - SMB.QWord (Word_Value)
         then
            Status := SMB.Invalid_Offset;
            return;
         end if;
         if Structure > 0 then
            if Word_Value < 128 then
               Status := SMB.Invalid_Offset;
               return;
            end if;
            Offset := Natural (Word_Value);
            Length := Natural (Structure);
            Info.Data_Offset := Offset;
            Info.Data_Length := Length;
         end if;
      elsif Command = Session_Setup_Command then
         if Packet'Length < 72 then
            Status := SMB.Invalid_Length;
            return;
         end if;
         Read_U16 (Packet, 64, Structure, Header_Status);
         Read_U16 (Packet, 66, Word_Value, Header_Status);
         Read_U64 (Packet, 40, Info.Session_Id, Header_Status);
         if Structure /= 9
           or else (Word_Value /= 0 and then Word_Value /= 4)
           or else Info.Session_Id = 0
         then
            Status := SMB.Invalid_Protocol;
            return;
         end if;
         Info.Encrypt_Data := Word_Value = 4;
         Offset := Natural (SMB.Core_Wire.Encoded_U16 (Packet, 68));
         Length := Natural (SMB.Core_Wire.Encoded_U16 (Packet, 70));
         if Length > 0 and then Offset < 72 then
            Status := SMB.Invalid_Offset;
            return;
         end if;
         Info.Data_Offset := Offset;
         Info.Data_Length := Length;
      elsif Command = Tree_Connect_Command then
         Parse_Tree_Connect (Packet, Info, Status);
      elsif Command = Create_Command then
         if Packet'Length < 152 then
            Status := SMB.Invalid_Length;
            return;
         end if;
         Read_U16 (Packet, 64, Structure, Header_Status);
         --  The flag for a reparse point, 1, is for the caller, who knows
         --  whether the server should have followed it. There is no other.
         if Structure /= 89
           or else Packet (Packet'First + 66) /= 0
           or else Packet (Packet'First + 67) > 1
         then
            Status := SMB.Unsupported_Feature;
            return;
         end if;
         for I in 0 .. 15 loop
            Info.File_Id (I) := Packet (Packet'First + 128 + I);
         end loop;
         Read_U32 (Packet, 144, DWord_Value, Header_Status);
         if not Fits (DWord_Value, Packet'Length) then
            Status := SMB.Invalid_Offset;
            return;
         end if;
         Offset := Natural (DWord_Value);
         --  Fits above already bounds the offset; this check is for the prover.
         if Offset > Packet'Length then
            Status := SMB.Invalid_Offset;
            return;
         end if;
         Read_U32 (Packet, 148, DWord_Value, Header_Status);
         if not Fits (DWord_Value, Packet'Length - Offset) then
            Status := SMB.Invalid_Offset;
            return;
         end if;
         if DWord_Value /= 0 then
            Status := SMB.Unsupported_Feature;
         end if;
      elsif Command = Read_Command then
         if Packet'Length < 80 then
            Status := SMB.Invalid_Length;
            return;
         end if;
         Read_U16 (Packet, 64, Structure, Header_Status);
         if Structure /= 17 then
            Status := SMB.Invalid_Protocol;
            return;
         end if;
         Offset := Natural (Packet (Packet'First + 66));
         Read_U32 (Packet, 68, DWord_Value, Header_Status);
         if DWord_Value > SMB.DWord (Maximum_Read_Chunk)
           or else SMB.Core_Wire.Encoded_U32 (Packet, 68) >
             SMB.DWord (Maximum_Read_Chunk)
         then
            Status := SMB.Invalid_Length;
            return;
         end if;
         Length := Natural (DWord_Value);
         if Length > 0 and then Offset < 80
         then
            Status := SMB.Invalid_Offset;
            return;
         end if;
         Info.Data_Offset := Offset;
         Info.Data_Length := Length;
      elsif Command = Write_Command then
         if Packet'Length < 80 then
            Status := SMB.Invalid_Length;
            return;
         end if;
         Read_U16 (Packet, 64, Structure, Header_Status);
         Read_U32 (Packet, 68, DWord_Value, Header_Status);
         if Structure /= 17 or else DWord_Value = 0
           or else DWord_Value > SMB.DWord (Maximum_Write_Chunk)
           or else SMB.Core_Wire.Encoded_U32 (Packet, 68) >
             SMB.DWord (Maximum_Write_Chunk)
         then
            Status := SMB.Invalid_Protocol;
            return;
         end if;
         Info.Count :=
           Natural (SMB.Core_Wire.Encoded_U32 (Packet, 68));
      elsif Command = Close_Command then
         if Packet'Length < 124 then
            Status := SMB.Invalid_Length;
            return;
         end if;
         Read_U16 (Packet, 64, Structure, Header_Status);
         Word_Value := SMB.Core_Wire.Encoded_U16 (Packet, 66);
         if Structure /= 60 or else (Word_Value and 16#FFFE#) /= 0 then
            Status := SMB.Invalid_Protocol;
         end if;
      --  QUERY_DIRECTORY and QUERY_INFO responses have the same layout.
      elsif Command = Query_Directory_Command
        or else Command = Query_Info_Command
      then
         if Packet'Length < 72 then
            Status := SMB.Invalid_Length;
            return;
         end if;
         Read_U16 (Packet, 64, Structure, Header_Status);
         Word_Value := SMB.Core_Wire.Encoded_U16 (Packet, 66);
         DWord_Value := SMB.Core_Wire.Encoded_U32 (Packet, 68);
         if Structure /= 9
           or else DWord_Value > SMB.DWord (Maximum_IO_Chunk)
         then
            Status := SMB.Invalid_Protocol;
            return;
         end if;
         Offset := Natural (Word_Value);
         Length := Natural (DWord_Value);
         if Length > 0 and then Offset < 72
         then
            Status := SMB.Invalid_Offset;
            return;
         end if;
         Info.Data_Offset :=
           Natural (SMB.Core_Wire.Encoded_U16 (Packet, 66));
         Info.Data_Length :=
           Natural (SMB.Core_Wire.Encoded_U32 (Packet, 68));
      elsif Command = Set_Info_Command then
         if Packet'Length < 66 then
            Status := SMB.Invalid_Length;
            return;
         end if;
         Read_U16 (Packet, 64, Structure, Header_Status);
         if Structure /= 2 then
            Status := SMB.Invalid_Protocol;
         end if;
      elsif Command = Tree_Disconnect_Command
        or else Command = Logoff_Command
      then
         if Packet'Length < 68 then
            Status := SMB.Invalid_Length;
            return;
         end if;
         Read_U16 (Packet, 64, Structure, Header_Status);
         if Structure /= 4 then
            Status := SMB.Invalid_Protocol;
         end if;
      else
         Status := SMB.Unsupported_Feature;
      end if;
      if Header_Status /= SMB.Ok and then Status = SMB.Ok then
         Status := Header_Status;
      end if;
      --  The one bounds check of the data that a branch above recorded.
      if Status = SMB.Ok
        and then
          (Info.Data_Offset > Packet'Length
           or else Info.Data_Length > Packet'Length - Info.Data_Offset)
      then
         Status := SMB.Invalid_Offset;
      end if;
   end Parse_Response;

   procedure Parse_Directory_Entry
     (Buffer : SMB.Bytes;
      Cursor : in out Natural;
      Info : out Directory_Info;
      Status : out SMB.Core_Status) is
      Next_Offset : SMB.DWord;
      Name_Length : SMB.DWord;
      Entry_Length : Natural;
      Remaining : Natural;
      Short_Name_Length : SMB.Byte;
      Name_Offset_Value : Natural;
      Name_Length_Value : Natural;
      Text_Status : SMB.Core_Status;
   begin
      Info := (others => <>);
      Status := SMB.Ok;
      if Cursor >= Buffer'Length then
         Status := SMB.Invalid_Length;
         return;
      end if;
      Remaining := Buffer'Length - Cursor;
      if Remaining < 104 then
         Status := SMB.Invalid_Length;
         return;
      end if;
      Next_Offset := SMB.Core_Wire.Encoded_U32 (Buffer, Cursor);
      Info.Size := SMB.Core_Wire.Encoded_U64 (Buffer, Cursor + 40);
      Info.Attributes :=
        SMB.Core_Wire.Encoded_U32 (Buffer, Cursor + 56);
      Info.Creation_Time := SMB.Core_Wire.Encoded_U64 (Buffer, Cursor + 8);
      Info.Last_Access_Time :=
        SMB.Core_Wire.Encoded_U64 (Buffer, Cursor + 16);
      Info.Last_Write_Time :=
        SMB.Core_Wire.Encoded_U64 (Buffer, Cursor + 24);
      Info.Change_Time := SMB.Core_Wire.Encoded_U64 (Buffer, Cursor + 32);
      --  EaSize, at 64, is the tag of a reparse point.
      Info.Is_Link := (Info.Attributes and 16#400#) /= 0
        and then
          (SMB.Core_Wire.Encoded_U32 (Buffer, Cursor + 64)
             and 16#2000_0000#) /= 0;
      Name_Length := SMB.Core_Wire.Encoded_U32 (Buffer, Cursor + 60);
      Short_Name_Length := Buffer (Buffer'First + Cursor + 68);
      if not Fits (Name_Length, Remaining - 104)
        or else not Fits (Name_Length, Maximum_Name_Bytes)
        or else Name_Length = 0
        or else Short_Name_Length > 24
        or else Short_Name_Length mod 2 /= 0
      then
         Status := SMB.Invalid_Offset;
         return;
      end if;
      if Name_Length mod 2 /= 0 then
         Status := SMB.Invalid_Offset;
         return;
      end if;
      if Next_Offset = 0 then
         Entry_Length := Remaining;
         Info.Next_Cursor := Buffer'Length;
      elsif Next_Offset >= SMB.DWord (Remaining)
        or else Next_Offset < 104
        or else Next_Offset mod 8 /= 0
      then
         Status := SMB.Invalid_Offset;
         return;
      else
         Entry_Length := Natural (Next_Offset);
         Info.Next_Cursor := Cursor + Entry_Length;
      end if;
      if Entry_Length > Remaining
        or else (Next_Offset /= 0 and then Entry_Length = Remaining)
        or else Natural (Name_Length) > Entry_Length - 104
      then
         Status := SMB.Invalid_Offset;
         return;
      end if;
      Name_Offset_Value := Cursor + 104;
      Name_Length_Value := Natural (Name_Length);
      SMB.Core_Text.Validate_UTF16
        (Buffer (Buffer'First + Name_Offset_Value
           .. Buffer'Last
             - (Buffer'Length - Name_Offset_Value - Name_Length_Value)),
         Text_Status);
      if Text_Status /= SMB.Ok then
         Status := Text_Status;
         return;
      end if;
      Info.Name_Offset := Name_Offset_Value;
      Info.Name_Length := Name_Length_Value;
      Cursor := Info.Next_Cursor;
   end Parse_Directory_Entry;

   procedure Count_Directory_Page
     (Pages : in out Natural;
      Status : out SMB.Core_Status) is
   begin
      if Pages >= Maximum_Directory_Pages then
         Status := SMB.Resource_Limit;
      else
         Pages := Pages + 1;
         Status := SMB.Ok;
      end if;
   end Count_Directory_Page;

   procedure Count_Directory_Entry
     (Entries : in out Natural;
      Status : out SMB.Core_Status) is
   begin
      if Entries >= Maximum_Directory_Entries then
         Status := SMB.Resource_Limit;
      else
         Entries := Entries + 1;
         Status := SMB.Ok;
      end if;
   end Count_Directory_Entry;
end SMB.Core_Protocol;
