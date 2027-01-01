with SMB.Core_Protocol;

package body SMB.Core_Transfer
  with SPARK_Mode
is
   use type SMB.Engine.Request_Expectation;

   function Command_Of
     (Kind : Transfer_Kind) return SMB.Core_Wire.Command_Code
   is (if Kind = Read_Transfer then 8 else 9);

   --  Looks for a file that is open on the current share for such a call.
   procedure Find_File
     (State : SMB.Engine.Engine_State;
      File : SMB.Engine.Handle_Token;
      Kind : Transfer_Kind;
      File_Id : out File_Id_Bytes;
      Status : out SMB.Core_Status)
   with
     Post =>
       (if Status = SMB.Ok then
          Has_File_Id (State, File, Kind, File_Id)
          and then SMB.Engine.Valid_Handle
            (State, File, Kind = Read_Transfer, Kind = Write_Transfer))
   is
      Access_Mode : SMB.Engine.Access_Kind;
      Is_Directory : Boolean;
   begin
      SMB.Engine.Validate_Handle
        (State, File, Kind = Read_Transfer, Kind = Write_Transfer,
         File_Id, Access_Mode, Is_Directory, Status);
      if Status = SMB.Ok and then Is_Directory then
         Status := SMB.Invalid_Value;
      end if;
   end Find_File;

   --  The lemmas and the other ghost code of Prepare_Read and Prepare_Write
   --  are for the proof and never run. They would copy the engine's state and
   --  go through its table of files for every request.
   pragma Assertion_Policy (Ghost => Ignore);

   --  A request that has begun changes no file, so Packet, which has the
   --  FileId from before, is for the same file.
   procedure Lemma_Same_File
     (Before, After : SMB.Engine.Engine_State;
      File : SMB.Engine.Handle_Token;
      Kind : Transfer_Kind;
      File_Id : File_Id_Bytes;
      Packet : SMB.Bytes)
   with
     Ghost,
     Pre =>
       Packet'Length in Header_Size + 32 .. SMB.Maximum_Frame_Size
       and then Request_File_Id (Packet) = File_Id
       and then Has_File_Id (Before, File, Kind, File_Id)
       and then SMB.Engine.Handle_Table_Equivalent (Before, After)
       and then SMB.Engine.Current_Phase (Before) =
         SMB.Engine.Current_Phase (After)
       and then SMB.Engine.Current_Owner_Id (Before) =
         SMB.Engine.Current_Owner_Id (After)
       and then SMB.Engine.Current_Epoch (Before) =
         SMB.Engine.Current_Epoch (After),
     Post => Has_File_Id (After, File, Kind, Request_File_Id (Packet));

   procedure Lemma_Same_File
     (Before, After : SMB.Engine.Engine_State;
      File : SMB.Engine.Handle_Token;
      Kind : Transfer_Kind;
      File_Id : File_Id_Bytes;
      Packet : SMB.Bytes) is
   begin
      pragma Assert
        (for all Mode in SMB.Engine.Access_Kind =>
           SMB.Engine.Handle_Matches_In_States
             (Before, After, File, File_Id, Mode, False));
      pragma Assert
        (for all Mode in SMB.Engine.Access_Kind =>
           SMB.Engine.Handle_Matches_Equivalent
             (After, File, File_Id, Request_File_Id (Packet), Mode, False));
      pragma Assert
        (Has_File_Id (After, File, Kind, Request_File_Id (Packet)));
   end Lemma_Same_File;

   --  What starts with the same bytes has the same fields of a WRITE, also
   --  if its FileId comes from another place with the same bytes.
   procedure Lemma_Write_Fields
     (Left, Right : SMB.Bytes;
      Left_Id, Right_Id : File_Id_Bytes;
      Offset : SMB.QWord;
      Length : SMB.DWord)
   with
     Ghost,
     Pre =>
       Left'Length in
         SMB.Spec.SMB2.Write_Fields_Size .. SMB.Maximum_Frame_Size
       and then Right'Length in
         SMB.Spec.SMB2.Write_Fields_Size .. SMB.Maximum_Frame_Size
       and then
         (for all Index in 0 .. SMB.Spec.SMB2.Write_Fields_Size - 1 =>
            Right (Right'First + Index) = Left (Left'First + Index))
       and then Left_Id = Right_Id
       and then SMB.Spec.SMB2.Is_Write_Fields
         (Left, SMB.Spec.SMB2.Client_Write (Left_Id, Offset, Length)),
     Post =>
       SMB.Spec.SMB2.Is_Write_Fields
         (Right, SMB.Spec.SMB2.Client_Write (Right_Id, Offset, Length));

   procedure Lemma_Write_Fields
     (Left, Right : SMB.Bytes;
      Left_Id, Right_Id : File_Id_Bytes;
      Offset : SMB.QWord;
      Length : SMB.DWord)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         SMB.Spec.SMB2.Is_Write_Fields);
   begin
      null;
   end Lemma_Write_Fields;

   pragma Assertion_Policy (Ghost => Check);

   procedure Start
     (Value : out Transfer;
      State : SMB.Engine.Engine_State;
      Kind : Transfer_Kind;
      Token : SMB.Engine.Handle_Token;
      Offset : SMB.QWord;
      Total : Natural;
      Go_On : Boolean;
      Status : out SMB.Core_Status)
   is
      Ignore_File_Id : File_Id_Bytes;
      Largest : constant Natural :=
        Natural'Min
          ((if Kind = Read_Transfer
            then SMB.Engine.Current_Max_Read (State)
            else SMB.Engine.Current_Max_Write (State)),
           SMB.Core_Window.Maximum_Part_Length);
   begin
      Value := (others => <>);
      if SMB.Engine.Has_Pending_Request (State)
        or else SMB.Engine.Has_Requests_In_Flight (State)
      then
         Status := SMB.Invalid_State_Status;
         return;
      end if;
      Find_File (State, Token, Kind, Ignore_File_Id, Status);
      if Status /= SMB.Ok then
         return;
      elsif SMB.QWord (Total) > SMB.QWord'Last - Offset then
         Status := SMB.Invalid_Offset;
         return;
      elsif Largest = 0 then
         --  Never on a connected share, the only place for a valid handle
         Status := SMB.Invalid_State_Status;
         return;
      end if;
      Value :=
        (Kind => Kind,
         File => Token,
         Offset => Offset,
         Parts => SMB.Core_Window.Start (Total, Largest, Go_On));
   end Start;

   procedure Decide
     (Value : in out Transfer;
      State : SMB.Engine.Engine_State;
      Next : out SMB.Core_Window.Step;
      Length : out Natural) is
   begin
      SMB.Core_Window.Decide (Value.Parts, Affordable (State), Next, Length);
   end Decide;

   procedure Prepare_Read
     (Value : in out Transfer;
      State : in out SMB.Engine.Engine_State;
      Length : SMB.Core_Window.Part_Length;
      Output : out SMB.Bytes;
      Status : out SMB.Core_Status)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         SMB.Spec.SMB2.Is_Read_Request);
      pragma Assertion_Policy (Ghost => Ignore);
      State_At_Entry : constant SMB.Engine.Engine_State := State
        with Ghost;
      File_Id : File_Id_Bytes;
      Expected : SMB.Engine.Request_Expectation;
      Message_Id : SMB.QWord;
      Used : Natural;
   begin
      Output := (others => 0);
      Find_File (State, Value.File, Value.Kind, File_Id, Status);
      if Status /= SMB.Ok then
         return;
      end if;
      SMB.Engine.Begin_Request
        (State, 8, True, True, Message_Id, Expected, Status,
         Request_Amount => Length);
      if Status /= SMB.Ok then
         return;
      end if;
      SMB.Core_Protocol.Build_Read
        (File_Id,
         Value.Offset + SMB.QWord (SMB.Core_Window.End_Of (Value.Parts)),
         Length,
         Output (Output'First + Header_Size .. Output'Last), Used, Status);
      pragma Assert (Status = SMB.Ok);
      SMB.Core_Request.Finish
        (Output, Output'Length, Expected,
         SMB.Engine.Current_Signing_Key (State),
         SMB.Engine.Current_Signing (State),
         SMB.Engine.Current_SMB3_Signing_Key (State));
      Lemma_Same_File
        (State_At_Entry, State, Value.File, Value.Kind, File_Id, Output);
      SMB.Core_Window.Add_Part (Value.Parts, Message_Id, Length);
   end Prepare_Read;

   procedure Prepare_Write
     (Value : in out Transfer;
      State : in out SMB.Engine.Engine_State;
      Data : SMB.Bytes;
      Length : SMB.Core_Window.Part_Length;
      Output : out SMB.Bytes;
      Status : out SMB.Core_Status)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         SMB.Spec.SMB2.Is_Write_Request);
      pragma Assertion_Policy (Ghost => Ignore);
      First : constant Natural :=
        Data'First + SMB.Core_Window.End_Of (Value.Parts);
      Offset : constant SMB.QWord :=
        Value.Offset + SMB.QWord (SMB.Core_Window.End_Of (Value.Parts));
      State_At_Entry : constant SMB.Engine.Engine_State := State
        with Ghost;
      File_Id : File_Id_Bytes;
      Expected : SMB.Engine.Request_Expectation;
      Message_Id : SMB.QWord;
      Used : Natural;
   begin
      Output := (others => 0);
      Find_File (State, Value.File, Value.Kind, File_Id, Status);
      if Status /= SMB.Ok then
         return;
      end if;
      SMB.Core_Protocol.Build_Write
        (File_Id, Offset, Data (First .. First + (Length - 1)),
         Output (Output'First + Header_Size .. Output'Last), Used, Status);
      pragma Assert (Status = SMB.Ok);
      SMB.Engine.Begin_Request
        (State, 9, True, True, Message_Id, Expected, Status,
         Request_Amount => Length);
      if Status /= SMB.Ok then
         return;
      end if;
      declare
         Fields : constant SMB.Bytes
           (0 .. SMB.Spec.SMB2.Write_Fields_Size - 1) :=
             Output
               (Output'First + Header_Size
                .. Output'First + Header_Size
                   + (SMB.Spec.SMB2.Write_Fields_Size - 1))
         with Ghost;
      begin
         Lemma_Write_Fields
           (Output (Output'First + Header_Size .. Output'Last), Fields,
            File_Id, File_Id, Offset, SMB.DWord (Length));
         SMB.Core_Request.Finish
           (Output, Output'Length, Expected,
            SMB.Engine.Current_Signing_Key (State),
            SMB.Engine.Current_Signing (State),
            SMB.Engine.Current_SMB3_Signing_Key (State));
         Lemma_Write_Fields
           (Fields, Output (Output'First + Header_Size .. Output'Last),
            File_Id, Request_File_Id (Output), Offset, SMB.DWord (Length));
      end;
      Lemma_Same_File
        (State_At_Entry, State, Value.File, Value.Kind, File_Id, Output);
      SMB.Core_Window.Add_Part (Value.Parts, Message_Id, Length);
   end Prepare_Write;

   --  Recalls the request that Packet answers, and checks Packet. If it is
   --  an interim response, the request waits on. If it is the final one,
   --  Info says what it brings.
   procedure Receive
     (Value : Transfer;
      State : in out SMB.Engine.Engine_State;
      Packet : SMB.Bytes;
      Is_Final : out Boolean;
      Info : out SMB.Core_Protocol.Response_Info;
      Status : out SMB.Core_Status)
   with
     Pre => Packet'Length <= SMB.Maximum_Frame_Size,
     Post =>
       (if Status = SMB.Ok then
          Packet'Length >= Header_Size
          and then SMB.Core_Window.Is_In_Flight
            (Value.Parts, Answered_Id (Packet))
          and then
            (if Is_Final and then Is_Success (Packet) then
               Packet'Length >= 80
               and then SMB.Core_Wire.Encoded_U32 (Packet, 68) <=
                 SMB.Core_Window.Maximum_Part_Length
               and then Answered_Count (Packet) <=
                 SMB.Core_Window.Length_Of
                   (Value.Parts, Answered_Id (Packet))
               and then
                 (if Value.Kind = Read_Transfer then
                    Info.Data_Length = Answered_Count (Packet)
                    and then Info.Data_Offset = Answered_Offset (Packet)
                    and then Info.Data_Offset <= Packet'Length
                    and then Info.Data_Length <=
                      Packet'Length - Info.Data_Offset
                  else Info.Count = Answered_Count (Packet)))
        else Is_Ended (State))
       and then
         (if Status = SMB.Ok
          then Is_Accepted (State'Old, State, Packet, Is_Final))
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body", Is_Accepted);
      Expected : SMB.Engine.Request_Expectation;
      Is_Interim : Boolean;
      Nt_Status : SMB.DWord;
      Ignore_Status : SMB.Core_Status;
   begin
      Is_Final := False;
      Info := (others => <>);
      SMB.Engine.Recall_Request (State, Packet, Expected, Status);
      if Status /= SMB.Ok then
         return;
      end if;
      --  A request of another call: only if SMB.Client mixes them up
      if Expected.Command /= Command_Of (Value.Kind)
        or else not SMB.Core_Window.Is_In_Flight
          (Value.Parts, Expected.Message_Id)
        or else SMB.Core_Window.Length_Of (Value.Parts, Expected.Message_Id)
          /= Expected.Request_Amount
      then
         SMB.Engine.Invalidate (State, Ignore_Status);
         Status := SMB.Invalid_State_Status;
         return;
      end if;
      SMB.Engine.Inspect_Interim_Response
        (State, Packet, Is_Interim, Status);
      if Status /= SMB.Ok then
         return;
      elsif Is_Interim then
         SMB.Engine.Park_Request (State, Status);
         return;
      end if;
      pragma Assert (SMB.Engine.Pending_Request (State) = Expected);
      SMB.Engine.Accept_Response (State, Packet, Nt_Status, Status);
      if Status /= SMB.Ok then
         return;
      end if;
      pragma Assert
        (if Is_Success (Packet) then
           Answered_Count (Packet) <= Expected.Request_Amount);
      Is_Final := True;
      Info := SMB.Engine.Current_Response_Info (State);
      SMB.Engine.Discard_Response_Receipt (State, Status);
   end Receive;

   procedure Take_Read_Answer
     (Value : in out Transfer;
      State : in out SMB.Engine.Engine_State;
      Packet : SMB.Bytes;
      Data : in out SMB.Bytes;
      Is_Final : out Boolean;
      Status : out SMB.Core_Status)
   is
      Info : SMB.Core_Protocol.Response_Info;
      Nt_Status : SMB.DWord;
      Count : Natural;
      First : Natural;
   begin
      Receive (Value, State, Packet, Is_Final, Info, Status);
      if Status /= SMB.Ok or else not Is_Final then
         return;
      end if;
      Nt_Status := SMB.Core_Wire.Header_Nt_Status (Packet);
      Count := (if Nt_Status = SMB.Success then Info.Data_Length else 0);
      if Count > 0 then
         First :=
           Data'First
           + SMB.Core_Window.First_Of (Value.Parts, Answered_Id (Packet));
         Data (First .. First + (Count - 1)) :=
           Packet
             (Packet'First + Info.Data_Offset
              .. Packet'First + Info.Data_Offset + (Count - 1));
      end if;
      SMB.Core_Window.Take_Answer
        (Value.Parts, Answered_Id (Packet), Count,
         Is_Refused =>
           Nt_Status not in SMB.Success | SMB.Status_End_Of_File,
         Status => Nt_Status);
   end Take_Read_Answer;

   procedure Take_Write_Answer
     (Value : in out Transfer;
      State : in out SMB.Engine.Engine_State;
      Packet : SMB.Bytes;
      Is_Final : out Boolean;
      Status : out SMB.Core_Status)
   is
      Info : SMB.Core_Protocol.Response_Info;
      Nt_Status : SMB.DWord;
      Ignore_Status : SMB.Core_Status;
   begin
      Receive (Value, State, Packet, Is_Final, Info, Status);
      if Status /= SMB.Ok or else not Is_Final then
         return;
      end if;
      Nt_Status := SMB.Core_Wire.Header_Nt_Status (Packet);
      if Nt_Status = SMB.Success and then Info.Count = 0 then
         SMB.Engine.Invalidate (State, Ignore_Status);
         Status := SMB.Invalid_Protocol;
         return;
      end if;
      SMB.Core_Window.Take_Answer
        (Value.Parts, Answered_Id (Packet),
         Count => (if Nt_Status = SMB.Success then Info.Count else 0),
         Is_Refused => Nt_Status /= SMB.Success,
         Status => Nt_Status);
   end Take_Write_Answer;
end SMB.Core_Transfer;
