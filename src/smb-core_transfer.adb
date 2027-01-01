with SMB.Core_Protocol;

package body SMB.Core_Transfer
  with SPARK_Mode
is
   use type SMB.Engine.Request_Expectation;

   function Command_Of
     (Kind : Transfer_Kind) return SMB.Core_Wire.Command_Code
   is (if Kind = Read_Transfer then 8 else 9);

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
      File_Id : File_Id_Bytes;
      Access_Mode : SMB.Engine.Access_Kind;
      Is_Directory : Boolean;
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
      SMB.Engine.Validate_Handle
        (State, Token, Kind = Read_Transfer, Kind = Write_Transfer,
         File_Id, Access_Mode, Is_Directory, Status);
      if Status /= SMB.Ok then
         return;
      elsif Is_Directory then
         Status := SMB.Invalid_Value;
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
         File_Id => File_Id,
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
      Expected : SMB.Engine.Request_Expectation;
      Message_Id : SMB.QWord;
      Used : Natural;
   begin
      Output := (others => 0);
      SMB.Engine.Begin_Request
        (State, 8, True, True, Message_Id, Expected, Status,
         Request_Amount => Length);
      if Status /= SMB.Ok then
         return;
      end if;
      SMB.Core_Protocol.Build_Read
        (Value.File_Id,
         Value.Offset + SMB.QWord (SMB.Core_Window.End_Of (Value.Parts)),
         Length,
         Output (Output'First + Header_Size .. Output'Last), Used, Status);
      pragma Assert (Status = SMB.Ok);
      SMB.Core_Request.Finish
        (Output, Output'Length, Expected,
         SMB.Engine.Current_Signing_Key (State),
         SMB.Engine.Current_Signing (State),
         SMB.Engine.Current_SMB3_Signing_Key (State));
      SMB.Core_Window.Add_Part (Value.Parts, Message_Id, Length);
   end Prepare_Read;

   --  What starts with the same bytes has the same fields of a WRITE.
   procedure Lemma_Write_Fields
     (Left, Right : SMB.Bytes;
      Request : SMB.Spec.SMB2.Write_Request)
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
       and then SMB.Spec.SMB2.Is_Write_Fields (Left, Request),
     Post => SMB.Spec.SMB2.Is_Write_Fields (Right, Request);

   procedure Lemma_Write_Fields
     (Left, Right : SMB.Bytes;
      Request : SMB.Spec.SMB2.Write_Request)
   is
      pragma Annotate
        (GNATprove, Unhide_Info, "Expression_Function_Body",
         SMB.Spec.SMB2.Is_Write_Fields);
   begin
      null;
   end Lemma_Write_Fields;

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
      First : constant Natural :=
        Data'First + SMB.Core_Window.End_Of (Value.Parts);
      Offset : constant SMB.QWord :=
        Value.Offset + SMB.QWord (SMB.Core_Window.End_Of (Value.Parts));
      Request : constant SMB.Spec.SMB2.Write_Request :=
        SMB.Spec.SMB2.Client_Write
          (File_Id => Value.File_Id,
           Offset => Offset,
           Length => SMB.DWord (Length))
      with Ghost;
      Expected : SMB.Engine.Request_Expectation;
      Message_Id : SMB.QWord;
      Used : Natural;
   begin
      Output := (others => 0);
      SMB.Core_Protocol.Build_Write
        (Value.File_Id, Offset, Data (First .. First + (Length - 1)),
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
            Request);
         SMB.Core_Request.Finish
           (Output, Output'Length, Expected,
            SMB.Engine.Current_Signing_Key (State),
            SMB.Engine.Current_Signing (State),
            SMB.Engine.Current_SMB3_Signing_Key (State));
         Lemma_Write_Fields
           (Fields, Output (Output'First + Header_Size .. Output'Last),
            Request);
      end;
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
