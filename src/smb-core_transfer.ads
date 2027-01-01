with SMB.Core_Request;
with SMB.Core_Window;
with SMB.Core_Wire;
with SMB.Engine;
with SMB.Spec.SMB2;

--  One call of Read or Write on an open file. SMB.Core_Window says what is
--  next. For a part to send, this unit builds the READ or WRITE, a WRITE's
--  bytes straight from the caller's data. It takes the answers in any order,
--  and a READ's bytes go straight to their place in the caller's array.
--
--  SMB.Client goes round. Decide says whether to send, to wait or to finish.
--  To send, it calls Prepare_Read or Prepare_Write, sends the packet and
--  parks the request with SMB.Engine.Park_Request. To wait, it receives a
--  frame, decrypts it if need be, and calls Take_Read_Answer or
--  Take_Write_Answer.
package SMB.Core_Transfer
  with SPARK_Mode
is
   pragma Unevaluated_Use_Of_Old (Allow);
   use type SMB.Byte;
   use type SMB.DWord;
   use type SMB.QWord;
   use type SMB.Core_Window.Step;
   use type SMB.Core_Window.Stop_Reason;
   use type SMB.Core_Window.Window;
   use type SMB.Core_Wire.Command_Code;
   use type SMB.Engine.Access_Kind;
   use type SMB.Engine.Engine_State;
   use type SMB.Engine.Handle_Token;
   use type SMB.Engine.Phase;

   subtype File_Id_Bytes is SMB.Bytes (0 .. 15);

   Header_Size : constant := 64;
   Read_Size : constant := Header_Size + 49;
   function Write_Size
     (Length : SMB.Core_Window.Part_Length) return Positive
   is (Header_Size + 48 + Length);

   --  Whether Data can be the whole data of a call for Total bytes. An
   --  array of bytes can have one more than Natural holds.
   Maximum_Total : constant := 2 ** 31 - 1;
   function Has_Length (Data : SMB.Bytes; Total : Natural) return Boolean is
     (Data'Length <= Maximum_Total and then Data'Length = Total);

   type Transfer_Kind is (Read_Transfer, Write_Transfer);
   type Transfer is private;

   function Kind_Of (Value : Transfer) return Transfer_Kind;
   function File_Of (Value : Transfer) return SMB.Engine.Handle_Token;
   --  Where in the file the call's data begins
   function Offset_Of (Value : Transfer) return SMB.QWord;
   function Window_Of (Value : Transfer) return SMB.Core_Window.Window
   with
     Post =>
       SMB.QWord (SMB.Core_Window.Total_Of (Window_Of'Result)) <=
         SMB.QWord'Last - Offset_Of (Value);

   function Same_Call (Left, Right : Transfer) return Boolean is
     (Kind_Of (Left) = Kind_Of (Right)
      and then File_Of (Left) = File_Of (Right)
      and then Offset_Of (Left) = Offset_Of (Right)
      and then SMB.Core_Window.Same_Call
        (Window_Of (Left), Window_Of (Right)))
   with Ghost;

   --  How many bytes the credits on hand pay for
   function Affordable (State : SMB.Engine.Engine_State) return Natural is
     (SMB.Engine.Current_Credits (State) * SMB.Core_Window.Credit_Length);

   --  A failure has ended the connection, and no request waits any more.
   function Is_Ended (State : SMB.Engine.Engine_State) return Boolean is
     (SMB.Engine.Current_Phase (State) = SMB.Engine.Disconnected
      and then not SMB.Engine.Has_Pending_Request (State)
      and then not SMB.Engine.Has_Requests_In_Flight (State));

   --  What a response, whose MessageId is at offset 24, says about its part.
   function Answered_Id (Packet : SMB.Bytes) return SMB.QWord is
     (SMB.Core_Wire.Encoded_U64 (Packet, 24))
   with Pre => Packet'Length in Header_Size .. SMB.Maximum_Frame_Size;
   function Is_Success (Packet : SMB.Bytes) return Boolean is
     (SMB.Core_Wire.Header_Nt_Status (Packet) = SMB.Success)
   with Pre => Packet'Length in Header_Size .. SMB.Maximum_Frame_Size;
   --  The DataLength of a READ's response, or the Count of a WRITE's
   function Answered_Count (Packet : SMB.Bytes) return Natural is
     (if Is_Success (Packet)
        and then Packet'Length >= 72
        and then SMB.Core_Wire.Encoded_U32 (Packet, 68) <=
          SMB.Core_Window.Maximum_Part_Length
      then Natural (SMB.Core_Wire.Encoded_U32 (Packet, 68)) else 0)
   with Pre => Packet'Length in Header_Size .. SMB.Maximum_Frame_Size;
   --  The DataOffset of a READ's response: where in Packet its bytes begin
   function Answered_Offset (Packet : SMB.Bytes) return Natural is
     (Natural (Packet (Packet'First + 66)))
   with Pre => Packet'Length in 72 .. SMB.Maximum_Frame_Size;

   --  The part of Length bytes that comes next can go out, and the MessageId
   --  that its request would get is none of those that wait.
   function Can_Prepare
     (Value : Transfer;
      State : SMB.Engine.Engine_State;
      Length : SMB.Core_Window.Part_Length) return Boolean
   is
     (SMB.Core_Window.Can_Send (Window_Of (Value), Length)
      and then not SMB.Core_Window.Is_In_Flight
        (Window_Of (Value), SMB.Engine.Next_Request_Id (State)))
   with Ghost;

   --  File is a file that is open on the current share for such a call, and
   --  this is its FileId.
   function Has_File_Id
     (State : SMB.Engine.Engine_State;
      File : SMB.Engine.Handle_Token;
      Kind : Transfer_Kind;
      File_Id : File_Id_Bytes) return Boolean
   is
     (for some Mode in SMB.Engine.Access_Kind =>
        Mode /=
          (if Kind = Read_Transfer then SMB.Engine.Write_Only
           else SMB.Engine.Read_Only)
        and then SMB.Engine.Handle_Matches (State, File, File_Id, Mode, False))
   with Ghost;

   --  The FileId of a READ or WRITE, which both have at the same place
   function Request_File_Id (Packet : SMB.Bytes) return File_Id_Bytes is
     (File_Id_Bytes
        (Packet
           (Packet'First + Header_Size + 16
            .. Packet'First + Header_Size + 31)))
   with
     Ghost,
     Pre => Packet'Length in Header_Size + 32 .. SMB.Maximum_Frame_Size;

   --  The request for the part of Length bytes is pending, and Packet starts
   --  with its header. Its TreeId is that of the current share, on which the
   --  file is open.
   function Is_Begun
     (Before, After : Transfer;
      State : SMB.Engine.Engine_State;
      Command : SMB.Core_Wire.Command_Code;
      Length : SMB.Core_Window.Part_Length;
      Packet : SMB.Bytes) return Boolean
   is
     (Same_Call (Before, After)
      and then SMB.Engine.Has_Pending_Request (State)
      and then SMB.Engine.Pending_Request (State).Command = Command
      and then SMB.Engine.Pending_Request (State).Tree_Id =
        SMB.Engine.Current_Tree_Id (State)
      and then Has_File_Id
        (State, File_Of (After), Kind_Of (After), Request_File_Id (Packet))
      and then SMB.Engine.Pending_Request (State).Request_Amount = Length
      and then SMB.Core_Window.Is_Part_Added
        (Window_Of (Before), Window_Of (After),
         SMB.Engine.Pending_Request (State).Message_Id, Length)
      and then SMB.Core_Request.Has_Header
        (Packet, SMB.Engine.Pending_Request (State)))
   with
     Ghost,
     Pre =>
       Packet'Length in Header_Size + 32 .. SMB.Maximum_Frame_Size
       and then SMB.Core_Window.End_Of (Window_Of (Before)) <=
         Natural'Last - Length;

   --  The engine has taken Packet as an answer to one of the requests in
   --  flight: the final one, or an interim one, after which it waits on.
   function Is_Accepted
     (Before, After : SMB.Engine.Engine_State;
      Packet : SMB.Bytes;
      Is_Final : Boolean) return Boolean
   is
     (SMB.Engine.Is_In_Flight (Before, Answered_Id (Packet))
      and then not SMB.Engine.Has_Pending_Request (After)
      and then Is_Final =
        (SMB.Core_Wire.Header_Nt_Status (Packet) /= SMB.Status_Pending)
      and then
        (if not Is_Final
         then SMB.Engine.Is_In_Flight (After, Answered_Id (Packet))))
   with
     Ghost,
     Pre => Packet'Length in Header_Size .. SMB.Maximum_Frame_Size,
     Annotate => (GNATprove, Hide_Info, "Expression_Function_Body");

   --  Packet, a final response, has answered its part.
   function Is_Taken
     (Before, After : Transfer; Packet : SMB.Bytes) return Boolean
   is
     (Same_Call (Before, After)
      and then Answered_Count (Packet) <=
        SMB.Core_Window.Length_Of (Window_Of (Before), Answered_Id (Packet))
      and then SMB.Core_Window.Is_Answer_Taken
        (Window_Of (Before), Window_Of (After), Answered_Id (Packet),
         Count => Answered_Count (Packet),
         Is_Refused =>
           not Is_Success (Packet)
           and then
             (Kind_Of (Before) = Write_Transfer
              or else SMB.Core_Wire.Header_Nt_Status (Packet) /=
                SMB.Status_End_Of_File),
         Status => SMB.Core_Wire.Header_Nt_Status (Packet)))
   with
     Ghost,
     Pre =>
       Packet'Length in Header_Size .. SMB.Maximum_Frame_Size
       and then SMB.Core_Window.Is_In_Flight
         (Window_Of (Before), Answered_Id (Packet));

   --  No build runs these contracts: they speak of every byte, and would
   --  copy the caller's data.
   pragma Assertion_Policy (Post => Ignore);

   --  A call for Total bytes from Offset on, on a file that is open for it.
   --  Each part has as many bytes as the server takes in a READ or WRITE, up
   --  to 960 KiB. Go_On is for SMB.Core_Window.Start; a WRITE always goes on.
   procedure Start
     (Value : out Transfer;
      State : SMB.Engine.Engine_State;
      Kind : Transfer_Kind;
      Token : SMB.Engine.Handle_Token;
      Offset : SMB.QWord;
      Total : Natural;
      Go_On : Boolean;
      Status : out SMB.Core_Status)
   with
     Pre => Go_On or else Kind = Read_Transfer,
     Post =>
       (if Status = SMB.Ok then
          Kind_Of (Value) = Kind
          and then File_Of (Value) = Token
          and then Offset_Of (Value) = Offset
          and then SMB.Core_Window.Total_Of (Window_Of (Value)) = Total
          and then SMB.Core_Window.Largest_Of (Window_Of (Value)) =
            Natural'Min
              ((if Kind = Read_Transfer
                then SMB.Engine.Current_Max_Read (State)
                else SMB.Engine.Current_Max_Write (State)),
               SMB.Core_Window.Maximum_Part_Length)
          and then SMB.Core_Window.Goes_On (Window_Of (Value)) = Go_On
          and then SMB.Core_Window.End_Of (Window_Of (Value)) = 0
          and then not SMB.Core_Window.Has_Parts_In_Flight (Window_Of (Value))
          and then SMB.Engine.Valid_Handle
            (State, Token, Kind = Read_Transfer, Kind = Write_Transfer));

   --  What the call does next: see SMB.Core_Window.Decide. A Write that
   --  finishes without an error has written everything.
   procedure Decide
     (Value : in out Transfer;
      State : SMB.Engine.Engine_State;
      Next : out SMB.Core_Window.Step;
      Length : out Natural)
   with
     Post =>
       Same_Call (Value'Old, Value)
       and then SMB.Core_Window.Is_Decided
         (Window_Of (Value'Old), Window_Of (Value), Affordable (State), Next,
          Length)
       and then
         (if Next = SMB.Core_Window.Finish
            and then Kind_Of (Value) = Write_Transfer
            and then SMB.Core_Window.Reason_Of (Window_Of (Value)) /=
              SMB.Core_Window.Refused
          then SMB.Core_Window.End_Of (Window_Of (Value)) =
            SMB.Core_Window.Total_Of (Window_Of (Value)));

   --  Begins the READ for the next part, of Length bytes, and writes it to
   --  Output. This fails if the file is not open any more, or if another
   --  share than the file's has become the current one.
   procedure Prepare_Read
     (Value : in out Transfer;
      State : in out SMB.Engine.Engine_State;
      Length : SMB.Core_Window.Part_Length;
      Output : out SMB.Bytes;
      Status : out SMB.Core_Status)
   with
     Pre =>
       Kind_Of (Value) = Read_Transfer
       and then Can_Prepare (Value, State, Length)
       and then Output'Length = Read_Size,
     Post =>
       (if Status = SMB.Ok then
          Is_Begun (Value'Old, Value, State, 8, Length, Output)
          and then SMB.Spec.SMB2.Is_Read_Request
            (Output (Output'First + Header_Size .. Output'Last),
             SMB.Spec.SMB2.Client_Read
               (File_Id => Request_File_Id (Output),
                Offset =>
                  Offset_Of (Value)
                  + SMB.QWord
                      (SMB.Core_Window.End_Of (Window_Of (Value'Old))),
                Length => SMB.DWord (Length)))
        else State = State'Old and then Window_Of (Value) = Window_Of (Value'Old));

   --  The same for a WRITE with the part's bytes from Data, the whole data
   --  of the call
   procedure Prepare_Write
     (Value : in out Transfer;
      State : in out SMB.Engine.Engine_State;
      Data : SMB.Bytes;
      Length : SMB.Core_Window.Part_Length;
      Output : out SMB.Bytes;
      Status : out SMB.Core_Status)
   with
     Pre =>
       Kind_Of (Value) = Write_Transfer
       and then Can_Prepare (Value, State, Length)
       and then Has_Length
         (Data, SMB.Core_Window.Total_Of (Window_Of (Value)))
       and then Output'Length <= SMB.Maximum_Frame_Size
       and then Output'Length = Write_Size (Length),
     Post =>
       (if Status = SMB.Ok then
          Is_Begun (Value'Old, Value, State, 9, Length, Output)
          and then SMB.Spec.SMB2.Is_Write_Request
            (Output (Output'First + Header_Size .. Output'Last),
             SMB.Spec.SMB2.Client_Write
               (File_Id => Request_File_Id (Output),
                Offset =>
                  Offset_Of (Value)
                  + SMB.QWord
                      (SMB.Core_Window.End_Of (Window_Of (Value'Old))),
                Length => SMB.DWord (Length)),
             Data
               (Data'First + SMB.Core_Window.End_Of (Window_Of (Value'Old))
                .. Data'First
                   + SMB.Core_Window.End_Of (Window_Of (Value'Old))
                   + (Length - 1)))
        else State = State'Old and then Window_Of (Value) = Window_Of (Value'Old));

   --  Takes a response, decrypted if it came encrypted. After an interim one
   --  its request waits on, and nothing else happens. The final one's bytes
   --  go to its part's place in Data, the whole array of the call. A failure
   --  ends the connection, and the call stays where it was.
   procedure Take_Read_Answer
     (Value : in out Transfer;
      State : in out SMB.Engine.Engine_State;
      Packet : SMB.Bytes;
      Data : in out SMB.Bytes;
      Is_Final : out Boolean;
      Status : out SMB.Core_Status)
   with
     Pre =>
       Kind_Of (Value) = Read_Transfer
       and then Packet'Length <= SMB.Maximum_Frame_Size
       and then Has_Length
         (Data, SMB.Core_Window.Total_Of (Window_Of (Value))),
     Post =>
       (if Status = SMB.Ok then
          Packet'Length >= Header_Size
          and then SMB.Core_Window.Is_In_Flight
            (Window_Of (Value'Old), Answered_Id (Packet))
          and then Is_Accepted (State'Old, State, Packet, Is_Final)
          and then
            (if Is_Final then
               Is_Taken (Value'Old, Value, Packet)
               and then
                 (if Answered_Count (Packet) > 0 then
                    Answered_Offset (Packet) <= Packet'Length
                    and then Answered_Count (Packet) <=
                      Packet'Length - Answered_Offset (Packet))
               and then
                 (for all Index in Data'Range =>
                    Data (Index) =
                      (if Index - Data'First >=
                           SMB.Core_Window.First_Of
                             (Window_Of (Value'Old), Answered_Id (Packet))
                         and then
                           Index - Data'First
                           - SMB.Core_Window.First_Of
                               (Window_Of (Value'Old), Answered_Id (Packet)) <
                             Answered_Count (Packet)
                       then
                         Packet
                           (Packet'First
                            + Answered_Offset (Packet)
                            + (Index - Data'First
                               - SMB.Core_Window.First_Of
                                   (Window_Of (Value'Old),
                                    Answered_Id (Packet))))
                       else Data'Old (Index)))
             else
               Same_Call (Value'Old, Value)
               and then Window_Of (Value) = Window_Of (Value'Old)
               and then Data = Data'Old)
        else
          Is_Ended (State)
          and then Same_Call (Value'Old, Value)
          and then Window_Of (Value) = Window_Of (Value'Old)
          and then Data = Data'Old);

   --  The same for a WRITE. A server that writes nothing without giving an
   --  error breaks the protocol.
   procedure Take_Write_Answer
     (Value : in out Transfer;
      State : in out SMB.Engine.Engine_State;
      Packet : SMB.Bytes;
      Is_Final : out Boolean;
      Status : out SMB.Core_Status)
   with
     Pre =>
       Kind_Of (Value) = Write_Transfer
       and then Packet'Length <= SMB.Maximum_Frame_Size,
     Post =>
       (if Status = SMB.Ok then
          Packet'Length >= Header_Size
          and then SMB.Core_Window.Is_In_Flight
            (Window_Of (Value'Old), Answered_Id (Packet))
          and then Is_Accepted (State'Old, State, Packet, Is_Final)
          and then
            (if Is_Final then
               Is_Taken (Value'Old, Value, Packet)
             else
               Same_Call (Value'Old, Value)
               and then Window_Of (Value) = Window_Of (Value'Old))
        else
          Is_Ended (State)
          and then Same_Call (Value'Old, Value)
          and then Window_Of (Value) = Window_Of (Value'Old));

private

   type Transfer is record
      Kind : Transfer_Kind := Read_Transfer;
      File : SMB.Engine.Handle_Token;
      Offset : SMB.QWord := 0;
      Parts : SMB.Core_Window.Window;
   end record
   with Type_Invariant => Is_Valid (Transfer);

   --  The file's offsets do not wrap around. A WRITE goes on after a short
   --  answer, and does not stop where a READ finds the file's end.
   function Is_Valid (Value : Transfer) return Boolean is
     (SMB.QWord (SMB.Core_Window.Total_Of (Value.Parts)) <=
        SMB.QWord'Last - Value.Offset
      and then
        (if Value.Kind = Write_Transfer then
           SMB.Core_Window.Goes_On (Value.Parts)
           and then SMB.Core_Window.Reason_Of (Value.Parts) not in
             SMB.Core_Window.Empty | SMB.Core_Window.File_End));

   function Kind_Of (Value : Transfer) return Transfer_Kind is (Value.Kind);
   function File_Of (Value : Transfer) return SMB.Engine.Handle_Token is
     (Value.File);
   function Offset_Of (Value : Transfer) return SMB.QWord is (Value.Offset);
   function Window_Of (Value : Transfer) return SMB.Core_Window.Window is
     (Value.Parts);
end SMB.Core_Transfer;
