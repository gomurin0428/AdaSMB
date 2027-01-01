with Ada.Numerics.Discrete_Random;
with Ada.Text_IO;
with Engine_Fixtures; use Engine_Fixtures;
with SMB.Core_Client;
with SMB.Core_Connection;
with SMB.Core_Negotiate;
with SMB.Core_Protocol;
with SMB.Core_Query;
with SMB.Core_Resize;
with SMB.Core_Transfer;
with SMB.Core_Transform;
with SMB.Core_Window;
with SMB.Core_Wire;
with SMB.Engine;
with SMB.Wire;

package body Share_Tests is
   use type SMB.Byte;
   use type SMB.Bytes;
   use type SMB.Core_Client.Directory_Stage;
   use type SMB.Core_Status;
   use type SMB.DWord;
   use type SMB.QWord;
   use type SMB.Word;
   use type SMB.Core_Transfer.Transfer_Kind;
   use type SMB.Core_Window.Window;
   use type SMB.Core_Wire.Command_Code;
   use type SMB.Engine.Access_Kind;
   use type SMB.Engine.Engine_State;
   use type SMB.Engine.Handle_Token;
   use type SMB.Engine.Phase;
   use type SMB.Engine.Share_Token;

   subtype Engine is SMB.Engine.Engine_State;
   subtype Share_Token is SMB.Engine.Share_Token;
   subtype Handle_Token is SMB.Engine.Handle_Token;
   subtype Command_Code is SMB.Core_Wire.Command_Code;
   package Transfers renames SMB.Core_Transfer;

   type Session_Kind is (SMB_2_1, SMB_3_Signed, SMB_3_Encrypted);
   type Share_List is array (Positive range <>) of Share_Token;
   type File_List is array (Positive range <>) of Handle_Token;
   type Tree_List is array (Positive range <>) of SMB.DWord;

   Bad_Network_Name : constant SMB.DWord := 16#C000_00CC#;
   Name_Deleted : constant SMB.DWord := SMB.Status_Network_Name_Deleted;
   Disk : constant SMB.Byte := 1;
   Pipe : constant SMB.Byte := 2;
   Printer : constant SMB.Byte := 3;
   --  SMB2_SHAREFLAG_ENCRYPT_DATA
   Encrypt_Data : constant SMB.DWord := 16#8000#;
   No_Share : constant Share_Token := (others => 0);

   Checks : Natural := 0;

   procedure Check (Condition : Boolean; Message : String) is
   begin
      Checks := Checks + 1;
      Assert (Condition, Message);
   end Check;

   --  A session that has no share yet
   procedure Log_On (State : in out Engine; Kind : Session_Kind) is
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      Status : SMB.Core_Status;
   begin
      if Kind = SMB_2_1 then
         Setup_Share
           (State, Message_Id, Expected, Status, Stop_At => Authenticated,
            Large_MTU => True, Credits => 8);
      else
         Setup_SMB3_Share
           (State,
            (if Kind = SMB_3_Encrypted then SMB.Core_Negotiate.AES_128_GCM
             else SMB.Core_Negotiate.No_Cipher),
            Stop_At => Authenticated, Large_MTU => True, Credits => 8);
      end if;
      Check
        (SMB.Engine.Current_Phase (State) = SMB.Engine.Authenticated
         and then SMB.Engine.Current_Share (State) = No_Share
         and then SMB.Engine.Current_Tree_Id (State) = 0
         and then not SMB.Engine.Can_Open_Files (State),
         "a session without a share");
   end Log_On;

   --  Packet, an answer without a signature, becomes what the engine gets to
   --  see of it: with the signature, or decrypted.
   procedure Arrive (State : in out Engine; Packet : in out SMB.Bytes) is
      Status : SMB.Core_Status;
   begin
      if SMB.Engine.Is_Encrypting (State) then
         declare
            Frame : SMB.Bytes := Sealed (State, Packet);
         begin
            SMB.Engine.Unwrap_Response (State, Frame, Status);
            Assert (Status = SMB.Ok, "decrypt an answer");
            Packet := Frame (SMB.Core_Transform.Header_Size .. Frame'Last);
         end;
      else
         Sign_Response (State, Packet);
      end if;
   end Arrive;

   --  TREE_CONNECT, and its answer. Status is not Ok if the request cannot
   --  begin.
   procedure Connect
     (State : in out Engine;
      Tree : SMB.DWord;
      Status : out SMB.Core_Status;
      Kind : SMB.Byte := Disk;
      Flags : SMB.DWord := 0;
      Answer : SMB.DWord := SMB.Success)
   is
      Operation : SMB.Core_Connection.Connection_Operation;
      Request : SMB.Bytes (0 .. 75);
      Used : Natural;
      Response : SMB.Bytes (0 .. (if Answer = SMB.Success then 79 else 72)) :=
        (others => 0);
      Nt_Status : SMB.DWord;
   begin
      SMB.Core_Connection.Prepare_Tree_Connect
        (Operation, State, SMB.Bytes'(16#5C#, 0, 16#73#, 0), Request, Used,
         Status);
      if Status /= SMB.Ok then
         return;
      end if;
      Check (SMB.Wire.U16 (Request, 12) = 3
             and then SMB.Wire.U32 (Request, 36) = 0,
             "a TREE_CONNECT is for no share");
      SMB.Core_Connection.Send_Succeeded (Operation, State, Status);
      SMB.Wire.Initialize_Header
        (Response, 3, SMB.Wire.U64 (Request, 24), Tree, Session_Id,
         Credit => 1);
      SMB.Wire.Put_U32 (Response, 8, Answer);
      SMB.Wire.Put_U32 (Response, 16, 1);
      if Answer = SMB.Success then
         Response (64) := 16;
         Response (66) := Kind;
         SMB.Wire.Put_U32 (Response, 68, Flags);
      else
         Response (64) := 9;
      end if;
      Arrive (State, Response);
      SMB.Core_Connection.Complete
        (Operation, State, Response, Nt_Status, Status);
      Check (Status = SMB.Ok and then Nt_Status = Answer,
             "the answer to a TREE_CONNECT: " & Status'Image);
   end Connect;

   --  The same, and it must succeed.
   procedure Connect
     (State : in out Engine;
      Tree : SMB.DWord;
      Share : out Share_Token;
      Kind : SMB.Byte := Disk;
      Flags : SMB.DWord := 0)
   is
      Status : SMB.Core_Status;
   begin
      Connect (State, Tree, Status, Kind, Flags);
      Check (Status = SMB.Ok, "a TREE_CONNECT: " & Status'Image);
      Share := SMB.Engine.Current_Share (State);
      Check
        (SMB.Engine.Current_Phase (State) = SMB.Engine.Share_Connected
         and then SMB.Engine.Current_Tree_Id (State) = Tree
         and then Share /= No_Share
         and then SMB.Engine.Is_Connected (State, Share)
         and then SMB.Engine.Can_Open_Files (State) =
           (Kind = Disk
            and then (Flags < Encrypt_Data
                      or else SMB.Engine.Is_Encrypting (State))),
         "a new share");
   end Connect;

   --  TREE_DISCONNECT for the current share, and its answer
   procedure Disconnect
     (State : in out Engine; Answer : SMB.DWord := SMB.Success)
   is
      Tree : constant SMB.DWord := SMB.Engine.Current_Tree_Id (State);
      Share : constant Share_Token := SMB.Engine.Current_Share (State);
      Operation : SMB.Core_Connection.Connection_Operation;
      Request : SMB.Bytes (0 .. 67);
      Used : Natural;
      Response : SMB.Bytes (0 .. (if Answer = SMB.Success then 67 else 72)) :=
        (others => 0);
      Nt_Status : SMB.DWord;
      Status : SMB.Core_Status;
   begin
      SMB.Core_Connection.Prepare_Tree_Disconnect
        (Operation, State, Request, Used, Status);
      Check (Status = SMB.Ok
             and then SMB.Wire.U16 (Request, 12) = 4
             and then SMB.Wire.U32 (Request, 36) = Tree,
             "a TREE_DISCONNECT is for the current share");
      SMB.Core_Connection.Send_Succeeded (Operation, State, Status);
      SMB.Wire.Initialize_Header
        (Response, 4, SMB.Wire.U64 (Request, 24), Tree, Session_Id,
         Credit => 1);
      SMB.Wire.Put_U32 (Response, 8, Answer);
      SMB.Wire.Put_U32 (Response, 16, 1);
      Response (64) := (if Answer = SMB.Success then 4 else 9);
      Arrive (State, Response);
      SMB.Core_Connection.Complete
        (Operation, State, Response, Nt_Status, Status);
      Check
        (Status = SMB.Ok and then Nt_Status = Answer
         and then SMB.Engine.Current_Phase (State) = SMB.Engine.Authenticated
         and then SMB.Engine.Current_Share (State) = No_Share
         and then SMB.Engine.Current_Tree_Id (State) = 0
         and then not SMB.Engine.Is_Connected (State, Share)
         and then not SMB.Engine.Has_Validated_Response (State),
         "a share after its TREE_DISCONNECT: " & Status'Image);
   end Disconnect;

   procedure Leave (State : in out Engine) is
      Status : SMB.Core_Status;
   begin
      SMB.Engine.Leave_Share (State, Status);
      Check
        (Status = SMB.Ok
         and then SMB.Engine.Current_Phase (State) = SMB.Engine.Authenticated
         and then SMB.Engine.Current_Share (State) = No_Share
         and then SMB.Engine.Current_Tree_Id (State) = 0
         and then not SMB.Engine.Can_Open_Files (State),
         "no current share: " & Status'Image);
   end Leave;

   procedure Choose (State : in out Engine; Share : Share_Token) is
      Status : SMB.Core_Status;
   begin
      SMB.Engine.Select_Share (State, Share, Status);
      Check
        (Status = SMB.Ok
         and then SMB.Engine.Current_Phase (State) =
           SMB.Engine.Share_Connected
         and then SMB.Engine.Current_Share (State) = Share,
         "another current share: " & Status'Image);
   end Choose;

   --  A FileId that belongs to no other Number
   function Id_Of (Number : Natural) return SMB.Bytes is
      Id : SMB.Bytes (0 .. 15) := (others => 16#D0#);
   begin
      SMB.Wire.Put_U32 (Id, 0, SMB.DWord (Number));
      return Id;
   end Id_Of;

   --  Whether the file is open on the current share with this FileId
   function Is_Open_Here
     (State : Engine; File : Handle_Token; Id : SMB.Bytes) return Boolean
   is
      Found : SMB.Bytes (0 .. 15);
      Mode : SMB.Engine.Access_Kind;
      Is_Directory : Boolean;
      Status : SMB.Core_Status;
   begin
      SMB.Engine.Validate_Handle
        (State, File, False, False, Found, Mode, Is_Directory, Status);
      Check (Status in SMB.Ok | SMB.Invalid_Handle_Status,
             "the status of a file");
      return Status = SMB.Ok and then Found = Id;
   end Is_Open_Here;

   ---------------------------------------------------------------------------

   --  Every kind of request for a file goes out only while the file's share
   --  is the current one, and has that share's TreeId.
   procedure Test_Requests (Kind : Session_Kind) is
      Trees : constant Tree_List := (5, 16#FFFF_FFFF#, 16#8000_0000#);
      State : Engine;
      Shares : Share_List (Trees'Range);
      --  Each share's files: one to read, one to write, and a directory
      Readable, Writable, Folders : File_List (Trees'Range);
      Packet : SMB.Bytes (0 .. 255);
      Used : Natural;
      Status : SMB.Core_Status;

      function Number (Share, File : Natural) return Natural is
        (100 * Share + File);

      --  Packet, or its absence, is right for a request for a file of share
      --  Owner while the share Current is the current one.
      procedure Check_Request
        (After : Engine;
         Current, Owner : Positive;
         Command : SMB.Word;
         Id : SMB.Bytes;
         Id_At : Natural;
         Label : String) is
      begin
         if Owner = Current then
            Check
              (Status = SMB.Ok
               and then SMB.Wire.U16 (Packet, 12) = Command
               and then SMB.Wire.U32 (Packet, 36) = Trees (Owner)
               and then Packet (Id_At .. Id_At + 15) = Id
               and then SMB.Engine.Has_Pending_Request (After),
               Label & " for a file of the current share: " & Status'Image);
         else
            --  As for a file that has been closed
            Check
              (Status in SMB.Invalid_Handle_Status | SMB.Invalid_State_Status
               and then After = State,
               Label & " for a file of another share: " & Status'Image);
         end if;
      end Check_Request;

      procedure Check_File (Current, Owner : Positive) is
         Copy : Engine := State;
      begin
         declare
            Operation : SMB.Core_Client.Operation;
         begin
            SMB.Core_Client.Prepare_Close
              (Operation, Copy, Readable (Owner), Packet, Used, Status);
            Check_Request (Copy, Current, Owner, 6, Id_Of (Number (Owner, 1)),
                           72, "CLOSE");
         end;
         Copy := State;
         declare
            Operation : SMB.Core_Query.Query_Operation;
         begin
            SMB.Core_Query.Prepare
              (Operation, Copy, Readable (Owner), Packet, Used, Status);
            Check_Request (Copy, Current, Owner, 16,
                           Id_Of (Number (Owner, 1)), 88, "QUERY_INFO");
         end;
         Copy := State;
         declare
            Operation : SMB.Core_Resize.Resize_Operation;
         begin
            SMB.Core_Resize.Prepare
              (Operation, Copy, Writable (Owner), 5, Packet, Used, Status);
            Check_Request (Copy, Current, Owner, 17,
                           Id_Of (Number (Owner, 2)), 80, "SET_INFO size");
         end;
         Copy := State;
         declare
            Operation : SMB.Core_Client.Metadata_Operation;
         begin
            SMB.Core_Client.Prepare_Disposition
              (Operation, Copy, Readable (Owner), True, Packet, Used, Status);
            Check_Request (Copy, Current, Owner, 17,
                           Id_Of (Number (Owner, 1)), 80,
                           "SET_INFO disposition");
         end;
         Copy := State;
         declare
            Operation : SMB.Core_Client.Metadata_Operation;
         begin
            SMB.Core_Client.Prepare_Rename
              (Operation, Copy, Folders (Owner), SMB.Bytes'(16#61#, 0),
               Packet, Used, Status);
            Check_Request (Copy, Current, Owner, 17,
                           Id_Of (Number (Owner, 3)), 80, "SET_INFO rename");
         end;
         Copy := State;
         declare
            Listing : SMB.Core_Client.Directory_Enumeration;
         begin
            SMB.Core_Client.Start_Directory
              (Listing, Copy, Folders (Owner), Status);
            if Status = SMB.Ok then
               SMB.Core_Client.Prepare_Directory_Query
                 (Listing, Copy, Packet, Used, Status);
            end if;
            Check_Request (Copy, Current, Owner, 14,
                           Id_Of (Number (Owner, 3)), 72, "QUERY_DIRECTORY");
         end;
         for Direction in Transfers.Transfer_Kind loop
            Copy := State;
            declare
               Value : Transfers.Transfer;
               Is_Read : constant Boolean :=
                 Direction = Transfers.Read_Transfer;
            begin
               Transfers.Start
                 (Value, Copy, Direction,
                  (if Is_Read then Readable (Owner) else Writable (Owner)),
                  0, 10, True, Status);
               if Status = SMB.Ok then
                  if Is_Read then
                     Transfers.Prepare_Read
                       (Value, Copy, 10, Packet (0 .. 112), Status);
                  else
                     Transfers.Prepare_Write
                       (Value, Copy, SMB.Bytes'(1 .. 10 => 9), 10,
                        Packet (0 .. 121), Status);
                  end if;
               end if;
               Check_Request
                 (Copy, Current, Owner, (if Is_Read then 8 else 9),
                  Id_Of (Number (Owner, (if Is_Read then 1 else 2))), 80,
                  Direction'Image);
            end;
         end loop;
      end Check_File;
   begin
      Log_On (State, Kind);
      for Share in Trees'Range loop
         if Share > 1 then
            Leave (State);
         end if;
         Connect (State, Trees (Share), Shares (Share));
         Open_Handle (State, Readable (Share), SMB.Engine.Read_Only,
                      Id => Id_Of (Number (Share, 1)));
         Open_Handle (State, Writable (Share), SMB.Engine.Write_Only,
                      Id => Id_Of (Number (Share, 2)));
         Open_Handle (State, Folders (Share), SMB.Engine.Read_Only, True,
                      Id => Id_Of (Number (Share, 3)));
      end loop;
      for Current in Shares'Range loop
         Choose (State, Shares (Current));
         Check (SMB.Engine.Current_Tree_Id (State) = Trees (Current),
                "the TreeId of the current share");
         for Owner in Shares'Range loop
            Check_File (Current, Owner);
         end loop;
         declare
            Copy : Engine := State;
            Operation : SMB.Core_Client.Operation;
         begin
            SMB.Core_Client.Prepare_Create
              (Operation, Copy, SMB.Bytes'(16#61#, 0), SMB.Engine.Read_Only,
               False, 1, False, Packet, Used, Status);
            Check (Status = SMB.Ok
                   and then SMB.Wire.U16 (Packet, 12) = 5
                   and then SMB.Wire.U32 (Packet, 36) = Trees (Current),
                   "CREATE on the current share: " & Status'Image);
         end;
      end loop;

      --  LOGOFF is for no share, and ends all of them.
      declare
         Operation : SMB.Core_Connection.Connection_Operation;
         Response : SMB.Bytes (0 .. 67) := (others => 0);
         Nt_Status : SMB.DWord;
      begin
         SMB.Core_Connection.Prepare_Logoff
           (Operation, State, Packet, Used, Status);
         Check (Status = SMB.Ok and then SMB.Wire.U32 (Packet, 36) = 0,
                "LOGOFF with three shares");
         SMB.Core_Connection.Send_Succeeded (Operation, State, Status);
         SMB.Wire.Initialize_Header
           (Response, 2, SMB.Wire.U64 (Packet, 24), 0, Session_Id,
            Credit => 1);
         SMB.Wire.Put_U32 (Response, 16, 1);
         Response (64) := 4;
         Arrive (State, Response);
         SMB.Core_Connection.Complete
           (Operation, State, Response, Nt_Status, Status);
         Check
           (Status = SMB.Ok
            and then SMB.Engine.Current_Phase (State) =
              SMB.Engine.Disconnected
            and then not SMB.Engine.Has_Open_Handles (State)
            and then
              (for all Share of Shares =>
                 not SMB.Engine.Is_Connected (State, Share)),
            "LOGOFF left a share");
      end;
   end Test_Requests;

   --  The answer to a request for a file must come from the file's share.
   procedure Test_Answers is
      State : Engine;
      First, Second : Share_Token;
      File : Handle_Token;
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      Nt_Status : SMB.DWord;
      Status : SMB.Core_Status;
   begin
      Log_On (State, SMB_2_1);
      Connect (State, 1, First);
      Leave (State);
      Connect (State, 2, Second);
      Open_Handle (State, File);
      for Tree in SMB.DWord range 0 .. 3 loop
         declare
            Copy : Engine := State;
         begin
            SMB.Engine.Begin_Request
              (Copy, 6, True, True, Message_Id, Expected, Status,
               Close_Token => File);
            Check (Status = SMB.Ok and then Expected.Tree_Id = 2
                   and then Expected.Match_Tree,
                   "a CLOSE on the second share");
            SMB.Engine.Accept_Response
              (Copy, Signed_Response (6, Message_Id, 123, 60, Tree => Tree),
               Nt_Status, Status);
            Check
              ((if Tree = 2 then Status = SMB.Ok
                else Status /= SMB.Ok
                  and then SMB.Engine.Current_Phase (Copy) =
                    SMB.Engine.Disconnected
                  and then not SMB.Engine.Is_Connected (Copy, First)
                  and then not SMB.Engine.Is_Connected (Copy, Second)
                  and then not SMB.Engine.Has_Open_Handles (Copy)),
               "an answer with the TreeId" & Tree'Image & ": "
               & Status'Image);
         end;
      end loop;
   end Test_Answers;

   --  A file is as good as closed while another share is the current one.
   procedure Test_Files is
      State, Before : Engine;
      First, Second : Share_Token;
      File : Handle_Token;
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      Status : SMB.Core_Status;
   begin
      Log_On (State, SMB_3_Signed);
      Connect (State, 1, First);
      Open_Handle (State, File, Id => Id_Of (1));
      Leave (State);
      Check (not Is_Open_Here (State, File, Id_Of (1)),
             "a file with no current share");
      Connect (State, 2, Second);
      Check (not Is_Open_Here (State, File, Id_Of (1))
             and then SMB.Engine.Has_Open_Handles (State),
             "a file beside a new share");
      Before := State;
      SMB.Engine.Begin_Request
        (State, 6, True, True, Message_Id, Expected, Status,
         Close_Token => File);
      Check (Status = SMB.Invalid_Handle_Status and then State = Before,
             "a CLOSE for a file of another share");

      SMB.Engine.Select_Share_Of (State, File, Status);
      Check (Status = SMB.Ok
             and then SMB.Engine.Current_Share (State) = First
             and then Is_Open_Here (State, File, Id_Of (1)),
             "the share of a file");
      Before := State;
      SMB.Engine.Select_Share_Of (State, File, Status);
      Check (Status = SMB.Ok and then State = Before,
             "the share of a file is the current one already");
      for Is_Open in reverse Boolean loop
         if not Is_Open then
            Choose (State, First);
            Close_Open_Handle (State, File);
         end if;
         Choose (State, Second);
         Before := State;
         for Wrong of File_List'
           ((others => 0),
            (File.Owner + 1, File.Epoch, File.Ticket),
            (File.Owner, File.Epoch + 1, File.Ticket),
            (File.Owner, File.Epoch, File.Ticket + 1),
            File)
         loop
            SMB.Engine.Select_Share_Of (State, Wrong, Status);
            Check
              ((if Is_Open and then Wrong = File then Status = SMB.Ok
                else Status = SMB.Invalid_Handle_Status
                  and then State = Before),
               "the share of a file that is not open: " & Status'Image);
         end loop;
      end loop;
   end Test_Files;

   --  Open_File_At has each file of the current share at one slot, and
   --  nothing else.
   procedure Test_Slots is
      State : Engine;
      Shares : Share_List (1 .. 2);
      Files : File_List (1 .. 9);
      Is_Closed : array (Files'Range) of Boolean := (others => False);

      --  The share of the file with this Number
      function Home (Number : Positive) return Positive is
        (1 + Number mod 2);

      procedure Check_Slots (Current : Natural) is
         Count : Natural := 0;
         Is_There : Boolean;
      begin
         for Slot in SMB.Engine.Handle_Slot loop
            if SMB.Engine.Open_File_At (State, Slot) /=
              Handle_Token'(others => 0)
            then
               Count := Count + 1;
            end if;
         end loop;
         for Number in Files'Range loop
            Is_There :=
              (for some Slot in SMB.Engine.Handle_Slot =>
                 SMB.Engine.Open_File_At (State, Slot) = Files (Number));
            Check (Is_There = (Home (Number) = Current
                               and then not Is_Closed (Number)),
                   "whether a file has a slot");
            if Is_There then
               Count := Count - 1;
            end if;
         end loop;
         Check (Count = 0, "a slot with something else" & Count'Image);
      end Check_Slots;
   begin
      Log_On (State, SMB_2_1);
      for Share in Shares'Range loop
         Connect (State, SMB.DWord (Share), Shares (Share));
         Leave (State);
      end loop;
      for Number in Files'Range loop
         Choose (State, Shares (Home (Number)));
         Open_Handle (State, Files (Number), Id => Id_Of (Number));
      end loop;
      for Closed in 0 .. Files'Last loop
         if Closed > 0 then
            Choose (State, Shares (Home (Closed)));
            Close_Open_Handle (State, Files (Closed));
            Is_Closed (Closed) := True;
         end if;
         for Current in Shares'Range loop
            Choose (State, Shares (Current));
            Check_Slots (Current);
         end loop;
         Leave (State);
         Check_Slots (0);
      end loop;
   end Test_Slots;

   --  A listing of two pages, with another current share in between
   procedure Test_Listing is
      State, Before : Engine;
      Home, Other : Share_Token;
      Folder : Handle_Token;
      Listing : SMB.Core_Client.Directory_Enumeration;
      Packet : SMB.Bytes (0 .. 255);
      Used : Natural;
      Status : SMB.Core_Status;

      procedure Ask_For_Page is
      begin
         SMB.Core_Client.Prepare_Directory_Query
           (Listing, State, Packet, Used, Status);
         Check (Status = SMB.Ok
                and then SMB.Wire.U16 (Packet, 12) = 14
                and then SMB.Wire.U32 (Packet, 36) = 1
                and then Packet (72 .. 87) = Id_Of (4),
                "the query for a page: " & Status'Image);
         SMB.Core_Client.Directory_Send_Succeeded
           (Listing, State, Status);
      end Ask_For_Page;

      --  A page with one entry, "a"
      procedure Take_Page is
         Response : SMB.Bytes (0 .. 177) := (others => 0);
         Nt_Status : SMB.DWord;
         Name : SMB.Bytes (0 .. 15) := (others => 0);
         Info : SMB.Core_Protocol.Directory_Info;
      begin
         SMB.Wire.Initialize_Header
           (Response, 14, SMB.Wire.U64 (Packet, 24), 1, Session_Id,
            Credit => 1);
         SMB.Wire.Put_U32 (Response, 16, 1);
         Response (64) := 9;
         Response (66) := 72;
         Response (68) := 106;
         Response (72 + 60) := 2;
         Response (72 + 104) := 16#61#;
         Arrive (State, Response);
         SMB.Core_Client.Complete_Directory_Page
           (Listing, State, Response, Nt_Status, Status);
         Check (Status = SMB.Ok and then Nt_Status = SMB.Success,
                "a page: " & Status'Image);
         SMB.Core_Client.Next_Directory_Entry
           (Listing, State, Name, Used, Info, Status);
         Check (Status = SMB.Ok and then Used = 2
                and then Name (0) = 16#61#
                and then SMB.Core_Client.Directory_Stage_Of (Listing) =
                  SMB.Core_Client.Query_Ready,
                "the only entry of a page: " & Status'Image);
      end Take_Page;
   begin
      Log_On (State, SMB_3_Signed);
      Connect (State, 1, Home);
      Open_Handle (State, Folder, SMB.Engine.Read_Only, True,
                   Id => Id_Of (4));
      SMB.Core_Client.Start_Directory (Listing, State, Folder, Status);
      Check (Status = SMB.Ok, "a listing: " & Status'Image);
      Ask_For_Page;
      Take_Page;
      Leave (State);
      Connect (State, 2, Other);
      Before := State;
      SMB.Core_Client.Prepare_Directory_Query
        (Listing, State, Packet, Used, Status);
      Check (Status = SMB.Invalid_State_Status
             and then State = Before
             and then Used = 0
             and then SMB.Core_Client.Directory_Stage_Of (Listing) =
               SMB.Core_Client.Query_Ready,
             "a page while another share is the current one: "
             & Status'Image);
      Choose (State, Home);
      Ask_For_Page;
      Take_Page;
      Choose (State, Other);
   end Test_Listing;

   --  A READ or WRITE in two parts, with another current share in between
   procedure Test_Calls (Direction : Transfers.Transfer_Kind) is
      Is_Read : constant Boolean := Direction = Transfers.Read_Transfer;
      State, Before : Engine;
      Home, Other : Share_Token;
      File : Handle_Token;
      Value : Transfers.Transfer;
      Data : SMB.Bytes (1 .. 20) := (others => 7);
      Packet : SMB.Bytes (0 .. (if Is_Read then 112 else 121));
      Status : SMB.Core_Status;

      procedure Prepare is
      begin
         if Is_Read then
            Transfers.Prepare_Read (Value, State, 10, Packet, Status);
         else
            Transfers.Prepare_Write (Value, State, Data, 10, Packet, Status);
         end if;
      end Prepare;

      procedure Take is
         Response : SMB.Bytes (0 .. (if Is_Read then 89 else 79)) :=
           (others => 0);
         Is_Final : Boolean;
      begin
         SMB.Wire.Initialize_Header
           (Response, (if Is_Read then 8 else 9), SMB.Wire.U64 (Packet, 24),
            1, Session_Id, Credit => 1);
         SMB.Wire.Put_U32 (Response, 16, 1);
         Response (64) := 17;
         Response (66) := (if Is_Read then 80 else 0);
         Response (68) := 10;
         Arrive (State, Response);
         if Is_Read then
            Transfers.Take_Read_Answer
              (Value, State, Response, Data, Is_Final, Status);
         else
            Transfers.Take_Write_Answer
              (Value, State, Response, Is_Final, Status);
         end if;
         Check (Status = SMB.Ok and then Is_Final, "the answer to a part");
      end Take;
   begin
      Log_On (State, SMB_2_1);
      Connect (State, 1, Home);
      Open_Handle (State, File, SMB.Engine.Read_Write, Id => Id_Of (9));
      Leave (State);
      Connect (State, 2, Other);
      Transfers.Start (Value, State, Direction, File, 0, 20, True, Status);
      Check (Status = SMB.Invalid_Handle_Status,
             "a call for a file of another share");
      Choose (State, Home);
      Transfers.Start (Value, State, Direction, File, 0, 20, True, Status);
      Check (Status = SMB.Ok, "a call for a file of the current share");
      Prepare;
      Check (Status = SMB.Ok and then SMB.Wire.U32 (Packet, 36) = 1,
             "the first part of a call");
      SMB.Engine.Park_Request (State, Status);
      Before := State;
      SMB.Engine.Select_Share (State, Other, Status);
      Check (Status = SMB.Invalid_State_Status and then State = Before,
             "another share while a part is in flight");
      Take;
      Choose (State, Other);
      Before := State;
      declare
         Parts : constant SMB.Core_Window.Window :=
           Transfers.Window_Of (Value);
      begin
         Prepare;
         Check (Status = SMB.Invalid_Handle_Status
                and then State = Before
                and then Transfers.Window_Of (Value) = Parts,
                "a part while another share is the current one");
      end;
      Choose (State, Home);
      Prepare;
      Check (Status = SMB.Ok
             and then SMB.Wire.U32 (Packet, 36) = 1
             and then SMB.Wire.U64 (Packet, 72) = 10
             and then Packet (80 .. 95) = Id_Of (9),
             "the second part of a call");
      SMB.Engine.Park_Request (State, Status);
      Take;
      Check (SMB.Core_Window.End_Of (Transfers.Window_Of (Value)) = 20,
             "the whole call");
      --  The file is closed in between, which only a wrong caller does.
      Transfers.Start (Value, State, Direction, File, 0, 20, True, Status);
      Close_Open_Handle (State, File);
      Prepare;
      Check (Status = SMB.Invalid_Handle_Status,
             "a part for a file that has been closed");
   end Test_Calls;

   --  As many shares and files as the tables hold
   procedure Test_Full_Tables is
      Last : constant := SMB.Engine.Maximum_Shares;
      Per_Share : constant := SMB.Engine.Maximum_Handles / Last;
      State, Before : Engine;
      Shares : Share_List (1 .. Last);
      Files : File_List (1 .. SMB.Engine.Maximum_Handles);
      Status : SMB.Core_Status;
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      --  Shares that are gone, and the ones in their places
      Gone : constant array (1 .. 3) of Positive := (17, 1, Last);
      Old : Share_Token;

      procedure Fill (Share : Positive) is
      begin
         for Number in (Share - 1) * Per_Share + 1 .. Share * Per_Share loop
            Open_Handle (State, Files (Number), Id => Id_Of (Number));
         end loop;
      end Fill;

      --  Each share has its files, and with Each_Pair none of another's.
      procedure Check_All (Each_Pair : Boolean := False) is
         Copy : Engine := State;
      begin
         for Share in Shares'Range loop
            Choose (Copy, Shares (Share));
            Check (SMB.Engine.Current_Tree_Id (Copy) =
                     SMB.DWord (1_000 + Share),
                   "the TreeId of one of many shares");
            for Number in Files'Range loop
               if Each_Pair or else (Number - 1) / Per_Share + 1 = Share then
                  Check
                    (Is_Open_Here (Copy, Files (Number), Id_Of (Number)) =
                       ((Number - 1) / Per_Share + 1 = Share),
                     "the files of one of many shares");
               end if;
            end loop;
         end loop;
      end Check_All;
   begin
      Log_On (State, SMB_2_1);
      for Share in Shares'Range loop
         Connect (State, SMB.DWord (1_000 + Share), Shares (Share));
         Fill (Share);
         Leave (State);
      end loop;
      Check_All (Each_Pair => True);

      Before := State;
      Connect (State, 1, Status);
      Check (Status = SMB.Resource_Limit and then State = Before,
             "one share too many: " & Status'Image);
      SMB.Engine.Begin_Request
        (State, 3, True, True, Message_Id, Expected, Status);
      Check (Status = SMB.Resource_Limit and then State = Before,
             "a TREE_CONNECT for one share too many");
      Choose (State, Shares (5));
      Before := State;
      SMB.Engine.Begin_Request
        (State, 5, True, True, Message_Id, Expected, Status);
      Check (Status = SMB.Resource_Limit and then State = Before,
             "a CREATE for one file too many");

      --  The place of a share that has ended, and those of its files, are
      --  free again.
      for Share of Gone loop
         Old := Shares (Share);
         Choose (State, Old);
         Disconnect
           (State, (if Share = 1 then Name_Deleted else SMB.Success));
         Connect (State, SMB.DWord (1_000 + Share), Shares (Share));
         Check
           ((for all Other in Shares'Range =>
               (if Other /= Share
                then Shares (Other).Ticket /= Shares (Share).Ticket))
            and then Shares (Share).Ticket > Old.Ticket
            and then not SMB.Engine.Is_Connected (State, Old),
            "the token of a share that has the place of another one");
         for Number in Files'Range loop
            if (Number - 1) / Per_Share + 1 = Share then
               Check (not Is_Open_Here (State, Files (Number),
                                        Id_Of (Number)),
                      "a file of a share that has ended");
            end if;
         end loop;
         Fill (Share);
         Leave (State);
         Check_All;
      end loop;
   end Test_Full_Tables;

   --  A new share gets the TreeId of one in the table.
   procedure Test_Same_Tree is
      State, Before : Engine;
      Shares : Share_List (1 .. 3);
      Files : File_List (1 .. 3);
      Again : Share_Token;
      New_File : Handle_Token;
      Status : SMB.Core_Status;
   begin
      for Session in Session_Kind loop
         Log_On (State, Session);
         for Share in Shares'Range loop
            Connect (State, SMB.DWord (Share), Shares (Share));
            Open_Handle (State, Files (Share), Id => Id_Of (Share));
            Leave (State);
         end loop;
         for Twice in Shares'Range loop
            declare
               Copy : constant Engine := State;
            begin
               Connect (State, SMB.DWord (Twice), Again);
               Check
                 (Again /= Shares (Twice)
                  and then not SMB.Engine.Is_Connected (State, Shares (Twice))
                  and then not Is_Open_Here
                    (State, Files (Twice), Id_Of (Twice)),
                  "the older of two shares with the same TreeId");
               Before := State;
               SMB.Engine.Select_Share (State, Shares (Twice), Status);
               Check (Status = SMB.Invalid_State_Status
                      and then State = Before,
                      "the older share cannot come back");
               SMB.Engine.Select_Share_Of (State, Files (Twice), Status);
               Check (Status = SMB.Invalid_Handle_Status
                      and then State = Before,
                      "nor can its files");
               Open_Handle (State, New_File, Id => Id_Of (Twice));
               Check (New_File /= Files (Twice), "a file on the newer share");
               for Other in Shares'Range loop
                  if Other /= Twice then
                     Choose (State, Shares (Other));
                     Check
                       (SMB.Engine.Current_Tree_Id (State) =
                          SMB.DWord (Other)
                        and then Is_Open_Here
                          (State, Files (Other), Id_Of (Other))
                        and then not Is_Open_Here
                          (State, New_File, Id_Of (Twice)),
                        "the shares with other TreeIds");
                  end if;
               end loop;
               Choose (State, Again);
               Disconnect (State);
               State := Copy;
            end;
         end loop;

         --  A refused TREE_CONNECT changes nothing, whatever its TreeId.
         Connect (State, 2, Status, Answer => Bad_Network_Name);
         Check (SMB.Engine.Current_Phase (State) = SMB.Engine.Authenticated
                and then (for all Share of Shares =>
                            SMB.Engine.Is_Connected (State, Share)),
                "the shares after a refused TREE_CONNECT");
         for Share in Shares'Range loop
            Choose (State, Shares (Share));
            Check (Is_Open_Here (State, Files (Share), Id_Of (Share)),
                   "the files after a refused TREE_CONNECT");
         end loop;
      end loop;
   end Test_Same_Tree;

   --  One of several shares ends, whether the server agrees or not.
   procedure Test_Disconnect (Answer : SMB.DWord) is
      State : Engine;
      Shares : Share_List (1 .. 3);
      Files : File_List (1 .. 3);
      Status : SMB.Core_Status;
   begin
      Log_On (State, SMB_3_Encrypted);
      for Share in Shares'Range loop
         Connect (State, SMB.DWord (70 + Share), Shares (Share));
         Open_Handle (State, Files (Share), Id => Id_Of (Share));
         Leave (State);
      end loop;
      for Ended in Shares'Range loop
         declare
            Copy : Engine := State;
         begin
            Choose (Copy, Shares (Ended));
            Disconnect (Copy, Answer);
            SMB.Engine.Select_Share_Of (Copy, Files (Ended), Status);
            Check (Status = SMB.Invalid_Handle_Status,
                   "a file of a share that has ended");
            SMB.Engine.Select_Share (Copy, Shares (Ended), Status);
            Check (Status = SMB.Invalid_State_Status,
                   "a share that has ended");
            for Other in Shares'Range loop
               if Other /= Ended then
                  Choose (Copy, Shares (Other));
                  Check
                    (SMB.Engine.Current_Tree_Id (Copy) =
                       SMB.DWord (70 + Other)
                     and then Is_Open_Here
                       (Copy, Files (Other), Id_Of (Other)),
                     "the other shares after one has ended");
               end if;
            end loop;
         end;
      end loop;
   end Test_Disconnect;

   --  Tokens of shares that are not in this engine's table
   procedure Test_Tokens is
      State, Other, Before : Engine;
      First, Second, Foreign, Later : Share_Token;
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      Status : SMB.Core_Status;

      procedure Reject (Share : Share_Token; Label : String) is
      begin
         Before := State;
         SMB.Engine.Select_Share (State, Share, Status);
         Check (Status = SMB.Invalid_State_Status and then State = Before
                and then not SMB.Engine.Is_Connected (State, Share),
                Label & ": " & Status'Image);
      end Reject;
   begin
      Reject (No_Share, "no share before the first connection");
      Log_On (Other, SMB_2_1);
      Connect (Other, 1, Foreign);
      Log_On (State, SMB_2_1);
      Connect (State, 1, First);
      Leave (State);
      Connect (State, 2, Second);
      Check (First.Owner = Second.Owner and then First.Epoch = Second.Epoch
             and then First.Ticket < Second.Ticket,
             "the tokens of two shares");
      for Current in Boolean loop
         --  With a current share, and without one
         Reject (No_Share, "no share");
         Reject (Foreign, "a share of another connection");
         Reject ((First.Owner + 1, First.Epoch, First.Ticket),
                 "another owner");
         Reject ((First.Owner, First.Epoch + 1, First.Ticket),
                 "another epoch");
         for Ticket in SMB.QWord range 0 .. Second.Ticket + 3 loop
            if Ticket not in First.Ticket | Second.Ticket then
               Reject ((First.Owner, First.Epoch, Ticket),
                       "another ticket");
            end if;
         end loop;
         if not Current then
            Leave (State);
         end if;
      end loop;

      --  The same engine in its next connection
      SMB.Engine.Invalidate (State, Status);
      Reject (First, "a share after the end of the connection");
      Setup_Share
        (State, Message_Id, Expected, Status, Stop_At => Authenticated,
         Reconnect => True);
      Reject (First, "a share of the connection before");
      Connect (State, 1, Later);
      Reject (First, "a share of the connection before, beside a new one");
      Check (Later.Owner = First.Owner and then Later /= First,
             "a share of the next connection");
      Connect (State, 2, Status);
      Check (Status = SMB.Invalid_State_Status,
             "a TREE_CONNECT beside a current share");
   end Test_Tokens;

   --  On a share of named pipes or a printer, or one that the server wants
   --  encrypted without a cipher, only a TREE_DISCONNECT or a LOGOFF can
   --  begin.
   procedure Test_Kinds (Session : Session_Kind) is
      State, Before : Engine;
      Files_Share, Share : Share_Token;
      File : Handle_Token;
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      Status : SMB.Core_Status;
      Is_Usable : Boolean;
      Tree : SMB.DWord := 10;
   begin
      Log_On (State, Session);
      Connect (State, 1, Files_Share);
      Open_Handle (State, File, SMB.Engine.Read_Write);
      for Kind in Disk .. Printer loop
         for Flags of Tree_List'(0, Encrypt_Data, 16#7FFF#) loop
            Is_Usable :=
              Kind = Disk
              and then (Flags /= Encrypt_Data
                        or else Session = SMB_3_Encrypted);
            Leave (State);
            Tree := Tree + 1;
            Connect (State, Tree, Share, Kind, Flags);
            --  That stays so after another share was the current one.
            Choose (State, Files_Share);
            Check (SMB.Engine.Can_Open_Files (State),
                   "the share with files beside one without");
            Choose (State, Share);
            Check (SMB.Engine.Can_Open_Files (State) = Is_Usable,
                   "whether files can be opened on a share");
            Before := State;
            for Command in Command_Code range 2 .. 17 loop
               State := Before;
               SMB.Engine.Begin_Request
                 (State, Command, True, True, Message_Id, Expected, Status,
                  Request_Amount => 1, Close_Token => File);
               Check
                 ((if Command in 2 | 4 then Status = SMB.Ok
                   elsif Command = 3 then Status = SMB.Invalid_State_Status
                   elsif Command in 5 | 8 | 9 | 14 | 16 | 17
                   then Status =
                     (if Is_Usable then SMB.Ok
                      else SMB.Invalid_State_Status)
                   elsif Command = 6
                   then Status =
                     (if Is_Usable then SMB.Invalid_Handle_Status
                      else SMB.Invalid_State_Status)
                   else Status = SMB.Unsupported_Feature)
                  and then (if Status /= SMB.Ok then State = Before),
                  "the command" & Command'Image & " on a share of kind"
                  & Kind'Image & ": " & Status'Image);
            end loop;
            State := Before;
            Disconnect (State);
            Choose (State, Files_Share);
            Check (Is_Open_Here (State, File, File_Id),
                   "the file beside a share without files");
         end loop;
      end loop;
   end Test_Kinds;

   --  The current share stays the current one while anything is under way.
   procedure Test_Busy (Session : Session_Kind) is
      State, Ready : Engine;
      First, Second : Share_Token;
      File, New_File : Handle_Token;
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      Nt_Status : SMB.DWord;
      Status : SMB.Core_Status;

      --  Nor can a TREE_CONNECT begin, but for one case: Begin_Request drops
      --  an answer that waits for its use.
      procedure Check_Stays (Label : String; Drops : Boolean := False) is
         Before : constant Engine := State;
         Another_Id : SMB.QWord;
         Another : SMB.Engine.Request_Expectation;
      begin
         Check (SMB.Engine.Is_Busy (State), Label & ": not busy");
         SMB.Engine.Select_Share (State, First, Status);
         Check (Status = SMB.Invalid_State_Status and then State = Before,
                Label & ": another share, " & Status'Image);
         SMB.Engine.Select_Share (State, Second, Status);
         Check (Status = SMB.Invalid_State_Status and then State = Before,
                Label & ": the same share, " & Status'Image);
         SMB.Engine.Select_Share_Of (State, File, Status);
         Check (Status = SMB.Invalid_State_Status and then State = Before,
                Label & ": the share of a file, " & Status'Image);
         SMB.Engine.Leave_Share (State, Status);
         Check (Status = SMB.Invalid_State_Status and then State = Before,
                Label & ": no share, " & Status'Image);
         SMB.Engine.Begin_Request
           (State, 3, True, True, Another_Id, Another, Status);
         Check ((if Drops then Status = SMB.Ok
                 else Status = SMB.Invalid_State_Status
                   and then State = Before),
                Label & ": a new share, " & Status'Image);
         State := Before;
      end Check_Stays;

      procedure Begin_It (Command : Command_Code) is
      begin
         State := Ready;
         SMB.Engine.Begin_Request
           (State, Command, True, True, Message_Id, Expected, Status,
            Request_Amount => 1);
         Check (Status = SMB.Ok, "a request: " & Status'Image);
      end Begin_It;
   begin
      Log_On (State, Session);
      Connect (State, 1, First);
      Open_Handle (State, File);
      Leave (State);
      Connect (State, 2, Second);
      Check (not SMB.Engine.Is_Busy (State), "busy with nothing");
      Ready := State;

      Begin_It (5);
      Check_Stays ("a pending request");
      declare
         Response : SMB.Bytes (0 .. 151) := (others => 0);
      begin
         SMB.Wire.Initialize_Header
           (Response, 5, Message_Id, 2, Session_Id, Credit => 1);
         SMB.Wire.Put_U32 (Response, 16, 1);
         Response (64) := 89;
         Response (128 .. 143) := Id_Of (1);
         Arrive (State, Response);
         Check_Stays ("a response that has come");
         SMB.Engine.Accept_Response (State, Response, Nt_Status, Status);
         Check (Status = SMB.Ok, "the response to CREATE: " & Status'Image);
      end;
      Check_Stays ("a response that waits for its use");
      SMB.Engine.Register_Handle
        (State, Id_Of (1), SMB.Engine.Read_Only, False, New_File, Status);
      Check (Status = SMB.Ok and then not SMB.Engine.Is_Busy (State),
             "a file on the second share: " & Status'Image);
      Choose (State, First);
      SMB.Engine.Select_Share_Of (State, New_File, Status);
      Check (Status = SMB.Ok
             and then SMB.Engine.Current_Share (State) = Second,
             "the share of the new file");

      Begin_It (8);
      SMB.Engine.Park_Request (State, Status);
      Check (Status = SMB.Ok, "a parked request");
      Check_Stays ("a request in flight");

      Leave (Ready);
      Begin_It (3);
      Check_Stays ("a pending TREE_CONNECT");
      declare
         Response : SMB.Bytes (0 .. 79) := (others => 0);
      begin
         SMB.Wire.Initialize_Header
           (Response, 3, Message_Id, 3, Session_Id, Credit => 1);
         SMB.Wire.Put_U32 (Response, 16, 1);
         Response (64) := 16;
         Response (66) := Disk;
         Arrive (State, Response);
         SMB.Engine.Accept_Response (State, Response, Nt_Status, Status);
         Check (Status = SMB.Ok, "the response to TREE_CONNECT");
      end;
      Check_Stays ("a TREE_CONNECT with its response", Drops => True);
      SMB.Engine.Mark_Share_Connected (State, 3, Status);
      Check (Status = SMB.Ok and then not SMB.Engine.Is_Busy (State),
             "a third share");
   end Test_Busy;

   --  Without a session there is no share to leave.
   procedure Test_Phases is
      State, Before : Engine;
      Message_Id : SMB.QWord;
      Expected : SMB.Engine.Request_Expectation;
      Status : SMB.Core_Status;
   begin
      SMB.Engine.Leave_Share (State, Status);
      Check (Status = SMB.Invalid_State_Status,
             "no share before the first connection");
      for Stage in Connected .. Shared loop
         Setup_Share (State, Message_Id, Expected, Status, Stop_At => Stage);
         SMB.Engine.Discard_Response_Receipt (State, Status);
         Before := State;
         SMB.Engine.Leave_Share (State, Status);
         Check
           ((if Stage in Authenticated | Shared then Status = SMB.Ok
             else Status = SMB.Invalid_State_Status and then State = Before),
            "no share in the stage " & Stage'Image & ": " & Status'Image);
      end loop;
   end Test_Phases;

   ---------------------------------------------------------------------------

   --  Random steps. After each the engine knows the same shares as a simple
   --  model does, and every few steps the same files too.
   procedure Test_Random_Steps (Session : Session_Kind; Seed : Integer) is
      package Numbers is new Ada.Numerics.Discrete_Random (Natural);
      Generator : Numbers.Generator;
      function Pick (Count : Positive) return Positive is
        (Numbers.Random (Generator) mod Count + 1);

      type Known_Share is record
         Token : Share_Token;
         Tree : SMB.DWord := 0;
         Is_Usable : Boolean := False;
      end record;
      type Known_File is record
         Token : Handle_Token;
         Share : Share_Token;
         Number : Natural := 0;
      end record;
      type Known_Shares is array (Positive range <>) of Known_Share;
      type Known_Files is array (Positive range <>) of Known_File;

      State : Engine;
      Shares : Known_Shares (1 .. SMB.Engine.Maximum_Shares);
      Share_Count : Natural := 0;
      Files : Known_Files (1 .. SMB.Engine.Maximum_Handles);
      File_Count : Natural := 0;
      Current : Share_Token := No_Share;
      --  Some that have ended
      Old_Shares : Share_List (1 .. 20) := (others => No_Share);
      Old_Files : File_List (1 .. 20) := (others => (others => 0));
      Newest : SMB.QWord := 0;
      Opened : Natural := 0;

      function Is_Current_Usable return Boolean is
        (for some Item of Shares (1 .. Share_Count) =>
           Item.Token = Current and then Item.Is_Usable);

      --  The share with this token and its files are gone.
      procedure Forget (Share : Share_Token) is
         Kept : Natural := 0;
      begin
         for Index in 1 .. File_Count loop
            if Files (Index).Share = Share then
               Old_Files (Pick (Old_Files'Last)) := Files (Index).Token;
            else
               Kept := Kept + 1;
               Files (Kept) := Files (Index);
            end if;
         end loop;
         File_Count := Kept;
         for Index in 1 .. Share_Count loop
            if Shares (Index).Token = Share then
               Old_Shares (Pick (Old_Shares'Last)) := Share;
               Shares (Index) := Shares (Share_Count);
               Share_Count := Share_Count - 1;
               exit;
            end if;
         end loop;
      end Forget;

      procedure Connect_One (Trees : Positive) is
         Tree : constant SMB.DWord := SMB.DWord (Pick (Trees));
         Kind : constant SMB.Byte := (if Pick (8) = 1 then Pipe else Disk);
         Flags : constant SMB.DWord :=
           (if Pick (8) = 1 then Encrypt_Data else 0);
         Is_Refused : constant Boolean := Pick (10) = 1;
         Status : SMB.Core_Status;
      begin
         if Current /= No_Share then
            Leave (State);
            Current := No_Share;
         end if;
         Connect (State, Tree, Status, Kind, Flags,
                  (if Is_Refused then Bad_Network_Name else SMB.Success));
         if Share_Count = Shares'Last then
            Check (Status = SMB.Resource_Limit, "one share too many");
            return;
         end if;
         Check (Status = SMB.Ok, "a share among others: " & Status'Image);
         if Is_Refused then
            return;
         end if;
         for Index in 1 .. Share_Count loop
            if Shares (Index).Tree = Tree then
               Forget (Shares (Index).Token);
               exit;
            end if;
         end loop;
         Current := SMB.Engine.Current_Share (State);
         Check (Current.Ticket > Newest, "a share with an old token");
         Newest := Current.Ticket;
         Share_Count := Share_Count + 1;
         Shares (Share_Count) :=
           (Current, Tree,
            Kind = Disk
            and then (Flags = 0 or else Session = SMB_3_Encrypted));
      end Connect_One;

      procedure Open_One is
         Message_Id : SMB.QWord;
         Expected : SMB.Engine.Request_Expectation;
         Status : SMB.Core_Status;
      begin
         if not Is_Current_Usable or else File_Count = Files'Last then
            SMB.Engine.Begin_Request
              (State, 5, True, True, Message_Id, Expected, Status);
            Check (Status = (if not Is_Current_Usable
                             then SMB.Invalid_State_Status
                             else SMB.Resource_Limit),
                   "a file that cannot be opened: " & Status'Image);
            return;
         end if;
         Opened := Opened + 1;
         File_Count := File_Count + 1;
         Files (File_Count) := (Share => Current, Number => Opened,
                                others => <>);
         Open_Handle
           (State, Files (File_Count).Token,
            SMB.Engine.Access_Kind'Val (Pick (3) - 1),
            Id => Id_Of (Opened));
      end Open_One;

      procedure Close_One is
         Index : constant Positive := Pick (Natural'Max (File_Count, 1));
         Message_Id : SMB.QWord;
         Expected : SMB.Engine.Request_Expectation;
         Status : SMB.Core_Status;
      begin
         if File_Count = 0 then
            return;
         elsif Files (Index).Share /= Current then
            SMB.Engine.Begin_Request
              (State, 6, True, True, Message_Id, Expected, Status,
               Close_Token => Files (Index).Token);
            Check (Status = (if Is_Current_Usable
                             then SMB.Invalid_Handle_Status
                             else SMB.Invalid_State_Status),
                   "a file of another share cannot be closed: "
                   & Status'Image);
         else
            Close_Open_Handle (State, Files (Index).Token);
            Old_Files (Pick (Old_Files'Last)) := Files (Index).Token;
            Files (Index) := Files (File_Count);
            File_Count := File_Count - 1;
         end if;
      end Close_One;

      procedure Select_One is
         Status : SMB.Core_Status;
      begin
         case Pick (4) is
            when 1 =>
               SMB.Engine.Select_Share
                 (State, Old_Shares (Pick (Old_Shares'Last)), Status);
               Check (Status = SMB.Invalid_State_Status,
                      "a share that has ended: " & Status'Image);
            when 2 =>
               SMB.Engine.Select_Share_Of
                 (State, Old_Files (Pick (Old_Files'Last)), Status);
               Check (Status = SMB.Invalid_Handle_Status,
                      "a file that is not open any more: " & Status'Image);
            when 3 =>
               if Share_Count > 0 then
                  Current := Shares (Pick (Share_Count)).Token;
                  Choose (State, Current);
               end if;
            when others =>
               if File_Count > 0 then
                  declare
                     File : constant Known_File := Files (Pick (File_Count));
                  begin
                     SMB.Engine.Select_Share_Of (State, File.Token, Status);
                     Check (Status = SMB.Ok, "the share of an open file");
                     Current := File.Share;
                  end;
               end if;
         end case;
      end Select_One;

      procedure Check_Current is
      begin
         Check
           (SMB.Engine.Current_Share (State) = Current
            and then SMB.Engine.Has_Open_Handles (State) = (File_Count > 0)
            and then SMB.Engine.Can_Open_Files (State) = Is_Current_Usable
            and then not SMB.Engine.Is_Busy (State),
            "the current share after a step");
         for Item of Shares (1 .. Share_Count) loop
            Check (SMB.Engine.Is_Connected (State, Item.Token)
                   and then
                     (if Item.Token = Current
                      then SMB.Engine.Current_Tree_Id (State) = Item.Tree),
                   "a share after a step");
         end loop;
         for Item of Old_Shares loop
            Check (not SMB.Engine.Is_Connected (State, Item),
                   "a share that has ended after a step");
         end loop;
      end Check_Current;

      --  The files of the current share, and no others, can be used.
      procedure Check_Files is
      begin
         for Item of Files (1 .. File_Count) loop
            Check (Is_Open_Here (State, Item.Token, Id_Of (Item.Number)) =
                     (Item.Share = Current),
                   "a file after a step");
         end loop;
      end Check_Files;

      procedure Check_All is
         Saved : constant Engine := State;
         Was_Current : constant Share_Token := Current;
      begin
         for Item of Shares (1 .. Share_Count) loop
            Current := Item.Token;
            Choose (State, Current);
            Check_Current;
            Check_Files;
         end loop;
         State := Saved;
         Current := Was_Current;
      end Check_All;
   begin
      Numbers.Reset (Generator, Seed);
      Log_On (State, Session);
      for Step in 1 .. 1_200 loop
         case Pick (10) is
            when 1 .. 2 =>
               --  At first many TreeIds, so that the table gets full; later
               --  few, so that they come again.
               Connect_One
                 (if Step <= 500 then 16#0FFF_FFFF# else 30);
            when 3 =>
               if Current /= No_Share
                 and then (Step > 500 or else Pick (4) = 1)
               then
                  Disconnect
                    (State,
                     (if Pick (3) = 1 then Name_Deleted else SMB.Success));
                  Forget (Current);
                  Current := No_Share;
               end if;
            when 4 .. 6 =>
               Open_One;
            when 7 =>
               Close_One;
            when 8 .. 9 =>
               Select_One;
            when others =>
               Leave (State);
               Current := No_Share;
         end case;
         Check_Current;
         if Step mod 400 = 0 then
            Check_All;
         elsif Step mod 20 = 0 then
            Check_Files;
         end if;
      end loop;
   end Test_Random_Steps;

   procedure Run is
   begin
      for Session in Session_Kind loop
         Test_Requests (Session);
         Test_Kinds (Session);
         Test_Busy (Session);
      end loop;
      Test_Answers;
      Test_Files;
      Test_Slots;
      Test_Listing;
      for Direction in Transfers.Transfer_Kind loop
         Test_Calls (Direction);
      end loop;
      Test_Full_Tables;
      Test_Same_Tree;
      Test_Disconnect (SMB.Success);
      Test_Disconnect (Name_Deleted);
      Test_Tokens;
      Test_Phases;
      Test_Random_Steps (SMB_2_1, 1);
      Test_Random_Steps (SMB_3_Encrypted, 2);
      Ada.Text_IO.Put_Line
        ("Several shares:" & Natural'Image (Checks) & " checks passed");
   end Run;
end Share_Tests;
