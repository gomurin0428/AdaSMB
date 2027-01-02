with Ada.Calendar.Formatting;
with Ada.Exceptions;
with Ada.Real_Time;
with SMB.Clock;
with SMB.Entropy;
with SMB.Core_Auth;
with SMB.Core_Client;
with SMB.Core_Connection;
with SMB.Core_DER;
with SMB.Core_KDC;
with SMB.Core_Kerberos;
with SMB.Core_Logon;
with SMB.Core_Preauth;
with SMB.Core_Transform;
with SMB.Core_Protocol;
with SMB.Core_Query;
with SMB.Core_Resize;
with SMB.Core_Text;
with SMB.Core_Transfer;
with SMB.Core_Window;
with SMB.Core_Wire;

package body SMB.Client is
   use type Ada.Exceptions.Exception_Id;
   use type SMB.Engine.Phase;
   use type SMB.Core_Client.Operation_Stage;
   use type SMB.Core_Client.Authentication_Stage;
   use type SMB.Core_Client.Directory_Stage;
   use type SMB.Core_Client.Metadata_Stage;
   use type SMB.Core_Query.Query_Stage;
   use type SMB.Core_Resize.Resize_Stage;
   use type SMB.Core_Connection.Connection_Stage;
   use type SMB.Core_KDC.Failure;
   use type SMB.Core_KDC.Stage;
   use type SMB.Core_Transfer.Transfer_Kind;
   use type SMB.Core_Window.Stop_Reason;
   use type SMB.DWord;
   use type SMB.Engine.Share_Token;

   File_Delete           : constant SMB.DWord := 16#0001_0000#;
   Disconnected : constant SMB.Engine.Phase := SMB.Engine.Disconnected;
   Authenticated : constant SMB.Engine.Phase := SMB.Engine.Authenticated;
   Share_Connected : constant SMB.Engine.Phase := SMB.Engine.Share_Connected;

   --  Coordinators and request buffers hold 64 KiB to 1 MiB, so they are kept
   --  off the caller's stack. Each one is held by an owner that frees it when
   --  the subprogram is left, normally or by an exception.
   type Authentication_Access is access SMB.Core_Client.Authentication;
   package Authentication_Owners is new SMB.Heap_Owner
     (SMB.Core_Client.Authentication, Authentication_Access);
   type Enumeration_Access is access SMB.Core_Client.Directory_Enumeration;
   package Enumeration_Owners is new SMB.Heap_Owner
     (SMB.Core_Client.Directory_Enumeration, Enumeration_Access);
   type Bytes_Access is access SMB.Bytes;
   package Bytes_Owners is new SMB.Heap_Owner (SMB.Bytes, Bytes_Access);

   procedure Erase (Item : in out SMB.Bytes) is
   begin
      Item := (others => 0);
      pragma Inspection_Point (Item);  --  or -O2 may drop the wipe
   end Erase;

   procedure Erase (State : in out SMB.Engine.Engine_State) is
      Ignore_Status : SMB.Core_Status;
   begin
      SMB.Engine.Invalidate (State, Ignore_Status);
   end Erase;

   --  Not a default expression of Item: if that fails, GNAT may finalize an
   --  owner whose Item has never been set.
   overriding procedure Initialize (Self : in out Engine_Owner) is
   begin
      Self.Item := new SMB.Engine.Engine_State;
   end Initialize;

   --  Authentication requests carry the NTLM token, so they are erased first.
   package Erased_Bytes_Owners is new SMB.Heap_Owner
     (SMB.Bytes, Bytes_Access, Erase);

   procedure Erase (Item : in out SMB.Core_KDC.Exchange) is
   begin
      SMB.Core_KDC.Erase (Item);
   end Erase;

   --  A Kerberos logon holds the password and the keys.
   type Exchange_Access is access SMB.Core_KDC.Exchange;
   package Exchange_Owners is new SMB.Heap_Owner
     (SMB.Core_KDC.Exchange, Exchange_Access, Erase);

   --  A connection to the KDC is closed when its owner goes.
   type Channel_Access is access SMB.Transport.Connection;
   package Channel_Owners is new SMB.Heap_Owner
     (SMB.Transport.Connection, Channel_Access, SMB.Transport.Close);

   package Entry_Vectors is new Ada.Containers.Vectors
     (Index_Type => Natural, Element_Type => Directory_Entry);

   function Slice
     (Source : SMB.Bytes; Offset, Length : Natural) return SMB.Bytes is
   begin
      if Offset > Source'Length or else Length > Source'Length - Offset then
         raise SMB.Protocol_Error with "SMB field exceeds packet bounds";
      end if;
      if Length = 0 then
         return SMB.Bytes'(1 .. 0 => 0);
      end if;
      return Source
        (Source'First + Offset .. Source'First + Offset + Length - 1);
   end Slice;

   procedure Require_Transfer_Status
     (Status : SMB.Core_Status;
      Context : String) is
   begin
      if Status = SMB.Ok then
         return;
      elsif Status in SMB.Invalid_State_Status | SMB.Invalid_Handle_Status then
         raise SMB.Invalid_State with
           Context & ": " & SMB.Core_Status'Image (Status);
      else
         raise SMB.Protocol_Error with
           Context & ": " & SMB.Core_Status'Image (Status);
      end if;
   end Require_Transfer_Status;

   --  Packet is a received frame. If the connection encrypts, this decrypts
   --  it where it is. Its message begins at First.
   procedure Open_Frame
     (Client : in out Connection;
      Packet : in out SMB.Bytes;
      First : out Natural)
   is
      Status : SMB.Core_Status;
   begin
      First := Packet'First;
      if SMB.Engine.Is_Encrypting (Client.Core.Item.all) then
         --  The engine accepts nothing else while encryption is on.
         SMB.Engine.Unwrap_Response (Client.Core.Item.all, Packet, Status);
         Require_Transfer_Status (Status, "SMB encrypted response");
         First := Packet'First + SMB.Core_Transform.Header_Size;
      end if;
   end Open_Frame;

   function Receive_Response (Client : in out Connection) return SMB.Bytes is
      Deadline : constant Ada.Real_Time.Time :=
        SMB.Transport.Receive_Deadline (Client.Channel);
      Is_Interim : Boolean;
      Status : SMB.Core_Status;
   begin
      loop
         declare
            --  The function result is this object on the secondary stack,
            --  so the frame is not copied, and an encrypted one is
            --  decrypted where it is.
            Packet : SMB.Bytes :=
              SMB.Transport.Receive_Frame (Client.Channel, Deadline);
            First : Natural;
         begin
            Open_Frame (Client, Packet, First);
            SMB.Engine.Inspect_Interim_Response
              (Client.Core.Item.all, Packet (First .. Packet'Last), Is_Interim,
               Status);
            if Status /= SMB.Ok then
               raise SMB.Protocol_Error with
                 "SMB interim response: " & SMB.Core_Status'Image (Status);
            elsif not Is_Interim then
               return Packet (First .. Packet'Last);
            end if;
         end;
      end loop;
   end Receive_Response;

   --  Whether Packet may go out unencrypted: NEGOTIATE and SESSION_SETUP may,
   --  any other request only with the signed flag. The engine prepares none
   --  that may not; this is the last look before the network.
   function May_Go_Unencrypted (Packet : SMB.Bytes) return Boolean is
     (Packet'Length >= SMB.Core_Wire.Header_Size
      and then
        (SMB.Core_Wire.Encoded_U16 (Packet, 12) in 0 | 1
         or else (SMB.Core_Wire.Encoded_U32 (Packet, 16) and 8) /= 0));

   --  Sends Packet, a whole request, sealed in a transform header once the
   --  engine encrypts.
   procedure Send_Request (Client : in out Connection; Packet : SMB.Bytes) is
      Used : Natural;
      Status : SMB.Core_Status;
   begin
      if not SMB.Engine.Is_Encrypting (Client.Core.Item.all) then
         if not May_Go_Unencrypted (Packet) then
            raise SMB.Protocol_Error with
              "SMB request neither signed nor encrypted";
         end if;
         SMB.Transport.Send_Frame (Client.Channel, Packet);
         return;
      end if;
      if Packet'Length = 0
        or else Packet'Length > SMB.Core_Transform.Maximum_Message_Size
      then
         raise SMB.Protocol_Error with "SMB request too large to encrypt";
      end if;
      declare
         Sealed : Bytes_Owners.Owner;
      begin
         Sealed.Item := new SMB.Bytes
           (0 .. SMB.Core_Transform.Header_Size + Packet'Length - 1);
         SMB.Engine.Seal_Request
           (Client.Core.Item.all, Packet, Sealed.Item.all, Used, Status);
         if Status /= SMB.Ok then
            raise SMB.Protocol_Error with "cannot encrypt SMB request";
         end if;
         SMB.Transport.Send_Frame
           (Client.Channel, Sealed.Item (0 .. Used - 1));
      end;
   end Send_Request;

   procedure Get_Entropy (Client : Connection; Output : out SMB.Bytes) is
   begin
      if Client.Entropy = null then
         SMB.Entropy.Generate (Output);
      else
         Client.Entropy (Output);
      end if;
   end Get_Entropy;

   --  Not after Client's finalization. An object that is finalized after it
   --  may still ask whether it is connected, and disconnect it.
   function Has_Engine (Client : Connection) return Boolean is
     (Client.Core.Item /= null);

   procedure Clear_State (Client : in out Connection) is
      Engine_Status : SMB.Core_Status;
   begin
      SMB.Transport.Close (Client.Channel);
      SMB.Engine.Invalidate (Client.Core.Item.all, Engine_Status);
      for Item of Client.Shares loop
         Item.Uses.Clear;
      end loop;
      Client.Default_Share := (others => <>);
      Client.Host := Ada.Strings.Unbounded.Null_Unbounded_String;
      Client.Last_Status := SMB.Success;
   end Clear_State;

   --  Only Connect and Disconnect do this. Other calls end a connection, too,
   --  or find out that a failed logon has ended it.
   procedure Clear_Logon_Errors (Client : in out Connection) is
   begin
      Client.Unverified_Authentication_Status := 0;
      Client.Kerberos_Error := 0;
   end Clear_Logon_Errors;

   procedure Clear_State_Preserving_Status (Client : in out Connection) is
      Status : constant SMB.DWord := Client.Last_Status;
   begin
      Clear_State (Client);
      Client.Last_Status := Status;
   end Clear_State_Preserving_Status;

   procedure Raise_Status (Client : in out Connection; Status : SMB.DWord)
   with No_Return;

   procedure Raise_Status (Client : in out Connection; Status : SMB.DWord) is
   begin
      Client.Last_Status := Status;
      raise SMB.NT_Status_Error with
        "server returned NTSTATUS" & SMB.DWord'Image (Status);
   end Raise_Status;

   --  Status is the answer to a request for the current share, if there is
   --  one.
   procedure Require_Status (Client : in out Connection; Status : SMB.DWord) is
   begin
      Client.Last_Status := Status;
      if Status = SMB.Status_Network_Name_Deleted then
         for Item of Client.Shares loop
            if Item.Token = SMB.Engine.Current_Share (Client.Core.Item.all)
            then
               Item.Has_Ended := True;
            end if;
         end loop;
      end if;
      if Status /= SMB.Success then
         Raise_Status (Client, Status);
      end if;
   end Require_Status;

   procedure Require_Authentication_Status
     (Status : SMB.Core_Status;
      Context : String) is
   begin
      if Status = SMB.Ok then
         return;
      elsif Status = SMB.Invalid_State_Status then
         raise SMB.Invalid_State with Context;
      elsif Status in SMB.Resource_Limit | SMB.Unsupported_Feature then
         raise SMB.Authentication_Error with Context;
      else
         raise SMB.Protocol_Error with Context;
      end if;
   end Require_Authentication_Status;

   --  Whether a program still uses this share, but the engine does not know
   --  it any more: the server has given its TreeId to another one.
   function Is_Replaced
     (Client : Connection; Token : SMB.Engine.Share_Token) return Boolean is
     ((for some Item of Client.Shares =>
         Item.Token = Token and then not Item.Uses.Is_Empty)
      and then
        not SMB.Engine.Is_Connected (Client.Core.Item.all, Token));

   --  Where the share of the use On is in Client.Shares, or 0
   function Place_Of (Client : Connection; On : Share) return Natural is
   begin
      if On.Owner = Client.Number then
         for Place in Client.Shares'Range loop
            if Client.Shares (Place).Uses.Contains (On.Number) then
               return Place;
            end if;
         end loop;
      end if;
      return 0;
   end Place_Of;

   --  Makes the share of the use On the current one, which the requests of
   --  a call with a path are for.
   procedure Use_Share (Client : in out Connection; On : Share) is
      Place : constant Natural := Place_Of (Client, On);
      Status : SMB.Core_Status;
   begin
      if Place = 0 then
         raise SMB.Invalid_State with "SMB share is not connected";
      elsif Is_Replaced (Client, Client.Shares (Place).Token) then
         --  As the server would answer
         Raise_Status (Client, SMB.Status_Network_Name_Deleted);
      end if;
      SMB.Engine.Select_Share
        (Client.Core.Item.all, Client.Shares (Place).Token, Status);
      if Status /= SMB.Ok then
         --  A request still waits for its response: its task was aborted.
         raise SMB.Invalid_State with
           "SMB share cannot be used: " & SMB.Core_Status'Image (Status);
      end if;
   end Use_Share;

   --  Makes the share of File the current one. If that fails for another
   --  reason than here, the engine refuses the call's request.
   procedure Use_Share_Of (Client : in out Connection; File : Handle) is
      Ignore_Status : SMB.Core_Status;
   begin
      if Is_Replaced (Client, File.Share_Token) then
         Raise_Status (Client, SMB.Status_Network_Name_Deleted);
      end if;
      SMB.Engine.Select_Share_Of
        (Client.Core.Item.all, File.Engine_Token, Ignore_Status);
   end Use_Share_Of;

   --  File is closed.
   procedure Forget (File : in out Handle) is
   begin
      File.Engine_Token := (others => 0);
      File.Share_Token := (others => 0);
   end Forget;

   procedure Check_Handle
     (Client : Connection;
      File : Handle;
      Require_Read, Require_Write : Boolean;
      File_Id : out SMB.Bytes;
      Directory : out Boolean) is
      Handle_Access : SMB.Engine.Access_Kind;
      Status : SMB.Core_Status;
   begin
      File_Id := (others => 0);
      Directory := False;
      SMB.Engine.Validate_Handle
        (Client.Core.Item.all, File.Engine_Token, Require_Read, Require_Write,
         File_Id, Handle_Access, Directory, Status);
      if Status /= SMB.Ok then
         raise SMB.Invalid_State with
           "SMB handle rejected by session engine: "
           & SMB.Core_Status'Image (Status);
      end if;
   end Check_Handle;

   function Validated_Path (Path : String; Allow_Empty : Boolean := False)
                           return String is
   begin
      if Path'Length > SMB.Core_Protocol.Maximum_Name_Bytes then
         raise SMB.Protocol_Error with "SMB path exceeds protocol limit";
      end if;
      declare
         Result : String (Path'Range);
         Text_Status : SMB.Core_Status;
      begin
         SMB.Core_Text.Validate_Path
           (Path, Result, Allow_Empty, Text_Status);
         if Text_Status /= SMB.Ok then
            raise SMB.Protocol_Error with "invalid SMB relative path";
         end if;
         return Result;
      end;
   end Validated_Path;

   function Encode_Name (Value : String) return SMB.Bytes is
      Used : Natural;
      Text_Status : SMB.Core_Status;
   begin
      if Value'Length > SMB.Core_Protocol.Maximum_Name_Bytes then
         raise SMB.Protocol_Error with "SMB name exceeds frame limit";
      end if;
      if Value'Length = 0 then
         return SMB.Bytes'(1 .. 0 => 0);
      end if;
      declare
         Result : Bytes_Owners.Owner;
      begin
         Result.Item := new SMB.Bytes'
           (0 .. SMB.Core_Protocol.Maximum_Name_Bytes - 1 => 0);
         SMB.Core_Text.UTF8_To_UTF16
           (Value, Result.Item.all, Used, Text_Status);
         if Text_Status /= SMB.Ok
           or else Used > SMB.Core_Protocol.Maximum_Name_Bytes
         then
            raise SMB.Protocol_Error with "SMB name exceeds protocol limit";
         end if;
         return Result.Item (0 .. Used - 1);
      end;
   end Encode_Name;

   function Decode_Name (Value : SMB.Bytes) return String is
      Output : String (1 .. 2 * Value'Length);
      Used : Natural;
      Text_Status : SMB.Core_Status;
   begin
      SMB.Core_Text.UTF16_To_UTF8 (Value, Output, Used, Text_Status);
      if Text_Status /= SMB.Ok then
         raise SMB.Protocol_Error with "invalid SMB directory name encoding";
      end if;
      if Used = 0 then
         return "";
      end if;
      return Output (1 .. Used);
   end Decode_Name;

   function Disposition_Value (Value : Create_Disposition) return SMB.DWord is
     (case Value is
        when Open_Existing => 1,
        when Create_New => 2,
        when Open_Or_Create => 3,
        when Truncate_Existing => 4,
        when Create_Or_Truncate => 5);

   function Create_Internal
     (Client : in out Connection;
      UTF16_Name : SMB.Bytes;
      Mode : Access_Mode;
      Disposition : Create_Disposition;
      Is_Directory : Boolean;
      Additional_Access : SMB.DWord := 0) return Handle is
      Packet : SMB.Bytes
        (0 .. SMB.Core_Wire.Header_Size + 56
          + Natural'Max (1, UTF16_Name'Length) - 1) := (others => 0);
      Used : Natural;
      Token : SMB.Engine.Handle_Token;
      Core_Status : SMB.Core_Status;
      Operation : SMB.Core_Client.Operation;
      Engine_Access : constant SMB.Engine.Access_Kind :=
        (case Mode is
           when Read_Only => SMB.Engine.Read_Only,
           when Write_Only => SMB.Engine.Write_Only,
           when Read_Write => SMB.Engine.Read_Write);
   begin
      if Additional_Access /= 0 and then Additional_Access /= File_Delete then
         raise SMB.Protocol_Error with "unsupported SMB CREATE access extension";
      end if;
      SMB.Core_Client.Prepare_Create
        (Operation, Client.Core.Item.all, UTF16_Name, Engine_Access,
         Additional_Access = File_Delete, Disposition_Value (Disposition),
         Is_Directory, Packet, Used, Core_Status);
      if Core_Status /= SMB.Ok then
         if Core_Status in SMB.Invalid_State_Status | SMB.Resource_Limit
           | SMB.Counter_Exhausted
         then
            raise SMB.Invalid_State with
              "SMB CREATE cannot start: " & SMB.Core_Status'Image (Core_Status);
         end if;
         raise SMB.Protocol_Error with "SMB CREATE request exceeds limits";
      end if;
      Send_Request (Client, Packet (0 .. Used - 1));
      SMB.Core_Client.Send_Succeeded
        (Operation, Client.Core.Item.all, Core_Status);
      if Core_Status /= SMB.Ok then
         raise SMB.Protocol_Error with "SMB CREATE send was not acknowledged";
      end if;
      declare
         Response : constant SMB.Bytes :=
           Receive_Response (Client);
      begin
         SMB.Core_Client.Complete
           (Operation, Client.Core.Item.all, Response, Client.Last_Status,
            Token, Core_Status);
         if Core_Status /= SMB.Ok then
            raise SMB.Protocol_Error with "SMB CREATE response was rejected";
         end if;
         Require_Status (Client, Client.Last_Status);
      end;
      return Result : Handle do
         Result.Engine_Token := Token;
         Result.Share_Token :=
           SMB.Engine.Current_Share (Client.Core.Item.all);
      end return;
   exception
      when others =>
         if SMB.Core_Client.Stage_Of (Operation) = SMB.Core_Client.Prepared
           or else SMB.Core_Client.Stage_Of (Operation) =
             SMB.Core_Client.Sent
         then
            SMB.Core_Client.Abort_Operation
              (Operation, Client.Core.Item.all, Core_Status);
         end if;
         if SMB.Engine.Current_Phase (Client.Core.Item.all) =
           SMB.Engine.Disconnected
         then
            Clear_State_Preserving_Status (Client);
         end if;
         raise;
   end Create_Internal;

   procedure Close_Internal (Client : in out Connection; File : in out Handle) is
      Packet : SMB.Bytes (0 .. SMB.Core_Wire.Header_Size + 24 - 1) :=
        (others => 0);
      Used : Natural;
      Core_Status : SMB.Core_Status;
      Operation : SMB.Core_Client.Operation;
   begin
      SMB.Core_Client.Prepare_Close
        (Operation, Client.Core.Item.all, File.Engine_Token,
         Packet, Used, Core_Status);
      if Core_Status /= SMB.Ok then
         raise SMB.Invalid_State with "SMB handle rejected for CLOSE";
      end if;
      Send_Request (Client, Packet (0 .. Used - 1));
      SMB.Core_Client.Send_Succeeded
        (Operation, Client.Core.Item.all, Core_Status);
      if Core_Status /= SMB.Ok then
         raise SMB.Protocol_Error with "SMB CLOSE send was not acknowledged";
      end if;
      declare
         Response : constant SMB.Bytes :=
           Receive_Response (Client);
      begin
         declare
            Ignored_Token : SMB.Engine.Handle_Token;
         begin
            SMB.Core_Client.Complete
              (Operation, Client.Core.Item.all, Response, Client.Last_Status,
               Ignored_Token, Core_Status);
         end;
         if Core_Status /= SMB.Ok then
            raise SMB.Protocol_Error with "SMB CLOSE response was rejected";
         end if;
         --  The file is closed after some errors, too.
         if SMB.Core_Protocol.Means_Closed (Client.Last_Status) then
            Forget (File);
         end if;
         Require_Status (Client, Client.Last_Status);
      end;
   exception
      when others =>
         if SMB.Core_Client.Stage_Of (Operation) = SMB.Core_Client.Prepared
           or else SMB.Core_Client.Stage_Of (Operation) =
             SMB.Core_Client.Sent
         then
            SMB.Core_Client.Abort_Operation
              (Operation, Client.Core.Item.all, Core_Status);
         end if;
         if SMB.Engine.Current_Phase (Client.Core.Item.all) =
           SMB.Engine.Disconnected
         then
            Clear_State_Preserving_Status (Client);
         end if;
         raise;
   end Close_Internal;

   --  Closes what a call has opened that then failed. If the server refuses
   --  that, too, the connection goes on. Unless the file is closed all the
   --  same, it then keeps its place in the engine's table.
   procedure Cleanup_Close
     (Client : in out Connection;
      File : in out Handle;
      Original_Status : SMB.DWord) is
   begin
      begin
         Close_Internal (Client, File);
      exception
         when SMB.NT_Status_Error =>
            null;
         when others =>
            Clear_State (Client);
      end;
      Client.Last_Status := Original_Status;
   end Cleanup_Close;

   procedure Execute_Metadata
     (Client : in out Connection;
      Operation : in out SMB.Core_Client.Metadata_Operation;
      Packet : SMB.Bytes;
      Used : Natural) is
      Core_Status : SMB.Core_Status;
   begin
      Send_Request
        (Client, Packet (Packet'First .. Packet'First + Used - 1));
      SMB.Core_Client.Metadata_Send_Succeeded
        (Operation, Client.Core.Item.all, Core_Status);
      if Core_Status /= SMB.Ok then
         raise SMB.Protocol_Error with "SMB SET_INFO send was not acknowledged";
      end if;
      declare
         Received : constant SMB.Bytes :=
           Receive_Response (Client);
      begin
         SMB.Core_Client.Complete_Metadata
           (Operation, Client.Core.Item.all, Received,
            Client.Last_Status, Core_Status);
      end;
      if Core_Status /= SMB.Ok then
         raise SMB.Protocol_Error with "SMB SET_INFO response was rejected";
      end if;
   exception
      when others =>
         if SMB.Core_Client.Metadata_Stage_Of (Operation) =
              SMB.Core_Client.Metadata_Prepared
           or else SMB.Core_Client.Metadata_Stage_Of (Operation) =
             SMB.Core_Client.Metadata_Sent
         then
            SMB.Core_Client.Abort_Metadata
              (Operation, Client.Core.Item.all, Core_Status);
         end if;
         if SMB.Engine.Current_Phase (Client.Core.Item.all) =
           SMB.Engine.Disconnected
         then
            Clear_State_Preserving_Status (Client);
         end if;
         raise;
   end Execute_Metadata;

   procedure Execute_Connection
     (Client : in out Connection;
      Operation : in out SMB.Core_Connection.Connection_Operation;
      Packet : SMB.Bytes;
      Used : Natural) is
      Core_Status : SMB.Core_Status;
      Nt_Status : SMB.DWord;
   begin
      Client.Last_Status := SMB.Success;
      Send_Request
        (Client, Packet (Packet'First .. Packet'First + Used - 1));
      SMB.Core_Connection.Send_Succeeded
        (Operation, Client.Core.Item.all, Core_Status);
      if Core_Status /= SMB.Ok then
         raise SMB.Protocol_Error with
           "SMB connection request send was not acknowledged";
      end if;
      declare
         Response : constant SMB.Bytes :=
           Receive_Response (Client);
      begin
         SMB.Core_Connection.Complete
           (Operation, Client.Core.Item.all, Response, Nt_Status, Core_Status);
      end;
      Client.Last_Status := Nt_Status;
      if Core_Status /= SMB.Ok then
         raise SMB.Protocol_Error with
           "SMB connection response was rejected";
      end if;
   exception
      when others =>
         if SMB.Core_Connection.Stage_Of (Operation) in
              SMB.Core_Connection.Prepared | SMB.Core_Connection.Sent
         then
            SMB.Core_Connection.Abort_Connection
              (Operation, Client.Core.Item.all, Core_Status);
         end if;
         if SMB.Engine.Current_Phase (Client.Core.Item.all) =
           SMB.Engine.Disconnected
         then
            Clear_State_Preserving_Status (Client);
         end if;
         raise;
   end Execute_Connection;

   procedure Set_Disposition
     (Client : in out Connection; File : Handle; Delete_File : Boolean) is
      Packet : SMB.Bytes (0 .. 96) := (others => 0);
      Used : Natural;
      Core_Status : SMB.Core_Status;
      Operation : SMB.Core_Client.Metadata_Operation;
   begin
      SMB.Core_Client.Prepare_Disposition
        (Operation, Client.Core.Item.all, File.Engine_Token, Delete_File,
         Packet, Used, Core_Status);
      if Core_Status /= SMB.Ok then
         raise SMB.Invalid_State with "SMB handle rejected for SET_INFO";
      end if;
      Execute_Metadata (Client, Operation, Packet, Used);
      Require_Status (Client, Client.Last_Status);
   exception
      when others =>
         if SMB.Core_Client.Metadata_Stage_Of (Operation) in
              SMB.Core_Client.Metadata_Prepared | SMB.Core_Client.Metadata_Sent
         then
            SMB.Core_Client.Abort_Metadata
              (Operation, Client.Core.Item.all, Core_Status);
         end if;
         if SMB.Engine.Current_Phase (Client.Core.Item.all) =
           SMB.Engine.Disconnected
         then
            Clear_State_Preserving_Status (Client);
         end if;
         raise;
   end Set_Disposition;

   procedure Require_Relative_Share (Share : String) is
      Status : SMB.Core_Status;
   begin
      if Share'Length = 0 or else Share'Length > 255 then
         raise SMB.Protocol_Error with "invalid SMB share name";
      end if;
      SMB.Core_Text.Validate_Share (Share, Status);
      if Status /= SMB.Ok then
         raise SMB.Protocol_Error with "invalid SMB share name";
      end if;
   end Require_Relative_Share;

   procedure Connect
     (Client : in out Connection;
      Host : String;
      Port : Positive := 445;
      Timeout_Seconds : Duration := 10.0;
      Entropy : Entropy_Source := null;
      Dialects : Dialect_Policy := SMB_311_Only;
      Require_Encryption : Boolean := False;
      Signing : Signing_Policy := AES_CMAC_Only) is
      --  The client GUID, then the preauth integrity salt.
      Seed : SMB.Bytes (0 .. 47);
      Packet : SMB.Bytes
        (0 .. SMB.Core_Wire.Header_Size + SMB.Core_Negotiate.Request_Length
              - 1) := (others => 0);
      Used : Natural;
      Engine_Status : SMB.Core_Status;
      Operation : SMB.Core_Connection.Connection_Operation;
   begin
      Clear_Logon_Errors (Client);
      SMB.Engine.Initialize (Client.Core.Item.all, Engine_Status);
      if Engine_Status /= SMB.Ok then
         raise SMB.Invalid_State with
           "session engine rejected initialization: "
           & SMB.Core_Status'Image (Engine_Status);
      end if;
      if Client.Number = 0 then
         Client.Number := SMB.Engine.Current_Owner_Id (Client.Core.Item.all);
      end if;
      Client.Entropy := Entropy;
      --  Connect asks the entropy source once, as it did before the salt.
      Get_Entropy (Client, Seed);
      SMB.Transport.Connect
        (Client.Channel, Host, Port, Timeout_Seconds);
      Client.Host := Ada.Strings.Unbounded.To_Unbounded_String (Host);
      Client.Timeout := Timeout_Seconds;
      SMB.Engine.Mark_Connected (Client.Core.Item.all, Engine_Status);
      if Engine_Status /= SMB.Ok then
         raise SMB.Invalid_State with "session engine rejected transport connection";
      end if;
      SMB.Core_Connection.Prepare_Negotiate
        (Operation, Client.Core.Item.all, Seed (0 .. 15), Seed (16 .. 47),
         Allow_21 => Dialects = SMB_311_Or_21,
         Allow_GMAC => Signing = AES_CMAC_Or_GMAC,
         Output => Packet, Used => Used, Status => Engine_Status);
      if Engine_Status /= SMB.Ok then
         raise SMB.Protocol_Error with "cannot build SMB negotiate request";
      end if;
      Execute_Connection (Client, Operation, Packet, Used);
      Require_Status (Client, Client.Last_Status);
      if Require_Encryption
        and then SMB.Core_Negotiate."="
          (SMB.Engine.Current_Cipher (Client.Core.Item.all),
           SMB.Core_Negotiate.No_Cipher)
      then
         raise SMB.Protocol_Error with
           "server did not negotiate SMB 3.1.1 encryption";
      end if;
   exception
      when E : others =>
         if SMB.Core_Connection.Stage_Of (Operation) in
              SMB.Core_Connection.Prepared | SMB.Core_Connection.Sent
         then
            SMB.Core_Connection.Abort_Connection
              (Operation, Client.Core.Item.all, Engine_Status);
         end if;
         if Ada.Exceptions.Exception_Identity (E) = SMB.Invalid_State'Identity
         then
            if SMB.Engine.Current_Phase (Client.Core.Item.all) =
              SMB.Engine.Disconnected
            then
               Clear_State_Preserving_Status (Client);
            end if;
            raise;
         end if;
         if Ada.Exceptions.Exception_Identity (E) = SMB.NT_Status_Error'Identity
         then
            Clear_State_Preserving_Status (Client);
         else
            Clear_State (Client);
         end if;
         if Ada.Exceptions.Exception_Identity (E) = SMB.Protocol_Error'Identity
           or else Ada.Exceptions.Exception_Identity (E) = SMB.Transport_Error'Identity
           or else Ada.Exceptions.Exception_Identity (E) = SMB.Authentication_Error'Identity
         then
            raise;
         end if;
         raise SMB.Protocol_Error with Ada.Exceptions.Exception_Message (E);
   end Connect;

   --  The name of the server that a logon is for
   function Wanted_Server
     (Client : Connection; Service_Host : String) return String is
     (if Service_Host = "" then Ada.Strings.Unbounded.To_String (Client.Host)
      else Service_Host);

   --  What to say about an error in an unsigned response to the NTLMv2 logon.
   --  A function of its own, so that the length of the name does not decide
   --  the size of Authenticate_Internal's stack frame.
   function Unsigned_Failure
     (Status : SMB.DWord; Server : String) return String is
     ("unsigned authentication failure: unverified peer NTSTATUS"
      & SMB.DWord'Image (Status)
      & (if Status = SMB.Status_Access_Denied
         then ": access denied, perhaps because the server refuses the name "
           & Server
         else ""));

   procedure Authenticate_Internal
     (Client : in out Connection;
      User, Password, Domain, Server : String) is
      Authentication : Authentication_Owners.Owner;
      Request : Erased_Bytes_Owners.Owner;
      Used : Natural;
      Engine_Status : SMB.Core_Status;
      Nt_Status : SMB.DWord;
      Nonce : SMB.Bytes (0 .. 7);
      Started : Boolean := False;
      Unverified_Status : SMB.DWord := 0;
   begin
      Authentication.Item := new SMB.Core_Client.Authentication;
      Request.Item := new SMB.Bytes'
        (0 .. SMB.Core_Client.Authentication_Request_Size - 1 => 0);
      SMB.Core_Client.Prepare_Negotiate
        (Authentication.Item.all, Client.Core.Item.all, Request.Item.all, Used,
         Engine_Status);
      Require_Authentication_Status
        (Engine_Status, "cannot prepare SMB authentication negotiate");
      Started := True;
      Send_Request
        (Client,
         Request.Item (Request.Item'First .. Request.Item'First + Used - 1));
      SMB.Core_Client.Authentication_Send_Succeeded
        (Authentication.Item.all, Client.Core.Item.all, Engine_Status);
      Require_Authentication_Status
        (Engine_Status, "authentication negotiate send was not acknowledged");
      declare
         Response : constant SMB.Bytes :=
           Receive_Response (Client);
      begin
         SMB.Core_Client.Complete_Challenge
           (Authentication.Item.all, Client.Core.Item.all, Response, Nt_Status,
            Engine_Status);
         Client.Last_Status := Nt_Status;
      end;
      if Engine_Status = SMB.Unsupported_Feature
        and then Nt_Status = SMB.Success
      then
         Require_Status (Client, Nt_Status);
         raise SMB.Authentication_Error with
           "server did not issue an NTLM challenge";
      end if;
      Require_Authentication_Status
        (Engine_Status, "server returned a malformed NTLM challenge");
      if Nt_Status /= SMB.Status_More_Processing_Required then
         Require_Status (Client, Nt_Status);
         raise SMB.Authentication_Error with
           "server did not issue an NTLM challenge";
      end if;
      Get_Entropy (Client, Nonce);
      SMB.Core_Client.Prepare_Authenticate
        (Authentication.Item.all, Client.Core.Item.all, User, Password, Domain,
         Server, Nonce, SMB.Clock.Current_Filetime, Request.Item.all, Used,
         Engine_Status);
      Require_Authentication_Status
        (Engine_Status, "cannot construct NTLM authentication token");
      Send_Request
        (Client,
         Request.Item (Request.Item'First .. Request.Item'First + Used - 1));
      SMB.Core_Client.Authentication_Send_Succeeded
        (Authentication.Item.all, Client.Core.Item.all, Engine_Status);
      Require_Authentication_Status
        (Engine_Status, "authentication token send was not acknowledged");
      declare
         Response : constant SMB.Bytes :=
           Receive_Response (Client);
      begin
         Unverified_Status := SMB.Core_Client.Unverified_Authentication_Status
           (Authentication.Item.all, Client.Core.Item.all, Response);
         SMB.Core_Client.Complete_Authenticate
           (Authentication.Item.all, Client.Core.Item.all, Response, Nt_Status,
            Engine_Status);
         Client.Last_Status := Nt_Status;
      end;
      if Engine_Status /= SMB.Ok then
         if Unverified_Status /= 0 then
            raise SMB.Authentication_Error with
              Unsigned_Failure (Unverified_Status, Server);
         end if;
         raise SMB.Authentication_Error with
           "server did not complete signed SMB authentication";
      end if;
      Require_Status (Client, Nt_Status);
   exception
      when E : others =>
         if Started
           and then SMB.Core_Client.Authentication_Stage_Of
             (Authentication.Item.all) in
              SMB.Core_Client.Negotiate_Prepared |
              SMB.Core_Client.Negotiate_Sent |
              SMB.Core_Client.Challenge_Received |
              SMB.Core_Client.Authenticate_Prepared |
              SMB.Core_Client.Authenticate_Sent
           and then SMB.Engine.Current_Phase (Client.Core.Item.all) /=
             Disconnected
         then
            SMB.Core_Client.Abort_Authentication
              (Authentication.Item.all, Client.Core.Item.all, Engine_Status);
         end if;
         if Ada.Exceptions.Exception_Identity (E) = SMB.Invalid_State'Identity
           and then not Started
         then
            raise;
         end if;
         if Ada.Exceptions.Exception_Identity (E) = SMB.NT_Status_Error'Identity
         then
            Clear_State_Preserving_Status (Client);
         else
            Clear_State (Client);
            if Ada.Exceptions.Exception_Identity (E) =
              SMB.Authentication_Error'Identity
            then
               Client.Unverified_Authentication_Status := Unverified_Status;
            end if;
         end if;
         if Ada.Exceptions.Exception_Identity (E) = SMB.NT_Status_Error'Identity
           or else Ada.Exceptions.Exception_Identity (E) = SMB.Authentication_Error'Identity
           or else Ada.Exceptions.Exception_Identity (E) = SMB.Protocol_Error'Identity
           or else Ada.Exceptions.Exception_Identity (E) = SMB.Transport_Error'Identity
           or else Ada.Exceptions.Exception_Identity (E) = SMB.Invalid_State'Identity
         then
            raise;
         end if;
         raise SMB.Authentication_Error with Ada.Exceptions.Exception_Message (E);
   end Authenticate_Internal;

   procedure Authenticate
     (Client : in out Connection;
      User, Password : String;
      Domain : String := "";
      Service_Host : String := "")
   is
      Server : constant String := Wanted_Server (Client, Service_Host);
      Status : SMB.Core_Status;
   begin
      if SMB.Engine.Current_Phase (Client.Core.Item.all) =
        SMB.Engine.Negotiated
      then
         SMB.Core_Auth.Validate_Credentials
           (User, Password, Domain, Server, Status);
         Require_Authentication_Status
           (Status, "invalid NTLM credentials or service host");
      end if;
      Authenticate_Internal (Client, User, Password, Domain, Server);
   end Authenticate;

   --  Sends the next request to the KDC, on a connection of its own, and
   --  gives Exchange the answer.
   procedure Ask_KDC
     (Client : Connection;
      Exchange : in out SMB.Core_KDC.Exchange;
      KDC : String;
      Port : Positive)
   is
      Channel : Channel_Owners.Owner;
      Request : Erased_Bytes_Owners.Owner;
      Random : SMB.Core_Kerberos.Random_Bytes;
      First : Natural;
   begin
      Request.Item := new SMB.Bytes'
        (0 .. SMB.Core_DER.Maximum_Message - 1 => 0);
      Get_Entropy (Client, Random);
      SMB.Core_KDC.Put_Request
        (Exchange, Random, SMB.Clock.Current_Filetime, Request.Item.all,
         First);
      Erase (Random);
      if SMB.Core_KDC.Failure_Of (Exchange) /= SMB.Core_KDC.None then
         return;
      end if;
      Channel.Item := new SMB.Transport.Connection;
      declare
         function Received return SMB.Bytes is
         begin
            SMB.Transport.Connect
              (Channel.Item.all, KDC, Port, Client.Timeout);
            SMB.Transport.Send_Frame
              (Channel.Item.all, Request.Item (First .. Request.Item'Last));
            return SMB.Transport.Receive_Frame (Channel.Item.all);
         exception
            when E : SMB.Protocol_Error | SMB.Transport_Error =>
               Ada.Exceptions.Raise_Exception
                 (Ada.Exceptions.Exception_Identity (E),
                  "KDC " & KDC & ": " & Ada.Exceptions.Exception_Message (E));
         end Received;

         --  Declared before the clock is read: Ada does not say in which
         --  order the parameters of a call are evaluated.
         Answer : constant SMB.Bytes := Received;
      begin
         SMB.Core_KDC.Take_Answer
           (Exchange, Answer, SMB.Clock.Current_Filetime);
      end;
   end Ask_KDC;

   function Another_Realm (Name : String) return String is
     ("another realm" & (if Name = "" then "" else ", " & Name));

   Different_Clocks : constant String :=
     ": the domain controllers' clocks differ";
   Forbidden : constant String := ": a policy of the domain forbids it";

   --  What a KRB-ERROR means to somebody who has to repair it, if that is
   --  known. Windows and Samba say with an NTSTATUS which of several reasons
   --  the KDC has.
   function Meaning
     (Code : Natural;
      Status : SMB.DWord;
      Stage : SMB.Core_KDC.Stage;
      Service, Realm : String) return String is
     (case Stage is
         when SMB.Core_KDC.Logon =>
           (case Code is
               when 37 =>
                  ": its clock differs from the KDC's by more than five "
                  & "minutes",
               when 41 =>
                  ": it cannot open the ticket for " & Service
                  & ", which may belong to another account",
               when others => ""),
         when SMB.Core_KDC.Service_Request =>
           (case Code is
               when 7 =>
                 (if Status = 16#C000_0072#
                  then ": the account of " & Service & " is disabled"
                  else ": no account has the name " & Service),
               when 12 => Forbidden,
               when 14 => ": the server's account has no AES key",
               when 37 => Different_Clocks,
               when others => ""),
         when others =>
           (case Status is
               when 16#C000_006F# =>
                  ": the account may not log on at this time",
               when 16#C000_0071# => ": the password has expired",
               when 16#C000_0072# => ": the account is disabled",
               when 16#C000_0193# => ": the account has expired",
               when 16#C000_0224# => ": the password must be changed",
               when 16#C000_0234# => ": the account is locked out",
               when 16#C000_02FA# => ": the account needs a smart card",
               when others =>
                 (case Code is
                     when 6 => ": unknown user or realm",
                     when 12 =>
                        Forbidden
                        & (if Status = 16#C000_02FB#
                           then ", such as one that requires FAST" else ""),
                     when 14 => ": the user's account has no AES key",
                     when 18 =>
                        ": the account is disabled, locked, expired or "
                        & "outside its logon hours",
                     when 23 =>
                        ": the password has expired or must be changed",
                     when 24 => ": wrong password",
                     when 37 => Different_Clocks,
                     when 68 =>
                       (if Realm = "" then ": it does not serve this realm"
                        else ": the user belongs to "
                          & Another_Realm (Realm)),
                     when others => "")));

   --  Raises the exception for a failed step of a Kerberos logon to Service.
   procedure Require_Progress
     (Exchange : SMB.Core_KDC.Exchange; Service : String)
   is
      Stage : constant SMB.Core_KDC.Stage := SMB.Core_KDC.Stage_Of (Exchange);
      Code : constant Natural := SMB.Core_KDC.Error_Code (Exchange);
      Status : constant SMB.DWord := SMB.Core_KDC.Error_Status (Exchange);
      Realm : constant String := SMB.Core_KDC.Named_Realm (Exchange);
      Peer : constant String :=
        (if Stage = SMB.Core_KDC.Logon then "the server" else "the KDC");
   begin
      case SMB.Core_KDC.Failure_Of (Exchange) is
         when SMB.Core_KDC.None =>
            null;
         when SMB.Core_KDC.Unusable_Name =>
            raise SMB.Authentication_Error with
              "the user, password, realm or service host is empty, too long "
              & "or not UTF-8";
         when SMB.Core_KDC.Refused =>
            raise SMB.Authentication_Error with
              (if Code = 0 then Peer & " refused the logon"
               else "Kerberos error" & Natural'Image (Code) & " from " & Peer
                 & Meaning (Code, Status, Stage, Service, Realm));
         when SMB.Core_KDC.Other_Realm =>
            raise SMB.Authentication_Error with
              (if Stage = SMB.Core_KDC.Service_Request
               then "the server belongs to " else "the KDC answers for ")
              & Another_Realm (Realm);
         when SMB.Core_KDC.Other_User =>
            raise SMB.Authentication_Error with
              "the KDC answers for another user and does not confirm the "
              & "request; give the account's own name";
         when SMB.Core_KDC.No_AES_Key =>
            raise SMB.Authentication_Error with
              "the KDC offers no AES encryption for the user's account";
         when SMB.Core_KDC.Iterations =>
            raise SMB.Authentication_Error with
              "the KDC asks for too few or too many iterations of PBKDF2";
         when SMB.Core_KDC.Not_Decrypted | SMB.Core_KDC.Mismatched =>
            raise SMB.Authentication_Error with
              (if Stage = SMB.Core_KDC.Logon then
                  "the server did not prove its identity"
               elsif SMB.Core_KDC.Failure_Of (Exchange) =
                 SMB.Core_KDC.Mismatched
               then "the KDC's answer is not for this request"
               elsif Stage = SMB.Core_KDC.Service_Request then
                  "the answer is not from the KDC"
               else "wrong password, or the answer is not from the KDC");
         when SMB.Core_KDC.Malformed =>
            raise SMB.Protocol_Error with
              Peer & " sent a malformed Kerberos answer";
         when SMB.Core_KDC.Another_Round =>
            raise SMB.Authentication_Error with
              "the server asks for another round of SPNEGO";
         when SMB.Core_KDC.Too_Long =>
            raise SMB.Authentication_Error with
              "the Kerberos ticket is too large";
      end case;
   end Require_Progress;

   procedure Authenticate_Kerberos
     (Client : in out Connection;
      User, Password : String;
      Realm : String;
      KDC : String := "";
      KDC_Port : Positive := 88;
      Service_Host : String := "")
   is
      Server : constant String := Wanted_Server (Client, Service_Host);
      Exchange : Exchange_Owners.Owner;
      Refusal : SMB.DWord := 0;

      --  One SESSION_SETUP with the server's ticket
      procedure Log_On is
         Request : Erased_Bytes_Owners.Owner;
         Random : SMB.Core_Kerberos.Random_Bytes;
         Used : Natural;
         Preauth : SMB.Core_Preauth.Hash_Value;
         Nt_Status : SMB.DWord;
         Status : SMB.Core_Status;
      begin
         Request.Item := new SMB.Bytes'
           (SMB.Core_Logon.Request_Packet'Range => 0);
         Get_Entropy (Client, Random);
         SMB.Core_Logon.Put_Request
           (Exchange.Item.all, Client.Core.Item.all, Random,
            SMB.Clock.Current_Filetime, Request.Item.all, Used, Preauth,
            Status);
         Erase (Random);
         Require_Progress (Exchange.Item.all, "cifs/" & Server);
         Require_Authentication_Status
           (Status, "cannot prepare the Kerberos logon");
         Send_Request (Client, Request.Item (0 .. Used - 1));
         declare
            Response : constant SMB.Bytes := Receive_Response (Client);
         begin
            SMB.Core_Logon.Take_Response
              (Exchange.Item.all, Client.Core.Item.all, Response, Preauth,
               Nt_Status, Status);
         end;
         Require_Progress (Exchange.Item.all, "cifs/" & Server);
         if Status /= SMB.Ok then
            raise SMB.Authentication_Error with
              "server did not complete signed SMB authentication: "
              & SMB.Core_Status'Image (Status);
         elsif Nt_Status /= SMB.Success then
            Refusal := Nt_Status;
            raise SMB.Authentication_Error with
              "the server refused the logon: unverified peer NTSTATUS"
              & SMB.DWord'Image (Nt_Status);
         end if;
      end Log_On;
   begin
      if SMB.Engine.Current_Phase (Client.Core.Item.all) /=
        SMB.Engine.Negotiated
      then
         raise SMB.Invalid_State with "no connection waits for a logon";
      end if;
      Exchange.Item := new SMB.Core_KDC.Exchange;
      SMB.Core_KDC.Start (Exchange.Item.all, User, Password, Realm, Server);
      Require_Progress (Exchange.Item.all, "cifs/" & Server);
      begin
         while SMB.Core_KDC.Stage_Of (Exchange.Item.all) /= SMB.Core_KDC.Logon
         loop
            Ask_KDC
              (Client, Exchange.Item.all, (if KDC = "" then Realm else KDC),
               KDC_Port);
            Require_Progress (Exchange.Item.all, "cifs/" & Server);
         end loop;
         Log_On;
      exception
         when E : others =>
            Clear_State (Client);
            Client.Kerberos_Error :=
              SMB.Core_KDC.Error_Code (Exchange.Item.all);
            Client.Unverified_Authentication_Status :=
              (if Refusal /= 0 then Refusal
               else SMB.Core_KDC.Error_Status (Exchange.Item.all));
            if Ada.Exceptions.Exception_Identity (E) in
                 SMB.Authentication_Error'Identity
                 | SMB.Protocol_Error'Identity
                 | SMB.Transport_Error'Identity
                 | SMB.Invalid_State'Identity
            then
               raise;
            end if;
            raise SMB.Authentication_Error with
              Ada.Exceptions.Exception_Message (E);
      end;
   end Authenticate_Kerberos;

   --  The UNC path of a share
   function Share_Path (Client : Connection; Name : String) return SMB.Bytes is
   begin
      Require_Relative_Share (Name);
      return Encode_Name
        ("\\" & Ada.Strings.Unbounded.To_String (Client.Host) & "\" & Name);
   end Share_Path;

   --  Servers do not look at the case of letters. Here that is so for A to
   --  Z only. Two names that differ in another letter are two shares here,
   --  which the server connects one by one.
   function Same_Name (Left, Right : String) return Boolean is
      function Lower (C : Character) return Character is
        (if C in 'A' .. 'Z' then Character'Val (Character'Pos (C) + 32)
         else C);
   begin
      return Left'Length = Right'Length
        and then
          (for all Offset in 0 .. Left'Length - 1 =>
             Lower (Left (Left'First + Offset)) =
               Lower (Right (Right'First + Offset)));
   end Same_Name;

   --  Sends TREE_DISCONNECT for the current share. Client.Last_Status is the
   --  server's answer. Whatever it is, the engine has no such share then.
   procedure Disconnect_Current (Client : in out Connection) is
      Packet : SMB.Bytes (0 .. 67) := (others => 0);
      Used : Natural;
      Status : SMB.Core_Status;
      Operation : SMB.Core_Connection.Connection_Operation;
   begin
      SMB.Core_Connection.Prepare_Tree_Disconnect
        (Operation, Client.Core.Item.all, Packet, Used, Status);
      if Status /= SMB.Ok then
         raise SMB.Protocol_Error with
           "cannot prepare tree disconnect request";
      end if;
      Execute_Connection (Client, Operation, Packet, Used);
   end Disconnect_Current;

   --  Connects a share, which then is the current one.
   procedure Connect_New (Client : in out Connection; Path : SMB.Bytes) is
      Packet : SMB.Bytes
        (0 .. SMB.Core_Wire.Header_Size + 8 + Path'Length - 1) :=
          (others => 0);
      Used : Natural;
      Status : SMB.Core_Status;
      Operation : SMB.Core_Connection.Connection_Operation;
   begin
      SMB.Core_Connection.Prepare_Tree_Connect
        (Operation, Client.Core.Item.all, Path, Packet, Used, Status);
      if Status in SMB.Invalid_State_Status | SMB.Counter_Exhausted then
         raise SMB.Invalid_State with "session engine rejected tree connect";
      elsif Status /= SMB.Ok then
         raise SMB.Protocol_Error with "share name exceeds SMB limits";
      end if;
      Execute_Connection (Client, Operation, Packet, Used);
      Require_Status (Client, Client.Last_Status);
      if not SMB.Engine.Can_Open_Files (Client.Core.Item.all) then
         Disconnect_Current (Client);
         Client.Last_Status := SMB.Success;
         raise SMB.Protocol_Error with
           "SMB share has no files, or must be encrypted";
      end if;
   end Connect_New;

   --  Begins a use of the share Name. Path is its UNC path.
   function Begin_Use
     (Client : in out Connection; Name : String; Path : SMB.Bytes)
      return Share
   is
      --  The number goes up first. Should an abort take effect while the
      --  vector grows, no other use may get the same number.
      function New_Use (Item : in out Used_Share) return Share is
      begin
         Client.Last_Use := Client.Last_Use + 1;
         Item.Uses.Append (Client.Last_Use);
         return (Owner => Client.Number, Number => Client.Last_Use);
      end New_Use;

      Free_Place : Natural := 0;
      Status : SMB.Core_Status;
   begin
      for Place in reverse Client.Shares'Range loop
         if Client.Shares (Place).Uses.Is_Empty then
            --  The first one is taken: every call looks from the front.
            Free_Place := Place;
         elsif not Client.Shares (Place).Has_Ended
           and then SMB.Engine.Is_Connected
             (Client.Core.Item.all, Client.Shares (Place).Token)
           and then Same_Name
             (Ada.Strings.Unbounded.To_String (Client.Shares (Place).Name),
              Name)
         then
            --  MS-SMB2 3.2.4.2: it is not connected once more.
            Client.Last_Status := SMB.Success;
            return New_Use (Client.Shares (Place));
         end if;
      end loop;
      SMB.Engine.Leave_Share (Client.Core.Item.all, Status);
      if Status /= SMB.Ok then
         raise SMB.Invalid_State with "session engine rejected tree connect";
      elsif Free_Place = 0 then
         raise SMB.Invalid_State with "too many SMB shares are connected";
      end if;
      --  All the memory for it is there before the server connects it. The
      --  place is free until then.
      Client.Shares (Free_Place).Name :=
        Ada.Strings.Unbounded.To_Unbounded_String (Name);
      Client.Shares (Free_Place).Uses.Reserve_Capacity (1);
      Connect_New (Client, Path);
      --  Between the server's answer and the end no object is finalized, and
      --  the heap is not used. So no abort takes effect here.
      Client.Shares (Free_Place).Token :=
        SMB.Engine.Current_Share (Client.Core.Item.all);
      Client.Shares (Free_Place).Has_Ended := False;
      return New_Use (Client.Shares (Free_Place));
   end Begin_Use;

   function Connect_Share
     (Client : in out Connection; Name : String) return Share
   is
      Path : constant SMB.Bytes := Share_Path (Client, Name);
   begin
      return Begin_Use (Client, Name, Path);
   end Connect_Share;

   procedure Connect_Share (Client : in out Connection; Share : String) is
      Path : constant SMB.Bytes := Share_Path (Client, Share);
   begin
      if Client.Default_Share.Number /= 0 then
         raise SMB.Invalid_State with "there is a default SMB share already";
      end if;
      Client.Default_Share := Begin_Use (Client, Share, Path);
   end Connect_Share;

   --  What a clean-up raises when it is through. Status is for
   --  Last_NT_Status.
   type Kept_Error is limited record
      Is_Set : Boolean := False;
      Occurrence : Ada.Exceptions.Exception_Occurrence;
      Status : SMB.DWord := SMB.Success;
   end record;

   --  Keeps the first error, or the one that has ended the connection.
   procedure Keep
     (Client : Connection;
      Error : in out Kept_Error;
      Occurrence : Ada.Exceptions.Exception_Occurrence) is
   begin
      if not Error.Is_Set or else not Is_Connected (Client) then
         Error.Is_Set := True;
         Ada.Exceptions.Save_Occurrence (Error.Occurrence, Occurrence);
         Error.Status :=
           (if Ada.Exceptions.Exception_Identity (Occurrence) =
                 SMB.NT_Status_Error'Identity
            then Client.Last_Status else SMB.Success);
      end if;
   end Keep;

   procedure Raise_Kept (Client : in out Connection; Error : Kept_Error) is
   begin
      Client.Last_Status := Error.Status;
      if Error.Is_Set then
         Ada.Exceptions.Reraise_Occurrence (Error.Occurrence);
      end if;
   end Raise_Kept;

   --  Ends all uses of the share at this place of the table, closes the files
   --  that are still open on it, and disconnects it. The server may answer
   --  that there is nothing left to end. And once the session has expired, it
   --  takes only CLOSE and LOGOFF, which then ends the share.
   procedure End_Share
     (Client : in out Connection;
      Place : Positive;
      Error : in out Kept_Error)
   is
      Token : constant SMB.Engine.Share_Token := Client.Shares (Place).Token;

      procedure Close_File (Slot : SMB.Engine.Handle_Slot) is
         File : Handle;
      begin
         File.Engine_Token :=
           SMB.Engine.Open_File_At (Client.Core.Item.all, Slot);
         if File.Engine_Token.Ticket /= 0 then
            Close_Internal (Client, File);
         end if;
      exception
         when E : others =>
            if Ada.Exceptions.Exception_Identity (E) /=
                SMB.NT_Status_Error'Identity
              or else Client.Last_Status not in
                SMB.Status_Network_Name_Deleted
                | SMB.Status_File_Closed
                | SMB.Status_Network_Session_Expired
            then
               Keep (Client, Error, E);
            end if;
      end Close_File;

      Status : SMB.Core_Status;
   begin
      Client.Shares (Place).Uses.Clear;
      if not SMB.Engine.Is_Connected (Client.Core.Item.all, Token) then
         --  The place was free, or another share has got the TreeId.
         return;
      end if;
      SMB.Engine.Select_Share (Client.Core.Item.all, Token, Status);
      if Status = SMB.Ok then
         for Slot in SMB.Engine.Handle_Slot loop
            Close_File (Slot);
            if not Is_Connected (Client) then
               return;
            end if;
         end loop;
      end if;
      --  If the share could not become the current one, a request is still
      --  pending, and the engine refuses this one, too.
      Disconnect_Current (Client);
      if Client.Last_Status not in
        SMB.Status_Network_Name_Deleted | SMB.Status_Network_Session_Expired
      then
         Require_Status (Client, Client.Last_Status);
      end if;
   exception
      when E : others =>
         Keep (Client, Error, E);
   end End_Share;

   procedure Disconnect_Share (Client : in out Connection; Item : Share) is
      Place : Natural;
      Error : Kept_Error;
   begin
      if Item.Owner not in 0 | Client.Number then
         raise SMB.Invalid_State with "SMB share is of another connection";
      end if;
      Client.Last_Status := SMB.Success;
      Place := (if Has_Engine (Client) then Place_Of (Client, Item) else 0);
      if Place = 0 then
         return;
      end if;
      if Client.Shares (Place).Uses.Last_Index > 1 then
         Client.Shares (Place).Uses.Delete
           (Client.Shares (Place).Uses.Find_Index (Item.Number));
      else
         End_Share (Client, Place, Error);
         Raise_Kept (Client, Error);
      end if;
   end Disconnect_Share;

   procedure Disconnect_Share (Client : in out Connection) is
      Item : constant Share := Client.Default_Share;
   begin
      Client.Default_Share := (others => <>);
      Disconnect_Share (Client, Item);
   end Disconnect_Share;

   function Open_File
     (Client : in out Connection;
      On : Share;
      Path : String;
      Mode : Access_Mode := Read_Only;
      Disposition : Create_Disposition := Open_Existing) return Handle is
      Safe_Path : constant String := Validated_Path (Path);
      UTF16_Name : constant SMB.Bytes := Encode_Name (Safe_Path);
   begin
      Use_Share (Client, On);
      return Create_Internal
        (Client, UTF16_Name, Mode, Disposition, False);
   end Open_File;

   function Open_File
     (Client : in out Connection;
      Path : String;
      Mode : Access_Mode := Read_Only;
      Disposition : Create_Disposition := Open_Existing) return Handle
   is
      On : constant Share := Client.Default_Share;
   begin
      return Open_File (Client, On, Path, Mode, Disposition);
   end Open_File;

   --  Whatever ends a call of Read or Write early, also the abort of its
   --  task, must not leave a request behind: that ends the connection.
   type Transfer_Guard (Client : not null access Connection) is
     new Ada.Finalization.Limited_Controlled with null record;
   overriding procedure Finalize (Guard : in out Transfer_Guard);

   overriding procedure Finalize (Guard : in out Transfer_Guard) is
      Client : Connection renames Guard.Client.all;
   begin
      if Has_Engine (Client)
        and then
          (SMB.Engine.Has_Pending_Request (Client.Core.Item.all)
           or else SMB.Engine.Has_Requests_In_Flight (Client.Core.Item.all)
           or else
             SMB.Engine.Current_Phase (Client.Core.Item.all) = Disconnected)
      then
         Clear_State_Preserving_Status (Client);
      end if;
   end Finalize;

   procedure Start_Transfer
     (Client : Connection;
      Value : out SMB.Core_Transfer.Transfer;
      Kind : SMB.Core_Transfer.Transfer_Kind;
      File : Handle;
      Offset : SMB.QWord;
      Total : Natural;
      Go_On : Boolean)
   is
      Status : SMB.Core_Status;
   begin
      SMB.Core_Transfer.Start
        (Value, Client.Core.Item.all, Kind, File.Engine_Token, Offset, Total,
         Go_On, Status);
      Require_Transfer_Status
        (Status,
         (if Kind = SMB.Core_Transfer.Read_Transfer then "SMB READ start"
          else "SMB WRITE start"));
   end Start_Transfer;

   --  Sends the requests of a call that has been started and takes their
   --  answers, until the call is finished and nothing is in flight. Prepare
   --  begins the request for the next part and writes it to Packet, and Take
   --  takes a response. Command is for the messages of exceptions.
   generic
      Command : String;
      with procedure Prepare
        (Length : SMB.Core_Window.Part_Length;
         Packet : out SMB.Bytes;
         Status : out SMB.Core_Status);
      with procedure Take
        (Packet : SMB.Bytes;
         Is_Final : out Boolean;
         Status : out SMB.Core_Status);
   procedure Run_Transfer
     (Client : in out Connection;
      Value : in out SMB.Core_Transfer.Transfer);

   procedure Run_Transfer
     (Client : in out Connection;
      Value : in out SMB.Core_Transfer.Transfer)
   is
      function Request_Size
        (Length : SMB.Core_Window.Part_Length) return Positive
      is (if SMB.Core_Transfer.Kind_Of (Value) =
            SMB.Core_Transfer.Read_Transfer
          then SMB.Core_Transfer.Read_Size
          else SMB.Core_Transfer.Write_Size (Length));
      function Parts return SMB.Core_Window.Window is
        (SMB.Core_Transfer.Window_Of (Value));
      Packet : Bytes_Owners.Owner;
      Next : SMB.Core_Window.Step;
      Length : Natural;
      Status : SMB.Core_Status;
   begin
      loop
         SMB.Core_Transfer.Decide (Value, Client.Core.Item.all, Next, Length);
         case Next is
            when SMB.Core_Window.Send =>
               if Packet.Item = null then
                  --  Room for the largest part of the call
                  Packet.Item := new SMB.Bytes
                    (0 .. Request_Size
                            (Natural'Min
                               (SMB.Core_Window.Largest_Of (Parts),
                                SMB.Core_Window.Total_Of (Parts))) - 1);
               end if;
               declare
                  Request : SMB.Bytes renames
                    Packet.Item (0 .. Request_Size (Length) - 1);
               begin
                  Prepare (Length, Request, Status);
                  Require_Transfer_Status (Status, Command & " preparation");
                  Send_Request (Client, Request);
               end;
               SMB.Engine.Park_Request (Client.Core.Item.all, Status);
               Require_Transfer_Status
                 (Status, Command & " send acknowledgement");
            when SMB.Core_Window.Wait =>
               --  An interim response does not extend the time limit.
               declare
                  Deadline : constant Ada.Real_Time.Time :=
                    SMB.Transport.Receive_Deadline (Client.Channel);
                  Is_Final : Boolean;
               begin
                  loop
                     declare
                        Response : SMB.Bytes :=
                          SMB.Transport.Receive_Frame
                            (Client.Channel, Deadline);
                        First : Natural;
                     begin
                        Open_Frame (Client, Response, First);
                        Take (Response (First .. Response'Last), Is_Final,
                              Status);
                     end;
                     Require_Transfer_Status (Status, Command & " response");
                     exit when Is_Final;
                  end loop;
               end;
               Client.Last_Status := SMB.Core_Window.Status_Of (Parts);
            when SMB.Core_Window.Finish =>
               exit;
         end case;
      end loop;
      if SMB.Core_Window.Reason_Of (Parts) = SMB.Core_Window.Refused then
         Require_Status (Client, SMB.Core_Window.Status_Of (Parts));
      end if;
   end Run_Transfer;

   --  Reads into Data, which has no more than Natural'Last bytes. If Go_On
   --  is False, it ends at the first short answer.
   procedure Read_Data
     (Client : in out Connection;
      File : Handle;
      Offset : SMB.QWord;
      Data : in out SMB.Bytes;
      Count : out Natural;
      Go_On : Boolean)
   is
      Value : SMB.Core_Transfer.Transfer;
      Guard : Transfer_Guard (Client'Access);
      pragma Unreferenced (Guard);

      procedure Prepare
        (Length : SMB.Core_Window.Part_Length;
         Packet : out SMB.Bytes;
         Status : out SMB.Core_Status) is
      begin
         SMB.Core_Transfer.Prepare_Read
           (Value, Client.Core.Item.all, Length, Packet, Status);
      end Prepare;

      procedure Take
        (Packet : SMB.Bytes;
         Is_Final : out Boolean;
         Status : out SMB.Core_Status) is
      begin
         SMB.Core_Transfer.Take_Read_Answer
           (Value, Client.Core.Item.all, Packet, Data, Is_Final, Status);
      end Take;

      procedure Run is new Run_Transfer ("SMB READ", Prepare, Take);
   begin
      Use_Share_Of (Client, File);
      Start_Transfer
        (Client, Value, SMB.Core_Transfer.Read_Transfer, File, Offset,
         Data'Length, Go_On);
      Run (Client, Value);
      Count := SMB.Core_Window.End_Of (SMB.Core_Transfer.Window_Of (Value));
   end Read_Data;

   procedure Read
     (Client : in out Connection;
      File : Handle;
      Offset : SMB.QWord;
      Data : out SMB.Bytes;
      Count : out Natural) is
   begin
      if Data'Length > SMB.Core_Transfer.Maximum_Total then
         raise SMB.Protocol_Error with "invalid SMB read request";
      end if;
      Read_Data (Client, File, Offset, Data, Count, Go_On => True);
   end Read;

   function Read
     (Client : in out Connection;
      File : Handle;
      Offset : SMB.QWord;
      Length : Positive) return SMB.Bytes
   is
      Output : Bytes_Owners.Owner;
      Count : Natural;
   begin
      if Length > SMB.Maximum_Frame_Size then
         raise SMB.Protocol_Error with "invalid SMB read request";
      end if;
      Output.Item := new SMB.Bytes (0 .. Length - 1);
      Read_Data
        (Client, File, Offset, Output.Item.all, Count, Go_On => False);
      return
        (if Count = 0 then SMB.Bytes'(1 .. 0 => 0)
         else Output.Item (0 .. Count - 1));
   end Read;

   function Query_Information
     (Client : in out Connection; File : Handle) return File_Information is
      Packet : SMB.Bytes (0 .. SMB.Core_Query.Request_Size - 1) :=
        (others => 0);
      Used : Natural;
      Core_Status : SMB.Core_Status;
      Operation : SMB.Core_Query.Query_Operation;
   begin
      Use_Share_Of (Client, File);
      SMB.Core_Query.Prepare
        (Operation, Client.Core.Item.all, File.Engine_Token, Packet, Used,
         Core_Status);
      Require_Transfer_Status (Core_Status, "SMB QUERY_INFO preparation");
      Send_Request (Client, Packet (0 .. Used - 1));
      SMB.Core_Query.Send_Succeeded
        (Operation, Client.Core.Item.all, Core_Status);
      Require_Transfer_Status (Core_Status, "SMB QUERY_INFO send acknowledgement");
      declare
         Response : constant SMB.Bytes := Receive_Response (Client);
      begin
         SMB.Core_Query.Complete
           (Operation, Client.Core.Item.all, Response, Client.Last_Status,
            Core_Status);
      end;
      Require_Transfer_Status (Core_Status, "SMB QUERY_INFO response");
      Require_Status (Client, Client.Last_Status);
      declare
         Info : constant SMB.Core_Protocol.File_Information :=
           SMB.Core_Query.Result_Of (Operation);
      begin
         return
           (Size => Info.End_Of_File,
            Allocation_Size => Info.Allocation_Size,
            Attributes => Info.Attributes,
            Creation_Time => Info.Creation_Time,
            Last_Access_Time => Info.Last_Access_Time,
            Last_Write_Time => Info.Last_Write_Time,
            Change_Time => Info.Change_Time);
      end;
   exception
      when others =>
         if SMB.Core_Query.Stage_Of (Operation) in
              SMB.Core_Query.Query_Prepared | SMB.Core_Query.Query_Sent
         then
            SMB.Core_Query.Abort_Query
              (Operation, Client.Core.Item.all, Core_Status);
         end if;
         if SMB.Engine.Current_Phase (Client.Core.Item.all) = Disconnected then
            Clear_State_Preserving_Status (Client);
         end if;
         raise;
   end Query_Information;

   procedure Set_Size
     (Client : in out Connection; File : Handle; Size : SMB.QWord) is
      Packet : SMB.Bytes (0 .. SMB.Core_Resize.Request_Size - 1) :=
        (others => 0);
      Used : Natural;
      Core_Status : SMB.Core_Status;
      Operation : SMB.Core_Resize.Resize_Operation;
   begin
      Use_Share_Of (Client, File);
      SMB.Core_Resize.Prepare
        (Operation, Client.Core.Item.all, File.Engine_Token, Size, Packet,
         Used, Core_Status);
      Require_Transfer_Status (Core_Status, "SMB SET_INFO preparation");
      Send_Request (Client, Packet (0 .. Used - 1));
      SMB.Core_Resize.Send_Succeeded
        (Operation, Client.Core.Item.all, Core_Status);
      Require_Transfer_Status (Core_Status, "SMB SET_INFO send acknowledgement");
      declare
         Response : constant SMB.Bytes := Receive_Response (Client);
      begin
         SMB.Core_Resize.Complete
           (Operation, Client.Core.Item.all, Response, Client.Last_Status,
            Core_Status);
      end;
      Require_Transfer_Status (Core_Status, "SMB SET_INFO response");
      Require_Status (Client, Client.Last_Status);
   exception
      when others =>
         if SMB.Core_Resize.Stage_Of (Operation) in
              SMB.Core_Resize.Resize_Prepared | SMB.Core_Resize.Resize_Sent
         then
            SMB.Core_Resize.Abort_Resize
              (Operation, Client.Core.Item.all, Core_Status);
         end if;
         if SMB.Engine.Current_Phase (Client.Core.Item.all) = Disconnected then
            Clear_State_Preserving_Status (Client);
         end if;
         raise;
   end Set_Size;

   --  1601-01-01, FILETIME's epoch, starts a 400-year Gregorian cycle, and
   --  Ada.Calendar's range, 1901 to 2399, starts 109,572 days after it and
   --  ends 291,828 days after it.
   Ticks_Per_Second : constant SMB.QWord := 10_000_000;
   Seconds_Per_Day : constant SMB.QWord := 86_400;
   First_Calendar_Day : constant SMB.QWord := 109_572;
   Past_Calendar_Day : constant SMB.QWord := 291_828;

   --  The date of the day Days after 1601-01-01: H. Hinnant's
   --  civil_from_days, counted from 1600-03-01 so that a leap day ends its
   --  year. 1601-01-01 is 306 days after 1600-03-01.
   procedure Split_Days
     (Days : SMB.QWord;
      Year : out Ada.Calendar.Year_Number;
      Month : out Ada.Calendar.Month_Number;
      Day : out Ada.Calendar.Day_Number)
   is
      Shifted : constant SMB.QWord := Days + 306;
      Cycle : constant SMB.QWord := Shifted / 146_097;
      Day_Of_Cycle : constant SMB.QWord := Shifted mod 146_097;
      Year_Of_Cycle : constant SMB.QWord :=
        (Day_Of_Cycle - Day_Of_Cycle / 1_460 + Day_Of_Cycle / 36_524
         - Day_Of_Cycle / 146_096) / 365;
      Day_Of_Year : constant SMB.QWord :=
        Day_Of_Cycle
        - (365 * Year_Of_Cycle + Year_Of_Cycle / 4 - Year_Of_Cycle / 100);
      Month_From_March : constant SMB.QWord := (5 * Day_Of_Year + 2) / 153;
   begin
      Day := Ada.Calendar.Day_Number
        (Day_Of_Year - (153 * Month_From_March + 2) / 5 + 1);
      Month := Ada.Calendar.Month_Number
        (if Month_From_March < 10 then Month_From_March + 3
         else Month_From_March - 9);
      Year := Ada.Calendar.Year_Number
        (1600 + 400 * Cycle + Year_Of_Cycle + (if Month <= 2 then 1 else 0));
   end Split_Days;

   function To_Time (Value : SMB.QWord) return Ada.Calendar.Time is
      Seconds : constant SMB.QWord := Value / Ticks_Per_Second;
      Days : constant SMB.QWord := Seconds / Seconds_Per_Day;
      Year : Ada.Calendar.Year_Number;
      Month : Ada.Calendar.Month_Number;
      Day : Ada.Calendar.Day_Number;
   begin
      if Days < First_Calendar_Day or else Days >= Past_Calendar_Day then
         raise Ada.Calendar.Time_Error with
           "FILETIME outside the years 1901 to 2399";
      end if;
      Split_Days (Days, Year, Month, Day);
      --  A FILETIME counts no leap seconds, so the time of day goes in as
      --  a civil time, whatever the runtime does with leap seconds.
      return Ada.Calendar.Formatting.Time_Of
        (Year, Month, Day,
         Seconds => Duration (Seconds mod Seconds_Per_Day)
           + Duration (Value mod Ticks_Per_Second) / 10_000_000,
         Time_Zone => 0);
   end To_Time;

   procedure Write
     (Client : in out Connection;
      File : Handle;
      Offset : SMB.QWord;
      Data : SMB.Bytes)
   is
      Value : SMB.Core_Transfer.Transfer;
      Guard : Transfer_Guard (Client'Access);
      pragma Unreferenced (Guard);

      procedure Prepare
        (Length : SMB.Core_Window.Part_Length;
         Packet : out SMB.Bytes;
         Status : out SMB.Core_Status) is
      begin
         SMB.Core_Transfer.Prepare_Write
           (Value, Client.Core.Item.all, Data, Length, Packet, Status);
      end Prepare;

      procedure Take
        (Packet : SMB.Bytes;
         Is_Final : out Boolean;
         Status : out SMB.Core_Status) is
      begin
         SMB.Core_Transfer.Take_Write_Answer
           (Value, Client.Core.Item.all, Packet, Is_Final, Status);
      end Take;

      procedure Run is new Run_Transfer ("SMB WRITE", Prepare, Take);
   begin
      if Data'Length > SMB.Core_Transfer.Maximum_Total then
         raise SMB.Protocol_Error with "invalid SMB write request";
      end if;
      Use_Share_Of (Client, File);
      Start_Transfer
        (Client, Value, SMB.Core_Transfer.Write_Transfer, File, Offset,
         Data'Length, Go_On => True);
      Run (Client, Value);
   end Write;

   procedure Close (Client : in out Connection; File : in out Handle) is
      File_Id : SMB.Bytes (0 .. 15);
      Directory : Boolean;
   begin
      if Is_Replaced (Client, File.Share_Token) then
         --  As the server would answer, and then the file is closed.
         Forget (File);
         Raise_Status (Client, SMB.Status_Network_Name_Deleted);
      end if;
      Use_Share_Of (Client, File);
      Check_Handle (Client, File, False, False, File_Id, Directory);
      Close_Internal (Client, File);
   end Close;

   function List_Directory
     (Client : in out Connection;
      On : Share;
      Path : String := "") return Directory_Entry_Array is
      Safe_Path : constant String := Validated_Path (Path, Allow_Empty => True);
      UTF16_Name : constant SMB.Bytes := Encode_Name (Safe_Path);
      Entries : Entry_Vectors.Vector;
      Core_Status : SMB.Core_Status;
      Enumeration_Buffer : Enumeration_Owners.Owner;
      Name_Storage : Bytes_Owners.Owner;
   begin
      Use_Share (Client, On);
      Enumeration_Buffer.Item := new SMB.Core_Client.Directory_Enumeration;
      Name_Storage.Item := new SMB.Bytes'
        (0 .. SMB.Core_Protocol.Maximum_Name_Bytes - 1 => 0);
      declare
         Enumeration : SMB.Core_Client.Directory_Enumeration renames
           Enumeration_Buffer.Item.all;
         Request : SMB.Bytes
           (0 .. SMB.Core_Client.Directory_Request_Size - 1) :=
             (others => 0);
         Name_Buffer : SMB.Bytes renames Name_Storage.Item.all;
         Used : Natural := 0;
         Nt_Status : SMB.DWord := 0;
         Started : Boolean := False;
         Folder : Handle := Create_Internal
           (Client, UTF16_Name, Read_Only, Open_Existing, True);
      begin
         SMB.Core_Client.Start_Directory
           (Enumeration, Client.Core.Item.all, Folder.Engine_Token,
            Core_Status);
         Require_Transfer_Status
           (Core_Status, "cannot start SMB directory enumeration");
         Started := True;
         loop
            case SMB.Core_Client.Directory_Stage_Of (Enumeration) is
               when SMB.Core_Client.Query_Ready =>
                  SMB.Core_Client.Prepare_Directory_Query
                    (Enumeration, Client.Core.Item.all, Request, Used,
                     Core_Status);
                  Require_Transfer_Status
                    (Core_Status, "cannot prepare SMB directory query");
                  Send_Request
                    (Client,
                     Request (Request'First .. Request'First + Used - 1));
                  SMB.Core_Client.Directory_Send_Succeeded
                    (Enumeration, Client.Core.Item.all, Core_Status);
                  Require_Transfer_Status
                    (Core_Status, "directory query send was not acknowledged");
                  declare
                     Response : constant SMB.Bytes :=
                       Receive_Response (Client);
                  begin
                     SMB.Core_Client.Complete_Directory_Page
                       (Enumeration, Client.Core.Item.all, Response,
                        Nt_Status, Core_Status);
                     Client.Last_Status := Nt_Status;
                  end;
                  Require_Transfer_Status
                    (Core_Status, "server returned an invalid directory page");
                  if Client.Last_Status /= SMB.Status_No_More_Files then
                     Require_Status (Client, Client.Last_Status);
                  end if;
                  if SMB.Core_Client.Directory_Stage_Of (Enumeration) =
                    SMB.Core_Client.Directory_Finished
                  then
                     exit;
                  end if;
               when SMB.Core_Client.Page_Ready =>
                  declare
                     Entry_Info : SMB.Core_Protocol.Directory_Info;
                     Item : Directory_Entry;
                     Name_Bytes_Used : Natural;
                  begin
                     SMB.Core_Client.Next_Directory_Entry
                       (Enumeration, Client.Core.Item.all, Name_Buffer,
                        Name_Bytes_Used, Entry_Info, Core_Status);
                     Require_Transfer_Status
                       (Core_Status, "cannot extract SMB directory entry");
                     declare
                        Name : constant String := Decode_Name
                          (Slice (Name_Buffer, 0, Name_Bytes_Used));
                     begin
                        if Name /= "." and then Name /= ".." then
                           --  Programs make paths from these names. With
                           --  such a one they would get somewhere else.
                           if (for some C of Name => C in '/' | '\') then
                              raise SMB.Protocol_Error with
                                "a name in the SMB directory is a path";
                           end if;
                           Item.Name :=
                             Ada.Strings.Unbounded.To_Unbounded_String (Name);
                           Item.Size := Entry_Info.Size;
                           Item.Attributes := Entry_Info.Attributes;
                           Item.Creation_Time := Entry_Info.Creation_Time;
                           Item.Last_Access_Time :=
                             Entry_Info.Last_Access_Time;
                           Item.Last_Write_Time := Entry_Info.Last_Write_Time;
                           Item.Change_Time := Entry_Info.Change_Time;
                           Item.Is_Link := Entry_Info.Is_Link;
                           Entries.Append (Item);
                        end if;
                     end;
                  end;
               when SMB.Core_Client.Directory_Finished =>
                  exit;
               when others =>
                  raise SMB.Invalid_State with
                    "SMB directory enumeration entered an invalid stage";
         end case;
         end loop;
         Close_Internal (Client, Folder);
      exception
         when others =>
            declare
               Original_Status : constant SMB.DWord := Client.Last_Status;
               File_Id : SMB.Bytes (0 .. 15);
               Access_Mode : SMB.Engine.Access_Kind;
               Is_Directory : Boolean;
               Handle_Status : SMB.Core_Status;
            begin
               if Started
                 and then SMB.Core_Client.Directory_Stage_Of (Enumeration) in
                   SMB.Core_Client.Query_Prepared |
                   SMB.Core_Client.Query_Sent |
                   SMB.Core_Client.Query_Ready |
                   SMB.Core_Client.Page_Ready
               then
                  SMB.Core_Client.Abort_Directory
                    (Enumeration, Client.Core.Item.all, Core_Status);
               end if;
               if Folder.Engine_Token.Ticket /= 0
                 and then SMB.Engine.Current_Phase (Client.Core.Item.all) =
                   Share_Connected
               then
                  SMB.Engine.Validate_Handle
                    (Client.Core.Item.all, Folder.Engine_Token, False, False,
                     File_Id, Access_Mode, Is_Directory, Handle_Status);
                  if Handle_Status = SMB.Ok then
                     Cleanup_Close (Client, Folder, Original_Status);
                  end if;
               end if;
            end;
            raise;
      end;
      Enumeration_Owners.Release (Enumeration_Buffer);
      Bytes_Owners.Release (Name_Storage);
      return Result : Directory_Entry_Array (1 .. Natural (Entries.Length)) do
         for I in Result'Range loop
            Result (I) := Entries.Element (I - 1);
         end loop;
      end return;
   exception
      when E : others =>
         --  A Protocol_Error alone does not end the connection: a name that
         --  is not UTF-16, or too many entries.
         if SMB.Engine.Current_Phase (Client.Core.Item.all) = Disconnected
           or else Ada.Exceptions.Exception_Identity (E) = SMB.Transport_Error'Identity
           or else Ada.Exceptions.Exception_Identity (E) = SMB.Authentication_Error'Identity
        then
            if Ada.Exceptions.Exception_Identity (E) = SMB.NT_Status_Error'Identity
            then
               Clear_State_Preserving_Status (Client);
            else
               Clear_State (Client);
            end if;
         end if;
         raise;
   end List_Directory;

   function List_Directory
     (Client : in out Connection;
      Path : String := "") return Directory_Entry_Array
   is
      On : constant Share := Client.Default_Share;
   begin
      return List_Directory (Client, On, Path);
   end List_Directory;

   procedure Make_Directory
     (Client : in out Connection; On : Share; Path : String) is
      Safe_Path : constant String := Validated_Path (Path);
      UTF16_Name : constant SMB.Bytes := Encode_Name (Safe_Path);
   begin
      Use_Share (Client, On);
      declare
         Folder : Handle :=
           Create_Internal (Client, UTF16_Name, Read_Write, Create_New, True);
      begin
         Close_Internal (Client, Folder);
         exception
         when others =>
            if Folder.Engine_Token.Ticket /= 0
              and then SMB.Engine.Current_Phase (Client.Core.Item.all) =
                Share_Connected
            then
               declare
                  Original_Status : constant SMB.DWord := Client.Last_Status;
               begin
                  Cleanup_Close (Client, Folder, Original_Status);
               end;
            end if;
            raise;
      end;
   end Make_Directory;

   procedure Make_Directory (Client : in out Connection; Path : String) is
      On : constant Share := Client.Default_Share;
   begin
      Make_Directory (Client, On, Path);
   end Make_Directory;

   procedure Remove_File
     (Client : in out Connection; On : Share; Path : String) is
      Safe_Path : constant String := Validated_Path (Path);
      UTF16_Name : constant SMB.Bytes := Encode_Name (Safe_Path);
   begin
      Use_Share (Client, On);
      declare
         File : Handle := Create_Internal
           (Client, UTF16_Name, Read_Only, Open_Existing, False, File_Delete);
      begin
         Set_Disposition (Client, File, True);
         Close_Internal (Client, File);
         exception
         when others =>
            if File.Engine_Token.Ticket /= 0
              and then SMB.Engine.Current_Phase (Client.Core.Item.all) =
                Share_Connected
            then
               declare
                  Original_Status : constant SMB.DWord := Client.Last_Status;
               begin
                  Cleanup_Close (Client, File, Original_Status);
               end;
            end if;
            raise;
      end;
   end Remove_File;

   procedure Remove_File (Client : in out Connection; Path : String) is
      On : constant Share := Client.Default_Share;
   begin
      Remove_File (Client, On, Path);
   end Remove_File;

   procedure Remove_Directory
     (Client : in out Connection; On : Share; Path : String) is
      Safe_Path : constant String := Validated_Path (Path);
      UTF16_Name : constant SMB.Bytes := Encode_Name (Safe_Path);
   begin
      Use_Share (Client, On);
      declare
         Folder : Handle := Create_Internal
           (Client, UTF16_Name, Read_Only, Open_Existing, True, File_Delete);
      begin
         Set_Disposition (Client, Folder, True);
         Close_Internal (Client, Folder);
         exception
         when others =>
            if Folder.Engine_Token.Ticket /= 0
              and then SMB.Engine.Current_Phase (Client.Core.Item.all) =
                Share_Connected
            then
               declare
                  Original_Status : constant SMB.DWord := Client.Last_Status;
               begin
                  Cleanup_Close (Client, Folder, Original_Status);
               end;
            end if;
            raise;
      end;
   end Remove_Directory;

   procedure Remove_Directory (Client : in out Connection; Path : String) is
      On : constant Share := Client.Default_Share;
   begin
      Remove_Directory (Client, On, Path);
   end Remove_Directory;

   procedure Rename
     (Client : in out Connection; On : Share; Old_Path, New_Path : String) is
      Old_Name : constant String := Validated_Path (Old_Path);
      New_Name : constant String := Validated_Path (New_Path);
      New_UTF16 : constant SMB.Bytes := Encode_Name (New_Name);
      Old_UTF16 : constant SMB.Bytes := Encode_Name (Old_Name);
   begin
      Use_Share (Client, On);
      declare
         Payload : SMB.Bytes
           (0 .. 63 + SMB.Core_Protocol.Rename_Request_Length
                        (New_UTF16'Length)) :=
           (others => 0);
         Used : Natural;
         Core_Status : SMB.Core_Status;
         Operation : SMB.Core_Client.Metadata_Operation;
         File : Handle := Create_Internal
           (Client, Old_UTF16, Read_Only, Open_Existing, False, File_Delete);
      begin
         SMB.Core_Client.Prepare_Rename
           (Operation, Client.Core.Item.all, File.Engine_Token, New_UTF16,
            Payload, Used, Core_Status);
         if Core_Status /= SMB.Ok then
            raise SMB.Protocol_Error with "cannot build SMB rename request";
         end if;
         Execute_Metadata (Client, Operation, Payload, Used);
         Require_Status (Client, Client.Last_Status);
         Close_Internal (Client, File);
      exception
         when others =>
            if SMB.Core_Client.Metadata_Stage_Of (Operation) in
                 SMB.Core_Client.Metadata_Prepared |
                 SMB.Core_Client.Metadata_Sent
            then
               SMB.Core_Client.Abort_Metadata
                 (Operation, Client.Core.Item.all, Core_Status);
            end if;
            if File.Engine_Token.Ticket /= 0
              and then SMB.Engine.Current_Phase (Client.Core.Item.all) =
                Share_Connected
            then
               declare
                  Original_Status : constant SMB.DWord := Client.Last_Status;
               begin
                  Cleanup_Close (Client, File, Original_Status);
               end;
            end if;
            raise;
      end;
   exception
      when E : others =>
         if SMB.Engine.Current_Phase (Client.Core.Item.all) =
              SMB.Engine.Disconnected
           or else Ada.Exceptions.Exception_Identity (E) = SMB.Protocol_Error'Identity
           or else Ada.Exceptions.Exception_Identity (E) = SMB.Transport_Error'Identity
           or else Ada.Exceptions.Exception_Identity (E) = SMB.Authentication_Error'Identity
         then
            Clear_State_Preserving_Status (Client);
         end if;
         raise;
   end Rename;

   procedure Rename
     (Client : in out Connection; Old_Path, New_Path : String) is
      On : constant Share := Client.Default_Share;
   begin
      Rename (Client, On, Old_Path, New_Path);
   end Rename;

   procedure Log_Off (Client : in out Connection) is
      Packet : SMB.Bytes (0 .. 67) := (others => 0);
      Used : Natural;
      Status : SMB.Core_Status;
      Operation : SMB.Core_Connection.Connection_Operation;
   begin
      SMB.Core_Connection.Prepare_Logoff
        (Operation, Client.Core.Item.all, Packet, Used, Status);
      if Status /= SMB.Ok then
         raise SMB.Protocol_Error with "cannot prepare logoff request";
      end if;
      Execute_Connection (Client, Operation, Packet, Used);
      --  A session that has expired is over already.
      if Client.Last_Status /= SMB.Status_Network_Session_Expired then
         Require_Status (Client, Client.Last_Status);
      end if;
   end Log_Off;

   procedure Disconnect (Client : in out Connection) is
      Error : Kept_Error;
   begin
      if not Has_Engine (Client) then
         return;
      end if;
      for Place in Client.Shares'Range loop
         End_Share (Client, Place, Error);
      end loop;
      if SMB.Engine.Current_Phase (Client.Core.Item.all) in
        Authenticated | Share_Connected
      then
         begin
            Log_Off (Client);
         exception
            when E : others =>
               if not Error.Is_Set then
                  Keep (Client, Error, E);
               end if;
         end;
      end if;
      Clear_State (Client);
      Clear_Logon_Errors (Client);
      Raise_Kept (Client, Error);
   end Disconnect;

   function Last_Unverified_Authentication_Status
     (Client : Connection) return SMB.DWord is
     (Client.Unverified_Authentication_Status);

   function Last_Kerberos_Error (Client : Connection) return Natural is
     (Client.Kerberos_Error);

   function Last_NT_Status (Client : Connection) return SMB.DWord is
     (Client.Last_Status);

   function Is_Connected (Client : Connection) return Boolean is
     (Has_Engine (Client)
      and then
        SMB.Engine.Current_Phase (Client.Core.Item.all) /= Disconnected);

   function Is_Encrypted (Client : Connection) return Boolean is
     (Has_Engine (Client)
      and then SMB.Engine.Is_Encrypting (Client.Core.Item.all));

   function Negotiated_Dialect (Client : Connection) return SMB.Word is
     (if Has_Engine (Client)
      then SMB.Engine.Current_Dialect (Client.Core.Item.all) else 0);

   function Negotiated_Cipher
     (Client : Connection) return SMB.Core_Negotiate.Cipher_Id is
     (if Has_Engine (Client)
      then SMB.Engine.Current_Cipher (Client.Core.Item.all)
      else SMB.Core_Negotiate.No_Cipher);

   function Negotiated_Signing
     (Client : Connection) return SMB.Core_Negotiate.Signing_Id is
     (if Has_Engine (Client)
      then SMB.Engine.Current_Signing (Client.Core.Item.all)
      else SMB.Core_Negotiate.HMAC_SHA256);

   overriding procedure Finalize (Client : in out Connection) is
   begin
      Disconnect (Client);
   exception
      when others => null;
   end Finalize;
end SMB.Client;
