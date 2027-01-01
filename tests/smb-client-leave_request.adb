with SMB.Core_Connection;

--  Begins a request and leaves it, as a call that is aborted can do
procedure SMB.Client.Leave_Request (Client : in out Connection) is
   Packet : SMB.Bytes (0 .. 67);
   Used : Natural;
   Status : SMB.Core_Status;
   Operation : SMB.Core_Connection.Connection_Operation;
begin
   SMB.Core_Connection.Prepare_Logoff
     (Operation, Client.Core.Item.all, Packet, Used, Status);
   if Status /= SMB.Ok then
      raise Program_Error with "cannot prepare a LOGOFF";
   end if;
end SMB.Client.Leave_Request;
