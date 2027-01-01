with SMB.Engine;

function SMB.Client.Current_Credits (Client : Connection) return Natural is
begin
   return SMB.Engine.Current_Credits (Client.Core.Item.all);
end SMB.Client.Current_Credits;
