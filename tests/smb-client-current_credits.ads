--  How many credits Client has on hand, which programs cannot ask for. The
--  tests look whether a server keeps to its limit.
function SMB.Client.Current_Credits (Client : Connection) return Natural;
