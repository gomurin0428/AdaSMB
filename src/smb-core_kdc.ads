with SMB.Core_Clock;
with SMB.Core_DER;
with SMB.Core_Kerberos;
with SMB.Kerberos_Crypto;

--  A Kerberos logon with a user name and a password (RFC 4120): which message
--  is next, and whether an answer will do. There is no input or output here.
--  The caller sends what Put_Request writes and gives the answer to
--  Take_Answer: with the KDC, one connection for each request, and at the
--  stage Logon with the SMB server, as the tokens of a SESSION_SETUP.
--
--  Both check what the other side cannot know without the key: the KDC's
--  answers must be encrypted under the password's key or the one that came
--  with the last ticket, and the server's under the one that came with its
--  ticket. An error has no such protection. Whoever can write to the network
--  can send one, and the first one also says how to make a key from the
--  password; the limits for the iterations are all that stands against that.
package SMB.Core_KDC is
   pragma SPARK_Mode (On);
   use type SMB.Byte;
   use type SMB.QWord;
   pragma Unevaluated_Use_Of_Old (Allow);

   package DER renames SMB.Core_DER;
   package Crypto renames SMB.Kerberos_Crypto;

   type Stage is
     (Not_Started,
      First_Request,     --  AS-REQ. The answer says how to make the key.
      Timed_Request,     --  AS-REQ with the time under that key
      Service_Request,   --  TGS-REQ for the server's ticket
      Logon,             --  that ticket for the server
      Finished);

   type Failure is
     (None,
      Unusable_Name,     --  empty, too long or not UTF-8
      Refused,           --  by an error, Error_Code
      Other_Realm,       --  the server belongs to Named_Realm
      No_AES_Key,        --  the KDC describes no key for AES
      Iterations,        --  too few or too many for the password's key
      Not_Decrypted,     --  not encrypted under the right key
      Mismatched,        --  not the answer to this request
      Malformed,         --  no answer at all, or one that lacks something
      Another_Round,     --  the server wants to go on negotiating
      Too_Long);         --  the request does not fit in the buffer

   Maximum_Password : constant := 4_096;
   Minimum_Iterations : constant := 4_096;
   Maximum_Iterations : constant := 100_000;

   type Exchange is limited private;

   function Stage_Of (Item : Exchange) return Stage;
   function Failure_Of (Item : Exchange) return Failure;

   --  Whether the last request waits for its answer.
   function Is_Waiting (Item : Exchange) return Boolean;

   --  The number of the KRB-ERROR that refused the last request (RFC 4120
   --  7.5.9), otherwise 0.
   function Error_Code (Item : Exchange) return Natural;

   --  The realm to which the KDC refers the client, if it is visible ASCII,
   --  otherwise empty: the user's with Refused and error 68, the server's
   --  with Other_Realm.
   function Named_Realm (Item : Exchange) return String
   with Pre => Is_Sound (Item),
     Post => Named_Realm'Result'Length <= SMB.Core_Kerberos.Maximum_Realm;

   --  What holds after every call.
   function Is_Sound (Item : Exchange) return Boolean;

   --  Host is the server's name in cifs/Host. The names are in UTF-8.
   procedure Start
     (Item : out Exchange; User, Password, Realm, Host : String)
   with Post => Is_Sound (Item)
     and then not Is_Waiting (Item)
     and then Stage_Of (Item) = First_Request
     and then Failure_Of (Item) in None | Unusable_Name;

   --  Writes the request into Buffer (First .. Buffer'Last). Random must be
   --  new each time. Clock is the client's time, which may be wrong.
   procedure Put_Request
     (Item : in out Exchange;
      Random : SMB.Core_Kerberos.Random_Bytes;
      Clock : SMB.QWord;
      Buffer : in out SMB.Bytes;
      First : out Natural)
   with Pre => Is_Sound (Item)
       and then Stage_Of (Item) in First_Request .. Logon
       and then Failure_Of (Item) = None
       and then not Is_Waiting (Item)
       and then Clock < SMB.Core_Clock.Filetime_Limit
       and then DER.Is_Message (Buffer),
     Post => Is_Sound (Item)
       and then Stage_Of (Item) = Stage_Of (Item)'Old
       and then First <= Buffer'Length
       and then Failure_Of (Item) in None | Too_Long
       and then Is_Waiting (Item) = (Failure_Of (Item) = None)
       and then
         (if Failure_Of (Item) /= None then (for all B of Buffer => B = 0));

   --  An answer that will do leads to a later stage. Clock is the client's
   --  time when it arrived.
   procedure Take_Answer
     (Item : in out Exchange; Answer : SMB.Bytes; Clock : SMB.QWord)
   with Pre => Is_Sound (Item)
       and then Is_Waiting (Item)
       and then Answer'Length <= SMB.Maximum_Frame_Size
       and then Clock < SMB.Core_Clock.Filetime_Limit,
     Post => Is_Sound (Item)
       and then not Is_Waiting (Item)
       and then
         (if Failure_Of (Item) = None then
            Stage_Of (Item) > Stage_Of (Item)'Old
            and then
              (if Stage_Of (Item) = Finished then
                 Stage_Of (Item)'Old = Logon)
          else Stage_Of (Item) = Stage_Of (Item)'Old);

   --  The key of the SMB session
   function Session_Key (Item : Exchange) return Crypto.Protocol_Key
   with Pre => Stage_Of (Item) = Finished;

   --  Sets everything to zero: the password, the keys and what the answers
   --  held.
   procedure Erase (Item : out Exchange)
   with Post => Is_Sound (Item)
     and then not Is_Waiting (Item)
     and then Stage_Of (Item) = Not_Started
     and then Failure_Of (Item) = None;

private
   package Kerberos renames SMB.Core_Kerberos;

   subtype User_Length is Natural range 0 .. Kerberos.Maximum_User;
   subtype Realm_Length is Natural range 0 .. Kerberos.Maximum_Realm;
   subtype Host_Length is Natural range 0 .. Kerberos.Maximum_Host;
   subtype Password_Length is Natural range 0 .. Maximum_Password;
   subtype Answer_Length is Natural range 0 .. DER.Maximum_Message;

   No_Key : constant Crypto.Protocol_Key :=
     (Kind => Crypto.AES_256, Value => (others => 0));

   type Exchange is limited record
      Step : Stage := Not_Started;
      Problem : Failure := None;
      Waiting : Boolean := False;
      Code : Natural := 0;

      User : SMB.Bytes (0 .. User_Length'Last - 1) := (others => 0);
      User_Size : User_Length := 0;
      Password : SMB.Bytes (0 .. Password_Length'Last - 1) := (others => 0);
      Password_Size : Password_Length := 0;
      Realm : SMB.Bytes (0 .. Realm_Length'Last - 1) := (others => 0);
      Realm_Size : Realm_Length := 0;
      Host : SMB.Bytes (0 .. Host_Length'Last - 1) := (others => 0);
      Host_Size : Host_Length := 0;

      --  The password's, then that of the last ticket, in the end that of
      --  the SMB session
      Key : Crypto.Protocol_Key := No_Key;
      --  What is to be added to the client's time to get the KDC's, modulo
      --  2**64
      Difference : SMB.QWord := 0;

      --  From the last request
      Nonce : Natural := 0;
      Time : Kerberos.Time_Text := (others => 0);
      Microsecond : Kerberos.Microseconds := 0;
      Subkey : Crypto.Protocol_Key := No_Key;

      --  The last answer, decrypted, and its parts that the next request
      --  needs. Server_Realm is the realm of the ticket in it, or the one
      --  to which the KDC refers.
      Answer : SMB.Bytes (0 .. Answer_Length'Last - 1) := (others => 0);
      Answer_Size : Answer_Length := 0;
      Reply : Kerberos.Reply_Message;
      Server_Realm : DER.Part := DER.Missing;
   end record;
end SMB.Core_KDC;
