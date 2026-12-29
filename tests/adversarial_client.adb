with Test_Dialects;
with Ada.Environment_Variables;
with Ada.Exceptions;
with Ada.Strings.Fixed;
with Ada.Text_IO;
with SMB;
with SMB.Client;

procedure Adversarial_Client is
   Mode : constant String := Ada.Environment_Variables.Value ("SMB_TEST_MODE");
   Host : constant String := Ada.Environment_Variables.Value ("SMB_TEST_HOST");
   Port : constant Positive :=
     Positive'Value (Ada.Environment_Variables.Value ("SMB_TEST_PORT"));
   function Is_Early_Failure return Boolean is
   begin
      return Mode in
        "truncated" | "oversized" | "wrong-correlation-negotiate"
        | "dribble-timeout";
   end Is_Early_Failure;
   --  An SMB 3.1.1 NEGOTIATE response altered to choose AES-GMAC signing,
   --  which Connect does not offer by default: Connect must refuse it.
   Is_Refused_Choice : constant Boolean :=
     Mode = "negotiate-signing-not-offered";
   --  An SMB 3.1.1 NEGOTIATE response altered on the way: the keys then
   --  differ from the server's, and the signed final SESSION_SETUP
   --  response fails its signature check, so Authenticate must raise
   --  Authentication_Error ("server did not complete signed SMB
   --  authentication").
   function Is_Negotiate_Tamper return Boolean is
     (Mode in "negotiate-signing-algorithm" | "negotiate-cipher"
        | "negotiate-salt" | "negotiate-server-guid");
begin
   declare
      Client : SMB.Client.Connection;
      Rejected : Boolean := False;
   begin
      if Is_Early_Failure or else Is_Refused_Choice then
         begin
            --  Without Signing, so that Is_Refused_Choice tests Connect's
            --  default.
            SMB.Client.Connect (Client, Host, Port, 2.0,
         Dialects => Test_Dialects.Policy);
         exception
            when E : SMB.Transport_Error =>
               if Is_Refused_Choice then
                  raise;
               end if;
               if Mode = "dribble-timeout"
                 and then Ada.Strings.Fixed.Index
                   (Ada.Exceptions.Exception_Message (E), "timed out") = 0
               then
                  raise Program_Error with "dribble peer did not trigger timeout";
               end if;
               Rejected := True;
            when E : SMB.Protocol_Error =>
               --  The client's own refusal, not an NTSTATUS from the server.
               if Is_Refused_Choice
                 and then Ada.Strings.Fixed.Index
                   (Ada.Exceptions.Exception_Message (E),
                    "SMB connection response was rejected") = 0
               then
                  raise;
               end if;
               Rejected := True;
         end;
         if SMB.Client.Is_Connected (Client) then
            raise Program_Error with "connection stayed open after " & Mode;
         end if;
         SMB.Client.Disconnect (Client);
      else
         declare
            Authenticated : Boolean := False;
         begin
            begin
               SMB.Client.Connect (Client, Host, Port, 5.0,
         Dialects => Test_Dialects.Policy,
         Signing => Test_Dialects.Signing);
               SMB.Client.Authenticate
                 (Client,
                  Ada.Environment_Variables.Value ("SMB_TEST_USER"),
                  Ada.Environment_Variables.Value ("SMB_TEST_PASSWORD"));
               Authenticated := True;
               SMB.Client.Connect_Share
                 (Client, Ada.Environment_Variables.Value ("SMB_TEST_SHARE"));
            exception
               when SMB.Protocol_Error =>
                  if Is_Negotiate_Tamper or else not Authenticated then
                     raise Program_Error with
                       "authenticated-path proxy failed before authentication";
                  end if;
                  Rejected := True;
               when E : SMB.Authentication_Error =>
                  --  Only the failed signature check of the final
                  --  SESSION_SETUP response counts: an unsigned logon
                  --  failure would say nothing about the preauth hash.
                  if not Is_Negotiate_Tamper
                    or else Ada.Strings.Fixed.Index
                      (Ada.Exceptions.Exception_Message (E),
                       "server did not complete signed SMB authentication") = 0
                  then
                     raise;
                  end if;
                  Ada.Text_IO.Put_Line
                    ("authentication rejected: "
                     & Ada.Exceptions.Exception_Message (E));
                  Rejected := True;
            end;
            if Is_Negotiate_Tamper and then SMB.Client.Is_Connected (Client) then
               raise Program_Error with
                 "connection stayed open after a tampered NEGOTIATE";
            end if;
            SMB.Client.Disconnect (Client);
         end;
      end if;
      if not Rejected then
         raise Program_Error with "adversarial SMB response was accepted: " & Mode;
      end if;
   end;
   Ada.Text_IO.Put_Line ("adversarial case rejected: " & Mode);
end Adversarial_Client;
