with Ada.Unchecked_Deallocation;
with Ada.Text_IO;
with Interfaces;
with SMB.AES;
with SMB.AES.CCM;
with SMB.AES.CMAC;
with SMB.AES.GCM;
with SMB.Crypto;
with SMB.KDF;
with SMB.Kerberos_Crypto;
with SMB.SHA1;
with SMB.Core_NTLM;
with SMB.Core_Negotiate;
with SMB.Core_Wire;
with SMB.Wire;

procedure Crypto_Probe is
   use type Interfaces.Unsigned_8;
   use type SMB.Bytes;
   use type SMB.Core_Status;

   type Bytes_Access is access SMB.Bytes;
   type String_Access is access String;
   procedure Free_Bytes is new Ada.Unchecked_Deallocation
     (SMB.Bytes, Bytes_Access);

   function Hex (Value : String) return SMB.Bytes is
      function Digit (C : Character) return Natural is
      begin
         case C is
            when '0' .. '9' => return Character'Pos (C) - Character'Pos ('0');
            when 'a' .. 'f' => return Character'Pos (C) - Character'Pos ('a') + 10;
            when others => raise Program_Error with "invalid fixture hex";
         end case;
      end Digit;
   begin
      if Value = "-" then
         return SMB.Bytes'(1 .. 0 => 0);
      end if;
      if Value'Length = 0 or else Value'Length mod 2 /= 0 then
         raise Program_Error with "invalid fixture length";
      end if;
      declare
         Result : SMB.Bytes (1 .. Value'Length / 2);
      begin
         for I in Result'Range loop
            Result (I) := SMB.Byte
              (16 * Digit (Value (Value'First + 2 * (I - 1)))
               + Digit (Value (Value'First + 2 * (I - 1) + 1)));
         end loop;
         return Result;
      end;
   end Hex;

   procedure Check_Hashes (Data, MD4, MD5, SHA256 : SMB.Bytes) is
   begin
      for Rebased in 0 .. 1 loop
         declare
            First : constant Natural := 7 * Rebased;
            Input : Bytes_Access := null;
         begin
            Input := new SMB.Bytes (First .. First + Data'Length - 1);
            Input.all := Data;
            if SMB.Crypto.MD4 (Input.all) /= MD4 then
               raise Program_Error with "MD4 mismatch";
            end if;
            if SMB.Crypto.MD5 (Input.all) /= MD5 then
               raise Program_Error with "MD5 mismatch";
            end if;
            if SMB.Crypto.SHA256 (Input.all) /= SHA256 then
               raise Program_Error with "SHA256 mismatch";
            end if;
            Free_Bytes (Input);
         exception
            when others =>
               Free_Bytes (Input);
               raise;
         end;
      end loop;
   end Check_Hashes;

   --  One-shot and in three incremental parts, at two array lower bounds.
   procedure Check_SHA512 (Data, SHA512 : SMB.Bytes) is
   begin
      for Rebased in 0 .. 1 loop
         declare
            First : constant Natural := 7 * Rebased;
            Input : Bytes_Access := null;
            Context : SMB.Crypto.SHA512_Context;
            Digest : SMB.Crypto.Digest_512;
         begin
            Input := new SMB.Bytes (First .. First + Data'Length - 1);
            Input.all := Data;
            if SMB.Crypto.SHA512 (Input.all) /= SHA512 then
               raise Program_Error with "SHA512 mismatch";
            end if;
            declare
               Third : constant Natural := Data'Length / 3;
            begin
               SMB.Crypto.SHA512_Start (Context);
               SMB.Crypto.SHA512_Update
                 (Context, Input (First .. First + Third - 1));
               SMB.Crypto.SHA512_Update
                 (Context, Input (First + Third .. First + 2 * Third - 1));
               SMB.Crypto.SHA512_Update
                 (Context, Input (First + 2 * Third .. Input'Last));
               SMB.Crypto.SHA512_Finish (Context, Digest);
            end;
            if Digest /= SHA512 then
               raise Program_Error with "incremental SHA512 mismatch";
            end if;
            Free_Bytes (Input);
         exception
            when others =>
               Free_Bytes (Input);
               raise;
         end;
      end loop;
   end Check_SHA512;

   --  A 16-byte key is AES-128 and a 32-byte key AES-256. The key is
   --  expanded with the bounds Hex gives it (1 ..) and again from zero, and
   --  each schedule is used twice in each direction, to check that using it
   --  leaves it intact. Encrypt_Four has to give the same in each of its
   --  places, beside three other blocks, and for those what Encrypt gives.
   procedure Check_AES (Key, Plain, Cipher : SMB.Bytes) is
      Schedule : SMB.AES.Key_Schedule;
      Zero_Based : constant SMB.Bytes (0 .. Key'Length - 1) := Key;
      Plain_Block, Cipher_Block : SMB.AES.Block;
      Before, After : SMB.AES.Four_Blocks;
   begin
      if (Key'Length /= 16 and then Key'Length /= 32)
        or else Plain'Length /= 16 or else Cipher'Length /= 16
      then
         raise Program_Error with "invalid AES fixture";
      end if;
      Plain_Block := Plain;
      Cipher_Block := Cipher;
      for Rebased in Boolean loop
         if Rebased then
            SMB.AES.Expand_Key (Zero_Based, Schedule);
         else
            SMB.AES.Expand_Key (Key, Schedule);
         end if;
         for Repeat in 1 .. 2 loop
            if SMB.AES.Encrypt (Schedule, Plain_Block) /= Cipher_Block then
               raise Program_Error with "AES mismatch";
            end if;
            if SMB.AES.Decrypt (Schedule, Cipher_Block) /= Plain_Block then
               raise Program_Error with "AES decryption mismatch";
            end if;
         end loop;
      end loop;
      for Place in Before'Range loop
         for N in Before'Range loop
            for I in Plain_Block'Range loop
               Before (N) (I) :=
                 Plain_Block (I) xor SMB.Byte (85 * ((N - Place) mod 4));
            end loop;
         end loop;
         After := Before;
         SMB.AES.Encrypt_Four (Schedule, After);
         for N in After'Range loop
            if After (N) /=
              (if N = Place then Cipher_Block
               else SMB.AES.Encrypt (Schedule, Before (N)))
            then
               raise Program_Error with "AES mismatch in a group of four";
            end if;
         end loop;
      end loop;
   end Check_AES;

   --  One-shot at four lower bounds: 0, 7, one that ends just below
   --  Natural'Last and one that ends at it. Incrementally at the first three:
   --  in the pieces Core_Wire signs (48 bytes, 16, the rest) and in thirds.
   --  At the first bound also in two parts at every point up to 80 bytes and,
   --  past that, around the first and last five block boundaries; in three
   --  parts at every pair of points up to 40 bytes; and byte by byte up to
   --  300. Past 4,096 bytes only the one-shot runs and the Core_Wire pieces
   --  at the first bound remain. One context serves every run, so each Start
   --  must reset a finished context, and the first one an abandoned context
   --  under another key.
   type Offsets is array (Positive range <>) of Natural;

   procedure Check_CMAC (Key, Data, Expected : SMB.Bytes) is
      Length : constant Natural := Data'Length;
      Key_Block : SMB.AES.Key_128;
      Context : SMB.AES.CMAC.MAC_Context;
      Result : SMB.AES.CMAC.Tag_128;
      Input : Bytes_Access := null;

      --  Feeds Input in pieces that end at each cut, then the rest.
      procedure Run (Cuts : Offsets) is
         From : Natural := Input'First;
      begin
         SMB.AES.CMAC.Start (Context, Key_Block);
         for Cut of Cuts loop
            SMB.AES.CMAC.Update (Context, Input (From .. Input'First + Cut - 1));
            if SMB.AES.CMAC.Length (Context) /= Cut then
               raise Program_Error with "CMAC length mismatch";
            end if;
            From := Input'First + Cut;
         end loop;
         SMB.AES.CMAC.Update (Context, Input (From .. Input'Last));
         if not SMB.AES.CMAC.Ready (Context)
           or else SMB.AES.CMAC.Length (Context) /= Length
         then
            raise Program_Error with "CMAC length mismatch";
         end if;
         SMB.AES.CMAC.Finish (Context, Result);
         if SMB.AES.CMAC.Ready (Context) then
            raise Program_Error with "finished CMAC context is ready";
         end if;
         if Result /= Expected then
            raise Program_Error with "incremental CMAC mismatch";
         end if;
      end Run;

      procedure Run_Near_Boundaries is
      begin
         for Boundary in 0 .. 4 loop
            for Offset in -1 .. 1 loop
               if 16 * Boundary + Offset in 0 .. Length then
                  Run ((1 => 16 * Boundary + Offset));
               end if;
               if Length - 16 * Boundary + Offset in 0 .. Length then
                  Run ((1 => Length - 16 * Boundary + Offset));
               end if;
            end loop;
         end loop;
      end Run_Near_Boundaries;
   begin
      if Key'Length /= 16 or else Expected'Length /= 16 then
         raise Program_Error with "invalid CMAC fixture";
      end if;
      Key_Block := Key;
      SMB.AES.CMAC.Start (Context, (others => 16#A5#));
      SMB.AES.CMAC.Update (Context, (1 .. 21 => 16#5A#));
      for Base in 0 .. 3 loop
         declare
            First : constant Natural :=
              (case Base is
                  when 0 => 0,
                  when 1 => 7,
                  when 2 => Natural'Last - Length,
                  when others =>
                    (if Length = 0 then Natural'Last
                     else Natural'Last - (Length - 1)));
         begin
            Input := new SMB.Bytes (First .. First + (Length - 1));
            Input.all := Data;
            if SMB.AES.CMAC.MAC (Key_Block, Input.all) /= Expected then
               raise Program_Error with "CMAC mismatch";
            end if;
            --  At the fourth bound a piece could not end past Natural'Last.
            if Length >= 64
              and then (Base = 0 or else (Base <= 2 and then Length <= 4096))
            then
               Run ((48, 64));
            end if;
            if Base <= 2 and then Length <= 4096 then
               Run ((Length / 3, 2 * Length / 3));
            end if;
            if Base = 0 and then Length <= 4096 then
               if Length <= 80 then
                  for Cut in 0 .. Length loop
                     Run ((1 => Cut));
                  end loop;
               else
                  Run_Near_Boundaries;
               end if;
               if Length <= 40 then
                  for Cut_1 in 0 .. Length loop
                     for Cut_2 in Cut_1 .. Length loop
                        Run ((Cut_1, Cut_2));
                     end loop;
                  end loop;
               end if;
               if Length <= 300 then
                  declare
                     Bytes : Offsets (1 .. Length - 1);
                  begin
                     for I in Bytes'Range loop
                        Bytes (I) := I;
                     end loop;
                     Run (Bytes);
                  end;
               end if;
            end if;
            Free_Bytes (Input);
         exception
            when others =>
               Free_Bytes (Input);
               raise;
         end;
      end loop;
   end Check_CMAC;

   --  AES-GMAC: SMB.AES.GCM.MAC of Data under the key and nonce in
   --  Key_Nonce (a 16- or 32-byte key, then 12 nonce bytes) at the four lower
   --  bounds Check_CMAC uses, Seal over no data, which must give the same
   --  tag, and the incremental form. Its pieces are whole blocks but the
   --  last: the pieces Core_Wire verifies (48 bytes, 16, the rest) and two
   --  thirds rounded down to blocks, and at the first bound up to 4,096
   --  bytes also two parts split at every block boundary, and block by
   --  block up to 300. One context serves every run, so each Start must
   --  reset a finished context, and the first one an abandoned context
   --  under another key.
   procedure Check_GMAC (Key_Nonce, Data, Expected : SMB.Bytes) is
      Key_Length : constant Integer := Key_Nonce'Length - 12;
      Length : constant Natural := Data'Length;
      Context : SMB.AES.GCM.MAC_Context;
      Result : SMB.AES.GCM.Tag_128;
      Input : Bytes_Access := null;
   begin
      if (Key_Length /= 16 and then Key_Length /= 32)
        or else Expected'Length /= 16
      then
         raise Program_Error with "invalid GMAC fixture";
      end if;
      declare
         Key : constant SMB.Bytes (0 .. Key_Length - 1) :=
           Key_Nonce (Key_Nonce'First .. Key_Nonce'First + Key_Length - 1);
         Nonce : constant SMB.AES.GCM.Nonce_96 :=
           Key_Nonce (Key_Nonce'Last - 11 .. Key_Nonce'Last);

         --  Feeds Input in pieces that end at each cut, then the rest.
         procedure Run (Cuts : Offsets) is
            From : Natural := Input'First;
         begin
            SMB.AES.GCM.Start (Context, Key, Nonce);
            for Cut of Cuts loop
               SMB.AES.GCM.Update
                 (Context, Input (From .. Input'First + Cut - 1));
               if SMB.AES.GCM.Length (Context) /= Cut then
                  raise Program_Error with "GMAC length mismatch";
               end if;
               From := Input'First + Cut;
            end loop;
            SMB.AES.GCM.Update (Context, Input (From .. Input'Last));
            if not SMB.AES.GCM.Ready (Context)
              or else SMB.AES.GCM.Length (Context) /= Length
            then
               raise Program_Error with "GMAC length mismatch";
            end if;
            SMB.AES.GCM.Finish (Context, Result);
            if SMB.AES.GCM.Ready (Context)
              or else not SMB.AES.GCM.Wiped (Context)
            then
               raise Program_Error with "finished GMAC context not wiped";
            end if;
            if Result /= Expected then
               raise Program_Error with "incremental GMAC mismatch";
            end if;
         end Run;
      begin
         SMB.AES.GCM.Start (Context, (1 .. 16 => 16#A5#), (others => 16#5A#));
         SMB.AES.GCM.Update (Context, (1 .. 21 => 16#5A#));
         for Base in 0 .. 3 loop
            declare
               First : constant Natural :=
                 (case Base is
                     when 0 => 0,
                     when 1 => 7,
                     when 2 => Natural'Last - Length,
                     when others =>
                       (if Length = 0 then Natural'Last
                        else Natural'Last - (Length - 1)));
               Nothing : SMB.Bytes (1 .. 0);
            begin
               Input := new SMB.Bytes (First .. First + (Length - 1));
               Input.all := Data;
               if SMB.AES.GCM.MAC (Key, Nonce, Input.all) /= Expected then
                  raise Program_Error with "GMAC mismatch";
               end if;
               SMB.AES.GCM.Seal (Key, Nonce, Input.all, Nothing, Result);
               if Result /= Expected then
                  raise Program_Error with "GMAC differs from GCM";
               end if;
               --  At the fourth bound a piece could not end past
               --  Natural'Last.
               if Length >= 64
                 and then
                   (Base = 0 or else (Base <= 2 and then Length <= 4096))
               then
                  Run ((48, 64));
               end if;
               if Base <= 2 and then Length <= 4096 then
                  Run ((16 * (Length / 48), 32 * (Length / 48)));
               end if;
               if Base = 0 and then Length <= 4096 then
                  for Cut in 0 .. Length / 16 loop
                     Run ((1 => 16 * Cut));
                  end loop;
                  if Length <= 300 then
                     declare
                        Blocks : Offsets (1 .. Length / 16);
                     begin
                        for I in Blocks'Range loop
                           Blocks (I) := 16 * I;
                        end loop;
                        Run (Blocks);
                     end;
                  end if;
               end if;
               Free_Bytes (Input);
            exception
               when others =>
                  Free_Bytes (Input);
                  raise;
            end;
         end loop;
      end;
   end Check_GMAC;

   --  Seals and opens Plain with Data at the four lower bounds Check_CMAC
   --  uses, and the associated data at its own bounds (1 ..) at the even
   --  ones and ending at Natural'Last at the odd ones. Open must then reject
   --  a changed tag and, when there is data, a changed last ciphertext byte,
   --  and leave only zeros; past 4,096 bytes only at the first bound.
   --  Key_Nonce is the key (16 bytes for AES-128, 32 for AES-256) and then
   --  the nonce, Sealed the ciphertext and then the tag. The key keeps the
   --  bounds it has in Key_Nonce, which start at 1 (Hex). Check_CCM and
   --  Check_GCM are its instances.
   generic
      Name : String;
      Nonce_Length : Positive;
      with procedure Seal
        (Key : SMB.Bytes;
         Nonce : SMB.Bytes;
         AAD : SMB.Bytes;
         Data : in out SMB.Bytes;
         Tag : out SMB.Bytes);
      with procedure Open
        (Key : SMB.Bytes;
         Nonce : SMB.Bytes;
         AAD : SMB.Bytes;
         Data : in out SMB.Bytes;
         Tag : SMB.Bytes;
         Authentic : out Boolean);
   procedure Check_AEAD (Key_Nonce, AAD, Plain, Sealed : SMB.Bytes);

   procedure Check_AEAD (Key_Nonce, AAD, Plain, Sealed : SMB.Bytes) is
      Length : constant Natural := Plain'Length;
      Key_Length : constant Integer := Key_Nonce'Length - Nonce_Length;
      Key : SMB.Bytes renames
        Key_Nonce (Key_Nonce'First .. Key_Nonce'First + Key_Length - 1);
      Nonce : SMB.Bytes (0 .. Nonce_Length - 1);
      Expected : SMB.Bytes (0 .. 15);
      Tag : SMB.Bytes (0 .. 15);
      Authentic : Boolean;
      Data : Bytes_Access := null;
      Header : Bytes_Access := null;

      function All_Zero (Value : SMB.Bytes) return Boolean is
        (for all Item of Value => Item = 0);

      procedure Reject (Changed : SMB.Bytes; What : String) is
      begin
         Open (Key, Nonce, Header.all, Data.all, Changed, Authentic);
         if Authentic or else not All_Zero (Data.all) then
            raise Program_Error with Name & " accepted a changed " & What;
         end if;
      end Reject;
   begin
      if (Key_Length /= 16 and then Key_Length /= 32)
        or else Sealed'Length /= Length + 16
      then
         raise Program_Error with "invalid " & Name & " fixture";
      end if;
      Nonce := Key_Nonce (Key_Nonce'First + Key_Length .. Key_Nonce'Last);
      Expected := Sealed (Sealed'Last - 15 .. Sealed'Last);
      for Base in 0 .. 3 loop
         declare
            First : constant Natural :=
              (case Base is
                  when 0 => 0,
                  when 1 => 7,
                  when 2 => Natural'Last - Length,
                  when others =>
                    (if Length = 0 then Natural'Last
                     else Natural'Last - (Length - 1)));
            Header_First : constant Natural :=
              (if Base mod 2 = 0 then AAD'First
               elsif AAD'Length = 0 then Natural'Last
               else Natural'Last - (AAD'Length - 1));
            Cipher : SMB.Bytes renames
              Sealed (Sealed'First .. Sealed'Last - 16);
         begin
            Data := new SMB.Bytes (First .. First + (Length - 1));
            Header := new SMB.Bytes
              (Header_First .. Header_First + (AAD'Length - 1));
            Data.all := Plain;
            Header.all := AAD;
            Seal (Key, Nonce, Header.all, Data.all, Tag);
            if Data.all /= Cipher or else Tag /= Expected then
               raise Program_Error with Name & " seal mismatch";
            end if;
            Open (Key, Nonce, Header.all, Data.all, Expected, Authentic);
            if not Authentic or else Data.all /= Plain then
               raise Program_Error with Name & " open mismatch";
            end if;
            if Base = 0 or else Length <= 4096 then
               Data.all := Cipher;
               Tag := Expected;
               Tag (Tag'Last) := Tag (Tag'Last) xor 16#01#;
               Reject (Tag, "tag");
               if Length > 0 then
                  Data.all := Cipher;
                  Data (Data'Last) := Data (Data'Last) xor 16#80#;
                  Reject (Expected, "ciphertext");
               end if;
            end if;
            Free_Bytes (Data);
            Free_Bytes (Header);
         exception
            when others =>
               Free_Bytes (Data);
               Free_Bytes (Header);
               raise;
         end;
      end loop;
   end Check_AEAD;

   procedure Check_CCM is new Check_AEAD
     ("CCM", 11, SMB.AES.CCM.Seal, SMB.AES.CCM.Open);
   procedure Check_GCM is new Check_AEAD
     ("GCM", 12, SMB.AES.GCM.Seal, SMB.AES.GCM.Open);

   --  The key and the hash arrive with the bounds Hex gives them (1 ..), so
   --  each call also slides them onto Derive's zero-based subtypes. A
   --  16-byte Expected is a key from Derive (L = 128), a 32-byte one from
   --  Derive_256, which takes a 32-byte Key as well.
   procedure Check_KDF
     (Key : SMB.Bytes;
      Purpose : SMB.KDF.Key_Purpose;
      Hash, Expected : SMB.Bytes) is
   begin
      if Key'Length not in 16 | Expected'Length or else Hash'Length /= 64
        or else (Expected'Length /= 16 and then Expected'Length /= 32)
      then
         raise Program_Error with "invalid KDF fixture";
      end if;
      if (if Expected'Length = 16
          then SMB.KDF.Derive (Key, Purpose, Hash) /= Expected
          else SMB.KDF.Derive_256 (Key, Purpose, Hash) /= Expected)
      then
         raise Program_Error with "KDF mismatch";
      end if;
   end Check_KDF;

   procedure Check_HMAC (Key, Data, MD5, SHA256 : SMB.Bytes) is
   begin
      for Key_Rebased in 0 .. 1 loop
         for Data_Rebased in 0 .. 1 loop
            declare
               Key_First : constant Natural := 7 * Key_Rebased;
               Data_First : constant Natural := 7 * Data_Rebased;
               Input_Key : Bytes_Access := null;
               Input_Data : Bytes_Access := null;
            begin
               Input_Key := new SMB.Bytes
                 (Key_First .. Key_First + Key'Length - 1);
               Input_Data := new SMB.Bytes
                 (Data_First .. Data_First + Data'Length - 1);
               Input_Key.all := Key;
               Input_Data.all := Data;
               if SMB.Crypto.HMAC_MD5 (Input_Key.all, Input_Data.all) /= MD5 then
                  raise Program_Error with "HMAC-MD5 mismatch";
               end if;
               if SMB.Crypto.HMAC_SHA256 (Input_Key.all, Input_Data.all) /= SHA256 then
                  raise Program_Error with "HMAC-SHA256 mismatch";
               end if;
               Free_Bytes (Input_Data);
               Free_Bytes (Input_Key);
            exception
               when others =>
                  Free_Bytes (Input_Data);
                  Free_Bytes (Input_Key);
                  raise;
            end;
         end loop;
      end loop;
   end Check_HMAC;

   --  The lower bound of an array of Length bytes that ends at Natural'Last.
   function At_The_End (Length : Natural) return Natural is
     (if Length = 0 then Natural'Last else Natural'Last - (Length - 1));

   --  SHA-1 of Data and HMAC-SHA1 of it under Key, at the lower bounds 1 (as
   --  Hex gives them) and 0, and with both ending at Natural'Last.
   procedure Check_SHA1 (Key, Data, Digest, MAC : SMB.Bytes) is

      procedure Check (Input_Key, Input_Data : SMB.Bytes) is
      begin
         if SMB.SHA1.Hash (Input_Data) /= Digest then
            raise Program_Error with "SHA-1 mismatch";
         end if;
         if SMB.SHA1.HMAC (Input_Key, Input_Data) /= MAC then
            raise Program_Error with "HMAC-SHA1 mismatch";
         end if;
      end Check;

      procedure Check_At (Key_First, Data_First : Natural) is
         Input_Key, Input_Data : Bytes_Access := null;
      begin
         Input_Key := new SMB.Bytes (Key_First .. Key_First + (Key'Length - 1));
         Input_Data :=
           new SMB.Bytes (Data_First .. Data_First + (Data'Length - 1));
         Input_Key.all := Key;
         Input_Data.all := Data;
         Check (Input_Key.all, Input_Data.all);
         Free_Bytes (Input_Data);
         Free_Bytes (Input_Key);
      exception
         when others =>
            Free_Bytes (Input_Data);
            Free_Bytes (Input_Key);
            raise;
      end Check_At;
   begin
      Check (Key, Data);
      Check_At (0, 0);
      Check_At (At_The_End (Key'Length), At_The_End (Data'Length));
   end Check_SHA1;

   --  PBKDF2 of the length of Expected. Password, Salt and the output are at
   --  the lower bound 1, then end at Natural'Last, and then the salt lies
   --  where the output goes.
   procedure Check_PBKDF2
     (Password, Salt : SMB.Bytes; Iterations : Positive; Expected : SMB.Bytes)
   is
      subtype Low is Positive range 1 .. Expected'Length;
      subtype High is Positive range
        At_The_End (Expected'Length) .. Natural'Last;
      subtype High_Password_Range is Natural range
        At_The_End (Password'Length)
        .. At_The_End (Password'Length) + (Password'Length - 1);
      subtype High_Salt_Range is Natural range
        At_The_End (Salt'Length)
        .. At_The_End (Salt'Length) + (Salt'Length - 1);
      Key : SMB.Bytes (Low) := (others => 16#A5#);
      High_Key : SMB.Bytes (High) := (others => 16#A5#);
      High_Password : constant SMB.Bytes (High_Password_Range) := Password;
      High_Salt : constant SMB.Bytes (High_Salt_Range) := Salt;
      Shared : SMB.Bytes (1 .. Natural'Max (Salt'Length, Expected'Length)) :=
        (others => 16#A5#);
   begin
      SMB.SHA1.PBKDF2 (Password, Salt, Iterations, Key);
      SMB.SHA1.PBKDF2 (High_Password, High_Salt, Iterations, High_Key);
      Shared (1 .. Salt'Length) := Salt;
      SMB.SHA1.PBKDF2
        (Password, Shared (1 .. Salt'Length), Iterations, Shared (Low));
      if Key /= Expected or else High_Key /= Expected
        or else Shared (Low) /= Expected
      then
         raise Program_Error with "PBKDF2 mismatch";
      end if;
   end Check_PBKDF2;

   --  A 16-byte key is AES-128 (encryption type 17) and a 32-byte key
   --  AES-256 (18). What the unused half of an AES-128 key holds must not
   --  matter.
   function Protocol_Key
     (Key : SMB.Bytes) return SMB.Kerberos_Crypto.Protocol_Key is
   begin
      if Key'Length = 16 then
         return Result : SMB.Kerberos_Crypto.Protocol_Key :=
           (SMB.Kerberos_Crypto.AES_128, (others => 16#A5#))
         do
            Result.Value (0 .. 15) := Key;
         end return;
      elsif Key'Length = 32 then
         return (SMB.Kerberos_Crypto.AES_256, Key);
      end if;
      raise Program_Error with "invalid Kerberos key";
   end Protocol_Key;

   procedure Check_String_To_Key
     (Password, Salt : SMB.Bytes; Iterations : Positive; Expected : SMB.Bytes)
   is
      Key : constant SMB.Kerberos_Crypto.Protocol_Key :=
        SMB.Kerberos_Crypto.String_To_Key
          ((if Expected'Length = 16 then SMB.Kerberos_Crypto.AES_128
            else SMB.Kerberos_Crypto.AES_256),
           Password, Salt, Iterations);
   begin
      if Key.Value (0 .. Expected'Length - 1) /= Expected then
         raise Program_Error with "string-to-key mismatch";
      end if;
   end Check_String_To_Key;

   --  Seals Plain and opens it, ending at Natural'Last and, up to 4,096
   --  bytes, at the lower bounds 0 and 7. There Open must also reject the
   --  message with its first, its last encrypted and its last byte changed,
   --  and leave only zeros. Usage_Random is one byte of key usage and then
   --  the confounder.
   procedure Check_Kerberos
     (Key, Usage_Random, Plain, Sealed : SMB.Bytes)
   is
      package Kerberos renames SMB.Kerberos_Crypto;
      Usage : constant Kerberos.Key_Usage :=
        Kerberos.Key_Usage (Usage_Random (Usage_Random'First));
      Random : constant Kerberos.Confounder :=
        Usage_Random (Usage_Random'First + 1 .. Usage_Random'Last);
      Length : constant Positive := Plain'Length + Kerberos.Overhead;
      Data : Bytes_Access := null;
      Authentic : Boolean;
   begin
      if Sealed'Length /= Length then
         raise Program_Error with "invalid Kerberos fixture";
      end if;
      for Base in (if Length <= 4096 then 0 else 2) .. 2 loop
         declare
            First : constant Natural :=
              (case Base is
                  when 0 => 0,
                  when 1 => 7,
                  when others => Natural'Last - (Length - 1));
            subtype Text is Natural range
              First + 16 .. First + 16 + (Plain'Length - 1);

            procedure Reject (Offset : Natural) is
            begin
               Data.all := Sealed;
               Data (First + Offset) := Data (First + Offset) xor 16#01#;
               Kerberos.Open (Protocol_Key (Key), Usage, Data.all, Authentic);
               if Authentic or else (for some B of Data.all => B /= 0) then
                  raise Program_Error with "accepted a changed message";
               end if;
            end Reject;
         begin
            Data := new SMB.Bytes (First .. First + (Length - 1));
            Data.all := (others => 16#5A#);
            Data (Text) := Plain;
            Kerberos.Seal (Protocol_Key (Key), Usage, Random, Data.all);
            if Data.all /= Sealed then
               raise Program_Error with "Kerberos encryption mismatch";
            end if;
            Kerberos.Open (Protocol_Key (Key), Usage, Data.all, Authentic);
            if not Authentic or else Data (Text) /= Plain then
               raise Program_Error with "Kerberos decryption mismatch";
            end if;
            if Length <= 4096 then
               Reject (0);
               Reject (Length - 13);
               Reject (Length - 1);
            end if;
            Free_Bytes (Data);
         exception
            when others =>
               Free_Bytes (Data);
               raise;
         end;
      end loop;
   end Check_Kerberos;

   procedure Check_Checksum (Key, Usage, Message, Expected : SMB.Bytes) is
   begin
      if SMB.Kerberos_Crypto.Checksum
        (Protocol_Key (Key),
         SMB.Kerberos_Crypto.Key_Usage (Usage (Usage'First)), Message)
        /= Expected
      then
         raise Program_Error with "Kerberos checksum mismatch";
      end if;
   end Check_Checksum;

   procedure Check_Fold (Data, Expected : SMB.Bytes) is
      Result : SMB.Bytes (1 .. Expected'Length);
      subtype High is Positive range
        Natural'Last - (Expected'Length - 1) .. Natural'Last;
      High_Result : SMB.Bytes (High);
      High_Data : constant SMB.Bytes
        (Natural'Last - (Data'Length - 1) .. Natural'Last) := Data;
   begin
      SMB.Kerberos_Crypto.N_Fold (Data, Result);
      SMB.Kerberos_Crypto.N_Fold (High_Data, High_Result);
      if Result /= Expected or else High_Result /= Expected then
         raise Program_Error with "n-fold mismatch";
      end if;
   end Check_Fold;

   procedure Check_MIC (Key : SMB.Bytes; From_Server : Boolean;
                        Expected : SMB.Bytes) is
   begin
      if Key'Length /= 16 or else Expected'Length /= 16 then
         raise Program_Error with "invalid MIC fixture";
      end if;
      if SMB.Core_NTLM.Mechanism_List_MIC
        (SMB.Crypto.Digest_128 (Key), From_Server) /= Expected
      then
         raise Program_Error with "mechanism-list MIC mismatch";
      end if;
   end Check_MIC;

   --  Signs (Signing) or verifies Data with Key at two lower bounds each,
   --  through SMB.Core_Wire and SMB.Wire. With AES-CMAC or AES-GMAC, the SMB
   --  3.1.1 forms, only SMB.Core_Wire has them and the key is 16 bytes.
   procedure Check_Wire
     (Key, Data, Expected : SMB.Bytes;
      Expected_Status : SMB.Core_Status;
      Signing : Boolean;
      Expected_Valid : Boolean := False;
      Algorithm : SMB.Core_Negotiate.Signing_Id :=
        SMB.Core_Negotiate.HMAC_SHA256)
   is
      use type SMB.Core_Negotiate.Signing_Id;
      SMB3 : constant Boolean := Algorithm /= SMB.Core_Negotiate.HMAC_SHA256;
   begin
      if SMB3 and then Key'Length /= 16 then
         raise Program_Error with "invalid SMB 3.1.1 signing fixture";
      end if;
      for Key_Rebased in 0 .. 1 loop
         for Data_Rebased in 0 .. 1 loop
            declare
               Key_First : constant Natural := 7 * Key_Rebased;
               Data_First : constant Natural := 7 * Data_Rebased;
               Input_Key : Bytes_Access := null;
               Input_Data : Bytes_Access := null;
               Status : SMB.Core_Status;
               Valid : Boolean := True;
            begin
               Input_Key := new SMB.Bytes
                 (Key_First .. Key_First + Key'Length - 1);
               Input_Data := new SMB.Bytes
                 (Data_First .. Data_First + Data'Length - 1);
               Input_Key.all := Key;
               Input_Data.all := Data;
               if Signing and then SMB3 then
                  SMB.Core_Wire.Sign_SMB3
                    (Input_Data.all, Input_Key.all, Algorithm, Status);
                  if Status /= Expected_Status or else Input_Data.all /= Expected then
                     raise Program_Error with "core signing mismatch";
                  end if;
               elsif SMB3 then
                  SMB.Core_Wire.Verify_Signature_SMB3
                    (Input_Data.all, Input_Key.all, Algorithm, Valid, Status);
                  if Status /= Expected_Status or else Valid /= Expected_Valid then
                     raise Program_Error with "core verification mismatch";
                  end if;
               elsif Signing then
                  SMB.Core_Wire.Sign (Input_Data.all, Input_Key.all, Status);
                  if Status /= Expected_Status or else Input_Data.all /= Expected then
                     raise Program_Error with "core signing mismatch";
                  end if;
                  Input_Data.all := Data;
                  begin
                     SMB.Wire.Sign (Input_Data.all, Input_Key.all);
                     if Expected_Status /= SMB.Ok then
                        raise Program_Error with "public signing accepted invalid input";
                     end if;
                  exception
                     when SMB.Protocol_Error =>
                        if Expected_Status = SMB.Ok then
                           raise Program_Error with "public signing rejected valid input";
                        end if;
                  end;
                  if Input_Data.all /= Expected then
                     raise Program_Error with "public signing output mismatch";
                  end if;
               else
                  SMB.Core_Wire.Verify_Signature
                    (Input_Data.all, Input_Key.all, Valid, Status);
                  if Status /= Expected_Status or else Valid /= Expected_Valid then
                     raise Program_Error with "core verification mismatch";
                  end if;
                  if SMB.Wire.Verify_Signature (Input_Data.all, Input_Key.all)
                    /= Expected_Valid
                  then
                     raise Program_Error with "public verification mismatch";
                  end if;
               end if;
               Free_Bytes (Input_Data);
               Free_Bytes (Input_Key);
            exception
               when others =>
                  Free_Bytes (Input_Data);
                  Free_Bytes (Input_Key);
                  raise;
            end;
         end loop;
      end loop;
   end Check_Wire;

   Count : Natural := 0;
   Line_Buffer : constant String_Access :=
     new String (1 .. 6 * SMB.Maximum_Frame_Size + 128);
begin
   while not Ada.Text_IO.End_Of_File loop
      declare
         Line_Last : Natural;
      begin
         Ada.Text_IO.Get_Line (Line_Buffer.all, Line_Last);
         declare
            Line : String renames Line_Buffer (1 .. Line_Last);
            Boundaries : array (0 .. 5) of Natural :=
              (5 => Line'Last + 1, others => 0);
            Found : Natural := 0;

            function Field (Index : Positive) return String is
              (Line (Boundaries (Index - 1) + 1 ..
                     Boundaries (Index) - 1));
         begin
            for I in Line'Range loop
               if Line (I) = ' ' then
                  Found := Found + 1;
                  if Found > 4 then
                     raise Program_Error with "too many fixture fields";
                  end if;
                  Boundaries (Found) := I;
               end if;
            end loop;
            if Found /= 4 then
               raise Program_Error with "missing fixture fields";
            end if;
            if Field (1) = "D" then
               Check_Hashes
                 (Hex (Field (2)), Hex (Field (3)),
                  Hex (Field (4)), Hex (Field (5)));
            elsif Field (1) = "X" then
               if Field (4) /= "-" or else Field (5) /= "-" then
                  raise Program_Error with "invalid SHA-512 fixture";
               end if;
               Check_SHA512 (Hex (Field (2)), Hex (Field (3)));
            elsif Field (1) = "A" then
               if Field (5) /= "-" then
                  raise Program_Error with "invalid AES fixture";
               end if;
               Check_AES (Hex (Field (2)), Hex (Field (3)), Hex (Field (4)));
            elsif Field (1) = "C" then
               if Field (5) /= "-" then
                  raise Program_Error with "invalid CMAC fixture";
               end if;
               Check_CMAC (Hex (Field (2)), Hex (Field (3)), Hex (Field (4)));
            elsif Field (1) = "E" then
               Check_CCM
                 (Hex (Field (2)), Hex (Field (3)),
                  Hex (Field (4)), Hex (Field (5)));
            elsif Field (1) = "G" then
               Check_GCM
                 (Hex (Field (2)), Hex (Field (3)),
                  Hex (Field (4)), Hex (Field (5)));
            elsif Field (1) = "K" then
               Check_KDF
                 (Hex (Field (2)), SMB.KDF.Key_Purpose'Value (Field (3)),
                  Hex (Field (4)), Hex (Field (5)));
            elsif Field (1) = "H" then
              Check_HMAC
                (Hex (Field (2)), Hex (Field (3)),
                 Hex (Field (4)), Hex (Field (5)));
            elsif Field (1) = "H1" then
               Check_SHA1
                 (Hex (Field (2)), Hex (Field (3)),
                  Hex (Field (4)), Hex (Field (5)));
            elsif Field (1) = "P" then
               Check_PBKDF2
                 (Hex (Field (2)), Hex (Field (3)),
                  Positive'Value (Field (4)), Hex (Field (5)));
            elsif Field (1) = "KS" then
               Check_String_To_Key
                 (Hex (Field (2)), Hex (Field (3)),
                  Positive'Value (Field (4)), Hex (Field (5)));
            elsif Field (1) = "KE" then
               Check_Kerberos
                 (Hex (Field (2)), Hex (Field (3)),
                  Hex (Field (4)), Hex (Field (5)));
            elsif Field (1) = "KC" then
               Check_Checksum
                 (Hex (Field (2)), Hex (Field (3)),
                  Hex (Field (4)), Hex (Field (5)));
            elsif Field (1) = "KF" then
               if Field (4) /= "-" or else Field (5) /= "-" then
                  raise Program_Error with "invalid n-fold fixture";
               end if;
               Check_Fold (Hex (Field (2)), Hex (Field (3)));
            elsif Field (1) = "M" then
               if Field (5) /= "-" then
                  raise Program_Error with "invalid MIC fixture";
               end if;
               Check_MIC
                 (Hex (Field (2)), Boolean'Value (Field (3)), Hex (Field (4)));
            elsif Field (1) = "S" then
               Check_Wire
                 (Hex (Field (2)), Hex (Field (3)), Hex (Field (4)),
                  SMB.Core_Status'Value (Field (5)), Signing => True);
            elsif Field (1) = "V" then
               Check_Wire
                 (Hex (Field (2)), Hex (Field (3)), SMB.Bytes'(1 .. 0 => 0),
                  SMB.Core_Status'Value (Field (5)), Signing => False,
                  Expected_Valid => Boolean'Value (Field (4)));
            elsif Field (1) = "GM" then
               if Field (5) /= "-" then
                  raise Program_Error with "invalid GMAC fixture";
               end if;
               Check_GMAC (Hex (Field (2)), Hex (Field (3)), Hex (Field (4)));
            elsif Field (1) in "SC" | "SG" then
               Check_Wire
                 (Hex (Field (2)), Hex (Field (3)), Hex (Field (4)),
                  SMB.Core_Status'Value (Field (5)), Signing => True,
                  Algorithm =>
                    (if Field (1) = "SC" then SMB.Core_Negotiate.AES_CMAC
                     else SMB.Core_Negotiate.AES_GMAC));
            elsif Field (1) in "VC" | "VG" then
               Check_Wire
                 (Hex (Field (2)), Hex (Field (3)), SMB.Bytes'(1 .. 0 => 0),
                  SMB.Core_Status'Value (Field (5)), Signing => False,
                  Expected_Valid => Boolean'Value (Field (4)),
                  Algorithm =>
                    (if Field (1) = "VC" then SMB.Core_Negotiate.AES_CMAC
                     else SMB.Core_Negotiate.AES_GMAC));
            else
               raise Program_Error with "unknown fixture operation";
            end if;
            Count := Count + 1;
         end;
      end;
   end loop;
   Ada.Text_IO.Put_Line ("PASS" & Count'Image);
exception
   when others =>
      Ada.Text_IO.Put_Line (Ada.Text_IO.Standard_Error,
        "crypto fixture" & Natural'Image (Count + 1));
      raise;
end Crypto_Probe;
