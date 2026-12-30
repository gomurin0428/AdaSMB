package body SMB.Core_Clock with SPARK_Mode is
   procedure To_Filetime
     (Year, Month, Day, Seconds, Ticks : Integer;
      Value : out SMB.QWord;
      Status : out SMB.Core_Status) is
   begin
      if not Valid_Time (Year, Month, Day, Seconds, Ticks) then
         Value := 0;
         Status := SMB.Invalid_Value;
         return;
      end if;
      Value := SMB.QWord (Filetime_Value (Year, Month, Day, Seconds, Ticks));
      Status := SMB.Ok;
   end To_Filetime;

   function Days_In_Year (Year : Integer) return Positive is
     (if Is_Leap_Year (Year) then 366 else 365)
   with
     Pre => Year in 1601 .. 9999,
     Post => Days_Before_Year (Year + 1) =
       Days_Before_Year (Year) + Days_In_Year'Result;

   --  The year in which the day Days after 1601-01-01 lies. Days then counts
   --  from the start of that year.
   procedure Find_Year (Days : in out Natural; Year : out Integer)
     with
       Pre => Days < Days_Before_Year (10_000),
       Post =>
         Year in 1601 .. 9999
         and then Days < Days_In_Year (Year)
         and then Days_Before_Year (Year) + Days = Days'Old
   is
      All_Days : constant Natural := Days;
   begin
      --  No year has more than 366 days, so this one is not too late.
      Year := 1601 + All_Days / 366;
      pragma Assert (Days_Before_Year (Year) <= 366 * (Year - 1601));
      Days := All_Days - Days_Before_Year (Year);
      while Days >= Days_In_Year (Year) loop
         Days := Days - Days_In_Year (Year);
         Year := Year + 1;
         pragma Loop_Invariant (Year in 1602 .. 9999);
         pragma Loop_Invariant (Days_Before_Year (Year) + Days = All_Days);
         pragma Loop_Variant (Increases => Year);
      end loop;
   end Find_Year;

   --  The same for the month of a year. Day counts from 1.
   procedure Find_Month
     (Year : Integer; Day_Of_Year : Natural; Month, Day : out Integer)
     with
       Pre => Year in 1601 .. 9999 and then Day_Of_Year < Days_In_Year (Year),
       Post =>
         Month in 1 .. 12
         and then Day in 1 .. Days_In_Month (Year, Month)
         and then Days_Before_Month (Year, Month) + (Day - 1) = Day_Of_Year
   is
      Days : Natural := Day_Of_Year;
   begin
      Month := 1;
      while Month < 12 and then Days >= Days_In_Month (Year, Month) loop
         Days := Days - Days_In_Month (Year, Month);
         Month := Month + 1;
         pragma Loop_Invariant (Month in 2 .. 12);
         pragma Loop_Invariant
           (Days_Before_Month (Year, Month) + Days = Day_Of_Year);
         pragma Loop_Variant (Increases => Month);
      end loop;
      Day := Days + 1;
   end Find_Month;

   procedure From_Filetime
     (Value : SMB.QWord;
      Year, Month, Day, Seconds : out Integer)
   is
      All_Seconds : constant Long_Long_Integer :=
        Long_Long_Integer (Value) / Ticks_Per_Second;
      Days : Natural := Natural (All_Seconds / Seconds_Per_Day);
   begin
      Seconds := Natural (All_Seconds mod Seconds_Per_Day);
      Find_Year (Days, Year);
      Find_Month (Year, Days, Month, Day);
   end From_Filetime;
end SMB.Core_Clock;
