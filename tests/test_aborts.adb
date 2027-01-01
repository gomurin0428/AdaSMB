with Ada.Task_Identification;
pragma Warnings (Off, "*is an internal GNAT unit");
pragma Warnings (Off, "*non-portable and version-dependent");
with System.Soft_Links;
pragma Warnings (On, "*is an internal GNAT unit");
pragma Warnings (On, "*non-portable and version-dependent");

package body Test_Aborts is
   use type Ada.Task_Identification.Task_Id;
   use type System.Soft_Links.No_Param_Proc;

   Original : System.Soft_Links.No_Param_Proc;
   Target : Ada.Task_Identification.Task_Id;
   Left : Natural := 0 with Atomic;

   procedure Undefer is
   begin
      if Left > 0 and then Ada.Task_Identification.Current_Task = Target then
         Left := Left - 1;
         if Left = 0 then
            --  It ends in Original.
            Ada.Task_Identification.Abort_Task (Target);
         end if;
      end if;
      Original.all;
   end Undefer;

   procedure Abort_At (Number : Positive) is
   begin
      if Original = null then
         Original := System.Soft_Links.Abort_Undefer;
         System.Soft_Links.Abort_Undefer := Undefer'Access;
      end if;
      Target := Ada.Task_Identification.Current_Task;
      Left := Number;
   end Abort_At;

   procedure Stop is
   begin
      Left := 0;
   end Stop;
end Test_Aborts;
