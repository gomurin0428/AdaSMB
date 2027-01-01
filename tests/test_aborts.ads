--  Aborts a task at a chosen place. An abort takes effect only where the
--  run-time lets it: after the finalization of an object, for example. GNAT
--  calls System.Soft_Links.Abort_Undefer at each such place, and this package
--  puts a procedure of its own there.
package Test_Aborts is
   --  Aborts the calling task at the Number-th such place after this.
   procedure Abort_At (Number : Positive);
   --  The task is not aborted any more.
   procedure Stop;
end Test_Aborts;
