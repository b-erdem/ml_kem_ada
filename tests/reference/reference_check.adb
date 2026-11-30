with Ada.Command_Line;
with Interfaces.C;
with Reference_Cases;
procedure Reference_Check is
   use type Interfaces.C.int;
   procedure Measure (Pairs : Interfaces.C.int)
     with Import, Convention => C, External_Name => "measure";
   Pairs : Interfaces.C.int := 15_000;
begin
   if Ada.Command_Line.Argument_Count > 0 then
      Pairs := Interfaces.C.int'Value (Ada.Command_Line.Argument (1));
   end if;
   if Pairs < 0 or Pairs = 1 then
      raise Constraint_Error with "use zero for stack only, or at least two pairs";
   end if;
   Reference_Cases.Prepare;
   Measure (Pairs);
end Reference_Check;
