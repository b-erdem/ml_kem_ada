with Ada.Command_Line;
with Ada.Text_IO; use Ada.Text_IO;
with ML_KEM; use ML_KEM;
with ML_KEM.KEM;

procedure Test_ACVP is
   --  tests/acvp.py supplies one operation and its public vector fields,
   --  each on its own line. A field with an unexpected length fails the run.
   type Operation is (KeyGen, Encapsulation, Decapsulation,
                      EncapsulationKeyCheck, DecapsulationKeyCheck);

   procedure Read_Hex (Value : out Byte_Array) is
      Line : constant String := Get_Line;
      Pos  : Natural := Line'First;
   begin
      if Line'Length /= 2 * Value'Length then
         raise Constraint_Error with "unexpected ACVP field size";
      end if;
      for I in Value'Range loop
         Value (I) := U8'Value ("16#" & Line (Pos .. Pos + 1) & "#");
         Pos := Pos + 2;
      end loop;
   end Read_Hex;

   PK, Expected_PK : Byte_Array (0 .. PK_Bytes - 1);
   SK, Expected_SK : Byte_Array (0 .. SK_Bytes - 1);
   CT, Expected_CT : Byte_Array (0 .. CT_Bytes - 1);
   SS, Expected_SS, M : Byte_Array_32;
   Seed : Byte_Array_64;
   Ok, Passed : Boolean;
   Count : Natural := 0;
begin
   while not End_Of_File loop
      declare
         Op : constant Operation := Operation'Value (Get_Line);
         Id : constant String := Get_Line;
      begin
         case Op is
            when KeyGen =>
               Read_Hex (Seed);
               Read_Hex (Expected_PK);
               Read_Hex (Expected_SK);
               KEM.KeyGen (PK, SK, Seed);
               Passed := PK = Expected_PK and SK = Expected_SK;
            when Encapsulation =>
               Read_Hex (PK);
               Read_Hex (M);
               Read_Hex (Expected_CT);
               Read_Hex (Expected_SS);
               KEM.Encapsulate_Checked (CT, SS, Ok, PK, M);
               Passed := Ok and CT = Expected_CT and SS = Expected_SS;
            when Decapsulation =>
               Read_Hex (SK);
               Read_Hex (CT);
               Read_Hex (Expected_SS);
               KEM.Decapsulate_Checked (SS, Ok, CT, SK);
               Passed := Ok and SS = Expected_SS;
            when EncapsulationKeyCheck =>
               Read_Hex (PK);
               Passed := KEM.Valid_Encaps_Key (PK) = Boolean'Value (Get_Line);
            when DecapsulationKeyCheck =>
               Read_Hex (SK);
               Passed := KEM.Valid_Decaps_Key (SK) = Boolean'Value (Get_Line);
         end case;
         if not Passed then
            Put_Line (Standard_Error, Op'Image & " tcId " & Id & " failed");
            Ada.Command_Line.Set_Exit_Status (Ada.Command_Line.Failure);
         end if;
         Count := Count + 1;
      end;
   end loop;
   Put_Line ("ACVP cases checked:" & Count'Image);
end Test_ACVP;
