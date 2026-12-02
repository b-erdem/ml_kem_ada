with Ada.Exceptions;
with Ada.Command_Line;
with Ada.Text_IO;
with ML_KEM.IndCPA;
with ML_KEM.KEM;
with ML_KEM.Symmetric;

procedure Check_Boundary is
   use ML_KEM;
   PK : Byte_Array (0 .. PK_Bytes - 1);
   SK : Byte_Array (0 .. SK_Bytes - 1);
   CT : Byte_Array (0 .. CT_Bytes - 1);
   Seed : constant Byte_Array_64 := [others => 73];
   M : constant Byte_Array_32 := [others => 5];
   SS : Byte_Array_32;
   Ok : Boolean;
   type Operation is (PKE_KeyGen, PKE_Encrypt, KeyGen, Encap, Checked_Encap, Decap, Checked_Decap);
   Expect_Failure : constant Boolean := Ada.Command_Line.Argument (1) = "stall";
begin
   for Op in Operation loop
      --  Set up independently valid inputs for every call, including the
      --  embedded public-key hash needed for checked decapsulation.
      PK := [others => 0];
      SK := [others => 0];
      CT := [others => 0];
      Symmetric.Hash_H (PK, Byte_Array_32 (SK (Indcpa_SK_Bytes + PK_Bytes .. SK_Bytes - 33)));
      begin
         case Op is
            when PKE_KeyGen => IndCPA.KeyGen (PK, SK (0 .. Indcpa_SK_Bytes - 1), M);
            when PKE_Encrypt => IndCPA.Encrypt (CT, PK, M, M);
            when KeyGen => KEM.KeyGen (PK, SK, Seed);
            when Encap => KEM.Encapsulate (CT, SS, PK, M);
            when Checked_Encap =>
               KEM.Encapsulate_Checked (CT, SS, Ok, PK, M);
               if not Ok then
                  raise Program_Error with "valid encapsulation input rejected";
               end if;
            when Decap => KEM.Decapsulate (SS, CT, SK);
            when Checked_Decap =>
               KEM.Decapsulate_Checked (SS, Ok, CT, SK);
               if not Ok then
                  raise Program_Error with "valid decapsulation input rejected";
               end if;
         end case;
         if Expect_Failure then
            raise Program_Error with Op'Image & " returned a partial result";
         end if;
      exception
         when E : Sampling_Error =>
            if not Expect_Failure
              or else Ada.Exceptions.Exception_Message (E) /= "ML-KEM matrix sampling limit exhausted"
            then
               raise;
            end if;
      end;
   end loop;
   Ada.Text_IO.Put_Line ("Seven sampler boundary checks passed (" & Ada.Command_Line.Argument (1) & ")");
end Check_Boundary;
