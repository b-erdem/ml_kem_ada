--  Test-only substitute. One coefficient per block makes the final
--  iteration observable at the real 256-block production limit.
package body ML_KEM.Sampling is
   procedure RejUniform
     (Buf : Byte_Array; Buf_Len : Natural; R : in out Polynomial; R_Len : in out Natural)
   is
      pragma Unreferenced (Buf_Len);
#if Mode = "last" then
      Limit : constant := N;
#else
      Limit : constant := N - 1;
#end if;
   begin
      if R_Len < Limit then
         R (R_Len) := I16 (Buf (0)) + 1;
         R_Len := R_Len + 1;
      end if;
   end RejUniform;
end ML_KEM.Sampling;
