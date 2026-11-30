package body ML_KEM.Reduce is
   pragma SPARK_Mode (On);

   V_Barrett : constant := 20159;

   function Montgomery_Reduce (A : I32) return I16 is
      Low  : constant U16 := U16 (A mod 2**16) * Q_Inv;
      T    : constant I32 := I32 (Low xor 16#8000#) - 2**15;
   begin
      --  Q * Q_Inv = 1 modulo 2**16, so the division is exact.
      return I16 ((A - T * Q) / 2**16);
   end Montgomery_Reduce;

   function Barrett_Reduce (A : I16) return I16 is
      Scale : constant := 2**26;
      --  Add an integral number of scales to keep the numerator
      --  nonnegative. Integer division then gives floor for every input.
      Bias  : constant := 16;
      R     : constant I32 := V_Barrett * I32 (A) + Scale / 2;
      T     : constant I32 := (R + Bias * Scale) / Scale - Bias;
   begin
      return I16 (I32 (A) - T * Q);
   end Barrett_Reduce;

   function FqMul (A, B : I16) return I16 is
   begin
      return Montgomery_Reduce (I32 (A) * I32 (B));
   end FqMul;

end ML_KEM.Reduce;
