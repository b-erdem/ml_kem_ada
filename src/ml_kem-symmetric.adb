with SHA3.Wipe;

package body ML_KEM.Symmetric is
   pragma SPARK_Mode (On);

   procedure Hash_G (Data : Byte_Array; Result : out Byte_Array_64) is
   begin
      SHA3.SHA3_512 (SHA3.Byte_Array (Data), SHA3.Byte_Array_64 (Result));
   end Hash_G;

   procedure Hash_H (Data : Byte_Array; Result : out Byte_Array_32) is
   begin
      SHA3.SHA3_256 (SHA3.Byte_Array (Data), SHA3.Byte_Array_32 (Result));
   end Hash_H;

   procedure PRF
     (Seed   : Byte_Array_32;
      Nonce  : U8;
      Result : out Byte_Array)
   is
      Nonce_Data : SHA3.Byte_Array (0 .. 32) := [others => 0];
   begin
      Nonce_Data (0 .. 31) := SHA3.Byte_Array (Seed);
      Nonce_Data (32) := Nonce;
      SHA3.SHAKE256 (Nonce_Data, SHA3.Byte_Array (Result));
      pragma Warnings (Off, """*"" is set by ""*"" but not used after the call");
      pragma Warnings (Off, "statement has no effect");
      SHA3.Wipe.Wipe_Byte_Array (Nonce_Data);
      pragma Warnings (On, """*"" is set by ""*"" but not used after the call");
      pragma Warnings (On, "statement has no effect");
   end PRF;

   procedure XOF_Absorb
      (S      : out SHA3.Sponge_State;
       Seed   : Byte_Array_32;
       X, Y   : U8)
   is
      Data : SHA3.Byte_Array (0 .. 33) := [others => 0];
   begin
      for I in 0 .. 31 loop
         pragma Loop_Invariant
           (for all J in 0 .. I - 1 => Data (J) = SHA3.U8 (Seed (J)));
         Data (I) := SHA3.U8 (Seed (I));
      end loop;
      Data (32) := SHA3.U8 (X);
      Data (33) := SHA3.U8 (Y);
      SHA3.Init (S, SHA3.SHAKE128_Rate, SHA3.SHAKE_Domain);
      SHA3.Absorb (S, Data);
   end XOF_Absorb;

   procedure XOF_Squeeze
     (S      : in out SHA3.Sponge_State;
      Result : out Byte_Array)
   is
   begin
      SHA3.Squeeze (S, SHA3.Byte_Array (Result));
   end XOF_Squeeze;

end ML_KEM.Symmetric;
