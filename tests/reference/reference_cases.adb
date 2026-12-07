with ML_KEM.KEM;
package body Reference_Cases is
   use ML_KEM;
   use type U8;
   use type Interfaces.C.int;
   Seed : constant Byte_Array_64 := [others => 42];
   M : constant Byte_Array_32 := [others => 7];
   PK : Byte_Array (0 .. PK_Bytes - 1);
   SK : Byte_Array (0 .. SK_Bytes - 1);
   CT : Byte_Array (0 .. CT_Bytes - 1);
   Key, Result : Byte_Array_32;
   Original : U8;

   procedure Keygen is
   begin
      KEM.KeyGen (PK, SK, Seed);
   end Keygen;

   procedure Encap is
   begin
      KEM.Encapsulate (CT, Key, PK, M);
   end Encap;

   procedure Decap is
   begin
      KEM.Decapsulate (Result, CT, SK);
   end Decap;

   procedure Cache_Sample is
   begin
      Decap;
   end Cache_Sample;

   procedure Select_Class (Modified : Interfaces.C.int) is
   begin
      CT (CT'Last) := Original xor U8 (Modified);
   end Select_Class;

   procedure Prepare is
   begin
      Keygen;
      Encap;
      Original := CT (CT'Last);
      Decap;
      if Result /= Key then
         raise Program_Error with "reference encapsulation failed";
      end if;
      Select_Class (1);
      Decap;
      if Result = Key then
         raise Program_Error with "reference rejection failed";
      end if;
      Select_Class (0);
   end Prepare;
end Reference_Cases;
