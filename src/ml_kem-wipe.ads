--  Memory wiping for sensitive intermediate data.
--
--  At the end of each top-level operation (KeyGen / Encapsulate /
--  Decapsulate), any local variable that contained a portion of the
--  secret seed, the recovered shared secret, or an intermediate
--  polynomial derived from secret material should be overwritten
--  with zero before going out of scope. The Wipe procedures below
--  do that.
--
--  GNAT's GCC noipa attribute keeps the clearing call opaque to
--  interprocedural optimization, including when compiling with LTO.
--  Inspect the emitted code for the actual deployment toolchain.

package ML_KEM.Wipe is

   pragma Pure;
   pragma SPARK_Mode;

   procedure Wipe_Byte_Array (X : in out Byte_Array)
     with Inline => False,
          Always_Terminates => True,
          Post => (for all I in X'Range => X (I) = 0);
   pragma Machine_Attribute (Wipe_Byte_Array, "noipa");

   type Compression_Group is array (0 .. 7) of U16;
   --  Explicit aliasing requires by-reference passing even for this small array.
   procedure Wipe_Group (X : aliased in out Compression_Group)
     with Always_Terminates,
          Post => (for all V of X => V = 0);
   pragma Machine_Attribute (Wipe_Group, "noipa");

   procedure Wipe_Polynomial (X : in out Polynomial)
     with Inline => False,
          Always_Terminates => True,
          Post => (for all I in X'Range => X (I) = 0);
   pragma Machine_Attribute (Wipe_Polynomial, "noipa");

   procedure Wipe_Poly_Vector (X : in out Poly_Vector)
     with Inline => False,
          Always_Terminates => True,
          Post => (for all I in X'Range =>
                     (for all J in X (I)'Range => X (I) (J) = 0));
   pragma Machine_Attribute (Wipe_Poly_Vector, "noipa");

end ML_KEM.Wipe;
