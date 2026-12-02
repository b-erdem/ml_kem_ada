with Interfaces;

package ML_KEM.KEM is

   pragma Pure;
   pragma SPARK_Mode;

   use type Interfaces.Unsigned_8;

   --  All five operations propagate ML_KEM.Sampling_Error on the public
   --  matrix sampling limit. Discard any outputs on exceptional return.
   --  An invalid ciphertext under a checked key still uses implicit rejection.
   procedure KeyGen
     (PK   : out Byte_Array;
      SK   : out Byte_Array;
      Seed : Byte_Array_64)
     with
       Exceptional_Cases => (Sampling_Error => True),
       Pre  => PK'First = 0 and then SK'First = 0
               and then PK'Length = PK_Bytes
               and then SK'Length = SK_Bytes;
   --  (The former postcondition "every PK byte <= 255" was vacuous
   --  for a byte type and has been removed; KeyGen's guarantees are
   --  memory/arithmetic safety and full initialization of PK and SK,
   --  both proved.  Functional conformance is validated against
   --  test vectors.)

   --  FIPS 203 §7.2 input check for the encapsulation key.
   --  Returns True iff PK has the correct length and every decoded
   --  polynomial coefficient is < Q. Runs in constant time over the
   --  whole PK byte string regardless of where the first invalid
   --  coefficient (if any) is located, so the rejection decision
   --  does not leak position information about a malformed PK to a
   --  timing observer.
   function Valid_Encaps_Key (PK : Byte_Array) return Boolean
     with Pre => PK'First = 0,
          Post => (if Valid_Encaps_Key'Result then PK'Length = PK_Bytes);

   procedure Encapsulate
     (CT : out Byte_Array;
      SS : out Byte_Array_32;
      PK : Byte_Array;
      M  : Byte_Array_32)
     with
       Exceptional_Cases => (Sampling_Error => True),
       Pre  => PK'First = 0 and then CT'First = 0
               and then PK'Length = PK_Bytes
               and then CT'Length = CT_Bytes;

   --  FIPS 203 §7.2-conforming Encapsulate: validates the public-key
   --  modulus before encrypting. On a malformed PK (wrong length or
   --  any decoded coefficient ≥ Q), the procedure sets `Ok` to False
   --  and zeroes CT and SS without invoking the IndCPA path. The
   --  validity check itself runs in constant time (see
   --  `Valid_Encaps_Key`); the only timing observable to an attacker
   --  is whether the IndCPA encrypt path executed at all, which the
   --  attacker can already learn from the validity outcome they sent.
   --
   --  Callers receiving PK from untrusted sources should prefer this
   --  over the unchecked `Encapsulate` above. The unchecked variant
   --  is retained for back-compatibility with v0.1.x deployments.
   procedure Encapsulate_Checked
     (CT : out Byte_Array;
      SS : out Byte_Array_32;
      Ok : out Boolean;
      PK : Byte_Array;
      M  : Byte_Array_32)
     with
       Exceptional_Cases => (Sampling_Error => True),
       Pre  => PK'First = 0 and then CT'First = 0
               and then CT'Length = CT_Bytes;

   --  Imported keys must pass the section 7.3 length and hash checks
   --  before use. A caller may cache this check for an immutable key.
   function Valid_Decaps_Key (SK : Byte_Array) return Boolean
     with Pre => SK'First = 0,
          Post => (if Valid_Decaps_Key'Result then SK'Length = SK_Bytes);

   --  Internal decapsulation for a previously checked key and sized CT.
   procedure Decapsulate
     (SS : out Byte_Array_32;
      CT : Byte_Array;
      SK : Byte_Array)
     with
       Exceptional_Cases => (Sampling_Error => True),
       Pre  => SK'First = 0 and then CT'First = 0
               and then SK'Length = SK_Bytes
               and then CT'Length = CT_Bytes;

   --  Ok reports only input length and key integrity. Every correctly
   --  sized ciphertext with a checked key returns Ok = True on normal return, including
   --  implicit rejection. Invalid inputs return a zeroed SS and Ok = False.
   procedure Decapsulate_Checked
     (SS : out Byte_Array_32; Ok : out Boolean; CT, SK : Byte_Array)
     with Exceptional_Cases => (Sampling_Error => True),
       Pre => SK'First = 0 and then CT'First = 0;

end ML_KEM.KEM;
