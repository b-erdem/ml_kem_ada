with SHA3.Wipe;
with ML_KEM.Poly;
with ML_KEM.PolyVec;
with ML_KEM.NTT;
with ML_KEM.Serialize;
with ML_KEM.CBD;
with ML_KEM.Sampling;
with ML_KEM.Symmetric;
with ML_KEM.Wipe;

package body ML_KEM.IndCPA is
   pragma SPARK_Mode (On);

   Sampling_Error_Message : constant String := "ML-KEM matrix sampling limit exhausted";

   procedure Sample_Entry
     (P : out Polynomial; Seed : Byte_Array_32; X, Y : U8; Complete : out Boolean)
     with Post => (for all I in P'Range => P (I) in 0 .. Q - 1)
   is
      State : SHA3.Sponge_State;
      Buf   : Byte_Array (0 .. Symmetric.XOF_Rate - 1);
      Idx   : Natural := 0;
   begin
      P := [others => 0];
      Symmetric.XOF_Absorb (State, Seed, X, Y);
      --  56 three-byte draws per block, 14,336 draws per entry.
      for Block in 1 .. 256 loop
         pragma Loop_Invariant (Idx <= N);
         pragma Loop_Invariant (State.Byte_Pos < State.Rate);
         pragma Loop_Invariant (State.Rate < SHA3.State_Bytes);
         pragma Loop_Invariant (for all K in 0 .. Idx - 1 => P (K) in 0 .. Q - 1);
         pragma Loop_Invariant (for all K in Idx .. N - 1 => P (K) = 0);
         Symmetric.XOF_Squeeze (State, Buf);
         Sampling.RejUniform (Buf, Buf'Length, P, Idx);
         exit when Idx = N;
      end loop;
      Complete := Idx = N;
      if not Complete then
         SHA3.Wipe.Wipe_Sponge_State (State);
         Wipe.Wipe_Byte_Array (Buf);
         Wipe.Wipe_Polynomial (P);
      end if;
   end Sample_Entry;

   --  Generate and consume one row at a time. Only the public seed and
   --  indices determine how many SHAKE128 blocks each entry consumes.
   procedure Matrix_Product
     (Product    : out Poly_Vector;
      Seed       : Byte_Array_32;
      Transposed : Boolean;
      Vector     : Poly_Vector;
      Complete   : out Boolean)
     with Pre => (for all I in Vector'Range =>
                    (for all J in 0 .. N - 1 => Vector (I) (J) in -Q_Half .. Q_Half)),
          Post => (for all I in Product'Range =>
                    (for all J in 0 .. N - 1 => Product (I) (J) in -Q_Half .. Q_Half))
                  and then (if not Complete then
                    (for all I in Product'Range => (for all J in 0 .. N - 1 => Product (I) (J) = 0)))
   is
      Row : Poly_Vector;
   begin
      Product := [others => [others => 0]];
      for I in Product'Range loop
         pragma Loop_Invariant
           (for all K in 0 .. I - 1 =>
              (for all J in 0 .. N - 1 => Product (K) (J) in -Q_Half .. Q_Half));
         Row := [others => [others => 0]];
         for J in Row'Range loop
            pragma Loop_Invariant
              (for all K in 0 .. J - 1 =>
                 (for all L in 0 .. N - 1 => Row (K) (L) in 0 .. Q - 1));
            if Transposed then
               Sample_Entry (Row (J), Seed, U8 (I), U8 (J), Complete);
            else
               Sample_Entry (Row (J), Seed, U8 (J), U8 (I), Complete);
            end if;
            if not Complete then
               Wipe.Wipe_Poly_Vector (Row);
               Wipe.Wipe_Poly_Vector (Product);
               return;
            end if;
         end loop;
         PolyVec.PolyVec_Basemul_Acc (Product (I), Row, Vector);
      end loop;
      Complete := True;
   end Matrix_Product;

    procedure Pack_PK
      (PK   : out Byte_Array;
       TP   : Poly_Vector;
       Seed : Byte_Array_32)
      with Pre => PK'First = 0
                  and then PK'Length = Indcpa_PK_Bytes
                  and then (for all I in 0 .. ML_KEM_K - 1 =>
                              (for all J in 0 .. N - 1 =>
                                 TP (I) (J) in 0 .. Q - 1))
    is
       Off : Natural := PK'First;
    begin
       PK := [others => 0];
       for I in 0 .. ML_KEM_K - 1 loop
          pragma Loop_Invariant
            (Off = PK'First + I * Poly_Bytes_12);
          pragma Loop_Invariant
            (Off + Poly_Bytes_12 - 1 <= PK'Last);
          Serialize.ByteEncode12
            (TP (I),
             Byte_Array_384 (PK (Off .. Off + Poly_Bytes_12 - 1)));
          Off := Off + Poly_Bytes_12;
       end loop;
       pragma Assert (Off + 31 <= PK'Last);
       PK (Off .. Off + 31) := Seed;
    end Pack_PK;

    procedure Unpack_PK
      (PK   : Byte_Array;
       TP   : out Poly_Vector;
       Seed : out Byte_Array_32)
      with Pre  => PK'First = 0
                   and then PK'Length = Indcpa_PK_Bytes,
           Post => (for all I in 0 .. ML_KEM_K - 1 =>
                      (for all J in 0 .. N - 1 =>
                         TP (I) (J) in 0 .. Q - 1))
    is
       Off : Natural := PK'First;
    begin
       TP := [others => [others => 0]];
       for I in 0 .. ML_KEM_K - 1 loop
          pragma Loop_Invariant
            (Off = PK'First + I * Poly_Bytes_12);
          pragma Loop_Invariant
            (Off + Poly_Bytes_12 - 1 <= PK'Last);
          pragma Loop_Invariant
            (for all K in 0 .. I - 1 =>
               (for all J in 0 .. N - 1 => TP (K) (J) in 0 .. Q - 1));
          Serialize.ByteDecode12_Mod_Q
            (Byte_Array_384 (PK (Off .. Off + Poly_Bytes_12 - 1)),
             TP (I));
          Off := Off + Poly_Bytes_12;
       end loop;
       pragma Assert (Off + 31 <= PK'Last);
       Seed := Byte_Array_32 (PK (Off .. Off + 31));
    end Unpack_PK;

    procedure Pack_SK (SK : out Byte_Array; SP : Poly_Vector)
      with Pre => SK'First = 0
                  and then SK'Length = Indcpa_SK_Bytes
                  and then (for all I in 0 .. ML_KEM_K - 1 =>
                              (for all J in 0 .. N - 1 =>
                                 SP (I) (J) in 0 .. Q - 1))
    is
       Off : Natural := SK'First;
    begin
       SK := [others => 0];
       for I in 0 .. ML_KEM_K - 1 loop
          pragma Loop_Invariant
            (Off = SK'First + I * Poly_Bytes_12);
          pragma Loop_Invariant
            (Off + Poly_Bytes_12 - 1 <= SK'Last);
          Serialize.ByteEncode12
            (SP (I),
             Byte_Array_384 (SK (Off .. Off + Poly_Bytes_12 - 1)));
          Off := Off + Poly_Bytes_12;
       end loop;
    end Pack_SK;

    procedure Unpack_SK (SK : Byte_Array; SP : out Poly_Vector)
      with Pre  => SK'First = 0
                   and then SK'Length = Indcpa_SK_Bytes,
           Post => (for all I in 0 .. ML_KEM_K - 1 =>
                      (for all J in 0 .. N - 1 =>
                         SP (I) (J) in 0 .. Q - 1))
    is
       Off : Natural := SK'First;
    begin
       SP := [others => [others => 0]];
       for I in 0 .. ML_KEM_K - 1 loop
          pragma Loop_Invariant
            (Off = SK'First + I * Poly_Bytes_12);
          pragma Loop_Invariant
            (Off + Poly_Bytes_12 - 1 <= SK'Last);
          pragma Loop_Invariant
            (for all K in 0 .. I - 1 =>
               (for all J in 0 .. N - 1 => SP (K) (J) in 0 .. Q - 1));
          Serialize.ByteDecode12_Mod_Q
            (Byte_Array_384 (SK (Off .. Off + Poly_Bytes_12 - 1)),
             SP (I));
          Off := Off + Poly_Bytes_12;
       end loop;
    end Unpack_SK;

   procedure KeyGen
      (PK   : out Byte_Array;
       SK   : out Byte_Array;
       Coin : Byte_Array_32)
   is
      Seed_Buf    : Byte_Array (0 .. 32) := [others => 0];
      Hash_Out    : Byte_Array_64;
      Public_Seed : Byte_Array_32;
      Noise_Seed  : Byte_Array_32;
      Nonce       : U8;
      Complete    : Boolean;
      SPV, EP     : Poly_Vector;
      TP          : Poly_Vector;
      --  Sized for the active parameter set: 128 bytes for Eta1 = 2,
      --  192 bytes for Eta1 = 3 (ML-KEM-512).
      PRF_Buf     : Byte_Array (0 .. ML_KEM_Eta1 * N / 4 - 1);
   begin
      PK := [others => 0];
      SK := [others => 0];
      Seed_Buf (0 .. 31) := Coin;
      Seed_Buf (32) := U8 (ML_KEM_K);
      Symmetric.Hash_G (Seed_Buf, Hash_Out);
      Public_Seed := Byte_Array_32 (Hash_Out (0 .. 31));
      Noise_Seed  := Byte_Array_32 (Hash_Out (32 .. 63));
      Nonce := 0;
      SPV := [others => [others => 0]];
      EP := [others => [others => 0]];

      --  Sample_Eta1 produces coefficients in -ML_KEM_Eta1 .. ML_KEM_Eta1.
      for I in 0 .. ML_KEM_K - 1 loop
         pragma Loop_Invariant
           (for all K in 0 .. I - 1 =>
              (for all J in 0 .. N - 1 =>
                 SPV (K) (J) in -ML_KEM_Eta1 .. ML_KEM_Eta1));
         Symmetric.PRF (Noise_Seed, Nonce, PRF_Buf);
         CBD.Sample_Eta1 (SPV (I), PRF_Buf);
         Nonce := Nonce + 1;
      end loop;
      for I in 0 .. ML_KEM_K - 1 loop
         pragma Loop_Invariant
           (for all K in 0 .. I - 1 =>
              (for all J in 0 .. N - 1 =>
                 EP (K) (J) in -ML_KEM_Eta1 .. ML_KEM_Eta1));
         pragma Loop_Invariant
           (for all K in 0 .. ML_KEM_K - 1 =>
              (for all J in 0 .. N - 1 =>
                 SPV (K) (J) in -ML_KEM_Eta1 .. ML_KEM_Eta1));
         Symmetric.PRF (Noise_Seed, Nonce, PRF_Buf);
         CBD.Sample_Eta1 (EP (I), PRF_Buf);
         Nonce := Nonce + 1;
      end loop;

      --  After PolyVec_NTT: SPV, EP coefficients in -Q_Half..Q_Half.
      PolyVec.PolyVec_NTT (SPV);
      PolyVec.PolyVec_NTT (EP);

      Matrix_Product (TP, Public_Seed, False, SPV, Complete);
      if Complete then
         for I in TP'Range loop
            pragma Loop_Invariant
              (for all P of TP => (for all X of P => X in -Q .. Q));
            Poly.Poly_ToMont (TP (I));
         end loop;
         PolyVec.PolyVec_Add (TP, EP);
         PolyVec.PolyVec_Reduce (TP);
         PolyVec.PolyVec_Freeze (TP);
         Pack_PK (PK, TP, Public_Seed);
         PolyVec.PolyVec_Freeze (SPV);
         Pack_SK (SK, SPV);
      else
         Wipe.Wipe_Byte_Array (Public_Seed);
      end if;
      --  Zeroise locals that hold or derive from the secret seed.
      --  Coin (in Seed_Buf), Hash_Out (contains Noise_Seed), Noise_Seed,
      --  PRF_Buf, SPV (the secret key polys) and EP (error vector) all
      --  reveal the long-term key. Public_Seed and TP are public.
      pragma Warnings (Off, """*"" is set by ""*"" but not used after the call");
      pragma Warnings (Off, "statement has no effect");
      Wipe.Wipe_Byte_Array (Seed_Buf);
      Wipe.Wipe_Byte_Array (Hash_Out);
      Wipe.Wipe_Byte_Array (Noise_Seed);
      Wipe.Wipe_Byte_Array (PRF_Buf);
      Wipe.Wipe_Poly_Vector (SPV);
      Wipe.Wipe_Poly_Vector (EP);
      pragma Warnings (On, """*"" is set by ""*"" but not used after the call");
      pragma Warnings (On, "statement has no effect");
      if not Complete then
         raise Sampling_Error with Sampling_Error_Message;
      end if;
   end KeyGen;

   procedure Encrypt
     (CT   : out Byte_Array;
      PK   : Byte_Array;
      Msg  : Byte_Array_32;
      Coin : Byte_Array_32)
   is
      Public_Seed : Byte_Array_32;
      Complete    : Boolean;
      SPV, EP     : Poly_Vector;
      UP          : Poly_Vector;
      V, K, E2    : Polynomial;
      TP          : Poly_Vector;
      Buf_Eta1    : Byte_Array (0 .. ML_KEM_Eta1 * N / 4 - 1);
      Buf_Eta2    : Byte_Array_128;  --  Eta2 = 2 across all sets
      Nonce       : U8;
   begin
      CT := [others => 0];
      Unpack_PK (PK, TP, Public_Seed);

      Nonce := 0;
      SPV := [others => [others => 0]];
      EP := [others => [others => 0]];

      --  y (called SPV here) sampled with Eta1.
      for I in 0 .. ML_KEM_K - 1 loop
         pragma Loop_Invariant
           (for all K in 0 .. I - 1 =>
              (for all J in 0 .. N - 1 =>
                 SPV (K) (J) in -ML_KEM_Eta1 .. ML_KEM_Eta1));
         Symmetric.PRF (Coin, Nonce, Buf_Eta1);
         CBD.Sample_Eta1 (SPV (I), Buf_Eta1);
         Nonce := Nonce + 1;
      end loop;
      --  e1 (called EP) and e2 sampled with Eta2 (= 2 always).
      for I in 0 .. ML_KEM_K - 1 loop
         pragma Loop_Invariant
           (for all K in 0 .. I - 1 =>
              (for all J in 0 .. N - 1 => EP (K) (J) in -2 .. 2));
         pragma Loop_Invariant
           (for all K in 0 .. ML_KEM_K - 1 =>
              (for all J in 0 .. N - 1 =>
                 SPV (K) (J) in -ML_KEM_Eta1 .. ML_KEM_Eta1));
         Symmetric.PRF (Coin, Nonce, Buf_Eta2);
         CBD.CBD2 (EP (I), Buf_Eta2);
         Nonce := Nonce + 1;
      end loop;
      Symmetric.PRF (Coin, Nonce, Buf_Eta2);
      CBD.CBD2 (E2, Buf_Eta2);
      --  E2 in -2..2.

      PolyVec.PolyVec_NTT (SPV);
      --  SPV now in -Q_Half..Q_Half (Barrett-reduced).

      Matrix_Product (UP, Public_Seed, True, SPV, Complete);
      if Complete then
         PolyVec.PolyVec_InvNTT (UP);
         --  InvNTT post: UP(I)(J) in -Q..Q.

         --  UP + EP fits in I16: |UP| <= Q, |EP| <= 2, sum <= Q+2 = 3331.
         PolyVec.PolyVec_Add (UP, EP);
         PolyVec.PolyVec_Reduce (UP);

         V := [others => 0];
         PolyVec.PolyVec_Basemul_Acc (V, TP, SPV);
         --  V in -Q_Half..Q_Half (Basemul_Acc post).

         NTT.InvNTT (V);
         --  V in -Q..Q (InvNTT post).

         --  V + E2 fits in I16: |V| <= Q, |E2| <= 2, sum <= Q+2.
         Poly.Poly_Add (V, E2);
         Poly.Poly_FromMsg (Msg, K);
         --  K(I) = 0 or Half_Q = 1665.

         --  V + K fits in I16: |V_after_add_E2| <= Q+2, |K| <= 1665,
         --  sum <= Q+2+1665 = 4996 < 32767.
         Poly.Poly_Add (V, K);
         Poly.Poly_Reduce (V);
         for I in UP'Range loop
            declare
               First : constant Natural := I * Poly_Bytes_Du;
               Last  : constant Natural := First + Poly_Bytes_Du - 1;
            begin
               Poly.Poly_Reduce (UP (I));
               Poly.Poly_Freeze (UP (I));
               if ML_KEM_Du = 10 then
                  Poly.Compress_Du (UP (I), Byte_Array_320 (CT (First .. Last)));
               else
                  Poly.Compress_11 (UP (I), Byte_Array_352 (CT (First .. Last)));
               end if;
            end;
         end loop;
         Poly.Poly_Freeze (V);
         if ML_KEM_Dv = 4 then
            Poly.Compress_Dv (V, Byte_Array_128 (CT (Poly_Bytes_Du * ML_KEM_K .. CT'Last)));
         else
            Poly.Compress_5 (V, Byte_Array_160 (CT (Poly_Bytes_Du * ML_KEM_K .. CT'Last)));
         end if;
         Wipe.Wipe_Polynomial (V);
         Wipe.Wipe_Polynomial (K);
      else
         Wipe.Wipe_Poly_Vector (TP);
         Wipe.Wipe_Byte_Array (Public_Seed);
      end if;
      pragma Warnings (Off, """*"" is set by ""*"" but not used after the call");
      pragma Warnings (Off, "statement has no effect");
      Wipe.Wipe_Poly_Vector (SPV);
      Wipe.Wipe_Poly_Vector (EP);
      Wipe.Wipe_Poly_Vector (UP);
      Wipe.Wipe_Polynomial (E2);
      Wipe.Wipe_Byte_Array (Buf_Eta1);
      Wipe.Wipe_Byte_Array (Buf_Eta2);
      pragma Warnings (On, """*"" is set by ""*"" but not used after the call");
      pragma Warnings (On, "statement has no effect");
      if not Complete then
         raise Sampling_Error with Sampling_Error_Message;
      end if;
    end Encrypt;

    procedure Decrypt
      (Msg : out Byte_Array_32;
       CT  : Byte_Array;
       SK  : Byte_Array)
    is
       C0  : constant Natural := CT'First;
       SP  : Poly_Vector;
       UP  : Poly_Vector;
       VP  : Polynomial;
       B   : Polynomial;
       V   : Polynomial;
    begin
       Msg := [others => 0];
       Unpack_SK (SK, SP);
       --  Algorithm 6 returns canonical residues.

       UP := [others => [others => 0]];
       for I in 0 .. ML_KEM_K - 1 loop
          pragma Loop_Invariant
            (for all K in 0 .. I - 1 =>
               (for all J in 0 .. N - 1 => UP (K) (J) in 0 .. Q - 1));
          if ML_KEM_Du = 10 then
             declare
                Tmp : constant Byte_Array_320 :=
                  Byte_Array_320
                    (CT (C0 + Poly_Bytes_Du * I
                      .. C0 + Poly_Bytes_Du * (I + 1) - 1));
             begin
                Poly.Decompress_Du (Tmp, B);
             end;
          else  --  Du = 11 (ML-KEM-1024)
             declare
                Tmp : constant Byte_Array_352 :=
                  Byte_Array_352
                    (CT (C0 + Poly_Bytes_Du * I
                      .. C0 + Poly_Bytes_Du * (I + 1) - 1));
             begin
                Poly.Decompress_11 (Tmp, B);
             end;
          end if;
          --  B in [0, Q-1] (Decompress_Du / _11 post).
          UP (I) := B;
       end loop;
       --  After loop: UP(K)(J) in [0, Q-1] for all K, J.

       if ML_KEM_Dv = 4 then
          declare
             Tmp : constant Byte_Array_128 :=
               Byte_Array_128
                 (CT (C0 + Poly_Bytes_Du * ML_KEM_K .. CT'Last));
          begin
             Poly.Decompress_Dv (Tmp, V);
          end;
       else  --  Dv = 5 (ML-KEM-1024)
          declare
             Tmp : constant Byte_Array_160 :=
               Byte_Array_160
                 (CT (C0 + Poly_Bytes_Du * ML_KEM_K .. CT'Last));
          begin
             Poly.Decompress_5 (Tmp, V);
          end;
       end if;
       --  V in [0, Q-1] (Decompress_Dv / _5 post).

       VP := [others => 0];
       PolyVec.PolyVec_NTT (UP);
       --  UP in -Q_Half..Q_Half.

       PolyVec.PolyVec_Basemul_Acc (VP, SP, UP);
       --  VP in -Q_Half..Q_Half (Basemul_Acc post).

       NTT.InvNTT (VP);
       --  VP in -Q..Q (InvNTT post).

       --  V - VP fits in I16: V in [0, Q-1], VP in [-Q, Q],
       --  so V - VP in [-Q, 2Q-1] = [-3329, 6657] < 32767.
       Poly.Poly_Sub (V, VP);
       Poly.Poly_Reduce (V);
       Poly.Poly_ToMsg (V, Msg);
       --  Zeroise locals that hold the unpacked secret key (SP),
       --  intermediate plaintext path polys (UP, VP, B, V), and the
       --  recovered message bits before they leak the IndCPA secret
       --  key or the message m'.
       pragma Warnings (Off, """*"" is set by ""*"" but not used after the call");
       pragma Warnings (Off, "statement has no effect");
       Wipe.Wipe_Poly_Vector (SP);
       Wipe.Wipe_Poly_Vector (UP);
       Wipe.Wipe_Polynomial (VP);
       Wipe.Wipe_Polynomial (B);
       Wipe.Wipe_Polynomial (V);
       pragma Warnings (On, """*"" is set by ""*"" but not used after the call");
       pragma Warnings (On, "statement has no effect");
    end Decrypt;

end ML_KEM.IndCPA;
