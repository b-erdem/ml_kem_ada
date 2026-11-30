with Interfaces.C;
package Reference_Cases is
   procedure Prepare;
   procedure Keygen with Export, Convention => C, External_Name => "probe_keygen";
   procedure Encap with Export, Convention => C, External_Name => "probe_encap";
   procedure Decap with Export, Convention => C, External_Name => "probe_decap";
   procedure Select_Class (Modified : Interfaces.C.int)
     with Export, Convention => C, External_Name => "probe_select";
end Reference_Cases;
