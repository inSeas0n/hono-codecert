/-
  VerifyAxioms — Pure-Init Lean 4.37.0 Exhaustive Axiom Audit
  Pins all 103 public project-owned theorems (94 zero-axiom `[]`, 9 `[propext]`,
  0 `sorryAx`, 0 `Classical.choice`, 0 `Quot.sound`, 0 `native_decide`).
-/
import HonoCodeCert

/-- info: 'HonoCodeCert.BugInjection.all_ten_reversions_disproved' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.all_ten_reversions_disproved

/-- info: 'HonoCodeCert.BugInjection.Historical.H1.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H1.buggy_not_safe

/-- info: 'HonoCodeCert.BugInjection.Historical.H1.buggy_not_forall_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H1.buggy_not_forall_safe

/-- info: 'HonoCodeCert.BugInjection.Historical.H1.buggy_proto_param_pollutes' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H1.buggy_proto_param_pollutes

/-- info: 'HonoCodeCert.BugInjection.Historical.H1.clean_accepts_benign' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H1.clean_accepts_benign

/-- info: 'HonoCodeCert.BugInjection.Historical.H1.clean_rejects_proto_method_witness' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H1.clean_rejects_proto_method_witness

/-- info: 'HonoCodeCert.BugInjection.Historical.H1.clean_ne_buggy_h1' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H1.clean_ne_buggy_h1

/-- info: 'HonoCodeCert.BugInjection.Historical.H2.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H2.buggy_not_safe

/-- info: 'HonoCodeCert.BugInjection.Historical.H2.buggy_not_forall_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H2.buggy_not_forall_safe

/-- info: 'HonoCodeCert.BugInjection.Historical.H2.buggy_drops_admin_segment' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H2.buggy_drops_admin_segment

/-- info: 'HonoCodeCert.BugInjection.Historical.H2.clean_preserves_schemeless_path' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H2.clean_preserves_schemeless_path

/-- info: 'HonoCodeCert.BugInjection.Historical.H2.clean_ne_buggy_h2' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H2.clean_ne_buggy_h2

/-- info: 'HonoCodeCert.BugInjection.Historical.H3.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H3.buggy_not_safe

/-- info: 'HonoCodeCert.BugInjection.Historical.H3.buggy_empty_wildcard_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H3.buggy_empty_wildcard_not_safe

/-- info: 'HonoCodeCert.BugInjection.Historical.H3.buggy_linear_longer_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H3.buggy_linear_longer_not_safe

/-- info: 'HonoCodeCert.BugInjection.Historical.H3.buggy_not_forall_equiv' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H3.buggy_not_forall_equiv

/-- info: 'HonoCodeCert.BugInjection.Historical.H3.clean_matches_trailing_slash' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H3.clean_matches_trailing_slash

/-- info: 'HonoCodeCert.BugInjection.Historical.H3.clean_ne_buggy_trie_h3' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H3.clean_ne_buggy_trie_h3

/-- info: 'HonoCodeCert.BugInjection.Historical.H3.clean_ne_buggy_linear_h3' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H3.clean_ne_buggy_linear_h3

/-- info: 'HonoCodeCert.BugInjection.Historical.H4.buggy_not_safe' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H4.buggy_not_safe

/-- info: 'HonoCodeCert.BugInjection.Historical.H4.buggy_rewrite_escape_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H4.buggy_rewrite_escape_not_safe

/-- info: 'HonoCodeCert.BugInjection.Historical.H4.buggy_not_forall_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H4.buggy_not_forall_safe

/-- info: 'HonoCodeCert.BugInjection.Historical.H4.clean_serves_benign_literal_percent' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H4.clean_serves_benign_literal_percent

/-- info: 'HonoCodeCert.BugInjection.Historical.H4.clean_ne_buggy_h4' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H4.clean_ne_buggy_h4

/-- info: 'HonoCodeCert.BugInjection.Historical.H5.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H5.buggy_not_safe

/-- info: 'HonoCodeCert.BugInjection.Historical.H5.buggy_steps_exceed_linear_budget' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H5.buggy_steps_exceed_linear_budget

/-- info: 'HonoCodeCert.BugInjection.Historical.H5.buggy_not_forall_linear' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H5.buggy_not_forall_linear

/-- info: 'HonoCodeCert.BugInjection.Historical.H5.clean_accepts_benign_json' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H5.clean_accepts_benign_json

/-- info: 'HonoCodeCert.BugInjection.Historical.H5.clean_ne_buggy_h5' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H5.clean_ne_buggy_h5

/-- info: 'HonoCodeCert.BugInjection.Historical.H6.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H6.buggy_not_safe

/-- info: 'HonoCodeCert.BugInjection.Historical.H6.buggy_violates_tier1_buf_bound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H6.buggy_violates_tier1_buf_bound

/-- info: 'HonoCodeCert.BugInjection.Historical.H6.clean_coalesces_tiny_chunks' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H6.clean_coalesces_tiny_chunks

/-- info: 'HonoCodeCert.BugInjection.Historical.H6.clean_and_buggy_separate_h6' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H6.clean_and_buggy_separate_h6

/-- info: 'HonoCodeCert.BugInjection.Historical.H6.buggy_reaches_multi_chunk_retention' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H6.buggy_reaches_multi_chunk_retention

/-- info: 'HonoCodeCert.BugInjection.Historical.H7.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H7.buggy_not_safe

/-- info: 'HonoCodeCert.BugInjection.Historical.H7.buggy_options_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H7.buggy_options_not_safe

/-- info: 'HonoCodeCert.BugInjection.Historical.H7.clean_allows_post_override_and_cancels_head' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H7.clean_allows_post_override_and_cancels_head

/-- info: 'HonoCodeCert.BugInjection.Historical.H7.clean_and_buggy_separate_h7' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H7.clean_and_buggy_separate_h7

/-- info: 'HonoCodeCert.BugInjection.Historical.H7.buggy_reaches_head_leak' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H7.buggy_reaches_head_leak

/-- info: 'HonoCodeCert.BugInjection.Historical.H7.buggy_reaches_options_override' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H7.buggy_reaches_options_override

/-- info: 'HonoCodeCert.BugInjection.Historical.H8.buggy_accepts_malleable_b64' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H8.buggy_accepts_malleable_b64

/-- info: 'HonoCodeCert.BugInjection.Historical.H8.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H8.buggy_not_safe

/-- info: 'HonoCodeCert.BugInjection.Historical.H8.buggy_leaves_nonce_unescaped' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H8.buggy_leaves_nonce_unescaped

/-- info: 'HonoCodeCert.BugInjection.Historical.H8.buggy_not_forall_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H8.buggy_not_forall_safe

/-- info: 'HonoCodeCert.BugInjection.Historical.H8.clean_accepts_canonical_and_rejects_malleable' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H8.clean_accepts_canonical_and_rejects_malleable

/-- info: 'HonoCodeCert.BugInjection.Historical.H8.clean_ne_buggy_h8' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Historical.H8.clean_ne_buggy_h8

/-- info: 'HonoCodeCert.BugInjection.Mutants.M1.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Mutants.M1.buggy_not_safe

/-- info: 'HonoCodeCert.BugInjection.Mutants.M1.mutant_not_forall_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Mutants.M1.mutant_not_forall_safe

/-- info: 'HonoCodeCert.BugInjection.Mutants.M1.clean_rejects_linear_proto_param' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Mutants.M1.clean_rejects_linear_proto_param

/-- info: 'HonoCodeCert.BugInjection.Mutants.M1.clean_ne_mutant_m1' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Mutants.M1.clean_ne_mutant_m1

/-- info: 'HonoCodeCert.BugInjection.Mutants.M2.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Mutants.M2.buggy_not_safe

/-- info: 'HonoCodeCert.BugInjection.Mutants.M2.mutant_violates_tier1_limit' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Mutants.M2.mutant_violates_tier1_limit

/-- info: 'HonoCodeCert.BugInjection.Mutants.M2.clean_rejects_chunked_overflow' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Mutants.M2.clean_rejects_chunked_overflow

/-- info: 'HonoCodeCert.BugInjection.Mutants.M2.clean_and_mutant_separate_m2' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Mutants.M2.clean_and_mutant_separate_m2

/-- info: 'HonoCodeCert.BugInjection.Mutants.M2.mutant_reaches_overflow_accept' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.BugInjection.Mutants.M2.mutant_reaches_overflow_accept

/-- info: 'HonoCodeCert.Proofs.Compositional.hn09_hono_four_pillar_crown' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.Compositional.hn09_hono_four_pillar_crown

/-- info: 'HonoCodeCert.Proofs.Compositional.hn10_dual_tcb_dominance' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.Compositional.hn10_dual_tcb_dominance

/-- info: 'HonoCodeCert.Proofs.Compositional.hn10_anti_goodhart_gaming_refuted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.Compositional.hn10_anti_goodhart_gaming_refuted

/-- info: 'HonoCodeCert.Proofs.Compositional.pairwise_witness_slots_disjoint' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.Compositional.pairwise_witness_slots_disjoint

/-- info: 'HonoCodeCert.Proofs.Compositional.batch_pillar_flags_all_ok' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.Compositional.batch_pillar_flags_all_ok

/-- info: 'HonoCodeCert.Proofs.Compositional.path_prefix_slice_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.Compositional.path_prefix_slice_safe

/-- info: 'HonoCodeCert.Proofs.Compositional.parity_rows_exact_agreement' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.Compositional.parity_rows_exact_agreement

/-- info: 'HonoCodeCert.Proofs.Compositional.all_bug_slots_verified' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.Compositional.all_bug_slots_verified

/-- info: 'HonoCodeCert.Proofs.P4.h7_clean_step_preserves_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P4.h7_clean_step_preserves_safe

/-- info: 'HonoCodeCert.Proofs.P4.h7_safe_implies_no_violation' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P4.h7_safe_implies_no_violation

/-- info: 'HonoCodeCert.Proofs.P4.h7_clean_obs_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P4.h7_clean_obs_safe

/-- info: 'HonoCodeCert.Proofs.P4.h7_clean_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P4.h7_clean_satisfies_spec

/-- info: 'HonoCodeCert.Proofs.P4.hcHasHtmlSpecial_append' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P4.hcHasHtmlSpecial_append

/-- info: 'HonoCodeCert.Proofs.P4.hcEscapeHtmlBytes_no_special' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P4.hcEscapeHtmlBytes_no_special

/-- info: 'HonoCodeCert.Proofs.P4.h8_clean_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P4.h8_clean_satisfies_spec

/-- info: 'HonoCodeCert.Proofs.P4.h8_noncanonical_b64_rejected' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P4.h8_noncanonical_b64_rejected

/-- info: 'HonoCodeCert.Proofs.P4.h8_crypto_prim_nist_anchored' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P4.h8_crypto_prim_nist_anchored

/-- info: 'HonoCodeCert.Proofs.P1.hcNatListEq_refl' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P1.hcNatListEq_refl

/-- info: 'HonoCodeCert.Proofs.P1.hcNatListEq_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P1.hcNatListEq_sound

/-- info: 'HonoCodeCert.Proofs.P1.h1_clean_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P1.h1_clean_satisfies_spec

/-- info: 'HonoCodeCert.Proofs.P1.h1_rejects_proto_method' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P1.h1_rejects_proto_method

/-- info: 'HonoCodeCert.Proofs.P1.h1_rejects_proto_param' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P1.h1_rejects_proto_param

/-- info: 'HonoCodeCert.Proofs.P1.h1_rejects_regex_backref' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P1.h1_rejects_regex_backref

/-- info: 'HonoCodeCert.Proofs.P1.hcStripSingleTrailingWildcard_exact' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P1.hcStripSingleTrailingWildcard_exact

/-- info: 'HonoCodeCert.Proofs.P1.hcGetPathClean_preserves_schemeless' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P1.hcGetPathClean_preserves_schemeless

/-- info: 'HonoCodeCert.Proofs.P1.h2_clean_satisfies_spec' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P1.h2_clean_satisfies_spec

/-- info: 'HonoCodeCert.Proofs.P1.h2_mounted_allowed_no_traversal' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P1.h2_mounted_allowed_no_traversal

/-- info: 'HonoCodeCert.Proofs.P2.h3_trie_eq_canonical' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P2.h3_trie_eq_canonical

/-- info: 'HonoCodeCert.Proofs.P2.h3_linear_eq_canonical' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P2.h3_linear_eq_canonical

/-- info: 'HonoCodeCert.Proofs.P2.h3_trie_eq_linear' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P2.h3_trie_eq_linear

/-- info: 'HonoCodeCert.Proofs.P2.h3_clean_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P2.h3_clean_satisfies_spec

/-- info: 'HonoCodeCert.Proofs.P2.h3_middle_wildcard_rejects_empty' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P2.h3_middle_wildcard_rejects_empty

/-- info: 'HonoCodeCert.Proofs.P2.h4_clean_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P2.h4_clean_satisfies_spec

/-- info: 'HonoCodeCert.Proofs.P2.h4_served_confined_under_root' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P2.h4_served_confined_under_root

/-- info: 'HonoCodeCert.Proofs.P2.h4_rejects_nonliteral_percent' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P2.h4_rejects_nonliteral_percent

/-- info: 'HonoCodeCert.Proofs.P3.hc_linear_quote_bound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P3.hc_linear_quote_bound

/-- info: 'HonoCodeCert.Proofs.P3.h5_clean_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P3.h5_clean_satisfies_spec

/-- info: 'HonoCodeCert.Proofs.P3.h5_multi_media_rejected' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P3.h5_multi_media_rejected

/-- info: 'HonoCodeCert.Proofs.P3.h6_clean_step_preserves_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P3.h6_clean_step_preserves_spec

/-- info: 'HonoCodeCert.Proofs.P3.h6_spec_implies_no_violation' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P3.h6_spec_implies_no_violation

/-- info: 'HonoCodeCert.Proofs.P3.h6_clean_obs_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P3.h6_clean_obs_safe

/-- info: 'HonoCodeCert.Proofs.P3.h6_clean_reachable_satisfies_spec' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P3.h6_clean_reachable_satisfies_spec

/-- info: 'HonoCodeCert.Proofs.P3.h6_clean_step_received_mono' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P3.h6_clean_step_received_mono

/-- info: 'HonoCodeCert.Proofs.P3.h6_clean_received_epoch_mono' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P3.h6_clean_received_epoch_mono

/-- info: 'HonoCodeCert.Proofs.P3.hcRunBodyLimitCleanAux_preserves_spec' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P3.hcRunBodyLimitCleanAux_preserves_spec

/-- info: 'HonoCodeCert.Proofs.P3.h6_exec_clean_satisfies_spec' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Proofs.P3.h6_exec_clean_satisfies_spec

/-- info: 'HonoCodeCert.Spec.VectorSchema.vector_bool_encoding_canonical' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Spec.VectorSchema.vector_bool_encoding_canonical

/-- info: 'HonoCodeCert.Spec.VectorSchema.schemaTagDigest_length' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms HonoCodeCert.Spec.VectorSchema.schemaTagDigest_length
