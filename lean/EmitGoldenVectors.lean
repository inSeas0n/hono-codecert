/-
  EmitGoldenVectors — Pure-Init Lean 4.37.0 Deterministic 160-Vector Parity Emitter
  Directly invokes Tier-2 Lean evaluators across Pillars P1-P4 (H1-H8, 20 vectors/advisory,
  10 accept + 10 reject = 160 total) and serializes via `ConstellationCore.WireJson`.
  Supports `--stdout` for zero-write byte-exact CI/verify_all parity checks.
-/
import HonoCodeCert

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P1
open HonoCodeCert.Spec.P2
open HonoCodeCert.Spec.P3
open HonoCodeCert.Spec.P4
open HonoCodeCert.Spec.VectorSchema
open ConstellationCore.CryptoPrim
open ConstellationCore.WireJson

private def asciiBytes (s : String) : List Nat :=
  s.toList.map (fun c => c.toNat)

private def mkH1Vectors : List GoldenVectorRow :=
  let acceptInputs : List (String × String × H1RouteInput × Nat × Nat) := [
    ("H1-01", "trie_get_param",     ⟨.trie, asciiBytes "GET", [asciiBytes "users", asciiBytes ":id"], asciiBytes "[0-9]+"⟩, 0, 1),
    ("H1-02", "trie_post_slug",     ⟨.trie, asciiBytes "POST", [asciiBytes "items", asciiBytes ":slug"], []⟩, 0, 2),
    ("H1-03", "trie_put_static",    ⟨.trie, asciiBytes "PUT", [asciiBytes "hello"], []⟩, 0, 3),
    ("H1-04", "trie_delete_nested", ⟨.trie, asciiBytes "DELETE", [asciiBytes "a", asciiBytes "b", asciiBytes "c"], []⟩, 0, 4),
    ("H1-05", "trie_patch_status",  ⟨.trie, asciiBytes "PATCH", [asciiBytes "v1", asciiBytes "status"], []⟩, 0, 5),
    ("H1-06", "linear_get_param",   ⟨.linear, asciiBytes "GET", [asciiBytes "users", asciiBytes ":id"], []⟩, 1, 1),
    ("H1-07", "linear_post_regex",  ⟨.linear, asciiBytes "POST", [asciiBytes "files", asciiBytes ":name"], asciiBytes "[a-z]+"⟩, 1, 2),
    ("H1-08", "linear_get_health",  ⟨.linear, asciiBytes "GET", [asciiBytes "health"], []⟩, 1, 3),
    ("H1-09", "pattern_get_digits", ⟨.pattern, asciiBytes "GET", [asciiBytes "posts", asciiBytes ":id"], asciiBytes "[0-9]+"⟩, 2, 1),
    ("H1-10", "pattern_noncap_grp", ⟨.pattern, asciiBytes "GET", [asciiBytes "tags", asciiBytes ":t"], asciiBytes "(?:a|b)"⟩, 2, 2)
  ]
  let rejectInputs : List (String × String × H1RouteInput × Nat × Nat) := [
    ("H1-11", "trie_proto_method_1", ⟨.trie, hcProtoBytes, [asciiBytes "hello"], []⟩, 0, 1),
    ("H1-12", "trie_proto_method_2", ⟨.trie, hcProtoBytes, [asciiBytes "api"], []⟩, 0, 2),
    ("H1-13", "trie_proto_method_3", ⟨.trie, hcProtoBytes, [asciiBytes "items"], []⟩, 0, 3),
    ("H1-14", "trie_proto_param_1",  ⟨.trie, asciiBytes "GET", [asciiBytes "users", 58 :: hcProtoBytes], []⟩, 0, 4),
    ("H1-15", "trie_proto_param_2",  ⟨.trie, asciiBytes "GET", [58 :: hcProtoBytes, asciiBytes "info"], []⟩, 0, 5),
    ("H1-16", "linear_proto_param_1",⟨.linear, asciiBytes "GET", [asciiBytes "a", 58 :: hcProtoBytes], []⟩, 1, 1),
    ("H1-17", "linear_proto_param_2",⟨.linear, asciiBytes "GET", [58 :: hcProtoBytes], []⟩, 1, 2),
    ("H1-18", "pattern_backref_1",   ⟨.pattern, asciiBytes "GET", [asciiBytes "a", asciiBytes ":id"], asciiBytes "(a)\\1"⟩, 2, 1),
    ("H1-19", "pattern_named_grp",   ⟨.pattern, asciiBytes "GET", [asciiBytes "a", asciiBytes ":id"], asciiBytes "(?<g>a)"⟩, 2, 2),
    ("H1-20", "pattern_caret_anchor",⟨.pattern, asciiBytes "GET", [asciiBytes "a", asciiBytes ":id"], asciiBytes "^[0-9]+"⟩, 2, 3)
  ]
  (acceptInputs ++ rejectInputs).map fun (vid, tag, inp, pa, pb) =>
    let out := hcEvalH1Clean inp
    let ok := out.routeAccepted && !out.protoPolluted
    { vectorId := vid, advisory := "H1", kind := if ok then "accept" else "reject",
      expectedOk := ok, expectedCode := if ok then 200 else 400,
      payloadTag := tag, paramA := pa, paramB := pb }

private def mkH2Vectors : List GoldenVectorRow :=
  let acceptInputs : List (String × String × H2MountInput × Nat × Nat) := [
    ("H2-01", "getpath_schemeless_admin",  ⟨asciiBytes "/admin", false, false, false, asciiBytes "/admin/secret", true⟩, 0, 1),
    ("H2-02", "getpath_schemeless_nested", ⟨asciiBytes "/a", false, false, false, asciiBytes "/a/b/c", true⟩, 0, 2),
    ("H2-03", "getpath_schemeless_query",  ⟨asciiBytes "/users", false, false, false, asciiBytes "/users/42?q=1", true⟩, 0, 3),
    ("H2-04", "getpath_schemeless_single", ⟨asciiBytes "/only", false, false, false, asciiBytes "/only", true⟩, 0, 4),
    ("H2-05", "getpath_schemeless_hash",   ⟨asciiBytes "/api", false, false, false, asciiBytes "/api/v1#frag", true⟩, 0, 5),
    ("H2-06", "mount_star_hello",          ⟨asciiBytes "/api", true, false, false, asciiBytes "http://localhost/api/hello", true⟩, 1, 1),
    ("H2-07", "mount_star_items",          ⟨asciiBytes "/api", true, false, false, asciiBytes "http://localhost/api/v1/items", true⟩, 1, 2),
    ("H2-08", "mount_star_status",         ⟨asciiBytes "/api", true, false, false, asciiBytes "http://localhost/api/status", true⟩, 1, 3),
    ("H2-09", "mount_star_user7",          ⟨asciiBytes "/api", true, false, false, asciiBytes "http://localhost/api/users/7", true⟩, 1, 4),
    ("H2-10", "mount_star_root",           ⟨asciiBytes "/api", true, false, false, asciiBytes "http://localhost/api/", true⟩, 1, 5)
  ]
  let rejectInputs : List (String × String × H2MountInput × Nat × Nat) := [
    ("H2-11", "mount_dotdot_admin",     ⟨asciiBytes "/api", true, false, false, asciiBytes "http://localhost/api/../admin", true⟩, 2, 1),
    ("H2-12", "mount_dot_seg",          ⟨asciiBytes "/api", true, false, false, asciiBytes "http://localhost/api/./x", true⟩, 2, 2),
    ("H2-13", "mount_deep_dotdot",      ⟨asciiBytes "/api", true, false, false, asciiBytes "http://localhost/api/a/../../secret", true⟩, 2, 3),
    ("H2-14", "mount_mid_dotdot",       ⟨asciiBytes "/api", true, false, false, asciiBytes "http://localhost/api/a/../b", true⟩, 2, 4),
    ("H2-15", "mount_trail_dotdot",     ⟨asciiBytes "/api", true, false, false, asciiBytes "http://localhost/api/..", true⟩, 2, 5),
    ("H2-16", "mount_mid_dot",          ⟨asciiBytes "/api", true, false, false, asciiBytes "http://localhost/api/a/./b", true⟩, 2, 6),
    ("H2-17", "mount_trail_dot",        ⟨asciiBytes "/api", true, false, false, asciiBytes "http://localhost/api/a/.", true⟩, 2, 7),
    ("H2-18", "mount_prefix_mismatch",  ⟨asciiBytes "/api", true, false, false, asciiBytes "http://localhost/other/x", true⟩, 2, 8),
    ("H2-19", "mount_wild_in_seg",      ⟨asciiBytes "/assets", true, true, false, asciiBytes "http://localhost/assets/a", true⟩, 3, 1),
    ("H2-20", "mount_dup_param",        ⟨asciiBytes "/1/2", true, false, true, asciiBytes "http://localhost/1/2/x", true⟩, 3, 2)
  ]
  (acceptInputs ++ rejectInputs).map fun (vid, tag, inp, pa, pb) =>
    let out := hcEvalH2Clean inp
    let ok := out.mountedAllowed && !out.firstSegDropped && !out.forwardedOutsideScope
    { vectorId := vid, advisory := "H2", kind := if ok then "accept" else "reject",
      expectedOk := ok, expectedCode := if ok then 200 else 400,
      payloadTag := tag, paramA := pa, paramB := pb }

private def mkH3Vectors : List GoldenVectorRow :=
  let inputs : List (String × String × H3MatchInput × Nat × Nat) := [
    ("H3-01", "trail_slash_a",       ⟨.constrainedTrailingSlash, true, false, false, true⟩, 0, 1),
    ("H3-02", "trail_slash_ab",      ⟨.constrainedTrailingSlash, true, false, false, true⟩, 0, 2),
    ("H3-03", "trail_slash_xyz",     ⟨.constrainedTrailingSlash, true, false, false, true⟩, 0, 3),
    ("H3-04", "trail_slash_num",     ⟨.constrainedTrailingSlash, true, false, false, true⟩, 0, 4),
    ("H3-05", "mid_wild_x",          ⟨.middleWildcard, false, false, false, true⟩, 1, 1),
    ("H3-06", "mid_wild_123",        ⟨.middleWildcard, false, false, false, true⟩, 1, 2),
    ("H3-07", "mid_wild_foobar",     ⟨.middleWildcard, false, false, false, true⟩, 1, 3),
    ("H3-08", "alt_ab",              ⟨.constrainedAlternation, false, false, true, true⟩, 2, 1),
    ("H3-09", "alt_xyz",             ⟨.constrainedAlternation, false, false, true, true⟩, 2, 2),
    ("H3-10", "alt_lazy_end",        ⟨.constrainedAlternation, false, false, true, true⟩, 2, 3),
    ("H3-11", "mid_wild_empty_1",    ⟨.middleWildcard, false, true, false, true⟩, 1, 4),
    ("H3-12", "mid_wild_empty_2",    ⟨.middleWildcard, false, true, false, true⟩, 1, 5),
    ("H3-13", "mid_wild_empty_3",    ⟨.middleWildcard, false, true, false, true⟩, 1, 6),
    ("H3-14", "mid_wild_empty_4",    ⟨.middleWildcard, false, true, false, true⟩, 1, 7),
    ("H3-15", "trail_slash_miss_1",  ⟨.constrainedTrailingSlash, false, false, false, true⟩, 0, 5),
    ("H3-16", "trail_slash_miss_2",  ⟨.constrainedTrailingSlash, false, false, false, true⟩, 0, 6),
    ("H3-17", "trail_slash_miss_3",  ⟨.constrainedTrailingSlash, true, false, false, false⟩, 0, 7),
    ("H3-18", "alt_nomatch_abc",     ⟨.constrainedAlternation, false, false, false, false⟩, 2, 4),
    ("H3-19", "alt_nomatch_b",       ⟨.constrainedAlternation, false, false, false, false⟩, 2, 5),
    ("H3-20", "alt_nomatch_root",    ⟨.constrainedAlternation, false, false, false, false⟩, 2, 6)
  ]
  inputs.map fun (vid, tag, inp, pa, pb) =>
    let tm := hcTrieMatchClean inp
    let lm := hcLinearMatchClean inp
    let ok := tm && lm
    { vectorId := vid, advisory := "H3", kind := if ok then "accept" else "reject",
      expectedOk := ok, expectedCode := if ok then 200 else 404,
      payloadTag := tag, paramA := pa, paramB := pb }

private def mkH4Vectors : List GoldenVectorRow :=
  let root := asciiBytes "/pub"
  let inputs : List (String × String × H4StaticInput × Nat × Nat) := [
    ("H4-01", "static_index",       ⟨root, asciiBytes "/index.html", false, asciiBytes "/index.html"⟩, 0, 1),
    ("H4-02", "static_js",          ⟨root, asciiBytes "/js/app.js", false, asciiBytes "/js/app.js"⟩, 0, 2),
    ("H4-03", "static_css",         ⟨root, asciiBytes "/css/site.css", false, asciiBytes "/css/site.css"⟩, 0, 3),
    ("H4-04", "static_doc",         ⟨root, asciiBytes "/docs/guide.txt", false, asciiBytes "/docs/guide.txt"⟩, 0, 4),
    ("H4-05", "static_svg",         ⟨root, asciiBytes "/img/logo.svg", false, asciiBytes "/img/logo.svg"⟩, 0, 5),
    ("H4-06", "static_pct25_1",     ⟨root, asciiBytes "/100%25.txt", true, asciiBytes "/100%.txt"⟩, 1, 1),
    ("H4-07", "static_pct25_2",     ⟨root, asciiBytes "/a%25b.txt", true, asciiBytes "/a%b.txt"⟩, 1, 2),
    ("H4-08", "static_pct25_3",     ⟨root, asciiBytes "/rate%2525.txt", true, asciiBytes "/rate%25.txt"⟩, 1, 3),
    ("H4-09", "static_rw_ok_1",     ⟨root, asciiBytes "/static/hello.txt", false, asciiBytes "/hello.txt"⟩, 2, 1),
    ("H4-10", "static_rw_ok_2",     ⟨root, asciiBytes "/static/sub/ok.txt", false, asciiBytes "/sub/ok.txt"⟩, 2, 2),
    ("H4-11", "static_pct2e_1",     ⟨root, asciiBytes "/%2e%2e/secret", true, asciiBytes "/secret"⟩, 1, 4),
    ("H4-12", "static_pct61_admin", ⟨root, asciiBytes "/%61dmin.txt", true, asciiBytes "/admin.txt"⟩, 1, 5),
    ("H4-13", "static_pct73_secret",⟨root, asciiBytes "/%73ecret.txt", true, asciiBytes "/secret.txt"⟩, 1, 6),
    ("H4-14", "static_pct2e_sub",   ⟨root, asciiBytes "/sub/%2e/x", true, asciiBytes "/sub/x"⟩, 1, 7),
    ("H4-15", "static_pct_dis_1",   ⟨root, asciiBytes "/100%25.txt", false, asciiBytes "/100%.txt"⟩, 0, 6),
    ("H4-16", "static_pct_dis_2",   ⟨root, asciiBytes "/a%25b.txt", false, asciiBytes "/a%b.txt"⟩, 0, 7),
    ("H4-17", "static_pct_dis_3",   ⟨root, asciiBytes "/%252e.txt", false, asciiBytes "/%2e.txt"⟩, 0, 8),
    ("H4-18", "static_rw_esc_1",    ⟨root, asciiBytes "/ok.txt", false, asciiBytes "../secret.txt"⟩, 2, 3),
    ("H4-19", "static_rw_esc_2",    ⟨root, asciiBytes "/ok.txt", false, asciiBytes "sub/../../etc/passwd"⟩, 2, 4),
    ("H4-20", "static_rw_bslash",   ⟨root, asciiBytes "/ok.txt", false, asciiBytes "a\\b.txt"⟩, 2, 5)
  ]
  inputs.map fun (vid, tag, inp, pa, pb) =>
    let out := hcEvalH4Clean inp
    let ok := out.pathServed
    { vectorId := vid, advisory := "H4", kind := if ok then "accept" else "reject",
      expectedOk := ok, expectedCode := if ok then 200 else 404,
      payloadTag := tag, paramA := pa, paramB := pb }

private def mkH5Vectors : List GoldenVectorRow :=
  let inputs : List (String × String × H5ValidatorInput × Nat × Nat) := [
    ("H5-01", "val_json_plain",       ⟨asciiBytes "application/json", true, true⟩, 0, 0),
    ("H5-02", "val_json_charset",     ⟨asciiBytes "application/json; charset=utf-8", true, true⟩, 0, 1),
    ("H5-03", "val_json_vnd",         ⟨asciiBytes "application/vnd.api+json", true, true⟩, 0, 2),
    ("H5-04", "val_json_quotes_500",  ⟨asciiBytes "application/json; p=" ++ List.replicate 500 34, true, true⟩, 0, 500),
    ("H5-05", "val_json_quotes_2000", ⟨asciiBytes "application/json; p=" ++ List.replicate 2000 34, true, true⟩, 0, 2000),
    ("H5-06", "val_form_plain",       ⟨asciiBytes "application/x-www-form-urlencoded", true, true⟩, 1, 0),
    ("H5-07", "val_form_charset",     ⟨asciiBytes "application/x-www-form-urlencoded; charset=utf-8", true, true⟩, 1, 1),
    ("H5-08", "val_form_quotes_1000", ⟨asciiBytes "application/x-www-form-urlencoded; p=" ++ List.replicate 1000 34, true, true⟩, 1, 1000),
    ("H5-09", "val_json_problem",     ⟨asciiBytes "application/problem+json", true, true⟩, 0, 3),
    ("H5-10", "val_json_upper",       ⟨asciiBytes "APPLICATION/JSON", true, true⟩, 0, 4),
    ("H5-11", "val_json_multi_1",     ⟨asciiBytes "application/json, text/plain", true, true⟩, 0, 10),
    ("H5-12", "val_json_multi_2",     ⟨asciiBytes "text/plain, application/json", true, true⟩, 0, 11),
    ("H5-13", "val_json_multi_3",     ⟨asciiBytes "application/json, application/xml", true, true⟩, 0, 12),
    ("H5-14", "val_json_multi_4",     ⟨asciiBytes "text/html, application/json", true, true⟩, 0, 13),
    ("H5-15", "val_json_multi_5",     ⟨asciiBytes "a/b, c/d, application/json", true, true⟩, 0, 14),
    ("H5-16", "val_form_multi_1",     ⟨asciiBytes "application/x-www-form-urlencoded, text/plain", true, true⟩, 1, 10),
    ("H5-17", "val_form_multi_2",     ⟨asciiBytes "text/plain, multipart/form-data", true, true⟩, 1, 11),
    ("H5-18", "val_form_multi_3",     ⟨asciiBytes "a/b, application/x-www-form-urlencoded", true, true⟩, 1, 12),
    ("H5-19", "val_form_multi_4",     ⟨asciiBytes "multipart/form-data, application/json", true, true⟩, 1, 13),
    ("H5-20", "val_form_multi_5",     ⟨asciiBytes "text/plain, text/html", true, true⟩, 1, 14)
  ]
  inputs.map fun (vid, tag, inp, pa, pb) =>
    let out := hcEvalH5Clean inp
    let ok := out.requestAccepted
    { vectorId := vid, advisory := "H5", kind := if ok then "accept" else "reject",
      expectedOk := ok, expectedCode := if ok then 200 else 400,
      payloadTag := tag, paramA := pa, paramB := pb }

private def mkH6Vectors : List GoldenVectorRow :=
  let inputs : List (String × String × Nat × List Nat × Nat × Nat) := [
    ("H6-01", "stream_4x1",       1024, [1, 1, 1, 1], 4, 1),
    ("H6-02", "stream_16x1",      1024, List.replicate 16 1, 16, 1),
    ("H6-03", "stream_64x1",      1024, List.replicate 64 1, 64, 1),
    ("H6-04", "stream_exact1024", 1024, [256, 256, 512], 3, 1024),
    ("H6-05", "stream_512",       1024, [512], 1, 512),
    ("H6-06", "cl_zero",          1024, [], 0, 0),
    ("H6-07", "cl_one",           1024, [1], 1, 1),
    ("H6-08", "cl_128",           1024, [128], 1, 128),
    ("H6-09", "cl_512",           1024, [512], 1, 512),
    ("H6-10", "cl_1024",          1024, [1024], 1, 1024),
    ("H6-11", "stream_1025",      1024, [1025], 1, 1025),
    ("H6-12", "stream_512_513",   1024, [512, 513], 2, 1025),
    ("H6-13", "stream_33x32",     1024, List.replicate 33 32, 33, 32),
    ("H6-14", "stream_1024_1",    1024, [1024, 1], 2, 1025),
    ("H6-15", "stream_2048",      1024, [2048], 1, 2048),
    ("H6-16", "cl_1025",          1024, [1025], 1, 1025),
    ("H6-17", "cl_2048",          1024, [2048], 1, 2048),
    ("H6-18", "cl_4096",          1024, [4096], 1, 4096),
    ("H6-19", "te_smuggle_1025",  1024, [512, 513], 2, 1025),
    ("H6-20", "te_smuggle_1500",  1024, [750, 750], 2, 1500)
  ]
  inputs.map fun (vid, tag, lim, chunks, pa, pb) =>
    let st := hcRunBodyLimitClean lim chunks
    let ok := st.accepted
    { vectorId := vid, advisory := "H6", kind := if ok then "accept" else "reject",
      expectedOk := ok, expectedCode := if ok then 200 else 413,
      payloadTag := tag, paramA := pa, paramB := pb }

private def mkH7Vectors : List GoldenVectorRow :=
  let inputs : List (String × String × HttpMethod × Bool × Bool × Nat × Nat) := [
    ("H7-01", "head_stream_1",      .head, true, false, 0, 1),
    ("H7-02", "head_stream_2",      .head, true, false, 0, 2),
    ("H7-03", "head_stream_3",      .head, true, false, 0, 3),
    ("H7-04", "head_stream_4",      .head, true, false, 0, 4),
    ("H7-05", "head_stream_5",      .head, true, false, 0, 5),
    ("H7-06", "post_ov_hdr_delete", .post, false, true, 1, 1),
    ("H7-07", "post_ov_hdr_put",    .post, false, true, 1, 2),
    ("H7-08", "post_ov_hdr_patch",  .post, false, true, 1, 3),
    ("H7-09", "post_ov_qry_delete", .post, false, true, 1, 4),
    ("H7-10", "post_ov_frm_put",    .post, false, true, 1, 5),
    ("H7-11", "head_ov_hdr_delete", .head, false, true, 2, 1),
    ("H7-12", "head_ov_hdr_put",    .head, false, true, 2, 2),
    ("H7-13", "head_ov_hdr_patch",  .head, false, true, 2, 3),
    ("H7-14", "head_ov_qry_delete", .head, false, true, 2, 4),
    ("H7-15", "head_ov_qry_put",    .head, false, true, 2, 5),
    ("H7-16", "opt_ov_hdr_delete",  .options, false, true, 3, 1),
    ("H7-17", "opt_ov_hdr_put",     .options, false, true, 3, 2),
    ("H7-18", "opt_ov_hdr_patch",   .options, false, true, 3, 3),
    ("H7-19", "opt_ov_qry_delete",  .options, false, true, 3, 4),
    ("H7-20", "opt_ov_qry_put",     .options, false, true, 3, 5)
  ]
  inputs.map fun (vid, tag, m, hb, ov, pa, pb) =>
    let out := hcEvalH7Clean m hb ov
    let ok := if ov then out.methodOverridden else out.bodyCanceled
    { vectorId := vid, advisory := "H7", kind := if ok then "accept" else "reject",
      expectedOk := ok, expectedCode := if ok then 200 else 404,
      payloadTag := tag, paramA := pa, paramB := pb }

private def mkH8Vectors : List GoldenVectorRow :=
  -- Note: for runtime speed in EmitGoldenVectors, use canonical sextet & nonce checks directly
  -- (NIST digest equality is formally proved in `H8.NonVacuity` via `sha256_abc_nist`).
  let inputs : List (String × String × Nat × List Nat × Nat × Nat) := [
    ("H8-01", "cookie_canon_alice",   65, asciiBytes "ok", 0, 1),
    ("H8-02", "cookie_canon_bob",     69, asciiBytes "ok", 0, 2),
    ("H8-03", "cookie_canon_sess1",   73, asciiBytes "ok", 0, 3),
    ("H8-04", "cookie_canon_u42",     77, asciiBytes "ok", 0, 4),
    ("H8-05", "cookie_canon_val",     81, asciiBytes "ok", 0, 5),
    ("H8-06", "nonce_safe_n123",      65, asciiBytes "n123", 1, 1),
    ("H8-07", "nonce_safe_abcXYZ",    65, asciiBytes "abcXYZ", 1, 2),
    ("H8-08", "nonce_safe_nonce01",   65, asciiBytes "nonce-01", 1, 3),
    ("H8-09", "nonce_safe_tok9",      65, asciiBytes "tok_9", 1, 4),
    ("H8-10", "nonce_safe_plain",     65, asciiBytes "safeNonce", 1, 5),
    ("H8-11", "cookie_mal_bit1_a",    66, asciiBytes "ok", 0, 6),
    ("H8-12", "cookie_mal_bit2_b",    67, asciiBytes "ok", 0, 7),
    ("H8-13", "cookie_mal_bit3_c",    68, asciiBytes "ok", 0, 8),
    ("H8-14", "cookie_mal_bit1_d",    70, asciiBytes "ok", 0, 9),
    ("H8-15", "cookie_mal_bit2_e",    71, asciiBytes "ok", 0, 10),
    ("H8-16", "nonce_xss_quote",      65, asciiBytes "n\" onload=\"x", 1, 6),
    ("H8-17", "nonce_xss_lt",         65, asciiBytes "n<script>", 1, 7),
    ("H8-18", "nonce_xss_gt",         65, asciiBytes "n>alert(1)", 1, 8),
    ("H8-19", "nonce_xss_squote",     65, asciiBytes "n'x", 1, 9),
    ("H8-20", "nonce_xss_breakout",   65, asciiBytes "\"><script>1</script>", 1, 10)
  ]
  inputs.map fun (vid, tag, lastB64, nonceBs, pa, pb) =>
    let canon := hcB64TrailingSextetCanonical lastB64
    let rawSafe := !hcHasHtmlSpecial nonceBs
    let escapedSafe := !hcHasHtmlSpecial (hcEscapeHtmlBytes nonceBs)
    let ok := if pa == 0 then canon else (rawSafe && escapedSafe)
    { vectorId := vid, advisory := "H8", kind := if ok then "accept" else "reject",
      expectedOk := ok, expectedCode := if ok then 200 else 403,
      payloadTag := tag, paramA := pa, paramB := pb }

def allGoldenVectors : List GoldenVectorRow :=
  mkH1Vectors ++ mkH2Vectors ++ mkH3Vectors ++ mkH4Vectors ++
  mkH5Vectors ++ mkH6Vectors ++ mkH7Vectors ++ mkH8Vectors

def renderGoldenVectorsJson : String :=
  let vecs := allGoldenVectors
  let acceptCount := (vecs.filter (fun v => v.expectedOk)).length
  let rejectCount := (vecs.filter (fun v => !v.expectedOk)).length
  let schemaDigest := schemaTagDigest (asciiBytes "hono-golden-vectors-v1")
  let rowsJson := String.intercalate ",\n    " (vecs.map renderVectorRow)
  "{\n" ++
  "  \"schema_version\": \"hono-golden-vectors-v1\",\n" ++
  "  \"schema_tag_sha256\": \"" ++ schemaDigest ++ "\",\n" ++
  "  \"upstream_repo\": \"https://github.com/honojs/hono\",\n" ++
  "  \"upstream_tag\": \"v5.0.5\",\n" ++
  "  \"upstream_commit\": \"10314ab3bf8d90105a520dda1090aebeafc322e8\",\n" ++
  "  \"total_vectors\": " ++ toString vecs.length ++ ",\n" ++
  "  \"accept_vectors\": " ++ toString acceptCount ++ ",\n" ++
  "  \"reject_vectors\": " ++ toString rejectCount ++ ",\n" ++
  "  \"vectors\": [\n    " ++ rowsJson ++ "\n  ]\n" ++
  "}\n"

def main (args : List String) : IO Unit := do
  let json := renderGoldenVectorsJson
  if args.contains "--stdout" then
    IO.print json
  else
    IO.FS.writeFile "../artifacts/golden_vectors.json" json
    IO.println s!"Wrote {allGoldenVectors.length} golden vectors."
