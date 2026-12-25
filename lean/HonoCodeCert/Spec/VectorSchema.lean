/-
  HonoCodeCert.Spec.VectorSchema — Canonical Golden-Vector Serialization Schema
  Directly consumes `ConstellationCore.WireJson` (`jBool`, `jNat`, `jStr`, `jField`,
  `jObj`, `jArr`, `sha256Hex`) for deterministic 160-vector Lean -> TypeScript parity export.
-/
import Vendor.ConstellationCoreSingle

namespace HonoCodeCert.Spec.VectorSchema

open ConstellationCore.WireJson

/-- Canonical JSON vector row shared between Lean `EmitGoldenVectors.lean` and Node `test_parity.ts`. -/
structure GoldenVectorRow where
  vectorId : String
  advisory : String
  kind : String
  expectedOk : Bool
  expectedCode : Nat
  payloadTag : String
  paramA : Nat
  paramB : Nat
  deriving DecidableEq, Repr

/-- Deterministic JSON serializer for one golden vector row using `ConstellationCore.WireJson`. -/
def renderVectorRow (v : GoldenVectorRow) : String :=
  jObj [
    jField "id" (jStr v.vectorId),
    jField "advisory" (jStr v.advisory),
    jField "kind" (jStr v.kind),
    jField "expected_ok" (jBool v.expectedOk),
    jField "expected_code" (jNat v.expectedCode),
    jField "payload_tag" (jStr v.payloadTag),
    jField "param_a" (jNat v.paramA),
    jField "param_b" (jNat v.paramB)
  ]

/-- Deterministic schema digest helper consuming `ConstellationCore.WireJson.sha256Hex`. -/
def schemaTagDigest (tagBytes : List Nat) : String :=
  sha256Hex tagBytes

/-- Proof that boolean fields in `renderVectorRow` emit exact canonical JSON literals. -/
theorem vector_bool_encoding_canonical :
    jBool true = "true" ∧ jBool false = "false" :=
  ⟨jBool_true, jBool_false⟩

/-- Proof that schema tag digests have exact 64 lowercase hexadecimal characters. -/
theorem schemaTagDigest_length (bs : List Nat) :
    (sha256HexChars bs).length = 64 ∧ allLowerHex (sha256HexChars bs) = true :=
  ⟨sha256HexChars_length bs, sha256HexChars_allLowerHex bs⟩

end HonoCodeCert.Spec.VectorSchema
