/-
  BugInjection H8 Witness (`990fd654bdb0`, `aeb5e626edf4`):
  Non-canonical Base64 MAC trailing sextet ('B' = 1, `1 % 4 ≠ 0`) with valid SHA-256 digest
  (`ConstellationCore.CryptoPrim.nistAbcDigest`) + unescaped quote in JSX `scriptNonce`.
-/
import HonoCodeCert.Spec.HttpSemanticsCrypto

namespace HonoCodeCert.BugInjection.Historical.H8

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P4
open ConstellationCore.CryptoPrim

/-- Non-canonical Base64 43rd char `'B'` (ASCII 66 -> sextet 1) with valid NIST SHA-256 digest. -/
def malleableCookieNonceInputW : H8CookieNonceInput :=
  { msgBytes := nistAbcBytes
    claimedDigest := nistAbcDigest
    lastB64Byte := 66
    nonceBytes := [110, 34, 120]
    scriptRendered := true }

/-- Benign canonical Base64 43rd char `'A'` (ASCII 65 -> sextet 0) + safe nonce. -/
def benignCookieNonceInputW : H8CookieNonceInput :=
  { msgBytes := nistAbcBytes
    claimedDigest := nistAbcDigest
    lastB64Byte := 65
    nonceBytes := [110, 49, 50, 51]
    scriptRendered := true }

end HonoCodeCert.BugInjection.Historical.H8
