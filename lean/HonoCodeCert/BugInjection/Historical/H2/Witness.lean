/-
  BugInjection H2 Witness (`GHSA-35wx-x9pq-979x`, `GHSA-mhwf-w6q6-q58w`):
  `mount()` trailing `/*` prefix bypass + `getPath()` scheme-less first-segment drop.
-/
import HonoCodeCert.Spec.RouterBoundary

namespace HonoCodeCert.BugInjection.Historical.H2

open HonoCodeCert.Spec
open HonoCodeCert.Spec.P1

/-- Scheme-less URL `"/admin/secret"` mounted under `"/admin/*"` with outer auth middleware. -/
def schemelessMountInputW : H2MountInput :=
  { mountPrefix := [47, 97, 100, 109, 105, 110]
    mountTrailingStar := true
    mountWildcardInSeg := false
    mountDupParam := false
    requestUrl := [47, 97, 100, 109, 105, 110, 47, 115, 101, 99, 114, 101, 116]
    reqInProtectedPrefix := true }

/-- Benign standard URL `"http://local/admin/ok"` mounted cleanly. -/
def benignMountInputW : H2MountInput :=
  { mountPrefix := [47, 97, 100, 109, 105, 110]
    mountTrailingStar := false
    mountWildcardInSeg := false
    mountDupParam := false
    requestUrl := [104, 116, 116, 112, 58, 47, 47, 108, 111, 99, 97, 108, 47, 97, 100, 109, 105, 110, 47, 111, 107]
    reqInProtectedPrefix := true }

end HonoCodeCert.BugInjection.Historical.H2
