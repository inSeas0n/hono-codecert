#!/usr/bin/env python3
"""Anti-Goodhart Dual-TCB & Template-Interpolation-Aware Safe-Host Trust Boundary Auditor for HonoCodeCert.

Audits four project-owned strata (Tier-1 Spec <= 5.0%, Tier-2 Models, Disjoint Lean Proofs,
and Safe Host TS/Python) strictly excluding vendored `ConstellationCoreSingle.lean` from
the Tier-1 denominator, while transparently reporting the 5-strata full-repository sum
and the Lean+Python-only reconciliation ratio (`0`-LOC delta vs. `rc trust-audit boundary`).

Scanners:
- Lean 4 (`.lean`): nested `/- ... -/` & `--` comment and string/single-line char literal aware
  (preserving primed Lean identifiers like `s'`).
- TypeScript / JS (`.ts`, `.tsx`, `.mts`, `.mjs`, `.js`, `.d.ts`): tracks `${...}` brace nesting
  inside template literals so code inside interpolations is scanned when `blank_literals=True`,
  rejecting `eval(`, `new Function(`, `execSync(`, `spawnSync(`, `child_process` imports,
  and `@ts-ignore`/`@ts-expect-error` comments.
- Python (`.py`): zero-exemption stdlib `tokenize` scanner rejecting `eval`/`exec`/`compile`/
  `__import__`/`os.system`/`os.popen`/`pickle.loads`.
"""

from __future__ import annotations

import argparse
import ast
import io
import json
import re
import tokenize
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent

LEAN_FORBIDDEN_RE = re.compile(r"\b(?:sorry|sorryAx|admit|axiom|native_decide)\b")
JS_FORBIDDEN_CODE_RE = re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\(|execSync\s*\(|spawnSync\s*\()")
JS_FORBIDDEN_IMPORT_RE = re.compile(
    r"""(?:from\s+|(?:require|import)\s*\(\s*)['"](?:node:)?(?:child_process|vm|worker_threads)['"]"""
)
JS_FORBIDDEN_COMMENT_RE = re.compile(r"@ts-(?:ignore|expect-error)\b")
PY_FORBIDDEN_CALLS = frozenset({"eval", "exec", "compile", "__import__"})
PY_FORBIDDEN_ATTR_CALLS = frozenset({("os", "system"), ("os", "popen"), ("pickle", "loads")})
JS_REGEX_PREFIX_KEYWORDS = frozenset({
    "return",
    "case",
    "throw",
    "in",
    "of",
    "typeof",
    "void",
    "delete",
    "await",
    "yield",
    "new",
    "else",
    "do",
})
JS_REGEX_PREFIX_CHARS = frozenset("([{,;:=?&|^~+-*%<>!")

EXCLUDED_DIRS = frozenset({
    ".git",
    ".lake",
    "third_party",
    "neg",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
})


def strip_lean_comments_and_strings(text: str, *, blank_strings: bool = True) -> str:
    """Strip Lean `--` and nested `/- ... -/` comments while respecting strings & single-line char literals."""
    out: list[str] = []
    i = 0
    n = len(text)
    depth = 0
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                out.append("  " if blank_strings else text[i : i + 2])
                i += 2
            elif ch == '"':
                in_str = False
                out.append(" " if blank_strings else '"')
                i += 1
            else:
                out.append("\n" if ch == "\n" else (" " if blank_strings else ch))
                i += 1
        elif depth > 0:
            if text[i : i + 2] == "/-":
                depth += 1
                out.append("  ")
                i += 2
            elif text[i : i + 2] == "-/":
                depth -= 1
                out.append("  ")
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
        else:
            if text[i : i + 2] == "--":
                while i < n and text[i] != "\n":
                    out.append(" ")
                    i += 1
            elif text[i : i + 2] == "/-":
                depth += 1
                out.append("  ")
                i += 2
            elif ch == '"':
                in_str = True
                out.append(" " if blank_strings else '"')
                i += 1
            elif ch == "'" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] in ("_", "'"))):
                m = re.match(r"'(?:\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|[^\n])|[^'\\\n])'", text[i:])
                if m:
                    lit = m.group(0)
                    out.append(" " * len(lit) if blank_strings else lit)
                    i += len(lit)
                else:
                    out.append(ch)
                    i += 1
            else:
                out.append(ch)
                i += 1
    return "".join(out)


def strip_js_comments_and_literals(text: str, *, blank_literals: bool = True) -> tuple[str, list[str]]:
    """Return `(stripped_code, comment_chunks)` for TS/JS, tracking `${...}` & regex literals `/.../`.

    Raises `ValueError` if EOF is reached inside an unterminated string, template, regex, or
    block comment so a lexer desynchronization can never silently blind trailing code lines.
    """
    code: list[str] = []
    comments: list[str] = []
    i = 0
    n = len(text)
    state = "code"
    buf: list[str] = []
    tmpl_brace_stack: list[int] = []
    last_sig = "expr_start"
    in_regex_class = False

    while i < n:
        ch = text[i]
        nxt = text[i : i + 2]
        if state == "code":
            if nxt == "//":
                state = "line_comment"
                buf = []
                i += 2
            elif nxt == "/*":
                state = "block_comment"
                buf = []
                i += 2
            elif ch == "/" and last_sig == "expr_start":
                state = "regex"
                in_regex_class = False
                code.append(" " if blank_literals else ch)
                i += 1
            elif ch == '"':
                state = "dquote"
                code.append(" " if blank_literals else ch)
                i += 1
            elif ch == "'":
                state = "squote"
                code.append(" " if blank_literals else ch)
                i += 1
            elif ch == "`":
                state = "template"
                code.append(" " if blank_literals else ch)
                i += 1
            elif ch == "{" and tmpl_brace_stack:
                tmpl_brace_stack[-1] += 1
                last_sig = "expr_start"
                code.append(ch)
                i += 1
            elif ch == "}" and tmpl_brace_stack:
                if tmpl_brace_stack[-1] == 0:
                    tmpl_brace_stack.pop()
                    state = "template"
                    code.append(" " if blank_literals else ch)
                else:
                    tmpl_brace_stack[-1] -= 1
                    last_sig = "value"
                    code.append(ch)
                i += 1
            elif ch.isalpha() or ch in ("_", "$"):
                j = i + 1
                while j < n and (text[j].isalnum() or text[j] in ("_", "$")):
                    j += 1
                word = text[i:j]
                code.append(word)
                last_sig = "expr_start" if word in JS_REGEX_PREFIX_KEYWORDS else "value"
                i = j
            elif ch.isdigit():
                j = i + 1
                while j < n and (text[j].isalnum() or text[j] in (".", "_")):
                    j += 1
                code.append(text[i:j])
                last_sig = "value"
                i = j
            elif ch.isspace():
                code.append(ch)
                i += 1
            else:
                if nxt in ("++", "--"):
                    code.append(nxt)
                    last_sig = "value"
                    i += 2
                else:
                    code.append(ch)
                    if ch in JS_REGEX_PREFIX_CHARS:
                        last_sig = "expr_start"
                    elif ch in (")", "]", "}", "."):
                        last_sig = "value"
                    else:
                        last_sig = "expr_start"
                    i += 1
        elif state == "line_comment":
            if ch == "\n":
                comments.append("".join(buf))
                code.append("\n")
                state = "code"
            else:
                buf.append(ch)
            i += 1
        elif state == "block_comment":
            if nxt == "*/":
                comments.append("".join(buf))
                code.append("  ")
                state = "code"
                i += 2
            else:
                buf.append(ch)
                code.append("\n" if ch == "\n" else " ")
                i += 1
        elif state == "regex":
            if ch == "\\" and i + 1 < n:
                code.append("  " if blank_literals else text[i : i + 2])
                i += 2
            elif ch == "[" and not in_regex_class:
                in_regex_class = True
                code.append(" " if blank_literals else ch)
                i += 1
            elif ch == "]" and in_regex_class:
                in_regex_class = False
                code.append(" " if blank_literals else ch)
                i += 1
            elif ch == "/" and not in_regex_class:
                code.append(" " if blank_literals else ch)
                i += 1
                while i < n and text[i].isalpha():
                    code.append(" " if blank_literals else text[i])
                    i += 1
                state = "code"
                last_sig = "value"
            elif ch == "\n":
                raise ValueError("unterminated JS/TS regex literal before newline")
            else:
                code.append(" " if blank_literals else ch)
                i += 1
        elif state == "dquote":
            if ch == "\\" and i + 1 < n:
                code.append("  " if blank_literals else text[i : i + 2])
                i += 2
            elif ch == '"':
                code.append(" " if blank_literals else ch)
                state = "code"
                last_sig = "value"
                i += 1
            else:
                code.append("\n" if ch == "\n" else (" " if blank_literals else ch))
                i += 1
        elif state == "squote":
            if ch == "\\" and i + 1 < n:
                code.append("  " if blank_literals else text[i : i + 2])
                i += 2
            elif ch == "'":
                code.append(" " if blank_literals else ch)
                state = "code"
                last_sig = "value"
                i += 1
            else:
                code.append("\n" if ch == "\n" else (" " if blank_literals else ch))
                i += 1
        elif state == "template":
            if ch == "\\" and i + 1 < n:
                code.append("  " if blank_literals else text[i : i + 2])
                i += 2
            elif nxt == "${":
                tmpl_brace_stack.append(0)
                state = "code"
                last_sig = "expr_start"
                code.append("  " if blank_literals else nxt)
                i += 2
            elif ch == "`":
                code.append(" " if blank_literals else ch)
                state = "code"
                last_sig = "value"
                i += 1
            else:
                code.append("\n" if ch == "\n" else (" " if blank_literals else ch))
                i += 1
    if state == "line_comment":
        if buf:
            comments.append("".join(buf))
        state = "code"
    if state != "code" or tmpl_brace_stack:
        raise ValueError(f"unterminated JS/TS lexer state at EOF: state={state!r} tmpl_depth={len(tmpl_brace_stack)}")
    return "".join(code), comments


def count_nonblank_lines(text: str) -> int:
    return sum(1 for line in text.splitlines() if line.strip())


def scan_lean_file(path: Path, rel: str) -> tuple[int, list[str]]:
    raw = path.read_text(encoding="utf-8")
    code_only = strip_lean_comments_and_strings(raw, blank_strings=True)
    loc = count_nonblank_lines(strip_lean_comments_and_strings(raw, blank_strings=False))
    violations: list[str] = []
    for lineno, line in enumerate(code_only.splitlines(), 1):
        m = LEAN_FORBIDDEN_RE.search(line)
        if m:
            violations.append(f"{rel}:{lineno}: forbidden Lean token `{m.group(0)}`")
    return loc, violations


def scan_ts_file(path: Path, rel: str) -> tuple[int, list[str]]:
    raw = path.read_text(encoding="utf-8")
    violations: list[str] = []
    try:
        code_stripped, comments = strip_js_comments_and_literals(raw, blank_literals=True)
        code_no_comments, _ = strip_js_comments_and_literals(raw, blank_literals=False)
    except ValueError as exc:
        return count_nonblank_lines(raw), [f"{rel}: TS lexer error: {exc}"]
    loc = count_nonblank_lines(code_no_comments)
    for lineno, line in enumerate(code_stripped.splitlines(), 1):
        m = JS_FORBIDDEN_CODE_RE.search(line)
        if m:
            violations.append(f"{rel}:{lineno}: forbidden TS Safe-Host construct `{m.group(0).strip()}`")
    for lineno, line in enumerate(code_no_comments.splitlines(), 1):
        m_imp = JS_FORBIDDEN_IMPORT_RE.search(line)
        if m_imp:
            violations.append(f"{rel}:{lineno}: forbidden TS unsafe import `{m_imp.group(0).strip()}`")
    for cm in comments:
        m = JS_FORBIDDEN_COMMENT_RE.search(cm)
        if m:
            violations.append(f"{rel}: forbidden TS suppression comment `{m.group(0)}`")
    return loc, violations


def scan_python_file(path: Path, rel: str) -> tuple[int, list[str]]:
    raw = path.read_text(encoding="utf-8")
    tree = ast.parse(raw, filename=rel)
    doc_lines: set[int] = set()
    violations: list[str] = []

    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if (
                node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                end_ln = node.body[0].end_lineno or node.body[0].lineno
                for lno in range(node.body[0].lineno, end_ln + 1):
                    doc_lines.add(lno)
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                if (node.module, alias.name) in PY_FORBIDDEN_ATTR_CALLS:
                    violations.append(
                        f"{rel}:{node.lineno}: forbidden Python unsafe import `from {node.module} import {alias.name}`"
                    )
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in PY_FORBIDDEN_CALLS:
                violations.append(f"{rel}:{node.lineno}: forbidden Python dynamic call `{node.func.id}(`")
            elif (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and (node.func.value.id, node.func.attr) in PY_FORBIDDEN_ATTR_CALLS
            ):
                violations.append(
                    f"{rel}:{node.lineno}: forbidden Python unsafe call `{node.func.value.id}.{node.func.attr}(`"
                )
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    violations.append(f"{rel}:{node.lineno}: forbidden Python `shell=True` subprocess call")

    code_lines: set[int] = set()
    for tok in tokenize.generate_tokens(io.StringIO(raw).readline):
        if tok.type in (
            tokenize.NL,
            tokenize.NEWLINE,
            tokenize.INDENT,
            tokenize.DEDENT,
            tokenize.ENDMARKER,
            tokenize.COMMENT,
            tokenize.ENCODING,
        ):
            continue
        for lno in range(tok.start[0], tok.end[0] + 1):
            if lno not in doc_lines:
                code_lines.add(lno)
    return len(code_lines), violations


def is_excluded(path: Path, repo_root: Path) -> bool:
    rel_parts = path.relative_to(repo_root).parts
    return any(part in EXCLUDED_DIRS for part in rel_parts)


def audit_boundary(repo_root: Path, max_tier1_pct: float = 5.0) -> dict[str, Any]:
    per_file: list[dict[str, object]] = []
    violations: list[str] = []

    tier1_loc = 0
    tier2_loc = 0
    proof_loc = 0
    safe_host_ts_loc = 0
    safe_host_py_loc = 0
    vendored_canon_loc = 0

    for p in sorted(repo_root.rglob("*")):
        if not p.is_file() or is_excluded(p, repo_root):
            continue
        rel = p.relative_to(repo_root).as_posix()
        ext = p.suffix.lower()

        if ext == ".lean":
            loc, v = scan_lean_file(p, rel)
            violations.extend(v)
            if rel.startswith("lean/Vendor/"):
                stratum = "vendored_canon"
                vendored_canon_loc += loc
            elif rel == "lean/HonoCodeCert/Spec/SecuritySpec.lean":
                stratum = "tier1_spec"
                tier1_loc += loc
            elif rel.startswith("lean/HonoCodeCert/Spec/"):
                stratum = "tier2_model"
                tier2_loc += loc
            else:
                stratum = "disjoint_proof_lean"
                proof_loc += loc
            per_file.append({"path": rel, "lang": "lean", "stratum": stratum, "loc": loc})
        elif ext in (".ts", ".tsx", ".mts", ".mjs", ".js") and rel.startswith("harness/"):
            loc, v = scan_ts_file(p, rel)
            violations.extend(v)
            safe_host_ts_loc += loc
            per_file.append({"path": rel, "lang": "typescript", "stratum": "safe_host_ts", "loc": loc})
        elif ext == ".py" and (rel.startswith("scripts/") or rel.startswith("tests/")):
            loc, v = scan_python_file(p, rel)
            violations.extend(v)
            safe_host_py_loc += loc
            per_file.append({"path": rel, "lang": "python", "stratum": "safe_host_py", "loc": loc})

    safe_host_total_loc = safe_host_ts_loc + safe_host_py_loc
    verified_lean_project_loc = tier2_loc + proof_loc
    project_owned_loc = tier1_loc + tier2_loc + proof_loc + safe_host_total_loc
    lean_python_only_loc = tier1_loc + tier2_loc + proof_loc + safe_host_py_loc
    full_repo_loc = project_owned_loc + vendored_canon_loc

    tier1_ratio_project_pct = round((100.0 * tier1_loc / project_owned_loc) if project_owned_loc else 100.0, 4)
    tier1_ratio_lean_py_pct = round((100.0 * tier1_loc / lean_python_only_loc) if lean_python_only_loc else 100.0, 4)
    tier1_ratio_full_repo_pct = round((100.0 * tier1_loc / full_repo_loc) if full_repo_loc else 100.0, 4)

    ok = (
        len(violations) == 0
        and tier1_loc > 0
        and tier1_ratio_project_pct <= max_tier1_pct
        and tier1_ratio_lean_py_pct <= max_tier1_pct
    )

    return {
        "schema_version": "hono-trust-boundary-v1",
        "ok": ok,
        "passed": ok,
        "anti_goodhart_vendor_excluded": True,
        "max_tier1_pct": max_tier1_pct,
        "files_scanned": len(per_file),
        "project_files_scanned": sum(1 for f in per_file if f["stratum"] != "vendored_canon"),
        "strata_4_project_owned": {
            "tier1_spec_lean_loc": tier1_loc,
            "tier2_model_lean_loc": tier2_loc,
            "disjoint_proof_lean_loc": proof_loc,
            "safe_host_ts_loc": safe_host_ts_loc,
            "safe_host_py_loc": safe_host_py_loc,
            "safe_host_total_loc": safe_host_total_loc,
            "verified_lean_project_loc": verified_lean_project_loc,
            "lean_python_only_loc": lean_python_only_loc,
            "project_owned_total_loc": project_owned_loc,
            "tier1_ratio_project_pct": tier1_ratio_project_pct,
            "tier1_ratio_lean_python_only_pct": tier1_ratio_lean_py_pct,
        },
        "strata_5_full_repo": {
            "vendored_canon_loc": vendored_canon_loc,
            "full_repo_total_loc": full_repo_loc,
            "tier1_ratio_full_repo_pct": tier1_ratio_full_repo_pct,
        },
        "violation_count": len(violations),
        "violations": violations,
        "per_file": per_file,
    }


def run_self_tests() -> dict[str, object]:
    """Run 14 hard-negative self-tests validating Anti-Goodhart Dual-TCB & literal/template/regex lexers."""
    import tempfile

    checks: dict[str, bool] = {}

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)

        # 1. Anti-Goodhart: 500-LOC vendored canon MUST NOT rescue a >5% project-owned Tier-1 breach
        ag = root / "ag"
        (ag / "lean" / "HonoCodeCert" / "Spec").mkdir(parents=True)
        (ag / "lean" / "Vendor").mkdir(parents=True)
        (ag / "lean" / "HonoCodeCert" / "Spec" / "SecuritySpec.lean").write_text(
            "\n".join(f"def p{i} : Prop := True" for i in range(10)) + "\n", encoding="utf-8"
        )
        (ag / "lean" / "HonoCodeCert" / "Spec" / "Model.lean").write_text(
            "\n".join(f"def m{i} : Nat := {i}" for i in range(50)) + "\n", encoding="utf-8"
        )
        (ag / "lean" / "Vendor" / "ConstellationCoreSingle.lean").write_text(
            "\n".join(f"def v{i} : Nat := {i}" for i in range(500)) + "\n", encoding="utf-8"
        )
        ag_rep = audit_boundary(ag)
        checks["anti_goodhart_vendor_excluded"] = (
            ag_rep["ok"] is False
            and ag_rep["strata_4_project_owned"]["tier1_ratio_project_pct"] > 5.0
            and ag_rep["strata_5_full_repo"]["tier1_ratio_full_repo_pct"] < 5.0
        )

        # 2. Lean sorry on same line after "--" inside string literal
        f2 = root / "bad2.lean"
        f2.write_text('def bad : String := "https://example.com -- not a comment" ++ sorry\n', encoding="utf-8")
        _, v2 = scan_lean_file(f2, "bad2.lean")
        checks["reject_lean_sorry_after_double_dash_string"] = len(v2) == 1

        # 3. Lean sorry after '"' character literal
        f3 = root / "bad3.lean"
        f3.write_text("def c : Char := '\"'\ndef bad : Nat := sorry\n", encoding="utf-8")
        _, v3 = scan_lean_file(f3, "bad3.lean")
        checks["reject_lean_sorry_after_quote_char_literal"] = len(v3) == 1

        # 4. Lean hole after primed identifier `s'`
        f4 = root / "bad4.lean"
        f4.write_text("theorem foo (s s' : Nat) : s = s := rfl\ntheorem evil : False := sorry\n", encoding="utf-8")
        _, v4 = scan_lean_file(f4, "bad4.lean")
        checks["reject_lean_hole_after_primed_ident"] = len(v4) == 1

        # 5. Lean admit and sorryAx keywords rejected
        f5 = root / "bad5.lean"
        f5.write_text("theorem bad : True := by admit\ndef x := sorryAx\n", encoding="utf-8")
        _, v5 = scan_lean_file(f5, "bad5.lean")
        checks["reject_lean_admit_keyword"] = len(v5) == 2

        # 6. Lean native_decide rejected
        f6 = root / "bad6.lean"
        f6.write_text("theorem bad : 1 = 1 := by native_decide\n", encoding="utf-8")
        _, v6 = scan_lean_file(f6, "bad6.lean")
        checks["reject_lean_native_decide"] = len(v6) == 1

        # 7. TS/JS eval after "/*" inside string literal
        f7 = root / "bad7.ts"
        f7.write_text('const s = "/*"; eval("1+1");\n', encoding="utf-8")
        _, v7 = scan_ts_file(f7, "bad7.ts")
        checks["reject_js_eval_after_slash_star_string_literal"] = len(v7) == 1

        # 8. TS/JS nested ${...} template interpolation with eval + new Function after template
        f8 = root / "bad8.ts"
        f8.write_text("const t = `/* ${{ a: eval('1') }.a}`;\nconst f = new Function('return 1');\n", encoding="utf-8")
        _, v8 = scan_ts_file(f8, "bad8.ts")
        checks["reject_ts_template_interpolation_eval_and_new_function"] = len(v8) == 2

        # 9. TS/JS child_process/execSync/spawnSync rejected (while string literal mentioning them passes)
        f9a = root / "bad9.ts"
        f9a.write_text("import { execSync, spawnSync } from 'node:child_process';\nexecSync('echo hi');\nspawnSync('echo');\n", encoding="utf-8")
        f9b = root / "good9.ts"
        f9b.write_text("const note = 'never call execSync( or eval( or spawnSync(';\nexport default note;\n", encoding="utf-8")
        _, v9a = scan_ts_file(f9a, "bad9.ts")
        _, v9b = scan_ts_file(f9b, "good9.ts")
        checks["reject_ts_child_process_and_allow_literal"] = len(v9a) == 3 and len(v9b) == 0

        # 10. TS @ts-ignore and @ts-expect-error suppression comments rejected
        f10 = root / "bad10.ts"
        f10.write_text("// @ts-ignore\nconst a = 1;\n/* @ts-expect-error */\nconst b = 2;\n", encoding="utf-8")
        _, v10 = scan_ts_file(f10, "bad10.ts")
        checks["reject_ts_suppression_comments"] = len(v10) == 2

        # 11. Python eval/os.system/pickle.loads after string literal (zero-exemption tokenize scanner)
        f11 = root / "bad11.py"
        f11.write_text('x = "# not a comment"; eval("1+1"); os.system("echo hi"); pickle.loads(b"")\n', encoding="utf-8")
        _, v11 = scan_python_file(f11, "bad11.py")
        checks["reject_python_eval_after_string_literal"] = len(v11) == 3

        # 12. TS regex literal containing quotes (`/"/g`) MUST NOT desynchronize trailing code/comments
        f12 = root / "bad12.ts"
        f12.write_text(
            'const esc = s.replace(/"/g, \'&quot;\').replace(/\'/g, \'&#39;\');\n'
            'const h = `nonce="${esc}"`;\n'
            '// @ts-ignore\n'
            'eval("pwned");\n',
            encoding="utf-8",
        )
        _, v12 = scan_ts_file(f12, "bad12.ts")
        checks["reject_ts_eval_and_ignore_after_quote_regex_literal"] = len(v12) == 2

        # 13. TS dynamic import('node:child_process') rejected
        f13 = root / "bad13.ts"
        f13.write_text("const cp = await import('node:child_process');\n", encoding="utf-8")
        _, v13 = scan_ts_file(f13, "bad13.ts")
        checks["reject_ts_dynamic_child_process_import"] = len(v13) == 1

        # 14. Python `from os import system` and `shell=True` rejected
        f14 = root / "bad14.py"
        f14.write_text("from os import system\nimport subprocess\nsubprocess.run('echo', shell=True)\n", encoding="utf-8")
        _, v14 = scan_python_file(f14, "bad14.py")
        checks["reject_python_from_import_and_shell_true"] = len(v14) == 2

    passed = all(checks.values())
    return {
        "schema_version": "hono-trust-selftest-v1",
        "ok": passed,
        "passed": passed,
        "total_checks": len(checks),
        "passed_checks": sum(1 for v in checks.values() if v),
        "checks": checks,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Anti-Goodhart Dual-TCB trust boundary auditor.")
    sub = parser.add_subparsers(dest="cmd")

    p_b = sub.add_parser("boundary", help="Audit project Dual-TCB trust boundary.")
    p_b.add_argument("--repo", default=str(REPO_ROOT))
    p_b.add_argument("--max-tier1-pct", type=float, default=5.0)
    p_b.add_argument("--self-test", action="store_true")
    p_b.add_argument("--write", default="", help="Optional output JSON path (default stdout only).")
    p_b.add_argument("--pretty", action="store_true")

    p_s = sub.add_parser("self-test", help="Run hard-negative scanner self-tests.")
    p_s.add_argument("--pretty", action="store_true")

    args = parser.parse_args()
    if args.cmd == "self-test":
        res = run_self_tests()
        print(json.dumps(res, indent=2 if args.pretty else None))
        return 0 if res["ok"] else 1

    repo = Path(getattr(args, "repo", str(REPO_ROOT))).resolve()
    rep = audit_boundary(repo, max_tier1_pct=getattr(args, "max_tier1_pct", 5.0))
    if getattr(args, "self_test", False):
        st = run_self_tests()
        rep["self_test"] = st
        rep["ok"] = bool(rep["ok"] and st["ok"])
        rep["passed"] = rep["ok"]

    rendered = json.dumps(rep, indent=2 if getattr(args, "pretty", False) else None) + "\n"
    write_path = getattr(args, "write", "")
    if write_path:
        Path(write_path).write_text(rendered, encoding="utf-8", newline="\n")
    else:
        print(rendered, end="")
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
