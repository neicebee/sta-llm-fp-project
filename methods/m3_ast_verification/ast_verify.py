"""Method3 step 2: verify the first-pass report against AST evidence (from method3_colab_original.ipynb).

Changes from the Colab original are wiring only: call_llm / run_baseline now come
from sta_common (shared model + frozen baseline) and extract_static_evidence from
ast_evidence.py. Prompt, filtering and verdict logic are unchanged.
"""
from sta_common.baseline import run_baseline
from sta_common.llm import call_llm

from ast_evidence import extract_static_evidence

import ast
import hashlib
import json
import re
from collections import Counter

import pandas as pd

STRICT_FILTER = False
MAX_CALLS, MAX_CONDITIONS, MAX_MEMORY, MAX_ARITH, MAX_ASSIGN, MAX_KEY_OPS = 60, 30, 30, 30, 30, 8
KEY_ROLES = {"sink_candidate", "allocation_candidate", "release_candidate", "write_candidate"}
CHECK_ROLES = {"check_candidate", "transform_candidate"}
_STOP = {"null", "true", "false", "none", "int", "char", "void", "size_t", "str", "list", "dict", "self",
         "return", "if", "else", "for", "while", "sizeof", "unsigned", "long", "const", "struct", "the", "and",
         "not", "user", "input", "data", "code", "function", "buffer", "pointer", "string", "file", "path"}

AST_VERIFY_LOG = {}
_M3_EVIDENCE_CACHE = {}

def _m3_key(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()[:12]


def _m3_short(s, n: int = 100) -> str:
    s = re.sub(r"\s+", " ", str(s or "")).strip()
    return s if len(s) <= n else s[: n - 3] + "..."


def _m3_tokens(s) -> list:
    return re.findall(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*", str(s or ""))


def _m3_ln(f: dict) -> int:
    return f["location"]["start_line"]


_M3_VERDICT_RE = re.compile(r"^(?:final\s+)?(?:verdict|answer)?\s*[:\-]?\s*(not\s+vulnerable|vulnerable|safe)\b", re.I)


def _m3_first_line_verdict(text):
    """첫 줄의 Vulnerable / Safe 만 읽는다. 읽지 못하면 None (본문으로 추측하지 않음)."""
    if not isinstance(text, str):
        return None
    for line in text.strip().splitlines():
        line = line.replace("*", "").replace("`", "").replace("#", "").strip()
        if not line:
            continue
        m = _M3_VERDICT_RE.match(line)
        return m.group(1).lower().startswith("vulnerable") if m else None
    return None


def _m3_get_evidence(code, cwe, lang) -> dict:
    key = (_m3_key(code), str(cwe), str(lang))
    if key not in _M3_EVIDENCE_CACHE:
        _M3_EVIDENCE_CACHE[key] = extract_static_evidence(code, cwe, lang)   # 1번 담당 함수
    return _M3_EVIDENCE_CACHE[key]


def _m3_number_lines(code: str) -> str:
    lines = code.replace("\r\n", "\n").split("\n")
    w = len(str(len(lines)))
    return "\n".join(f"{i:>{w}} | {ln}" for i, ln in enumerate(lines, 1))

def _m3_take(items, cap, priority=None):
    """cap 개까지 고르되 priority 조건을 만족하는 항목을 우선 선택, 출력은 줄 번호 순"""
    if len(items) <= cap:
        return sorted(items, key=_m3_ln), 0
    pri = [x for x in items if priority and priority(x)]
    rest = [x for x in items if x not in pri]
    chosen = (pri + rest)[:cap]
    return sorted(chosen, key=_m3_ln), len(items) - cap


def _m3_py_arg_form(text: str):
    try:
        node = ast.parse(text.strip(), mode="eval").body
    except Exception:
        return None
    if isinstance(node, ast.JoinedStr):
        return "f-string"
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return "concatenation or %-formatting"
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return ".format() call"
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return "constant string"
    if isinstance(node, ast.Name):
        return "variable (see its assignments)"
    return None


def _m3_key_operation_lines(facts, by_id, contexts) -> list:
    """위험 연산 주변의 구조적 맥락: 관련 대입, 조건문, 조기 종료, 검사/변환 후보 호출"""
    anchors = [f for f in facts if (f["kind"] == "call" and set(f.get("role_hints", [])) & KEY_ROLES)
               or (f["kind"] == "memory_access" and f.get("mode") in {"write", "read_write"})]
    anchors, omitted = _m3_take(anchors, MAX_KEY_OPS)
    out = []
    for a in anchors:
        a_ln = _m3_ln(a)
        hints = sorted(set(a.get("role_hints", [])) & KEY_ROLES)
        out.append(f"* L{a_ln} {_m3_short(a['text'], 90)}" + (f"   [name-based hint: {', '.join(hints)}]" if hints else ""))
        if a["kind"] == "call" and a.get("callee", "").rsplit(".", 1)[-1] in {"execute", "executemany", "executescript"}:
            args = a.get("arguments", [])
            form = _m3_py_arg_form(args[0]) if args else None
            if form:
                out.append(f"    - query argument form: {form}")
            if len(args) >= 2:
                out.append("    - extra argument(s) follow the query (possible parameter binding; unverified)")
        ctx = contexts.get(a["id"])
        related = set(ctx["related_evidence_ids"]) if ctx else set()
        enclosing = {b["condition_id"]: b["branch"] for b in a.get("enclosing_branches", [])}
        related.update(enclosing)
        lines = []
        for fid in related:
            r = by_id.get(fid)
            if not r or r["id"] == a["id"]:
                continue
            k, ln = r["kind"], _m3_ln(r)
            if k == "assignment":
                txt = f"related assignment L{ln}: {_m3_short(r['text'], 90)}"
            elif k == "condition":
                pos = "before" if ln < a_ln else "at/after"
                inside = f"; the operation is inside its {enclosing[fid]} branch" if fid in enclosing else ""
                txt = f"related condition L{ln} ({pos} the operation): {_m3_short(r['text'], 90)}{inside}"
            elif k == "call" and set(r.get("role_hints", [])) & CHECK_ROLES:
                roles = ", ".join(sorted(set(r["role_hints"]) & CHECK_ROLES))
                txt = f"related call L{ln} {_m3_short(r['callee'], 50)} (name suggests {roles}; unverified)"
            elif k in {"return", "exit"} and r.get("enclosing_branches"):
                b = r["enclosing_branches"][-1]
                cond = by_id.get(b["condition_id"])
                if not cond:
                    continue
                txt = (f"early-exit statement L{ln} `{_m3_short(r['text'], 40)}` inside the {b['branch']} branch "
                       f"of the condition at L{_m3_ln(cond)}")
            elif k == "parameter":
                txt = f"parameter `{r.get('name')}` of the enclosing function (L{ln}; possible external input, unverified)"
            else:
                continue
            lines.append((abs(ln - a_ln), txt))
        lines.sort(key=lambda x: x[0])
        out += [f"    - {t}" for _, t in lines[:8]]
    if omitted:
        out.append(f"(+{omitted} more key operations not shown)")
    return out


def build_evidence_summary(evidence: dict) -> str:
    """extract_static_evidence 결과에서 LLM 검증에 필요한 사실만 골라 텍스트로 요약"""
    facts = evidence["evidence"]
    by_id = {f["id"]: f for f in facts}
    contexts = {c["anchor_id"]: c for c in evidence["review_contexts"]}
    parse = evidence["parse"]
    out = [f"Parser: {parse.get('engine', 'n/a')} | parse status: {parse['status']}"]
    for d in parse.get("diagnostics", [])[:3]:
        out.append("  parse diagnostic: " + _m3_short(json.dumps(d, ensure_ascii=False), 120))

    funcs = [f for f in facts if f["kind"] == "function"]
    out.append("Functions defined: " + (", ".join(f"{f['name']} (L{_m3_ln(f)})" for f in funcs) or "none"))

    def section(title, kind, cap, fmt, priority=None):
        items = [f for f in facts if f["kind"] == kind]
        chosen, omitted = _m3_take(items, cap, priority)
        out.append(f"{title}:" + ("" if chosen else " none"))
        out.extend("  " + fmt(f) for f in chosen)
        if omitted:
            out.append(f"  (+{omitted} more not shown)")

    def fmt_call(f):
        hints = sorted(set(f.get("role_hints", [])))
        args = ", ".join(_m3_short(a, 40) for a in f.get("arguments", []))
        return f"L{_m3_ln(f)} {_m3_short(f['callee'], 50)}({args})" + (f"   [name-based hints: {', '.join(hints)}]" if hints else "")

    section("Function calls", "call", MAX_CALLS, fmt_call, priority=lambda f: bool(f.get("role_hints")))
    section("Conditions", "condition", MAX_CONDITIONS,
            lambda f: f"L{_m3_ln(f)} {f.get('control_kind', 'condition')}: {_m3_short(f['text'], 100)}")
    section("Memory accesses", "memory_access", MAX_MEMORY,
            lambda f: f"L{_m3_ln(f)} {f.get('mode', '')}: {_m3_short(f['text'], 80)}",
            priority=lambda f: f.get("mode") in {"write", "read_write"})
    section("Arithmetic", "arithmetic", MAX_ARITH,
            lambda f: f"L{_m3_ln(f)} {_m3_short(f['text'], 80)} (operator {f.get('operator')})")
    section("Assignments", "assignment", MAX_ASSIGN,
            lambda f: f"L{_m3_ln(f)} {_m3_short(', '.join(f.get('targets', [])), 40)} {f.get('operator', '=')} {_m3_short(f.get('value'), 80)}")

    key_lines = _m3_key_operation_lines(facts, by_id, contexts)
    out.append("Key operations and their structural context (same-scope lexical relations, not proven data flow):"
               + ("" if key_lines else " none"))
    out.extend("  " + x for x in key_lines)
    return "\n".join(out)

def extract_report_references(report_text: str) -> dict:
    names = []
    for span in re.findall(r"`([^`\n]+)`", report_text or ""):
        names += _m3_tokens(span)
    names += re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\(", report_text or "")
    uniq = []
    for n in names:
        if len(n) >= 3 and n.lower() not in _STOP and n not in uniq:
            uniq.append(n)
    lines = []
    for m in re.finditer(r"(?:\blines?\s*#?|\bL(?=\d)|줄\s*|라인\s*)(\d+)(?:\s*[-–~]\s*(\d+))?", report_text or "", re.I):
        lines += [int(g) for g in m.groups() if g]
    for m in re.finditer(r"(\d+)\s*번째\s*(?:줄|라인)", report_text or ""):
        lines.append(int(m.group(1)))
    return {"names": uniq, "lines": sorted(set(lines))}


def check_references(refs: dict, evidence: dict) -> dict:
    facts = evidence["evidence"]
    source = evidence["source"].replace("\r\n", "\n")
    n_lines = len(source.split("\n"))
    functions = {f["name"] for f in facts if f["kind"] == "function"}
    callees = {f["callee"] for f in facts if f["kind"] == "call"}
    bases = {c.rsplit(".", 1)[-1] for c in callees}
    symbols = set()
    for f in facts:
        for k in ("symbols", "target_symbols", "value_symbols"):
            symbols.update(f.get(k, []))
    found, missing = [], []
    for name in refs["names"]:
        base = name.rsplit(".", 1)[-1]
        if name in callees or base in bases:
            found.append((name, "called in code"))
        elif base in functions:
            found.append((name, "defined in code"))
        elif name.split(".")[0] in symbols or base in symbols:
            found.append((name, "identifier in code"))
        elif re.search(rf"(?<![A-Za-z0-9_]){re.escape(base)}(?![A-Za-z0-9_])", source):
            found.append((name, "appears only as text (e.g. comment/string)"))
        else:
            missing.append(name)
    bad_lines = [n for n in refs["lines"] if n < 1 or n > n_lines]
    if not refs["names"]:
        flag = "no_checkable_references"
    elif not missing:
        flag = "all_cited_found"
    elif not found:
        flag = "none_cited_found"
    else:
        flag = "some_cited_missing"
    return {"found": found, "missing": missing, "lines_out_of_range": bad_lines, "n_lines": n_lines, "flag": flag}


def _m3_format_reference_check(check: dict, refs: dict) -> str:
    out = []
    if check["found"]:
        out.append("Identifiers named in the report that DO appear in the code: "
                   + ", ".join(f"{n} ({k})" for n, k in check["found"]))
    if check["missing"]:
        out.append("Identifiers named in the report that do NOT appear anywhere in the code: "
                   + ", ".join(check["missing"])
                   + "  (may be a hallucinated code reference, or just a suggested fix; judge from context)")
    if refs["lines"]:
        if check["lines_out_of_range"]:
            out.append(f"Line numbers cited by the report outside the file (it has {check['n_lines']} lines): "
                       + ", ".join(map(str, check["lines_out_of_range"])))
        else:
            out.append("Line numbers cited by the report are within the file's range.")
    return "\n".join(out) if out else "The report names no specific identifiers or line numbers that could be checked."

def build_verification_prompt(code: str, lang: str, report_text: str, evidence: dict, check: dict, refs: dict) -> str:
    language = "Python" if str(lang).strip().lower() in {"python", "py", "python3"} else "C"
    return f"""You are verifying a first-pass vulnerability report against objective facts that a static parser (AST) extracted from the source code.
The first-pass reviewer said the {language} code below is VULNERABLE. Your job is to filter out false positives: keep "Vulnerable" only if the report's claims are really backed by the code.

=== Source code (line numbers in the left margin are not part of the code) ===
{_m3_number_lines(code)}

=== First-pass report ===
(The first-pass reviewer saw the code WITHOUT line numbers, so its line references may be off by a few lines.)
{report_text.strip()}

=== Static facts extracted by the parser ===
{build_evidence_summary(evidence)}

=== Automatic check of the report's code references ===
{_m3_format_reference_check(check, refs)}

=== Important limits of the static facts ===
- They are syntactic only: no data-flow, no reachability, no value-range proof. Name-based hints are unverified.
- "Related" items are lexical relations in the same function, not proof that a check guards the operation.
- Absence of a fact is not proof of safety, and presence of a dangerous function is not proof of a vulnerability.

=== Task ===
1. List each concrete claim of the first-pass report (called function, variable, line, dangerous operation, missing protection, attack path).
   Mark each one:
   - SUPPORTED: matches the code and static facts
   - UNSUPPORTED: refers to something that is not in the code, or is contradicted by the code
   - UNVERIFIABLE: cannot be decided from the code
2. A "missing protection" claim is UNSUPPORTED if the code shows a check, bound, NULL check, escaping, or parameter binding that actually covers the data reaching the operation. A check that exists but does not cover that data does not make the claim unsupported.
3. Final verdict: "Vulnerable" only if at least one core claim is SUPPORTED and the code really lacks effective protection for it. If the core claims are UNSUPPORTED, answer "Safe".

=== Output format (follow exactly) ===
Line 1: exactly one word, "Vulnerable" or "Safe"
Then a section "Claim verification:" with one line per claim, formatted as
- <claim in a few words> => SUPPORTED|UNSUPPORTED|UNVERIFIABLE : <evidence, e.g. line number or fact>
Then a line "Reason: <2-3 sentences>"
"""

def run_method3_ast_verify(code: str, cwe: str = None, lang: str = None,
                           baseline_report: str = None, report: str = None) -> tuple[bool, str]:
    """AST 근거 기반 보고서 검증 + FP 필터링.
    baseline_report(= report): 검증할 1차 보고서 텍스트. evaluate_method 가 row["Baseline_reply"] 를 넘겨줌.
    없으면 run_baseline 으로 새로 생성."""
    if baseline_report is not None:
        report = baseline_report
    if not isinstance(report, str) or not report.strip() or report.strip() == "ERROR":
        _, report = run_baseline(code, cwe, lang)

    key = _m3_key(code)
    first_pass = _m3_first_line_verdict(report)
    evidence = _m3_get_evidence(code, cwe, lang)
    status = evidence["parse"]["status"]
    if status == "unavailable":
        raise RuntimeError("정적 분석 도구 사용 불가: " + json.dumps(evidence["parse"]["diagnostics"], ensure_ascii=False))
    refs = extract_report_references(report)
    check = check_references(refs, evidence)
    log = {"first_pass": first_pass, "final": None, "flag": check["flag"], "parse_status": status,
           "n_found": len(check["found"]), "n_missing": len(check["missing"]), "claims": {}, "note": ""}
    AST_VERIFY_LOG[key] = log

    header = [f"[Method3 - AST 근거 검증] 1차 보고서 판정: "
              f"{'Vulnerable' if first_pass else 'Safe' if first_pass is False else '알 수 없음'} | 참조 검사: {check['flag']}"]

    if first_pass is False:
        log.update(final=False, note="first_pass_safe")
        return False, "\n".join(["Safe"] + header + ["1차 보고서가 Safe 이므로 검증 없이 유지"])
    if status in ("error", "unsupported_language") and first_pass is True:
        log.update(final=True, note="unverified_parse_error")
        return True, "\n".join(["Vulnerable"] + header + [f"정적 파싱 실패({status}) -> 미검증 상태로 1차 판정 유지"])

    prompt = build_verification_prompt(code, lang, report, evidence, check, refs)
    reply, verdict = "", None
    for attempt in range(2):
        reply = call_llm(prompt if attempt == 0 else prompt + "\n\nIMPORTANT: the first line must be exactly Vulnerable or Safe.")
        verdict = _m3_first_line_verdict(reply)
        if verdict is not None:
            break

    if verdict is None:
        if first_pass is None:
            raise ValueError("1차 보고서와 검증 응답 모두 판정을 읽을 수 없습니다.")
        log.update(final=first_pass, note="verification_format_error")
        return first_pass, "\n".join(["Vulnerable" if first_pass else "Safe"] + header
                                     + ["검증 응답 형식 오류 -> 1차 판정 유지(미검증)", _m3_short(reply, 300)])

    counts = Counter(m.upper() for m in re.findall(r"=>\s*(UNSUPPORTED|SUPPORTED|UNVERIFIABLE)", reply, re.I))
    log["claims"] = dict(counts)
    final, note = verdict, ""
    if STRICT_FILTER and check["flag"] == "none_cited_found" and final:
        final, note = False, "STRICT_FILTER: 보고서가 언급한 식별자가 코드에 하나도 없어 Safe 로 강등"
    log.update(final=final, note=note or "llm_verified")

    body = reply.strip().split("\n", 1)
    out = ["Vulnerable" if final else "Safe"] + header
    out.append(f"검증된 claim: SUPPORTED {counts.get('SUPPORTED', 0)} / UNSUPPORTED {counts.get('UNSUPPORTED', 0)} "
               f"/ UNVERIFIABLE {counts.get('UNVERIFIABLE', 0)}")
    if check["missing"]:
        out.append("코드에 없는 언급 식별자: " + ", ".join(check["missing"]))
    if note:
        out.append(note)
    out.append(body[1].strip() if len(body) > 1 else "")
    return final, "\n".join(out)


def make_ast_verify_fn(df, report_col: str = "Baseline_reply"):
    """이미 저장된 보고서(df[report_col])를 코드별로 찾아 검증하는 함수를 만든다 (evaluate_method 에 그대로 전달 가능)."""
    reports = {_m3_key(r["code"]): r[report_col] for _, r in df.iterrows()}

    def fn(code, cwe=None, lang=None):
        return run_method3_ast_verify(code, cwe, lang, report=reports.get(_m3_key(code)))
    return fn


def _m3_confusion(gt, pred):
    tp = fn = fp = tn = 0
    for g, p in zip(gt, pred):
        if p is None:
            continue
        tp += g and p
        fn += g and not p
        fp += (not g) and p
        tn += (not g) and not p
    return {"TP": tp, "FN": fn, "FP": fp, "TN": tn,
            "Recall (%)": round(tp / (tp + fn) * 100, 2) if tp + fn else 0.0,
            "FPR (%)": round(fp / (fp + tn) * 100, 2) if fp + tn else 0.0}


def method3_report(df_result):
    """1차 보고서 대비 Method3 의 FP 감소, TP 손실, 참조 검사 플래그 분포를 출력하고 표로 반환"""
    rows = []
    for _, r in df_result.iterrows():
        log = AST_VERIFY_LOG.get(_m3_key(r["code"]))
        if log:
            rows.append({"cwe": r["cwe"], "filename": r["filename"], "gt": r["ground_truth"], **log})
    if not rows:
        print("검증 로그가 없습니다. Method3 를 먼저 실행하세요.")
        return None
    d = pd.DataFrame(rows)
    table = pd.DataFrame([{"단계": "1차 보고서(검증 전)", **_m3_confusion(d["gt"], d["first_pass"])},
                          {"단계": "AST 근거 검증 후(Method3)", **_m3_confusion(d["gt"], d["final"])}])
    print(table.to_string(index=False))
    fp_fixed = d[(~d["gt"]) & (d["first_pass"] == True) & (d["final"] == False)]
    tp_lost = d[(d["gt"]) & (d["first_pass"] == True) & (d["final"] == False)]
    print(f"\nFP 로 판정됐다가 Safe 로 바뀐 파일: {len(fp_fixed)}건 / TP 였다가 Safe 로 바뀐(손실) 파일: {len(tp_lost)}건")
    for _, r in pd.concat([fp_fixed, tp_lost]).iterrows():
        print(f"  - {r['cwe']} {r['filename']} (gt={r['gt']}) flag={r['flag']} claims={r['claims']} note={r['note']}")
    print("\n참조 검사 플래그 분포(1차 보고서가 Vulnerable 인 경우, 안전 코드 / 취약 코드):")
    vuln_first = d[d["first_pass"] == True]
    print(pd.crosstab(vuln_first["flag"], vuln_first["gt"].map({True: "취약 코드", False: "안전 코드"})).to_string())
    return table
