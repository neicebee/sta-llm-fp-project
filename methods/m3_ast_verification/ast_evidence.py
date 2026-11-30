"""Method3 step 1: AST/tree-sitter static evidence extraction (from method3_colab_original.ipynb, unchanged)."""
import ast
import hashlib
import json
import re
from importlib.metadata import version, PackageNotFoundError

__all__ = ["extract_static_evidence", "format_static_evidence"]

# 호출 이름 목록 하드코딩
CALL_HINTS = {
    "CWE-22": {
        "sink_candidate": {"fopen", "open", "os.open", "readfile", "unlink", "remove"},
        "transform_candidate": {"realpath", "os.path.realpath", "os.path.abspath"},
        "check_candidate": {"strncmp", "strcmp", "strstr", "os.path.commonpath"},
    },
    "CWE-77": {
        "sink_candidate": {"system", "popen", "execl", "execv", "execvp", "os.system", "os.popen", "subprocess.run", "subprocess.Popen", "subprocess.call"},
        "transform_candidate": {"shlex.quote"},
    },
    "CWE-79": {
        "sink_candidate": {"render_template_string", "flask.render_template_string", "render_template", "flask.render_template", "Response", "flask.Response", "Markup", "markupsafe.Markup"},
        "transform_candidate": {"escape", "html.escape", "markupsafe.escape", "flask.escape", "bleach.clean"},
    },
    "CWE-89": {
        "sink_candidate": {"execute", "executemany", "executescript"},
    },
    "CWE-190": {"allocation_candidate": {"malloc", "calloc", "realloc"}},
    "CWE-416": {"release_candidate": {"free"}, "allocation_candidate": {"malloc", "calloc", "realloc"}},
    "CWE-476": {"allocation_candidate": {"malloc", "calloc", "realloc"}},
    "CWE-787": {
        "write_candidate": {"strcpy", "strncpy", "strcat", "strncat", "memcpy", "memmove", "memset", "sprintf", "snprintf", "gets", "fgets", "scanf", "read", "recv"},
        "allocation_candidate": {"malloc", "calloc", "realloc"},
    },
}
INPUT_NAMES = {"input", "getenv", "gets", "fgets", "scanf", "read", "recv"}
LIMITS = [
    "AST structure only; no executable/reachable-path or vulnerability verdict.",
    "No interprocedural taint, alias/heap analysis, CFG dominance, type/range proof, or macro expansion.",
    "Name-based API hints are unverified; a check/escape/canonicalization call does not prove safety.",
    "Related assignments use lexical names in the same scope, include all definitions, and ignore kills/path feasibility.",
    "Enclosing branches are syntactic nesting only; earlier checks are not assumed to guard a later operation.",
    "No matching evidence or a parse failure must not be interpreted as Safe.",
]


def _hints(name, cwe):
    out = []
    for role, names in CALL_HINTS.get(cwe, {}).items():

        if name in names or (cwe == "CWE-89" and name.rsplit(".", 1)[-1] in names):
            out.append(role)
    if name in INPUT_NAMES or name.startswith(("request.args.", "request.form.", "request.values.")):
        out.append("input_candidate")
    return out


def _normalise_cwe(cwe):
    if cwe is None:
        return None
    match = re.fullmatch(r"(?:CWE[-_ ]*)?(\d+)", str(cwe).strip(), re.I)
    return f"CWE-{int(match.group(1))}" if match else str(cwe)


class _Collector:
    def __init__(self, code, lang, cwe):
        self.code, self.lang, self.cwe = code, lang, cwe
        self.facts, self.diagnostics = [], []
        self.scope = "module"
        self.branches = []
        self.parser = {}

    def add(self, kind, location, text, **data):
        fact = {"id": f"E{len(self.facts)+1:04d}", "kind": kind,
                "scope": self.scope, "location": location, "text": text,
                "enclosing_branches": [dict(x) for x in self.branches], **data}
        self.facts.append(fact)
        return fact

    def result(self, status):

        contexts = []
        for anchor in self.facts:
            if anchor["kind"] not in {"call", "return", "memory_access"}:
                continue
            names = set(anchor.get("symbols", []))
            related = set()
            scope_facts = [f for f in self.facts if f["scope"] == anchor["scope"]]
            changed = True
            while changed:
                changed = False
                for f in scope_facts:
                    if f["kind"] == "assignment" and names.intersection(f.get("target_symbols", [])):
                        related.add(f["id"])
                        new = set(f.get("value_symbols", [])) - names
                        if new:
                            names.update(new)
                            changed = True
            for f in scope_facts:
                if f["kind"] in {"parameter", "condition", "call", "memory_access", "exit", "declaration", "arithmetic"} and names.intersection(f.get("symbols", [])):
                    related.add(f["id"])
            related.update(x["condition_id"] for x in anchor["enclosing_branches"])

            for f in scope_facts:
                if f["kind"] in {"return", "exit"} and any(b["condition_id"] in related for b in f["enclosing_branches"]):
                    related.add(f["id"])
            related.discard(anchor["id"])
            contexts.append({"anchor_id": anchor["id"],
                             "relation": "same_scope_lexical_context_not_taint_path",
                             "function_definition_candidates": [f["id"] for f in self.facts
                                 if f["kind"] == "function" and f.get("name") == anchor.get("callee")],
                             "function_resolution": "name_match_only_not_call_graph",
                             "related_evidence_ids": [f["id"] for f in self.facts if f["id"] in related]})
        return {
            "schema_version": "1.0", "language": self.lang, "cwe": self.cwe,
            "source_sha256": hashlib.sha256(self.code.encode("utf-8")).hexdigest(),
            "source": self.code,
            "parse": {"status": status, **self.parser, "diagnostics": self.diagnostics},
            "evidence": self.facts, "review_contexts": contexts,
            "limitations": LIMITS.copy(),
        }


class _Python(_Collector, ast.NodeVisitor):
    def loc(self, n):
        return {"start_line": n.lineno, "end_line": n.end_lineno,
                "start_column_utf8": n.col_offset, "end_column_utf8": n.end_col_offset}

    def text(self, n):
        return ast.get_source_segment(self.code, n) or "" if n is not None else ""

    def symbols(self, n):
        return sorted({x.id for x in ast.walk(n) if isinstance(x, ast.Name)}) if n is not None else []

    def emit(self, kind, n, **data):
        return self.add(kind, self.loc(n), self.text(n), symbols=self.symbols(n), **data)

    def visit_FunctionDef(self, n):
        self.emit("function", n, name=n.name, decorators=[self.text(x) for x in n.decorator_list])
        old_scope, old_branches = self.scope, self.branches
        self.scope, self.branches = f"{old_scope}/{n.name}@{n.lineno}:{n.col_offset}", []
        args = n.args.posonlyargs + n.args.args + n.args.kwonlyargs
        args += [a for a in (n.args.vararg, n.args.kwarg) if a is not None]
        for a in args:
            self.add("parameter", self.loc(a), self.text(a), name=a.arg,
                     symbols=[a.arg], role_hint="input_candidate_unverified")
        for child in n.body:
            self.visit(child)
        self.scope, self.branches = old_scope, old_branches

        for child in n.decorator_list + n.args.defaults + [x for x in n.args.kw_defaults if x is not None]:
            self.visit(child)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, n):
        self.emit("function", n, name="<lambda>", decorators=[])
        old_scope, old_branches = self.scope, self.branches
        self.scope, self.branches = f"{old_scope}/lambda@{n.lineno}:{n.col_offset}", []
        for a in n.args.posonlyargs + n.args.args + n.args.kwonlyargs + [x for x in (n.args.vararg, n.args.kwarg) if x]:
            self.add("parameter", self.loc(a), self.text(a), name=a.arg, symbols=[a.arg], role_hint="input_candidate_unverified")
        self.visit(n.body)
        self.scope, self.branches = old_scope, old_branches
        for child in n.args.defaults + [x for x in n.args.kw_defaults if x is not None]:
            self.visit(child)

    def visit_ClassDef(self, n):
        self.emit("class", n, name=n.name)
        old = self.scope
        self.scope = f"{old}/{n.name}@{n.lineno}:{n.col_offset}"
        for child in n.body:
            self.visit(child)
        self.scope = old
        for child in n.bases + n.decorator_list + [x.value for x in n.keywords]:
            self.visit(child)

    def visit_Call(self, n):
        name = self.text(n.func)
        self.emit("call", n, callee=name, arguments=[self.text(a) for a in n.args],
                  keywords=[{"name": k.arg, "value": self.text(k.value)} for k in n.keywords],
                  role_hints=_hints(name, self.cwe), api_resolution="unresolved_syntactic_name")
        self.generic_visit(n)

    def _assign(self, n, targets, value, operator="="):
        self.emit("assignment", n, targets=[self.text(t) for t in targets], value=self.text(value),
                  target_symbols=sorted({s for t in targets for s in self.symbols(t)}),
                  value_symbols=self.symbols(value), operator=operator,
                  dependency_semantics="syntactic_expression_dependency")
        self.generic_visit(n)

    def visit_Assign(self, n):
        self._assign(n, n.targets, n.value)

    def visit_AnnAssign(self, n):
        self._assign(n, [n.target], n.value)

    def visit_AugAssign(self, n):
        self._assign(n, [n.target], n.value, type(n.op).__name__ + "=")

    def visit_NamedExpr(self, n):
        self._assign(n, [n.target], n.value, ":=")

    def _conditional(self, n, test, branches):
        f = self.emit("condition", test, control_kind=type(n).__name__)
        self.visit(test)
        for label, body in branches:
            self.branches.append({"condition_id": f["id"], "branch": label})
            for child in body:
                self.visit(child)
            self.branches.pop()

    def visit_If(self, n):
        self._conditional(n, n.test, [("then", n.body), ("else", n.orelse)])

    def visit_IfExp(self, n):
        self._conditional(n, n.test, [("then", [n.body]), ("else", [n.orelse])])

    def visit_While(self, n):
        self._conditional(n, n.test, [("loop_body", n.body), ("loop_else", n.orelse)])

    def visit_For(self, n):
        self.emit("iteration", n, target=self.text(n.target), iterable=self.text(n.iter))
        self._conditional(n, n.iter, [("iteration_body", n.body), ("loop_else", n.orelse)])

    visit_AsyncFor = visit_For

    def visit_Assert(self, n):
        self.emit("condition", n, control_kind="Assert", removable_with_optimization=True)
        self.generic_visit(n)

    def visit_Return(self, n):
        self.emit("return", n, value=self.text(n.value), value_symbols=self.symbols(n.value))
        self.generic_visit(n)

    def visit_Raise(self, n):
        self.emit("exit", n, exit_kind="raise", exits_function_proven=False)
        self.generic_visit(n)

    def visit_Import(self, n):
        self.emit("import", n, names=[{"name": a.name, "alias": a.asname} for a in n.names])

    def visit_ImportFrom(self, n):
        self.emit("import", n, module=n.module, level=n.level,
                  names=[{"name": a.name, "alias": a.asname} for a in n.names])

    def visit_BinOp(self, n):
        self.emit("arithmetic", n, operator=type(n.op).__name__, left=self.text(n.left), right=self.text(n.right))
        self.generic_visit(n)

    def visit_Subscript(self, n):
        self.emit("memory_access", n, access_kind="subscript", mode=type(n.ctx).__name__,
                  base=self.text(n.value), index=self.text(n.slice),
                  role_hints=["input_candidate"] if self.text(n.value) in {"request.args", "request.form", "request.values", "request.cookies", "request.headers"} else [])
        self.generic_visit(n)

    def visit_Compare(self, n):
        self.emit("comparison", n, operators=[type(x).__name__ for x in n.ops])
        self.generic_visit(n)

    def visit_Try(self, n):
        self.emit("control_structure", n, control_kind=type(n).__name__, semantics="exception_paths_not_modelled")
        self.generic_visit(n)

    visit_TryStar = visit_Try

    def visit_Match(self, n):
        self.emit("control_structure", n, control_kind="Match", semantics="case_paths_not_modelled")
        self.generic_visit(n)

    def visit_ListComp(self, n):
        self.emit("control_structure", n, control_kind=type(n).__name__, semantics="comprehension_paths_not_modelled")
        old_scope, old_branches = self.scope, self.branches
        self.scope, self.branches = f"{old_scope}/comprehension@{n.lineno}:{n.col_offset}", []
        self.generic_visit(n)
        self.scope, self.branches = old_scope, old_branches

    visit_SetComp = visit_ListComp
    visit_DictComp = visit_ListComp
    visit_GeneratorExp = visit_ListComp


class _C(_Collector):
    def text(self, n):
        return self.raw[n.start_byte:n.end_byte].decode("utf-8") if n is not None else ""

    def loc(self, n):
        return {"start_line": n.start_point.row + 1, "end_line": n.end_point.row + 1,
                "start_column_utf8": n.start_point.column, "end_column_utf8": n.end_point.column}

    def descendants(self, n):
        if n is None:
            return
        stack = [n]
        while stack:
            x = stack.pop()
            yield x
            stack.extend(reversed(x.named_children))

    def symbols(self, n):
        return sorted({self.text(x) for x in self.descendants(n) if x.type == "identifier"})

    def emit(self, kind, n, **data):
        return self.add(kind, self.loc(n), self.text(n), symbols=self.symbols(n), **data)

    def _declarator_name(self, n):
        while n is not None:
            if n.type == "identifier":
                return self.text(n)
            nxt = n.child_by_field_name("declarator")
            if nxt is None and n.type == "parenthesized_declarator":
                nxt = next(iter(n.named_children), None)
            n = nxt
        return "<anonymous>"

    def walk(self, n):
        field = n.child_by_field_name
        typ = n.type
        if typ == "comment":
            return
        if typ == "function_definition":
            dec = field("declarator")
            name = self._declarator_name(dec)
            self.emit("function", n, name=name, declaration=self.text(dec))
            old_scope, old_branches = self.scope, self.branches
            self.scope, self.branches = f"{old_scope}/{name}@{n.start_point.row+1}:{n.start_point.column}", []
            for p in self.descendants(dec):
                if p.type == "parameter_declaration":
                    pname = self._declarator_name(p.child_by_field_name("declarator"))
                    self.add("parameter", self.loc(p), self.text(p), name=pname,
                             symbols=[] if pname == "<anonymous>" else [pname], role_hint="input_candidate_unverified")
            self.walk(field("body"))
            self.scope, self.branches = old_scope, old_branches
            return
        if typ in {"if_statement", "while_statement", "for_statement", "do_statement", "conditional_expression"}:
            cond = field("condition")
            f = self.emit("condition", cond or n, control_kind=typ,
                          implicit_true=cond is None)
            for child in n.named_children:
                label = None
                for key, branch in [("consequence", "then"), ("alternative", "else"), ("body", "loop_body")]:
                    if field(key) == child:
                        label = branch
                        break
                if label:
                    self.branches.append({"condition_id": f["id"], "branch": label})
                self.walk(child)
                if label:
                    self.branches.pop()
            return
        if typ == "call_expression":
            name = self.text(field("function"))
            args = field("arguments")
            self.emit("call", n, callee=name, arguments=[self.text(a) for a in args.named_children if a.type != "comment"] if args else [],
                      keywords=[], role_hints=_hints(name, self.cwe), api_resolution="unresolved_syntactic_name")
        elif typ in {"assignment_expression", "init_declarator"}:
            lhs = field("left") if typ == "assignment_expression" else field("declarator")
            rhs = field("right") if typ == "assignment_expression" else field("value")
            self.emit("assignment", n, targets=[self.text(lhs)], value=self.text(rhs),
                      target_symbols=self.symbols(lhs), value_symbols=self.symbols(rhs),
                      operator=self.text(field("operator")) or "=", dependency_semantics="syntactic_expression_dependency")
        elif typ == "declaration":
            self.emit("declaration", n, declared_type=self.text(field("type")))
        elif typ == "binary_expression":
            op = self.text(field("operator"))
            self.emit("comparison" if op in {"<", ">", "<=", ">=", "==", "!="} else "arithmetic", n,
                      operator=op, left=self.text(field("left")), right=self.text(field("right")))
        elif typ in {"subscript_expression", "pointer_expression", "field_expression"}:
            op = self.text(field("operator"))
            if typ != "pointer_expression" or op == "*":
                if typ != "field_expression" or op == "->":
                    mode = "read_or_address_context"
                    parent = n.parent
                    if parent and parent.type == "assignment_expression" and parent.child_by_field_name("left") == n:
                        mode = "write" if self.text(parent.child_by_field_name("operator")) == "=" else "read_write"
                    elif parent and parent.type == "update_expression":
                        mode = "read_write"
                    self.emit("memory_access", n, access_kind=typ, mode=mode,
                              base=self.text(field("argument")), index=self.text(field("index")),
                              evaluation_proven=False)
        elif typ in {"return_statement", "break_statement", "continue_statement", "goto_statement"}:
            self.emit("return" if typ == "return_statement" else "exit", n, exit_kind=typ)
        elif typ == "update_expression":
            self.emit("arithmetic", n, operator=self.text(field("operator")))
        elif typ in {"preproc_if", "preproc_ifdef", "preproc_elif", "preproc_else", "switch_statement", "case_statement"}:
            self.emit("control_structure", n, control_kind=typ, semantics="not_path_modelled")
        for child in n.named_children:
            self.walk(child)


def extract_static_evidence(code: str, cwe: str = None, lang: str = None) -> dict:
    """Return JSON-serialisable facts; never return True/False for vulnerability.

    Required language: 'C' or 'Python' (aliases 'c', 'py', 'python3').
    parse.status: ok / partial / error / unavailable / unsupported_language.
    Every evidence location is 1-based line, 0-based UTF-8 column, end-exclusive.
    Only code, cwe and language are accepted; no filenames/labels/LLM outputs.
    """
    if not isinstance(code, str):
        raise TypeError("code must be str")
    language = {"c": "c", "python": "python", "py": "python", "python3": "python"}.get(str(lang).strip().lower())
    cwe = _normalise_cwe(cwe)
    obj = (_Python if language == "python" else _C if language == "c" else _Collector)(code, language, cwe)
    if language is None:
        obj.diagnostics.append({"message": "Pass lang='C' or lang='Python'; language guessing is disabled."})
        return obj.result("unsupported_language")
    if language == "python":
        import sys
        obj.parser = {"engine": "python_ast", "version": sys.version.split()[0]}
        try:
            tree = ast.parse(code)
        except SyntaxError as exc:
            obj.diagnostics.append({"message": exc.msg, "line": exc.lineno, "column": exc.offset})
            return obj.result("error")
        obj.visit(tree)
        return obj.result("ok")
    try:
        from tree_sitter import Language, Parser
        import tree_sitter_c
    except ImportError as exc:
        obj.diagnostics.append({"message": str(exc), "install": "pip install tree-sitter==0.25.2 tree-sitter-c==0.24.1"})
        return obj.result("unavailable")
    try:
        obj.parser = {"engine": "tree_sitter_c", "version": version("tree-sitter"), "grammar_version": version("tree-sitter-c")}
        parser = Parser(Language(tree_sitter_c.language()))
        obj.raw = code.encode("utf-8")
        root = parser.parse(obj.raw).root_node
    except (ValueError, TypeError, RuntimeError, PackageNotFoundError) as exc:
        obj.diagnostics.append({"message": str(exc)})
        return obj.result("unavailable")
    for n in obj.descendants(root):
        if n.type == "ERROR" or n.is_missing:
            obj.diagnostics.append({"message": "Missing syntax" if n.is_missing else "Unparsed syntax", "location": obj.loc(n), "text": obj.text(n)})
    obj.walk(root)
    return obj.result("partial" if root.has_error else "ok")


def format_static_evidence(evidence: dict) -> str:
    """Serialise the complete evidence payload, without prompt or verdict logic.

    Does not silently truncate code or evidence. Token-budget selection belongs
    to the consumer. The JSON retains source/parse diagnostics/limitations.
    """
    return json.dumps(evidence, ensure_ascii=False, indent=2)
