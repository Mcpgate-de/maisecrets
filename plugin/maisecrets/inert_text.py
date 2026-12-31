"""Part D of #231: text that a program keeps as data and never runs, for C21 (maisecrets/ssh_consent.py).

A config word (DOCKER_HOST, GIT_SSH_COMMAND, sshCommand) or a path below ~/.ssh in such text sets nothing and starts
nothing. Two checks live here: whether a Python program on stdin is made only of the statement templates of the field
cases (a closed list, matched by the exact shape of each statement, never by what a name means), and whether a file
that a command writes is a text file that nothing runs or reads as settings, also after its links are resolved. Each
check answers False when it cannot tell: the caller then asks as before."""
from __future__ import annotations

import ast
import builtins
import os
import re

# a file that nothing runs: its last part ends in one of these (never .py: the next python or pytest runs it)
_TEXT_EXT = re.compile(r"\.(?:md|markdown|txt|rst|adoc|csv|tsv|log|html?|patch|diff)\Z", re.I)
# a file that a program runs or reads as settings, also when its name looks like text (Gate B round 2, R2-2): a dot
# folder or dot file, /etc or an ssh folder anywhere in the path; a startup, build or settings file as the last part
# (by its exact name, so the folder src is no rc file: Gate A round 3, M1)
_RUN_LATER = re.compile(r"(?:^|/)(?:\.(?!\.?(?:/|\Z))[^/]*|etc|ssh|ssh_config(?:\.d)?)(?:/|\Z)|(?:^|/)(?:"
                        r"conftest\.py|sitecustomize\.py|usercustomize\.py|setup\.py|noxfile\.py|[^/]*\.pth|"
                        r"(?:GNU)?[Mm]akefile|[Jj]ustfile|Taskfile[^/]*|package\.json|[^/]*\.(?:sh|bash|zsh|fish|mk|command)|"
                        r"(?:bash|zsh|ksh|csh|tcsh|mksh|fish|input|npm|yarn|python|wget|curl|net|gem|irb|pry|vim|ex|"
                        r"screen|lynx|mail)rc|(?:bash_)?profile|zshenv|zlogin|zlogout|bash_login|bash_logout|"
                        r"environment|claude(?:\.local)?\.md|agents\.md|gemini\.md)\Z", re.I)    # agent rules: R6-3
# a name which changes what ssh or git run or where they look (R2-2; more names in Gate B round 3, R3-3)
CRITICAL_NAME = (r"(?:PATH|(?-i:GIT_\w+)|DOCKER_HOST|DOCKER_CONTEXT|DOCKER_CONFIG|"
                 r"SSH_\w+|\w*_SSH\w*|\w*SSH_COMMAND\w*|sshCommand|RSYNC_RSH|CVS_RSH|LD_\w+|DYLD_\w+|BASH_ENV|ENV|"
                 r"HOME|ZDOTDIR|XDG_CONFIG_HOME|PROMPT_COMMAND|IFS|PS4|SHELLOPTS|BASHOPTS|CDPATH|PYTHON\w*|"
                 r"(?-i:CURL_HOME|WGETRC|GH_CONFIG_DIR|GNUPGHOME|GCONV_PATH|HOSTALIASES|LOCALDOMAIN|RES_OPTIONS|NETRC|"
                 r"NODE_OPTIONS|JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|JDK_JAVA_OPTIONS|LESS(?:OPEN|CLOSE|KEY\w*|SECURE)?)|PERL5\w*|RUBY\w*|PAGER|EDITOR|VISUAL|KUBECONFIG)")
# a git config key has a few dotted parts (core.sshCommand); the bound keeps the search linear on a long word
_SET_PREFIX = r"(?:export\s+|declare\s+-x\s+|setenv\s+|(?:[\w-]{1,64}\.){1,4})?"
# a line of a text file that sets such a name in shell or git config form (export X=…, X=…, core.sshCommand = …),
# or that sets any name to an ssh:// or rsync:// address. A name in prose (`PATH=` in backticks) sets nothing there
_SETS_CRITICAL = re.compile(r"(?:^|[;&|]|&&)[ \t]*" + _SET_PREFIX + CRITICAL_NAME + r"[ \t]*=|"
                            r"(?:^|[;&|])[ \t]*" + _SET_PREFIX + r"[A-Za-z_][\w.-]*[ \t]*=[ \t]*[\"']?(?:ssh|rsync)://",
                            re.I | re.M)
# the same anywhere: a program (Python) can pass such text to a process or into a file in any spelling
# case kept: a Python name path or home is no PATH
_NAMES_CRITICAL = re.compile(r"(?<![\w.])" + _SET_PREFIX + CRITICAL_NAME + r"[ \t]*=(?!=)|"
                             r"=[ \t]*[\"']?(?:ssh|rsync)://|"
                             # the name as a key: env['GIT_SSH_COMMAND'] = …, {"GIT_SSH_COMMAND": …} (Gate B round 4,
                             # R4-4). Not any quoted name: s.replace('DOCKER_HOST', …) is field case d
                             r"[\"']" + CRITICAL_NAME + r"[\"'][ \t]*(?:\][ \t]*=(?!=)|:)")


def sets_critical(text: str) -> bool:
    """A line of text that sets a critical name in shell or git config form (core.sshcommand = …): in any case, except
    GIT_…, CURL_HOME, WGETRC, GH_CONFIG_DIR, GNUPGHOME, GCONV_PATH, HOSTALIASES, LOCALDOMAIN, RES_OPTIONS, NETRC,
    NODE_OPTIONS, the JAVA options and the LESS names, which count in upper case only."""
    return bool(_SETS_CRITICAL.search(text))


def names_critical(text: str) -> bool:
    """A text that sets a critical name in any spelling (NAME=…, =ssh://…) or holds one as a key (env['NAME'] = …,
    {"NAME": …}): Gate B rounds 3 and 4. Read for the whole body of a Python program and for each text into a file."""
    return bool(_NAMES_CRITICAL.search(text))


def critical_text(text: str) -> bool:
    """Text that a file must not take without a question: names_critical or sets_critical (Gate B round 5, R5-3)."""
    return names_critical(text) or sets_critical(text)


def _ssh_reads(path: str) -> bool:
    try:
        from . import ssh_files
        return ssh_files.ssh_reads(path)
    except Exception:  # noqa: BLE001 - a check that cannot run takes the path for one ssh reads
        return True


def _quiet_name(path: str) -> bool:
    """A path as a text file by its name: no variable, no folder or file that a program runs or reads as settings (no
    dot folder or dot file, no startup, env, build or script file, nothing in /etc), a text ending, never .py."""
    return bool(path) and not re.search(r"[$`*?\[{]", path) and ".." not in path.replace("\\", "/").split("/") \
        and not _RUN_LATER.search(path.replace("\\", "/")) \
        and bool(_TEXT_EXT.search(path))


def _quiet_target(path: str, base: "str | None" = None) -> bool:
    """A file a command may write text into: its name as written and the path its links resolve to at hook time
    (relative to base, the folder the command works in after its cd) are each a quiet name, the file is no link, and
    ssh reads neither through the ssh files baseline or PATH (Gate B round 5, R5-3: notes.md -> .claude/…)."""
    if not _quiet_name(path):
        return False
    try:
        full = os.path.normpath(os.path.join(base or os.getcwd(), os.path.expanduser(path)))
        if os.path.islink(full):
            return False
        real = os.path.realpath(full)
    except (OSError, ValueError):            # ValueError: a NUL or a lone surrogate in the path
        return False
    return _quiet_name(real) and not _ssh_reads(full) and not _ssh_reads(real)


def text_file(path: str, body: str = "", base: "str | None" = None) -> bool:
    """A file that a command may write `body` into without a question: a quiet target, and no critical text."""
    path = path.replace("\\", "")
    if path in ("/dev/null", "/dev/stdout", "/dev/stderr"):
        return True
    return not critical_text(body) and _quiet_target(path, base)


# --- the Python templates (#231 part D, revised after Gate B round 5) ----------------------------------------------
# The only imports: `import re` and `from pathlib import Path`, as written. Every other statement must have one of the
# shapes below; anything else asks as on origin/next. A template that a gate finds a hole in is removed, not patched.
#   T1  NAME = 'text'  (a string constant or a + of them)
#   T2  NAME = Path(PATH)
#   T3  NAME = TEXT, where TEXT is open(PATH).read(), Path(PATH).read_text(), P.read_text() (P from T2), a name that
#       holds text, a string constant, TEXT.replace(STR, STR) or re.sub(STR, STR, TEXT), also chained
#   T4  assert A == B or A != B [, MSG] of constants, names, N.count(STR) and N[:k]
#   T5  open(PATH, 'w').write(TEXT), Path(PATH).write_text(TEXT), P.write_text(TEXT)
#   T6  print(constants and names of text; a name of a path asks: Gate A round 6, M1)
#   T7  def NAME(a, b, …): a helper of plain parameters whose body is T1 to T6; it is used only by calls
#       NAME('…', '…') with one string constant per parameter
# A write target is a constant, a + of them, a name bound once by T1 or T2, Path() of them or a helper parameter, at
# most nine parts deep (`_values` stops at depth 8: a longer target asks; Gate A round 6, L2). It never holds `..` or
# starts with `~` (Python does not expand it: Gate B round 6).
# A name is a local variable: no store to a builtin, to Path, re or a helper, and no other kind of store (no attribute
# or subscript target, no annotation, no for, with, lambda, comprehension, class or decorator).
_RESERVED = frozenset(dir(builtins)) | {"Path", "re", "__name__", "__file__"}


class _Program:
    def __init__(self, tree: ast.Module):
        self.tree = tree
        self.helpers: dict[str, ast.FunctionDef] = {}
        self.imported: set[str] = set()
        self.written: list[str] = []
        self.calls: dict[str, list[ast.Call]] = {}
        self.module: dict[str, str] = {}             # a module-level name -> str, path or text
        self.const: dict[str, ast.AST] = {}          # a name bound once by T1 or T2 -> its value

    # --- the whole program ------------------------------------------------------------------------------------
    def check(self) -> bool:
        body = self.tree.body
        for node in body:
            if isinstance(node, ast.FunctionDef):
                if node.name in _RESERVED or node.name in self.helpers or not self._plain_params(node):
                    return False
                self.helpers[node.name] = node
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in self.helpers:
                self.calls.setdefault(node.func.id, []).append(node)
        stores = self._stores(body)
        for node in body:
            if isinstance(node, ast.Import):
                if [(a.name, a.asname) for a in node.names] != [("re", None)]:
                    return False
                self.imported.add("re")
            elif isinstance(node, ast.ImportFrom):
                if node.level or node.module != "pathlib" or [(a.name, a.asname) for a in node.names] != [
                        ("Path", None)]:
                    return False
                self.imported.add("Path")
            elif isinstance(node, ast.FunctionDef):
                continue
            elif not self._statement(node, self.module, stores, None):
                return False
        for name, func in self.helpers.items():
            calls = self.calls.get(name, [])
            if not calls or not all(self._helper_call(c, func) for c in calls):
                return False                         # a helper used as a value, or called with other arguments
            scope = {a.arg: "param" for a in func.args.args}
            local = self._stores(func.body)
            if any(n in scope for n in local) or not all(self._statement(s, scope, local, func) for s in func.body):
                return False
        return True

    @staticmethod
    def _plain_params(func: ast.FunctionDef) -> bool:
        a = func.args
        return not (func.decorator_list or func.returns or a.posonlyargs or a.vararg or a.kwonlyargs or a.kwarg
                    or a.defaults or a.kw_defaults or any(p.annotation for p in a.args)
                    or any(p.arg in _RESERVED for p in a.args))

    @staticmethod
    def _stores(body: list[ast.stmt]) -> dict[str, int]:
        out: dict[str, int] = {}
        for node in body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                out[node.targets[0].id] = out.get(node.targets[0].id, 0) + 1
        return out

    def _helper_call(self, call: ast.Call, func: ast.FunctionDef) -> bool:
        return isinstance(self._parent_expr(call), ast.Expr) and not call.keywords and len(call.args) == len(
            func.args.args) and all(isinstance(a, ast.Constant) and isinstance(a.value, str) for a in call.args)

    def _parent_expr(self, call: ast.Call) -> "ast.AST | None":
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Expr) and node.value is call:
                return node
        return None

    # --- one statement ----------------------------------------------------------------------------------------
    def _statement(self, node: ast.stmt, scope: dict[str, str], stores: dict[str, int],
                   func: "ast.FunctionDef | None") -> bool:
        if isinstance(node, ast.Assign):                                          # T1, T2, T3
            if len(node.targets) != 1 or not isinstance(node.targets[0], ast.Name):
                return False
            name, value = node.targets[0].id, node.value
            if name in _RESERVED or name in self.helpers:
                return False                         # a parameter: refused for the whole helper body in check()
            if self._str(value):
                kind = "str"
            elif self._path_call(value, scope, func):
                kind = "path"
            elif self._text(value, scope, func):
                kind = "text"
            else:
                return False
            old = scope.get(name)
            scope[name] = kind if old is None else "text"
            if stores.get(name) == 1 and kind in ("str", "path"):
                self.const[name if func is None else f"{func.name}.{name}"] = value
            return True
        if isinstance(node, ast.Assert):                                          # T4
            return self._compare(node.test, scope) and (node.msg is None or self._operand(node.msg, scope))
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            call = node.value
            if isinstance(call.func, ast.Name) and call.func.id in self.helpers and func is None:
                return True                                                       # T7, checked with its def
            if isinstance(call.func, ast.Name) and call.func.id == "print":   # T6
                return not call.keywords and all(self._operand(a, scope) for a in call.args)
            return self._write(call, scope, func)                                 # T5
        return False

    # --- the expressions the templates name, by exact shape ---------------------------------------------------
    @staticmethod
    def _str(node: ast.AST) -> bool:
        if isinstance(node, ast.Constant):
            return isinstance(node.value, str)
        return isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) and _Program._str(node.left) \
            and _Program._str(node.right)

    def _name(self, node: ast.AST, scope: dict[str, str], kinds: tuple[str, ...]) -> bool:
        return isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and scope.get(node.id) in kinds

    def _str_arg(self, node: ast.AST, scope: dict[str, str]) -> bool:
        return self._str(node) or self._name(node, scope, ("str", "text", "param"))

    def _path_call(self, node: ast.AST, scope: dict[str, str], func) -> bool:
        """Path(PATH), with Path imported as written and never stored."""
        return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "Path" \
            and "Path" in self.imported and not node.keywords and len(node.args) == 1 \
            and self._str_arg(node.args[0], scope)

    def _call0(self, node: ast.AST, attr: str) -> "ast.AST | None":
        """X.attr() with no arguments: X, else None."""
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == attr \
                and not node.args and not node.keywords:
            return node.func.value
        return None

    def _text(self, node: ast.AST, scope: dict[str, str], func) -> bool:
        if self._str(node) or self._name(node, scope, ("str", "text", "param")):
            return True
        inner = self._call0(node, "read")                                         # open(PATH).read()
        if inner is not None:
            return isinstance(inner, ast.Call) and isinstance(inner.func, ast.Name) and inner.func.id == "open" \
                and not inner.keywords and len(inner.args) == 1 \
                and self._str_arg(inner.args[0], scope)
        inner = self._call0(node, "read_text")                     # Path(PATH).read_text(), P.read_text()
        if inner is not None:
            return self._path_call(inner, scope, func) or self._name(inner, scope, ("path",))
        if isinstance(node, ast.Call) and not node.keywords and isinstance(node.func, ast.Attribute):
            f = node.func
            if f.attr == "replace" and len(node.args) == 2:                       # TEXT.replace(STR, STR)
                return self._text(f.value, scope, func) and all(self._str_arg(a, scope) for a in node.args)
            if f.attr == "sub" and isinstance(f.value, ast.Name) and f.value.id == "re" and "re" in self.imported \
                    and len(node.args) == 3:                                      # re.sub(STR, STR, TEXT)
                return self._str_arg(node.args[0], scope) and self._str_arg(node.args[1], scope) \
                    and self._text(node.args[2], scope, func)
        return False

    def _operand(self, node: ast.AST, scope: dict[str, str]) -> bool:
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, int)):
            return True
        if self._name(node, scope, ("str", "text", "param")):
            return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "count" \
                and not node.keywords and len(node.args) == 1:                    # N.count(STR)
            return self._name(node.func.value, scope, ("str", "text", "param")) and self._str_arg(node.args[0], scope)
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):  # N[:k]
            s = node.slice
            return self._name(node.value, scope, ("str", "text", "param")) and s.lower is None and s.step is None \
                and isinstance(s.upper, ast.Constant) and isinstance(s.upper.value, int)
        return False

    def _compare(self, node: ast.AST, scope: dict[str, str]) -> bool:
        return isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], (ast.Eq, ast.NotEq)) \
            and self._operand(node.left, scope) and self._operand(node.comparators[0], scope)

    def _write(self, call: ast.Call, scope: dict[str, str], func) -> bool:
        if call.keywords or len(call.args) != 1 or not isinstance(call.func, ast.Attribute):
            return False
        f, text = call.func, call.args[0]
        if not self._text(text, scope, func):
            return False
        if f.attr == "write":                                                     # open(PATH, 'w').write(TEXT)
            o = f.value
            if not (isinstance(o, ast.Call) and isinstance(o.func, ast.Name) and o.func.id == "open"
                    and not o.keywords and len(o.args) == 2
                    and isinstance(o.args[1], ast.Constant) and o.args[1].value == "w"):
                return False
            return self._target(o.args[0], scope, func)
        if f.attr == "write_text":                                                # Path(PATH).write_text(TEXT)
            if self._path_call(f.value, scope, func):
                return self._target(f.value.args[0], scope, func)
            if self._name(f.value, scope, ("path",)):
                return self._target(f.value, scope, func)
        return False

    # --- the files a program writes ---------------------------------------------------------------------------
    def _values(self, node: ast.AST, func, depth: int = 0) -> "list[str] | None":
        """Every string a target can have: a constant, a + of constants, a name bound once by T1 or T2, Path(…) of
        them, or a helper parameter that every call passes a constant."""
        if depth > 8:
            return None
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return [node.value]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            a, b = self._values(node.left, func, depth + 1), self._values(node.right, func, depth + 1)
            return None if a is None or b is None or len(a) * len(b) > 64 else [x + y for x in a for y in b]
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "Path" \
                and len(node.args) == 1:
            return self._values(node.args[0], func, depth + 1)
        if isinstance(node, ast.Name):
            if func is not None:
                params = [a.arg for a in func.args.args]
                if node.id in params:
                    i = params.index(node.id)
                    return [c.args[i].value for c in self.calls.get(func.name, [])] or None
                bound = self.const.get(f"{func.name}.{node.id}")
            else:
                bound = self.const.get(node.id)
            return None if bound is None else self._values(bound, func, depth + 1)
        return None

    def _target(self, node: ast.AST, scope: dict[str, str], func) -> bool:
        got = self._values(node, func)
        if not got:
            return False
        self.written += got
        return True


def python_only_edits(body: str, base: "str | None" = None) -> tuple[bool, list[str]]:
    """(True, written files) when every statement of the Python program is one of the templates above and each file
    it writes is a quiet target (relative to base); (False, []) otherwise or when the body does not parse (#231)."""
    try:
        if names_critical(body):
            return False, []                         # GIT_SSH_COMMAND=… in any string: Gate B round 3, R3-1, R3-2
        program = _Program(ast.parse(body))
        if not program.check() or not all(_quiet_target(w, base) and not w.startswith("~") for w in program.written):
            return False, []
        return True, program.written
    except Exception:  # noqa: BLE001 - a program this check cannot read asks as before
        return False, []
