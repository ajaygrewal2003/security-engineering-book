#!/usr/bin/env python3
"""
Paved-road guardrail: fail CI if code builds SQL text dynamically outside the
blessed library.

A paved road only works if leaving it is visible. This checker walks the
Python AST of every file you give it and flags calls to `.execute(...)`,
`.executemany(...)` or `.executescript(...)` whose first argument is built at
runtime:
    f"...{x}..."           (JoinedStr)
    "..." + x  /  "%s" % x (BinOp)
    "...".format(x)        (Call to .format)
    " ".join([... x ...])  (Call to .join with any non-constant part)
It also tracks simple variables: `sql = <dynamic>` or `sql += <anything but a
string constant>` marks `sql` as tainted, so a later `execute(sql)` is caught.
Plain string constants with `?` placeholders are allowed: they can't carry
attacker data into the SQL grammar. Files named saferoad.py are exempt (that is
the one reviewed place allowed to assemble SQL).

This is the same idea as a Semgrep rule (Module 12). In a real org you ship
both the library and the rule, and the rule's message links to the library's
docs.

Usage: python3 no_raw_sql.py FILE_OR_DIR...   exit 1 if any violation
"""
import ast
import pathlib
import sys

SINKS = {"execute", "executemany", "executescript"}


DOCS = "modules/26-security-architecture/README.md#3-secure-by-default-and-paved-roads"


def _const_str(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def dynamic(node: ast.AST) -> bool:
    if isinstance(node, (ast.JoinedStr, ast.BinOp)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr == "format":
            return True
        if node.func.attr == "join":
            # " ".join(["SELECT 1", "FROM t"]) is constant; anything else is built at runtime
            parts = node.args[0] if node.args else None
            return not (isinstance(parts, (ast.List, ast.Tuple)) and all(_const_str(e) for e in parts.elts))
    return False


def check(path: pathlib.Path) -> list[str]:
    tree = ast.parse(path.read_text(), filename=str(path))
    # Track simple assignments like  sql = f"..."  so  execute(sql)  is caught too.
    tainted: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and dynamic(node.value):
            tainted |= {t.id for t in node.targets if isinstance(t, ast.Name)}
        elif (isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name)
              and not _const_str(node.value)):
            tainted.add(node.target.id)      # sql += q  builds SQL at runtime too
    out = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in SINKS
            and node.args
        ):
            a = node.args[0]
            if dynamic(a) or (isinstance(a, ast.Name) and a.id in tainted):
                out.append(
                    f"{path}:{node.lineno}: dynamic SQL passed to .{node.func.attr}(); "
                    f"use saferoad.select/insert (see {DOCS})"
                )
    return out


def main() -> int:
    files: list[pathlib.Path] = []
    for arg in sys.argv[1:]:
        p = pathlib.Path(arg)
        files += sorted(p.rglob("*.py")) if p.is_dir() else [p]
    violations = []
    for f in files:
        if f.name == "saferoad.py":
            continue
        violations += check(f)
    for v in violations:
        print(v)
    print(f"no_raw_sql: {len(violations)} violation(s) in {len(files)} file(s)")
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
