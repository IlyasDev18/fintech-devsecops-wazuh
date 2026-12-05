#!/usr/bin/env python3
"""Check that a log file follows the log contract (docs/log-contract.md).

  scripts/check_log_contract.py deploy/logs/app/app.json [--since-line N]

Checks every line: valid JSON, full envelope, schema version, closed
vocabularies (event_type / outcome / reason taken from the app's own enums),
and no forbidden keys. Exits 1 on the first broken line, so CI can gate on it.
Standard library only: the enums are read from the source, not imported.
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from pathlib import Path

SOURCE = Path(__file__).resolve().parent.parent / "app" / "finguard" / "security_log.py"


def load_contract() -> dict:
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    enums: dict[str, set[str]] = {}
    consts: dict[str, object] = {}
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            enums[node.name] = {
                stmt.value.value for stmt in node.body
                if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Constant)
            }
        elif isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            try:
                consts[node.targets[0].id] = ast.literal_eval(node.value)
            except ValueError:
                pass
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            try:
                consts[node.target.id] = ast.literal_eval(node.value)
            except ValueError:
                pass
    forbidden = node_set(tree, "FORBIDDEN_KEYS")
    return {
        "schema": consts["SCHEMA_VERSION"],
        "envelope": consts["ENVELOPE_FIELDS"],
        "event_type": enums["EventType"],
        "outcome": enums["Outcome"],
        "reason": enums["Reason"],
        "forbidden": forbidden,
    }


def node_set(tree: ast.Module, name: str) -> set[str]:
    for node in tree.body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", None) == name:
            return {n.value for n in ast.walk(node.value) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    raise SystemExit(f"{name} not found in {SOURCE}")


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("log_file")
    p.add_argument("--since-line", type=int, default=0, help="skip the first N lines")
    args = p.parse_args()
    c = load_contract()
    checked = 0
    seen: dict[str, int] = {}
    with open(args.log_file, encoding="utf-8") as f:
        for number, line in enumerate(f, 1):
            if number <= args.since_line or not line.strip():
                continue
            where = f"{args.log_file}:{number}"
            try:
                e = json.loads(line)
            except json.JSONDecodeError as exc:
                print(f"{where}: not JSON ({exc})")
                return 1
            problems = [f"missing {k}" for k in c["envelope"] if k not in e]
            if e.get("schema") != c["schema"]:
                problems.append(f"schema {e.get('schema')!r}")
            for field in ("event_type", "outcome", "reason"):
                if e.get(field) not in c[field]:
                    problems.append(f"{field} {e.get(field)!r} not in the enum")
            problems += [f"forbidden key {k}" for k in e if k.lower() in c["forbidden"]]
            if problems:
                print(f"{where}: {'; '.join(problems)}")
                return 1
            checked += 1
            key = f"{e['event_type']}/{e['outcome']}" + (f"/{e['reason']}" if e["reason"] else "")
            seen[key] = seen.get(key, 0) + 1
    print(f"OK: {checked} lines follow {c['schema']}")
    for key in sorted(seen):
        print(f"  {seen[key]:4d}  {key}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
