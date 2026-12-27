"""Rewrite old encryption with fixed rules, or say why it isn't safe to.

The rules are deliberately cautious. If anything in the project suggests a new key
or a longer signature wouldn't fit, the whole project is refused and the reasons
become a to-do list for a person.
"""

from __future__ import annotations

import ast
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from .find import Finding, Module, read_project

HELPER = Path(__file__).with_name("quantum_safe.py")
ENCRYPTION, SIGNING = {"encrypt", "decrypt"}, {"sign", "verify"}

# Things that fix the size or format of a key, a signature or a locked message.
FIXED_FORMAT_CALLS = {
    "public_numbers": "it uses the raw numbers inside a key",
    "private_numbers": "it uses the raw numbers inside a key",
    "public_bytes_raw": "it stores keys as raw bytes",
    "private_bytes_raw": "it stores keys as raw bytes",
    "recover_data_from_signature": "it reads data out of an RSA signature",
}
OLD_SIZES = {32, 64, 128, 256, 384, 512, 344, 684}  # common old key, signature and message sizes
OTHER_SYSTEMS = {
    "x509": "certificates have to be replaced by whoever issues them",
    "jwt": "tokens are read by other programs that expect the old signature",
    "jose": "tokens are read by other programs that expect the old signature",
    "paramiko": "SSH keys have to match what the server accepts",
}


@dataclass
class Plan:
    findings: list[Finding]
    refusals: list[str] = field(default_factory=list)
    new_files: dict[str, str] = field(default_factory=dict)  # file -> new text

    @property
    def can_fix(self) -> bool:
        return bool(self.new_files) and not self.refusals


def make_plan(root: Path) -> Plan:
    modules, unreadable = read_project(root)
    modules = [m for m in modules if Path(m.name).name != HELPER.name]
    by_file = {m.name: m.findings() for m in modules}
    plan = Plan([f for found in by_file.values() for f in found])
    if not plan.findings:
        return plan
    plan.refusals += [f"{name}: this file can't be read as Python 3" for name in unreadable]
    app = [m for m in modules if not _is_test(m.name)]
    for m in app:
        plan.refusals += _reasons_to_refuse(m, by_file[m.name])
    purpose = _purpose([f for m in app for f in by_file[m.name]], plan)
    if plan.refusals:
        return plan
    for m in modules:
        if by_file[m.name]:
            plan.new_files[m.name] = _rewrite(m, by_file[m.name], purpose, root)
    return plan


def _is_test(name: str) -> bool:
    return Path(name).name.startswith("test_") or Path(name).name in ("conftest.py", "old_data.py")


def _purpose(findings: list[Finding], plan: Plan) -> str:
    """Decide whether the project's keys are for encryption or for signing."""
    actions = {f.action for f in findings}
    if actions & ENCRYPTION and actions & SIGNING:
        plan.refusals.append("keys are used for both encryption and signing, so each key needs a person to split it in two")
    elif not actions & (ENCRYPTION | SIGNING) and "exchange" not in actions:
        plan.refusals.append("keys are made or loaded, but the code doesn't show what for")
    return "signing" if actions & SIGNING else "encryption"


def _reasons_to_refuse(m: Module, findings: list[Finding]) -> list[str]:
    reasons = []

    def refuse(node: ast.AST, why: str) -> None:
        reasons.append(f"{m.name}:{node.lineno}: {why}")

    for f in findings:
        name = _called(m, f.node)
        if f.action == "exchange":
            refuse(f.node, "a key exchange needs the other side to change at the same time")
        elif f.action == "load" and "pem" not in name:
            refuse(f.node, "it loads keys from a fixed format that new keys don't fit")
        elif f.action == "make" and name in ("derive_private_key", "generate_parameters"):
            refuse(f.node, "it builds keys from fixed values")
        elif f.family in ("DSA", "DH"):
            refuse(f.node, f"there is no rule for {f.family} keys")
        elif name in ("signer", "verifier"):
            refuse(f.node, "it uses an old way of signing that needs rewriting by hand")
        elif f.action in ("encrypt", "sign") and (not f.node.args or isinstance(f.node.args[0], ast.Starred)):
            refuse(f.node, "its arguments are passed in a way the rules can't follow")

    for node in ast.walk(m.tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [node.module or ""] if isinstance(node, ast.ImportFrom) else [a.name for a in node.names]
            names += [f"{node.module}.{a.name}" for a in node.names] if isinstance(node, ast.ImportFrom) else []
            for system, why in OTHER_SYSTEMS.items():
                if any(system in n.split(".") for n in names):
                    refuse(node, why)
        if not findings:
            continue
        if isinstance(node, ast.Call):
            called = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if called in FIXED_FORMAT_CALLS:
                refuse(node, FIXED_FORMAT_CALLS[called])
            if called == "isinstance" and any(m._class_family(a) for a in ast.walk(node.args[-1])):
                refuse(node, "it checks for a specific old kind of key")
            if called in ("read", "recv", "ljust", "rjust", "Struct", "unpack", "pack", "String", "LargeBinary") and _has_old_size(node):
                refuse(node, "it expects a fixed old size")
            if m.library_name(node.func).endswith("utils.Prehashed"):
                refuse(node, "it signs a hash that was made earlier")
        if isinstance(node, ast.Attribute) and m.library_name(node).rpartition(".")[0].endswith("Encoding") and node.attr != "PEM":
            refuse(node, f"it saves keys as {node.attr}, a fixed format that new keys don't fit")
        if isinstance(node, (ast.Slice, ast.Compare)) and _has_old_size(node):
            refuse(node, "it expects a fixed old size")
        if isinstance(node, ast.Attribute) and node.attr == "key_size":
            refuse(node, "it works out sizes from the old key")
    return sorted(set(reasons))


def _called(m: Module, call: ast.Call) -> str:
    """The function's real name, even if it was imported under another one."""
    full = m.library_name(call.func) or m.full_name(call.func)
    return full.rpartition(".")[2] or getattr(call.func, "attr", "")


def _has_old_size(node: ast.AST) -> bool:
    for part in ast.walk(node):
        if isinstance(part, ast.Constant):
            if type(part.value) is int and part.value in OLD_SIZES:
                return True
            if isinstance(part.value, str) and any(f"{n}s" in part.value for n in OLD_SIZES):
                return True
    return False


# --- rewriting --------------------------------------------------------------


def _rewrite(m: Module, findings: list[Finding], purpose: str, root: Path) -> str:
    raw = m.source.encode()
    starts = [0]
    for line in raw.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))

    def at(line: int, column: int) -> int:
        return starts[line - 1] + column

    edits: list[tuple[int, int, str]] = []
    for f in findings:
        call = f.node
        end = at(call.end_lineno, call.end_col_offset)
        if f.action == "make":
            edits.append((at(call.lineno, call.col_offset), end, f"quantum_safe.generate_{purpose}_key()"))
        elif f.action == "load":
            side = "private" if "private" in _called(m, call) else "public"
            func = call.func
            edits.append((at(func.lineno, func.col_offset), at(func.end_lineno, func.end_col_offset), f"quantum_safe.load_{side}_key"))
        elif f.action in ("encrypt", "sign"):
            # New keys pick their own settings, so the old ones are dropped. decrypt and
            # verify keep theirs, because old data still needs them.
            first = call.args[0]
            edits.append((at(first.end_lineno, first.end_col_offset), end, ")"))
    for start, end, text in sorted(edits, reverse=True):
        raw = raw[:start] + text.encode() + raw[end:]
    if not any("quantum_safe." in text for _, _, text in edits):
        return raw.decode()
    in_package = (root / m.name).parent.joinpath("__init__.py").exists()
    statement = "from . import quantum_safe\n" if in_package else "import quantum_safe\n"
    lines = raw.decode().splitlines(keepends=True)
    lines.insert(_import_line(ast.parse(raw)), statement)
    return "".join(lines)


def _import_line(tree: ast.Module) -> int:
    """Put the import after the last import at the top of the file."""
    after = 0
    for i, node in enumerate(tree.body):
        docstring = i == 0 and isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
        if not docstring and not isinstance(node, (ast.Import, ast.ImportFrom)):
            break
        after = node.end_lineno
    return after


def write_plan(plan: Plan, root: Path) -> None:
    folders = set()
    for name, text in plan.new_files.items():
        (root / name).write_text(text, encoding="utf-8")
        if "quantum_safe" in text:
            folders.add((root / name).parent)
    for folder in folders:
        shutil.copy(HELPER, folder / HELPER.name)
