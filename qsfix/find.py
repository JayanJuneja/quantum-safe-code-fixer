"""Find encryption a quantum computer could break, by reading Python code.

It reads the code's structure, not its text, so comments, strings and names like
`rsa_total` don't count. It covers the `cryptography` library only.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

LIBRARY = "cryptography."
KEY_CLASSES = {
    f"{prefix}{side}Key": family
    for prefix, family in {
        "X25519": "X25519", "X448": "X448", "Ed25519": "Ed25519", "Ed448": "Ed448",
        "RSA": "RSA", "EllipticCurve": "EC", "DH": "DH", "DSA": "DSA",
    }.items()
    for side in ("Private", "Public")
}
MAKERS = {"generate_private_key", "generate_parameters", "derive_private_key"}
LOADERS = {
    f"load_{form}_{side}_key" for form in ("pem", "der", "ssh") for side in ("private", "public")
} | {"load_pem_parameters", "load_der_parameters"}
RSA_PADDING = {"OAEP", "PKCS1v15", "PSS"}
SKIP = {".git", ".venv", "venv", "node_modules", "__pycache__", "site-packages"}

# Copying locked data now and opening it later only works on encryption, so that is
# the urgent kind. A signature has to be forged while someone still trusts it.
URGENT = {"encrypt", "exchange"}


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    end_line: int
    action: str  # make, load, encrypt, decrypt, sign, verify or exchange
    family: str  # RSA, EC, X25519... or "?" when the code doesn't say
    node: ast.Call

    @property
    def risk(self) -> str:
        if self.action in URGENT:
            return "high: data copied today could be opened later"
        if self.action in ("decrypt", "verify"):
            return "low: only reads old data"
        return "medium: replace before quantum computers arrive"


class Module:
    """One file: its names, and what its variables hold."""

    def __init__(self, name: str, source: str):
        self.name = name
        self.source = source
        self.tree = ast.parse(source)
        self.names: dict[str, str] = {}  # local name -> full name in the library
        self.holds: dict[str, str] = {}  # variable or attribute -> key family
        self.paddings: set[str] = set()  # variables holding an RSA padding
        self._read_imports()
        for _ in range(3):  # a few passes, so a = f(); b = a works in any order
            self._read_assignments()

    def _read_imports(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.names[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom) and node.module:
                for a in node.names:
                    self.names[a.asname or a.name] = f"{node.module}.{a.name}"

    def full_name(self, node: ast.AST) -> str:
        """x25519.X25519PrivateKey -> cryptography.hazmat...X25519PrivateKey"""
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return ""
        return ".".join([self.names.get(node.id, node.id), *reversed(parts)])

    def library_name(self, node: ast.AST) -> str:
        name = self.full_name(node)
        return name if name.startswith(LIBRARY) else ""

    def _slot(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        return f".{node.attr}" if isinstance(node, ast.Attribute) else ""

    def _read_assignments(self) -> None:
        for node in ast.walk(self.tree):
            pairs = []
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Tuple) and isinstance(node.value, ast.Tuple):
                        pairs += zip(target.elts, node.value.elts)
                    else:
                        pairs.append((target, node.value))
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)) and node.value:
                pairs.append((node.target, node.value))
            elif isinstance(node, ast.arg) and node.annotation:
                family = self._class_family(node.annotation)
                if family:
                    self.holds[node.arg] = family
            for target, value in pairs:
                slot = self._slot(target)
                if slot and self.is_padding(value):
                    self.paddings.add(slot)
                elif slot and (family := self.family_of(value)):
                    self.holds[slot] = family

    def _class_family(self, node: ast.AST) -> str:
        return KEY_CLASSES.get(self.library_name(node).rpartition(".")[2], "")

    def is_padding(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Call):
            path, _, last = self.library_name(node.func).rpartition(".")
            return last in RSA_PADDING and path.endswith("padding")
        return bool(self._slot(node)) and self._slot(node) in self.paddings

    def family_of(self, node: ast.AST) -> str:
        """Which kind of key does this expression give? "?" means a key of unknown kind."""
        if self._slot(node) in self.holds:
            return self.holds[self._slot(node)]
        if not isinstance(node, ast.Call):
            return ""
        path, _, last = self.library_name(node.func).rpartition(".")
        if last in MAKERS:
            return {"rsa": "RSA", "ec": "EC", "dh": "DH", "dsa": "DSA"}.get(path.rpartition(".")[2], "")
        if last in LOADERS:
            return "?"
        if path and (family := KEY_CLASSES.get(path.rpartition(".")[2])):
            return family  # X25519PrivateKey.generate(), .from_public_bytes(...)
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("public_key", "generate_private_key"):
            return self.family_of(node.func.value)
        return ""

    def _is_ec(self, node: ast.AST, name: str) -> bool:
        return isinstance(node, ast.Call) and self.library_name(node.func).endswith(f".ec.{name}")

    def classify(self, call: ast.Call) -> tuple[str, str] | None:
        """(action, family) if this call uses old-style public-key encryption."""
        path, _, last = self.library_name(call.func).rpartition(".")
        if path:
            if last in LOADERS:
                return "load", "?"
            if last in MAKERS and self.family_of(call):
                return "make", self.family_of(call)
            if family := KEY_CLASSES.get(path.rpartition(".")[2]):
                return ("make" if last == "generate" else "load"), family
            return None
        if not isinstance(call.func, ast.Attribute):
            return None
        action, receiver = call.func.attr, call.func.value
        values = [*call.args, *(k.value for k in call.keywords)]
        known = self.family_of(receiver)
        if any(self.is_padding(v) for v in values):
            action = {"signer": "sign", "verifier": "verify"}.get(action, action)
            if action in ("encrypt", "decrypt", "sign", "verify"):
                return action, "RSA"
        if action in ("sign", "verify", "signer", "verifier") and any(self._is_ec(v, "ECDSA") for v in values):
            return action.replace("signer", "sign").replace("verifier", "verify"), "EC"
        if action == "exchange":
            if any(self._is_ec(v, "ECDH") for v in values):
                return "exchange", "EC"
            if known or self._imports("x25519", "x448", "dh"):
                return "exchange", known or "?"
        if action in ("sign", "verify") and known:
            return action, known
        if action == "generate_private_key" and known:
            return "make", known
        return None

    def _imports(self, *modules: str) -> bool:
        return any(f".{m}" in full and full.startswith(LIBRARY) for full in self.names.values() for m in modules)

    def findings(self) -> list[Finding]:
        found: dict[tuple, Finding] = {}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call) and (hit := self.classify(node)):
                found[(node.lineno, node.col_offset, node.end_lineno, node.end_col_offset)] = Finding(
                    self.name, node.lineno, node.end_lineno, *hit, node
                )
        return [found[k] for k in sorted(found)]


def python_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    return sorted(p for p in root.rglob("*.py") if not SKIP & set(p.relative_to(root).parts))


def read_project(root: Path) -> tuple[list[Module], list[str]]:
    """Return the files that could be read, and the names of those that couldn't."""
    modules, unreadable = [], []
    for path in python_files(root):
        name = str(path.relative_to(root)) if root.is_dir() else path.name
        try:
            modules.append(Module(name, path.read_text(encoding="utf-8")))
        except (SyntaxError, UnicodeDecodeError, ValueError):
            unreadable.append(name)
    return modules, unreadable


def scan(root: Path) -> tuple[list[Finding], list[str]]:
    modules, unreadable = read_project(root)
    return [f for m in modules for f in m.findings()], unreadable
