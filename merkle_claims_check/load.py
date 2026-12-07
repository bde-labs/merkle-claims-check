import json
from typing import Any, Dict, List, Optional, Tuple

from .abi import check_types, encode_word, parse_hex, parse_uint
from .keccak import keccak256
from .model import Doc, Entry, InputError, KINDS, MAX_BYTES, MAX_ENTRIES, MAX_PROOF


def parse_json(text: str) -> Tuple[Any, List[str]]:
    dups: List[str] = []

    def hook(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                dups.append(k)
            out[k] = v
        return out

    def bad_const(name: str) -> Any:
        raise ValueError("invalid constant " + name)

    def bad_float(text: str) -> Any:
        raise ValueError("fractions and exponents are not allowed")

    data = json.loads(text, object_pairs_hook=hook, parse_constant=bad_const, parse_float=bad_float)
    return data, dups


def need(obj: Dict[str, Any], key: str, typ: type) -> Any:
    if key not in obj:
        raise InputError("missing key " + key)
    v = obj[key]
    if not isinstance(v, typ) or (typ is int and isinstance(v, bool)):
        raise InputError("key " + key + " has the wrong type")
    return v


def read_proof(raw: Any, what: str) -> List[bytes]:
    if not isinstance(raw, list) or len(raw) > MAX_PROOF:
        raise InputError(what + " must be a list of at most 64 nodes")
    return [parse_hex(x, 32, "proof node") for x in raw]


def load_oz(doc: Dict[str, Any], kind: str, path: str, dups: List[str]) -> Doc:
    dump = need(doc, "dump", dict)
    single = kind == "oz-simple-single"
    types = check_types(dump.get("leaf_types" if single else "leafEncoding"))
    tree = [parse_hex(x, 32, "tree node") for x in need(dump, "tree", list)]
    values = need(dump, "values", list)
    n = len(values)
    if n < 1 or n > MAX_ENTRIES:
        raise InputError("values must hold 1 to 2000 entries")
    if len(tree) != 2 * n - 1:
        raise InputError("tree length must be 2 x values - 1")
    fields = doc.get("fields", {})
    if not isinstance(fields, dict):
        raise InputError("fields must be an object")
    want = {"account": "address", "amount": "uint256", "index": "uint256"}
    pos: Dict[str, int] = {}
    for name, typ in want.items():
        if name in fields:
            p = fields[name]
            if isinstance(p, bool) or not isinstance(p, int) or not 0 <= p < len(types) or types[p] != typ:
                raise InputError("fields." + name + " must point at a " + typ + " position")
            pos[name] = p
    entries: List[Entry] = []
    for i, item in enumerate(values):
        if not isinstance(item, dict):
            raise InputError("values[" + str(i) + "] must be an object")
        raw = need(item, "value", list)
        ti = need(item, "treeIndex", int)
        if len(raw) != len(types) or not n - 1 <= ti <= 2 * n - 2:
            raise InputError("values[" + str(i) + "] is malformed")
        words, py = [], []
        for t, r in zip(types, raw):
            w, p = encode_word(t, r, "values[" + str(i) + "]")
            words.append(w)
            py.append(p)
        pre = b"".join(words)
        leaf = keccak256(pre) if single else keccak256(keccak256(pre))
        e = Entry("values[" + str(i) + "]", leaf, tree_index=ti)
        e.account = py[pos["account"]].lower() if "account" in pos else None
        e.amount = py[pos["amount"]] if "amount" in pos else None
        e.index = py[pos["index"]] if "index" in pos else None
        entries.append(e)
    proofs: List[Tuple[str, bytes, Optional[List[bytes]]]] = []
    raw_proofs = doc.get("proofs", [])
    if not isinstance(raw_proofs, list):
        raise InputError("proofs must be a list")
    for j, p in enumerate(raw_proofs):
        if not isinstance(p, dict):
            raise InputError("proofs[" + str(j) + "] must be an object")
        vi = need(p, "value_index", int)
        if not 0 <= vi < n:
            raise InputError("proofs[" + str(j) + "] value_index is out of range")
        proofs.append((entries[vi].locator, entries[vi].leaf, read_proof(p.get("proof"), "proof")))
    total = parse_uint(doc["stated_total"], "stated_total") if "stated_total" in doc else None
    root = parse_hex(doc.get("expected_root"), 32, "expected_root")
    return Doc(path, kind, root, total, entries, proofs, dups, tree, types, 32 * len(types))


def load_uniswap(doc: Dict[str, Any], path: str, dups: List[str]) -> Doc:
    root = parse_hex(doc.get("merkleRoot"), 32, "merkleRoot")
    total = parse_uint(doc["tokenTotal"], "tokenTotal") if "tokenTotal" in doc else None
    claims = need(doc, "claims", dict)
    if not 1 <= len(claims) <= MAX_ENTRIES:
        raise InputError("claims must hold 1 to 2000 entries")
    entries: List[Entry] = []
    proofs: List[Tuple[str, bytes, Optional[List[bytes]]]] = []
    for key, c in claims.items():
        addr = parse_hex(key, 20, "claim address")
        if not isinstance(c, dict):
            raise InputError("claim " + key + " must be an object")
        idx = parse_uint(c.get("index"), "index")
        amt = parse_uint(c.get("amount"), "amount")
        leaf = keccak256(idx.to_bytes(32, "big") + addr + amt.to_bytes(32, "big"))
        entries.append(Entry(key, leaf, "0x" + addr.hex(), amt, idx))
        proofs.append((key, leaf, read_proof(c["proof"], "proof") if "proof" in c else None))
    return Doc(path, "uniswap-claims", root, total, entries, proofs, dups, None, None, 84)


def load_bytes(path: str, raw: bytes) -> Doc:
    if len(raw) > MAX_BYTES:
        raise InputError("file is larger than 500000 bytes")
    try:
        data, dups = parse_json(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise InputError("invalid JSON")
    if not isinstance(data, dict):
        raise InputError("top level must be an object")
    kind = data.get("kind")
    if kind not in KINDS:
        raise InputError("unknown kind")
    if kind == "uniswap-claims":
        return load_uniswap(data, path, dups)
    return load_oz(data, kind, path, dups)


def load_file(path: str) -> Doc:
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_BYTES + 1)
    except OSError:
        raise InputError("cannot read the file")
    return load_bytes(path, raw)
