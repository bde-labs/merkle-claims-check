import json
from typing import Dict, List, Tuple

from .abi import bitmap_position
from .keccak import keccak256
from .model import Doc, Finding
from .trees import fold, hash_pair, oz_tree, uniswap_root


def hx(b: bytes) -> str:
    return "0x" + b.hex()


def check_root(doc: Doc) -> Tuple[List[Finding], bool]:
    out: List[Finding] = []
    if doc.tree is not None:
        tree = doc.tree
        seen: Dict[int, str] = {}
        for e in doc.entries:
            if tree[e.tree_index] != e.leaf:
                out.append(Finding(e.locator, "root", "error", "leaf differs from tree[" + str(e.tree_index) + "]"))
            if e.tree_index in seen:
                out.append(Finding(e.locator, "root", "error", "treeIndex " + str(e.tree_index) + " is also used by " + seen[e.tree_index]))
            seen[e.tree_index] = e.locator
        n = len(doc.entries)
        for i in range(n - 2, -1, -1):
            if tree[i] != hash_pair(tree[2 * i + 1], tree[2 * i + 2]):
                out.append(Finding("tree", "root", "error", "tree[" + str(i) + "] is not the hash of tree[" + str(2 * i + 1) + "] and tree[" + str(2 * i + 2) + "]"))
                break
        if tree[0] != doc.root:
            out.append(Finding("tree", "root", "error", "tree[0] " + hx(tree[0]) + " differs from expected_root " + hx(doc.root)))
        return out, not out
    leaves = [e.leaf for e in doc.entries]
    built = uniswap_root(leaves)
    if built != doc.root:
        msg = "rebuilt root " + hx(built) + " differs from merkleRoot " + hx(doc.root)
        if oz_tree(leaves)[0] == doc.root:
            msg += "; merkleRoot matches the OpenZeppelin complete tree, so the tree shape is wrong"
        out.append(Finding("tree", "root", "error", msg))
    return out, not out


def check_proofs(doc: Doc) -> Tuple[List[Finding], int]:
    out: List[Finding] = []
    ok = 0
    for loc, leaf, proof in doc.proofs:
        if proof is None:
            out.append(Finding(loc, "proofs", "error", "claim has no proof"))
        elif fold(leaf, proof) != doc.root:
            out.append(Finding(loc, "proofs", "error", "proof does not reach the root"))
        else:
            ok += 1
    return out, ok


def check_allocation(doc: Doc) -> List[Finding]:
    out: List[Finding] = []
    for key in doc.dups:
        out.append(Finding("file", "allocation", "error", "repeated JSON key " + json.dumps(key)))
    for what, getter in (("account", lambda e: e.account), ("index", lambda e: e.index), ("leaf", lambda e: e.leaf)):
        first: Dict[object, str] = {}
        for e in doc.entries:
            v = getter(e)
            if v is None:
                continue
            if v in first:
                shown = hx(v) if isinstance(v, bytes) else str(v)
                out.append(Finding(e.locator, "allocation", "error", "repeated " + what + " " + shown + " (first at " + first[v] + ")"))
            else:
                first[v] = e.locator
    amounts = [e.amount for e in doc.entries if e.amount is not None]
    for e in doc.entries:
        if e.amount is not None and e.amount <= 0:
            out.append(Finding(e.locator, "allocation", "error", "amount must be greater than 0"))
    if amounts and doc.stated_total is not None and sum(amounts) != doc.stated_total:
        out.append(Finding("file", "allocation", "error", "sum of amounts " + str(sum(amounts)) + " differs from the stated total " + str(doc.stated_total)))
    indices = [e.index for e in doc.entries if e.index is not None]
    if indices and sorted(indices) != list(range(len(indices))):
        out.append(Finding("file", "allocation", "warning", "indices are not exactly 0.." + str(len(indices) - 1)))
    for e in doc.entries:
        if e.index is not None:
            w, b = bitmap_position(e.index)
            out.append(Finding(e.locator, "allocation", "info", "index " + str(e.index) + " is word " + str(w) + " bit " + str(b)))
    return out


def word_text(typ: str, w: bytes) -> str:
    return str(int.from_bytes(w, "big")) if typ == "uint256" else hx(w)


def check_leaf_scheme(doc: Doc) -> List[Finding]:
    if doc.kind != "oz-simple-single" or doc.preimage_len != 64:
        return []
    assert doc.tree is not None and doc.types is not None
    tree = doc.tree
    msg = "single-hash 64-byte leaves can be forged from two tree nodes (OpenZeppelin issue 3091)"
    if all(t in ("uint256", "bytes32") for t in doc.types):
        candidates: List[Tuple[bytes, bytes, List[bytes]]] = []
        if len(tree) >= 5:
            candidates.append((tree[3], tree[4], [tree[2]]))
        if len(tree) >= 3:
            candidates.append((tree[1], tree[2], []))
        for a, b, proof in candidates:
            pre = a + b if a <= b else b + a
            if fold(keccak256(pre), proof) == doc.root:
                shown = word_text(doc.types[0], pre[:32]) + " and " + word_text(doc.types[1], pre[32:])
                proof_text = "[" + ", ".join(hx(p) for p in proof) + "]"
                text = msg + ": forged value words " + shown + " verify with proof " + proof_text
                return [Finding("tree", "leaf-scheme", "error", text)]
    return [Finding("tree", "leaf-scheme", "warning", msg + "; no working forgery on this tree")]
