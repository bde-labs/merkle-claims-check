from typing import List

from .keccak import keccak256


def hash_pair(a: bytes, b: bytes) -> bytes:
    return keccak256(a + b if a <= b else b + a)


def oz_tree(leaves: List[bytes]) -> List[bytes]:
    n = len(leaves)
    tree = [b""] * (2 * n - 1)
    for i, leaf in enumerate(sorted(leaves)):
        tree[len(tree) - 1 - i] = leaf
    for i in range(len(tree) - 1 - n, -1, -1):
        tree[i] = hash_pair(tree[2 * i + 1], tree[2 * i + 2])
    return tree


def uniswap_root(leaves: List[bytes]) -> bytes:
    level = sorted(set(leaves))
    while len(level) > 1:
        nxt = [hash_pair(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0]


def fold(leaf: bytes, proof: List[bytes]) -> bytes:
    node = leaf
    for sibling in proof:
        node = hash_pair(node, sibling)
    return node
