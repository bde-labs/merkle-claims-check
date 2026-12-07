from dataclasses import dataclass, field
from typing import List, Optional, Tuple

MAX_BYTES = 500000
MAX_ENTRIES = 2000
MAX_PROOF = 64
SUPPORTED_TYPES = ("address", "uint256", "bool", "bytes32")
KINDS = ("oz-standard-v1", "oz-simple-single", "uniswap-claims")


class InputError(Exception):
    """Invalid input; the CLI exits 2."""


@dataclass
class Finding:
    locator: str
    check: str
    severity: str
    message: str


@dataclass
class Entry:
    locator: str
    leaf: bytes
    account: Optional[str] = None
    amount: Optional[int] = None
    index: Optional[int] = None
    tree_index: Optional[int] = None


@dataclass
class Doc:
    path: str
    kind: str
    root: bytes
    stated_total: Optional[int]
    entries: List[Entry]
    proofs: List[Tuple[str, bytes, Optional[List[bytes]]]]
    dups: List[str] = field(default_factory=list)
    tree: Optional[List[bytes]] = None
    types: Optional[List[str]] = None
    preimage_len: int = 0
