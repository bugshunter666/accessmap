"""Read the access surface of a deployed contract, then compare it to an expectation."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from .keccak import role_hash, selector, topic
from .rpc import Rpc, RpcError

OWNER = selector("owner()")
PENDING_OWNER = selector("pendingOwner()")
ADMIN = selector("admin()")
HAS_ROLE = selector("hasRole(bytes32,address)")
ROLE_MEMBER_COUNT = selector("getRoleMemberCount(bytes32)")
ROLE_MEMBER = selector("getRoleMember(bytes32,uint256)")

ROLE_GRANTED = topic("RoleGranted(bytes32,address,address)")
ROLE_REVOKED = topic("RoleRevoked(bytes32,address,address)")

EIP1967_ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
DEFAULT_ADMIN_ROLE = "0x" + "00" * 32
MAX_ROLE_MEMBERS = 500

ZERO_ADDRESS = "0x" + "00" * 20


class ScanError(Exception):
    """The address could not be read at all."""


@dataclass
class Inventory:
    address: str
    chain_id: Optional[int]
    block: int
    owner: Optional[str] = None
    pending_owner: Optional[str] = None
    admin: Optional[str] = None
    proxy_admin: Optional[str] = None
    roles: Dict[str, List[str]] = field(default_factory=dict)
    role_names: Dict[str, str] = field(default_factory=dict)
    has_owner: bool = False
    has_pending_owner: bool = False
    has_admin: bool = False

    def name_for(self, role: str) -> str:
        if role.lower() == DEFAULT_ADMIN_ROLE:
            return "DEFAULT_ADMIN_ROLE"
        return self.role_names.get(role.lower(), role)

    def named_roles(self) -> List[dict]:
        out = []
        for role in sorted(self.roles, key=lambda r: (r != DEFAULT_ADMIN_ROLE, self.name_for(r))):
            out.append({
                "role": role,
                "name": self.name_for(role),
                "holders": sorted(self.roles[role]),
            })
        return out


def _word(value: str) -> str:
    return value[2:] if value.startswith("0x") else value


def decode_address(word: Optional[str]) -> Optional[str]:
    """The address in a 32 byte return word, or None when it is empty."""
    if not word:
        return None
    clean = _word(word)
    if len(clean) < 40:
        clean = clean.rjust(40, "0")
    address = "0x" + clean[-40:].lower()
    return None if address == ZERO_ADDRESS else address


def _address_arg(address: str) -> str:
    return _word(address.lower()).rjust(64, "0")


def _read_address(rpc: Rpc, address: str, call_selector: str, block: str) -> Optional[str]:
    return decode_address(rpc.call(address, call_selector, block))


def _holders_from_logs(rpc: Rpc, address: str, from_block: str, block: str) -> Dict[str, Set[str]]:
    logs = rpc.get_logs(address, [[ROLE_GRANTED, ROLE_REVOKED]], from_block, block)
    seen: Dict[str, Set[str]] = {}
    for entry in logs:
        topics = entry.get("topics") or []
        if len(topics) < 3:
            continue
        role = topics[1].lower() if isinstance(topics[1], str) else None
        account = decode_address(topics[2] if isinstance(topics[2], str) else None)
        if not role or not account:
            continue
        seen.setdefault(role, set()).add(account)
    return seen


def _holders_from_enumeration(rpc: Rpc, address: str, role: str, block: str) -> Optional[Set[str]]:
    count_word = rpc.call(address, ROLE_MEMBER_COUNT + _word(role).rjust(64, "0"), block)
    if count_word is None:
        return None
    try:
        count = int(_word(count_word) or "0", 16)
    except ValueError:
        return None
    holders: Set[str] = set()
    for index in range(min(count, MAX_ROLE_MEMBERS)):
        member = rpc.call(
            address,
            ROLE_MEMBER + _word(role).rjust(64, "0") + format(index, "064x"),
            block,
        )
        address_found = decode_address(member)
        if address_found:
            holders.add(address_found)
    return holders


def _still_holds(rpc: Rpc, address: str, role: str, account: str, block: str) -> bool:
    data = HAS_ROLE + _word(role).rjust(64, "0") + _address_arg(account)
    answer = rpc.call(address, data, block)
    if answer is None:
        return False
    try:
        return int(_word(answer) or "0", 16) != 0
    except ValueError:
        return False


def scan(
    rpc: Rpc,
    address: str,
    from_block: str = "0x0",
    block: str = "latest",
    role_names: Optional[Dict[str, str]] = None,
    expected_roles: Optional[Dict[str, List[str]]] = None,
) -> Inventory:
    """Everything the contract will tell us about who can do what."""
    code = rpc.get_code(address, block)
    if code in ("0x", "0x0", ""):
        raise ScanError("no contract at this address: the code is empty")

    height = rpc.block_number()
    try:
        chain_id = rpc.chain_id()
    except RpcError:
        chain_id = None

    inventory = Inventory(address=address.lower(), chain_id=chain_id, block=height)
    inventory.role_names = {k.lower(): v for k, v in (role_names or {}).items()}

    owner = _read_address(rpc, address, OWNER, block)
    inventory.has_owner = owner is not None
    inventory.owner = owner

    pending = _read_address(rpc, address, PENDING_OWNER, block)
    inventory.has_pending_owner = pending is not None
    inventory.pending_owner = pending

    admin = _read_address(rpc, address, ADMIN, block)
    inventory.has_admin = admin is not None
    inventory.admin = admin

    inventory.proxy_admin = decode_address(rpc.get_storage_at(address, EIP1967_ADMIN_SLOT, block))

    candidates = _holders_from_logs(rpc, address, from_block, block)
    # A role named in the expectation, or a holder the expectation names, is worth
    # asking the chain about even when no log mentioned it: an RPC may cap the log
    # range, and a role can be granted in the constructor before any range we can read.
    for role in inventory.role_names:
        candidates.setdefault(role, set())
    for role, addresses in (expected_roles or {}).items():
        candidates.setdefault(role, set()).update(addresses)

    roles: Dict[str, List[str]] = {}
    for role in sorted(candidates):
        holders = [a for a in sorted(candidates[role]) if _still_holds(rpc, address, role, a, block)]
        enumerated = _holders_from_enumeration(rpc, address, role, block)
        if enumerated:
            holders = sorted(set(holders) | enumerated)
        if holders:
            roles[role] = holders

    admin_role_holders = _holders_from_enumeration(rpc, address, DEFAULT_ADMIN_ROLE, block)
    if admin_role_holders:
        roles[DEFAULT_ADMIN_ROLE] = sorted(set(roles.get(DEFAULT_ADMIN_ROLE, [])) | admin_role_holders)

    inventory.roles = roles
    return inventory


@dataclass
class Drift:
    field: str
    expected: object
    actual: object

    def as_dict(self) -> dict:
        return {"field": self.field, "expected": self.expected, "actual": self.actual}


def _norm(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    lowered = value.lower()
    return None if lowered == ZERO_ADDRESS else lowered


def compare(inventory: Inventory, expect: dict) -> List[Drift]:
    """Where the chain disagrees with what someone wrote down."""
    drift: List[Drift] = []
    for key, attr in (("owner", "owner"), ("pending_owner", "pending_owner"), ("admin", "admin")):
        if key not in expect:
            continue
        expected = _norm(expect[key])
        actual = _norm(getattr(inventory, attr))
        if expected != actual:
            drift.append(Drift(key, expected, actual))

    for role_key, expected_holders in (expect.get("roles") or {}).items():
        role = role_hash(role_key).lower()
        name = inventory.role_names.get(role, role_key if not role_key.startswith("0x") else role)
        if role_key.lower().startswith("0x"):
            name = inventory.name_for(role)
        expected_set = {(_norm(h) or "") for h in expected_holders}
        actual_set = set(inventory.roles.get(role, []))
        for missing in sorted(expected_set - actual_set):
            drift.append(Drift(f"{name}: holder missing on chain", missing, None))
        for extra in sorted(actual_set - expected_set):
            drift.append(Drift(f"{name}: holder not in the expectation", None, extra))
    return drift
