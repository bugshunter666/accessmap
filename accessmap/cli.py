"""Command line entry point for accessmap."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from . import __version__
from .keccak import role_hash
from .rpc import Rpc, RpcError
from .scan import Drift, Inventory, ScanError, compare, scan

EXIT_MATCH = 0
EXIT_DRIFT = 1
EXIT_USAGE = 2


def _show(value: Optional[str]) -> str:
    return value if value else "not set"


def render(
    inventory: Inventory,
    drift: Optional[List[Drift]],
    checked: Optional[dict],
    checked_roles: Optional[dict] = None,
) -> str:
    lines = [f"{inventory.address} on chain {inventory.chain_id} at block {inventory.block}", ""]
    owner = _show(inventory.owner) if inventory.has_owner else "no owner() function"
    lines.append(f"owner            {owner}")
    pending = _show(inventory.pending_owner) if inventory.has_pending_owner else "no pendingOwner() function"
    lines.append(f"pending owner    {pending}")
    admin = _show(inventory.admin) if inventory.has_admin else "no admin() function"
    lines.append(f"admin            {admin}")
    lines.append(f"proxy admin      {_show(inventory.proxy_admin)}")
    lines.append("")

    named = inventory.named_roles()
    if not named:
        lines.append("roles            no AccessControl roles found")
    else:
        lines.append("role holders")
        width = max(len(entry["name"]) for entry in named)
        for entry in named:
            holders = ", ".join(entry["holders"])
            lines.append(f"  {entry['name'].ljust(width)}  {holders}")

    if drift is not None:
        lines.append("")
        if not drift:
            fields = sorted(checked or {})
            roles_checked = len((checked_roles or {}))
            if roles_checked:
                fields.append(f"{roles_checked} role(s)")
            lines.append(f"chain matches the expectation ({', '.join(fields) or 'nothing'})")
        else:
            lines.append(f"chain does not match the expectation ({len(drift)} difference(s))")
            for item in drift:
                if item.actual is None:
                    lines.append(f"  {item.field}: {item.expected} is not there on chain")
                elif item.expected is None:
                    lines.append(f"  {item.field}: {item.actual} is on chain and was not expected")
                else:
                    lines.append(f"  {item.field}: expected {item.expected}, chain has {item.actual}")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(
        prog="accessmap",
        description="Who actually holds power at a deployed address: owner, admin, proxy admin, role holders.",
        epilog="Examples:\n"
               "  accessmap --rpc $RPC --address 0xabc\n"
               "  accessmap --rpc $RPC --address 0xabc --expect docs/roles.json\n"
               "  accessmap --rpc $RPC --address 0xabc --json\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--rpc", required=True, help="JSON-RPC endpoint")
    p.add_argument("--address", required=True, help="contract address to read")
    p.add_argument("--expect", help="JSON file with the access the documentation claims")
    p.add_argument("--from-block", default="0x0", help="first block to read role logs from (default: 0x0)")
    p.add_argument("--block", default="latest", help="block number or tag (default: latest)")
    p.add_argument("--timeout", type=float, default=20.0, help="RPC timeout in seconds")
    p.add_argument("--json", action="store_true", help="machine readable output")
    p.add_argument("--version", action="version", version=f"accessmap {__version__}")
    args = p.parse_args(argv)

    expect = None
    role_names = {}
    expected_roles = {}
    if args.expect:
        try:
            with open(args.expect, "r", encoding="utf-8") as handle:
                expect = json.load(handle)
        except OSError as exc:
            print(f"accessmap: cannot read {args.expect}: {exc}", file=sys.stderr)
            return EXIT_USAGE
        except ValueError as exc:
            print(f"accessmap: {args.expect} is not valid JSON: {exc}", file=sys.stderr)
            return EXIT_USAGE
        if not isinstance(expect, dict):
            print("accessmap: the expectation must be a JSON object", file=sys.stderr)
            return EXIT_USAGE
        for name, holders in (expect.get("roles") or {}).items():
            role = role_hash(name)
            if not name.lower().startswith("0x"):
                role_names[role] = name
            expected_roles[role] = [h.lower() for h in (holders or [])]

    rpc = Rpc(args.rpc, args.timeout)
    try:
        inventory = scan(rpc, args.address, args.from_block, args.block, role_names, expected_roles)
    except ScanError as exc:
        print(f"accessmap: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except RpcError as exc:
        print(f"accessmap: {exc}", file=sys.stderr)
        return EXIT_USAGE

    drift = None
    checked = None
    if expect is not None:
        drift = compare(inventory, expect)
        checked = {k: v for k, v in expect.items() if k != "roles"}

    if args.json:
        payload = {
            "address": inventory.address,
            "chain_id": inventory.chain_id,
            "block": inventory.block,
            "owner": inventory.owner,
            "pending_owner": inventory.pending_owner,
            "admin": inventory.admin,
            "proxy_admin": inventory.proxy_admin,
            "has_owner": inventory.has_owner,
            "has_pending_owner": inventory.has_pending_owner,
            "has_admin": inventory.has_admin,
            "roles": inventory.named_roles(),
            "drift": [item.as_dict() for item in drift] if drift is not None else None,
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(render(inventory, drift, checked, (expect or {}).get("roles")))

    if drift:
        return EXIT_DRIFT
    return EXIT_MATCH
