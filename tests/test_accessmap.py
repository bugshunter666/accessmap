"""Tests for accessmap. No network, no chain: every RPC answer is a fixture."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from accessmap import cli, scan as scan_module
from accessmap.keccak import keccak256, role_hash, selector, topic
from accessmap.rpc import Rpc, RpcError
from accessmap.scan import (
    DEFAULT_ADMIN_ROLE,
    EIP1967_ADMIN_SLOT,
    Inventory,
    ScanError,
    compare,
    decode_address,
    scan,
)

OWNER = "0x1111111111111111111111111111111111111111"
MINTER = "0x2222222222222222222222222222222222222222"
REVOKED = "0x3333333333333333333333333333333333333333"
ADDRESS = "0x4444444444444444444444444444444444444444"
PROXY_ADMIN = "0x5555555555555555555555555555555555555555"
MINTER_ROLE = role_hash("MINTER_ROLE")


def word_address(address: str) -> str:
    return "0x" + address[2:].rjust(64, "0")


class FakeRpc:
    """Answers exactly the calls a test registered, and nothing else."""

    def __init__(self, answers=None, logs=None, code="0x6080", height=42, chain_id=31337):
        self.answers = answers or {}
        self.logs = logs or []
        self.code = code
        self.height = height
        self.chain_id_value = chain_id
        self.calls = []

    def get_code(self, address, block="latest"):
        return self.code

    def call(self, to, data, block="latest"):
        self.calls.append(data)
        return self.answers.get(data.lower())

    def get_storage_at(self, address, slot, block="latest"):
        return self.answers.get(("storage", slot.lower()), "0x" + "00" * 32)

    def get_logs(self, address, topics, from_block, to_block):
        return self.logs

    def block_number(self):
        return self.height

    def chain_id(self):
        return self.chain_id_value


def role_log(signature: str, role: str, account: str) -> dict:
    return {
        "topics": [topic(signature), role, word_address(account)],
        "data": "0x",
    }


def has_role_data(role: str, account: str) -> str:
    return (selector("hasRole(bytes32,address)") + role[2:].rjust(64, "0")
            + account[2:].rjust(64, "0")).lower()


def role_count_data(role: str) -> str:
    return (selector("getRoleMemberCount(bytes32)") + role[2:].rjust(64, "0")).lower()


def role_member_data(role: str, index: int) -> str:
    return (selector("getRoleMember(bytes32,uint256)") + role[2:].rjust(64, "0")
            + format(index, "064x")).lower()


class KeccakTests(unittest.TestCase):
    def test_empty_string(self):
        self.assertEqual(
            keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )

    def test_known_selectors(self):
        self.assertEqual(selector("transfer(address,uint256)"), "0xa9059cbb")
        self.assertEqual(selector("owner()"), "0x8da5cb5b")
        self.assertEqual(selector("pendingOwner()"), "0xe30c3978")
        self.assertEqual(selector("hasRole(bytes32,address)"), "0x91d14854")

    def test_known_role_hash(self):
        self.assertEqual(
            MINTER_ROLE,
            "0x9f2df0fed2c77648de5860a4cc508cd0818c85b8b8a1ab4ceeef8d981c8956a6",
        )

    def test_role_hash_passes_hex_through(self):
        self.assertEqual(role_hash(MINTER_ROLE), MINTER_ROLE)

    def test_event_topic(self):
        self.assertEqual(
            topic("RoleGranted(bytes32,address,address)"),
            "0x2f8788117e7eff1d82e926ec794901d17c78024a50270940304540a733656f0d",
        )

    def test_long_input_crosses_a_block(self):
        # 136 bytes is the rate; 300 bytes needs three permutations.
        self.assertEqual(len(keccak256(b"a" * 300)), 32)
        self.assertNotEqual(keccak256(b"a" * 300), keccak256(b"a" * 301))


class DecodeTests(unittest.TestCase):
    def test_address_from_word(self):
        self.assertEqual(decode_address(word_address(MINTER)), MINTER)

    def test_zero_address_is_none(self):
        self.assertIsNone(decode_address("0x" + "00" * 32))

    def test_missing_answer_is_none(self):
        self.assertIsNone(decode_address(None))

    def test_short_word_is_padded(self):
        self.assertEqual(decode_address("0x" + "11" * 20), "0x" + "11" * 20)


class ScanTests(unittest.TestCase):
    def base_answers(self):
        return {
            selector("owner()").lower(): word_address(OWNER),
            selector("pendingOwner()").lower(): None,
            selector("admin()").lower(): None,
            has_role_data(MINTER_ROLE, MINTER): "0x" + format(1, "064x"),
            has_role_data(MINTER_ROLE, REVOKED): "0x" + format(0, "064x"),
            role_count_data(MINTER_ROLE): None,
        }

    def test_reads_owner_and_roles_after_revocation(self):
        logs = [
            role_log("RoleGranted(bytes32,address,address)", MINTER_ROLE, MINTER),
            role_log("RoleGranted(bytes32,address,address)", MINTER_ROLE, REVOKED),
            role_log("RoleRevoked(bytes32,address,address)", MINTER_ROLE, REVOKED),
        ]
        rpc = FakeRpc(self.base_answers(), logs=logs)
        inventory = scan(rpc, ADDRESS, role_names={MINTER_ROLE: "MINTER_ROLE"})
        self.assertEqual(inventory.owner, OWNER)
        self.assertIsNone(inventory.pending_owner)
        self.assertFalse(inventory.has_pending_owner)
        self.assertEqual(inventory.chain_id, 31337)
        self.assertEqual(inventory.block, 42)
        self.assertEqual(inventory.roles, {MINTER_ROLE: [MINTER]})
        self.assertEqual(inventory.named_roles()[0]["name"], "MINTER_ROLE")

    def test_revoked_account_is_checked_not_assumed(self):
        # The log says it was granted; hasRole is what decides.
        logs = [role_log("RoleGranted(bytes32,address,address)", MINTER_ROLE, REVOKED)]
        answers = self.base_answers()
        rpc = FakeRpc(answers, logs=logs)
        inventory = scan(rpc, ADDRESS)
        self.assertEqual(inventory.roles, {})

    def test_enumerable_role_found_without_logs(self):
        answers = {
            selector("owner()").lower(): word_address(OWNER),
            role_count_data(MINTER_ROLE): "0x" + format(2, "064x"),
            role_member_data(MINTER_ROLE, 0): word_address(MINTER),
            role_member_data(MINTER_ROLE, 1): word_address(REVOKED),
        }
        rpc = FakeRpc(answers, logs=[])
        inventory = scan(rpc, ADDRESS, role_names={MINTER_ROLE: "MINTER_ROLE"})
        self.assertEqual(inventory.roles, {MINTER_ROLE: [MINTER, REVOKED]})

    def test_expected_holder_is_checked_even_with_no_logs(self):
        answers = {has_role_data(MINTER_ROLE, MINTER): "0x" + format(1, "064x")}
        rpc = FakeRpc(answers, logs=[])
        inventory = scan(rpc, ADDRESS, expected_roles={MINTER_ROLE: [MINTER]})
        self.assertEqual(inventory.roles, {MINTER_ROLE: [MINTER]})

    def test_expected_holder_that_does_not_hold_it_is_left_out(self):
        answers = {has_role_data(MINTER_ROLE, MINTER): "0x" + format(0, "064x")}
        rpc = FakeRpc(answers, logs=[])
        inventory = scan(rpc, ADDRESS, expected_roles={MINTER_ROLE: [MINTER]})
        self.assertEqual(inventory.roles, {})

    def test_default_admin_role_is_enumerated(self):
        answers = {
            selector("owner()").lower(): word_address(OWNER),
            role_count_data(DEFAULT_ADMIN_ROLE): "0x" + format(1, "064x"),
            role_member_data(DEFAULT_ADMIN_ROLE, 0): word_address(OWNER),
        }
        inventory = scan(FakeRpc(answers), ADDRESS)
        self.assertEqual(inventory.roles, {DEFAULT_ADMIN_ROLE: [OWNER]})
        self.assertEqual(inventory.named_roles()[0]["name"], "DEFAULT_ADMIN_ROLE")

    def test_proxy_admin_slot(self):
        answers = {
            ("storage", EIP1967_ADMIN_SLOT.lower()): word_address(PROXY_ADMIN),
        }
        inventory = scan(FakeRpc(answers), ADDRESS)
        self.assertEqual(inventory.proxy_admin, PROXY_ADMIN)

    def test_empty_code_is_an_error(self):
        rpc = FakeRpc({}, code="0x")
        with self.assertRaises(ScanError):
            scan(rpc, ADDRESS)

    def test_has_role_revert_means_not_a_holder(self):
        logs = [role_log("RoleGranted(bytes32,address,address)", MINTER_ROLE, MINTER)]
        rpc = FakeRpc({selector("owner()").lower(): word_address(OWNER)}, logs=logs)
        inventory = scan(rpc, ADDRESS)
        self.assertEqual(inventory.roles, {})

    def test_owner_revert_leaves_owner_unset(self):
        rpc = FakeRpc({})
        inventory = scan(rpc, ADDRESS)
        self.assertIsNone(inventory.owner)
        self.assertFalse(inventory.has_owner)

    def test_role_names_come_from_the_expectation(self):
        answers = {
            has_role_data(MINTER_ROLE, MINTER): "0x" + format(1, "064x"),
            role_count_data(MINTER_ROLE): None,
        }
        logs = [role_log("RoleGranted(bytes32,address,address)", MINTER_ROLE, MINTER)]
        inventory = scan(FakeRpc(answers, logs=logs), ADDRESS, role_names={MINTER_ROLE: "MINTER_ROLE"})
        self.assertEqual(inventory.name_for(MINTER_ROLE), "MINTER_ROLE")


class CompareTests(unittest.TestCase):
    def inventory(self):
        return Inventory(
            address=ADDRESS, chain_id=1, block=10, owner=OWNER,
            roles={MINTER_ROLE: [MINTER]}, role_names={MINTER_ROLE: "MINTER_ROLE"},
        )

    def test_agreement_is_no_drift(self):
        expect = {"owner": OWNER, "roles": {"MINTER_ROLE": [MINTER]}}
        self.assertEqual(compare(self.inventory(), expect), [])

    def test_owner_mismatch(self):
        drift = compare(self.inventory(), {"owner": MINTER})
        self.assertEqual(len(drift), 1)
        self.assertEqual(drift[0].field, "owner")
        self.assertEqual(drift[0].expected, MINTER)
        self.assertEqual(drift[0].actual, OWNER)

    def test_expected_owner_that_does_not_exist(self):
        inventory = Inventory(address=ADDRESS, chain_id=1, block=1)
        drift = compare(inventory, {"owner": OWNER})
        self.assertEqual(drift[0].expected, OWNER)
        self.assertIsNone(drift[0].actual)

    def test_extra_holder(self):
        expect = {"roles": {"MINTER_ROLE": []}}
        drift = compare(self.inventory(), expect)
        self.assertEqual(drift[0].field, "MINTER_ROLE: holder not in the expectation")
        self.assertEqual(drift[0].actual, MINTER)

    def test_missing_holder(self):
        expect = {"roles": {"MINTER_ROLE": [MINTER, REVOKED]}}
        drift = compare(self.inventory(), expect)
        self.assertEqual(len(drift), 1)
        self.assertEqual(drift[0].expected, REVOKED)

    def test_role_can_be_named_by_hash(self):
        expect = {"roles": {MINTER_ROLE: [MINTER]}}
        self.assertEqual(compare(self.inventory(), expect), [])

    def test_zero_address_expected_counts_as_none(self):
        expect = {"pending_owner": "0x" + "00" * 20}
        self.assertEqual(compare(self.inventory(), expect), [])


class CliTests(unittest.TestCase):
    def inventory(self):
        return Inventory(
            address=ADDRESS, chain_id=31337, block=7, owner=OWNER,
            has_owner=True, roles={MINTER_ROLE: [MINTER]},
            role_names={MINTER_ROLE: "MINTER_ROLE"},
        )

    def run_cli(self, argv, inventory=None, error=None):
        out = io.StringIO()
        with mock.patch.object(cli, "scan", side_effect=error) if error else mock.patch.object(
            cli, "scan", return_value=inventory
        ):
            with redirect_stdout(out):
                code = cli.main(argv)
        return code, out.getvalue()

    def test_text_output_lists_holders(self):
        code, out = self.run_cli(["--rpc", "http://x", "--address", ADDRESS], inventory=self.inventory())
        self.assertEqual(code, 0)
        self.assertIn("owner            " + OWNER, out)
        self.assertIn("MINTER_ROLE", out)
        self.assertIn(MINTER, out)

    def test_json_output(self):
        code, out = self.run_cli(["--rpc", "http://x", "--address", ADDRESS, "--json"], inventory=self.inventory())
        payload = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(payload["owner"], OWNER)
        self.assertEqual(payload["roles"][0]["holders"], [MINTER])
        self.assertIsNone(payload["drift"])

    def test_expectation_agrees(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump({"owner": OWNER, "roles": {"MINTER_ROLE": [MINTER]}}, handle)
            path = handle.name
        try:
            code, out = self.run_cli(
                ["--rpc", "http://x", "--address", ADDRESS, "--expect", path], inventory=self.inventory()
            )
        finally:
            os.unlink(path)
        self.assertEqual(code, 0)
        self.assertIn("chain matches the expectation", out)

    def test_expectation_drift_exits_one(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump({"owner": MINTER}, handle)
            path = handle.name
        try:
            code, out = self.run_cli(
                ["--rpc", "http://x", "--address", ADDRESS, "--expect", path], inventory=self.inventory()
            )
        finally:
            os.unlink(path)
        self.assertEqual(code, 1)
        self.assertIn("does not match the expectation", out)

    def test_missing_expectation_file_exits_two(self):
        code, _ = self.run_cli(
            ["--rpc", "http://x", "--address", ADDRESS, "--expect", "/nonexistent.json"],
            inventory=self.inventory(),
        )
        self.assertEqual(code, 2)

    def test_bad_json_exits_two(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            handle.write("not json")
            path = handle.name
        try:
            code, _ = self.run_cli(
                ["--rpc", "http://x", "--address", ADDRESS, "--expect", path], inventory=self.inventory()
            )
        finally:
            os.unlink(path)
        self.assertEqual(code, 2)

    def test_unreachable_node_exits_two(self):
        code, _ = self.run_cli(
            ["--rpc", "http://x", "--address", ADDRESS], error=RpcError("no node")
        )
        self.assertEqual(code, 2)

    def test_empty_contract_exits_two(self):
        code, _ = self.run_cli(
            ["--rpc", "http://x", "--address", ADDRESS], error=ScanError("no contract")
        )
        self.assertEqual(code, 2)


class RpcTests(unittest.TestCase):
    def test_revert_detection(self):
        from accessmap.rpc import _is_revert

        self.assertTrue(_is_revert({"message": "execution reverted"}))
        self.assertTrue(_is_revert({"message": "VM Exception: revert"}))
        self.assertFalse(_is_revert({"message": "rate limited"}))
        self.assertFalse(_is_revert("not a dict"))

    def test_bad_url_raises(self):
        rpc = Rpc("http://127.0.0.1:1", timeout=1.0)
        with self.assertRaises(RpcError):
            rpc.block_number()


if __name__ == "__main__":
    unittest.main()
