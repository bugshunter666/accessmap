"""The few JSON-RPC calls this tool needs, and nothing else."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, List, Optional


class RpcError(Exception):
    """The node did not answer, or answered with an error that is not a revert."""


REVERT_MARKERS = ("execution reverted", "revert", "invalid opcode", "out of gas")


def _is_revert(error: Any) -> bool:
    if not isinstance(error, dict):
        return False
    message = str(error.get("message", "")).lower()
    return any(marker in message for marker in REVERT_MARKERS)


class Rpc:
    """A JSON-RPC endpoint. Calls that revert return None instead of raising."""

    def __init__(self, url: str, timeout: float = 20.0) -> None:
        self.url = url
        self.timeout = timeout
        self._id = 0

    def request(self, method: str, params: List[Any]) -> Any:
        self._id += 1
        payload = json.dumps({
            "jsonrpc": "2.0", "id": self._id, "method": method, "params": params,
        }).encode()
        request = urllib.request.Request(
            self.url, data=payload, headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = json.load(response)
        except (urllib.error.URLError, OSError) as exc:
            raise RpcError(f"could not reach {self.url}: {exc}") from exc
        except ValueError as exc:
            raise RpcError(f"{self.url} did not return JSON: {exc}") from exc
        if not isinstance(body, dict):
            raise RpcError(f"{self.url} returned an unexpected body")
        if "error" in body:
            if _is_revert(body["error"]):
                return None
            raise RpcError(f"node returned an error for {method}: {body['error']}")
        return body.get("result")

    def call(self, to: str, data: str, block: str = "latest") -> Optional[str]:
        result = self.request("eth_call", [{"to": to, "data": data}, block])
        if result is None:
            return None
        if not isinstance(result, str):
            raise RpcError("eth_call returned no data")
        return result

    def get_code(self, address: str, block: str = "latest") -> str:
        result = self.request("eth_getCode", [address, block])
        if not isinstance(result, str):
            raise RpcError("eth_getCode returned no code")
        return result

    def get_storage_at(self, address: str, slot: str, block: str = "latest") -> str:
        result = self.request("eth_getStorageAt", [address, slot, block])
        if not isinstance(result, str):
            raise RpcError("eth_getStorageAt returned nothing")
        return result

    def get_logs(self, address: str, topics: List[Any], from_block: str, to_block: str) -> List[dict]:
        result = self.request("eth_getLogs", [{
            "address": address, "topics": topics,
            "fromBlock": from_block, "toBlock": to_block,
        }])
        if result is None:
            return []
        if not isinstance(result, list):
            raise RpcError("eth_getLogs returned something that is not a list")
        return result

    def block_number(self) -> int:
        result = self.request("eth_blockNumber", [])
        if not isinstance(result, str):
            raise RpcError("eth_blockNumber returned nothing")
        return int(result, 16)

    def chain_id(self) -> int:
        result = self.request("eth_chainId", [])
        if not isinstance(result, str):
            raise RpcError("eth_chainId returned nothing")
        return int(result, 16)
