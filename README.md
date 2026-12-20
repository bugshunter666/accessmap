# accessmap

[![ci](https://github.com/bugshunter666/accessmap/actions/workflows/ci.yml/badge.svg)](https://github.com/bugshunter666/accessmap/actions/workflows/ci.yml)

Who actually holds power at a deployed address, and where that disagrees with the documentation.

```
pipx install git+https://github.com/bugshunter666/accessmap
```

Every review starts with a sentence like "the owner is the timelock and only the treasury holds `MINTER_ROLE`". That sentence comes from a document, and the document was true when someone wrote it. `accessmap` reads the other side: `owner()`, `pendingOwner()`, `admin()`, the EIP-1967 proxy admin slot, and the role holders the contract will admit to, from its own grant and revoke logs and checked one by one with `hasRole`. Given a file describing what the documentation claims, it becomes a test rather than a paragraph someone has to read carefully.

## Use

```sh
accessmap --rpc $RPC --address 0xabc...
accessmap --rpc $RPC --address 0xabc... --expect docs/access.json
accessmap --rpc $RPC --address 0xabc... --json
```

Exit code `0` when the chain agrees with the expectation (or when no expectation was given), `1` when it disagrees, `2` when the tool could not run.

## What it reads

| Call | What it answers |
| --- | --- |
| `owner()` | who owns the contract |
| `pendingOwner()` | who is one step away from owning it, on a two-step handover |
| `admin()` | the admin of a transparent proxy |
| `eth_getStorageAt` on the EIP-1967 admin slot | the proxy admin, even when the proxy has no `admin()` |
| `RoleGranted` / `RoleRevoked` logs | every role that was ever handed out in the range read |
| `hasRole(role, account)` | whether each of those accounts still holds it |
| `getRoleMemberCount` / `getRoleMember` | role members on contracts that enumerate them, which also catches grants made before the readable range |

A revocation in the logs is not trusted: the account is asked. A role that was granted and later revoked does not appear.

## A real run

Anvil, a small `AccessControl`-style vault, the minter role granted to two accounts and then revoked from the second one:

```
$ accessmap --rpc http://127.0.0.1:8546 --address 0x5FbDB2315678afecb367f032d93F642f64180aa3
0x5fbdb2315678afecb367f032d93f642f64180aa3 on chain 31337 at block 4

owner            0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266
pending owner    no pendingOwner() function
admin            no admin() function
proxy admin      not set

role holders
  0x9f2df0fed2c77648de5860a4cc508cd0818c85b8b8a1ab4ceeef8d981c8956a6  0x70997970c51812dc3a010c7d01b50e0d17dc79c8
```

The revoked account was granted in the logs and is still absent from the output, because the tool asked `hasRole` instead of reading the history.

## The expectation file

```json
{
  "owner": "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
  "pending_owner": null,
  "roles": {
    "MINTER_ROLE": ["0x70997970C51812dc3A010C7d01b50e0d17dc79C8"]
  }
}
```

Role names are hashed the way `AccessControl` hashes them, so the file can be written in the language of the documentation. A role can also be given as its raw `0x` hash. A name in this file also tells the tool which role to ask the chain about when no log mentioned it, and every holder named here is checked with `hasRole` directly, so a provider that caps log ranges cannot produce a false "missing".

Here the same contract is checked against a document that claims a different owner and a second minter that does not exist:

```
$ accessmap --rpc http://127.0.0.1:8546 --address 0x5FbDB2315678afecb367f032d93F642f64180aa3 --expect docs/access.json
0x5fbdb2315678afecb367f032d93f642f64180aa3 on chain 31337 at block 4

owner            0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266
pending owner    no pendingOwner() function
admin            no admin() function
proxy admin      not set

role holders
  MINTER_ROLE  0x70997970c51812dc3a010c7d01b50e0d17dc79c8

chain does not match the expectation (2 difference(s))
  owner: expected 0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc, chain has 0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266
  MINTER_ROLE: holder missing on chain: 0x3c44cdddb6a900fa2b585dd299e03d12fa4293bc is not there on chain
```

Exit code `1`. That is the whole point: the disagreement is the finding, and it is reproducible by anyone with the same address and the same file.

## What it does not do

- **It cannot invent a role name.** A role is a `bytes32` hash with no reverse lookup. Roles are found from grant and revoke logs in the range read (`--from-block`, default `0x0`) or from names in the expectation file. A role that nobody granted in that range and nobody named is invisible. If your provider caps `eth_getLogs`, raise `--from-block` and name the roles you care about.
- **A Safe is one address.** The holder is the Safe, not the people behind it. Open the Safe's own owner list for that.
- **A proxy holds two answers.** Run it against the proxy for the admin slot and against the implementation for the roles, because that is where each one lives.
- **It reads state, not intent.** A role held by an EOA is reported as an EOA even when that key is in a hardware wallet or a custody service.
- **It does not tell you whether the access is wrong.** It tells you what the access is, and where it differs from what someone wrote down. Judging the difference is the review.

## Tests

38 unit tests with no network: every RPC answer is a fixture, including a revocation that must not survive, a reverting `owner()`, a role that only exists through enumeration, and an expectation that is wrong in two ways at once.

CI runs those on Python 3.9, 3.10 and 3.12, and adds one job against a real chain: deploy the vault on anvil, grant the role to two accounts, revoke one, then require the tool to show the remaining holder and not the revoked one, exit `0` on a correct expectation and exit `1` on a wrong one.
