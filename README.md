# accessmap

Who actually holds power at a deployed address, and where that disagrees with the documentation.

```
pipx install accessmap
```

## Example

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

MIT. Source and issues: https://github.com/bugshunter666/accessmap
