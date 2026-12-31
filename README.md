# sigcheck

Reports what each Solidity signature check actually binds, so a signature that can be replayed shows up in a diff.

```
pipx install sigcheck
```

- One line per signature check: nonce, deadline, chain id, verifying contract.
- A check missing two of those reads as a difference, not as a paragraph in a review.
- A static reading of the source, not a proof: it reports what the code binds, not whether that binding is enough for your threat model.

## Example

```
examples/vulnerable/VaultFragments.sol:13  storeFragment()
  signed with: abi.encodePacked
  signed fields: lookupId, keccak256(payload), owner
  binds: nonce=NO  deadline=NO  chainid=NO  contract=NO  recipient=NO
  HIGH: an old signature stays valid forever, and is not bound to this chain or this deployment

examples/fixed/VaultFragments.sol:27  storeFragment()
  signed with: abi.encode  type string: StoreFragment(bytes32 lookupId,bytes32 payloadHash,uint256 nonce,uint256 deadline)
  signed fields: STORE_FRAGMENT_TYPEHASH, lookupId, keccak256(payload), nonce, deadline
  binds: nonce=yes deadline=yes chainid=yes contract=yes recipient=NO
  OK: nonce, deadline and domain separation are all present
```

MIT. Source and issues: https://github.com/bugshunter666/sigcheck
