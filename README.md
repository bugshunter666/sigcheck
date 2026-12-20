# sigcheck

[![test](https://github.com/bugshunter666/sigcheck/actions/workflows/test.yml/badge.svg)](https://github.com/bugshunter666/sigcheck/actions/workflows/test.yml)

Reports what each Solidity signature check actually binds, so a signature that can
be replayed shows up in a pull request instead of in an incident.

It exists because a maintainer confirmed the exact bug it looks for: a signed
write with no nonce, so an old signature could roll a fragment back
([VaultKeepR/vaultkeepr-public#117](https://github.com/VaultKeepR/vaultkeepr-public/issues/117)).
That class of bug is cheap to find once you know which properties the signed
structure is missing, and it is the same shape every time: no nonce, no deadline,
or no binding to the chain and the contract that verifies it.

## Use it

```bash
pipx install git+https://github.com/bugshunter666/sigcheck
sigcheck contracts/
```

There is no PyPI package. Install from the repository. The name is unclaimed on PyPI, not ours. No dependencies, one file. Written for Python 3.8 or newer; run here on 3.10. Without installing at all:

```bash
python3 sigcheck.py contracts/
```

## What it prints

Run against the two examples in this repository, one vulnerable and one fixed:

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

One block per verification site, with the file and line. `--json` gives the same
thing as an object for a script or a CI annotation. `--strict` exits 1 when a HIGH
finding is present, which is the mode to use in CI.

Exit codes: `0` the check ran, `1` a HIGH was found and `--strict` was given, `2` a usage
error, which is the argument parser's default in this build.

## What it checks

For every function that calls `ecrecover`, `ECDSA.recover`, `ECDSA.tryRecover` or
`SignatureChecker.isValidSignatureNow`, it reads the structure being signed and
reports whether that structure binds:

- **nonce**: a per-signer or per-key counter inside the signed data, so a
  signature cannot be used twice
- **deadline**: an expiry inside the signed data, so an old signature stops
  working even if it was never used
- **chainid** and **verifying contract**: from `block.chainid`, `address(this)`,
  or an EIP-712 domain (`_hashTypedDataV4`, `_domainSeparatorV4`, `EIP712`)
- **recipient**: whether the signed structure names who the effect is for
- **values used by the effect that are not in the signed structure**, which is how
  a signature ends up authorising something other than what it says

## It was tested against real code, and it lost an argument with it

The first version flagged OpenZeppelin's `ECDSA.tryRecover` as HIGH. It is not:
it turns a digest into an address and leaves every binding to its caller. The
rule is now that a recovery primitive is reported as INFO, and the same goes for
any digest the tool cannot identify. Unknown is not the same as vulnerable, and a
tool that cries wolf on OpenZeppelin is a tool nobody keeps in CI.

On `ERC20Permit`, `Votes.delegateBySig`, `ECDSA` and `SignatureChecker` the tool
now reports two OK, two INFO, zero HIGH.

## How it decides severity

- **HIGH**: no nonce and no deadline. A signature the owner produced once is valid
  forever.
- **MEDIUM**: one of nonce or deadline is missing, or the signature is not bound
  to this chain and this contract. Replay is limited but possible.
- **OK**: nonce, deadline and domain separation are all present.
- **INFO**: it could not identify the structure being signed, or the function is a
  recovery primitive whose bindings belong to its caller. Nothing is claimed.

## What it does not do

This is a reader, not a prover. It parses source text, and it says so on every
run. Specifically it cannot see:

- bindings added in a modifier, a base contract, or a function it did not parse
- assembly, or type strings built at runtime
- whether a nonce that appears in the signed structure is actually incremented
- ECDSA malleability (`s` above half the curve order, non-canonical `v`)
- `abi.encodePacked` hash collisions between dynamic types
- anything about whether the signature is checked against the right key

A missing line is a question to ask about the contract, not a proven bug, and the
tool never claims otherwise. On OpenZeppelin's `ERC20Permit`, `Votes.delegateBySig`
and `ECDSA.tryRecover` it reports two OK and two INFO, and no HIGH, which is what
those files deserve.

## In CI

```yaml
- uses: bugshunter666/sigcheck@v1
  with:
    path: contracts/
    strict: "true"
```

The same thing without the action:

```yaml
- run: python3 sigcheck.py --strict contracts/
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Eleven tests. The ones that matter are the honesty tests: a recovery primitive and
a digest the tool cannot identify must both come out INFO rather than HIGH, and
commented-out code must not be reported.

## License

MIT.
