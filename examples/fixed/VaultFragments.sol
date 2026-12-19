// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {ECDSA} from "openzeppelin-contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "openzeppelin-contracts/utils/cryptography/EIP712.sol";

/// @notice The same store with the three things the vulnerable version lacks: a
/// per-key nonce that is incremented on every accepted write, a deadline, and an
/// EIP-712 domain that binds the signature to this chain and this contract.
contract VaultFragments is EIP712 {
    struct StoreFragment {
        bytes32 lookupId;
        bytes32 payloadHash;
        uint256 nonce;
        uint256 deadline;
    }

    bytes32 private constant STORE_FRAGMENT_TYPEHASH =
        keccak256("StoreFragment(bytes32 lookupId,bytes32 payloadHash,uint256 nonce,uint256 deadline)");

    mapping(bytes32 => bytes) public fragment;
    mapping(bytes32 => address) public fragmentOwner;
    mapping(bytes32 => uint256) public nonceOf;

    constructor() EIP712("VaultFragments", "1") {}

    function storeFragment(bytes32 lookupId, bytes calldata payload, uint256 deadline, bytes calldata sig) external {
        require(block.timestamp <= deadline, "expired");
        address owner = fragmentOwner[lookupId];
        uint256 nonce = nonceOf[lookupId];
        bytes32 structHash = keccak256(
            abi.encode(STORE_FRAGMENT_TYPEHASH, lookupId, keccak256(payload), nonce, deadline)
        );
        address signer = ECDSA.recover(_hashTypedDataV4(structHash), sig);
        require(signer == owner, "bad signature");
        nonceOf[lookupId] = nonce + 1;
        fragment[lookupId] = payload;
    }

    function register(bytes32 lookupId, address owner) external {
        require(fragmentOwner[lookupId] == address(0), "exists");
        fragmentOwner[lookupId] = owner;
    }
}
