// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @notice A signed fragment store, written to show the shape sigcheck looks for.
/// The signature covers the lookup id, the payload and the owner, and nothing
/// else: no nonce, no deadline, no chain id, no address of this contract. A
/// signature the owner produced once stays valid forever, on every chain, at
/// every deployment of this code.
contract VaultFragments {
    mapping(bytes32 => bytes) public fragment;
    mapping(bytes32 => address) public fragmentOwner;

    function storeFragment(bytes32 lookupId, bytes calldata payload, bytes calldata sig) external {
        address owner = fragmentOwner[lookupId];
        bytes32 digest = keccak256(abi.encodePacked(lookupId, keccak256(payload), owner));
        address signer = ecrecover(digest, vOf(sig), rOf(sig), sOf(sig));
        require(signer == owner, "bad signature");
        fragment[lookupId] = payload;
    }

    function register(bytes32 lookupId, address owner) external {
        require(fragmentOwner[lookupId] == address(0), "exists");
        fragmentOwner[lookupId] = owner;
    }

    function vOf(bytes calldata sig) internal pure returns (uint8) {
        return uint8(sig[64]) + 27;
    }

    function rOf(bytes calldata sig) internal pure returns (bytes32) {
        return bytes32(sig[0:32]);
    }

    function sOf(bytes calldata sig) internal pure returns (bytes32) {
        return bytes32(sig[32:64]);
    }
}
