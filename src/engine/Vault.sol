// SPDX-License-Identifier: MIT
pragma solidity ^0.8.37;

import {IVaultVerifier} from "./IVaultVerifier.sol";

contract Vault {
    event Executed(address indexed target, uint256 indexed value, bytes data, uint256 nonce);
    event ExecutedBatch(uint256 count, uint256 nonce);
    event Received(address indexed from, uint256 value);

    error InvalidProof();
    error CallFailed(address target, bytes returndata);

    bytes32 public immutable commitment;
    address public immutable verifier;

    uint256 public nonce;

    constructor(bytes32 commitment_, address verifier_) {
        commitment = commitment_;
        verifier = verifier_;
    }

    receive() external payable {
        emit Received(msg.sender, msg.value);
    }

    function execute(address target, uint256 value, bytes calldata data, bytes calldata proof)
        external
        returns (bool success)
    {
        uint256 n = nonce;
        bytes32 msgHash = keccak256(abi.encode(block.chainid, address(this), target, value, keccak256(data), n));
        nonce = n + 1; // A-06: committed BEFORE _accept ;  reentrancy belt-and-braces
        _accept(msgHash, proof);

        (success,) = target.call{value: value}(data);
        if (!success) revert CallFailed(target, _returnData());
        emit Executed(target, value, data, n);
    }

    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    function executeBatch(Call[] calldata calls, bytes calldata proof) external {
        uint256 n = nonce;
        bytes32 callsHash = _hashCalls(calls);
        bytes32 msgHash = keccak256(abi.encode(block.chainid, address(this), callsHash, n));
        nonce = n + 1; // A-06: committed BEFORE _accept
        _accept(msgHash, proof);

        uint256 len = calls.length;
        for (uint256 i = 0; i < len; ++i) {
            (bool success,) = calls[i].target.call{value: calls[i].value}(calls[i].data);
            if (!success) revert CallFailed(calls[i].target, _returnData());
        }
        emit ExecutedBatch(len, n);
    }

    function _accept(bytes32 msgHash, bytes calldata proof) internal view {
        if (!IVaultVerifier(verifier).verify(commitment, msgHash, proof)) revert InvalidProof();
    }

    function _hashCalls(Call[] calldata calls) internal pure returns (bytes32) {
        uint256 len = calls.length;
        bytes memory packedHashes = new bytes(32 * len);
        for (uint256 i = 0; i < len; ++i) {
            bytes32 h = keccak256(abi.encode(calls[i].target, calls[i].value, keccak256(calls[i].data)));
            assembly {
                mstore(add(add(packedHashes, 0x20), mul(i, 32)), h)
            }
        }
        return keccak256(packedHashes);
    }

    function _returnData() internal pure returns (bytes memory ret) {
        assembly ("memory-safe") {
            let size := returndatasize()
            ret := mload(0x40)
            mstore(0x40, add(ret, add(size, 0x20)))
            mstore(ret, size)
            returndatacopy(add(ret, 0x20), 0, size)
        }
    }
}
