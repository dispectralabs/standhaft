// SPDX-License-Identifier: MIT
pragma solidity ^0.8.37;

import {BaseAccount} from "account-abstraction/core/BaseAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IVaultVerifier} from "../engine/IVaultVerifier.sol";

contract StandhaftAccount is BaseAccount {
    IEntryPoint private immutable _entryPoint;
    bytes32 public immutable commitment;
    address public immutable verifier;

    constructor(bytes32 commitment_, address verifier_, IEntryPoint entryPoint_) {
        commitment = commitment_;
        verifier = verifier_;
        _entryPoint = entryPoint_;
    }

    function entryPoint() public view override returns (IEntryPoint) {
        return _entryPoint;
    }

    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal
        view
        override
        returns (uint256 validationData)
    {
        bool ok = IVaultVerifier(verifier).verify(commitment, userOpHash, userOp.signature);
        validationData = ok ? 0 : 1; // 1 == SIG_VALIDATION_FAILED
    }
}
