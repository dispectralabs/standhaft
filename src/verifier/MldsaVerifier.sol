// SPDX-License-Identifier: MIT
pragma solidity ^0.8.37;

import {IMLDSAVerifier, ML_DSA_44} from "mldsa-solidity/IMLDSAVerifier.sol";
import {IVaultVerifier} from "../engine/IVaultVerifier.sol";

contract MldsaVerifier is IVaultVerifier {
    uint256 public constant PK_LEN = 1312;
    uint256 public constant SIG_LEN = 2420;

    IMLDSAVerifier public immutable mldsa;

    constructor(IMLDSAVerifier mldsa_) {
        mldsa = mldsa_;
    }

    function verify(bytes32 commitment, bytes32 messageHash, bytes calldata proof)
        external
        view
        override
        returns (bool valid)
    {
        if (proof.length != PK_LEN + SIG_LEN) return false;
        bytes calldata publicKey = proof[:PK_LEN];
        bytes calldata signature = proof[PK_LEN:];
        if (keccak256(publicKey) != commitment) return false;
        return mldsa.verify(ML_DSA_44, publicKey, abi.encodePacked(messageHash), signature);
    }

    function scheme() external pure returns (string memory) {
        return "ML-DSA-44";
    }
}
