// SPDX-License-Identifier: MIT
pragma solidity ^0.8.37;

import {IVaultVerifier} from "../engine/IVaultVerifier.sol";

interface ISP1Verifier {
    function verify(bytes memory proof, bytes32 publicValuesDigest) external view;
}

contract ZKVerifier is IVaultVerifier {

    error ProofTooShort();
    error UntrustedProgram(bytes4 actualPrefix, bytes4 expectedPrefix);
    error BadPublicValues();

    address public immutable sp1Verifier;
    bytes4 public immutable vkPrefix;
    uint256 public constant PV_LEN = 72; // commitment(32) || msgHash(32) || system(8)
    uint256 public constant MIN_PROOF_LEN = 4 + PV_LEN;

    constructor(address sp1Verifier_, bytes4 vkPrefix_) {
        sp1Verifier = sp1Verifier_;
        vkPrefix = vkPrefix_;
    }

    function verify(bytes32 commitment, bytes32 messageHash, bytes calldata proof)
        external
        view
        override
        returns (bool valid)
    {
        if (proof.length < MIN_PROOF_LEN) return false;

        bytes4 actualPrefix = bytes4(proof[:4]);
        if (actualPrefix != vkPrefix) revert UntrustedProgram(actualPrefix, vkPrefix);

        bytes calldata pv = proof[proof.length - PV_LEN:];
        if (bytes32(pv[:32]) != commitment) return false;
        if (bytes32(pv[32:64]) != messageHash) return false;

        bytes calldata sp1Proof = proof[:proof.length - PV_LEN];
        bytes32 digest = keccak256(pv);
        try ISP1Verifier(sp1Verifier).verify(sp1Proof, digest) {
            valid = true;
        } catch {
            valid = false;
        }
    }

    function scheme() external pure returns (string memory) {
        return "zk-ml-dsa-44/sp1-groth16";
    }
}
