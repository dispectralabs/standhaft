// SPDX-License-Identifier: MIT
pragma solidity ^0.8.37;

interface IVaultVerifier {
    function verify(bytes32 commitment, bytes32 messageHash, bytes calldata proof) external view returns (bool valid);

    function scheme() external view returns (string memory);
}
