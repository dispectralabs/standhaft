// SPDX-License-Identifier: MIT
pragma solidity ^0.8.37;

import {BasePaymaster} from "account-abstraction/core/BasePaymaster.sol";
import {UserOperationLib} from "account-abstraction/core/UserOperationLib.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";

contract PaymasterSkeleton is BasePaymaster {
    using UserOperationLib for PackedUserOperation;

    uint256 public maxSponsorCost = 0.5 ether;

    event Sponsored(address indexed sender, bytes32 userOpHash, uint256 maxCost);

    constructor(IEntryPoint entryPoint) BasePaymaster(entryPoint) {}

    function setMaxSponsorCost(uint256 newCap) external onlyOwner {
        maxSponsorCost = newCap;
    }

    function _validatePaymasterUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 maxCost)
        internal
        view
        override
        returns (bytes memory context, uint256 validationData)
    {
        if (maxCost > maxSponsorCost) revert SponsorCostExceeded(maxCost, maxSponsorCost);

        context = abi.encode(userOp.sender, userOpHash);
        validationData = 0; // accept; time-range unused in skeleton
    }

    function _postOp(PostOpMode, bytes calldata, uint256, uint256) internal pure override {
    }

    error SponsorCostExceeded(uint256 maxCost, uint256 cap);
}
