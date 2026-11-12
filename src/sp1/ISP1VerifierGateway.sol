// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ISP1Verifier} from "./ISP1Verifier.sol";

struct VerifierRoute {
    address verifier;
    bool frozen;
}

interface ISP1VerifierGatewayEvents {
    event RouteAdded(bytes4 selector, address verifier);

    event RouteFrozen(bytes4 selector, address verifier);
}

interface ISP1VerifierGatewayErrors {
    error RouteNotFound(bytes4 selector);

    error RouteIsFrozen(bytes4 selector);

    error RouteAlreadyExists(address verifier);

    error SelectorCannotBeZero();
}

interface ISP1VerifierGateway is
    ISP1VerifierGatewayEvents,
    ISP1VerifierGatewayErrors,
    ISP1Verifier
{
    function routes(bytes4 selector) external view returns (address verifier, bool frozen);

    function addRoute(address verifier) external;

    function freezeRoute(bytes4 selector) external;
}
