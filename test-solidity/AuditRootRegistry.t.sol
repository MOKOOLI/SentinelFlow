// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AuditRootRegistry} from "../contracts/AuditRootRegistry.sol";

interface Vm {
    function prank(address) external;
}

contract AuditRootRegistryTest {
    Vm private constant vm =
        Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    address private constant OWNER = address(0xA11CE);
    address private constant WRITER = address(0xB0B);
    address private constant STRANGER = address(0xBAD);
    bytes32 private constant BATCH = keccak256("opaque-batch-001");
    bytes32 private constant ROOT = keccak256("synthetic-audit-root");

    AuditRootRegistry private registry;

    function setUp() public {
        vm.prank(OWNER);
        registry = new AuditRootRegistry(WRITER);
    }

    function testAuthorizedWriterCanAnchorRootOnce() public {
        vm.prank(WRITER);
        registry.anchor(BATCH, ROOT);
        require(registry.anchored(BATCH), "batch should be anchored");
        require(registry.getRoot(BATCH) == ROOT, "root mismatch");
    }

    function testUnauthorizedWriterCannotAnchor() public {
        vm.prank(STRANGER);
        (bool success,) = address(registry).call(
            abi.encodeCall(AuditRootRegistry.anchor, (BATCH, ROOT))
        );
        require(!success, "unauthorized writer accepted");
    }

    function testRootCannotBeOverwritten() public {
        vm.prank(WRITER);
        registry.anchor(BATCH, ROOT);
        vm.prank(WRITER);
        (bool success,) = address(registry).call(
            abi.encodeCall(AuditRootRegistry.anchor, (BATCH, keccak256("replacement")))
        );
        require(!success, "root overwrite accepted");
        require(registry.getRoot(BATCH) == ROOT, "original root changed");
    }

    function testOwnerCanRevokeWriter() public {
        vm.prank(OWNER);
        registry.setWriter(WRITER, false);
        vm.prank(WRITER);
        (bool success,) = address(registry).call(
            abi.encodeCall(AuditRootRegistry.anchor, (BATCH, ROOT))
        );
        require(!success, "revoked writer accepted");
    }

    function testNonOwnerCannotAuthorizeWriter() public {
        vm.prank(STRANGER);
        (bool success,) = address(registry).call(
            abi.encodeCall(AuditRootRegistry.setWriter, (STRANGER, true))
        );
        require(!success, "non-owner changed authorization");
    }

    function testZeroBatchAndRootAreRejected() public {
        vm.prank(WRITER);
        (bool zeroBatch,) = address(registry).call(
            abi.encodeCall(AuditRootRegistry.anchor, (bytes32(0), ROOT))
        );
        vm.prank(WRITER);
        (bool zeroRoot,) = address(registry).call(
            abi.encodeCall(AuditRootRegistry.anchor, (BATCH, bytes32(0)))
        );
        require(!zeroBatch && !zeroRoot, "zero value accepted");
    }
}
