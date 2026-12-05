// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title AuditRootRegistry
/// @notice Anchors privacy-minimized audit chain roots without storing source events.
/// @dev Batch IDs must be opaque hashes. Never submit customer or personal data.
contract AuditRootRegistry {
    address public immutable owner;
    mapping(address => bool) public authorizedWriters;
    mapping(bytes32 => bytes32) private roots;
    mapping(bytes32 => bool) public anchored;

    event AuditRootAnchored(
        bytes32 indexed batchId,
        bytes32 indexed chainRoot,
        address indexed writer,
        uint256 anchoredAt
    );
    event WriterAuthorizationChanged(address indexed writer, bool authorized);

    error Unauthorized();
    error ZeroAddress();
    error ZeroValue();
    error AlreadyAnchored(bytes32 batchId);

    constructor(address initialWriter) {
        if (initialWriter == address(0)) revert ZeroAddress();
        owner = msg.sender;
        authorizedWriters[initialWriter] = true;
        emit WriterAuthorizationChanged(initialWriter, true);
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    modifier onlyWriter() {
        if (!authorizedWriters[msg.sender]) revert Unauthorized();
        _;
    }

    /// @notice Owner can authorize or revoke a narrowly scoped anchor service.
    function setWriter(address writer, bool authorized) external onlyOwner {
        if (writer == address(0)) revert ZeroAddress();
        authorizedWriters[writer] = authorized;
        emit WriterAuthorizationChanged(writer, authorized);
    }

    /// @notice Store one immutable root for an opaque batch identifier.
    function anchor(bytes32 batchId, bytes32 chainRoot) external onlyWriter {
        if (batchId == bytes32(0) || chainRoot == bytes32(0)) revert ZeroValue();
        if (anchored[batchId]) revert AlreadyAnchored(batchId);

        anchored[batchId] = true;
        roots[batchId] = chainRoot;
        emit AuditRootAnchored(batchId, chainRoot, msg.sender, block.timestamp);
    }

    /// @notice Read the anchored root. A zero value means no root is recorded.
    function getRoot(bytes32 batchId) external view returns (bytes32) {
        return roots[batchId];
    }
}
