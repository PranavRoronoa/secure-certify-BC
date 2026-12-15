// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";

/**
 * @title DocumentAttestationRegistry
 * @notice Write-once record of a post-quantum signed document.
 *
 * Stored per document: an opaque reference, the SHA-256 of the file, the
 * SHA-256 of the ML-DSA signature and the SHA-256 of the issuer's ML-DSA
 * public key. No file, no name, no identifier of any person.
 *
 * The ML-DSA signature is verified off-chain (the EVM has no ML-DSA
 * precompile). Recording the two digests here means that a signature or a
 * public key swapped in the application database no longer matches what was
 * committed at registration time.
 *
 * Note on quantum resistance: the chain's own transaction signatures are
 * ECDSA. The quantum-resistant authenticity guarantee comes from the ML-DSA
 * signature; the chain contributes an append-only, independently readable
 * history.
 *
 * Revocation and supersession are deliberately not modelled here:
 * CertificateRegistry and the application database own lifecycle.
 */
contract DocumentAttestationRegistry is AccessControl {
    bytes32 public constant REGISTRAR_ROLE = keccak256("REGISTRAR_ROLE");

    struct Attestation {
        bytes32 documentHash;
        bytes32 signatureDigest;
        bytes32 keyFingerprint;
        address registrar;
        uint64 registeredAt;
        uint64 blockNumber;
    }

    mapping(bytes32 => Attestation) private _records;
    uint256 private _count;

    event DocumentAttested(
        bytes32 indexed documentRef,
        bytes32 indexed documentHash,
        bytes32 signatureDigest,
        bytes32 keyFingerprint,
        address indexed registrar,
        uint64 registeredAt
    );

    error ZeroValue();
    error AlreadyAttested(bytes32 documentRef);

    constructor(address admin) {
        if (admin == address(0)) revert ZeroValue();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
    }

    /// @notice Record a document. A reference can be used exactly once, ever.
    function attest(
        bytes32 documentRef,
        bytes32 documentHash,
        bytes32 signatureDigest,
        bytes32 keyFingerprint
    ) external onlyRole(REGISTRAR_ROLE) {
        if (
            documentRef == bytes32(0) ||
            documentHash == bytes32(0) ||
            signatureDigest == bytes32(0) ||
            keyFingerprint == bytes32(0)
        ) revert ZeroValue();
        if (_records[documentRef].registeredAt != 0) revert AlreadyAttested(documentRef);

        uint64 nowTs = uint64(block.timestamp);
        _records[documentRef] = Attestation({
            documentHash: documentHash,
            signatureDigest: signatureDigest,
            keyFingerprint: keyFingerprint,
            registrar: msg.sender,
            registeredAt: nowTs,
            blockNumber: uint64(block.number)
        });
        _count += 1;

        emit DocumentAttested(documentRef, documentHash, signatureDigest, keyFingerprint, msg.sender, nowTs);
    }

    /// @notice An unknown reference returns zeroed fields (registeredAt == 0).
    function getAttestation(bytes32 documentRef) external view returns (Attestation memory) {
        return _records[documentRef];
    }

    function totalAttestations() external view returns (uint256) {
        return _count;
    }
}
