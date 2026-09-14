// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";

/**
 * @title CertificateRegistry
 * @notice On-chain anchoring for SecureCertify credentials.
 *
 * WHAT THIS STORES, AND WHAT IT DELIBERATELY DOES NOT
 * ---------------------------------------------------
 * Stored: an opaque reference, a SHA-256 fingerprint, an issuer address, an
 * optional content identifier, a lifecycle state and a supersession link.
 *
 * NOT stored, ever: the QR token, the certificate file, the student's name,
 * their UID, or any other personal data. The reference is
 * `keccak256(qr_token)` computed off-chain - the raw token is a bearer
 * credential and possession of it authorises public verification, so putting
 * it on a public chain would hand that authority to everyone reading the
 * chain. The pre-image cannot be recovered from the reference, but a verifier
 * who already holds the token can compute the reference and look it up. That
 * asymmetry is the whole design.
 *
 * WHAT IT IS NOT
 * --------------
 * It is not the integrity check. The SHA-256 recorded here is compared against
 * a hash the backend recomputes from the actual file; this contract never sees
 * the bytes and cannot tell you whether a document matches. It answers one
 * question - "what fingerprint did a registered issuer commit to, and is that
 * commitment still current" - and nothing else.
 *
 * It is also not the authorization layer. Who may view, share or download a
 * certificate stays off-chain, because publishing those relationships would
 * defeat the access control it is meant to express.
 *
 * HISTORY
 * -------
 * Storage holds CURRENT state only. The immutable history is the event log:
 * Registered / Revoked / Superseded are never deleted, so a superseded or
 * revoked certificate's original registration - including its hash - remains
 * queryable forever even though `records[ref].status` has moved on.
 */
contract CertificateRegistry is AccessControl, Pausable {
    /// @notice May add and remove providers, revoke, supersede, pause.
    bytes32 public constant ADMIN_ROLE = keccak256("ADMIN_ROLE");

    /// @notice May register certificates and act on their own.
    bytes32 public constant PROVIDER_ROLE = keccak256("PROVIDER_ROLE");

    enum Status {
        None, // never registered - the zero value, so an unknown ref reads as None
        Active,
        Revoked,
        Superseded
    }

    struct Certificate {
        bytes32 sha256Hash;
        address issuer;
        uint64 issuedAt;
        uint64 updatedAt;
        Status status;
        bytes32 supersededBy; // set when this record was replaced
        bytes32 supersedes; // set when this record replaced another
        string cid; // optional; empty string when absent
    }

    mapping(bytes32 => Certificate) private _records;

    /// @notice Every reference ever registered, in registration order.
    bytes32[] private _references;

    event Registered(
        bytes32 indexed certRef,
        bytes32 indexed sha256Hash,
        address indexed issuer,
        string cid,
        uint64 issuedAt
    );

    event Revoked(bytes32 indexed certRef, address indexed actor, uint64 revokedAt);

    event Superseded(
        bytes32 indexed oldRef,
        bytes32 indexed newRef,
        address indexed actor,
        uint64 supersededAt
    );

    event ProviderAdded(address indexed provider, address indexed actor);
    event ProviderRemoved(address indexed provider, address indexed actor);

    error ZeroAddress();
    error ZeroReference();
    error ZeroHash();
    error AlreadyRegistered(bytes32 certRef);
    error NotRegistered(bytes32 certRef);
    error NotActive(bytes32 certRef, Status status);
    error NotAuthorizedForCertificate(bytes32 certRef, address account);
    error SameReference();

    /**
     * @param admin the initial administrator. Also receives DEFAULT_ADMIN_ROLE
     *        so it can manage the role graph itself.
     */
    constructor(address admin) {
        if (admin == address(0)) revert ZeroAddress();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(ADMIN_ROLE, admin);
        // Providers are administered by ADMIN_ROLE rather than by
        // DEFAULT_ADMIN_ROLE, so the day-to-day operator role can manage
        // issuers without also being able to rewrite the role graph.
        _setRoleAdmin(PROVIDER_ROLE, ADMIN_ROLE);
    }

    // --- provider registry --------------------------------------------------

    /// @notice Authorise an address to issue certificates.
    function addProvider(address provider) external onlyRole(ADMIN_ROLE) {
        if (provider == address(0)) revert ZeroAddress();
        _grantRole(PROVIDER_ROLE, provider);
        emit ProviderAdded(provider, msg.sender);
    }

    /**
     * @notice Withdraw an address's authority to issue.
     * @dev Certificates it already registered stay valid. Revoking them
     *      wholesale would rewrite history for a credential a student legitimately
     *      holds; if they must go, they are revoked individually and visibly.
     */
    function removeProvider(address provider) external onlyRole(ADMIN_ROLE) {
        if (provider == address(0)) revert ZeroAddress();
        _revokeRole(PROVIDER_ROLE, provider);
        emit ProviderRemoved(provider, msg.sender);
    }

    function isProvider(address account) external view returns (bool) {
        return hasRole(PROVIDER_ROLE, account);
    }

    // --- registration -------------------------------------------------------

    /**
     * @notice Anchor a certificate.
     * @param certRef keccak256(qr_token), computed off-chain.
     * @param sha256Hash the file fingerprint the backend computed from disk.
     * @param cid optional content identifier; pass "" when unused.
     *
     * @dev A reference may be registered exactly once, ever. Not "once while
     *      active" - once. A revoked or superseded reference stays permanently
     *      occupied, so neither can be quietly resurrected by re-registering it
     *      with a new hash.
     */
    function register(
        bytes32 certRef,
        bytes32 sha256Hash,
        string calldata cid
    ) external onlyRole(PROVIDER_ROLE) whenNotPaused {
        _register(certRef, sha256Hash, cid, bytes32(0));
    }

    function _register(
        bytes32 certRef,
        bytes32 sha256Hash,
        string calldata cid,
        bytes32 supersedes
    ) private {
        if (certRef == bytes32(0)) revert ZeroReference();
        if (sha256Hash == bytes32(0)) revert ZeroHash();
        // Status.None is the only state from which a reference may be claimed.
        if (_records[certRef].status != Status.None) {
            revert AlreadyRegistered(certRef);
        }

        uint64 nowTs = uint64(block.timestamp);
        _records[certRef] = Certificate({
            sha256Hash: sha256Hash,
            issuer: msg.sender,
            issuedAt: nowTs,
            updatedAt: nowTs,
            status: Status.Active,
            supersededBy: bytes32(0),
            supersedes: supersedes,
            cid: cid
        });
        _references.push(certRef);

        emit Registered(certRef, sha256Hash, msg.sender, cid, nowTs);
    }

    // --- revocation ---------------------------------------------------------

    /**
     * @notice Mark a certificate no longer current.
     * @dev The registration event, the hash and the issuer all remain
     *      queryable. Revocation is a statement about the credential's standing,
     *      not an erasure of the fact that it was issued.
     */
    function revoke(bytes32 certRef) external whenNotPaused {
        Certificate storage record = _records[certRef];
        if (record.status == Status.None) revert NotRegistered(certRef);
        if (record.status != Status.Active) revert NotActive(certRef, record.status);
        _requireIssuerOrAdmin(certRef, record.issuer);

        record.status = Status.Revoked;
        record.updatedAt = uint64(block.timestamp);

        emit Revoked(certRef, msg.sender, record.updatedAt);
    }

    // --- correction / replacement -------------------------------------------

    /**
     * @notice Replace a certificate with a corrected one.
     * @param oldRef the reference being replaced; must be currently Active.
     * @param newRef the replacement reference; must never have been used.
     * @param newHash the corrected file's fingerprint.
     * @param newCid optional content identifier for the replacement.
     *
     * @dev Both directions of the link are stored - `supersededBy` on the old
     *      record and `supersedes` on the new one - so a verifier holding either
     *      reference can walk to the other without an event scan.
     *
     *      The replacement is registered by the SAME call, which is why this
     *      cannot be expressed as revoke-then-register: doing it in two
     *      transactions leaves a window in which the old credential is dead and
     *      no replacement exists, and nothing links them.
     */
    function supersede(
        bytes32 oldRef,
        bytes32 newRef,
        bytes32 newHash,
        string calldata newCid
    ) external whenNotPaused {
        if (oldRef == newRef) revert SameReference();

        Certificate storage previous = _records[oldRef];
        if (previous.status == Status.None) revert NotRegistered(oldRef);
        if (previous.status != Status.Active) revert NotActive(oldRef, previous.status);
        _requireIssuerOrAdmin(oldRef, previous.issuer);

        // Registers the replacement first, so a bad newRef reverts the whole
        // transaction and leaves the original untouched.
        _register(newRef, newHash, newCid, oldRef);

        previous.status = Status.Superseded;
        previous.supersededBy = newRef;
        previous.updatedAt = uint64(block.timestamp);

        emit Superseded(oldRef, newRef, msg.sender, previous.updatedAt);
    }

    // --- verification (view; no gas) ----------------------------------------

    /**
     * @notice Current on-chain state for a reference.
     * @dev Deliberately readable while paused. Pausing stops writes; a verifier
     *      checking a credential during an incident still deserves an answer,
     *      and withholding one would turn an operational pause into an outage
     *      for every holder.
     *
     *      An unknown reference returns Status.None with zeroed fields rather
     *      than reverting, so a caller can distinguish "not anchored" from "call
     *      failed".
     */
    function verify(bytes32 certRef)
        external
        view
        returns (
            bytes32 sha256Hash,
            address issuer,
            Status status,
            uint64 issuedAt,
            uint64 updatedAt,
            bytes32 supersededBy,
            bytes32 supersedes,
            string memory cid
        )
    {
        Certificate storage record = _records[certRef];
        return (
            record.sha256Hash,
            record.issuer,
            record.status,
            record.issuedAt,
            record.updatedAt,
            record.supersededBy,
            record.supersedes,
            record.cid
        );
    }

    /// @notice The whole record in one struct, for callers that prefer it.
    function getCertificate(bytes32 certRef) external view returns (Certificate memory) {
        return _records[certRef];
    }

    /// @notice True only when the reference is registered and current.
    function isActive(bytes32 certRef) external view returns (bool) {
        return _records[certRef].status == Status.Active;
    }

    /**
     * @notice Does this reference commit to this fingerprint, and is it current?
     * @dev The convenience call the backend actually wants. It never re-derives
     *      a hash and never reads a file - the caller must have recomputed
     *      `candidateHash` from the bytes on disk first, exactly as the existing
     *      local ledger requires.
     */
    function matches(bytes32 certRef, bytes32 candidateHash) external view returns (bool) {
        Certificate storage record = _records[certRef];
        return
            record.status == Status.Active &&
            candidateHash != bytes32(0) &&
            record.sha256Hash == candidateHash;
    }

    /// @notice How many references have ever been registered.
    function totalCertificates() external view returns (uint256) {
        return _references.length;
    }

    /// @notice Reference at an index, in registration order.
    function referenceAt(uint256 index) external view returns (bytes32) {
        return _references[index];
    }

    // --- emergency ----------------------------------------------------------

    /// @notice Halt all state-changing operations. Views stay readable.
    function pause() external onlyRole(ADMIN_ROLE) {
        _pause();
    }

    function unpause() external onlyRole(ADMIN_ROLE) {
        _unpause();
    }

    // --- internal -----------------------------------------------------------

    /**
     * @dev Authority over a specific certificate: its own issuer, or an admin.
     *      Not "any provider" - a registered provider has no business revoking
     *      another institution's credential, and PROVIDER_ROLE alone must never
     *      be enough to touch someone else's record.
     */
    function _requireIssuerOrAdmin(bytes32 certRef, address issuer) private view {
        if (msg.sender != issuer && !hasRole(ADMIN_ROLE, msg.sender)) {
            revert NotAuthorizedForCertificate(certRef, msg.sender);
        }
    }
}
