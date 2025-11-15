// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "./Curve384.sol";

/**
 * @title P384Verifier
 * @notice Simple contract for verifying P-384 ECDSA signatures
 * @dev Provides both basic and optimized verification methods
 */
contract P384Verifier is Curve384 {

    /**
     * @notice Verify a P-384 ECDSA signature (basic version)
     * @param messageHash Hash of the message that was signed
     * @param publicKeyXHi High 128 bits of public key X coordinate
     * @param publicKeyXLo Low 256 bits of public key X coordinate
     * @param publicKeyYHi High 128 bits of public key Y coordinate
     * @param publicKeyYLo Low 256 bits of public key Y coordinate
     * @param rHi High 128 bits of signature r component
     * @param rLo Low 256 bits of signature r component
     * @param sHi High 128 bits of signature s component
     * @param sLo Low 256 bits of signature s component
     * @return bool True if signature is valid, false otherwise
     */
    function verifySignature(
        bytes32 messageHash,
        uint256 publicKeyXHi,
        uint256 publicKeyXLo,
        uint256 publicKeyYHi,
        uint256 publicKeyYLo,
        uint256 rHi,
        uint256 rLo,
        uint256 sHi,
        uint256 sLo
    ) public view returns (bool) {
        // Create public key point
        C384Elm memory pub = C384Elm({
            xhi: publicKeyXHi,
            xlo: publicKeyXLo,
            yhi: publicKeyYHi,
            ylo: publicKeyYLo
        });

        // Verify signature
        return verify(pub, uint256(messageHash), rHi, rLo, sHi, sLo);
    }

    /**
     * @notice Verify a P-384 ECDSA signature (optimized with precomputed tables)
     * @dev Requires precomputeGen() and precomputePub() to be called first
     *      This version is much faster but requires setup
     * @param messageHash Hash of the message that was signed
     * @param rHi High 128 bits of signature r component
     * @param rLo Low 256 bits of signature r component
     * @param sHi High 128 bits of signature s component
     * @param sLo Low 256 bits of signature s component
     * @return bool True if signature is valid, false otherwise
     */
    function verifySignatureFast(
        bytes32 messageHash,
        uint256 rHi,
        uint256 rLo,
        uint256 sHi,
        uint256 sLo
    ) public view returns (bool) {
        return verify_fast(uint256(messageHash), rHi, rLo, sHi, sLo);
    }

    /**
     * @notice Setup precomputed tables for the generator point
     * @dev This is a one-time operation that makes verification faster
     *      WARNING: This costs significant gas (~millions) but only needs to be called once
     */
    function setupGeneratorTable() public {
        precomputeGen();
    }

    /**
     * @notice Setup precomputed tables for a specific public key
     * @dev This should be called once per public key to enable fast verification
     *      WARNING: This costs significant gas but only needs to be called once per key
     * @param publicKeyXHi High 128 bits of public key X coordinate
     * @param publicKeyXLo Low 256 bits of public key X coordinate
     * @param publicKeyYHi High 128 bits of public key Y coordinate
     * @param publicKeyYLo Low 256 bits of public key Y coordinate
     */
    function setupPublicKeyTable(
        uint256 publicKeyXHi,
        uint256 publicKeyXLo,
        uint256 publicKeyYHi,
        uint256 publicKeyYLo
    ) public {
        precomputePub(publicKeyXHi, publicKeyXLo, publicKeyYHi, publicKeyYLo);
    }
}
