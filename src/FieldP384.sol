// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "./LibMath.sol";

/**
 * @title FieldP384
 * @notice Field arithmetic modulo the NIST P-384 / secp384r1 prime
 * @dev Ported from estid-sig (github.com/LogvinovLeon/estid-sig)
 *      P-384 prime: 2^384 - 2^128 - 2^96 + 2^32 - 1
 */
contract FieldP384 {

    // Field order prime number p
    uint256 constant phi = 0xffffffffffffffffffffffffffffffff;
    uint256 constant plo = 0xfffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff;

    // Carmichael number of p (used for modular inverse via Fermat's little theorem)
    uint256 constant chi = 0xffffffffffffffffffffffffffffffff;
    uint256 constant clo = 0xfffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffd;

    /**
     * @notice Add two field elements: (a + b) mod p
     * @param ahi High 128 bits of a
     * @param alo Low 256 bits of a
     * @param bhi High 128 bits of b
     * @param blo Low 256 bits of b
     * @return hi High 128 bits of result
     * @return lo Low 256 bits of result
     */
    function fadd(
        uint256 ahi, uint256 alo,
        uint256 bhi, uint256 blo)
        public pure
        returns (uint256 hi, uint256 lo)
    {
        assembly {
            hi := add(ahi, bhi)
            lo := add(alo, blo)
            hi := add(hi, lt(lo, alo))
        }

        // Reduce mod prime if necessary
        if (hi > phi || (hi == phi && lo >= plo)) {
            // Subtract prime
            assembly {
                hi := sub(hi, gt(0xfffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff, lo))
                hi := sub(hi, 0xffffffffffffffffffffffffffffffff)
                lo := sub(lo, 0xfffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff)
            }
        }
    }

    /**
     * @notice Subtract two field elements: (a - b) mod p
     * @param ahi High 128 bits of a
     * @param alo Low 256 bits of a
     * @param bhi High 128 bits of b
     * @param blo Low 256 bits of b
     * @return hi High 128 bits of result
     * @return lo Low 256 bits of result
     */
    function fsub(
        uint256 ahi, uint256 alo,
        uint256 bhi, uint256 blo)
        public pure
        returns (uint256 hi, uint256 lo)
    {
        assembly {
            hi := sub(ahi, bhi)
            lo := sub(alo, blo)
            hi := sub(hi, gt(lo, alo))
        }

        // Reduce mod prime if result is negative
        if (hi > 2**255) {
            // Add prime
            assembly {
                hi := add(hi, 0xffffffffffffffffffffffffffffffff)
                lo := add(lo, 0xfffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff)
                hi := add(hi, lt(lo, 0xfffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff))
            }
        }
    }

    /**
     * @notice Square a field element: a^2 mod p
     * @param ahi High 128 bits of a
     * @param alo Low 256 bits of a
     * @return hi High 128 bits of result
     * @return lo Low 256 bits of result
     */
    function fsqr(
        uint256 ahi, uint256 alo)
        public view
        returns (uint256 hi, uint256 lo)
    {
        (hi, lo) = LibMath.sqrmod384(ahi, alo, phi, plo);
    }

    /**
     * @notice Multiply two field elements: (a * b) mod p
     * @param ahi High 128 bits of a
     * @param alo Low 256 bits of a
     * @param bhi High 128 bits of b
     * @param blo Low 256 bits of b
     * @return hi High 128 bits of result
     * @return lo Low 256 bits of result
     */
    function fmul(
        uint256 ahi, uint256 alo,
        uint256 bhi, uint256 blo)
        public view
        returns (uint256 hi, uint256 lo)
    {
        uint256 r0;
        uint256 r1;
        uint256 r2;

        // Multiply low parts
        (r1, r0) = LibMath.mul512(alo, blo);
        r2 = ahi * bhi;

        // Cross products
        uint256 t0;
        uint256 t1;
        uint256 t2;
        (t2, t1) = LibMath.mul512(alo, bhi);
        assembly {
            r1 := add(r1, t1)
            r2 := add(r2, t2)
            r2 := add(r2, lt(r1, t1))
        }

        (t2, t1) = LibMath.mul512(ahi, blo);
        assembly {
            r1 := add(r1, t1)
            r2 := add(r2, t2)
            r2 := add(r2, lt(r1, t1))
        }

        // Reduce modulo p
        (hi, lo) = LibMath.mod768x384(r2, r1, r0, phi, plo);
    }

    /**
     * @notice Invert a field element: a^-1 mod p
     * @dev Uses Fermat's little theorem: a^-1 = a^(p-2) mod p
     * @param ahi High 128 bits of a
     * @param alo Low 256 bits of a
     * @return hi High 128 bits of result
     * @return lo Low 256 bits of result
     */
    function finv(
        uint256 ahi, uint256 alo)
        public view
        returns (uint256 hi, uint256 lo)
    {
        // Use EIP-198 BigModExp precompile
        // Compute a^(p-2) mod p using Fermat-Euler-Carmichael theorem
        (hi, lo) = LibMath.powmod384(
            ahi, alo,  // Base
            chi, clo,  // Exponent (p-2)
            phi, plo   // Modulus (p)
        );
    }
}
