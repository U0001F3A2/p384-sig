// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "./LibMath.sol";

/**
 * @title FieldO384
 * @notice Field arithmetic modulo the NIST P-384 / secp384r1 generator order
 * @dev Ported from estid-sig (github.com/LogvinovLeon/estid-sig)
 *      Generator order n for P-384 curve
 */
contract FieldO384 {

    // Generator order prime number n
    uint256 constant ohi = 0xffffffffffffffffffffffffffffffff;
    uint256 constant olo = 0xffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973;

    // Carmichael number of n (used for modular inverse)
    uint256 constant ochi = 0xffffffffffffffffffffffffffffffff;
    uint256 constant oclo = 0xffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52971;

    /**
     * @notice Add two elements in the order field: (a + b) mod n
     * @param ahi High 128 bits of a
     * @param alo Low 256 bits of a
     * @param bhi High 128 bits of b
     * @param blo Low 256 bits of b
     * @return hi High 128 bits of result
     * @return lo Low 256 bits of result
     */
    function oadd(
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

        // Reduce mod n if necessary
        if (hi > ohi || (hi == ohi && lo >= olo)) {
            // Subtract order
            assembly {
                hi := sub(hi, gt(0xffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973, lo))
                hi := sub(hi, 0xffffffffffffffffffffffffffffffff)
                lo := sub(lo, 0xffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973)
            }
        }
    }

    /**
     * @notice Subtract two elements in the order field: (a - b) mod n
     * @param ahi High 128 bits of a
     * @param alo Low 256 bits of a
     * @param bhi High 128 bits of b
     * @param blo Low 256 bits of b
     * @return hi High 128 bits of result
     * @return lo Low 256 bits of result
     */
    function osub(
        uint256 ahi, uint256 alo,
        uint256 bhi, uint256 blo)
        public pure
        returns (uint256 hi, uint256 lo)
    {
        assembly {
            hi := sub(ahi, bhi)
            lo := sub(alo, blo)
            hi := sub(hi, gt(blo, ahi))
        }

        // Reduce mod n if result is negative
        if (hi > 2**255) {
            // Add order
            assembly {
                hi := add(hi, 0xffffffffffffffffffffffffffffffff)
                lo := add(lo, 0xffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973)
                hi := add(hi, lt(0xffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973, lo))
            }
        }
    }

    /**
     * @notice Square an element in the order field: a^2 mod n
     * @param ahi High 128 bits of a
     * @param alo Low 256 bits of a
     * @return hi High 128 bits of result
     * @return lo Low 256 bits of result
     */
    function osqr(
        uint256 ahi, uint256 alo)
        public view
        returns (uint256 hi, uint256 lo)
    {
        (hi, lo) = LibMath.sqrmod384(ahi, alo, ohi, olo);
    }

    /**
     * @notice Multiply two elements in the order field: (a * b) mod n
     * @param ahi High 128 bits of a
     * @param alo Low 256 bits of a
     * @param bhi High 128 bits of b
     * @param blo Low 256 bits of b
     * @return hi High 128 bits of result
     * @return lo Low 256 bits of result
     */
    function omul(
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

        // Reduce modulo n
        (hi, lo) = LibMath.mod768x384(r2, r1, r0, ohi, olo);
    }

    /**
     * @notice Invert an element in the order field: a^-1 mod n
     * @dev Uses Fermat's little theorem: a^-1 = a^(n-2) mod n
     * @param ahi High 128 bits of a
     * @param alo Low 256 bits of a
     * @return hi High 128 bits of result
     * @return lo Low 256 bits of result
     */
    function oinv(
        uint256 ahi, uint256 alo)
        public view
        returns (uint256 hi, uint256 lo)
    {
        // Use EIP-198 BigModExp precompile
        // Compute a^(n-2) mod n using Fermat-Euler-Carmichael theorem
        (hi, lo) = LibMath.powmod384(
            ahi, alo,   // Base
            ochi, oclo, // Exponent (n-2)
            ohi, olo    // Modulus (n)
        );
    }
}
