// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "./LibMath.sol";
import "./FieldP384.sol";
import "./FieldO384.sol";

/**
 * @title Curve384
 * @notice NIST P-384 / secp384r1 elliptic curve operations and ECDSA signature verification
 * @dev Ported from estid-sig (github.com/LogvinovLeon/estid-sig)
 *      Curve equation: y² = x³ + ax + b (mod p)
 *      where a = -3 and b is defined below
 */
contract Curve384 is FieldP384, FieldO384 {

    /**
     * @dev Point structure for curve operations
     */
    struct C384Elm {
        uint256 xhi;  // High 128 bits of x coordinate
        uint256 xlo;  // Low 256 bits of x coordinate
        uint256 yhi;  // High 128 bits of y coordinate
        uint256 ylo;  // Low 256 bits of y coordinate
    }

    // Curve parameter a (actually a = -3 for NIST curves)
    uint256 constant cahi = 0xffffffffffffffffffffffffffffffff;
    uint256 constant calo = 0xfffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc;

    // Curve parameter b
    uint256 constant cbhi = 0xb3312fa7e23ee7e4988e056be3f82d19;
    uint256 constant cblo = 0x181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef;

    // Generator point G
    uint256 constant gxhi = 0xaa87ca22be8b05378eb1c71ef320ad74;
    uint256 constant gxlo = 0x6e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7;
    uint256 constant gyhi = 0x3617de4a96262c6f5d9e98bf9292dc29;
    uint256 constant gylo = 0xf8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f;

    /**
     * @notice Copy point b to point a
     * @param a Destination point
     * @param b Source point
     */
    function cset(C384Elm memory a, C384Elm memory b)
        internal pure
    {
        a.xhi = b.xhi;
        a.xlo = b.xlo;
        a.yhi = b.yhi;
        a.ylo = b.ylo;
    }

    /**
     * @notice Point addition: a = a + b
     * @dev Modifies point a in place
     * @param a First point (will be modified to contain result)
     * @param b Second point
     */
    function cadd(C384Elm memory a, C384Elm memory b)
        internal view
    {
        uint256 lhi;
        uint256 llo;
        uint256 thi;
        uint256 tlo;

        // Calculate slope l = (ay - by) / (ax - bx)
        (lhi, llo) = fsub(a.yhi, a.ylo, b.yhi, b.ylo);
        (thi, tlo) = fsub(a.xhi, a.xlo, b.xhi, b.xlo);
        (thi, tlo) = finv(thi, tlo);
        (lhi, llo) = fmul(lhi, llo, thi, tlo);

        // Calculate new x = l² - ax - bx
        (thi, tlo) = fsqr(lhi, llo);
        (thi, tlo) = fsub(thi, tlo, a.xhi, a.xlo);
        (thi, tlo) = fsub(thi, tlo, b.xhi, b.xlo);
        a.xhi = thi;
        a.xlo = tlo;

        // Calculate new y = l * (bx - x) - by
        (thi, tlo) = fsub(b.xhi, b.xlo, a.xhi, a.xlo);
        (thi, tlo) = fmul(thi, tlo, lhi, llo);
        (thi, tlo) = fsub(thi, tlo, b.yhi, b.ylo);
        a.yhi = thi;
        a.ylo = tlo;
    }

    /**
     * @notice Point doubling: a = 2 * a
     * @dev Modifies point a in place
     * @param a Point to double
     */
    function cdbl(C384Elm memory a)
        internal view
    {
        uint256 lhi;
        uint256 llo;
        uint256 thi;
        uint256 tlo;
        uint256 xhi;
        uint256 xlo;

        // Calculate slope l = (3 * ax² + ca) / (2 * ay)
        (lhi, llo) = fmul(0, 3, a.xhi, a.xlo);
        (lhi, llo) = fmul(lhi, llo, a.xhi, a.xlo);
        (lhi, llo) = fadd(lhi, llo, cahi, calo);

        (thi, tlo) = fadd(a.yhi, a.ylo, a.yhi, a.ylo);
        (thi, tlo) = finv(thi, tlo);
        (lhi, llo) = fmul(lhi, llo, thi, tlo);

        // Calculate new x = l² - 2 * ax
        (thi, tlo) = fsqr(lhi, llo);
        (thi, tlo) = fsub(thi, tlo, a.xhi, a.xlo);
        (thi, tlo) = fsub(thi, tlo, a.xhi, a.xlo);
        xhi = thi;
        xlo = tlo;

        // Calculate new y = l * (ax - x) - ay
        (thi, tlo) = fsub(a.xhi, a.xlo, xhi, xlo);
        (thi, tlo) = fmul(thi, tlo, lhi, llo);
        (thi, tlo) = fsub(thi, tlo, a.yhi, a.ylo);
        a.xhi = xhi;
        a.xlo = xlo;
        a.yhi = thi;
        a.ylo = tlo;
    }

    /**
     * @notice Scalar multiplication: a = a * r
     * @dev Uses double-and-add algorithm
     * @param a Point to multiply
     * @param rhi High 128 bits of scalar
     * @param rlo Low 256 bits of scalar
     */
    function cmul(C384Elm memory a, uint256 rhi, uint256 rlo)
        internal view
    {
        bool running = false;
        C384Elm memory r;

        while(rhi != 0 || rlo != 0) {
            if (rlo & 1 == 1) {
                if (running) {
                    cadd(r, a);
                } else {
                    cset(r, a);
                    running = true;
                }
            }

            // Double a
            cdbl(a);

            // Shift r right by 1
            assembly {
                rlo := div(rlo, 2)
                rlo := or(rlo, mul(rhi, 0x8000000000000000000000000000000000000000000000000000000000000000))
                rhi := div(rhi, 2)
            }
        }

        cset(a, r);
    }

    /**
     * @notice Verify ECDSA signature (basic version without precomputation)
     * @param pub Public key point
     * @param m Message hash (256 bits, will be treated as 384-bit)
     * @param rhi High 128 bits of signature r
     * @param rlo Low 256 bits of signature r
     * @param shi High 128 bits of signature s
     * @param slo Low 256 bits of signature s
     * @return True if signature is valid
     */
    function verify(
        C384Elm memory pub,
        uint256 m,
        uint256 rhi, uint256 rlo,
        uint256 shi, uint256 slo)
        internal view
        returns (bool)
    {
        uint256 uhi;
        uint256 ulo;
        uint256 vhi;
        uint256 vlo;

        // Create generator point
        C384Elm memory g = C384Elm({
            xhi: gxhi,
            xlo: gxlo,
            yhi: gyhi,
            ylo: gylo
        });

        // Calculate s^-1
        (shi, slo) = oinv(shi, slo);

        // Calculate u = m * s^-1 mod n
        (uhi, ulo) = omul(0, m, shi, slo);

        // Calculate v = r * s^-1 mod n
        (vhi, vlo) = omul(rhi, rlo, shi, slo);

        // Calculate point = u*G + v*Q
        cmul(g, uhi, ulo);
        cmul(pub, vhi, vlo);
        cadd(g, pub);

        // Verify that point.x == r
        return g.xhi == rhi && g.xlo == rlo;
    }

    // Precomputation tables for optimized verification
    C384Elm[384] generatorTable;
    C384Elm[384] pubkeyTable;

    /**
     * @notice Precompute generator point multiples for faster verification
     * @dev Call once to populate generatorTable with powers of 2 of G
     */
    function precomputeGen()
        public
    {
        C384Elm memory g = C384Elm({
            xhi: gxhi,
            xlo: gxlo,
            yhi: gyhi,
            ylo: gylo
        });
        for(uint256 i = 0; i < 383; i++) {
            generatorTable[i] = g;
            cdbl(g);
        }
        generatorTable[383] = g;
    }

    /**
     * @notice Precompute public key multiples for faster verification
     * @dev Call once per public key to populate pubkeyTable
     * @param xhi High 128 bits of public key x coordinate
     * @param xlo Low 256 bits of public key x coordinate
     * @param yhi High 128 bits of public key y coordinate
     * @param ylo Low 256 bits of public key y coordinate
     */
    function precomputePub(
        uint256 xhi, uint256 xlo,
        uint256 yhi, uint256 ylo)
        public
    {
        C384Elm memory p = C384Elm({
            xhi: xhi,
            xlo: xlo,
            yhi: yhi,
            ylo: ylo
        });
        for(uint256 i = 0; i < 383; i++) {
            pubkeyTable[i] = p;
            cdbl(p);
        }
        pubkeyTable[383] = p;
    }

    /**
     * @notice Scalar multiplication using precomputed generator table
     * @param r Result point
     * @param rhi High 128 bits of scalar
     * @param rlo Low 256 bits of scalar
     */
    function cmulgen(C384Elm memory r, uint256 rhi, uint256 rlo)
        internal view
    {
        bool running = false;
        uint256 i = 0;
        while(rhi != 0 || rlo != 0) {
            if (rlo & 1 == 1) {
                if (running) {
                    cadd(r, generatorTable[i]);
                } else {
                    cset(r, generatorTable[i]);
                    running = true;
                }
            }
            i++;

            // Shift right by 1
            assembly {
                rlo := div(rlo, 2)
                rlo := or(rlo, mul(rhi, 0x8000000000000000000000000000000000000000000000000000000000000000))
                rhi := div(rhi, 2)
            }
        }
    }

    /**
     * @notice Scalar multiplication using precomputed public key table
     * @param r Result point
     * @param rhi High 128 bits of scalar
     * @param rlo Low 256 bits of scalar
     */
    function cmulpub(C384Elm memory r, uint256 rhi, uint256 rlo)
        internal view
    {
        bool running = false;
        uint256 i = 0;
        while(rhi != 0 || rlo != 0) {
            if (rlo & 1 == 1) {
                if (running) {
                    cadd(r, pubkeyTable[i]);
                } else {
                    cset(r, pubkeyTable[i]);
                    running = true;
                }
            }
            i++;

            // Shift right by 1
            assembly {
                rlo := div(rlo, 2)
                rlo := or(rlo, mul(rhi, 0x8000000000000000000000000000000000000000000000000000000000000000))
                rhi := div(rhi, 2)
            }
        }
    }

    /**
     * @notice Verify ECDSA signature (optimized with precomputed tables)
     * @dev Requires precomputeGen() and precomputePub() to be called first
     * @param m Message hash (256 bits)
     * @param rhi High 128 bits of signature r
     * @param rlo Low 256 bits of signature r
     * @param shi High 128 bits of signature s
     * @param slo Low 256 bits of signature s
     * @return True if signature is valid
     */
    function verify_fast(
        uint256 m,
        uint256 rhi, uint256 rlo,
        uint256 shi, uint256 slo)
        internal view
        returns (bool)
    {
        uint256 uhi;
        uint256 ulo;
        uint256 vhi;
        uint256 vlo;

        // Calculate s^-1
        (shi, slo) = oinv(shi, slo);

        // Calculate u = m * s^-1 mod n
        (uhi, ulo) = omul(0, m, shi, slo);

        // Calculate v = r * s^-1 mod n
        (vhi, vlo) = omul(rhi, rlo, shi, slo);

        // Use precomputed tables for scalar multiplication
        C384Elm memory gen;
        C384Elm memory pub;
        cmulgen(gen, uhi, ulo);
        cmulpub(pub, vhi, vlo);
        cadd(gen, pub);

        // Verify that result.x == r
        return gen.xhi == rhi && gen.xlo == rlo;
    }
}
