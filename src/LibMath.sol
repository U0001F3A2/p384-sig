// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/**
 * @title LibMath
 * @notice Library for big integer arithmetic operations up to 768 bits
 * @dev Ported from estid-sig (github.com/LogvinovLeon/estid-sig)
 */
library LibMath {

    /**
     * @notice Multiply two 256-bit numbers and return 512-bit result
     * @param a First operand
     * @param b Second operand
     * @return hi High 256 bits of result
     * @return lo Low 256 bits of result
     */
    function mul512(uint256 a, uint256 b)
        internal pure
        returns (uint256 hi, uint256 lo)
    {
        assembly {
            let mm := mulmod(a, b, not(0))
            lo := mul(a, b)
            hi := sub(sub(mm, lo), lt(mm, lo))
        }
    }

    /**
     * @notice Square a 384-bit number
     * @param ahi High 128 bits of input
     * @param alo Low 256 bits of input
     * @return r3 Highest 64 bits of result (unused)
     * @return r2 Next 256 bits
     * @return r1 Next 256 bits
     * @return r0 Lowest 256 bits
     */
    function sqr384(
        uint256 ahi, uint256 alo)
        internal view
        returns (uint256 r3, uint256 r2, uint256 r1, uint256 r0)
    {
        assembly {
            let o := mload(0x40)
            mstore(add(o, 0x000), 0x40) // Length of base
            mstore(add(o, 0x020), 0x40) // Length of exponent
            mstore(add(o, 0x040), 0x60) // Length of modulus
            mstore(add(o, 0x060), ahi) // Base
            mstore(add(o, 0x080), alo)
            mstore(add(o, 0x0A0), 0) // Exponent
            mstore(add(o, 0x0C0), 2)
            mstore(add(o, 0x0E0), 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff) // Modulus
            mstore(add(o, 0x100), 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)
            mstore(add(o, 0x120), 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff)

            let result := staticcall(gas(), 0x5, o, 0x140, o, 0x60)

            r2 := mload(add(o, 0x000))
            r1 := mload(add(o, 0x020))
            r0 := mload(add(o, 0x040))
        }
    }

    /**
     * @notice Reduce 768-bit number modulo 384-bit modulus
     * @param a2 Highest 256 bits
     * @param a1 Middle 256 bits
     * @param a0 Lowest 256 bits
     * @param mhi High 128 bits of modulus
     * @param mlo Low 256 bits of modulus
     * @return hi High 128 bits of result
     * @return lo Low 256 bits of result
     */
    function mod768x384(
        uint256 a2, uint256 a1, uint256 a0,
        uint256 mhi, uint256 mlo)
        internal view
        returns (uint256 hi, uint256 lo)
    {
        assembly {
            let o := mload(0x40)
            mstore(add(o, 0x000), 0x60) // Length of base
            mstore(add(o, 0x020), 0x01) // Length of exponent
            mstore(add(o, 0x040), 0x30) // Length of modulus
            mstore(add(o, 0x060), a2) // Base
            mstore(add(o, 0x080), a1)
            mstore(add(o, 0x0A0), a0)
            mstore8(add(o, 0x0C0), 1) // Exponent
            mstore(add(o, 0x0C1), mul(mhi, 0x100000000000000000000000000000000)) // Modulus
            mstore(add(o, 0x0D1), mlo)

            let result := staticcall(gas(), 0x5, o, 0xF1, o, 0x30)

            hi := mload(sub(o, 0x010))
            hi := and(hi, 0xffffffffffffffffffffffffffffffff)
            lo := mload(add(o, 0x010))
        }
    }

    /**
     * @notice Square a 384-bit number modulo a 384-bit modulus
     * @param bhi High 128 bits of base
     * @param blo Low 256 bits of base
     * @param mhi High 128 bits of modulus
     * @param mlo Low 256 bits of modulus
     * @return hi High 128 bits of result
     * @return lo Low 256 bits of result
     */
    function sqrmod384(
        uint256 bhi, uint256 blo,
        uint256 mhi, uint256 mlo
    )
        internal view
        returns (uint256 hi, uint256 lo)
    {
        assembly {
            let o := mload(0x40)
            mstore(add(o, 0x000), 0x30) // Length of base
            mstore(add(o, 0x020), 0x01) // Length of exponent
            mstore(add(o, 0x040), 0x30) // Length of modulus
            mstore(add(o, 0x060), mul(bhi, 0x100000000000000000000000000000000)) // Base
            mstore(add(o, 0x070), blo)
            mstore8(add(o, 0x090), 2)
            mstore(add(o, 0x091), mul(mhi, 0x100000000000000000000000000000000)) // Modulus
            mstore(add(o, 0x0A1), mlo)

            let result := staticcall(gas(), 0x5, o, 0x0C1, o, 0x30)

            hi := mload(sub(o, 0x010))
            hi := and(hi, 0xffffffffffffffffffffffffffffffff)
            lo := mload(add(o, 0x010))
        }
    }

    /**
     * @notice Modular exponentiation for 384-bit numbers
     * @dev Uses EIP-198 BigModExp precompile
     * @param bhi High 128 bits of base
     * @param blo Low 256 bits of base
     * @param ehi High 128 bits of exponent
     * @param elo Low 256 bits of exponent
     * @param mhi High 128 bits of modulus
     * @param mlo Low 256 bits of modulus
     * @return hi High 128 bits of result
     * @return lo Low 256 bits of result
     */
    function powmod384(
        uint256 bhi, uint256 blo,
        uint256 ehi, uint256 elo,
        uint256 mhi, uint256 mlo
    )
        internal view
        returns (uint256 hi, uint256 lo)
    {
        assembly {
            let o := mload(0x40)
            mstore(add(o, 0x000), 0x30) // Length of base
            mstore(add(o, 0x020), 0x30) // Length of exponent
            mstore(add(o, 0x040), 0x30) // Length of modulus
            mstore(add(o, 0x060), mul(bhi, 0x100000000000000000000000000000000)) // Base
            mstore(add(o, 0x070), blo)
            mstore(add(o, 0x090), mul(ehi, 0x100000000000000000000000000000000)) // Exponent
            mstore(add(o, 0x0A0), elo)
            mstore(add(o, 0x0C0), mul(mhi, 0x100000000000000000000000000000000)) // Modulus
            mstore(add(o, 0x0D0), mlo)

            let result := staticcall(gas(), 0x5, o, 0x0F0, o, 0x30)

            hi := mload(sub(o, 0x010))
            hi := and(hi, 0xffffffffffffffffffffffffffffffff)
            lo := mload(add(o, 0x010))
        }
    }
}
