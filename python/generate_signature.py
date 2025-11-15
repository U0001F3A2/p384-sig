#!/usr/bin/env python3
"""
P-384 ECDSA Signature Generation for Ethereum Testing

This script generates P-384 ECDSA signatures that can be verified
on-chain using the Solidity verification contract.
"""

from ecdsa import SigningKey, NIST384p
from ecdsa.util import sigencode_string, sigdecode_string
from hashlib import sha256, sha384
import sys


class P384Signer:
    """Generate and manage P-384 ECDSA signatures"""

    def __init__(self, private_key_bytes=None):
        """
        Initialize with optional private key, or generate new one

        Args:
            private_key_bytes: Optional 48-byte private key
        """
        if private_key_bytes:
            self.private_key = SigningKey.from_string(
                private_key_bytes,
                curve=NIST384p
            )
        else:
            self.private_key = SigningKey.generate(curve=NIST384p)

        self.public_key = self.private_key.verifying_key

    def sign_message(self, message):
        """
        Sign a message with P-384 ECDSA

        Args:
            message: Bytes to sign

        Returns:
            dict: Contains signature components and public key
        """
        # Hash message with SHA-256 (32 bytes = 256 bits)
        # We use SHA-256 instead of SHA-384 to match Ethereum's keccak256 output size
        message_hash = sha256(message).digest()

        # Sign the hash
        signature = self.private_key.sign_digest(
            message_hash,
            sigencode=sigencode_string
        )

        # Extract r and s (each 48 bytes for P-384)
        r_bytes = signature[:48]
        s_bytes = signature[48:96]

        # Convert to integers
        r = int.from_bytes(r_bytes, byteorder='big')
        s = int.from_bytes(s_bytes, byteorder='big')

        # Get public key coordinates
        public_key_point = self.public_key.pubkey.point
        px = public_key_point.x()
        py = public_key_point.y()

        # Split 384-bit values into hi (128 bits) and lo (256 bits) for Solidity
        def split_384(value):
            """Split 384-bit value into hi (128 bits) and lo (256 bits)"""
            lo = value & ((1 << 256) - 1)
            hi = value >> 256
            return hi, lo

        r_hi, r_lo = split_384(r)
        s_hi, s_lo = split_384(s)
        px_hi, px_lo = split_384(px)
        py_hi, py_lo = split_384(py)

        return {
            'message': '0x' + message.hex(),
            'message_hash': '0x' + message_hash.hex(),
            'r_hi': hex(r_hi),
            'r_lo': hex(r_lo),
            's_hi': hex(s_hi),
            's_lo': hex(s_lo),
            'public_key_x_hi': hex(px_hi),
            'public_key_x_lo': hex(px_lo),
            'public_key_y_hi': hex(py_hi),
            'public_key_y_lo': hex(py_lo),
        }

    def export_keys(self):
        """Export keys in various formats"""
        private_key_bytes = self.private_key.to_string()
        public_key_point = self.public_key.pubkey.point

        def split_384(value):
            """Split 384-bit value into hi (128 bits) and lo (256 bits)"""
            lo = value & ((1 << 256) - 1)
            hi = value >> 256
            return hi, lo

        px_hi, px_lo = split_384(public_key_point.x())
        py_hi, py_lo = split_384(public_key_point.y())

        return {
            'private_key': '0x' + private_key_bytes.hex(),
            'public_key_x_hi': hex(px_hi),
            'public_key_x_lo': hex(px_lo),
            'public_key_y_hi': hex(py_hi),
            'public_key_y_lo': hex(py_lo),
        }


def print_signature_data(sig_data):
    """Pretty print signature data for easy use in Solidity tests"""
    print("\n" + "="*80)
    print("P-384 ECDSA Signature Data")
    print("="*80)
    print(f"\nMessage Hash:  {sig_data['message_hash']}")
    print(f"\nSignature r (hi): {sig_data['r_hi']}")
    print(f"Signature r (lo): {sig_data['r_lo']}")
    print(f"\nSignature s (hi): {sig_data['s_hi']}")
    print(f"Signature s (lo): {sig_data['s_lo']}")
    print(f"\nPublic Key X (hi): {sig_data['public_key_x_hi']}")
    print(f"Public Key X (lo): {sig_data['public_key_x_lo']}")
    print(f"\nPublic Key Y (hi): {sig_data['public_key_y_hi']}")
    print(f"Public Key Y (lo): {sig_data['public_key_y_lo']}")
    print("="*80)

    # Print Solidity-ready format
    print("\nSolidity Test Format:")
    print("-"*80)
    print(f"bytes32 messageHash = {sig_data['message_hash']};")
    print(f"uint256 rHi = {sig_data['r_hi']};")
    print(f"uint256 rLo = {sig_data['r_lo']};")
    print(f"uint256 sHi = {sig_data['s_hi']};")
    print(f"uint256 sLo = {sig_data['s_lo']};")
    print(f"uint256 pubKeyXHi = {sig_data['public_key_x_hi']};")
    print(f"uint256 pubKeyXLo = {sig_data['public_key_x_lo']};")
    print(f"uint256 pubKeyYHi = {sig_data['public_key_y_hi']};")
    print(f"uint256 pubKeyYLo = {sig_data['public_key_y_lo']};")
    print("="*80 + "\n")


def main():
    """Example usage of the P384Signer"""
    print("\n🔐 P-384 ECDSA Signature Generator\n")

    # Generate new signer
    signer = P384Signer()

    # Export and display keys
    keys = signer.export_keys()
    print("Generated new P-384 key pair:")
    print(f"Private Key: {keys['private_key']}")
    print(f"Public Key X (hi): {keys['public_key_x_hi']}")
    print(f"Public Key X (lo): {keys['public_key_x_lo']}")
    print(f"Public Key Y (hi): {keys['public_key_y_hi']}")
    print(f"Public Key Y (lo): {keys['public_key_y_lo']}")

    # Sign a test message
    message = b"Hello, Ethereum with P-384!"
    print(f"\n📝 Signing message: {message.decode()}")

    sig_data = signer.sign_message(message)
    print_signature_data(sig_data)

    # Generate another signature for testing
    message2 = b"Test message for gas benchmarking"
    print(f"📝 Signing second message: {message2.decode()}")
    sig_data2 = signer.sign_message(message2)
    print_signature_data(sig_data2)


if __name__ == "__main__":
    main()
