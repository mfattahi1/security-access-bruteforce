#!/usr/bin/env python3
"""
Certificate utility functions for handling X.509 certificates.
"""

import base64


def cert_to_der_hex(cert_path: str) -> bytes:
    """
    Load and convert a certificate file to DER format.
    
    Supports both PEM and DER formats:
    - PEM: Base64-encoded with BEGIN/END markers
    - DER: Raw binary format
    
    Args:
        cert_path: Path to certificate file
    
    Returns:
        Certificate data as bytes (DER format)
    
    Raises:
        FileNotFoundError: If certificate file doesn't exist
        ValueError: If certificate format is invalid
    """
    with open(cert_path, "rb") as f:
        data = f.read().strip()

    # PEM format detection
    if data.startswith(b"-----BEGIN"):
        # Strip PEM headers/footers and decode base64
        pem_lines = data.splitlines()
        b64 = b"".join(line for line in pem_lines if b"-----" not in line)
        return base64.b64decode(b64)

    # Assume DER format (raw binary)
    return data
