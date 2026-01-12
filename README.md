# UDS SecurityAccess Bruteforce Tool

A security testing tool for automotive ECUs that tests UDS SecurityAccess service (0x27) for weak key derivation algorithms.

## Overview

This tool attempts to identify weak cryptographic implementations in UDS SecurityAccess by testing common weak key derivation algorithms. It sends seed requests and tries various predictable key generation methods to see if the ECU accepts any of them.

### What It Does

1. Connects to ECU via CAN-FD
2. Switches to extended diagnostic session
3. Requests security seeds from the ECU
4. Tests multiple weak key derivation algorithms
5. Reports if any weak algorithms are found

### Security Testing Purpose

This tool helps identify ECUs with weak SecurityAccess implementations. A properly secured ECU should reject all tested algorithms. If any algorithm succeeds, it indicates a security vulnerability.

## Requirements

### Hardware
- CAN-FD compatible interface (SocketCAN on Linux)
- Access to target ECU via CAN-FD bus

### Software
- **Python 3.9+**
- Linux with SocketCAN-FD support
- CAN-FD interface configured

### Python Dependencies

```bash
pip install -r requirements.txt
```

Required packages:
- `udsoncan` - UDS protocol implementation
- `python-can` - CAN bus access
- `isotp` - ISO-TP transport protocol

## Installation

1. Clone the repository:
```bash
git clone <your-repo-url>
cd security-access-bruteforce
```

2. Install dependencies:
```bash
pip install -r requirements.txt
```

3. Configure CAN interface:
```bash
sudo ip link set can0 type can bitrate 500000 dbitrate 2000000 fd on
sudo ip link set up can0
```

## Usage

### Basic Usage

```bash
python3 security_access_bruteforce.py
```

### Options

```bash
python3 security_access_bruteforce.py --channel can0 --tx 0x18E06289 --rx 0x18E06281
```

Arguments:
- `--channel`: CAN interface name (default: `can0`)
- `--tx`: Transmit CAN ID in hex (default: `0x18E06289`)
- `--rx`: Receive CAN ID in hex (default: `0x18E06281`)

## Tested Algorithms

The tool tests the following weak key derivation algorithms:

- All zeros
- All ones
- Same as seed
- XOR with 0xFF, 0xAA, 0x55
- Byte reversal
- Bit shifts (left/right)
- Addition/subtraction by 1
- XOR with index
- Byte pair swapping

## Output Example

```
============================================================
UDS SecurityAccess Bruteforcer
============================================================
Channel: can0
TX ID: 0x18E06289
RX ID: 0x18E06281
Testing 13 weak algorithms
============================================================
[+] Connected to ECU

[*] Switching to extended diagnostic session (0x03)...
[+] Session 0x03 active

[*] Testing subfunction 0x11/0x12...
  [+] Seed for 0x11: a1b2c3d4e5f6
  [*] Seed length: 6 bytes, testing 13 algorithms...
    - all_zeros       (key: 000000000000...) fail
    - all_ones        (key: ffffffffffff...) fail
    - same_as_seed    (key: a1b2c3d4e5f6) fail
    ...
```

## Project Structure

```
security-access-bruteforce/
├── security_access_bruteforce.py  # Main script
├── requirements.txt                # Dependencies
├── README.md                       # This file
├── .gitignore                      # Git ignore rules
├── utils/                          # Utility modules
│   ├── connection_utils.py
│   ├── can_utils.py
│   └── isotp_utils.py
└── logs/                           # Log directory (created at runtime)
```

## Technical Details

### UDS SecurityAccess Service

The UDS SecurityAccess service (0x27) implements a challenge-response authentication mechanism:

1. **Request Seed** (odd subfunctions: 0x01, 0x03, 0x05, etc.): ECU returns a random seed
2. **Send Key** (even subfunctions: 0x02, 0x04, 0x06, etc.): Tester sends derived key

The key should be derived from the seed using a secure algorithm. This tool tests for weak implementations.

### CAN Configuration

- Transport: ISO-TP over CAN-FD
- Addressing: Extended 29-bit CAN IDs
- Bitrates: 500 kbps nominal, 2 Mbps data phase
- ISO-TP: 64-byte data length

## Security Notice

This tool is for security testing and research purposes only. Use only on:

- Systems you own or have explicit permission to test
- Isolated lab environments
- For security research and validation

Unauthorized testing may violate laws and regulations.

## Limitations

- Designed for UDS SecurityAccess service (0x27)
- Requires CAN-FD interface
- Default CAN IDs may need adjustment for different ECUs
- Only tests common weak algorithms, not exhaustive

## Contributing

Contributions welcome! Please ensure code follows PEP 8 style guidelines.

## License

MIT License

## Acknowledgments

- Based on UDS diagnostic protocol testing methodology
- Uses the `udsoncan` library for UDS protocol implementation
