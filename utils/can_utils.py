#!/usr/bin/env python3
"""
CAN bus utility functions for creating CAN-FD interfaces.
Supports SocketCAN (Linux) and optional PCAN (Windows) backends.
"""

import can

try:
    # Optional PCAN backend support for Windows
    from can.interfaces.pcan import PcanBus
    from can.bus import BusState
    from can.bit_timing import BitTimingFd
    HAS_PCAN = True
except Exception:
    PcanBus = None
    BitTimingFd = None
    BusState = None
    HAS_PCAN = False


def create_socketcan_bus(channel="can0", bitrate=500000, data_bitrate=2000000, fd=True):
    """
    Create a SocketCAN-FD bus interface (Linux).
    
    Args:
        channel: CAN interface name (e.g., 'can0')
        bitrate: Nominal bitrate in bps (default: 500000)
        data_bitrate: Data phase bitrate in bps for CAN-FD (default: 2000000)
        fd: Enable CAN-FD (default: True)
    
    Returns:
        CAN bus object
    """
    return can.Bus(
        channel=channel,
        bustype="socketcan",
        fd=fd,
        bitrate=bitrate,
        data_bitrate=data_bitrate,
        receive_own_messages=False
    )


def create_can_bus(channel="can0", use_pcan=False, **kwargs):
    """
    Create a CAN bus interface.
    
    Args:
        channel: CAN interface name
        use_pcan: If True and PCAN is available, use PCAN backend (Windows)
        **kwargs: Additional parameters passed to bus creation
    
    Returns:
        CAN bus object
    
    Note:
        By default, uses SocketCAN (Linux). Set use_pcan=True for PCAN (Windows).
    """
    if use_pcan and HAS_PCAN:
        # PCAN backend (requires PCAN hardware and drivers)
        return PcanBus(
            channel=channel,
            device_id=None,
            state=BusState.ACTIVE,
            timing=BitTimingFd(80000000, 2, 63, 16, 16, 2, 15, 4, 4, False),
            bit_rate=500000,
            receive_own_messages=False
        )
    else:
        # SocketCAN backend (Linux)
        return create_socketcan_bus(channel, **kwargs)
