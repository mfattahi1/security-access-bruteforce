#!/usr/bin/env python3
"""
Connection utility for creating UDS connections over ISO-TP/CAN-FD.
"""

from udsoncan.connections import PythonIsoTpConnection
from utils.isotp_utils import create_can_stack
from utils.can_utils import create_can_bus


def get_connection(channel="can0", txid=None, rxid=None, fd=True):
    """
    Create a UDS connection over ISO-TP/CAN-FD.
    
    Args:
        channel: CAN interface name (default: 'can0')
        txid: Transmit CAN ID - Tester to ECU (optional)
        rxid: Receive CAN ID - ECU to Tester (optional)
        fd: Enable CAN-FD (default: True)
    
    Returns:
        Tuple of (connection, bus, stack) objects
    
    Example:
        conn, bus, stack = get_connection(channel="can0", txid=0x18E06289, rxid=0x18E06281)
    """
    # Create CAN bus
    bus = create_can_bus(channel=channel, fd=fd)

    # Create ISO-TP stack
    stack = create_can_stack(bus, rxid=rxid, txid=txid)

    # Create UDS connection
    conn = PythonIsoTpConnection(stack, name="uds_connection")
    return conn, bus, stack
