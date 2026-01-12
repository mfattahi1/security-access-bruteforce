#!/usr/bin/env python3
"""
ISO-TP utility functions for creating ISO-TP stacks over CAN.
"""

from isotp import CanStack, Address, AddressingMode


def create_can_stack(bus, rxid=None, txid=None):
    """
    Create an ISO-TP stack configured for CAN-FD.
    
    Args:
        bus: CAN bus object
        rxid: Receive CAN ID (ECU -> Tester)
        txid: Transmit CAN ID (Tester -> ECU)
    
    Returns:
        ISO-TP CanStack object
    
    Note:
        If rxid/txid are not provided, default UDS IDs are used.
        Defaults: txid=0x18E06289, rxid=0x18E06281
    """
    if rxid is None:
        rxid = 0x18E06281  # ECU -> Tester (default)
    if txid is None:
        txid = 0x18E06289  # Tester -> ECU (default)

    addr = Address(
        AddressingMode.Normal_29bits,
        rxid=rxid,
        txid=txid
    )

    return CanStack(bus, address=addr, params={
        'tx_data_length': 64,
        'can_fd': True,
        'bitrate_switch': True,
        'blocking_send': True,
        'tx_data_min_length': 8
    })
