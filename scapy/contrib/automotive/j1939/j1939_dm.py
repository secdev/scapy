# SPDX-License-Identifier: GPL-2.0-only
# This file is part of Scapy
# See https://scapy.net/ for more information
# Copyright (C) National Motor Freight Traffic Association Inc.
#               <ben.l.gardiner@gmail.com>

# scapy.contrib.description = SAE J1939 Diagnostic Messages (J1939-73)
# scapy.contrib.status = loads

"""
J1939 Diagnostic Messages (DMs) for Scapy.

Implements Scapy packet classes for the most common SAE J1939-73 Diagnostic
Messages:

- ``J1939Dtc``   -- 4-byte Diagnostic Trouble Code (SPN / FMI / CM / OC)
- ``J1939Dm1``   -- Active DTCs, PGN 0xFECA (65226)
- ``J1939Dm13``  -- Stop/Start Broadcast, PGN 0xDF00 (57088)
- ``J1939Dm14``  -- Memory Access Request, PGN 0xD900 (55552)

Multi-byte J1939 payload values use little-endian (LE) byte order.

Usage example::

    >>> load_contrib('automotive.j1939')
    >>> from scapy.contrib.automotive.j1939.j1939_dm import (
    ...     J1939Dtc, J1939Dm1, J1939Dm13, J1939Dm14, J1939_PGN_DM1
    ... )
    >>> dtc = J1939Dtc(SPN=100, FMI=2, CM=0, OC=5)
    >>> dm1 = J1939Dm1(mil_status=1, dtcs=[dtc])
    >>> len(bytes(dm1))
    6
"""

from typing import Tuple

from scapy.contrib.j1939 import J1939
from scapy.fields import (
    BitEnumField,
    BitField,
    ByteField,
    LEShortField,
    PacketListField,
    XLE3BytesField,
    XLEIntField,
    XLEShortField,
)
from scapy.packet import Packet, bind_layers


# ---------------------------------------------------------------------------
# PGN constants for Diagnostic Messages (J1939-73)
# ---------------------------------------------------------------------------

#: PGN for DM1 Active Diagnostic Trouble Codes
J1939_PGN_DM1 = 0xFECA  # 65226

#: PGN for DM13 Stop/Start Broadcast Command
J1939_PGN_DM13 = 0xDF00  # 57088

#: PGN for DM14 Memory Access Request
J1939_PGN_DM14 = 0xD900  # 55552

#: PGN for DM15 Memory Access Response
J1939_PGN_DM15 = 0xD800  # 55296

# Lamp status encoding (2-bit values per lamp)
_J1939_LAMP_STATUS = {
    0b00: "off",
    0b01: "on",
    0b10: "reserved",
    0b11: "not_available",
}

# DM14 command type encoding
_J1939_DM14_COMMAND = {
    0: "erase",
    1: "read",
    2: "write",
    3: "status_request",
    4: "operation_completed",
    5: "operation_failed",
    6: "boot_load",
    7: "edcp_generation",
}

# DM14 pointer type encoding
_J1939_DM14_POINTER_TYPE = {
    0: "join_with_extension",
    1: "extension_is_command",
}

# DM15 status encoding
_J1939_DM15_STATUS = {
    0: "proceed",
    1: "busy",
    4: "complete",
    5: "operation_failed",
}


class J1939Dtc(Packet):
    """J1939-73 Diagnostic Trouble Code (4 bytes).

    Bytes 1-2 contain the low 16 SPN bits. Byte 3 contains the high three
    SPN bits followed by the five-bit FMI. Byte 4 contains CM followed by OC.

    :param SPN: Suspect Parameter Number (0-524287)
    :param FMI: Failure Mode Indicator (0-31)
    :param CM:  SPN Conversion Method (0-1)
    :param OC:  Occurrence Count (0-127)
    """

    name = "J1939Dtc"

    fields_desc = [
        LEShortField("spn_low", 0),
        BitField("spn_high", 0, 3),
        BitField("FMI", 0, 5),
        BitField("CM", 0, 1),
        BitField("OC", 0, 7),
    ]

    def __init__(self, *args, **kwargs):
        spn = kwargs.pop("SPN", None)
        if spn is not None:
            if not 0 <= spn <= 0x7FFFF:
                raise ValueError("SPN must fit in 19 bits")
            kwargs["spn_low"] = spn & 0xFFFF
            kwargs["spn_high"] = spn >> 16
        super().__init__(*args, **kwargs)

    @property
    def SPN(self):
        # type: () -> int
        return self.spn_low | (self.spn_high << 16)

    @SPN.setter
    def SPN(self, value):
        # type: (int) -> None
        if not 0 <= value <= 0x7FFFF:
            raise ValueError("SPN must fit in 19 bits")
        self.spn_low = value & 0xFFFF
        self.spn_high = value >> 16

    def extract_padding(self, s):
        # type: (bytes) -> Tuple[bytes, bytes]
        return b"", s


class J1939Dm1(Packet):
    """DM1 Active Diagnostic Trouble Codes (PGN 0xFECA = 65226).

    Wire format:

    - Bytes 0-1: Lamp Status (4 lamps × 2 bits on/off + 4 lamps × 2 bits
      flash pattern).
    - Bytes 2+:  Variable list of :class:`J1939Dtc` records (4 bytes each).

    Multi-packet messages (>8 bytes) are sent via the J1939-21 Transport
    Protocol, handled automatically by :class:`J1939SoftSocket`.

    :param mil_status: Malfunction Indicator Lamp on/off (0=off, 1=on, 3=N/A)
    :param rsl_status: Red Stop Lamp on/off
    :param awl_status: Amber Warning Lamp on/off
    :param pl_status:  Protect Lamp on/off
    :param mil_flash:  MIL flash pattern
    :param rsl_flash:  RSL flash pattern
    :param awl_flash:  AWL flash pattern
    :param pl_flash:   PL flash pattern
    :param dtcs:       list of :class:`J1939Dtc` objects
    """

    name = "J1939Dm1"

    #: PGN for DM1 Active DTCs (J1939-73)
    PGN = J1939_PGN_DM1
    MIN_LEN = 2

    fields_desc = [
        # Byte 0: Lamp on/off status (bits 7-6 = MIL, 5-4 = RSL, 3-2 = AWL, 1-0 = PL)
        BitEnumField("mil_status", 3, 2, _J1939_LAMP_STATUS),
        BitEnumField("rsl_status", 3, 2, _J1939_LAMP_STATUS),
        BitEnumField("awl_status", 3, 2, _J1939_LAMP_STATUS),
        BitEnumField("pl_status", 3, 2, _J1939_LAMP_STATUS),
        # Byte 1: Lamp flash patterns (same 2-bit encoding)
        BitEnumField("mil_flash", 3, 2, _J1939_LAMP_STATUS),
        BitEnumField("rsl_flash", 3, 2, _J1939_LAMP_STATUS),
        BitEnumField("awl_flash", 3, 2, _J1939_LAMP_STATUS),
        BitEnumField("pl_flash", 3, 2, _J1939_LAMP_STATUS),
        PacketListField(
            "dtcs",
            [],
            J1939Dtc,
            next_cls_cb=lambda pkt, lst, cur, remain: (
                J1939Dtc if len(remain) >= 4 else None
            ),
            max_count=1000,
        ),
    ]


class J1939Dm13(Packet):
    """DM13 Stop/Start Broadcast Command (PGN 0xDF00 = 57088).

    Each data link has a two-bit action (0=stop, 1=start, 3=no action).
    The hold and suspend signals occupy the two nibbles of byte 4.
    """

    name = "J1939Dm13"

    #: PGN for DM13 Stop/Start Broadcast
    PGN = J1939_PGN_DM13
    MIN_LEN = 8

    fields_desc = [
        BitField("current_data_link", 3, 2),
        BitField("j1587", 3, 2),
        BitField("j1922", 3, 2),
        BitField("j1939_network_1", 3, 2),
        BitField("j1939_network_2", 3, 2),
        BitField("iso9141", 3, 2),
        BitField("j1850", 3, 2),
        BitField("manufacturer_port", 3, 2),
        BitField("j1939_network_3", 3, 2),
        BitField("reserved_networks", 0x3F, 6),
        BitField("hold_signal", 0xF, 4),
        BitField("suspend_signal", 0xF, 4),
        XLEShortField("suspend_duration", 0xFFFF),
        XLEShortField("reserved", 0xFFFF),
    ]


class J1939MemoryLengthMixin:
    """Expose the 11-bit count shared by DM14 and DM15 as ``length``."""

    def __init__(self, *args, **kwargs):
        length = kwargs.pop("length", None)
        if length is not None:
            if not 0 <= length <= 0x7FF:
                raise ValueError("length must fit in 11 bits")
            kwargs["length_low"] = length & 0xFF
            kwargs["length_high"] = length >> 8
        super().__init__(*args, **kwargs)

    @property
    def length(self):
        # type: () -> int
        return self.length_low | (self.length_high << 8)

    @length.setter
    def length(self, value):
        # type: (int) -> None
        if not 0 <= value <= 0x7FF:
            raise ValueError("length must fit in 11 bits")
        self.length_low = value & 0xFF
        self.length_high = value >> 8


class J1939Dm14(J1939MemoryLengthMixin, Packet):
    """DM14 Memory Access Request (PGN 0xD900 = 55552).

    Peer-to-peer request to read, write, or erase ECU memory.  DM14 must
    always be addressed to a specific ECU (not the global broadcast address
    ``0xFF``).

    Wire format (8 bytes):

    - Bytes 1-2: 11-bit count, pointer type and three-bit command
    - Bytes 3-6: 32-bit memory pointer (24-bit pointer plus extension)
    - Bytes 7-8: 16-bit security key

    :param command_type: memory operation (0=erase, 1=read, 2=write)
    :param pointer_type: 0=join pointer with extension, 1=extension is command
    :param address: 32-bit LE memory pointer and extension
    :param length: number of bytes to access (0-2047)
    :param key: 16-bit security key
    """

    name = "J1939Dm14"

    #: PGN for DM14 Memory Access Request
    PGN = J1939_PGN_DM14
    MIN_LEN = 8

    fields_desc = [
        ByteField("length_low", 0),
        BitField("length_high", 0, 3),
        BitEnumField("pointer_type", 0, 1, _J1939_DM14_POINTER_TYPE),
        BitEnumField("command_type", 1, 3, _J1939_DM14_COMMAND),
        BitField("reserved_low", 1, 1),
        XLEIntField("address", 0),
        XLEShortField("key", 0xFFFF),
    ]


class J1939Dm15(J1939MemoryLengthMixin, Packet):
    """DM15 Memory Access Response (PGN 0xD800 = 55296).

    Sent in response to a :class:`J1939Dm14` request.

    Wire format (8 bytes):

    - Bytes 1-2: 11-bit count and three-bit status
    - Bytes 3-5: 24-bit EDC parameter or error value
    - Byte 6: EDC parameter extension
    - Bytes 7-8: 16-bit seed

    :param status: response status (0=proceed, 1=busy, 4=complete, 5=failed)
    :param length: number of bytes allowed (0-2047)
    :param edc_parameter: 24-bit EDC parameter or error value
    :param edc_extension: EDC parameter extension
    :param seed: 16-bit seed (0xFFFF if unused)
    """

    name = "J1939Dm15"

    #: PGN for DM15 Memory Access Response
    PGN = J1939_PGN_DM15
    MIN_LEN = 8

    fields_desc = [
        ByteField("length_low", 0),
        BitField("length_high", 0, 3),
        BitField("reserved_pointer", 1, 1),
        BitEnumField("status", 0, 3, _J1939_DM15_STATUS),
        BitField("reserved_low", 1, 1),
        XLE3BytesField("edc_parameter", 0),
        ByteField("edc_extension", 0xFF),
        XLEShortField("seed", 0xFFFF),
    ]

    def answers(self, other):
        # type: (Packet) -> int
        if not isinstance(other, Packet):
            return 0
        other_dm14 = other.getlayer(J1939Dm14)
        if other_dm14 is not None:
            return 1
        other_j = other if isinstance(other, J1939) else other.getlayer(J1939)
        if other_j is not None and other_j.pgn == J1939_PGN_DM14:
            return 1
        return 0


bind_layers(J1939, J1939Dm1, pgn=J1939_PGN_DM1)
bind_layers(J1939, J1939Dm13, pgn=J1939_PGN_DM13)
bind_layers(J1939, J1939Dm14, pgn=J1939_PGN_DM14)
bind_layers(J1939, J1939Dm15, pgn=J1939_PGN_DM15)

__all__ = [
    "J1939Dm1",
    "J1939Dm13",
    "J1939Dm14",
    "J1939Dm15",
    "J1939Dtc",
    "J1939_PGN_DM1",
    "J1939_PGN_DM13",
    "J1939_PGN_DM14",
    "J1939_PGN_DM15",
]
