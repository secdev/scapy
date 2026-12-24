# SPDX-License-Identifier: GPL-2.0-only
# This file is part of Scapy
# See https://scapy.net/ for more information
# Copyright (C) 2024 Scapy contributors

# scapy.contrib.description = SAE J1939 Vehicle Network Protocol
# scapy.contrib.status = loads

"""
SAE J1939 - Vehicle network protocol for heavy-duty vehicles.

J1939 uses 29-bit extended CAN identifiers to encode a structured addressing
scheme.  The 29-bit identifier is partitioned as follows::

    Bits 28-26 : Priority        (3 bits, 0 = highest)
    Bit  25    : Reserved        (1 bit)
    Bit  24    : Data Page       (1 bit)
    Bits 23-16 : PDU Format      (8 bits, PF)
    Bits 15-8  : PDU Specific    (8 bits, PS)
                     PF < 240 → Destination Address (PDU1, peer-to-peer)
                     PF ≥ 240 → Group Extension     (PDU2, broadcast)
    Bits  7-0  : Source Address  (8 bits, SA)

PGN (Parameter Group Number):
    PDU1 (PF < 240): PGN = (DP << 16) | (PF << 8)           — PS is DA
    PDU2 (PF ≥ 240): PGN = (DP << 16) | (PF << 8) | GE      — broadcast only

References:
    - SAE J1939 standard
    - Linux kernel J1939 documentation:
      https://www.kernel.org/doc/html/latest/networking/j1939.html
"""

import logging
import socket
import struct
import time
import traceback
from typing import (
    Any,
    Dict,
    List,
    Optional,
    TYPE_CHECKING,
    Tuple,
    Type,
    Union,
    cast,
)

from scapy.automaton import ObjectPipe, select_objects
from scapy.compat import raw
from scapy.config import conf
from scapy.consts import LINUX
from scapy.contrib.automotive.uds import UDS
from scapy.data import SO_TIMESTAMPNS
from scapy.error import Scapy_Exception, log_loading, log_runtime
from scapy.fields import (
    BitField,
    ByteEnumField,
    ByteField,
    FieldLenField,
    FlagsField,
    LEShortField,
    ShortField,
    StrField,
    StrFixedLenField,
    StrLenField,
    ThreeBytesField,
    XLE3BytesField,
)
from scapy.layers.can import CAN
from scapy.packet import NoPayload, Packet, bind_layers
from scapy.supersocket import SuperSocket
from scapy.utils import EDecimal

if TYPE_CHECKING:
    from scapy.contrib.cansocket import CANSocket

log_j1939 = logging.getLogger("scapy.contrib.j1939")

# ---------------------------------------------------------------------------
# J1939 constants (sourced from Python socket module where available)
# socket.CAN_J1939 and related constants were added in Python 3.9.
# Fallback values are taken from the Linux kernel header linux/can/j1939.h.
# ---------------------------------------------------------------------------

# Backfill J1939 constants on old Python runtimes (< 3.9) so the module can
# consistently read them from socket.*.
if not hasattr(socket, 'J1939_NO_NAME'):
    socket.J1939_NO_NAME = 0
if not hasattr(socket, 'J1939_NO_PGN'):
    socket.J1939_NO_PGN = 0x40000000
if not hasattr(socket, 'J1939_NO_ADDR'):
    socket.J1939_NO_ADDR = 0xFF
if not hasattr(socket, 'J1939_IDLE_ADDR'):
    socket.J1939_IDLE_ADDR = 0xFE
if not hasattr(socket, 'J1939_MAX_UNICAST_ADDR'):
    socket.J1939_MAX_UNICAST_ADDR = 0xFD
if not hasattr(socket, 'J1939_PGN_REQUEST'):
    socket.J1939_PGN_REQUEST = 0xEA00
if not hasattr(socket, 'J1939_PGN_ADDRESS_CLAIMED'):
    socket.J1939_PGN_ADDRESS_CLAIMED = 0xEE00
if not hasattr(socket, 'J1939_PGN_ADDRESS_COMMANDED'):
    socket.J1939_PGN_ADDRESS_COMMANDED = 0xFED8
if not hasattr(socket, 'J1939_PGN_MAX'):
    socket.J1939_PGN_MAX = 0x3FFFF
if not hasattr(socket, 'J1939_PGN_PDU1_MAX'):
    socket.J1939_PGN_PDU1_MAX = 0x3FF00
if not hasattr(socket, 'CAN_J1939'):
    socket.CAN_J1939 = 7

SOL_CAN_BASE = 100
if not hasattr(socket, 'SOL_CAN_J1939'):
    socket.SOL_CAN_J1939 = SOL_CAN_BASE + socket.CAN_J1939
if not hasattr(socket, 'SO_J1939_FILTER'):
    socket.SO_J1939_FILTER = 1
if not hasattr(socket, 'SO_J1939_PROMISC'):
    socket.SO_J1939_PROMISC = 2
if not hasattr(socket, 'SO_J1939_SEND_PRIO'):
    socket.SO_J1939_SEND_PRIO = 3
if not hasattr(socket, 'SO_J1939_ERRQUEUE'):
    socket.SO_J1939_ERRQUEUE = 4
if not hasattr(socket, 'SCM_J1939_DEST_ADDR'):
    socket.SCM_J1939_DEST_ADDR = 1
if not hasattr(socket, 'SCM_J1939_DEST_NAME'):
    socket.SCM_J1939_DEST_NAME = 2
if not hasattr(socket, 'SCM_J1939_PRIO'):
    socket.SCM_J1939_PRIO = 3
if not hasattr(socket, 'SCM_J1939_ERRQUEUE'):
    socket.SCM_J1939_ERRQUEUE = 4

#: Global broadcast address
J1939_BROADCAST_ADDR = socket.J1939_NO_ADDR  # 0xFF
#: Global broadcast address
J1939_GLOBAL_ADDRESS = socket.J1939_NO_ADDR  # 0xFF
#: Null address (no address)
J1939_NULL_ADDRESS = socket.J1939_IDLE_ADDR  # 0xFE
#: Request PGN
J1939_PGN_REQUEST = socket.J1939_PGN_REQUEST  # 0xEA00
#: Acknowledgment PGN (J1939-21)
J1939_PGN_ACK = 0xE800  # 59392
#: Address Claimed PGN
J1939_PGN_ADDRESS_CLAIMED = socket.J1939_PGN_ADDRESS_CLAIMED  # 0xEE00
#: Address Commanded PGN
J1939_PGN_ADDRESS_COMMANDED = socket.J1939_PGN_ADDRESS_COMMANDED  # 0xFED8
#: Transport Protocol – Connection Management
J1939_PGN_TP_CM = 0xEC00
#: Transport Protocol – Data Transfer
J1939_PGN_TP_DT = 0xEB00
#: PGN for J1939 Diagnostic Message A (PDU1 peer-to-peer, PF=0xDA)
J1939_PGN_DIAG_A = 0xDA00
#: PGN for J1939 Diagnostic Message B (PDU1 peer-to-peer, PF=0xDB)
J1939_PGN_DIAG_B = 0xDB00

# TP control byte values (integer constants; the classes share the prefix name)
J1939_TP_CTRL_RTS = 16  # Request To Send
J1939_TP_CTRL_CTS = 17  # Clear To Send
J1939_TP_CTRL_ACK = 19  # End of Message Acknowledge
J1939_TP_CTRL_BAM = 32  # Broadcast Announce Message
J1939_TP_CTRL_ABORT = 255  # Connection Abort

# PDU format threshold: PF < 240 → PDU1 (peer-to-peer), PF ≥ 240 → PDU2 (broadcast)
J1939_PDU1_MAX_PF = 239

# Default configuration keys
try:
    conf.contribs['J1939'].setdefault('channel', 'can0')
    conf.contribs['J1939'].setdefault('generic-answers-fallback', True)
except KeyError:
    conf.contribs['J1939'] = {
        'channel': 'can0',
        'generic-answers-fallback': True,
    }

# Common source address names (informational)
J1939_ADDR_NAMES = {
    0x00: "Engine #1",
    0x01: "Engine #2",
    0x02: "Turbocharger",
    0x03: "Transmission #1",
    0x04: "Transmission #2",
    0x0B: "Brakes - System Controller",
    0x0F: "Instrument Cluster #1",
    0x11: "Trip Recorder",
    0x15: "Retarder, Exhaust, Engine #1",
    0x17: "Cruise Control",
    0x21: "Transmission, Automatic #1",
    0x27: "Clutch/Converter Unit",
    0x28: "Auxiliary Valve Control",
    0x29: "Auxiliary Valve Control #2",
    0xEF: "Null/Reserved",
    0xFE: "NULL (no address)",
    0xFF: "Global (broadcast)",
}


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

def pgn_is_pdu1(pgn):
    # type: (int) -> bool
    """Return True if *pgn* is a PDU1 (peer-to-peer) Parameter Group Number."""
    return ((pgn >> 8) & 0xFF) <= J1939_PDU1_MAX_PF


def can_id_to_j1939(can_id):
    # type: (int) -> Dict[str, int]
    """Decode a 29-bit CAN identifier to a dictionary of J1939 fields.

    :param can_id: 29-bit extended CAN identifier
    :returns: dict with keys ``priority``, ``reserved``, ``data_page``,
              ``pdu_format``, ``pdu_specific``, ``src``
    """
    return {
        'priority': (can_id >> 26) & 0x7,
        'reserved': (can_id >> 25) & 0x1,
        'data_page': (can_id >> 24) & 0x1,
        'pdu_format': (can_id >> 16) & 0xFF,
        'pdu_specific': (can_id >> 8) & 0xFF,
        'src': can_id & 0xFF,
    }


def j1939_to_can_id(priority, reserved, data_page, pdu_format, pdu_specific, src):
    # type: (int, int, int, int, int, int) -> int
    """Encode J1939 fields into a 29-bit CAN identifier.

    :returns: 29-bit CAN identifier value
    """
    return (
        (priority & 0x7) << 26 |
        (reserved & 0x1) << 25 |
        (data_page & 0x1) << 24 |
        (pdu_format & 0xFF) << 16 |
        (pdu_specific & 0xFF) << 8 |
        (src & 0xFF)
    )


def j1939_pgn_from_fields(data_page, pdu_format, pdu_specific):
    # type: (int, int, int) -> int
    """Compute the PGN from J1939 CAN identifier sub-fields.

    :param data_page: data page bit (0 or 1)
    :param pdu_format: PDU format byte (0-255)
    :param pdu_specific: PDU specific byte (0-255)
    :returns: 18-bit PGN value
    """
    if pdu_format <= J1939_PDU1_MAX_PF:
        # PDU1: PS is destination address – not included in PGN
        return (data_page << 16) | (pdu_format << 8)
    else:
        # PDU2: PS is group extension – included in PGN
        return (data_page << 16) | (pdu_format << 8) | pdu_specific


# ---------------------------------------------------------------------------
# J1939 application-layer packet
# ---------------------------------------------------------------------------

class J1939(Packet):
    """SAE J1939 application-layer message.

    This class represents a J1939 message at the application layer.  When used
    with :class:`NativeJ1939Socket`, the Linux kernel J1939 stack handles
    transport-protocol framing (segmentation / reassembly) automatically, so
    ``data`` may be larger than 8 bytes.

    The application payload does not contain ``priority``, ``pgn``, ``src`` or
    ``dst``. These attributes come from the CAN identifier or socket metadata
    and are stored in :attr:`__slots__`, as with :class:`~scapy.contrib.isotp.ISOTP`.

    Example::

        >>> msg = J1939(b'\\x01\\x02\\x03', pgn=0xFECA, src=0x00, dst=0xFF)
        >>> msg.pgn
        65226
        >>> msg.src
        0
    """

    name = 'J1939'
    fields_desc = [
        StrField('data', b'')
    ]
    __slots__ = Packet.__slots__ + ['priority', 'pgn', 'src', 'dst']

    def __init__(self, *args, **kwargs):
        # type: (*Any, **Any) -> None
        self.priority = kwargs.pop('priority', 6)  # type: int
        self.pgn = kwargs.pop('pgn', 0)  # type: int
        self.src = kwargs.pop('src', socket.J1939_NO_ADDR)  # type: int
        self.dst = kwargs.pop('dst', socket.J1939_NO_ADDR)  # type: int
        super().__init__(*args, **kwargs)

    def clone_with(self, payload=None, **kargs):
        # type: (Optional[Any], **Any) -> J1939
        # Packet iteration clones wire fields. Carry CAN metadata separately.
        priority = kargs.pop('priority', self.priority)
        pgn = kargs.pop('pgn', self.pgn)
        src = kargs.pop('src', self.src)
        dst = kargs.pop('dst', self.dst)
        pkt = super().clone_with(payload=payload, **kargs)
        pkt.priority = priority
        pkt.pgn = pgn
        pkt.src = src
        pkt.dst = dst
        return pkt

    def copy(self):
        # type: () -> J1939
        clone = super().copy()
        clone.priority = self.priority
        clone.pgn = self.pgn
        clone.src = self.src
        clone.dst = self.dst
        return clone

    def to_can_id(self):
        # type: () -> int
        """29-bit CAN arbitration identifier derived from J1939 fields."""
        pf = (self.pgn >> 8) & 0xFF
        dp = (self.pgn >> 16) & 0x1
        if pf <= J1939_PDU1_MAX_PF:
            ps = self.dst if self.dst != socket.J1939_NO_ADDR else 0xFF
        else:
            ps = self.pgn & 0xFF
        return j1939_to_can_id(self.priority, 0, dp, pf, ps, self.src)

    def to_can(self):
        # type: () -> CAN
        """Convert this J1939 frame into a standard :class:`~scapy.layers.can.CAN` packet."""  # noqa: E501
        data = bytes(self)
        pkt = CAN(
            flags="extended",
            identifier=self.to_can_id(),
            length=len(data),
            data=data,
        )
        pkt.time = self.time
        return pkt

    @classmethod
    def from_can(cls, pkt):
        # type: (CAN) -> J1939
        """Create a :class:`J1939` from a :class:`~scapy.layers.can.CAN` packet."""
        fields = can_id_to_j1939(pkt.identifier)
        pgn = j1939_pgn_from_fields(
            fields["data_page"], fields["pdu_format"], fields["pdu_specific"]
        )
        dst = (
            fields["pdu_specific"]
            if fields["pdu_format"] <= J1939_PDU1_MAX_PF
            else socket.J1939_NO_ADDR
        )
        data = (
            bytes(pkt.data)
            if pkt.data
            else (bytes(pkt.payload) if pkt.payload else b"")
        )
        result = cls(
            data,
            priority=fields["priority"],
            pgn=pgn,
            src=fields["src"],
            dst=dst,
        )
        result.time = pkt.time
        return result

    def do_dissect(self, s):
        # type: (bytes) -> bytes
        cls = self.guess_payload_class(s)
        if cls and cls is not conf.raw_layer:
            return s
        return super().do_dissect(s)

    def guess_payload_class(self, payload):
        # type: (bytes) -> Type[Packet]
        cls = super().guess_payload_class(payload)
        if cls and cls is not conf.raw_layer:
            min_len = getattr(cls, "MIN_LEN", None)
            if min_len is not None and len(payload) < min_len:
                return conf.raw_layer
        return cls

    def getfieldval(self, attr):
        # type: (str) -> Any
        if attr in ('priority', 'pgn', 'src', 'dst'):
            return getattr(self, attr)
        return super().getfieldval(attr)

    def getfield_and_val(self, attr):
        # type: (str) -> Tuple[Any, Any]
        if attr == 'data':
            if 'data' in self.fields:
                return self.fieldtype['data'], self.fields['data']
            if self.payload and not isinstance(self.payload, NoPayload):
                return self.fieldtype['data'], bytes(self.payload)
        return super().getfield_and_val(attr)

    def add_payload(self, payload):
        # type: (Packet) -> None
        super().add_payload(payload)
        if self.pgn == 0:
            payload_pgn = getattr(payload, "PGN", None)
            if payload_pgn is not None:
                self.pgn = payload_pgn

    def answers(self, other):
        # type: (Packet) -> int
        other_j = other if isinstance(other, J1939) else other.getlayer(J1939)
        other_req = other.getlayer(J1939Request)
        if (
            other_j is None
            and other_req is None
            and not isinstance(other, J1939Request)
        ):
            return 0
        other_src = (
            getattr(other_j, "src", socket.J1939_NO_ADDR)
            if other_j is not None
            else getattr(other, "src", socket.J1939_NO_ADDR)
        )
        other_dst = (
            getattr(other_j, "dst", socket.J1939_NO_ADDR)
            if other_j is not None
            else getattr(other, "dst", socket.J1939_NO_ADDR)
        )
        # Responses cannot originate from the sender itself (echo/loopback)
        if (
            other_src not in (socket.J1939_NO_ADDR, 0xFF)
            and self.src == other_src
        ):
            return 0
        # Per (SA, DA) session tracking: directed requests must originate from other.dst
        if other_dst not in (socket.J1939_NO_ADDR, 0xFF) and self.src != other_dst:
            return 0
        # If both other.src and self.dst are unicast, verify session return address
        if (
            other_src not in (socket.J1939_NO_ADDR, 0xFF)
            and self.dst not in (socket.J1939_NO_ADDR, 0xFF)
            and self.dst != other_src
        ):
            return 0
        # Extract target PGN for Request PGN (0xEA00 / 59904) matching
        target_pgn = None  # type: Optional[int]
        other_req = other.getlayer(J1939Request)
        if other_req is not None:
            target_pgn = other_req.req_pgn
        elif getattr(other, "req_pgn", None) is not None:
            target_pgn = other.req_pgn

        if target_pgn is not None and self.pgn == target_pgn:
            return 1

        # Check explicit payload layer if present
        if self.payload and not isinstance(
            self.payload, (conf.raw_layer, conf.padding_layer)
        ):
            ans = self.payload.answers(other)
            if not ans and other.payload:
                ans = self.payload.answers(other.payload)
            if type(self.payload).answers is not Packet.answers:
                return ans
            if ans:
                return ans

        # Generic fallback heuristic: same PGN with swapped DA and SA
        if (self.pgn == getattr(other, "pgn", None) and
                self.src == other_dst and
                self.dst == other_src and
                self.src not in (socket.J1939_NO_ADDR, 0xFF) and
                self.dst not in (socket.J1939_NO_ADDR, 0xFF)):
            j1939_conf = conf.contribs.get('J1939', {})
            if j1939_conf.get(
                'generic-answers-fallback',
                j1939_conf.get('generic_answers_fallback', True)
            ):
                return 1
        return 0

    def mysummary(self):
        # type: () -> str
        # Addressing is in __slots__, not wire fields, so build the summary directly.
        return "J1939 PGN=0x%05X SA=0x%02X DA=0x%02X prio=%d" % (
            self.pgn, self.src, self.dst, self.priority
        )


class J1939Request(Packet):
    """J1939 Request frame (PGN 0xEA00 / 59904).

    Used to request a Parameter Group from a network node or broadcast.

    Example::

        >>> req = J1939(pgn=0xEA00, dst=0x10) / J1939Request(req_pgn=0xFECA)
        >>> bytes(req)
        b'\xca\xfe\x00'
        >>> pkt = J1939(bytes(req), pgn=0xEA00)
        >>> pkt[J1939Request].req_pgn == 0xFECA
        True
    """

    name = 'J1939Request'
    PGN = J1939_PGN_REQUEST
    MIN_LEN = 3

    fields_desc = [
        XLE3BytesField('req_pgn', 0),
    ]


bind_layers(J1939, J1939Request, pgn=J1939_PGN_REQUEST)


# ---------------------------------------------------------------------------
# J1939 CAN-frame-level packet
# ---------------------------------------------------------------------------

class J1939_CAN(CAN):
    """J1939 CAN frame – the 29-bit extended CAN identifier decoded as J1939.

    Inherits from :class:`~scapy.layers.can.CAN` so that all CAN lifecycle
    methods are reused automatically:

    * ``pre_dissect`` / ``post_build`` – byte-order swap controlled by
      ``conf.contribs['CAN']['swap-bytes']`` (Wireshark vs PF_CAN format).
    * ``extract_padding`` – padding removal controlled by
      ``conf.contribs['CAN']['remove-padding']``.

    The only structural difference from :class:`~scapy.layers.can.CAN` is
    that the 29-bit ``identifier`` field is decomposed into the six J1939
    sub-fields (``priority``, ``reserved``, ``data_page``, ``pdu_format``,
    ``pdu_specific``, ``src``), while the wire layout remains **identical**.

    CAN identifier sub-fields::

        priority    (bits 28-26): message priority, 0 = highest, 7 = lowest
        reserved    (bit  25)   : reserved, should be 0
        data_page   (bit  24)   : selects one of two parameter group tables
        pdu_format  (bits 23-16): determines PDU type (< 240 → PDU1)
        pdu_specific(bits 15-8) : DA if PDU1, Group Extension if PDU2
        src         (bits  7-0) : source address

    Convenience properties :attr:`pgn` and :attr:`dst` are derived from the
    sub-fields.

    Example::

        >>> pkt = J1939_CAN(priority=6, pdu_format=0xFE, pdu_specific=0xCA,
        ...                 src=0x00, data=b'\\xff' * 8)
        >>> hex(pkt.pgn)
        '0xfeca'
        >>> hex(pkt.dst)
        '0xff'
    """

    name = 'J1939_CAN'
    fields_desc = [
        # ── first 32 bits: CAN flags(3) + J1939 identifier fields(29) ──────
        FlagsField('flags', 0b100, 3,
                   ['error', 'remote_transmission_request', 'extended']),
        BitField('priority', 6, 3),  # J1939 priority
        BitField('reserved', 0, 1),  # Reserved bit
        BitField('data_page', 0, 1),  # Data Page (DP)
        ByteField('pdu_format', 0xFE),  # PDU Format (PF)
        ByteField('pdu_specific', 0xFF),  # PDU Specific (PS): DA or GE
        ByteField('src', 0xFE),  # Source Address (SA)
        # ── standard CAN data-length + padding ────────────────────────────
        FieldLenField('length', None, length_of='data', fmt='B'),
        ThreeBytesField('reserved2', 0),
        StrLenField('data', b'', length_from=lambda p: int(p.length)),
    ]

    @classmethod
    def dispatch_hook(cls, _pkt=None, *args, **kargs):
        # type: (Optional[bytes], *Any, **Any) -> Type[Packet]
        # Always decode as J1939_CAN; do not redirect to plain CAN or CANFD.
        return cls

    @property
    def pgn(self):
        # type: () -> int
        """PGN (Parameter Group Number) derived from ``data_page``,
        ``pdu_format``, and ``pdu_specific``."""
        return j1939_pgn_from_fields(self.data_page, self.pdu_format, self.pdu_specific)

    @property
    def dst(self):
        # type: () -> int
        """Destination address for PDU1 frames; :data:`socket.J1939_NO_ADDR` for PDU2."""  # noqa: E501
        if self.pdu_format <= J1939_PDU1_MAX_PF:
            return self.pdu_specific
        return socket.J1939_NO_ADDR

    @property
    def identifier(self):
        # type: () -> int
        """29-bit CAN arbitration identifier derived from J1939 sub-fields."""
        return j1939_to_can_id(
            self.priority,
            self.reserved,
            self.data_page,
            self.pdu_format,
            self.pdu_specific,
            self.src,
        )

    @identifier.setter
    def identifier(self, val):
        # type: (int) -> None
        fields = can_id_to_j1939(val)
        self.priority = fields["priority"]
        self.reserved = fields["reserved"]
        self.data_page = fields["data_page"]
        self.pdu_format = fields["pdu_format"]
        self.pdu_specific = fields["pdu_specific"]
        self.src = fields["src"]

    def to_can(self):
        # type: () -> CAN
        """Convert to a standard :class:`~scapy.layers.can.CAN` packet."""
        pkt_len = self.length
        if pkt_len is None and self.payload:
            pkt_len = len(self.payload)
        pkt = CAN(
            flags=self.flags,
            identifier=self.identifier,
            length=pkt_len,
            reserved=self.reserved2,
            data=self.data,
        )
        pkt.time = self.time
        if self.payload:
            pkt.add_payload(self.payload.copy())
        return pkt

    def post_build(self, pkt, pay):
        # type: (bytes, bytes) -> bytes
        if self.length is None and pay:
            pkt = pkt[:4] + struct.pack("B", len(pay)) + pkt[5:]
        return super().post_build(pkt, pay)

    @classmethod
    def from_can(cls, pkt):
        # type: (CAN) -> J1939_CAN
        """Create a :class:`J1939_CAN` from a :class:`~scapy.layers.can.CAN` packet.

        The packet timestamp is preserved from *pkt*.
        """
        fields = can_id_to_j1939(pkt.identifier)
        result = cls(
            flags=pkt.flags,
            priority=fields["priority"],
            reserved=fields["reserved"],
            data_page=fields["data_page"],
            pdu_format=fields["pdu_format"],
            pdu_specific=fields["pdu_specific"],
            src=fields["src"],
            length=pkt.length,
            reserved2=pkt.reserved,
            data=pkt.data,
        )
        result.time = pkt.time
        if pkt.payload:
            result.add_payload(pkt.payload.copy())
        return result

    def mysummary(self):
        # type: () -> str
        return "J1939_CAN PGN=0x%05X SA=0x%02X" % (self.pgn, self.src)


# ---------------------------------------------------------------------------
# J1939 Transport Protocol (TP) frames
# ---------------------------------------------------------------------------
# TP allows up to 1785 bytes per multi-packet session using PGN 0xEC00
# (TP.CM – Connection Management) and PGN 0xEB00 (TP.DT – Data Transfer).

_TP_CM_CTRL_NAMES = {
    J1939_TP_CTRL_RTS: 'RTS',
    J1939_TP_CTRL_CTS: 'CTS',
    J1939_TP_CTRL_ACK: 'EOM_ACK',
    J1939_TP_CTRL_BAM: 'BAM',
    J1939_TP_CTRL_ABORT: 'ABORT',
}

_TP_ABORT_REASON = {
    1: 'Already in connection',
    2: 'System resources',
    3: 'Timeout',
    4: 'CTS while DT in progress',
    5: 'Max retransmit exceeded',
    6: 'Unexpected DT packet',
    7: 'Bad sequence number',
    8: 'Duplicate sequence number',
    250: 'Other',
    251: 'Other',
    252: 'Other',
    253: 'Other',
    254: 'Other',
    255: 'Other',
}


class J1939_TP_CM_RTS(Packet):
    """J1939 TP Connection Management – Request To Send (RTS).

    Sent before a peer-to-peer multi-packet message to announce the total
    size and packet count.  Uses PGN 0xEC00.
    """
    name = 'J1939_TP_CM_RTS'
    fields_desc = [
        ByteField('ctrl', J1939_TP_CTRL_RTS),  # 16
        LEShortField('total_size', 0),  # total message size (bytes)
        ByteField('num_packets', 0),  # total number of TP.DT packets
        ByteField('max_packets', 0xFF),  # max packets per CTS (0xFF = no limit)
        XLE3BytesField('pgn', 0),  # PGN of the message being transferred
    ]

    def answers(self, other):
        # type: (Packet) -> int
        other_req = other.getlayer(J1939Request)
        if other_req is not None:
            request = other_req.underlayer
            if (isinstance(self.underlayer, J1939) and isinstance(request, J1939) and
                    J1939_GLOBAL_ADDRESS in (self.underlayer.dst, request.dst)):
                return 0
            return int(self.pgn == other_req.req_pgn)
        if getattr(other, "req_pgn", None) is not None:
            return int(self.pgn == other.req_pgn)
        return 0


class J1939_TP_CM_CTS(Packet):
    """J1939 TP Connection Management – Clear To Send (CTS).

    Response to :class:`J1939_TP_CM_RTS`; authorises the sender to transmit
    up to *num_packets* TP.DT packets starting from *next_packet*.
    """
    name = 'J1939_TP_CM_CTS'
    fields_desc = [
        ByteField('ctrl', J1939_TP_CTRL_CTS),  # 17
        ByteField('num_packets', 0),  # number of packets to send now
        ByteField('next_packet', 1),  # next expected sequence number
        ShortField('reserved', 0xFFFF),
        XLE3BytesField('pgn', 0),  # PGN of the message
    ]

    def answers(self, other):
        # type: (Packet) -> int
        other_rts = other.getlayer(J1939_TP_CM_RTS)
        if other_rts is not None:
            return int(self.pgn == other_rts.pgn)
        return 0


class J1939_TP_CM_ACK(Packet):
    """J1939 TP Connection Management – End of Message Acknowledge (EoMAck).

    Sent by the receiver after all TP.DT packets have been received.
    """
    name = 'J1939_TP_CM_ACK'
    fields_desc = [
        ByteField('ctrl', J1939_TP_CTRL_ACK),  # 19
        LEShortField('total_size', 0),  # total message size
        ByteField('num_packets', 0),  # total TP.DT packets received
        ByteField('reserved', 0xFF),
        XLE3BytesField('pgn', 0),  # PGN of the message
    ]


class J1939_TP_CM_BAM(Packet):
    """J1939 TP Connection Management – Broadcast Announce Message (BAM).

    Announces a forthcoming multi-packet broadcast; no CTS handshake is used.
    """
    name = 'J1939_TP_CM_BAM'
    fields_desc = [
        ByteField('ctrl', J1939_TP_CTRL_BAM),  # 32
        LEShortField('total_size', 0),  # total message size (bytes)
        ByteField('num_packets', 0),  # total number of TP.DT packets
        ByteField('reserved', 0xFF),
        XLE3BytesField('pgn', 0),  # PGN of the message
    ]

    def answers(self, other):
        # type: (Packet) -> int
        if (isinstance(self.underlayer, J1939) and
                self.underlayer.dst != J1939_GLOBAL_ADDRESS):
            return 0
        other_req = other.getlayer(J1939Request)
        if other_req is not None:
            return int(self.pgn == other_req.req_pgn)
        if getattr(other, "req_pgn", None) is not None:
            return int(self.pgn == other.req_pgn)
        return 0


class J1939_TP_CM_ABORT(Packet):
    """J1939 TP Connection Management – Connection Abort."""
    name = 'J1939_TP_CM_ABORT'
    fields_desc = [
        ByteField('ctrl', J1939_TP_CTRL_ABORT),  # 255
        ByteField('reason', 0),  # abort reason
        ShortField('reserved', 0xFFFF),
        ByteField('reserved2', 0xFF),
        XLE3BytesField('pgn', 0),  # PGN of the aborted message
    ]

    def answers(self, other):
        # type: (Packet) -> int
        other_rts = other.getlayer(J1939_TP_CM_RTS)
        if other_rts is not None:
            return int(self.pgn == other_rts.pgn)
        other_cts = other.getlayer(J1939_TP_CM_CTS)
        if other_cts is not None:
            return int(self.pgn == other_cts.pgn)
        return 0


class J1939_TP_CM(Packet):
    """J1939 TP Connection Management frame dispatcher.

    Parses a raw 8-byte TP.CM payload and returns the appropriate sub-class.

    Example::

        >>> J1939_TP_CM(bytes([32, 20, 0, 3, 0xFF, 0xCA, 0xFE, 0x00]))
        <J1939_TP_CM_BAM  ctrl=32 total_size=20 num_packets=3 ... >
    """
    name = 'J1939_TP_CM'

    @classmethod
    def dispatch_hook(cls, _pkt=None, *args, **kargs):
        # type: (Optional[bytes], *Any, **Any) -> Type[Packet]
        if _pkt and len(_pkt) >= 1:
            ctrl = _pkt[0]
            if ctrl == J1939_TP_CTRL_RTS:
                return J1939_TP_CM_RTS
            elif ctrl == J1939_TP_CTRL_CTS:
                return J1939_TP_CM_CTS
            elif ctrl == J1939_TP_CTRL_ACK:
                return J1939_TP_CM_ACK
            elif ctrl == J1939_TP_CTRL_BAM:
                return J1939_TP_CM_BAM
            elif ctrl == J1939_TP_CTRL_ABORT:
                return J1939_TP_CM_ABORT
        return cls

    def do_dissect(self, s):
        # type: (bytes) -> bytes
        return s


class J1939_TP_DT(Packet):
    """J1939 TP Data Transfer frame.

    Each TP.DT packet carries up to 7 bytes of payload; the first byte is the
    sequence number (1–255).  Unused bytes are padded with ``0xFF``.
    """
    name = 'J1939_TP_DT'
    fields_desc = [
        ByteField('seq_num', 1),  # sequence number 1-255
        StrFixedLenField('data', b'\xff' * 7, 7),  # 7 data bytes (0xFF = unused)
    ]


J1939_ACK_CTRL = {
    0: 'ACK',
    1: 'NACK',
    2: 'Access Denied',
    3: 'Cannot Respond',
}


class J1939Ack(Packet):
    """J1939 Acknowledgment frame (PGN 0xE800 / 59392; J1939-21 §5.4.4)."""
    name = 'J1939Ack'
    PGN = J1939_PGN_ACK

    fields_desc = [
        ByteEnumField('ctrl', 0, J1939_ACK_CTRL),
        ByteField('group_func', 0xFF),
        ShortField('reserved', 0xFFFF),
        ByteField('address', 0xFF),
        XLE3BytesField('pgn', 0),
    ]

    def pre_dissect(self, s):
        # type: (bytes) -> bytes
        if 4 <= len(s) < 8:
            return s[:1] + b'\xff\xff\xff\xff' + s[1:4]
        if len(s) < 8:
            return s + b'\xff' * (8 - len(s))
        return s

    def answers(self, other):
        # type: (Packet) -> int
        if not isinstance(other, Packet):
            return 0

        other_j = other if isinstance(other, J1939) else other.getlayer(J1939)
        if isinstance(getattr(other, "underlayer", None), Packet):
            outer_j = (
                other.underlayer
                if isinstance(other.underlayer, J1939)
                else other.underlayer.getlayer(J1939)
            )
            if (
                outer_j is not None
                and outer_j.src not in (None, socket.J1939_NO_ADDR, 0xFF)
            ):
                other_j = outer_j

        other_src = (
            other_j.src
            if other_j is not None
            else getattr(other, "src", socket.J1939_NO_ADDR)
        )
        if (
            self.address not in (None, 0xFF)
            and other_src not in (None, socket.J1939_NO_ADDR, 0xFF)
            and self.address != other_src
        ):
            return 0

        target_pgn = None  # type: Optional[int]
        other_req = other.getlayer(J1939Request)
        other_rts = other.getlayer(J1939_TP_CM_RTS)
        if other_req is not None:
            request = other_req.underlayer
            if (isinstance(self.underlayer, J1939) and isinstance(request, J1939) and
                    request.dst == J1939_GLOBAL_ADDRESS):
                return 0
            target_pgn = other_req.req_pgn
        elif other_rts is not None:
            target_pgn = other_rts.pgn
        elif getattr(other, "req_pgn", None) is not None:
            target_pgn = other.req_pgn
        elif other_j is not None and other_j.dst not in (socket.J1939_NO_ADDR, 0xFF):
            target_pgn = other_j.pgn

        if target_pgn is not None and self.pgn == target_pgn:
            return 1
        return 0


bind_layers(J1939, J1939_TP_CM, pgn=0xEC00)
bind_layers(J1939, J1939Ack, pgn=0xE800)


class _J1939DiagBase(Packet):
    fields_desc = [
        StrField("data", b""),
    ]

    def _extract_uds(self):
        # type: () -> Optional[Packet]
        uds = self.getlayer(UDS)
        if uds is not None:
            return uds
        if self.payload and not isinstance(
            self.payload, (conf.raw_layer, conf.padding_layer)
        ):
            if (
                hasattr(self.payload, "service")
                or "UDS" in type(self.payload).__name__
            ):
                return self.payload
            data = bytes(self.payload)
        else:
            data = getattr(self, "data", None)
            if not data and self.payload:
                data = bytes(self.payload)

        if not isinstance(data, (bytes, bytearray)) or not data:
            return None

        if 1 <= data[0] <= 7 and len(data) > 1 and data[0] <= len(data) - 1:
            uds_bytes = data[1:1 + data[0]]
        else:
            uds_bytes = data
        try:
            return UDS(uds_bytes)
        except Exception:
            return None

    def answers(self, other):
        # type: (Packet) -> int
        if not isinstance(other, Packet):
            return 0

        self_j = (
            self.underlayer
            if isinstance(getattr(self, "underlayer", None), J1939)
            else self.getlayer(J1939)
        )
        other_j = (
            other
            if isinstance(other, J1939)
            else (
                other.getlayer(J1939)
                or (
                    other.underlayer
                    if isinstance(getattr(other, "underlayer", None), J1939)
                    else None
                )
            )
        )

        if self_j is not None and other_j is not None:
            self_src = getattr(self_j, "src", socket.J1939_NO_ADDR)
            self_dst = getattr(self_j, "dst", socket.J1939_NO_ADDR)
            other_src = getattr(other_j, "src", socket.J1939_NO_ADDR)
            other_dst = getattr(other_j, "dst", socket.J1939_NO_ADDR)

            # Responses cannot originate from the sender itself (echo/loopback)
            if (
                other_src not in (socket.J1939_NO_ADDR, 0xFF)
                and self_src == other_src
            ):
                return 0

            # Directed request: response must originate from the requested node
            if (
                other_dst not in (socket.J1939_NO_ADDR, 0xFF)
                and self_src not in (socket.J1939_NO_ADDR, 0xFF)
                and self_src != other_dst
            ):
                return 0

            # Verify session return address
            if (
                other_src not in (socket.J1939_NO_ADDR, 0xFF)
                and self_dst not in (socket.J1939_NO_ADDR, 0xFF)
                and self_dst != other_src
            ):
                return 0

        other_req = other.getlayer(J1939Request)
        if other_req is not None:
            if getattr(self, "PGN", None) == J1939_PGN_DIAG_A:
                return int(
                    other_req.req_pgn in (J1939_PGN_DIAG_A, J1939_PGN_DIAG_B)
                )
            return int(other_req.req_pgn == getattr(self, "PGN", None))

        other_diag = (
            other
            if isinstance(other, _J1939DiagBase)
            else (
                other.getlayer(_J1939DiagBase)
                or other.getlayer(J1939DiagA)
                or other.getlayer(J1939DiagB)
            )
        )
        other_uds = None
        if other_diag is not None:
            other_uds = (
                other_diag._extract_uds()
                if hasattr(other_diag, "_extract_uds")
                else None
            )
            if other_uds is None and hasattr(other_diag, "getlayer"):
                other_uds = other_diag.getlayer(UDS)
        elif other_j is not None and other_j.pgn in (
            J1939_PGN_DIAG_A, J1939_PGN_DIAG_B
        ):
            j_data = getattr(other_j, "data", None) or (
                bytes(other_j.payload) if other_j.payload else b""
            )
            if j_data:
                if (
                    1 <= j_data[0] <= 7
                    and len(j_data) > 1
                    and j_data[0] <= len(j_data) - 1
                ):
                    uds_bytes = j_data[1:1 + j_data[0]]
                else:
                    uds_bytes = j_data
                try:
                    other_uds = UDS(uds_bytes)
                except Exception:
                    other_uds = None
        else:
            other_uds = other.getlayer(UDS)

        if other_diag is not None or other_uds is not None:
            self_uds = self._extract_uds()
            if self_uds is not None and other_uds is not None:
                return int(bool(self_uds.answers(other_uds)))
            self_data = (
                self.data
                if isinstance(getattr(self, "data", None), (bytes, bytearray))
                else (bytes(self.payload) if self.payload else b"")
            )
            other_data = (
                getattr(other_diag, "data", None)
                if other_diag is not None
                else getattr(other_j, "data", None)
            ) or b""
            return int(not self_data and not other_data)

        other_j = other if isinstance(other, J1939) else other.getlayer(J1939)
        if other_j is not None and other_j.pgn in (
            J1939_PGN_DIAG_A, J1939_PGN_DIAG_B
        ):
            return 1

        return 0


class J1939DiagA(_J1939DiagBase):
    """J1939 Diagnostic A – Physical Diagnostic (PGN 0xDA00 = 55808)."""
    name = "J1939DiagA"
    PGN = J1939_PGN_DIAG_A


class J1939DiagB(_J1939DiagBase):
    """J1939 Diagnostic B – Functional Diagnostic (PGN 0xDB00 = 56064)."""
    name = "J1939DiagB"
    PGN = J1939_PGN_DIAG_B


bind_layers(J1939, J1939DiagA, pgn=J1939_PGN_DIAG_A)
bind_layers(J1939, J1939DiagB, pgn=J1939_PGN_DIAG_B)


# ---------------------------------------------------------------------------
# NativeJ1939Socket
# ---------------------------------------------------------------------------

class NativeJ1939Socket(SuperSocket):
    """Linux kernel J1939 socket (``PF_CAN / SOCK_DGRAM / CAN_J1939``).

    The kernel J1939 stack handles transport-protocol framing automatically:
    messages larger than 8 bytes are fragmented / reassembled transparently,
    and the application deals only with complete J1939 messages.

    .. note:: Design – why not inherit from ``NativeCANSocket``?

        :class:`~scapy.contrib.cansocket_native.NativeCANSocket` uses
        ``SOCK_RAW / CAN_RAW``, while this class uses
        ``SOCK_DGRAM / CAN_J1939``.  The socket type, protocol, ``send()``
        logic (``sendto`` with 4-tuple destination vs plain ``send``),
        ``recv()`` logic (``recvmsg`` for J1939 ancillary data vs raw bytes
        + byte-order swap), and address binding API are all fundamentally
        different.  Inheriting from ``NativeCANSocket`` would override or
        bypass every method, making the hierarchy misleading rather than
        helpful.

    :param channel:   CAN interface name (default: ``can0``)
    :param src_name:  64-bit J1939 NAME of this node (0 = no name)
    :param src_addr:  Source address to bind to (:data:`socket.J1939_NO_ADDR` for
                      promiscuous reception of all addresses)
    :param pgn:       PGN to bind to (:data:`socket.J1939_NO_PGN` for all PGNs)
    :param promisc:   Enable promiscuous mode – receive all J1939 messages on
                      the interface regardless of destination address
    :param filters:   Optional list of ``j1939_filter`` dicts; each may
                      contain the keys ``name``, ``name_mask``, ``pgn``,
                      ``pgn_mask``, ``addr``, ``addr_mask``
    :param basecls:   Packet class used to wrap received payloads
                      (default: :class:`J1939`)

    Example – sniff all J1939 traffic on *vcan0*::

        >>> sock = NativeJ1939Socket("vcan0", promisc=True)
        >>> pkt = sock.recv()
        >>> print(pkt.pgn, pkt.src, pkt.data)

    Example – send a J1939 message::

        >>> sock = NativeJ1939Socket("vcan0", src_addr=0x00)
        >>> sock.send(J1939(data=b'\\x01\\x02', pgn=0xFECA, dst=0xFF))
    """

    desc = "read/write J1939 messages using Linux kernel PF_CAN/CAN_J1939 sockets"

    # struct j1939_filter: name(Q=8) name_mask(Q=8) pgn(I=4) pgn_mask(I=4) addr(B=1) addr_mask(B=1)  # noqa: E501
    # Packed size of the 6 fields = 8+8+4+4+1+1 = 26 bytes.
    # sizeof(struct j1939_filter) = 32 bytes on 64-bit Linux: the compiler adds 6 bytes of  # noqa: E501
    # trailing padding so that the struct size is a multiple of the largest member alignment  # noqa: E501
    # (__u64, 8 bytes).  The padding must be included when passing an array to setsockopt(2).  # noqa: E501
    _J1939_FILTER_FMT = "=QQIIBB"
    _J1939_FILTER_PAD = b'\x00' * 6  # 6 bytes padding to reach 32-byte alignment

    def __init__(
            self,
            channel=None,  # type: Optional[str]
            src_name=socket.J1939_NO_NAME,  # type: int
            src_addr=socket.J1939_NO_ADDR,  # type: int
            pgn=socket.J1939_NO_PGN,  # type: int
            promisc=True,  # type: bool
            filters=None,  # type: Optional[List[Dict[str, int]]]
            basecls=J1939,  # type: Type[Packet]
            **kwargs  # type: Any
    ):
        # type: (...) -> None
        self.channel = channel or conf.contribs['J1939']['channel']
        self.src_name = src_name
        self.src_addr = src_addr
        self.pgn = pgn
        self.basecls = basecls

        self.ins = socket.socket(
            socket.PF_CAN, socket.SOCK_DGRAM, socket.CAN_J1939
        )

        if promisc:
            try:
                self.ins.setsockopt(
                    socket.SOL_CAN_J1939,
                    socket.SO_J1939_PROMISC,
                    struct.pack('i', 1),
                )
            except OSError as exc:
                raise Scapy_Exception(
                    "Could not enable J1939 promiscuous mode: %s" % exc
                )

        # Allow sending and receiving broadcast (global address 0xFF / socket.J1939_NO_ADDR).  # noqa: E501
        # The Linux kernel J1939 stack refuses sendto() calls with addr=socket.J1939_NO_ADDR  # noqa: E501
        # unless SO_BROADCAST is set, returning EACCES.
        try:
            self.ins.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_BROADCAST,
                struct.pack('i', 1),
            )
        except OSError as exc:
            raise Scapy_Exception(
                "Could not enable SO_BROADCAST on J1939 socket: %s" % exc
            )

        # Enable ancillary data so we can read destination address and priority
        try:
            self.ins.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
            self.auxdata_available = True
        except OSError:
            self.auxdata_available = False
            log_runtime.info("SO_TIMESTAMPNS not supported on this kernel")

        if filters is not None:
            self._set_filters(filters)

        self.ins.bind((self.channel, src_name, pgn, src_addr))
        self.outs = self.ins

    def _set_filters(self, filters):
        # type: (List[Dict[str, int]]) -> None
        """Apply a list of J1939 filters to the socket.

        Each filter dict may contain any of:
        ``name``, ``name_mask``, ``pgn``, ``pgn_mask``, ``addr``, ``addr_mask``.
        """
        packed = b''
        for f in filters:
            packed += struct.pack(
                self._J1939_FILTER_FMT,
                f.get('name', socket.J1939_NO_NAME),
                f.get('name_mask', socket.J1939_NO_NAME),
                f.get('pgn', socket.J1939_NO_PGN),
                f.get('pgn_mask', socket.J1939_NO_PGN),
                f.get('addr', socket.J1939_NO_ADDR),
                f.get('addr_mask', socket.J1939_NO_ADDR),
            ) + self._J1939_FILTER_PAD
        try:
            self.ins.setsockopt(socket.SOL_CAN_J1939, socket.SO_J1939_FILTER, packed)
        except OSError as exc:
            raise Scapy_Exception(
                "Could not set J1939 filter: %s" % exc
            )

    def recv_raw(self, x=4096):
        # type: (int) -> Tuple[Optional[Type[Packet]], Optional[bytes], Optional[float]]
        """Returns a tuple ``(cls, pkt_data, timestamp)``.

        .. note::
            The returned *pkt_data* is only the raw J1939 payload bytes.
            Addressing metadata (PGN, source/destination address, priority) is
            unavailable through this low-level interface; use :meth:`recv`
            instead to obtain a fully populated :class:`J1939` packet.
        """
        try:
            pkt_data = self.ins.recv(x)
        except BlockingIOError:
            log_j1939.warning('Captured no data, socket in non-blocking mode.')
            return None, None, None
        except socket.timeout:
            log_j1939.warning('Captured no data, socket read timed out.')
            return None, None, None
        except OSError as exc:
            log_j1939.warning('Captured no data: %s', exc)
            return None, None, None

        return self.basecls, pkt_data, None

    def recv(self, x=4096, **kwargs):
        # type: (int, **Any) -> Optional[Packet]
        """Receive one J1939 message, including addressing metadata.

        Returns a :attr:`basecls` instance (default: :class:`J1939`) with
        ``priority``, ``pgn``, ``src``, and ``dst`` populated from the kernel.
        """
        try:
            data, ancdata, _flags, addr = self.ins.recvmsg(x, 256)
        except BlockingIOError:
            log_j1939.warning('Captured no data, socket in non-blocking mode.')
            return None
        except socket.timeout:
            log_j1939.warning('Captured no data, socket read timed out.')
            return None
        except OSError as exc:
            log_j1939.warning('Captured no data: %s', exc)
            return None

        # addr = (iface_name, name, pgn, src_addr)
        _iface, _src_name, src_pgn, src_addr = addr

        dst_addr = socket.J1939_NO_ADDR
        priority = 6
        ts = None

        for cmsg_level, cmsg_type, cmsg_data in ancdata:
            if cmsg_level == socket.SOL_CAN_J1939:
                if cmsg_type == socket.SCM_J1939_DEST_ADDR:
                    if cmsg_data:
                        dst_addr = struct.unpack('B', cmsg_data[:1])[0]
                elif cmsg_type == socket.SCM_J1939_PRIO:
                    if cmsg_data:
                        priority = struct.unpack('B', cmsg_data[:1])[0]

        if ts is None:
            ts = time.time()

        try:
            pkt = self.basecls(
                data,
                priority=priority,
                pgn=src_pgn,
                src=src_addr,
                dst=dst_addr,
            )
        except Exception:
            pkt = self.basecls(data)

        pkt.time = ts
        return pkt

    def send(self, x):
        # type: (Packet) -> int
        """Send a J1939 message.

        If *x* is a :class:`J1939` packet, the ``pgn``, ``dst``, and
        ``priority`` attributes are used.  For other packet types the raw bytes
        are sent to the socket's default destination.
        """
        if x is None:
            return 0

        try:
            x.sent_time = time.time()
        except AttributeError:
            pass

        # Extract payload bytes
        if isinstance(x, J1939):
            data = raw(x)
            dst_pgn = x.pgn if x.pgn != 0 else socket.J1939_NO_PGN
            dst_addr = x.dst
            priority = x.priority
        else:
            data = raw(x)
            dst_pgn = getattr(x, "PGN", getattr(x, "pgn", socket.J1939_NO_PGN))
            if dst_pgn == 0:
                dst_pgn = socket.J1939_NO_PGN
            dst_addr = getattr(x, "dst", socket.J1939_NO_ADDR)
            priority = getattr(x, "priority", 6)

        # Set per-message priority
        try:
            self.outs.setsockopt(
                socket.SOL_CAN_J1939,
                socket.SO_J1939_SEND_PRIO,
                struct.pack('i', priority),
            )
        except OSError:
            pass  # not critical

        dst = (self.channel, socket.J1939_NO_NAME, dst_pgn, dst_addr)
        try:
            return self.outs.sendto(data, dst)
        except OSError as exc:
            log_j1939.error("Failed to send J1939 packet: %s", exc)
            return 0


# ---------------------------------------------------------------------------
# J1939 Soft Socket
# ---------------------------------------------------------------------------
# Implements the SAE J1939 Transport Protocol (segmentation and reassembly)
# entirely in Python over any CANSocket, without requiring the Linux kernel
# CAN_J1939 socket module.  The design mirrors ISOTPSoftSocket from
# scapy.contrib.isotp.isotp_soft_socket.

# J1939-21 transport-protocol timing constants (seconds)
_J1939_TP_BAM_DELAY = 0.050  # minimum inter-packet gap for BAM sender (50 ms)
_J1939_TP_T1 = 0.750  # receiver timeout for first DT after BAM/RTS
_J1939_TP_T2 = 1.250  # receiver timeout between consecutive DT frames
_J1939_TP_T3 = 1.250  # sender timeout waiting for CTS after RTS/block
_J1939_TP_T4 = 1.050  # sender timeout waiting for End-of-Message ACK

# On slow serial interfaces (slcan) the OS serial buffer may hold hundreds of
# background CAN frames that the mux must drain before the TP.DT frames
# arrive.  When the inactivity timer fires, the handler checks the total
# elapsed time; if it is below _J1939_TP_T2 × _J1939_TP_DT_TIMEOUT_EXTENSION
# (i.e. 1.25 s × 10 = 12.5 s), the timer is re-armed and the session
# continues.  Only after that wall-clock ceiling is exceeded is the transfer
# declared timed-out.
_J1939_TP_DT_TIMEOUT_EXTENSION = 10

# Maximum payload / per-frame data constants
_J1939_TP_DT_DATA = 7  # usable data bytes per TP.DT packet
_J1939_TP_MAX_PACKETS = 255  # sequence numbers are a single byte
_J1939_TP_MAX_DATA = 1785  # maximum J1939 TP payload (255 × 7 bytes)

# A node may run one TP session per (source address, destination address)
# pair, so several ECUs can be received at once.  The cap only exists to
# bound memory on a hostile bus.
_J1939_MAX_RX_SESSIONS = 16

# J1939-21 connection abort reasons
_J1939_ABORT_IN_SESSION = 1  # already in a connection-managed session
_J1939_ABORT_RESOURCES = 2  # system resources needed for another task
_J1939_ABORT_TIMEOUT = 3  # a timeout occurred
_J1939_ABORT_BAD_SEQ = 7  # bad sequence number
_J1939_ABORT_OTHER = 250  # any other reason

# Internal TX state codes
_J1939_TX_IDLE = 0
_J1939_TX_BAM = 1  # BAM TP.DT frames are being sent
_J1939_TX_RTS_WAIT_CTS = 2  # RTS sent; waiting for CTS
_J1939_TX_RTS_SENDING = 3  # CTS received; sending TP.DT block


class _J1939_RXSession(object):
    """One TP reception in progress.

    J1939-21 allows a node to run one session per (source address,
    destination address) pair, so sessions are keyed by that pair: several
    ECUs may broadcast at the same time, which is the normal state of a
    busy bus.
    """

    __slots__ = ['sa', 'dst', 'pgn', 'total', 'npkts', 'is_bam', 'ts',
                 'priority', 'buf', 'seq', 'block_end', 'block_size',
                 'start_time', 'timeout_handle']

    def __init__(self, sa, dst, pgn, total, npkts, is_bam, ts, priority=6):
        # type: (int, int, int, int, int, bool, Union[float, EDecimal], int) -> None  # noqa: E501
        self.sa = sa
        self.dst = dst
        self.pgn = pgn
        self.total = total
        self.npkts = npkts
        self.is_bam = is_bam
        self.ts = ts
        self.priority = priority
        self.buf = bytearray()
        self.seq = 1  # next expected TP.DT sequence number
        # Last sequence number the peer is currently allowed to send. For a
        # BAM the whole message is authorised; for RTS/CTS it is the end of
        # the block named by our most recent CTS.
        self.block_end = npkts
        # Packets per CTS, bounded by the max_packets the sender announced.
        self.block_size = npkts
        self.start_time = time.monotonic()
        self.timeout_handle = None  # type: Optional[Any]

    @property
    def key(self):
        # type: () -> Tuple[int, int]
        return self.sa, self.dst


class J1939TPImplementation:
    """Software implementation of the SAE J1939 Transport Protocol state machine.

    All state is stored here so that the garbage collector can reclaim a
    :class:`J1939SoftSocket` even while the background
    :class:`~scapy.contrib.isotp.isotp_soft_socket.TimeoutScheduler` thread
    holds a reference to this object.

    :param can_socket: a :class:`~scapy.contrib.cansocket.CANSocket` used for
                       raw CAN I/O
    :param src_addr:   this node's J1939 source address (0x00–0xFD)
    :param listen_only: when ``True`` the implementation never sends CTS, ACK,
                        or ABORT frames, allowing passive monitoring of TP
                        sessions without influencing the bus.  Received payloads
                        are still reassembled and delivered via :meth:`recv`.
    :param pgn_filter: when not :data:`socket.J1939_NO_PGN`, only messages
                       whose PGN matches this value are delivered.
                       :data:`socket.J1939_NO_PGN` (the default) accepts all
                       PGNs, matching :class:`NativeJ1939Socket`.
    :param basecls: packet class used for delivered messages, defaulting to
                    :class:`J1939`

    Receptions are tracked per (source address, destination) pair, so
    several ECUs may transfer at the same time, up to
    :data:`_J1939_MAX_RX_SESSIONS`.
    """

    def __init__(
            self,
            can_socket,  # type: "CANSocket"
            src_addr,  # type: int
            listen_only=False,  # type: bool
            pgn_filter=socket.J1939_NO_PGN,  # type: int
            basecls=None,  # type: Optional[Type[Packet]]
            promisc=False,  # type: bool
            include_tp_cm=False,  # type: bool
    ):

        # type: (...) -> None
        from scapy.contrib.isotp.isotp_soft_socket import TimeoutScheduler
        self._TimeoutScheduler = TimeoutScheduler

        self.can_socket = can_socket
        self.src_addr = src_addr
        self.listen_only = listen_only
        self.pgn_filter = pgn_filter
        self.basecls = basecls or J1939  # type: Type[Packet]
        self.promisc = promisc
        self.include_tp_cm = include_tp_cm
        self.closed = False
        self.closing = False
        self.rx_tx_poll_rate = 0.005

        # ── receive path ──────────────────────────────────────────────────────

        # In-progress receptions, keyed by (source address, destination).
        self.rx_sessions = {}  # type: Dict[Tuple[int, int], _J1939_RXSession]

        # Delivered received messages: each item is (J1939, timestamp)
        self.rx_queue = ObjectPipe()  # type: ignore

        # ── transmit path ─────────────────────────────────────────────────────
        self.tx_state = _J1939_TX_IDLE  # type: int
        self.tx_buf = None  # type: Optional[bytes]
        self.tx_pgn = 0
        self.tx_dst = socket.J1939_NO_ADDR
        self.tx_priority = 6
        self.tx_npkts = 0  # total TP.DT packets to send
        self.tx_seq = 1  # next TP.DT sequence number to send
        self.tx_peer_sa = socket.J1939_NO_ADDR  # peer SA for RTS/CTS sessions
        self.tx_timeout_handle = None  # type: Optional[Any]
        self.tx_dispatching = False  # type: bool

        # Enqueued outgoing messages: each item is a J1939 packet
        self.tx_queue = ObjectPipe()  # type: ignore

        # Drain frames that accumulated in the CAN adapter's hardware RX
        # buffer while no soft socket was active.  USB adapters (candle,
        # cantact) have small hardware buffers; if background traffic fills
        # them before can_recv starts polling, the next ECU response may be
        # dropped by the adapter.
        try:
            self.can_socket.select([self.can_socket], 0)
        except Exception:
            log_j1939.debug("Exception during J1939 socket drain select",
                            exc_info=True)

        # ── background polling ────────────────────────────────────────────────
        self.rx_handle = TimeoutScheduler.schedule(0, self.can_recv)
        self.tx_handle = TimeoutScheduler.schedule(0, self._tx_poll)

    # ── lifecycle ─────────────────────────────────────────────────────────────

    def __del__(self):
        # type: () -> None
        # Never drain from the garbage collector: a pending BAM can take
        # seconds, and __del__ may run at interpreter shutdown.
        self.close(timeout=0)

    @staticmethod
    def _cancel(handle):
        # type: (Optional[Any]) -> None
        """Cancel a scheduled timeout, tolerating one that already fired.

        :class:`~scapy.contrib.isotp.isotp_soft_socket.TimeoutScheduler`
        raises once a timeout has run or been cancelled, and that is a
        normal race here: a timer can fire while the state machine is
        deciding to drop it.
        """
        if handle is None:
            return
        try:
            handle.cancel()
        except Scapy_Exception as e:
            log_j1939.debug("J1939 TP: timer already gone: %s", e)

    def _send_abort(self, dst_sa, reason, pgn):
        # type: (int, int, int) -> None
        """Tell *dst_sa* that a connection-managed session is over."""
        self._can_send_tp_cm(
            dst_sa=dst_sa,
            data=bytes(J1939_TP_CM_ABORT(reason=reason, pgn=pgn)),
        )

    def drain_timeout(self):
        # type: () -> float
        """Time a pending transmission still needs, as a close() budget.

        A BAM is paced at :data:`_J1939_TP_BAM_DELAY` per packet, so a full
        1785-byte message legitimately takes 12.75 s; an RTS/CTS session is
        bounded by its own timeouts.
        """
        pending = max(self.tx_npkts - self.tx_seq + 1, 0)
        return max(pending * _J1939_TP_BAM_DELAY + 0.5,
                   _J1939_TP_T3 + _J1939_TP_T4)

    def close(self, timeout=None):
        # type: (Optional[float]) -> None
        """Stop the state machine.

        :param timeout: how long to let a transmission in progress finish.
                        ``None`` derives a budget from what is still queued,
                        so that a large BAM is not truncated; ``0`` shuts
                        down at once.
        """
        if self.closed or self.closing:
            return
        self.closing = True
        # Wait for any in-progress TX to drain before shutting down.
        # This ensures that a send() followed immediately by close() (e.g.
        # inside a ``with`` statement) still delivers every queued message.
        # New sends are rejected while closing so the drain budget cannot
        # be extended by work that did not exist when shutdown started.
        derived = timeout is None
        if timeout is None:
            timeout = self.drain_timeout()
        deadline = time.monotonic() + timeout
        hard_deadline = time.monotonic() + max(timeout * 3, 10.0)
        while time.monotonic() < min(deadline, hard_deadline):
            tx_pending = bool(select_objects([self.tx_queue], 0))
            if (self.tx_state == _J1939_TX_IDLE and
                    not tx_pending and
                    not self.tx_dispatching):
                break
            if derived and (self.tx_state != _J1939_TX_IDLE or
                            tx_pending or self.tx_dispatching):
                # A message that was still queued when close() was called
                # gets its own budget once it starts.
                deadline = max(deadline,
                               time.monotonic() + self.drain_timeout())
            time.sleep(0.005)
        self.closed = True
        # Brief pause so any in-flight scheduler callback sees the flag.
        time.sleep(0.005)

        handles = [self.rx_handle, self.tx_handle, self.tx_timeout_handle]
        handles += [s.timeout_handle for s in self.rx_sessions.values()]
        self.rx_sessions.clear()
        for handle in handles:
            self._cancel(handle)

        # Final drain: move frames from the CAN adapter's hardware buffer
        # into the SocketWrapper software queue so the next soft-socket
        # session can consume them instead of overflowing the adapter FIFO.
        try:
            self.can_socket.select([self.can_socket], 0)
        except Exception:
            log_j1939.debug("Exception during J1939 socket drain select",
                            exc_info=True)

        try:
            self.rx_queue.close()
        except Exception as e:
            log_runtime.debug(str(e))
        try:
            self.tx_queue.close()
        except Exception as e:
            log_runtime.debug(str(e))

    # ── CAN receive loop ─────────────────────────────────────────────────────

    def _can_socket_gone(self):
        # type: () -> bool
        """Close ourselves if the CAN socket underneath has gone away.

        Without this the receive pump would simply stop rescheduling and a
        caller blocked in recv() would wait forever on a socket that still
        looks open.
        """
        if not self.can_socket.closed:
            return False
        log_j1939.warning(
            "J1939 TP: underlying CAN socket closed, closing socket")
        self.close(timeout=0)
        return True

    def can_recv(self):
        # type: () -> None
        # Keep receiving while close() is draining an in-flight TX session.
        # For RTS/CTS, CTS/ACK frames must still be processed after
        # self.closing is set, otherwise TX can time out spuriously.
        if self.closed or self._can_socket_gone():
            return
        try:
            while self.can_socket.select([self.can_socket], 0):
                if self.closed:
                    break
                pkt = self.can_socket.recv()
                if pkt:
                    self.on_can_recv(pkt)
                else:
                    break
        except Exception:
            if not self.closed:
                log_j1939.warning(
                    "J1939TPImplementation.can_recv error: %s",
                    traceback.format_exc())

        if self.closed or self._can_socket_gone():
            return
        # Zero-delay polling while segmented RX or directed TX is active so
        # slow serial/slcan multiplexers do not add backlog latency between
        # TP frames.  BAM TX does not force fast receive polling.
        active = (
            bool(self.rx_sessions) or
            self.tx_state in (_J1939_TX_RTS_WAIT_CTS, _J1939_TX_RTS_SENDING)
        )
        poll_time = 0.0 if active else self.rx_tx_poll_rate
        self.rx_handle = self._TimeoutScheduler.schedule(
            poll_time, self.can_recv)

    def on_can_recv(self, pkt):
        # type: (Packet) -> None
        """Decode *pkt* as a :class:`J1939_CAN` frame and route it."""
        try:
            j = J1939_CAN.from_can(pkt)
            if not j.time:
                j.time = time.time()
        except Exception:
            return

        pf = j.pdu_format
        ps = j.pdu_specific
        sa = j.src

        # Ignore frames sent by this node (CAN loopback echo guard).
        if sa == self.src_addr:
            return

        # ── TP.CM (PF = 0xEC) ────────────────────────────────────────────────
        if pf == (J1939_PGN_TP_CM >> 8):  # 0xEC
            # Destination rules differ per control command; validate in
            # _on_tp_cm rather than accepting every TP.CM to us or broadcast.
            self._on_tp_cm(j)
            return

        # ── TP.DT (PF = 0xEB) ────────────────────────────────────────────────
        if pf == (J1939_PGN_TP_DT >> 8):  # 0xEB
            if (not self.promisc and ps != self.src_addr and
                    ps != socket.J1939_NO_ADDR):
                return
            self._on_tp_dt(j)
            return

        # ── Short (≤ 8-byte) data frame ──────────────────────────────────────
        # PDU1: ps is the destination address.  PDU2: always broadcast.
        if pf <= J1939_PDU1_MAX_PF:
            if not self.promisc and ps != self.src_addr and ps != socket.J1939_NO_ADDR:
                return
        self._on_short_frame(j)

    # ── RX frame handlers ────────────────────────────────────────────────────

    def _on_short_frame(self, j):
        # type: (J1939_CAN) -> None
        data = bytes(j.data)
        if self.pgn_filter != socket.J1939_NO_PGN and j.pgn != self.pgn_filter:
            return
        msg = self.basecls(data, pgn=j.pgn, src=j.src, dst=j.dst,
                           priority=j.priority)
        self.rx_queue.send((msg, j.time))

    def _on_tp_cm(self, j):
        # type: (J1939_CAN) -> None
        data = bytes(j.data)
        if not data:
            return
        ctrl = data[0]
        sa = j.src
        ts = j.time

        if ctrl == J1939_TP_CTRL_BAM:
            # BAM is broadcast-only; a unicast BAM is malformed.
            if j.dst != socket.J1939_NO_ADDR:
                return
            if len(data) < 8:
                return
            bam = J1939_TP_CM_BAM(data)
            if self.pgn_filter != socket.J1939_NO_PGN and bam.pgn != self.pgn_filter:
                return
            self._rx_start(sa=sa, pgn=bam.pgn, dst=socket.J1939_NO_ADDR,
                           total=bam.total_size, npkts=bam.num_packets,
                           max_packets=bam.num_packets, is_bam=True, ts=ts,
                           priority=j.priority)
            if self.include_tp_cm:
                msg = self.basecls(data, pgn=j.pgn, src=j.src, dst=j.dst,
                                   priority=j.priority)
                self.rx_queue.send((msg, j.time))

        elif ctrl == J1939_TP_CTRL_RTS:

            # RTS is directed; broadcast RTS must not start a session or CTS.
            if j.dst == socket.J1939_NO_ADDR or (
                    j.dst != self.src_addr and not self.promisc):
                return
            if len(data) < 8:
                return
            rts = J1939_TP_CM_RTS(data)
            if self.pgn_filter != socket.J1939_NO_PGN and rts.pgn != self.pgn_filter:
                return
            self._rx_start(sa=sa, pgn=rts.pgn, dst=j.dst,
                           total=rts.total_size, npkts=rts.num_packets,
                           max_packets=rts.max_packets, is_bam=False, ts=ts,
                           priority=j.priority)
            if self.include_tp_cm:
                msg = self.basecls(data, pgn=j.pgn, src=j.src, dst=j.dst,
                                   priority=j.priority)
                self.rx_queue.send((msg, j.time))

        elif ctrl == J1939_TP_CTRL_CTS:
            if j.dst != self.src_addr:
                return
            if len(data) < 8:
                return
            cts = J1939_TP_CM_CTS(data)
            if (self.tx_state == _J1939_TX_RTS_WAIT_CTS and
                    sa == self.tx_peer_sa and cts.pgn == self.tx_pgn):
                self._tx_handle_cts(cts)
            elif self.include_tp_cm and (
                    self.pgn_filter == socket.J1939_NO_PGN or
                    cts.pgn == self.pgn_filter):
                msg = self.basecls(data, pgn=j.pgn, src=j.src, dst=j.dst,
                                   priority=j.priority)
                self.rx_queue.send((msg, j.time))

        elif ctrl == J1939_TP_CTRL_ACK:
            if j.dst != self.src_addr:
                return
            if len(data) < 8:
                return
            ack = J1939_TP_CM_ACK(data)
            # EOM ACK completes the transfer only after every DT has been
            # handed to the CAN layer.  Size and packet-count checks reject
            # a stale same-PGN ACK from an earlier session.
            if (self.tx_state == _J1939_TX_RTS_WAIT_CTS and
                    self.tx_seq > self.tx_npkts and
                    self.tx_buf is not None and
                    sa == self.tx_peer_sa and
                    ack.pgn == self.tx_pgn and
                    ack.total_size == len(self.tx_buf) and
                    ack.num_packets == self.tx_npkts):
                self._tx_reset()

        elif ctrl == J1939_TP_CTRL_ABORT:
            if j.dst != self.src_addr:
                return
            abort = J1939_TP_CM_ABORT(data) if len(data) >= 8 else None
            aborted = False
            # Only the peer of a session actually in progress may abort it,
            # and only for the PGN being transferred: an address left over
            # from an earlier session must not tear down the current one.
            if (self.tx_state != _J1939_TX_IDLE and sa == self.tx_peer_sa and
                    abort is not None and abort.pgn == self.tx_pgn):
                log_j1939.warning(
                    "J1939 TP: TX session aborted by peer (reason %d)",
                    abort.reason)
                self._tx_reset()
                aborted = True
            # A peer may equally abort a reception it started.
            session = self.rx_sessions.get((sa, self.src_addr))
            if session is not None and abort is not None and \
                    abort.pgn == session.pgn:
                self._rx_drop(session, "aborted by peer")
                aborted = True
            if (not aborted and self.include_tp_cm and abort is not None and
                    (self.pgn_filter == socket.J1939_NO_PGN or
                     abort.pgn == self.pgn_filter)):
                msg = self.basecls(data, pgn=j.pgn, src=j.src, dst=j.dst,
                                   priority=j.priority)
                self.rx_queue.send((msg, j.time))

    def _on_tp_dt(self, j):

        # type: (J1939_CAN) -> None
        sa = j.src
        session = self.rx_sessions.get((sa, j.pdu_specific))
        if session is None:
            return
        data = bytes(j.data)
        if len(data) < 8:
            return

        dt = J1939_TP_DT(data)
        seq = dt.seq_num
        if seq != session.seq:
            log_j1939.warning(
                "J1939 TP: bad DT seq %d (expected %d)", seq, session.seq)
            self._rx_abort(session, _J1939_ABORT_BAD_SEQ)
            return

        session.buf.extend(dt.data)
        session.seq += 1
        self._rx_cancel_timer(session)

        if seq >= session.npkts:
            # All packets received – finalise the message.
            payload = bytes(session.buf[:session.total])
            if (not session.is_bam and not self.listen_only and
                    session.dst == self.src_addr):
                self._can_send_tp_cm(
                    dst_sa=sa,
                    data=bytes(J1939_TP_CM_ACK(
                        total_size=session.total,
                        num_packets=session.npkts,
                        pgn=session.pgn,
                    )),
                )
            msg = self.basecls(payload,
                               pgn=session.pgn, src=session.sa,
                               dst=session.dst, priority=session.priority)
            self.rx_queue.send((msg, session.ts))
            self._rx_forget(session)
            return

        if seq >= session.block_end and not session.is_bam:
            # The block we authorised is complete: authorise the next one.
            self._rx_send_cts(session)
        self._rx_arm_timer(session, _J1939_TP_T2)

    # ── RX session helpers ────────────────────────────────────────────────────

    def _rx_start(self, sa, pgn, dst, total, npkts, max_packets, is_bam, ts,
                  priority=6):
        # type: (int, int, int, int, int, int, bool, Union[float, EDecimal], int) -> None  # noqa: E501
        """Open a reception for *sa*, replacing any session that peer had."""
        # An announcement that cannot describe a real message is refused
        # rather than turned into an empty or truncated delivery. J1939-21
        # fixes the packet count at ceil(size / 7), so anything else is
        # either malformed or an attempt to hold a session slot open.
        if not 1 <= npkts <= _J1939_TP_MAX_PACKETS or \
                not 1 <= total <= _J1939_TP_MAX_DATA or \
                npkts != (total + _J1939_TP_DT_DATA - 1) // _J1939_TP_DT_DATA:
            self._rx_refuse(
                sa, pgn, dst, is_bam, _J1939_ABORT_OTHER,
                "total_size=%d and num_packets=%d disagree" % (total, npkts))
            return

        old = self.rx_sessions.get((sa, dst))
        if old is not None:
            if not is_bam and old.pgn != pgn:
                # J1939-21: a peer gets one connection with us at a time, so
                # a request for a second PGN is refused and the transfer
                # already running is kept.
                self._rx_refuse(
                    sa, pgn, dst, is_bam, _J1939_ABORT_IN_SESSION,
                    "already in a session for PGN 0x%05X" % old.pgn)
                return
            log_j1939.debug(
                "J1939 TP: SA=0x%02X restarts its session", sa)
            self._rx_forget(old)
        elif len(self.rx_sessions) >= _J1939_MAX_RX_SESSIONS:
            self._rx_refuse(
                sa, pgn, dst, is_bam, _J1939_ABORT_RESOURCES,
                "%d sessions already open" % len(self.rx_sessions))
            return

        session = _J1939_RXSession(
            sa, dst, pgn, total, npkts, is_bam, ts, priority=priority)
        self.rx_sessions[session.key] = session
        if not is_bam:
            # J1939-21 flow control: never authorise more packets in one
            # block than the sender said it can send.
            session.block_size = min(max_packets or npkts, npkts)
            self._rx_send_cts(session)
        self._rx_arm_timer(session, _J1939_TP_T1)

    def _rx_refuse(self, sa, pgn, dst, is_bam, reason, why):
        # type: (int, int, int, bool, int, str) -> None
        """Turn down a reception, telling the peer when the protocol allows.

        A broadcast has nobody to answer, so a BAM is only dropped.
        """
        log_j1939.warning("J1939 TP: refusing SA=0x%02X: %s", sa, why)
        if not is_bam and not self.listen_only and dst == self.src_addr:
            self._send_abort(sa, reason, pgn)

    def _rx_send_cts(self, session):
        # type: (_J1939_RXSession) -> None
        """Authorise the next block of TP.DT packets."""
        remaining = session.npkts - session.seq + 1
        count = min(remaining, session.block_size)
        if count <= 0:
            return
        session.block_end = session.seq + count - 1
        if self.listen_only or session.dst != self.src_addr:
            # Passive monitoring: say nothing, but still accept whatever the
            # sender chooses to send.
            session.block_end = session.npkts
            return
        self._can_send_tp_cm(
            dst_sa=session.sa,
            data=bytes(J1939_TP_CM_CTS(
                num_packets=count,
                next_packet=session.seq,
                pgn=session.pgn,
            )),
        )

    def _rx_cancel_timer(self, session):
        # type: (_J1939_RXSession) -> None
        self._cancel(session.timeout_handle)
        session.timeout_handle = None

    def _rx_arm_timer(self, session, delay):
        # type: (_J1939_RXSession, float) -> None
        self._rx_cancel_timer(session)
        key = session.key
        session.timeout_handle = self._TimeoutScheduler.schedule(
            delay, lambda: self._rx_timeout(key))

    def _rx_forget(self, session):
        # type: (_J1939_RXSession) -> None
        self._rx_cancel_timer(session)
        self.rx_sessions.pop(session.key, None)

    def _rx_drop(self, session, why):
        # type: (_J1939_RXSession, str) -> None
        log_j1939.warning(
            "J1939 TP: discarding incomplete message %s "
            "(PGN=0x%05X SA=0x%02X)", why, session.pgn, session.sa)
        self._rx_forget(session)

    def _rx_abort(self, session, reason):
        # type: (_J1939_RXSession, int) -> None
        """Drop a reception, telling the peer why when the protocol allows."""
        if (not session.is_bam and not self.listen_only and
                session.dst == self.src_addr):
            self._send_abort(session.sa, reason, session.pgn)
        self._rx_drop(session, "(abort reason %d)" % reason)

    def _rx_timeout(self, key):
        # type: (Tuple[int, int]) -> None
        session = self.rx_sessions.get(key)
        if self.closed or session is None:
            return
        # On slow serial interfaces (slcan) the OS serial buffer may hold many
        # background CAN frames queued ahead of TP.DT frames.  Re-arm the
        # timer as long as the total elapsed time since the session started is
        # below _J1939_TP_T2 × _J1939_TP_DT_TIMEOUT_EXTENSION (12.5 s total).
        total_wait = time.monotonic() - session.start_time
        if total_wait < _J1939_TP_T2 * _J1939_TP_DT_TIMEOUT_EXTENSION:
            self._rx_arm_timer(session, _J1939_TP_T2)
            return
        self._rx_abort(session, _J1939_ABORT_TIMEOUT)

    # ── CAN send helpers ──────────────────────────────────────────────────────

    def _can_send(self, pkt):
        # type: (J1939_CAN) -> None
        self.can_socket.send(pkt)

    def _can_send_tp_cm(self, dst_sa, data, priority=6):
        # type: (int, bytes, int) -> None
        pkt = J1939_CAN(
            priority=priority, data_page=0,
            pdu_format=J1939_PGN_TP_CM >> 8,  # 0xEC
            pdu_specific=dst_sa,
            src=self.src_addr,
            data=data,
        )
        self._can_send(pkt)

    def _can_send_tp_dt(self, dst_sa, seq_num, chunk, priority=7):
        # type: (int, int, bytes, int) -> None
        padded = chunk + b'\xff' * (_J1939_TP_DT_DATA - len(chunk))
        dt = J1939_TP_DT(seq_num=seq_num, data=padded[:_J1939_TP_DT_DATA])
        pkt = J1939_CAN(
            priority=priority, data_page=0,
            pdu_format=J1939_PGN_TP_DT >> 8,  # 0xEB
            pdu_specific=dst_sa,
            src=self.src_addr,
            data=bytes(dt),
        )
        self._can_send(pkt)

    # ── TX state machine ──────────────────────────────────────────────────────

    def _tx_poll(self):
        # type: () -> None
        """Dequeue and start transmitting the next J1939 message."""
        if self.closed:
            return
        try:
            if self.tx_state == _J1939_TX_IDLE:
                if select_objects([self.tx_queue], 0):
                    self.tx_dispatching = True
                    try:
                        msg = self.tx_queue.recv()
                        if msg is not None:
                            self._begin_send(msg)
                    except Exception:
                        # A message that cannot be sent must not leave the
                        # state machine latched: that would silently
                        # discard every later send on this socket.
                        self._tx_reset()
                        raise
                    finally:
                        self.tx_dispatching = False
        except Exception:
            if not self.closed:
                log_j1939.warning(
                    "J1939 _tx_poll error: %s", traceback.format_exc())
        if not self.closed:
            self.tx_handle = self._TimeoutScheduler.schedule(
                self.rx_tx_poll_rate, self._tx_poll)

    @staticmethod
    def _payload_of(msg):
        # type: (Packet) -> bytes
        """The bytes *msg* puts on the bus, however it was constructed."""
        if isinstance(msg, J1939):
            if msg.payload:
                return bytes(msg)
            data = getattr(msg, "data", None)
            if not isinstance(data, (bytes, bytearray)):
                data = bytes(msg)
            return bytes(data)
        return bytes(msg)

    def _begin_send(self, msg):
        # type: (Packet) -> None
        """Start transmitting *msg*. Called from _tx_poll in the scheduler thread."""
        data = self._payload_of(msg)
        if isinstance(msg, J1939):
            pgn = msg.pgn
            dst = msg.dst
            priority = msg.priority
        else:
            pgn = getattr(msg, "PGN", getattr(msg, "pgn", 0))
            dst = getattr(msg, "dst", socket.J1939_NO_ADDR)
            priority = getattr(msg, "priority", 6)

        data_page = (pgn >> 16) & 0x1
        pf = (pgn >> 8) & 0xFF

        if len(data) <= 8:
            # Single CAN frame – no TP needed.
            if pf <= J1939_PDU1_MAX_PF:
                ps = dst & 0xFF
            else:
                ps = pgn & 0xFF
            msg_src = getattr(msg, "src", socket.J1939_NO_ADDR)
            src = (
                msg_src
                if msg_src != socket.J1939_NO_ADDR
                else self.src_addr
            )
            pkt = J1939_CAN(
                priority=priority, data_page=data_page,
                pdu_format=pf, pdu_specific=ps,
                src=src, data=data,
            )
            self._can_send(pkt)

        elif dst == socket.J1939_NO_ADDR:

            # Broadcast multi-packet message via BAM.
            self._tx_start_bam(data, pgn, dst, priority)

        else:
            # Unicast multi-packet message via RTS/CTS.
            self._tx_start_rts(data, pgn, dst, priority)

    # ── BAM TX ───────────────────────────────────────────────────────────────

    def _tx_start_bam(self, data, pgn, dst, priority):
        # type: (bytes, int, int, int) -> None
        npkts = (len(data) + _J1939_TP_DT_DATA - 1) // _J1939_TP_DT_DATA
        # Set tx_state BEFORE the CAN send so that close() does not see the
        # queue empty with state=IDLE and break out of the drain loop early
        # (race window: CAN send may block on slow adapters).
        self.tx_state = _J1939_TX_BAM
        self.tx_buf = data
        self.tx_pgn = pgn
        self.tx_dst = dst
        self.tx_priority = priority
        self.tx_npkts = npkts
        self.tx_seq = 1
        bam = J1939_TP_CM_BAM(total_size=len(data), num_packets=npkts, pgn=pgn)
        self._can_send_tp_cm(socket.J1939_NO_ADDR, bytes(bam),
                             priority=priority)
        self.tx_timeout_handle = self._TimeoutScheduler.schedule(
            _J1939_TP_BAM_DELAY, self._tx_bam_next_dt)

    def _tx_bam_next_dt(self):
        # type: () -> None
        if self.closed or self.tx_state != _J1939_TX_BAM or self.tx_buf is None:
            self._tx_reset()
            return
        seq = self.tx_seq
        start = (seq - 1) * _J1939_TP_DT_DATA
        chunk = self.tx_buf[start:start + _J1939_TP_DT_DATA]
        try:
            self._can_send_tp_dt(socket.J1939_NO_ADDR, seq, chunk,
                                 priority=self.tx_priority)
        except Exception:
            self._tx_reset()
            raise
        self.tx_seq += 1
        if self.tx_seq > self.tx_npkts:
            self._tx_reset()
        else:
            self.tx_timeout_handle = self._TimeoutScheduler.schedule(
                _J1939_TP_BAM_DELAY, self._tx_bam_next_dt)

    # ── RTS/CTS TX ───────────────────────────────────────────────────────────

    def _tx_start_rts(self, data, pgn, dst, priority):
        # type: (bytes, int, int, int) -> None
        npkts = (len(data) + _J1939_TP_DT_DATA - 1) // _J1939_TP_DT_DATA
        # Set tx_state BEFORE the CAN send (same race-prevention as _tx_start_bam).
        self.tx_state = _J1939_TX_RTS_WAIT_CTS
        self.tx_buf = data
        self.tx_pgn = pgn
        self.tx_dst = dst
        self.tx_priority = priority
        self.tx_npkts = npkts
        self.tx_seq = 1
        self.tx_peer_sa = dst
        rts = J1939_TP_CM_RTS(
            total_size=len(data), num_packets=npkts,
            max_packets=0xFF, pgn=pgn,
        )
        self._can_send_tp_cm(dst, bytes(rts), priority=priority)
        self.tx_timeout_handle = self._TimeoutScheduler.schedule(
            _J1939_TP_T3, self._tx_timeout)

    def _tx_handle_cts(self, cts):
        # type: (J1939_TP_CM_CTS) -> None
        self._cancel(self.tx_timeout_handle)
        self.tx_timeout_handle = None

        if cts.num_packets == 0:
            # Receiver requested a hold; wait for another CTS (J1939-21 T4).
            self.tx_state = _J1939_TX_RTS_WAIT_CTS
            self.tx_timeout_handle = self._TimeoutScheduler.schedule(
                _J1939_TP_T4, self._tx_timeout)
            return

        if not 1 <= cts.next_packet <= self.tx_npkts:
            # A sequence number outside the message would index the buffer
            # from the wrong end and put a seq-0 frame on the bus.
            log_j1939.warning(
                "J1939 TP: CTS asks for packet %d of %d, aborting",
                cts.next_packet, self.tx_npkts)
            self._send_abort(self.tx_peer_sa, _J1939_ABORT_OTHER, self.tx_pgn)
            self._tx_reset()
            return

        self.tx_seq = cts.next_packet
        remaining = self.tx_npkts - self.tx_seq + 1
        count = min(cts.num_packets, remaining)
        self.tx_state = _J1939_TX_RTS_SENDING
        self._tx_rts_send_block(count)

    def _tx_rts_send_block(self, count):
        # type: (int) -> None
        """Send the block of TP.DT frames authorised by the most recent CTS."""
        if self.closed or self.tx_state != _J1939_TX_RTS_SENDING \
                or self.tx_buf is None:
            self._tx_reset()
            return

        sent = 0
        while sent < count:
            if self.closed:
                self._tx_reset()
                return
            seq = self.tx_seq
            if seq > self.tx_npkts:
                break
            start = (seq - 1) * _J1939_TP_DT_DATA
            chunk = self.tx_buf[start:start + _J1939_TP_DT_DATA]
            try:
                self._can_send_tp_dt(self.tx_dst, seq, chunk,
                                     priority=self.tx_priority)
            except Exception:
                self._tx_reset()
                raise
            self.tx_seq += 1
            sent += 1

        # After the block, wait for the next CTS (or ACK if all data sent).
        self.tx_state = _J1939_TX_RTS_WAIT_CTS
        timeout = _J1939_TP_T4 if self.tx_seq > self.tx_npkts else _J1939_TP_T3
        self.tx_timeout_handle = self._TimeoutScheduler.schedule(
            timeout, self._tx_timeout)

    def _tx_timeout(self):
        # type: () -> None
        if self.closed or self.tx_state == _J1939_TX_IDLE:
            return
        log_j1939.warning(
            "J1939 TP: TX timeout (PGN=0x%05X DA=0x%02X)",
            self.tx_pgn, self.tx_dst)
        self._tx_reset()

    def _tx_reset(self):
        # type: () -> None
        self.tx_state = _J1939_TX_IDLE
        self.tx_buf = None
        self.tx_npkts = 0
        self.tx_seq = 1
        self.tx_dst = socket.J1939_NO_ADDR
        self.tx_priority = 6
        # Forget the peer: an address left behind here would let a node that
        # took part in an earlier session abort an unrelated one.
        self.tx_peer_sa = socket.J1939_NO_ADDR
        self.tx_pgn = 0
        self._cancel(self.tx_timeout_handle)
        self.tx_timeout_handle = None

    # ── public interface ─────────────────────────────────────────────────────

    def send(self, msg):
        # type: (Packet) -> None
        """Enqueue *msg* for transmission.

        Also schedules an immediate TX poll so the message is picked up
        without waiting for the next 5 ms polling interval.  This allows
        ``send()`` followed immediately by ``close()`` to reliably deliver
        the frame (e.g. inside a ``with J1939SoftSocket(...) as s:`` block).

        :raises Scapy_Exception: if the payload exceeds the
                                 :data:`_J1939_TP_MAX_DATA` bytes the
                                 transport protocol can describe
        """
        if self.closed or self.closing:
            raise Scapy_Exception("J1939 socket is closed")
        payload = self._payload_of(msg)
        if len(payload) > _J1939_TP_MAX_DATA:
            raise Scapy_Exception(
                "J1939 payload of %d bytes exceeds the %d bytes the "
                "transport protocol can carry" %
                (len(payload), _J1939_TP_MAX_DATA))
        self.tx_queue.send(msg)
        # Cancel the pending poll and reschedule it to fire immediately so
        # the message is dispatched within microseconds, not up to 5 ms later.
        self._cancel(self.tx_handle)
        self.tx_handle = self._TimeoutScheduler.schedule(0, self._tx_poll)

    def recv(self):
        # type: () -> Optional[Tuple[J1939, Union[float, EDecimal]]]
        """Return the next received :class:`J1939` message from the queue.

        Returns ``None`` when the socket is closed while a caller is waiting,
        rather than letting the closed queue raise into the caller.
        """
        try:
            return self.rx_queue.recv()  # type: ignore
        except (EOFError, OSError):
            return None


class J1939SoftSocket(SuperSocket):
    """Software J1939 application-layer socket over a :class:`CANSocket`.

    Implements the SAE J1939 Transport Protocol (segmentation and
    reassembly) entirely in Python, without requiring the Linux kernel
    ``CAN_J1939`` socket module.  It is API-compatible with
    :class:`NativeJ1939Socket` and works on any platform that has a CAN
    socket layer (Linux SocketCAN via
    :class:`~scapy.contrib.cansocket_native.NativeCANSocket`, or any platform
    via :class:`~scapy.contrib.cansocket_python_can.PythonCANSocket`).

    The implementation mirrors :class:`~scapy.contrib.isotp.ISOTPSoftSocket`:
    a background thread driven by
    :class:`~scapy.contrib.isotp.isotp_soft_socket.TimeoutScheduler` polls the
    CAN socket and advances the TP state machine, so
    :class:`J1939SoftSocket` can send Flow-Control (CTS / ACK / ABORT) frames
    even before :meth:`recv` is called.

    Example – broadcast receive::

        >>> cansock = NativeCANSocket("vcan0")
        >>> with J1939SoftSocket(cansock, src_addr=0x00) as s:
        ...     pkt = s.recv()

    Example – broadcast send::

        >>> cansock = NativeCANSocket("vcan0")
        >>> with J1939SoftSocket(cansock, src_addr=0x00) as s:
        ...     s.send(J1939(b'\\x01\\x02', pgn=0xFECA, dst=0xFF))

    :param can_socket: a :class:`~scapy.contrib.cansocket.CANSocket` instance
                       *or* a CAN interface name string (Linux only)
    :param src_addr:   this node's J1939 source address (0x00–0xFD);
                       defaults to :data:`socket.J1939_NO_ADDR` (0xFF = no address)
    :param basecls:    packet class for received messages
                       (default: :class:`J1939`)
    :param listen_only: when ``True``, never send CTS / ACK / ABORT frames;
                        all received TP sessions are still reassembled and
                        delivered.  Useful for passive bus monitoring.
    :param pgn:        when not :data:`socket.J1939_NO_PGN`, only messages
                       whose PGN matches this value are delivered;
                       :data:`socket.J1939_NO_PGN` (the default) accepts every
                       PGN, matching :class:`NativeJ1939Socket`.
    """

    desc = ("read/write J1939 messages using a software "
            "transport-protocol implementation")

    _closed = False  # type: bool

    def __init__(
            self,
            can_socket=None,  # type: Optional["CANSocket"]
            src_addr=socket.J1939_NO_ADDR,  # type: int
            basecls=J1939,  # type: Type[Packet]
            listen_only=False,  # type: bool
            pgn=socket.J1939_NO_PGN,  # type: int
            promisc=False,  # type: bool
            include_tp_cm=False,  # type: bool
    ):

        # type: (...) -> None
        if LINUX and isinstance(can_socket, str):
            from scapy.contrib.cansocket_native import NativeCANSocket
            can_socket = NativeCANSocket(can_socket)
        elif isinstance(can_socket, str):
            raise Scapy_Exception(
                "Provide a CANSocket object instead of an interface name")
        if can_socket is None:
            raise Scapy_Exception("Provide a CANSocket object instead")

        self.src_addr = src_addr
        self.basecls = basecls or J1939

        impl = J1939TPImplementation(
            can_socket, src_addr,
            listen_only=listen_only,
            pgn_filter=pgn,
            basecls=self.basecls,
            promisc=promisc,
            include_tp_cm=include_tp_cm,
        )

        # Cast so SuperSocket internals are satisfied (recv/send are overridden).

        self.ins = cast(socket.socket, impl)
        self.outs = cast(socket.socket, impl)
        self.impl = impl

        if basecls is None:
            log_j1939.warning("No basecls provided, defaulting to J1939")
        if src_addr == socket.J1939_NO_ADDR and not listen_only:
            # 0xFF is the global destination address; it is never a legal
            # source address, so anything this socket transmits - including
            # the CTS and ACK frames the state machine emits by itself -
            # would be malformed on a real bus.
            log_j1939.warning(
                "src_addr 0x%02X is the global address: set a real source "
                "address (0x00-0xFD) to transmit, or pass listen_only=True",
                src_addr)

    # ── lifecycle ─────────────────────────────────────────────────────────────

    @property
    def closed(self):  # type: ignore[override]
        # type: () -> bool
        # The implementation closes itself when the CAN socket underneath it
        # goes away, and a caller must be able to see that.
        return self._closed or getattr(self, "impl", None) is None or \
            self.impl.closed

    @closed.setter
    def closed(self, value):
        # type: (bool) -> None
        self._closed = value

    def close(self, timeout=None):
        # type: (Optional[float]) -> None
        """Close the socket.

        :param timeout: how long a transmission in progress may still take;
                        ``None`` derives it from what is left to send, so a
                        broadcast is not truncated, and ``0`` closes at once.
        """
        if not self._closed:
            if hasattr(self, "impl"):
                self.impl.close(timeout=timeout)
            self._closed = True

    # ── recv / send ──────────────────────────────────────────────────────────

    def recv_raw(self, x=0xffff):
        # type: (int) -> Tuple[Optional[Type[Packet]], Optional[bytes], Optional[float]]
        """Receive the payload of the next message, without its addressing.

        :meth:`recv` is what callers normally want, since a J1939 message is
        only meaningful together with its PGN and addresses; this exists so
        that the :class:`~scapy.supersocket.SuperSocket` contract holds.
        """
        if self.closed:
            return self.basecls, None, None
        tup = self.impl.recv()
        if tup is None:
            return self.basecls, None, None
        msg, ts = tup
        return self.basecls, bytes(msg.data), float(ts)

    def recv(self, x=0xffff, **kwargs):
        # type: (int, **Any) -> Optional[Packet]
        """Receive the next :class:`J1939` message.

        Blocks until a complete message is available or the socket is closed.
        Returns ``None`` if the socket is closed before a message arrives.
        """
        if self.closed:
            return None
        tup = self.impl.recv()
        if tup is None:
            return None
        msg, ts = tup
        msg.time = float(ts)
        return msg

    def send(self, x):
        # type: (Packet) -> int
        """Enqueue *x* for transmission.

        If *x* is a :class:`J1939` packet its ``pgn``, ``dst``, and
        ``priority`` attributes are used.  Payloads of 8 bytes or fewer are
        sent as a single CAN frame; larger payloads use the J1939 Transport
        Protocol automatically (BAM for broadcast, RTS/CTS for unicast).

        The TP.CM and TP.DT frames of a multi-packet message carry the
        priority of the message itself, so a caller controls the whole
        transfer with one value.  J1939-21 suggests 7 for both, which is
        what ``priority=7`` gives; the class default is 6.

        :raises Scapy_Exception: if the payload is larger than the 1785
                                 bytes the transport protocol can carry
        """
        if self.closed:
            raise Scapy_Exception("J1939 socket is closed")
        if isinstance(x, Packet):
            x.sent_time = time.time()
        self.impl.send(x)
        return len(bytes(x))

    # ── select ────────────────────────────────────────────────────────────────

    @staticmethod
    def select(sockets, remain=None):  # type: ignore[override]
        # type: (List[Union[SuperSocket, ObjectPipe[Any]]], Optional[float]) -> List[Union[SuperSocket, ObjectPipe[Any]]]  # noqa: E501
        """Support :func:`~scapy.sendrecv.sniff` on :class:`J1939SoftSocket`."""
        obj_pipes = [
            x.impl.rx_queue for x in sockets
            if isinstance(x, J1939SoftSocket) and not x.closed
        ]
        obj_pipes += [
            x for x in sockets
            if isinstance(x, ObjectPipe) and not x.closed
        ]
        ready_pipes = select_objects(obj_pipes, remain)
        result = [
            x for x in sockets
            if isinstance(x, J1939SoftSocket) and not x.closed and
            x.impl.rx_queue in ready_pipes
        ]
        result += [
            x for x in sockets
            if isinstance(x, ObjectPipe) and x in ready_pipes
        ]
        return result  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# J1939Socket selection
# ---------------------------------------------------------------------------

if LINUX:
    try:
        if conf.contribs['J1939']['use-can-j1939-kernel-module']:
            pass
    except KeyError:
        log_loading.info(
            "Specify 'conf.contribs['J1939'] = {'use-can-j1939-kernel-module': True}' "  # noqa: E501
            "to enable usage of can-j1939 kernel module."
        )


def J1939Socket(*args, **kwargs):
    # type: (*Any, **Any) -> Union[NativeJ1939Socket, J1939SoftSocket]
    """Create a J1939 socket.

    Dispatches to :class:`NativeJ1939Socket` if running on Linux and configured
    via ``conf.contribs['J1939']['use-can-j1939-kernel-module'] = True``;
    otherwise dispatches to :class:`J1939SoftSocket`.
    """
    can_socket = args[0] if args else kwargs.get('can_socket')
    use_native = conf.contribs.get('J1939', {}).get(
        'use-can-j1939-kernel-module', False
    )
    if LINUX and use_native and not isinstance(can_socket, SuperSocket):
        return NativeJ1939Socket(*args, **kwargs)
    return J1939SoftSocket(*args, **kwargs)


__all__ = [
    "J1939",
    "J1939Ack",
    "J1939DiagA",
    "J1939DiagB",
    "J1939Request",
    "J1939Socket",
    "J1939SoftSocket",
    "J1939TPImplementation",
    "J1939_ACK_CTRL",
    "J1939_ADDR_NAMES",
    "J1939_BROADCAST_ADDR",
    "J1939_CAN",
    "J1939_GLOBAL_ADDRESS",
    "J1939_NULL_ADDRESS",
    "J1939_PDU1_MAX_PF",
    "J1939_PGN_ACK",
    "J1939_PGN_ADDRESS_CLAIMED",
    "J1939_PGN_ADDRESS_COMMANDED",
    "J1939_PGN_DIAG_A",
    "J1939_PGN_DIAG_B",
    "J1939_PGN_REQUEST",
    "J1939_PGN_TP_CM",
    "J1939_PGN_TP_DT",
    "J1939_TP_CM",
    "J1939_TP_CM_ABORT",
    "J1939_TP_CM_ACK",
    "J1939_TP_CM_BAM",
    "J1939_TP_CM_CTS",
    "J1939_TP_CM_RTS",
    "J1939_TP_CTRL_ABORT",
    "J1939_TP_CTRL_ACK",
    "J1939_TP_CTRL_BAM",
    "J1939_TP_CTRL_CTS",
    "J1939_TP_CTRL_RTS",
    "J1939_TP_DT",
    "NativeJ1939Socket",
    "SOL_CAN_BASE",
    "can_id_to_j1939",
    "j1939_pgn_from_fields",
    "j1939_to_can_id",
    "log_j1939",
    "pgn_is_pdu1",
]
