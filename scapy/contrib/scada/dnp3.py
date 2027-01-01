# SPDX-License-Identifier: GPL-2.0-only
# This file is part of Scapy
# See https://scapy.net/ for more information
# Copyright (C) 2026 tarfouss3

# scapy.contrib.description = DNP3 (IEEE 1815)
# scapy.contrib.status = loads

import struct

from scapy.config import conf
from scapy.error import warning
from scapy.fields import (
    BitEnumField,
    BitField,
    ByteEnumField,
    ByteField,
    ConditionalField,
    FlagsField,
    LEShortField,
    MultipleTypeField,
    XLEShortField,
    XShortField,
)
from scapy.layers.inet import TCP, UDP
from scapy.libs.crc import CRC
from scapy.packet import Packet, bind_layers

from typing import (
    Any,
    Dict,
    Optional,
    Tuple,
)

DNP3_PORT = 20000
DNP3_START = 0x0564
DNP3_HEADER_LEN = 10
DNP3_BLOCK_LEN = 16
DNP3_MAX_USER_DATA = 250


class CRC_16_DNP(CRC):
    name = "CRC-16 DNP"
    size = 16
    poly = 0x3D65
    init_crc = 0
    xor = 0xFFFF
    reflect_input = True
    reflect_output = True
    test_vectors = [(b"123456789", 0xEA82)]


def dnp3_add_block_crcs(data: bytes) -> bytes:
    out = b""
    for i in range(0, len(data), DNP3_BLOCK_LEN):
        block = data[i:i + DNP3_BLOCK_LEN]
        out += block + struct.pack("<H", CRC_16_DNP(block))
    return out


def dnp3_strip_block_crcs(data: bytes, data_len: int) -> bytes:
    out = b""
    pos = 0
    while data_len > 0 and pos < len(data):
        size = min(DNP3_BLOCK_LEN, data_len)
        out += data[pos:pos + size]
        pos += size + 2
        data_len -= size
    return out


def dnp3_frame_len(length: int) -> int:
    data_len = max(length - 5, 0)
    return DNP3_HEADER_LEN + data_len + 2 * (
        (data_len + DNP3_BLOCK_LEN - 1) // DNP3_BLOCK_LEN
    )


LINK_PRIMARY_FUNC_CODES = {
    0: "RESET_LINK_STATES",
    1: "RESET_USER_PROCESS",
    2: "TEST_LINK_STATES",
    3: "CONFIRMED_USER_DATA",
    4: "UNCONFIRMED_USER_DATA",
    9: "REQUEST_LINK_STATUS",
}

LINK_SECONDARY_FUNC_CODES = {
    0: "ACK",
    1: "NACK",
    11: "LINK_STATUS",
    14: "NOT_FUNCTIONING",
    15: "NOT_SUPPORTED",
}

LINK_REPLIES = {
    0: (0, 1, 14, 15),
    1: (0, 1, 14, 15),
    2: (0, 1, 14, 15),
    9: (11, 14, 15),
}

APP_FUNC_CODES = {
    0: "CONFIRM",
    1: "READ",
    2: "WRITE",
    3: "SELECT",
    4: "OPERATE",
    5: "DIRECT_OPERATE",
    6: "DIRECT_OPERATE_NR",
    7: "IMMED_FREEZE",
    8: "IMMED_FREEZE_NR",
    9: "FREEZE_CLEAR",
    10: "FREEZE_CLEAR_NR",
    11: "FREEZE_AT_TIME",
    12: "FREEZE_AT_TIME_NR",
    13: "COLD_RESTART",
    14: "WARM_RESTART",
    15: "INITIALIZE_DATA",
    16: "INITIALIZE_APPL",
    17: "START_APPL",
    18: "STOP_APPL",
    19: "SAVE_CONFIG",
    20: "ENABLE_UNSOLICITED",
    21: "DISABLE_UNSOLICITED",
    22: "ASSIGN_CLASS",
    23: "DELAY_MEASURE",
    24: "RECORD_CURRENT_TIME",
    25: "OPEN_FILE",
    26: "CLOSE_FILE",
    27: "DELETE_FILE",
    28: "GET_FILE_INFO",
    29: "AUTHENTICATE_FILE",
    30: "ABORT_FILE",
    31: "ACTIVATE_CONFIG",
    32: "AUTHENTICATE_REQ",
    33: "AUTH_REQ_NO_ACK",
    129: "RESPONSE",
    130: "UNSOLICITED_RESPONSE",
    131: "AUTHENTICATE_RESP",
}

APP_RESPONSE_FUNC_CODES = (129, 130, 131)

IIN1_FLAGS = [
    "BROADCAST",
    "CLASS_1_EVENTS",
    "CLASS_2_EVENTS",
    "CLASS_3_EVENTS",
    "NEED_TIME",
    "LOCAL_CONTROL",
    "DEVICE_TROUBLE",
    "DEVICE_RESTART",
]

IIN2_FLAGS = [
    "NO_FUNC_CODE_SUPPORT",
    "OBJECT_UNKNOWN",
    "PARAMETER_ERROR",
    "EVENT_BUFFER_OVERFLOW",
    "ALREADY_EXECUTING",
    "CONFIG_CORRUPT",
    "RESERVED_2",
    "RESERVED_1",
]


class DNP3(Packet):
    name = "DNP3 Data Link Layer"
    fields_desc = [
        XShortField("start", DNP3_START),
        ByteField("length", None),
        BitField("dir", 1, 1),
        BitField("prm", 1, 1),
        ConditionalField(BitField("fcb", 0, 1), lambda pkt: pkt.prm == 1),
        ConditionalField(BitField("res", 0, 1), lambda pkt: pkt.prm == 0),
        ConditionalField(BitField("fcv", 0, 1), lambda pkt: pkt.prm == 1),
        ConditionalField(BitField("dfc", 0, 1), lambda pkt: pkt.prm == 0),
        MultipleTypeField(
            [
                (BitEnumField("func_code", 4, 4, LINK_PRIMARY_FUNC_CODES),
                 lambda pkt: pkt.prm == 1),
            ],
            BitEnumField("func_code", 0, 4, LINK_SECONDARY_FUNC_CODES),
        ),
        LEShortField("dst", 1),
        LEShortField("src", 2),
        XLEShortField("crc", None),
    ]
    __slots__ = ["_wire_data"]

    @classmethod
    def dispatch_hook(
        cls,
        _pkt: Optional[bytes] = None,
        *args: Any,
        **kargs: Any,
    ) -> Any:
        if _pkt is not None and not _pkt.startswith(b"\x05\x64"):
            underlayer = kargs.get("_underlayer")
            if isinstance(underlayer, UDP):
                for fval, guess_cls in UDP.payload_guess:
                    if guess_cls is cls:
                        continue
                    try:
                        if all(
                            v == underlayer.getfieldval(k)
                            for k, v in fval.items()
                        ):
                            return guess_cls
                    except AttributeError:
                        pass
                return conf.raw_layer
        return cls

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._wire_data: Optional[Tuple[bytes, bytes]] = None
        super(DNP3, self).__init__(*args, **kwargs)

    def clone_with(self, *args: Any, **kwargs: Any) -> Any:
        pkt = super(DNP3, self).clone_with(*args, **kwargs)
        pkt._wire_data = self._wire_data
        return pkt

    def copy(self) -> Any:
        pkt = super(DNP3, self).copy()
        pkt._wire_data = self._wire_data
        return pkt

    def pre_dissect(self, s: bytes) -> bytes:
        if len(s) < DNP3_HEADER_LEN:
            return s
        data_len = max(s[2] - 5, 0)
        end = dnp3_frame_len(s[2])
        blocks = s[DNP3_HEADER_LEN:end]
        pos = 0
        rem = data_len
        while rem > 0 and pos < len(blocks):
            size = min(DNP3_BLOCK_LEN, rem)
            if pos + size + 2 > len(blocks):
                break
            block = blocks[pos:pos + size]
            if blocks[pos + size:pos + size + 2] != struct.pack(
                "<H", CRC_16_DNP(block)
            ):
                warning("DNP3: invalid data block CRC")
                break
            pos += size + 2
            rem -= size
        data = dnp3_strip_block_crcs(blocks, data_len)
        self._wire_data = (data, blocks)
        return s[:DNP3_HEADER_LEN] + data + s[end:]

    def post_dissect(self, s: bytes) -> bytes:
        self.raw_packet_cache = None
        return s

    def extract_padding(self, s: bytes) -> Any:
        if self.length is None:
            return s, b""
        data_len = max(self.length - 5, 0)
        return s[:data_len], s[data_len:]

    def post_build(self, pkt: bytes, pay: bytes) -> bytes:
        nxt = self.payload.getlayer(DNP3)
        tail = nxt.do_build() if nxt is not None else b""
        pay = pay[:len(pay) - len(tail)]
        if len(pay) > DNP3_MAX_USER_DATA:
            raise ValueError(
                "DNP3 user data exceeds %d bytes (%d)"
                % (DNP3_MAX_USER_DATA, len(pay))
            )
        if self.length is None:
            pkt = pkt[:2] + struct.pack("B", 5 + len(pay)) + pkt[3:]
        if self.crc is None:
            pkt = pkt[:8] + struct.pack("<H", CRC_16_DNP(pkt[:8])) + pkt[10:]
        if self._wire_data is not None and self._wire_data[0] == pay:
            return pkt + self._wire_data[1] + tail
        return pkt + dnp3_add_block_crcs(pay) + tail

    def answers(self, other: Packet) -> int:
        if not (
            isinstance(other, DNP3) and
            other.prm == 1 and
            self.src == other.dst and
            self.dst == other.src
        ):
            return 0
        if self.prm == 0:
            return self.func_code in LINK_REPLIES.get(other.func_code, ())
        return (
            self.func_code in (3, 4) and
            other.func_code in (3, 4) and
            isinstance(self.payload, DNP3Transport) and
            self.payload.answers(other.payload)
        )

    def mysummary(self) -> str:
        return self.sprintf("DNP3 %DNP3.src% > %DNP3.dst% %DNP3.func_code%")

    @classmethod
    def tcp_reassemble(
        cls,
        data: bytes,
        metadata: Dict[str, Any],
        session: Dict[str, Any],
    ) -> Optional[Packet]:
        if len(data) < 3:
            return None
        if data[:2] != b"\x05\x64":
            return None
        if len(data) < dnp3_frame_len(data[2]):
            return None
        return cls(data)


class DNP3Transport(Packet):
    name = "DNP3 Transport Layer"
    fields_desc = [
        BitField("fin", 1, 1),
        BitField("fir", 1, 1),
        BitField("seq", 0, 6),
    ]

    def answers(self, other: Packet) -> int:
        return (
            isinstance(other, DNP3Transport) and
            isinstance(self.payload, DNP3Application) and
            self.payload.answers(other.payload)
        )

    def mysummary(self) -> str:
        return self.sprintf(
            "DNP3 Transport fir=%DNP3Transport.fir% "
            "fin=%DNP3Transport.fin% seq=%DNP3Transport.seq%"
        )


class DNP3Application(Packet):
    name = "DNP3 Application Layer"
    fields_desc = [
        BitField("fir", 1, 1),
        BitField("fin", 1, 1),
        BitField("con", 0, 1),
        BitField("uns", 0, 1),
        BitField("seq", 0, 4),
        ByteEnumField("func_code", 1, APP_FUNC_CODES),
        ConditionalField(
            FlagsField("iin1", 0, 8, IIN1_FLAGS),
            lambda pkt: pkt.func_code in APP_RESPONSE_FUNC_CODES,
        ),
        ConditionalField(
            FlagsField("iin2", 0, 8, IIN2_FLAGS),
            lambda pkt: pkt.func_code in APP_RESPONSE_FUNC_CODES,
        ),
    ]

    def answers(self, other: Packet) -> int:
        return (
            isinstance(other, DNP3Application) and
            self.func_code == 129 and
            other.func_code not in APP_RESPONSE_FUNC_CODES and
            self.seq == other.seq
        )

    def mysummary(self) -> str:
        return self.sprintf("DNP3 %DNP3Application.func_code%")


bind_layers(DNP3, DNP3Transport, prm=1, func_code=3)
bind_layers(DNP3, DNP3Transport, prm=1, func_code=4)
bind_layers(DNP3Transport, DNP3Application, fir=1)

bind_layers(TCP, DNP3, dport=DNP3_PORT)
bind_layers(TCP, DNP3, sport=DNP3_PORT)
bind_layers(UDP, DNP3, sport=DNP3_PORT)
bind_layers(UDP, DNP3, dport=DNP3_PORT)
