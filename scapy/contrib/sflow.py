# SPDX-License-Identifier: GPL-2.0-only
# This file is part of Scapy
# See https://scapy.net/ for more information
# Copyright (C) 2026 randomizedcoder <https://github.com/randomizedcoder>

# scapy.contrib.description = sFlow (InMon sampling protocol, RFC 3176)
# scapy.contrib.status = loads

"""
sFlow v5 (RFC 3176, InMon's sampling protocol)

Implements the sFlow v5 datagram and the sample/record structure of
the messages agents send to collectors (UDP port 6343): flow samples,
counters samples and their expanded variants, with payload dispatch
per data format tag (20-bit enterprise + 12-bit format).

    IP()/UDP(sport=6343, dport=6343)/sFlowDatagram(
        agent_address="10.0.0.1", sequence_number=42,
        samples=[sFlowFlowSample(
            sequence_number=7,
            records=[sFlowRawPacketHeader(
                frame_length=74,
                header=bytes(Ether()/IP()/UDP()/DNS())),
                sFlowExtendedSwitch(src_vlan=100)])])

Sample lengths, record lengths, record counts, the datagram sample
count and raw-packet header lengths are derived on build.  Records
advance by their announced length rounded up to a 4-byte boundary,
per the specification's alignment rule, so record bodies are padded
to a 4-byte boundary; samples advance by their announced length.

Covered flow records: raw packet header, ethernet frame, extended
switch data, extended router data.  Covered counters records: generic
interface, ethernet interface, VLAN.  Other (and enterprise-specific)
records/samples dissect as raw data.
"""

from scapy.fields import (
    BitField,
    ConditionalField,
    FlagsField,
    IntEnumField,
    IntField,
    IP6Field,
    IPField,
    LongField,
    MACField,
    PadField,
    PacketListField,
    StrLenField,
)
from scapy.layers.inet import UDP
from scapy.layers.l2 import ETHER_TYPES
from scapy.packet import Packet, bind_bottom_up, bind_layers

sflow_address_types = {
    1: "IPv4",
    2: "IPv6",
}

sflow_sample_types = {
    1: "Flow sample",
    2: "Counters sample",
    3: "Expanded flow sample",
    4: "Expanded counters sample",
}

sflow_flow_record_types = {
    1: "Raw packet header",
    2: "Ethernet frame",
    3: "IPv4 data",
    4: "IPv6 data",
    1001: "Extended switch data",
    1002: "Extended router data",
    1003: "Extended gateway data",
    1004: "Extended user data",
    1005: "Extended URL data",
    1006: "Extended MPLS data",
    1007: "Extended NAT data",
    1008: "Extended MPLS tunnel data",
    1009: "Extended MPLS VC data",
    1010: "Extended MPLS FEC data",
    1011: "Extended MPLS LVP FEC data",
    1012: "Extended VLAN tunnel",
    1013: "Extended 802.11 payload",
    1014: "Extended 802.11 RX",
    1015: "Extended 802.11 TX",
    1016: "Extended 802.11 aggregation",
}

sflow_counters_record_types = {
    1: "Generic interface counters",
    2: "Ethernet interface counters",
    3: "Token ring counters",
    4: "100 Base VG interface counters",
    5: "VLAN counters",
    6: "IEEE 802.11 counters",
    7: "LAG counters",
    1001: "Processor information",
    1002: "Radio utilization",
}

sflow_header_protocols = {
    1: "ETHERNET-ISO88023",
    2: "ISO88024-TOKENBUS",
    3: "ISO88025-TOKENRING",
    4: "FDDI",
    5: "FRAME-RELAY",
    6: "X25",
    7: "PPP",
    8: "SMDS",
    9: "AAL5",
    10: "AAL5-IP",
    11: "IPv4",
    12: "IPv6",
    13: "MPLS",
    14: "POS",
}

sflow_if_directions = {
    0: "unknown",
    1: "full-duplex",
    2: "half-duplex",
    3: "ingress",
    4: "egress",
}


def _sflow_tag(remain):
    # type: (bytes) -> int
    """First 4 bytes of a sample/record header, big endian."""
    return int.from_bytes(remain[:4], "big")


class _sFlowSample(Packet):
    """Common machinery for sFlow samples: the data format tag
    (20-bit enterprise + 12-bit format) and the sample length,
    derived on build.  Sample data advances by the announced length,
    so leftover bytes belong to the next sample."""
    _num_records_offset = None  # offset of the records-count field

    def extract_padding(self, pay):
        # type: (bytes) -> Tuple[bytes, bytes]
        return b"", pay

    def post_build(self, pkt, pay):
        # type: (bytes, bytes) -> bytes
        if (self.num_records is None and
                self._num_records_offset is not None):
            off = self._num_records_offset
            pkt = pkt[:off] + len(self.records).to_bytes(4, "big") \
                + pkt[off + 4:]
        if self.length is None:
            pkt = pkt[:4] + (len(pkt) - 8).to_bytes(4, "big") + pkt[8:]
        return pkt + pay


class _sFlowRecord(Packet):
    """Common machinery for sFlow records: the data format tag, the
    record length (derived on build) and the 4-byte alignment rule —
    the next record starts roundup4(length) bytes after the record
    data starts, carried by the trailing pad field."""

    def extract_padding(self, pay):
        # type: (bytes) -> Tuple[bytes, bytes]
        return b"", pay

    def post_build(self, pkt, pay):
        # type: (bytes, bytes) -> bytes
        length = self.length
        if length is None:
            length = len(pkt) - 8
            pkt = pkt[:4] + length.to_bytes(4, "big") + pkt[8:]
        if not self.pad:
            # materialize the alignment pad on a fresh build (on a
            # rebuild it was captured by the pad field)
            pkt += b"\x00" * (-length % 4)
        return pkt + pay


class sFlowUnknownSample(_sFlowSample):
    name = "sFlow - Unknown sample"
    fields_desc = [
        BitField("enterprise", 0, 20),
        BitField("format", 0, 12),
        IntField("length", None),
        StrLenField("data", b"", length_from=lambda p: p.length or 0),
    ]


class sFlowUnknownRecord(_sFlowRecord):
    name = "sFlow - Unknown record"
    fields_desc = [
        BitField("enterprise", 0, 20),
        BitField("format", 0, 12),
        IntField("length", None),
        StrLenField("data", b"", length_from=lambda p: p.length or 0),
        StrLenField("pad", b"", length_from=lambda p: -p.length % 4),
    ]


class sFlowRawPacketHeader(_sFlowRecord):
    name = "sFlow - Raw packet header"
    fields_desc = [
        BitField("enterprise", 0, 20),
        BitField("format", 1, 12),
        IntField("length", None),
        IntEnumField("header_protocol", 1, sflow_header_protocols),
        IntField("frame_length", 0),
        IntField("stripped", 0),
        IntField("header_length", None),
        StrLenField("header", b"", length_from=lambda p: p.header_length or 0),
        StrLenField("pad", b"", length_from=lambda p: -p.length % 4),
    ]

    def post_build(self, pkt, pay):
        # type: (bytes, bytes) -> bytes
        if self.header_length is None:
            pkt = pkt[:20] + (len(pkt) - 24).to_bytes(4, "big") + pkt[24:]
        return _sFlowRecord.post_build(self, pkt, pay)


class sFlowEthernetFrame(_sFlowRecord):
    name = "sFlow - Ethernet frame data"
    fields_desc = [
        BitField("enterprise", 0, 20),
        BitField("format", 2, 12),
        IntField("length", None),
        IntField("mac_length", 0),
        # MAC addresses are padded to 4-byte boundaries
        PadField(MACField("src_mac", None), 4),
        PadField(MACField("dst_mac", None), 4),
        IntEnumField("type", 0x0800, ETHER_TYPES),
        StrLenField("pad", b"", length_from=lambda p: -p.length % 4),
    ]


class sFlowExtendedSwitch(_sFlowRecord):
    name = "sFlow - Extended switch data"
    fields_desc = [
        BitField("enterprise", 0, 20),
        BitField("format", 1001, 12),
        IntField("length", None),
        IntField("src_vlan", 0),
        IntField("src_priority", 0),
        IntField("dst_vlan", 0),
        IntField("dst_priority", 0),
        StrLenField("pad", b"", length_from=lambda p: -p.length % 4),
    ]


class sFlowExtendedRouter(_sFlowRecord):
    name = "sFlow - Extended router data"
    fields_desc = [
        BitField("enterprise", 0, 20),
        BitField("format", 1002, 12),
        IntField("length", None),
        IntEnumField("next_hop_type", 1, sflow_address_types),
        ConditionalField(
            IPField("next_hop", "0.0.0.0"),
            lambda p: p.next_hop_type == 1),
        ConditionalField(
            IP6Field("next_hop_v6", "::"),
            lambda p: p.next_hop_type == 2),
        IntField("src_mask_len", 0),
        IntField("dst_mask_len", 0),
        StrLenField("pad", b"", length_from=lambda p: -p.length % 4),
    ]


class sFlowGenericInterfaceCounters(_sFlowRecord):
    name = "sFlow - Generic interface counters"
    fields_desc = [
        BitField("enterprise", 0, 20),
        BitField("format", 1, 12),
        IntField("length", None),
        IntField("ifindex", 0),
        IntField("iftype", 6),
        LongField("ifspeed", 0),
        IntEnumField("ifdirection", 0, sflow_if_directions),
        FlagsField("ifstatus", 0, 32, ["admin", "oper"]),
        LongField("ifin_octets", 0),
        IntField("ifin_ucast_pkts", 0),
        IntField("ifin_multicast_pkts", 0),
        IntField("ifin_broadcast_pkts", 0),
        IntField("ifin_discards", 0),
        IntField("ifin_errors", 0),
        IntField("ifin_unknown_protos", 0),
        LongField("ifout_octets", 0),
        IntField("ifout_ucast_pkts", 0),
        IntField("ifout_multicast_pkts", 0),
        IntField("ifout_broadcast_pkts", 0),
        IntField("ifout_discards", 0),
        IntField("ifout_errors", 0),
        IntField("if_promiscuous_mode", 0),
        StrLenField("pad", b"", length_from=lambda p: -p.length % 4),
    ]


class sFlowEthernetCounters(_sFlowRecord):
    name = "sFlow - Ethernet interface counters"
    fields_desc = [
        BitField("enterprise", 0, 20),
        BitField("format", 2, 12),
        IntField("length", None),
        IntField("alignment_errors", 0),
        IntField("fcs_errors", 0),
        IntField("single_collision_frames", 0),
        IntField("multiple_collision_frames", 0),
        IntField("sqe_test_errors", 0),
        IntField("deferred_transmissions", 0),
        IntField("late_collisions", 0),
        IntField("excessive_collisions", 0),
        IntField("internal_mac_transmit_errors", 0),
        IntField("carrier_sense_errors", 0),
        IntField("frame_too_longs", 0),
        IntField("internal_mac_receive_errors", 0),
        IntField("symbol_errors", 0),
        StrLenField("pad", b"", length_from=lambda p: -p.length % 4),
    ]


class sFlowVlanCounters(_sFlowRecord):
    name = "sFlow - VLAN counters"
    fields_desc = [
        BitField("enterprise", 0, 20),
        BitField("format", 5, 12),
        IntField("length", None),
        IntField("vlan_id", 0),
        LongField("octets", 0),
        IntField("ucast_pkts", 0),
        IntField("multicast_pkts", 0),
        IntField("broadcast_pkts", 0),
        IntField("discards", 0),
        StrLenField("pad", b"", length_from=lambda p: -p.length % 4),
    ]


sflow_flow_record_classes = {
    1: sFlowRawPacketHeader,
    2: sFlowEthernetFrame,
    1001: sFlowExtendedSwitch,
    1002: sFlowExtendedRouter,
}
# type: Dict[int, Type[Packet]]

sflow_counters_record_classes = {
    1: sFlowGenericInterfaceCounters,
    2: sFlowEthernetCounters,
    5: sFlowVlanCounters,
}
# type: Dict[int, Type[Packet]]


def _flow_records_cb(pkt, lst, cur, remain):
    # type: (Packet, List[Packet], Packet, bytes) -> Optional[Type[Packet]]
    if len(remain) < 8:
        return None
    tag = _sflow_tag(remain)
    if tag >> 12:
        return sFlowUnknownRecord
    return sflow_flow_record_classes.get(tag & 0x0FFF, sFlowUnknownRecord)


def _counters_records_cb(pkt, lst, cur, remain):
    # type: (Packet, List[Packet], Packet, bytes) -> Optional[Type[Packet]]
    if len(remain) < 8:
        return None
    tag = _sflow_tag(remain)
    if tag >> 12:
        return sFlowUnknownRecord
    return sflow_counters_record_classes.get(
        tag & 0x0FFF, sFlowUnknownRecord)


class sFlowFlowSample(_sFlowSample):
    name = "sFlow - Flow sample"
    _num_records_offset = 36
    fields_desc = [
        BitField("enterprise", 0, 20),
        BitField("format", 1, 12),
        IntField("length", None),
        IntField("sequence_number", 0),
        BitField("source_id_type", 0, 8),
        BitField("source_id_index", 0, 24),
        IntField("sampling_rate", 0),
        IntField("sample_pool", 0),
        IntField("dropped_packets", 0),
        IntField("input_interface", 0),
        BitField("output_format", 0, 2),
        BitField("output_value", 0, 30),
        IntField("num_records", None),
        PacketListField(
            "records", [], next_cls_cb=_flow_records_cb,
            length_from=lambda p: max(0, (p.length or 0) - 32)),
    ]


class sFlowCountersSample(_sFlowSample):
    name = "sFlow - Counters sample"
    _num_records_offset = 16
    fields_desc = [
        BitField("enterprise", 0, 20),
        BitField("format", 2, 12),
        IntField("length", None),
        IntField("sequence_number", 0),
        BitField("source_id_type", 0, 8),
        BitField("source_id_index", 0, 24),
        IntField("num_records", None),
        PacketListField(
            "records", [], next_cls_cb=_counters_records_cb,
            length_from=lambda p: max(0, (p.length or 0) - 12)),
    ]


class sFlowExpandedFlowSample(_sFlowSample):
    name = "sFlow - Expanded flow sample"
    _num_records_offset = 48
    fields_desc = [
        BitField("enterprise", 0, 20),
        BitField("format", 3, 12),
        IntField("length", None),
        IntField("sequence_number", 0),
        IntField("source_id_type", 0),
        IntField("source_id_index", 0),
        IntField("sampling_rate", 0),
        IntField("sample_pool", 0),
        IntField("dropped_packets", 0),
        IntField("input_format", 0),
        IntField("input_value", 0),
        IntField("output_format", 0),
        IntField("output_value", 0),
        IntField("num_records", None),
        PacketListField(
            "records", [], next_cls_cb=_flow_records_cb,
            length_from=lambda p: max(0, (p.length or 0) - 44)),
    ]


class sFlowExpandedCountersSample(_sFlowSample):
    name = "sFlow - Expanded counters sample"
    _num_records_offset = 20
    fields_desc = [
        BitField("enterprise", 0, 20),
        BitField("format", 4, 12),
        IntField("length", None),
        IntField("sequence_number", 0),
        IntField("source_id_type", 0),
        IntField("source_id_index", 0),
        IntField("num_records", None),
        PacketListField(
            "records", [], next_cls_cb=_counters_records_cb,
            length_from=lambda p: max(0, (p.length or 0) - 16)),
    ]


sflow_sample_classes = {
    1: sFlowFlowSample,
    2: sFlowCountersSample,
    3: sFlowExpandedFlowSample,
    4: sFlowExpandedCountersSample,
}
# type: Dict[int, Type[Packet]]


def _samples_cb(pkt, lst, cur, remain):
    # type: (Packet, List[Packet], Packet, bytes) -> Optional[Type[Packet]]
    if len(remain) < 8:
        return None
    tag = _sflow_tag(remain)
    if tag >> 12:
        return sFlowUnknownSample
    return sflow_sample_classes.get(tag & 0x0FFF, sFlowUnknownSample)


class sFlowDatagram(Packet):
    name = "sFlow"
    fields_desc = [
        IntField("version", 5),
        IntEnumField("address_type", 1, sflow_address_types),
        ConditionalField(
            IPField("agent_address", "0.0.0.0"),
            lambda p: p.address_type == 1),
        ConditionalField(
            IP6Field("agent_address_v6", "::"),
            lambda p: p.address_type == 2),
        IntField("sub_agent_id", 0),
        IntField("sequence_number", 0),
        IntField("uptime", 0),
        IntField("num_samples", None),
        PacketListField("samples", [], next_cls_cb=_samples_cb),
    ]

    def post_build(self, pkt, pay):
        # type: (bytes, bytes) -> bytes
        if self.num_samples is None:
            addr_len = 0
            if self.address_type == 1:
                addr_len = 4
            elif self.address_type == 2:
                addr_len = 16
            off = 20 + addr_len
            pkt = pkt[:off] + len(self.samples).to_bytes(4, "big") \
                + pkt[off + 4:]
        return pkt + pay


bind_bottom_up(UDP, sFlowDatagram, sport=6343)
bind_bottom_up(UDP, sFlowDatagram, dport=6343)
bind_layers(UDP, sFlowDatagram, sport=6343, dport=6343)


if __name__ == "__main__":
    from scapy.main import interact
    interact(mydict=globals(), mybanner="sFlow")
