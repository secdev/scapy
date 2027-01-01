# SPDX-License-Identifier: GPL-2.0-only
# This file is part of Scapy
# See https://scapy.net/ for more information
# Copyright (C) 2026 randomizedcoder <https://github.com/randomizedcoder>

# scapy.contrib.description = eCPRI (enhanced Common Public Radio Interface)
# scapy.contrib.status = loads

"""
eCPRI (enhanced Common Public Radio Interface)

Implements the eCPRI specification (v2.0/2.1, publicly available at
https://www.ecpri.org/) common header and the message bodies of the
real-time messages used on 5G fronthaul (IQ data, bit sequence,
real-time control, generic data transfer, one-way delay measurement).

The eCPRI message types are carried either directly over Ethernet
(EtherType 0xAEFE) or over UDP/IP.  The C bit in the common header
marks concatenated messages: one more eCPRI message follows the body of
this message inside the same eCPRI PDU.

    Ether()/eCPRI()/ECPRI_IQ_Data(pc_id=0x1234, seq_id=0x5678,
                                  iq_data=b"\x01\x02")
    eCPRI(revision=1, c=1)/ECPRI_RT_Control(rtc_id=1, seq_id=2)/eCPRI()\
        /ECPRI_One_Way_Delay_Measure(measurement_id=3)

The Payload Size is derived from the body on build.
"""

from scapy.config import conf
from scapy.error import warning
from scapy.fields import (
    BitField,
    ByteEnumField,
    StrLenField,
    XShortField,
    XByteField,
    XIntField,
    XLongField,
)
from scapy.layers.l2 import Ether
from scapy.packet import Packet, bind_layers

_ecpri_revision = 1

ecpri_msg_types = {
    0x00: "IQ Data",
    0x01: "Bit Sequence",
    0x02: "Real-Time Control Data",
    0x03: "Generic Data Transfer",
    0x04: "Remote Memory Access",
    0x05: "One-Way Delay Measurement",
    0x06: "Remote Reset",
    0x07: "Event Indication",
    0x08: "IWF Start-Up",
    0x09: "IWF Operation",
    0x0A: "IWF Mapping",
    0x0B: "IWF Delay Control",
    0x0C: "Reserved",
    0x40: "Vendor Specific",
}


ecpri_owdm_action_types = {
    0x00: "Request",
    0x01: "Request with Follow_Up",
    0x02: "Response",
    0x03: "Remote Request",
    0x04: "Remote request with Follow_Up",
    0x05: "Follow_Up",
}


class _ECPRIElement(Packet):
    """Common machinery for eCPRI message bodies.

    The body of a message is followed by the next eCPRI common header
    when the predecessor message has its C bit set (message
    concatenation, eCPRI spec section 4.2).
    """

    def guess_payload_class(self, payload):
        parent = self.underlayer
        if parent is not None and getattr(parent, "c", 0):
            return eCPRI
        return Packet.guess_payload_class(self, payload)

    def _body_length(self):
        """Bytes the fixed part of this body occupies; the trailing
        StrLenField bound derives its length from the common header's
        Payload Size minus this."""
        return 0


class ECPRI_IQ_Data(_ECPRIElement):
    name = "eCPRI - IQ Data"

    def _body_length(self):
        return 4

    fields_desc = [
        XShortField("pc_id", 0),
        XShortField("seq_id", 0),
        StrLenField(
            "iq_data", b"",
            length_from=lambda pkt: max(
                0, pkt.underlayer.payload_size - pkt._body_length()
            ),
        ),
    ]


class ECPRI_Bit_Seq(_ECPRIElement):
    name = "eCPRI - Bit Sequence"

    def _body_length(self):
        return 2

    fields_desc = [
        XShortField("seq_id", 0),
        StrLenField(
            "bit_seq", b"",
            length_from=lambda pkt: max(
                0, pkt.underlayer.payload_size - pkt._body_length()
            ),
        ),
    ]


class ECPRI_RT_Control(_ECPRIElement):
    name = "eCPRI - Real-Time Control Data"

    def _body_length(self):
        return 4

    fields_desc = [
        XShortField("rtc_id", 0),
        XShortField("seq_id", 0),
        StrLenField(
            "rtc_data", b"",
            length_from=lambda pkt: max(
                0, pkt.underlayer.payload_size - pkt._body_length()
            ),
        ),
    ]


class ECPRI_Gen_Data_Transfer(_ECPRIElement):
    name = "eCPRI - Generic Data Transfer"
    fields_desc = [
        XIntField("seq_id", 0),
        StrLenField(
            "gen_data", b"",
            length_from=lambda pkt: max(
                0,
                pkt.underlayer.payload_size - 4,
            ),
        ),
    ]


class ECPRI_One_Way_Delay_Measure(_ECPRIElement):
    """One-Way Delay Measurement (eCPRI spec section 5.6).

    The 20-byte body is uniform across action types: Measurement ID
    (8 bits), Action Type (8 bits), Time Stamp (48-bit seconds +
    32-bit nanoseconds) and the 64-bit Compensation Value (meaningful
    in responses and remote requests).
    """
    name = "eCPRI - One-Way Delay Measurement"
    fields_desc = [
        XByteField("measurement_id", 0),
        ByteEnumField(
            "action_type", 0, ecpri_owdm_action_types),
        BitField("sec", 0, 48),
        BitField("nanosec", 0, 32),
        XLongField("compensation_value", 0),
    ]


class eCPRI(Packet):
    name = "eCPRI"
    fields_desc = [
        BitField("revision", _ecpri_revision, 4),
        BitField("reserved", 0, 3),
        BitField("c", 0, 1),
        ByteEnumField("msg_type", 0, ecpri_msg_types),
        # Payload Size: length in bytes of this message's body only
        # (excludes the 4-byte common header and any concatenated
        # messages that follow).
        XShortField("payload_size", None),
    ]

    def post_build(self, pkt, pay):
        # Default the Payload Size to the length of this message's body
        # only (bytes 2-3): the built payload layer, excluding any
        # concatenated message chained after it (C bit).
        if self.payload_size is None:
            body = len(self.payload.self_build()) if self.payload else 0
            pkt = pkt[:2] + body.to_bytes(2, "big") + pkt[4:]
        if len(pkt) + len(pay) > 1500:
            warning("eCPRI: message exceeds the 1500-byte PDU limit")
        return pkt + pay

    def guess_payload_class(self, payload):
        if self.msg_type == 0x00:
            return ECPRI_IQ_Data
        if self.msg_type == 0x01:
            return ECPRI_Bit_Seq
        if self.msg_type == 0x02:
            return ECPRI_RT_Control
        if self.msg_type == 0x03:
            return ECPRI_Gen_Data_Transfer
        if self.msg_type == 0x05:
            return ECPRI_One_Way_Delay_Measure
        return conf.raw_layer


bind_layers(Ether, eCPRI, type=0xAEFE)
# eCPRI over UDP/IP uses deployment-specific ports (the spec defines no
# default); bind per deployment, e.g. bind_layers(UDP, eCPRI, dport=5432).


if __name__ == "__main__":
    from scapy.main import interact
    interact(mydict=globals(), mybanner="eCPRI")
