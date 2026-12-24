# SPDX-License-Identifier: GPL-2.0-only
# This file is part of Scapy
# See https://scapy.net/ for more information
# Copyright (C) Philippe Biondi <phil@secdev.org>

"""
NVMe/TCP - the NVMe Express Fabrics TCP transport (TP 8000).

usage:
    TCP()/NVMeTCP()/NVMeTCPICReq()
    TCP()/NVMeTCP()/NVMeTCPCapsuleCmd()/
    ...NVMeCommand(opcode=2, sgl=NVMeSgl(
        ...addr=0, length=1024, descriptor_type=0, descriptor_subtype=1))

    TCP()/NVMeTCP()/NVMeTCPICResp()
    TCP()/NVMeTCP()/NVMeTCPC2HData(cid=1, data_length=512)/Raw(b"\x00"*512)
    TCP()/NVMeTCP()/NVMeTCPR2T(cid=1, r2t_offset=0, r2t_length=512)
    TCP()/NVMeTCP()/NVMeTCPH2CTerm(fes=1, fei=2)

A PDU is the 8-byte common header (NVMeTCP) followed by a type-specific
class and, for the data-carrying types, the data payload:

- NVMeTCPICReq / NVMeTCPICResp: initialize a connection
  (128-byte headers, per the Linux implementation)
- NVMeTCPCapsuleCmd: NVMeCommand (the 64-byte SQE), then the padding,
  data and data digest the header length (hlen), PDU data offset (pdo)
  and PDU length (plen) fields describe
- NVMeTCPCapsuleResp: NVMeCompletion (the 16-byte CQE)
- NVMeTCPH2CData / NVMeTCPC2HData: data PDUs; the data follows
- NVMeTCPR2T: Ready To Transfer
- NVMeTCPH2CTerm / NVMeTCPC2HTerm: terminate a connection

hlen, pdo and plen are derived on build when left at 0 (plen: the total
byte count; hlen: the fixed per-type header length; pdo: hlen, so that
the data starts right after the header -- the PDO the peer negotiated via
ICResp maxdata/cpda may be larger and is set explicitly together with a
matching payload). The header (HDGST) and data (DDGST) CRC-32C digests
are not modeled as fields: the header digest rides between the type-
specific header and the padding (offset hlen), the data digest ends the
PDU; both arrive as payload bytes. The Kickstart Discovery PDUs
(0x0a/0x0b) are named in the type enum only.

The NVMe command (SQE), completion (CQE) and SGL descriptor follow the
NVMe base format:
- NVMeCommand: opcode (raw - the admin nvme_admin_opcodes and NVM
  nvme_nvme_opcodes namespaces share the byte without queue context),
  flags (PSDT/FUSE bits), cid, nsid, mptr, SGL 1
  (the DPTR form NVMe/TCP mandates, at offset 24) and the cdw10-15
  dwords; PRP forms and per-opcode command payloads are not dissected
  further
- NVMeCompletion: dword0/dword1, sqhd, sqid, cid and the status word
- NVMeSgl (data block) / NVMeSglKeyed (keyed data block, the 3-byte
  length with 4-byte key): the last byte's high nibble is the descriptor
  type, the low nibble the subtype

NVMe/TCP runs on TCP port 4420 (IANA registered); the test packets of
the I/O queues take the ports negotiated by the Connect exchange.
"""

from scapy.packet import Packet, bind_bottom_up, bind_layers
from scapy.fields import (BitEnumField, BitField, ByteEnumField,
                          ByteField, LEIntField, LEShortEnumField,
                          LEShortField, LEThreeBytesField, LELongField,
                          PacketLenField, StrFixedLenField)
from scapy.layers.inet import TCP

# PDU types (TP 8000 1.3 Figure 25; the Kickstart Discovery values are
# named but not dissected structurally here).
nvme_tcp_pdu_types = {
    0x00: "ICReq",
    0x01: "ICResp",
    0x02: "H2CTermReq",
    0x03: "C2HTermReq",
    0x04: "CapsuleCmd",
    0x05: "CapsuleResp",
    0x06: "H2CData",
    0x07: "C2HData",
    0x09: "R2T",
    0x0a: "Kickstart Discovery Request",
    0x0b: "Kickstart Discovery Response",
}

# Fixed header lengths (NVMe/TCP 1.3 Figures 26-33): the common header,
# the type-specific header, and, for ICReq/ICResp, the padding that
# brings the header to 128 bytes (the Linux implementation's layout).
nvme_tcp_hlen = {
    0x00: 128,
    0x01: 128,
    0x02: 24,
    0x03: 24,
    0x04: 72,
    0x05: 24,
    0x06: 24,
    0x07: 24,
    0x09: 24,
}

# Fatal error statuses of the Terminate PDUs.
nvme_tcp_fatal_error_status = {
    0x01: "Invalid PDU Header Field",
    0x02: "PDU Sequence Error",
    0x03: "Header Digest Error",
    0x04: "Data Transfer Out of Range",
    0x05: "R2T Limit Exceeded",
    0x06: "Unsupported Parameter",
}

# Admin queue opcodes (kernel nvme.h nvme_admin_opcode; the NVM command
# set shares this field - e.g. 0x01 is "Write" there - so the SQE opcode
# below stays a plain byte and callers pick the dict they mean).
nvme_admin_opcodes = {
    0x00: "Delete I/O Submission Queue",
    0x01: "Create I/O Submission Queue",
    0x02: "Get Log Page",
    0x04: "Delete I/O Completion Queue",
    0x05: "Create I/O Completion Queue",
    0x06: "Identify",
    0x08: "Abort",
    0x09: "Set Features",
    0x0a: "Get Features",
    0x0c: "Asynchronous Event Request",
    0x0d: "Namespace Management",
    0x10: "Firmware Commit",
    0x11: "Firmware Image Download",
    0x14: "Device Self-test",
    0x15: "Namespace Attachment",
    0x18: "Keep Alive",
    0x19: "Directive Send",
    0x1a: "Directive Receive",
    0x1c: "Virtualization Management",
    0x1d: "NVMe-MI Send",
    0x1e: "NVMe-MI Receive",
    0x7c: "Database Memory Buffer",
    0x7f: "Fabrics",
    0x80: "Format NVM",
    0x81: "Security Send",
    0x82: "Security Receive",
    0x84: "Sanitize",
}

# NVM command set opcodes (kernel nvme.h nvme_opcode).
nvme_nvme_opcodes = {
    0x00: "Flush",
    0x01: "Write",
    0x02: "Read",
    0x04: "Write Uncorrectable",
    0x05: "Compare",
    0x08: "Write Zeroes",
    0x09: "Dataset Management",
    0x0c: "Verify",
    0x0d: "Reservation Register",
    0x0e: "Reservation Report",
    0x11: "Reservation Acquire",
    0x15: "Reservation Release",
}

# SGL descriptor types (kernel nvme.h; the high nibble of the SGL
# identifier byte).
nvme_sgl_descriptor_types = {
    0x00: "SGL Data Block",
    0x01: "Bit Bucket",
    0x02: "SGL Segment",
    0x03: "SGL Last Segment",
    0x04: "Keyed SGL Data Block",
    0x05: "Transport SGL Data Block",
    0x0f: "Vendor Specific",
}

nvme_sgl_descriptor_subtypes = {
    0x00: "Address",
    0x01: "Offset",
    0x02: "Transport A",
    0x03: "In-Line",
    0x0f: "Vendor Specific",
}

# Completion status code types (kernel nvme.h NVME_SCT_*; the value is
# the field shifted to its wire position).
nvme_status_code_types = {
    0x0: "Generic Command Status",
    0x1: "Command Specific Status",
    0x2: "Media and Data Integrity Error",
    0x3: "Path Related Status",
}

nvme_fuse_operations = {
    0x0: "Normal Operation",
    0x1: "Fused Operation, First Command",
    0x2: "Fused Operation, Second Command",
    0x3: "Reserved",
}


class NVMeSgl(Packet):
    """SGL Data Block descriptor (addr, 32-bit length, reserved)."""
    fields_desc = [
        LELongField("addr", 0),
        LEIntField("length", 0),
        StrFixedLenField("rsvd", b"\x00\x00\x00", length=3),
        BitEnumField("descriptor_type", 0, 4, nvme_sgl_descriptor_types),
        BitEnumField("descriptor_subtype", 0, 4,
                     nvme_sgl_descriptor_subtypes),
    ]

    def __len__(self):
        return 16


class NVMeSglKeyed(Packet):
    """Keyed SGL Data Block descriptor (addr, 24-bit length, key)."""
    fields_desc = [
        LELongField("addr", 0),
        LEThreeBytesField("length", 0),
        LEIntField("key", 0),
        BitEnumField("descriptor_type", 4, 4, nvme_sgl_descriptor_types),
        BitEnumField("descriptor_subtype", 0, 4,
                     nvme_sgl_descriptor_subtypes),
    ]

    def __len__(self):
        return 16


class NVMeSglField(PacketLenField):
    """SGL descriptor slot: a Keyed Data Block (type 0x4) when the SGL
    identifier byte's high nibble says so, a Data Block otherwise. The
    slot is a fixed 16 bytes inside the submission queue entry."""
    __slots__ = ["cls", "kcls"]

    def __init__(self, name, default, cls, kcls):
        self.cls = cls
        self.kcls = kcls
        PacketLenField.__init__(self, name, default, cls,
                                length_from=lambda pkt: 16)

    def getfield(self, pkt, s):
        if len(s) >= 16 and (s[15] >> 4) == 4:
            return s[16:], self.kcls(s[:16])
        return PacketLenField.getfield(self, pkt, s)


class NVMeCommand(Packet):
    """The generic NVMe submission queue entry (64 bytes). The opcode is
    left raw: without the queue context the admin (nvme_admin_opcodes)
    and NVM (nvme_nvme_opcodes) namespaces are indistinguishable."""
    fields_desc = [
        ByteField("opcode", 0),
        # Command flags: bits 7:6 choose the DPTR form (PSDT) and bits 1:0
        # the fused operation; NVMe/TCP uses the SGL 1 form (PSDT 01b) at
        # offset 24.
        BitEnumField("psdt", 0, 2, {
            0x0: "PRP",
            0x1: "SGL 1",
            0x2: "SGL 2",
        }),
        BitField("rsvd_flags", 0, 4),
        BitEnumField("fuse", 0, 2, nvme_fuse_operations),
        LEShortField("cid", 0),
        LEIntField("nsid", 0),
        LELongField("rsvd", 0),
        LELongField("mptr", 0),
        NVMeSglField("sgl", NVMeSgl(), NVMeSgl, NVMeSglKeyed),
        LEIntField("cdw10", 0),
        LEIntField("cdw11", 0),
        LEIntField("cdw12", 0),
        LEIntField("cdw13", 0),
        LEIntField("cdw14", 0),
        LEIntField("cdw15", 0),
    ]

    def __len__(self):
        return 64


class NVMeCompletion(Packet):
    """The generic NVMe completion queue entry (16 bytes)."""
    fields_desc = [
        LEIntField("dword0", 0),
        LEIntField("dword1", 0),
        LEShortField("sqhd", 0),
        LEShortField("sqid", 0),
        LEShortField("cid", 0),
        # The status word is little-endian: a negative tot_size on the
        # first bit and a negative end_tot_size on the last one make the
        # bit group reverse its bytes (see the BitField docstring).
        BitEnumField("dnr", 0, 1, {
            0: "Retry Allowed", 1: "Do not Retry"}, tot_size=-2),
        BitEnumField("m", 0, 1, {
            0: "No More Information",
            1: "More Information in Log Page"}),
        BitEnumField(
            "crd", 0, 2,
            {0x0: "No CRD", 0x1: "CRD 1", 0x2: "CRD 2", 0x3: "CRD 3"}),
        BitEnumField("sct", 0, 3, nvme_status_code_types),
        BitEnumField("sc", 0, 8, {
            0x00: "Successful Completion"}),
        BitEnumField("p", 0, 1, {0: "Phase Tag Clear", 1: "Phase Tag Set"},
                     end_tot_size=-2),
    ]

    def __len__(self):
        return 16


class NVMeTCPICReq(Packet):
    """Initialize Connection Request (128-byte header)."""
    fields_desc = [
        LEShortField("pfv", 0),
        ByteField("hpda", 0),
        BitField("rsvd_digest", 0, 6),
        BitField("data_digest", 0, 1),
        BitField("hdr_digest", 0, 1),
        LEIntField("maxr2t", 0),
        StrFixedLenField("rsvd", b"\x00" * 112, length=112),
    ]


class NVMeTCPICResp(Packet):
    """Initialize Connection Response (128-byte header)."""
    fields_desc = [
        LEShortField("pfv", 0),
        ByteField("cpda", 0),
        BitField("rsvd_digest", 0, 6),
        BitField("data_digest", 0, 1),
        BitField("hdr_digest", 0, 1),
        LEIntField("maxdata", 0),
        StrFixedLenField("rsvd", b"\x00" * 112, length=112),
    ]


class NVMeTCPH2CTerm(Packet):
    """Host to Controller Terminate Connection Request (24-byte header,
    reserved out to the offset where the terminated PDU started)."""
    fields_desc = [
        LEShortEnumField("fes", 0, nvme_tcp_fatal_error_status),
        # The 4 bytes are the PDU Header Field Offset (invalid PDU header
        # field), the Header Digest Offset (header digest error) or the
        # Unsupported Parameter Offset (unsupported parameter); the spec
        # figure names the union.
        LEIntField("fei", 0),
        StrFixedLenField("rsvd", b"\x00" * 10, length=10),
    ]


class NVMeTCPC2HTerm(Packet):
    """Controller to Host Terminate Connection Request (24-byte header)."""
    fields_desc = [
        LEShortEnumField("fes", 0, nvme_tcp_fatal_error_status),
        LEIntField("fei", 0),
        StrFixedLenField("rsvd", b"\x00" * 10, length=10),
    ]


class NVMeTCPCapsuleCmd(Packet):
    """Capsule Command: an NVMeCommand, then the padding and data the
    common header's hlen/pdo/plen describe."""
    fields_desc = [
        PacketLenField("sqe", NVMeCommand(), NVMeCommand,
                       length_from=lambda pkt: 64),
    ]


class NVMeTCPCapsuleResp(Packet):
    """Capsule Response: an NVMeCompletion."""
    fields_desc = [
        PacketLenField("cqe", NVMeCompletion(), NVMeCompletion,
                       length_from=lambda pkt: 16),
    ]


class NVMeTCPR2T(Packet):
    """Ready To Transfer."""
    fields_desc = [
        LEShortField("cid", 0),
        LEShortField("ttag", 0),
        LEIntField("r2t_offset", 0),
        LEIntField("r2t_length", 0),
        LEIntField("rsvd", 0),
    ]


class NVMeTCPH2CData(Packet):
    """Host to Controller Data (the data follows)."""
    fields_desc = [
        LEShortField("cid", 0),
        LEShortField("ttag", 0),
        LEIntField("data_offset", 0),
        LEIntField("data_length", 0),
        LEIntField("rsvd", 0),
    ]


class NVMeTCPC2HData(NVMeTCPH2CData):
    """Controller to Host Data (the data follows)."""


nvme_tcp_pdu_cls = {
    0x00: NVMeTCPICReq,
    0x01: NVMeTCPICResp,
    0x02: NVMeTCPH2CTerm,
    0x03: NVMeTCPC2HTerm,
    0x04: NVMeTCPCapsuleCmd,
    0x05: NVMeTCPCapsuleResp,
    0x06: NVMeTCPH2CData,
    0x07: NVMeTCPC2HData,
    0x09: NVMeTCPR2T,
}


class NVMeTCP(Packet):
    name = "NVMeTCP"
    fields_desc = [
        ByteEnumField("pdu_type", 0, nvme_tcp_pdu_types),
        BitField("rsvd_flags", 0, 4),
        BitField("data_success", 0, 1),
        BitField("data_last", 0, 1),
        BitField("ddgst", 0, 1),
        BitField("hdgst", 0, 1),
        ByteField("hlen", 0),
        ByteField("pdo", 0),
        LEIntField("plen", 0),
    ]

    def post_build(self, pkt, pay):
        if self.pdu_type == 0:
            # The payload class tells the PDU type when it is left at the
            # ICReq default.
            for t, cls in nvme_tcp_pdu_cls.items():
                if self.payload.__class__ is cls:
                    pkt = bytes([t]) + pkt[1:]
                    break
        ptype = pkt[0]
        if self.hlen == 0:
            hlen = nvme_tcp_hlen.get(ptype)
            if hlen:
                pkt = pkt[:2] + bytes([hlen]) + pkt[3:]
        if self.plen == 0:
            pkt = pkt[:4] + len(pkt + pay).to_bytes(4, "little") + pkt[8:]
        # A PDU that carries data (its byte count beyond the fixed header)
        # starts it right after the header; the data PDUs always do, even
        # with a zero length. The ICResp-negotiated cpda may ask for a
        # larger PDO: set hlen, pdo and plen explicitly then.
        if self.pdo == 0 and (
                ptype in (0x06, 0x07) or len(pkt + pay) > pkt[2]):
            pkt = pkt[:3] + bytes([pkt[2]]) + pkt[4:]
        return pkt + pay

    def guess_payload_class(self, payload):
        cls = nvme_tcp_pdu_cls.get(self.pdu_type)
        if cls is not None:
            return cls
        return Packet.guess_payload_class(self, payload)


bind_layers(TCP, NVMeTCP, dport=4420)
bind_bottom_up(TCP, NVMeTCP, sport=4420)
