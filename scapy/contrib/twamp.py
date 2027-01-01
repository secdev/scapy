# SPDX-License-Identifier: GPL-2.0-only
# This file is part of Scapy
# See https://scapy.net/ for more information
# Copyright (C) 2026 randomizedcoder <https://github.com/randomizedcoder>

# scapy.contrib.description = Two-Way Active Measurement Protocol (TWAMP)
# scapy.contrib.status = loads

"""
TWAMP (Two-Way Active Measurement Protocol) - RFC 5357.

Implements the TWAMP-Test measurement packets of RFC 5357 (Section 4)
and the TWAMP-Control messages of RFC 5357 (Section 3), which reuse
the OWAMP-Control formats of RFC 4656.

TWAMP-Test packets are unsegmented and self-describing, so both the
Session-Sender packet and the Session-Reflector packet (sender packet
plus the reflector extension of RFC 5357, Section 4.2.1) dissect and
build standalone.  The sender packet is also the OWAMP-Test packet
format of RFC 4656, Section 4.1.2 (``OWAMPTest`` is an alias).

TWAMP-Control has no per-message type field: the message carried by a
TCP segment is determined by the position in the conversation, as
tracked by the Wireshark dissector's state machine.  Each message is
therefore its own class, and only the Server-Greeting, which the server
always sends first (RFC 5357, Section 3.1), is bound to the TWAMP
TCP port 862::

    IP()/TCP()/TWAMPServerGreeting()                       # server, first
    IP()/TCP()/TWAMPSetupResponse()                        # client
    IP()/TCP()/TWAMPServerStart()
    IP()/TCP()/TWAMPRequestTWSession(
        ipvn=6, sender_address="2001:db8::1",
        receiver_address="2001:db8::2", sender_port=41000,
        receiver_port=5000, padding_length=64)
    IP()/TCP()/TWAMPAcceptSession(receiver_port=6000)
    IP()/TCP()/TWAMPStartSessions()
    IP()/TCP()/TWAMPStartSessionsAck()
    IP()/TCP()/TWAMPStopSessions()

TWAMP-Test packets have no fixed UDP ports (the ports are negotiated
by Request-TW-Session/Accept-Session), so bind them per deployment,
e.g. ``bind_layers(UDP, TWAMPTestSender, dport=41000)``.

Timestamps are stored as the raw 64-bit wire value in every direction,
regardless of the error-estimate Z bit, so packets round-trip
byte-exactly and attribute parsing never depends on field order.  Only
the rendering follows the Z bit: NTP 64-bit format (RFC 5357, citing
RFC 4656, Section 4.1.2) when clear, truncated PTP format (RFC 8186)
when set - the same rule the Wireshark dissector applies.

References:
    * `A Two-Way Active Measurement Protocol (TWAMP) [RFC 5357]
      <https://www.rfc-editor.org/rfc/rfc5357.html>`_
    * `A One-Way Active Measurement Protocol (OWAMP) [RFC 4656]
      <https://www.rfc-editor.org/rfc/rfc4656.html>`_
    * `Support of the IEEE 1588 Timestamp Format in a Two-Way Active
      Measurement Protocol (TWAMP) [RFC 8186]
      <https://www.rfc-editor.org/rfc/rfc8186.html>`_
"""

import time

from scapy.config import conf
from scapy.fields import (
    BitEnumField,
    BitField,
    ByteEnumField,
    ByteField,
    Field,
    FlagsField,
    IntEnumField,
    IntField,
    IP6Field,
    IPField,
    LongField,
    PacketField,
    ShortField,
    StrField,
    XStrFixedLenField,
)
from scapy.layers.inet import TCP
from scapy.packet import Packet, bind_layers

twamp_modes = {
    1: "Unauthenticated",
    2: "Authenticated",
    4: "Encrypted",
}

twamp_accept = {
    0: "OK",
    1: "Failure, reason unspecified",
    2: "Internal error",
    3: "Some aspect of request is not supported",
    4: "Cannot perform request due to permanent resource limitations",
    5: "Cannot perform request due to temporary resource limitations",
}

twamp_commands = {
    0: "Reserved",
    1: "Forbidden",
    2: "Start-Sessions",
    3: "Stop-Sessions",
    4: "Reserved",
    5: "Request-TW-Session",
    6: "Experimentation",
}

_sync_types = {
    0: "No external synchronization for the time source",
    1: "Clock synchronized to UTC using an external source",
}

_timestamp_types = {
    0: "NTP 64-bit timestamp format",
    1: "Truncated PTP timestamp format (RFC 8186)",
}

_NTP_BASETIME = 2208988800  # seconds between 1900-01-01 and 1970-01-01


class TWAMPErrorEstimate(Packet):
    """
    The Error Estimate field of the TWAMP-Test and OWAMP-Test packets
    (defined in Section 4.1.2 of `RFC 4656
    <https://www.rfc-editor.org/rfc/rfc4656.html>`_) is reported below::

        0                   1
        0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5
        +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
        |S|Z|   Scale   |   Multiplier  |
        +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

    ``S`` is set when the timestamp was taken by a clock synchronized
    to UTC using an external source.  ``Z`` selects the timestamp
    format of the same packet: NTP 64-bit when clear, truncated PTP
    (RFC 8186) when set.  ``Scale`` and ``Multiplier`` are linked by::

        ErrorEstimate = Multiplier*2^(-32)*2^Scale (in seconds)
    """

    name = "TWAMP Error Estimate"
    fields_desc = [
        BitEnumField("S", 0, 1, _sync_types),
        BitEnumField("Z", 0, 1, _timestamp_types),
        BitField("scale", 0, 6),
        ByteField("multiplier", 1),
    ]

    def guess_payload_class(self, payload):
        # The trailing bytes of the containing packet are not part of
        # the Error Estimate; hand them back as padding.
        return conf.padding_layer


class TWAMPTimeStampField(LongField):
    """
    64-bit TWAMP timestamp, kept as the raw wire value in every
    direction (build, dissection, attribute access) so that packets
    round-trip byte-exactly and parsing never depends on field order.

    Only the rendering follows the Z bit of the Error Estimate named by
    ``zbit`` (dotted attribute path, e.g. ``"error_estimate"`` or
    ``"error_estimate_sender"``; ``None`` for the always-NTP control
    message timestamps):

    - Z bit clear (RFC 5357): NTP 64-bit format, 32 bits of seconds
      since 1900 followed by 32 bits of fractional seconds;
    - Z bit set (RFC 8186): truncated PTP format, 32 bits of seconds
      since 1970 followed by 32 bits of nanoseconds.
    """

    __slots__ = ["zbit"]

    def __init__(self, name, default, zbit=None):
        LongField.__init__(self, name, default)
        self.zbit = zbit

    def _zbit(self, pkt):
        # type: (Optional[Packet]) -> int
        if pkt is None or self.zbit is None:
            return 0
        obj = pkt
        for part in self.zbit.split("."):
            obj = getattr(obj, part, None)
            if obj is None:
                return 0
        try:
            return obj.Z
        except AttributeError:
            return 0

    def i2repr(self, pkt, val):
        # type: (Optional[Packet], int) -> str
        if val is None:
            val = 0
        secs = val >> 32
        low = val & 0xFFFFFFFF
        if self._zbit(pkt):
            return "%s.%09d +0000 (%d)" % (
                time.strftime("%a, %d %b %Y %H:%M:%S", time.gmtime(secs)),
                low, val)
        if val < _NTP_BASETIME:
            return str(val)
        return "%s.%09d +0000 (%d)" % (
            time.strftime(
                "%a, %d %b %Y %H:%M:%S",
                time.gmtime(secs - _NTP_BASETIME)),
            low * 1000000000 // 2 ** 32, val)


class TWAMPAddressField(Field[str, bytes]):
    """
    16-octet address slot of the Request-TW-Session message (defined in
    Section 3.5 of `RFC 4656 <https://www.rfc-editor.org/rfc/rfc4656.html>`_).

    When IPVN is 6 the slot carries an IPv6 address; otherwise it
    carries an IPv4 address in its first four octets followed by 12
    MBZ octets, matching the sender_ipv4/sender_ipv6 dissection of the
    Wireshark TWAMP dissector.
    """

    __slots__ = ["ip4", "ip6"]

    def __init__(self, name, default):
        # type: (str, str) -> None
        self.ip4 = IPField(name, default)
        self.ip6 = IP6Field(name, "::")
        Field.__init__(self, name, default, "16s")

    def _is6(self, pkt):
        # type: (Optional[Packet]) -> bool
        return pkt is not None and pkt.getfieldval("ipvn") == 6

    def any2i(self, pkt, x):
        # type: (Optional[Packet], Any) -> str
        if self._is6(pkt):
            return self.ip6.any2i(pkt, x)
        return self.ip4.any2i(pkt, x)

    def i2repr(self, pkt, x):
        # type: (Optional[Packet], str) -> str
        if self._is6(pkt):
            return self.ip6.i2repr(pkt, x)
        return self.ip4.i2repr(pkt, x)

    def i2m(self, pkt, x):
        # type: (Optional[Packet], str) -> bytes
        if self._is6(pkt):
            return self.ip6.i2m(pkt, x)
        return self.ip4.i2m(pkt, x) + b"\x00" * 12

    def m2i(self, pkt, x):
        # type: (Optional[Packet], bytes) -> str
        if self._is6(pkt):
            return self.ip6.m2i(pkt, x)
        return self.ip4.m2i(pkt, x[:4])

    def getfield(self, pkt, s):
        # type: (Packet, bytes) -> Tuple[bytes, str]
        return s[16:], self.m2i(pkt, s[:16])

    def addfield(self, pkt, s, val):
        # type: (Packet, bytes, str) -> bytes
        return s + self.i2m(pkt, val)


class TWAMPTestSender(Packet):
    """
    TWAMP-Test Session-Sender packet (RFC 5357, Section 4.1.1)::

        0                   1                   2                   3
        0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                        Sequence Number                        |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                          Timestamp                            |
       |                                                               |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |        Error Estimate         |             Padding           |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       ~                             Padding                           ~
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

    The same packet format is the OWAMP-Test packet of RFC 4656,
    Section 4.1.2 (see ``OWAMPTest``).
    """

    name = "TWAMP-Test Sender"
    fields_desc = [
        IntField("seq", 0),
        TWAMPTimeStampField("timestamp", 0, "error_estimate"),
        PacketField("error_estimate", TWAMPErrorEstimate(),
                    TWAMPErrorEstimate),
        StrField("padding", b""),
    ]


class TWAMPTestReflector(Packet):
    """
    TWAMP-Test Session-Reflector packet (RFC 5357, Section 4.2.1) - a
    sender packet extended by the reflector::

        0                   1                   2                   3
        0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                        Sequence Number                        |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                          Timestamp                            |
       |                                                               |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |        Error Estimate         |              MBZ              |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                       Receive Timestamp                       |
       |                                                               |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                 Session-Sender Sequence Number                |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                    Session-Sender Timestamp                   |
       |                                                               |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       | Session-Sender Error Estimate |             MBZ               |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |Ses-Sender TTL |                    Padding                    |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

    The receive timestamp format follows the Z bit of the reflector's
    own Error Estimate, the echoed sender timestamp format follows the
    Z bit of the echoed Session-Sender Error Estimate, exactly as in
    the Wireshark dissector.
    """

    name = "TWAMP-Test Reflector"
    fields_desc = [
        IntField("seq", 0),
        TWAMPTimeStampField("timestamp", 0, "error_estimate"),
        PacketField("error_estimate", TWAMPErrorEstimate(),
                    TWAMPErrorEstimate),
        ShortField("mbz1", 0),
        TWAMPTimeStampField("receive_timestamp", 0, "error_estimate"),
        IntField("sender_seq", 0),
        TWAMPTimeStampField("sender_timestamp", 0,
                            "error_estimate_sender"),
        PacketField("error_estimate_sender", TWAMPErrorEstimate(),
                    TWAMPErrorEstimate),
        ShortField("mbz2", 0),
        ByteField("sender_ttl", 255),
        StrField("padding", b""),
    ]


#: The OWAMP-Test packet of RFC 4656, Section 4.1.2 has the same
#: format as the TWAMP-Test sender packet.
OWAMPTest = TWAMPTestSender


class TWAMPServerGreeting(Packet):
    """
    TWAMP-Control Server-Greeting (RFC 5357, Section 3.1; format from
    RFC 4656, Section 3.1) - always the first message of a TWAMP
    control connection::

        0                   1                   2                   3
        0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                                                               |
       |                        Unused (12 octets)                     |
       |                                                               |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                         Modes (4 octets)                      |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                                                               |
       |                     Challenge (16 octets)                     |
       |                                                               |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                                                               |
       |                        Salt (16 octets)                        |
       |                                                               |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                        Count (4 octets)                       |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                                                               |
       |                        Unused (12 octets)                     |
       |                                                               |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    """

    name = "TWAMP-Control Server Greeting"
    fields_desc = [
        XStrFixedLenField("unused", b"", 12),
        FlagsField("modes", 1, 32,
                   ["Unauthenticated", "Authenticated", "Encrypted"]),
        XStrFixedLenField("challenge", b"", 16),
        XStrFixedLenField("salt", b"", 16),
        IntField("count", 1024),
        XStrFixedLenField("mbz", b"", 12),
    ]


class TWAMPSetupResponse(Packet):
    """
    TWAMP-Control Set-Response sent by the Control-Client in response
    to the Server-Greeting (RFC 5357, Section 3.1; format from
    RFC 4656, Section 3.1)::

        0                   1                   2                   3
        0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                          Mode (4 octets)                      |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                                                               |
       |                     Key ID (80 octets)                         |
       |...                                                            |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                                                               |
       |                     Token (64 octets)                         |
       |...                                                            |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                                                               |
       |                     IV (16 octets)                            |
       |                                                               |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    """

    name = "TWAMP-Control Set-Response"
    fields_desc = [
        IntEnumField("mode", 1, twamp_modes),
        XStrFixedLenField("keyid", b"", 80),
        XStrFixedLenField("token", b"", 64),
        XStrFixedLenField("iv", b"", 16),
    ]


class TWAMPServerStart(Packet):
    """
    TWAMP-Control Server-Start (RFC 5357, Section 3.1; format from
    RFC 4656, Section 3.1) - the server response to the Set-Response::

        0                   1                   2                   3
        0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                        MBZ (15 octets)                        |
       |...                                                            |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |      Accept      |                                             |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                        IV (16 octets)                         |
       |...                                                            |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                     StartTime (8 octets)                      |
       |                                                               |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                        MBZ (8 octets)                         |
       |                                                               |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    """

    name = "TWAMP-Control Server-Start"
    fields_desc = [
        XStrFixedLenField("mbz1", b"", 15),
        ByteEnumField("accept", 0, twamp_accept),
        XStrFixedLenField("iv", b"", 16),
        TWAMPTimeStampField("server_uptime", 0),
        XStrFixedLenField("mbz2", b"", 8),
    ]


class TWAMPRequestTWSession(Packet):
    """
    TWAMP-Control Request-TW-Session (RFC 5357, Section 5; format from
    RFC 4656, Section 3.5, without the schedule slot descriptions)::

        0                   1                   2                   3
        0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |  Command Number  |  MBZ  | IPVN  |  Conf-Sender  | Conf-Receiver|
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                  Number of Schedule Slots                     |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                      Number of Packets                        |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |          Sender Port          |         Receiver Port         |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                        Sender Address                         |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |           Sender Address (cont.) or MBZ (12 octets)           |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                       Receiver Address                        |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |          Receiver Address (cont.) or MBZ (12 octets)          |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                        SID (16 octets)                        |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                         Padding Length                        |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                           Start Time                          |
       |                                                               |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                       Timeout, (8 octets)                     |
       |                                                               |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                       Type-P Descriptor                       |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                         MBZ (8 octets)                        |
       |                                                               |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                        HMAC (16 octets)                       |
       |                                                               |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

    Per RFC 5357 the Command Number is 5 (the field is named
    ``command_number`` to avoid the collision with the
    ``Packet.command()`` method), Conf-Sender and Conf-Receiver
    must be zero, the SID must be zero, and the sender and receiver
    addresses may be left as 0.0.0.0 (or ::) to use the addresses of
    the TWAMP-Control connection; with IPVN 6 both address fields
    must be set to IPv6 addresses.
    """

    name = "TWAMP-Control Request-TW-Session"
    fields_desc = [
        ByteEnumField("command_number", 5, twamp_commands),
        BitField("mbz1", 0, 4),
        BitField("ipvn", 4, 4),
        ByteField("conf_sender", 0),
        ByteField("conf_receiver", 0),
        IntField("number_of_schedule_slots", 0),
        IntField("number_of_packets", 0),
        ShortField("sender_port", 0),
        ShortField("receiver_port", 0),
        TWAMPAddressField("sender_address", "0.0.0.0"),
        TWAMPAddressField("receiver_address", "0.0.0.0"),
        XStrFixedLenField("sid", b"", 16),
        IntField("padding_length", 0),
        TWAMPTimeStampField("start_time", 0),
        TWAMPTimeStampField("timeout", 0),
        IntField("type_p", 0),
        XStrFixedLenField("mbz2", b"", 8),
        XStrFixedLenField("hmac", b"", 16),
    ]


class TWAMPAcceptSession(Packet):
    """
    TWAMP-Control Accept-Session (RFC 5357, Section 5; format from
    RFC 4656, Section 3.5)::

        0                   1                   2                   3
        0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |    Accept    |    MBZ    |           Port                     |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                        SID (16 octets)                        |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                        MBZ (12 octets)                        |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                        HMAC (16 octets)                        |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    """

    name = "TWAMP-Control Accept-Session"
    fields_desc = [
        ByteEnumField("accept", 0, twamp_accept),
        ByteField("mbz1", 0),
        ShortField("receiver_port", 0),
        XStrFixedLenField("sid", b"", 16),
        XStrFixedLenField("mbz2", b"", 12),
        XStrFixedLenField("hmac", b"", 16),
    ]


class TWAMPStartSessions(Packet):
    """
    TWAMP-Control Start-Sessions (RFC 5357, Section 3.7)::

        0                   1                   2                   3
        0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |  Command Number |                MBZ (15 octets)              |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                        HMAC (16 octets)                       |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    """

    name = "TWAMP-Control Start-Sessions"
    fields_desc = [
        ByteEnumField("command_number", 2, twamp_commands),
        XStrFixedLenField("mbz1", b"", 15),
        XStrFixedLenField("hmac", b"", 16),
    ]


class TWAMPStartSessionsAck(Packet):
    """
    TWAMP-Control Start-Sessions ACK (RFC 5357, Section 3.7) - the
    server response to Start-Sessions.  Same layout as Start-Sessions,
    with the Accept field in place of the Command Number.
    """

    name = "TWAMP-Control Start-Sessions ACK"
    fields_desc = [
        ByteEnumField("accept", 0, twamp_accept),
        XStrFixedLenField("mbz1", b"", 15),
        XStrFixedLenField("hmac", b"", 16),
    ]


class TWAMPStopSessions(Packet):
    """
    TWAMP-Control Stop-Sessions (RFC 5357, Section 3.8)::

        0                   1                   2                   3
        0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       | Command Number |     Accept    |             MBZ              |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                       Number of Sessions                      |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                        MBZ (8 octets)                         |
       |                                                               |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
       |                        HMAC (16 octets)                       |
       |                                                               |
       +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    """

    name = "TWAMP-Control Stop-Sessions"
    fields_desc = [
        ByteEnumField("command_number", 3, twamp_commands),
        ByteEnumField("accept", 0, twamp_accept),
        XStrFixedLenField("mbz1", b"", 2),
        IntField("number_of_sessions", 0),
        XStrFixedLenField("mbz2", b"", 8),
        XStrFixedLenField("hmac", b"", 16),
    ]


# The Server-Greeting is always the first message of a TWAMP control
# connection (RFC 5357, Section 3.1), so port 862 dissects as a
# greeting by default.  Every later message is position-determined
# (the Wireshark dissector tracks the conversation state); dissect it
# with the explicit class of the message at hand.
bind_layers(TCP, TWAMPServerGreeting, sport=862)
