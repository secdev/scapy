# SPDX-License-Identifier: GPL-2.0-only
# This file is part of Scapy
# See https://scapy.net/ for more information
# Copyright (C) Cyril BLIN <cyril.blin@epita.fr>

"""
SIP 2.0 layer.
Based on RFC 3261

Since the protocol is inspired by HTTP some function are imported from its layer
"""

import re

from scapy.compat import plain_str, bytes_encode
from scapy.config import conf
from scapy.error import warning
from scapy.fields import StrField
from scapy.layers.inet import TCP, UDP
from scapy.packet import Packet, bind_layers, Raw, Padding

SIP_Shortened_Headers = {
        "i" : "Call-ID",
        "m" : "Contact",
        "e" : "Content-Encoding",
        "l" : "Content-Length",
        "c" : "Content-Type",
        "f" : "From",
        "s" : "Subject",
        "k" : "Supported",
        "t" : "To",
        "v" : "Via",
        }

def _strip_header_name(name):
    """Takes a header key (i.e., "Host" in "Host: www.google.com",
    and returns a stripped representation of it
    """
    return plain_str(name).strip().replace("-", "_")

def _elongate_header(name):
    """Elongate the header name"""
    name = plain_str(name).strip()

    name = SIP_Shortened_Headers.get(name.lower(), name)

    return name.replace("-", "_")

class _SIPHeaderField(StrField):
    """ Modified StrField to handle SIP Header names and multiple values"""

    islist = 1
    __slots__ = ["header_name"]

    def __init__(self, name, default=None):
        self.header_name = name
        stripped_name = _strip_header_name(name)
        StrField.__init__(self, stripped_name, default, fmt="H")
        return

    def i2repr(self, pkt, x):
        if x is None:
            return "None"

        if isinstance(x, list):
            return "; ".join(
                    f"{plain_str(name)}: {plain_str(value)}"
                    for name, value in x
                )

        return StrField.i2repr(self, pkt, x)


def _parse_headers(s):
    headers_found = {}
    headers = s.split(b"\r\n")

    header_key = None
    for line in headers:
        if not line:
            continue

        # Handle multiline header
        if line[:1] in (b" ", b"\t"):
            if header_key:
                key, value = headers_found[header_key][-1]
                headers_found[header_key][-1] = key, value + b" " + line.strip(b" \t")
            continue

        try:
            key, value = line.split(b":", 1)
        except ValueError:
            continue

        header_key = _elongate_header(key).lower()
        if header_key not in headers_found:
            headers_found[header_key] = list()
        headers_found[header_key].append((key, value.strip()))

    return headers_found


def _parse_headers_and_body(s):
    """Takes a SIP packet, and returns a tuple containing:
    _ the first line (e.g., "INVITE ...")
    _ the headers in a list of tuples in the form (uniformized key, real key, value)
    _ the body
    """
    crlfcrlf = b"\r\n\r\n"
    crlfcrlfIndex = s.find(crlfcrlf)
    if crlfcrlfIndex != -1:
        headers = s[: crlfcrlfIndex + len(crlfcrlf)]
        body = s[crlfcrlfIndex + len(crlfcrlf) :]
    else:
        headers = s
        body = b""

    crlfIndex = s.find(b"\r\n")
    if crlfIndex != -1:
        first_line, headers = headers.split(b"\r\n", 1)
    return first_line.strip(), _parse_headers(headers), body


def _dissect_headers(obj, s):
    """Takes a SIP packet as the string s, and populates the scapy layer obj
    (either SIPResponse or SIPRequest). Returns the first line of the
    SIP packet, and the body
    """
    first_line, headers, body = _parse_headers_and_body(s)
    for f in obj.fields_desc:
        if f.name == "Unknown_Headers":
            continue

        # We want to still parse wrongly capitalized fields
        stripped_name = _strip_header_name(f.name)

        try:
            values = headers.pop(stripped_name.lower())
        except KeyError:
            continue

        obj.setfieldval(f.name, values)

    if headers:
        obj.setfieldval("Unknown_Headers", headers)

    return first_line, body

def _generate_headers(*args):
    """Generate the header fields based on their name"""
    # Order headers
    all_headers = []
    for headers in args:
        all_headers += headers
    # Generate header fields
    results = []
    for h in sorted(all_headers):
        results.append(_SIPHeaderField(h, None))
    return results

GENERAL_HEADERS = [
    "Accept",
    "Accept-Encoding",
    "Accept-Language",
    "Alert-Info",
    "Allow",
    "Call-ID",
    "Call-Info",
    "Contact",
    "Content-Disposition",
    "Content-Encoding",
    "Content-Language",
    "Content-Length",
    "Content-Type",
    "Cseq",
    "Date",
    "Expires",
    "From",
    "MIME-Version",
    "Organization",
    "Record-Route",
    "Reply-To",
    "Require",
    "Supported",
    "Timestamp",
    "To",
    "User-Agent",
    "Via"
]

REQUEST_HEADERS = [
    "Authorization",
    "In-Reply-To",
    "Max-Forwards",
    "Priority",
    "Proxy-Authorization",
    "Proxy-Require",
    "Route",
    "Subject"
]

RESPONSE_HEADERS = [
    "Authentication-Info",
    "Error-Info",
    "Min-Expires",
    "Proxy-Authenticate",
    "Retry-After",
    "Server",
    "Unsupported",
    "Warning",
    "WWW-Authenticate"
]

def _header_lines(values, default_name=None):

    s = b""

    for name, value in values:
        if name is None:
            if default_name is None:
                raise ValueError("Missing SIP header name")
            s += bytes_encode(default_name)
        else:
            s += bytes_encode(name)

        s += b": " + bytes_encode(value) + b"\r\n"

    return s

class _SIPContent(Packet):

    def _build_start_line(self):
        raise NotImplementedError


    def self_build(self, **kwargs):
        """Takes an SIPRequest or SIPResponse object, and creates its
        string representation."""
        if not isinstance(self.underlayer, SIP):
            warning("An SIPResponse/SIPRequest should always be below an HTTP")
        # Check for cache
        if self.raw_packet_cache is not None:
            return self.raw_packet_cache
        p = self._build_start_line()


        # Walk all the fields, in order
        for f in self.fields_desc:
            if not isinstance(f, _SIPHeaderField):
                continue
            if f.name == "Unknown_Headers":
                continue
            # Get the field value
            val = self.getfieldval(f.name)
            if not val:
                if f.name == "Content_Length":
                    # Add Content-Length anyways
                    val = [( b"Content-Length",
                            str(len(self.payload or b"")) )]
                else:
                    # Not specified. Skip
                    continue

            # Add the field into the packet
            p = f.addfield(self, p, _header_lines(val, f.header_name))

        # Handle Unknown_Headers
        if self.Unknown_Headers:
            for val in self.getfieldval("Unknown_Headers").values() :
                header_text = _header_lines(val)
                p = self.get_field("Unknown_Headers").addfield(self, p, header_text)

        # The packet might be empty, and in that case it should stay empty.
        if p:
            # Add an additional line after the last header
            p = f.addfield(self, p, b"\r\n")
        return p

class SIPRequest(_SIPContent):
    name = "SIP Request"
    fields_desc = (
        [
            StrField("Method", "INVITE"),
            StrField("Request_URI", "sip:user@example.com"),
            StrField("SIP_Version", "SIP/2.0")
        ]
        + _generate_headers(
                GENERAL_HEADERS,
                REQUEST_HEADERS,
            )
        + [
            _SIPHeaderField("Unknown_Headers", None)
        ]
    )

    def _build_start_line(self):
        return b" ".join([ bytes_encode(self.Method),
                           bytes_encode(self.Request_URI),
                           bytes_encode(self.SIP_Version)]) + b"\r\n"

    def do_dissect(self, s):
        first_line, body = _dissect_headers(self, s)
        try:
            Method, Request_URI, SIP_Version = re.split(rb"\s+", first_line, maxsplit=2)
            self.setfieldval("Method", Method)
            self.setfieldval("Request_URI", Request_URI)
            self.setfieldval("SIP_Version", SIP_Version)
        except ValueError:
            pass
        if body:
            self.raw_packet_cache = s[: -len(body)]
        else:
            self.raw_packet_cache = s
        return body

    def mysummary(self):
        return self.sprintf("%SIPRequest.Method% '%SIPRequest.Request_URI%' ")

class SIPResponse(_SIPContent):
    name = "SIP Response"
    fields_desc = (
        [
            StrField("SIP_Version", "SIP/2.0"),
            StrField("Status_Code", "200"),
            StrField("Reason_Phrase", "OK")
        ]
        + _generate_headers(
                GENERAL_HEADERS,
                RESPONSE_HEADERS,
            )
        + [
            _SIPHeaderField("Unknown_Headers", None)
        ]
    )

    def _build_start_line(self):
        return b" ".join([ bytes_encode(self.SIP_Version),
                           bytes_encode(self.Status_Code),
                           bytes_encode(self.Reason_Phrase)]) + b"\r\n"

    def do_dissect(self, s):
        first_line, body = _dissect_headers(self, s)
        try:
            SIP_Version, Status_Code, Reason_Phrase = re.split(rb"\s+", first_line, maxsplit=2)
            self.setfieldval("SIP_Version", SIP_Version)
            self.setfieldval("Status_Code", Status_Code)
            self.setfieldval("Reason_Phrase", Reason_Phrase)
        except ValueError:
            pass
        if body:
            self.raw_packet_cache = s[: -len(body)]
        else:
            self.raw_packet_cache = s
        return body

    def mysummary(self):
        return self.sprintf("%SIPResponse.Status_Code% '%SIPResponse.Reason_Phrase%' ")


class SIP(Packet):
    name = "SIP"
    fields_desc = []
    clsreq = SIPRequest
    clsresp = SIPResponse
    hdr = b"SIP/2.0"
    reqmethods = b"|".join(
        [
            b"REGISTER",
            b"INVITE",
            b"ACK",
            b"CANCEL",
            b"BYE",
            b"OPTIONS",
        ]
    )

    def guess_payload_class(self, payload):
        """Decides if the payload is a SIP Request or Response, or
        something else.
        """
        try:
            prog = re.compile(
                rb"^(?:"
                + self.reqmethods
                + rb") "
                + rb"(?:.+?) "
                + self.hdr
                + rb"$"
            )
            crlfIndex = payload.index(b"\r\n")
            req = payload[:crlfIndex]
            result = prog.match(req)
            if result:
                return self.clsreq
            else:
                prog = re.compile(rb"^" + self.hdr + rb" \d\d\d .*$")
                result = prog.match(req)
                if result:
                    return self.clsresp
        except ValueError:
            # Anything that isn't SIP but on port 5060
            pass
        return Raw

    @staticmethod
    def _get_message_length(data):
        crlfcrlf = b"\r\n\r\n"
        crlfcrlfIndex = data.find(crlfcrlf)

        if crlfcrlfIndex == -1 :
            return None

        headers = data[:crlfcrlfIndex]
        header_list = headers.split(b"\r\n")

        content_length = None

        if header_list == None:
            raise ValueError("No start line")

        for header in header_list[1:]:
            # Skip continuation header
            if header[:1] in (b" ", b"\t"):
                continue

            if b":" not in header:
                continue

            name, value = header.split(b":", 1)

            if _elongate_header(name).lower() == "content_length":
                if content_length is not None:
                    raise ValueError("Many Content-Length")
                try:
                    content_length = int(value.strip())
                except ValueError:
                    pass

        if content_length is None:
            warning("SIP: missing Content-Length in stream, assuming no body")
            content_length = 0

        return crlfcrlfIndex + len(crlfcrlf) + content_length


    # tcp_reassemble is used by TCPSession in session.py
    @classmethod
    def tcp_reassemble(cls, data, metadata, session):
        try:
            message_length = cls._get_message_length(data)
        except ValueError:
            # Detected as unknown since it is malformed
            raise ValueError("SIP: No valid length")

        if message_length is None:
            return None

        if len(data) < message_length:
            return None

        message = data[:message_length]
        remaining = data[message_length:]

        pkt = SIP(message)

        if remaining:
            pkt.add_payload(conf.padding_layer(remaining))

        return pkt


bind_layers(UDP, SIP, dport=5060)
bind_layers(UDP, SIP, sport=5060)

bind_layers(TCP, SIP, dport=5060)
bind_layers(TCP, SIP, sport=5060)
