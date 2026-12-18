# SPDX-License-Identifier: GPL-2.0-or-later
# This file is part of Scapy
# See https://scapy.net/ for more information
# Copyright (C) 2024 Lucas Drufva <lucas.drufva@gmail.com>

# scapy.contrib.description = WebSocket
# scapy.contrib.status = loads

"""WebSocket framing (RFC 6455) and permessage-deflate (RFC 7692).

Bind TCP to WebSocket on the application's port to follow an HTTP upgrade
with TCPSession. No port is bound by default, since HTTP ports carry other
application protocols too.
"""

import base64
import binascii
import os
import socket
import struct
import zlib
from enum import Enum
from hashlib import sha1
from urllib.parse import urlsplit

from scapy.automaton import ATMT, Automaton
from scapy.compat import bytes_encode
from scapy.config import conf
from scapy.error import log_interactive, log_runtime, Scapy_Exception
from scapy.fields import (
    BitEnumField,
    BitField,
    ConditionalField,
    ShortEnumField,
    StrField,
    XStrFixedLenField,
)
from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
from scapy.layers.inet import TCP
from scapy.packet import Packet
from scapy.supersocket import StreamSocket

# Limit the decoded size of a message, including all its continuation frames.
conf.contribs.setdefault("websocket", {}).setdefault("max_decompression", 1024 * 1024)


class WebSocketPayloadLenField(BitField):
    """Encode and decode the variable-width payload length from RFC 6455, section 5.2.

    Values up to 125 fit in seven bits; markers 126 and 127 introduce a
    16-bit or 64-bit length in network byte order. An unspecified length is
    calculated from the payload when building a frame.
    """

    def i2m(self, pkt, val):
        # Count body layers without rebuilding subsequent WebSocket frames.
        if val is None:
            length = 0
            payload = pkt.payload
            while payload and not isinstance(payload, WebSocket):
                length += len(payload.self_build())
                payload = payload.payload
            return length
        return val

    def getfield(self, pkt, s):
        # RFC6455 sect 5.2 - "[...] expressed in network byte order."
        data, bits = s
        length = data[0] & 0x7F
        if length == 126:
            return data[3:], struct.unpack("!H", data[1:3])[0]
        if length == 127:
            return data[9:], struct.unpack("!Q", data[1:9])[0]
        return data[1:], length

    def addfield(self, pkt, s, val):
        # Compute only unspecified lengths and keep shared field objects immutable.
        val = self.i2m(pkt, val)
        data, bits, mask = s
        mask <<= 7
        if val <= 125:
            return data + struct.pack("!B", mask | val)
        if val <= 0xFFFF:
            return data + struct.pack("!BH", mask | 126, val)
        return data + struct.pack("!BQ", mask | 127, val)


class WebSocketDeflateDecoder:
    """Maintain one sender's compression context across frames and messages."""

    def __init__(self, window_bits=15, no_context_takeover=False):
        # Each direction owns a separate DEFLATE stream.
        self.window_bits = window_bits
        self.no_context_takeover = no_context_takeover
        self.decoder = zlib.decompressobj(wbits=-window_bits)
        self.history = b""
        self.compressed = False
        self.decoded_length = 0

    def decompress(self, pkt, data):
        # Control frames can interrupt a fragmented message without changing it.
        if pkt.opcode >= 8:
            return data

        # RFC7692 sect 7.2.3.1 - "RSV1 [...] only on the first frame."
        if pkt.opcode in (1, 2):
            self.compressed = bool(pkt.rsv & 4)
            self.decoded_length = 0
        if not self.compressed:
            return data

        # RFC7692 sect 7.2.2 - "Append 4 octets of 0x00 0x00 0xff 0xff [...]"
        # The omitted trailer belongs at the message's end, not every frame.
        encoded = data + b"\x00\x00\xff\xff" if pkt.fin else data
        limit = conf.contribs["websocket"]["max_decompression"]
        decoded = []
        try:
            # Bound the output across all DEFLATE streams in this message.
            while encoded:
                chunk = self.decoder.decompress(
                    encoded, max(1, limit - self.decoded_length + 1)
                )
                self.decoded_length += len(chunk)
                if self.decoded_length > limit:
                    raise ValueError("WebSocket decompression limit reached")
                decoded.append(chunk)

                # Keep only the negotiated sliding window for the next stream.
                self.history = (self.history + chunk)[-(1 << self.window_bits) :]
                if not self.decoder.eof:
                    break

                # RFC7692 sect 7.2.1 - "[...] BFINAL [...] set to 1."
                # A final DEFLATE block can precede more blocks or messages.
                encoded = self.decoder.unused_data
                self.decoder = zlib.decompressobj(
                    wbits=-self.window_bits, zdict=self.history
                )
        except (ValueError, zlib.error) as exc:
            # Retain the wire payload if the compression context is unusable.
            log_runtime.debug("WebSocket decompression failed: %s", exc)
            self.decoder = zlib.decompressobj(wbits=-self.window_bits)
            self.history = b""
            self.compressed = False
            return data

        # RFC7692 sect 7.2.2 - "[...] an empty LZ77 sliding window."
        # Reset only when the sender negotiated no context takeover.
        if pkt.fin:
            self.compressed = False
            if self.no_context_takeover:
                self.decoder = zlib.decompressobj(wbits=-self.window_bits)
                self.history = b""
        return b"".join(decoded)


# RFC6455 sect 7.4.1 - "Defined Status Codes"
class WebSocketClose(Packet):
    """The status code and reason carried by a close frame.

    The default status code is 1000 (normal closure). A close frame may
    also be sent with an empty payload, meaning no status code.
    """

    name = "WebSocket Close"
    fields_desc = [
        ShortEnumField(
            "code",
            1000,
            {
                1000: "normal_closure",
                1001: "going_away",
                1002: "protocol_error",
                1003: "unsupported_data",
                1007: "invalid_frame_payload_data",
                1008: "policy_violation",
                1009: "message_too_big",
                1010: "missing_extension",
                1011: "internal_error",
            },
        ),
        StrField("reason", b""),
    ]


class WebSocket(Packet):
    __slots__ = ["decoder", "extensions"]

    class HandshakeState(Enum):
        WAITING_FOR_REQUEST = 0
        WAITING_FOR_RESPONSE = 1
        OPEN = 2

    name = "WebSocket"
    fields_desc = [
        BitField("fin", 0, 1),
        BitField("rsv", 0, 3),
        BitEnumField(
            "opcode",
            0,
            4,
            {
                0x0: "none",
                0x1: "text",
                0x2: "binary",
                0x8: "close",
                0x9: "ping",
                0xA: "pong",
            },
        ),
        BitField("mask", 0, 1),
        WebSocketPayloadLenField("payloadLen", None, 7),
        # RFC6455 sect 5.2 - "Masking-key: 0 or 4 bytes"
        ConditionalField(
            XStrFixedLenField("maskingKey", b"\x00" * 4, 4), lambda pkt: pkt.mask
        ),
    ]

    def __init__(self, _pkt=b"", extensions=None, decoder=None, *args, **fields):
        # Avoid sharing mutable extension defaults between packet instances.
        self.extensions = extensions if extensions is not None else {}
        self.decoder = decoder
        super().__init__(_pkt, *args, **fields)

    def extract_padding(self, s):
        # Leave subsequent frames for TCPSession to reassemble separately.
        return s[: self.payloadLen], s[self.payloadLen :]

    def do_dissect_payload(self, s):
        # Remove masking before decoding the message's compressed bytes.
        if self.mask:
            # RFC6455 sect 5.3 - "j = i MOD 4"
            # Repeat the key so each payload byte is XORed with key[i % 4].
            key = self.maskingKey
            mask = key * (len(s) // 4) + key[: len(s) % 4]
            s = (int.from_bytes(s, "big") ^ int.from_bytes(mask, "big")).to_bytes(
                len(s), "big"
            )

        # Expose decoded content while caching the encoded body, as HTTP does.
        encoded = s
        if self.decoder is not None:
            s = self.decoder.decompress(self, s)
        if self.opcode == 8 and len(s) >= 2:
            # RFC6455 sect 5.5.1 - close frames carry a status code.
            self.add_payload(WebSocketClose(s))
        else:
            self.add_payload(conf.raw_layer(load=s))
        self.payload.raw_packet_cache = encoded
        self.payload.raw_packet_cache_fields = {}

    def do_build_payload(self):
        # The Raw payload cache preserves compressed bytes after header edits.
        payload = super().do_build_payload()
        if not self.mask:
            return payload

        # Mask only this frame's body, leaving any following frames untouched.
        length = self.get_field("payloadLen").i2m(self, None)
        data = payload[:length]

        # RFC6455 sect 5.3 - "same steps [...] to mask [...] as to unmask"
        key = self.maskingKey
        mask = key * (len(data) // 4) + key[: len(data) % 4]
        data = (int.from_bytes(data, "big") ^ int.from_bytes(mask, "big")).to_bytes(
            len(data), "big"
        )
        return data + payload[length:]

    @staticmethod
    def _deflate_decoder(extensions, sender):
        # Validate the window size negotiated for this sender's compressed stream.
        # RFC7692 sect 7.1.2.1 - "[...] 8 to 15, inclusive [...]"
        window_bits = int(extensions.get(sender + "_max_window_bits", 15))
        if not 8 <= window_bits <= 15:
            raise ValueError("Invalid WebSocket window size")

        # Preserve compression history unless this sender must reset each message.
        return WebSocketDeflateDecoder(
            window_bits,
            sender + "_no_context_takeover" in extensions,
        )

    @classmethod
    def _negotiated_extensions(cls, extension_header):
        """Parse an extensions header into parameters and per-sender decoders.

        Returns the accepted extension parameters, and the compression
        contexts for each sender when permessage-deflate is negotiated.
        Malformed parameters are ignored, preserving the raw frames.
        """
        # Each extension has a name followed by semicolon-separated options.
        extensions = {}
        for extension in extension_header.split(b","):
            # Ignore extensions this decoder does not implement.
            parameters = extension.split(b";")
            if parameters[0].strip() != b"permessage-deflate":
                continue

            # Record the extension and its key/value or flag parameters.
            extensions["permessage-deflate"] = None
            for parameter in parameters[1:]:
                key, separator, value = parameter.strip().partition(b"=")
                extensions[key.decode("ascii", errors="replace")] = (
                    value.strip(b'"').decode("ascii", errors="replace")
                    if separator
                    else None
                )

        # Create separate compression contexts for the two senders.
        decoders = {}
        if "permessage-deflate" in extensions:
            try:
                # Configure the client's outgoing stream.
                decoders["client-decoder"] = cls._deflate_decoder(extensions, "client")

                # Configure the server's outgoing stream.
                decoders["server-decoder"] = cls._deflate_decoder(extensions, "server")
            except (TypeError, ValueError, zlib.error) as exc:
                # Preserve frames if malformed parameters prevent decoding.
                log_runtime.debug("Invalid WebSocket extension: %s", exc)
        return extensions, decoders

    @classmethod
    def http_upgrade_request(cls, pkt):
        """Prepare an HTTP server upgrade response and WebSocket stream state.

        Used by ``HTTP_Server.upgrade(pkt, WebSocket)`` from ``answer()``.
        No extensions or subprotocols are negotiated.
        """
        # Require the client's HTTP/1.1 WebSocket opening handshake.
        request = pkt[HTTPRequest]
        if (
            request.Method != b"GET"
            or request.Http_Version != b"HTTP/1.1"
            or not request.Host
            or (request.Upgrade or b"").lower() != b"websocket"
            or b"upgrade"
            not in [
                token.strip().lower()
                for token in (request.Connection or b"").split(b",")
            ]
        ):
            return HTTPResponse(Status_Code=b"400", Reason_Phrase=b"Bad Request"), {}

        # Advertise the supported version when the client requests another one.
        if request.Sec_WebSocket_Version != b"13":
            return (
                HTTPResponse(
                    Status_Code=b"426",
                    Reason_Phrase=b"Upgrade Required",
                    Sec_WebSocket_Version=b"13",
                ),
                {},
            )

        # RFC6455 sect 4.2.1 - "[...] a 16-byte value."
        key = request.Sec_WebSocket_Key or b""
        try:
            if len(base64.b64decode(key, validate=True)) != 16:
                raise ValueError("Invalid WebSocket key length")
        except (binascii.Error, ValueError):
            # Invalid opening handshakes remain HTTP connections.
            return HTTPResponse(Status_Code=b"400", Reason_Phrase=b"Bad Request"), {}

        # RFC6455 sect 4.2.2 - "[...] SHA-1 [...] base64 [...]"
        accept = base64.b64encode(
            sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest()
        )
        return HTTPResponse(
            Status_Code=b"101",
            Reason_Phrase=b"Switching Protocols",
            Upgrade=b"websocket",
            Connection=b"Upgrade",
            Sec_WebSocket_Accept=accept,
        ), {"handshake-state": cls.HandshakeState.OPEN, "extensions": {}}

    @classmethod
    def http_upgrade_response(cls, response, request=None):
        """Check a server's opening-handshake response for HTTP_Client.

        Used by ``HTTP_Client.upgrade(response, WebSocket)``. Returns the
        stream state of the upgraded connection, and raises when the
        server's answer is not a valid WebSocket handshake.

        :param request: the opening handshake that was sent, which holds
            the key the server must echo back.
        """
        # RFC6455 sect 4.2.2 - the response must confirm the protocol switch.
        if (response.Upgrade or b"").lower() != b"websocket" or b"upgrade" not in [
            token.strip().lower() for token in (response.Connection or b"").split(b",")
        ]:
            raise Scapy_Exception("Invalid WebSocket handshake response")

        # RFC6455 sect 4.1 - "If the response lacks a |Sec-WebSocket-Accept|
        # header field or [...] contains a value other than the base64-encoded
        # SHA-1 of the concatenation of the |Sec-WebSocket-Key| [...] with the
        # string "258EAFA5-E914-47DA-95CA-C5AB0DC85B11" [...], the client MUST
        # _Fail the WebSocket Connection_."
        # Sec-WebSocket-Key is a request header, so only the request has it.
        key = request.Sec_WebSocket_Key if request is not None else None
        if key is None:
            raise Scapy_Exception("Missing WebSocket key in the opening handshake")
        accept = base64.b64encode(
            sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest()
        )
        if response.Sec_WebSocket_Accept != accept:
            raise Scapy_Exception("Invalid WebSocket handshake response")

        # The connection is open, with the parameters accepted by the server.
        session = {"handshake-state": cls.HandshakeState.OPEN}
        extensions, decoders = cls._negotiated_extensions(
            response.Sec_WebSocket_Extensions or b""
        )
        session["extensions"] = extensions
        session.update(decoders)
        return session

    @classmethod
    def tcp_reassemble(cls, data, metadata, session):
        # Start by waiting for the client's HTTP upgrade request.
        handshake_state = session.setdefault(
            "handshake-state", cls.HandshakeState.WAITING_FOR_REQUEST
        )
        session.setdefault("extensions", {})

        # TCPSession clears metadata before revisiting this segment's padding.
        if "original" in metadata and "server-port" in session:
            session["last-direction-is-server"] = (
                metadata["original"][TCP].sport == session["server-port"]
            )

        # Keep HTTP headers buffered until the upgrade can be inspected.
        if handshake_state != cls.HandshakeState.OPEN:
            # Do not consume a partial HTTP header or the next protocol's bytes.
            end = data.find(b"\r\n\r\n")
            if end < 0:
                return None
            end += 4
            http = HTTP(data[:end])
            upgrading = False
            if HTTPRequest in http:
                # A repeated request can replace an unsuccessful upgrade attempt.
                request = http[HTTPRequest]
                if (
                    request.Method == b"GET"
                    and (request.Upgrade or b"").lower() == b"websocket"
                    and request.Sec_WebSocket_Key is not None
                ):
                    # Save the client key for checking the server's accept value.
                    session["handshake-key"] = request.Sec_WebSocket_Key

                    # Retain the server port to identify each TCP stream's sender.
                    if "original" in metadata:
                        session["server-port"] = metadata["original"][TCP].dport

                    # Wait for the server to complete the HTTP upgrade.
                    session["handshake-state"] = cls.HandshakeState.WAITING_FOR_RESPONSE
                    upgrading = True
            elif (
                handshake_state == cls.HandshakeState.WAITING_FOR_RESPONSE
                and HTTPResponse in http
            ):
                # Ordinary HTTP errors have no Upgrade header and remain HTTP.
                response = http[HTTPResponse]
                if (
                    response.Status_Code == b"101"
                    and (response.Upgrade or b"").lower() == b"websocket"
                ):
                    # Keep dissecting malformed handshakes, as Scapy permits.
                    # RFC6455 sect 4.2.2 - "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
                    accept = base64.b64encode(
                        sha1(
                            session["handshake-key"]
                            + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
                        ).digest()
                    )
                    if response.Sec_WebSocket_Accept != accept:
                        log_runtime.debug("WebSocket accept key mismatch")

                    # Collect the compression parameters accepted by the server.
                    extensions, decoders = cls._negotiated_extensions(
                        response.Sec_WebSocket_Extensions or b""
                    )
                    session["extensions"] = extensions
                    session.update(decoders)

                    # The upgrade is complete; subsequent data contains frames.
                    session["handshake-state"] = cls.HandshakeState.OPEN
                    upgrading = True

            # Keep ordinary HTTP bodies; only upgrades delimit WebSocket frames.
            if not upgrading:
                return HTTP(data)

            # Preserve the HTTP wrapper on both sides of the upgrade.
            if len(data) > end:
                http /= conf.padding_layer(data[end:])
            return http

        # Every frame starts with two bytes: FIN/RSV/opcode, then MASK/length.
        if len(data) < 2:
            return None
        masked = bool(data[1] & 0x80)

        # Reuse the packet field after the mask bit, without copying the payload.
        try:
            remaining, payload_length = cls.payloadLen.getfield(
                None, (memoryview(data)[1:], 1)
            )
        except struct.error:
            # The extended length is split across TCP segments.
            return None
        header_length = len(data) - len(remaining)

        # A masked frame also carries a four-byte key before its payload.
        if masked:
            header_length += 4
        end = header_length + payload_length
        if len(data) < end:
            metadata["tcp_min_len"] = end
            return None

        # Prefer the TCP direction even for frames with an atypical mask bit.
        is_server = session.get("last-direction-is-server", not masked)
        decoder = session.get("server-decoder" if is_server else "client-decoder")
        packet = cls(data[:end], extensions=session["extensions"], decoder=decoder)

        # Return remaining frames as padding for TCPSession's next invocation.
        if len(data) > end:
            packet /= conf.padding_layer(data[end:])
        return packet


class WS_Client(Automaton):
    """A WebSocket client automaton, built on the HTTP opening handshake.

    The easiest usage is as a SuperSocket, which performs the handshake
    and exposes the WebSocket protocol::

        >>> ws = WS_Client.wslink(None, "ws://127.0.0.1:8080/chat")
        >>> ws.send("hello")
        >>> ws.recv()
        b'world'
        >>> ws.close()

    The automaton handles the control frames (ping/pong/close) on its
    own, and passes complete messages to the wslink socket.

    :param url: the WebSocket URL to connect to, e.g. ws://host/path
    :param sock: an optional pre-connected socket (e.g. for tests)
    :param sslcontext: an optional SSLContext object (for wss://).
    :param no_check_certificate: with SSL, do not check the certificate
    """

    def __init__(self, *args, **kwargs):
        if "sock" not in kwargs:
            # The automaton opens its own TCP connection: no scapy sockets.
            kwargs["ll"] = lambda *args, **kwargs: None
            kwargs["recvsock"] = lambda *args, **kwargs: None
        super().__init__(*args, **kwargs)

    def parse_args(
        self,
        url="ws://127.0.0.1:80/",
        sock=None,
        timeout=5,
        sslcontext=None,
        no_check_certificate=False,
        **kargs,
    ):
        self.url = url
        self.extsock = sock
        self.socket_timeout = timeout
        self.sslcontext = sslcontext
        self.no_check_certificate = no_check_certificate
        self.verbose = kargs.pop("verbose", False)
        # Messages are reassembled across frames before reaching wslink.
        self.message = b""
        if sock is not None:
            # Wrap the pre-connected socket for the HTTP handshake: the
            # automaton's event loop takes over after the upgrade.
            self.sock = StreamSocket(sock, HTTP)
        Automaton.parse_args(self, **kargs)

    def vprint(self, s=""):
        if self.verbose:
            if conf.interactive:
                log_interactive.info("> %s", s)
            else:
                print("> %s" % s)

    @ATMT.state(initial=1)
    def BEGIN(self):
        raise self.CONNECTING()

    @ATMT.state()
    def CONNECTING(self):
        pass

    @ATMT.condition(CONNECTING)
    def do_connect(self):
        """Perform the opening handshake using an HTTP_Client."""
        from scapy.layers.http import HTTP_Client

        parsed = urlsplit(self.url)
        try:
            if parsed.scheme not in ["ws", "wss"] or not parsed.hostname:
                raise Scapy_Exception("Bad URL !")
            client = HTTP_Client(
                verb=False,
                sslcontext=self.sslcontext,
                no_check_certificate=self.no_check_certificate,
            )
            if self.extsock is not None:
                # Reuse the pre-connected socket, already wrapped in
                # parse_args: the handshake reuses this very StreamSocket,
                # so that its parser switch is seen by the event loop.
                tls = parsed.scheme == "wss"
                port = parsed.port or (443 if tls else 80)
                client._sockinfo = (parsed.hostname, port, tls)
                client.sock = self.sock
            # A WebSocket opening handshake is a regular HTTP(S) request.
            client.request(
                "http" + self.url[len(parsed.scheme) :],
                timeout=self.socket_timeout,
                Upgrade=b"websocket",
                Connection=b"Upgrade",
                Sec_WebSocket_Key=base64.b64encode(os.urandom(16)),
                Sec_WebSocket_Version=b"13",
            )
        except (OSError, ValueError, Scapy_Exception) as exc:
            self.vprint("Handshake failed: %s" % exc)
            raise self.CLOSED("handshake failed")
        if not client.upgraded:
            raise self.CLOSED("handshake failed")
        # Hand the connection over to the automaton's event loop, which
        # selects on it alongside the wslink socket.
        self.sock = client.sock
        # The event loop blocks on select(): drop the socket timeout, so
        # that a fragmented frame cannot interrupt the automaton.
        self.sock.ins.settimeout(None)
        self.send_sock = self.sock
        self.listen_sock = self.sock
        raise self.OPEN()

    @ATMT.state()
    def OPEN(self):
        pass

    @ATMT.ioevent(OPEN, name="ws", as_supersocket="wslink")
    def outgoing_data(self, fd):
        # Outgoing message: frame it and send it.
        self.send(fd.recv())

    @ATMT.receive_condition(OPEN)
    def frame_received(self, pkt):
        """Dispatch a received frame, per RFC6455 section 5.5."""
        if pkt.opcode >= 8:
            # Control frames can interrupt a fragmented message.
            if pkt.opcode == 8:
                raise self.CLOSED("close received", pkt.payload)
            if pkt.opcode == 9:
                # RFC6455 sect 5.5.3 - echo the ping's application data.
                self.send(pkt.load, "pong")
        else:
            # Accumulate fragments until the message is complete.
            self.message += bytes(pkt.load)
            if pkt.fin:
                self.oi.ws.send(self.message)
                self.message = b""

    @ATMT.eof(OPEN)
    def connection_lost(self):
        raise self.CLOSED("connection lost")

    def send(self, data, opcode=None):
        """Frame data and send it over the connection.

        str data is framed as text and bytes data as binary, unless an
        explicit opcode (e.g. "pong" or "close") is given, under which
        payload packets (e.g. WebSocketClose) are also accepted. A
        WebSocket packet is sent unmodified.
        """
        if isinstance(data, WebSocket):
            self.sock.send(data)
            return
        # RFC6455 sect 5.3 - clients MUST mask their frames.
        if isinstance(data, str):
            data, opcode = data.encode(), opcode or "text"
        elif not isinstance(data, Packet):
            data, opcode = bytes_encode(data), opcode or "binary"
        self.sock.send(
            WebSocket(
                fin=1,
                opcode=opcode,
                mask=1,
                maskingKey=os.urandom(4),
            )
            / data
        )

    @ATMT.state(final=1)
    def CLOSED(self, reason=None, payload=None):
        self.vprint("CLOSED: %s" % reason)
        # RFC6455 sect 5.5.1 - a closing handshake ends with matching
        # close frames from both peers.
        if reason == "close received":
            # Echo the server's close status code and reason.
            if isinstance(payload, WebSocketClose):
                payload = payload.copy()
            else:
                payload = WebSocketClose()
            self.send(payload, "close")
        elif reason == "close requested":
            # Await the echo of our own close frame, with a timeout.
            self.sock.ins.settimeout(self.socket_timeout)
            try:
                while True:
                    resp = self.sock.recv()
                    # WebSocket.opcode is an integer: 8 is "close".
                    if resp is None or resp.opcode == 8:
                        break
            except (EOFError, OSError, socket.timeout):
                # The server did not echo the close frame.
                pass
        if self.sock is not None:
            self.sock.close()

    @ATMT.state(stop=True)
    def STOP(self):
        # Called by Automaton.stop(): perform the closing handshake.
        if self.sock is not None:
            # RFC6455 sect 7.4.1 - "1000 indicates a normal closure"
            self.send(WebSocketClose(), "close")
        raise self.CLOSED("close requested")
