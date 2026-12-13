#!/usr/bin/env python3
"""Check VERSION and SENDCMPCT on fresh loopback connections."""
import hashlib
import socket
import struct
from contextlib import closing

from test_framework.mininode import msg_version, NODE_WITNESS, NodeConn
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port, start_node

MARKER = bytes.fromhex("444f474550515702")
MAGIC = NodeConn.MAGIC_BYTES["regtest"]


def checksum(body):
    return hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4]


def send(sock, command, body=b""):
    sock.sendall(struct.pack("<4s12sI4s", MAGIC, command, len(body), checksum(body)) + body)


def receive(stream):
    magic, command, length, digest = struct.unpack("<4s12sI4s", stream.read(24))
    assert_equal(magic, MAGIC)
    if length > 4000000:
        raise ValueError("oversize response")
    body = stream.read(length)
    assert_equal(len(body), length)
    assert_equal(checksum(body), digest)
    return command.rstrip(b"\0"), body


def probe(index, suffix, services, expected):
    version = msg_version()
    version.nServices = services
    with closing(socket.create_connection(("127.0.0.1", p2p_port(index)), timeout=10)) as sock:
        with sock.makefile("rb") as stream:
            send(sock, b"version", version.serialize() + suffix)
            command, body = receive(stream)
            assert_equal(command, b"version")
            assert_equal(body.endswith(MARKER), index == 0)
            send(sock, b"verack")
            send(sock, b"ping", b"testping")
            versions = []
            while True:
                command, body = receive(stream)
                if command == b"sendcmpct":
                    versions.append(struct.unpack("<BQ", body)[1])
                if command == b"pong" and body == b"testping":
                    break
            assert_equal(versions, expected)


class Negotiation(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        self.nodes = [start_node(0, self.options.tmpdir, ["-segwitheight=150", "-p2mrheight=200"]),
                      start_node(1, self.options.tmpdir)]
        self.is_network_split = False

    def run_test(self):
        probe(0, MARKER, 1, [2, 1])
        for suffix in (b"", MARKER[:-1], MARKER[:-1] + b"\x01", MARKER[:-1] + b"\x03", MARKER + b"\x00", MARKER * 2):
            probe(0, suffix, 1 | NODE_WITNESS, [1])
        probe(0, MARKER, 1, [2, 1])
        probe(1, b"", 1, [2, 1])
        probe(1, MARKER, 1, [2, 1])
        print("10 transport probes passed")


if __name__ == "__main__":
    Negotiation().main()
