#!/usr/bin/env python3
"""Legacy P0. Two strict peers and an unmodified v1.14.9 observer, no witness."""
import os
import subprocess

from test_framework.blocktools import create_block, create_coinbase
from test_framework.mininode import CTransaction, CTxIn, CTxOut, COutPoint, COIN
from test_framework.p2mr import (K1Key, FalconKey, ShrincsKey, Leaf, T, branch,
                                 spend_digest, witness_for)
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (assert_equal, assert_raises_jsonrpc, start_node,
                                 connect_nodes, stop_node, sync_blocks, sync_mempools)


def output(root):
    return b"\x20" + root + b"\xb9\x75" + b"\x6d" * 9 + b"\x51"


def envelope(payload):
    chunks = [payload[i:i+520] for i in range(0, len(payload), 520)]
    assert len(chunks) <= 18
    def minimal(chunk):
        if len(chunk) == 1 and 1 <= chunk[0] <= 16:
            return bytes([0x50 + chunk[0]])
        if chunk == b"\x81":
            return b"\x4f"
        return bytes(CScript([chunk]))
    return b"".join(minimal(c) for c in chunks) + bytes(18 - len(chunks))


class LegacyP2MR(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.node_args = ["-legacyp2mrheight=90", "-acceptnonstdtxn=0", "-txindex"]

    def setup_network(self):
        self.nodes = [start_node(i, self.options.tmpdir, self.node_args) for i in range(2)]
        self.nodes.append(start_node(2, self.options.tmpdir, [], binary=os.environ["DOGECOIND_LEGACY"]))
        for i in (1, 2):
            connect_nodes(self.nodes[i], 0)
        self.is_network_split = False

    def run_test(self):
        n, peer, old = self.nodes
        n.generate(88)
        sync_blocks(self.nodes)
        genesis = bytes.fromhex(n.getblockhash(0))[::-1]
        dest = bytes.fromhex(n.validateaddress(n.getnewaddress())["scriptPubKey"])
        assert_equal(n.getblockchaininfo()["nextblockrules"],
                     {"segwit": False, "p2mr": False, "legacy_p2mr": False})
        assert_equal(int(n.getnetworkinfo()["localservices"], 16) & 8, 0)
        cases = []
        for name in ("K", "F", "KF", "S", "KS", "FS", "KFS"):
            for stateful in ([True, False] if "S" in name else [False]):
                keys = {"K": K1Key, "F": FalconKey, "S": lambda: ShrincsKey(stateful)}
                leaf = Leaf([keys[k]() for k in name])
                leaf.hash = T("DogePQ/LegacyLeaf/v1", leaf.hash)
                path = [bytes([j + 1]) * 32 for j in range(8 if name == "KFS" and not stateful else 0)]
                root = leaf.hash
                for sibling in path:
                    root = branch(root, sibling)
                cases.append((name, stateful, leaf, path, output(root)))
        u = next(u for u in n.listunspent() if u["spendable"] and u["amount"] > 120)
        fund = CTransaction()
        fund.vin = [CTxIn(COutPoint(int(u["txid"], 16), u["vout"]), b"", 0xffffffff)]
        fund.vout = [CTxOut(10 * COIN, case[-1]) for case in cases]
        fund.vout.append(CTxOut(int(u["amount"] * COIN) - 111 * COIN, dest))
        raw = fund.serialize().hex()
        assert_raises_jsonrpc(-8, "P2MR funding", n.signrawtransaction, raw)
        assert_raises_jsonrpc(-26, "p2mr-funding", peer.sendrawtransaction, raw)
        n.generate(1)
        sync_blocks(self.nodes)
        assert_equal(n.getblockchaininfo()["nextblockrules"],
                     {"segwit": False, "p2mr": False, "legacy_p2mr": True})
        original = fund.vout[0].scriptPubKey
        fund.vout[0].scriptPubKey = output(bytes(32))
        assert_raises_jsonrpc(-8, "P2MR funding", n.signrawtransaction, fund.serialize().hex())
        fund.vout[0].scriptPubKey = original
        parent = n.sendrawtransaction(n.signrawtransaction(raw)["hex"])
        sync_mempools(self.nodes[:2])
        # A valid spend in the activation block, with an unconfirmed parent.
        def signed(i):
            name, stateful, leaf, path, script = cases[i]
            tx = CTransaction()
            tx.vin = [CTxIn(COutPoint(int(parent, 16), i), b"", 0xffffffff)]
            tx.vout = [CTxOut(9 * COIN, dest)]
            d = spend_digest(genesis, tx, [(10 * COIN, script)], 0, script[1:33], leaf.hash)
            stack = witness_for(leaf, path, T("DogePQ/LegacySpend/v1", d))
            payload = bytes([len(path)]) + stack[-1] + stack[-2] + b"".join(stack[:-2])
            tx.vin[0].scriptSig = envelope(payload)
            tx.rehash()
            return tx, payload

        def proposal(tx):
            tpl = n.getblocktemplate({"rules": []})
            block = create_block(int(n.getbestblockhash(), 16), create_coinbase(tpl["height"]), tpl["curtime"])
            block.nBits = int(tpl["bits"], 16)
            tx.rehash()
            block.vtx.append(tx)
            block.hashMerkleRoot = block.calc_merkle_root()
            block.rehash()
            return n.getblocktemplate({"mode": "proposal", "data": block.serialize().hex()})

        first, opening = signed(0)
        # The unconfirmed parent is covered. Neither empty authorization,
        # changed outputs nor a nonminimal length prefix is acceptable.
        canonical = first.vin[0].scriptSig
        for bad in (b"", b"\x4d" + bytes([len(opening), 0]) + opening + bytes(17)):
            first.vin[0].scriptSig = bad
            assert_raises_jsonrpc(-26, "P2MR", n.sendrawtransaction, first.serialize().hex())
        first.vin[0].scriptSig = canonical
        first.vout[0].nValue -= 1
        assert_raises_jsonrpc(-26, "P2MR signature", n.sendrawtransaction, first.serialize().hex())
        first.vout[0].nValue += 1
        first_id = n.sendrawtransaction(first.serialize().hex())
        block90 = n.generate(1)[0]
        sync_blocks(self.nodes)
        assert_equal(n.getblock(block90)["tx"][1:], [parent, first_id])
        assert_equal(peer.gettxout(parent, 1)["p2mrenforced"], True)
        assert_equal(peer.gettxout(parent, 1)["scriptPubKey"]["type"], "legacy_p2mr")
        print("Legacy-only activation, same-block parent and child at 90")
        expected = {}
        for i in range(1, len(cases)):
            name, stateful, leaf, path, script = cases[i]
            tx, payload = signed(i)
            good = tx.vin[0].scriptSig
            if i == 1:
                for bad in (good[:-1], good + b"\x00", envelope(payload + b"\x00"),
                            envelope(b"\x09" + payload[1:]), envelope(payload[:1] + b"\xd3" + payload[2:])):
                    tx.vin[0].scriptSig = bad
                    assert_raises_jsonrpc(-26, "P2MR", n.sendrawtransaction, tx.serialize().hex())
                assert proposal(tx) is not None
            # Change each required signature independently. The S signature
            # is last in suite order for every allowed S policy.
            end = 2 + len(path) * 32 + len(leaf.body)
            for suite in name:
                end = len(payload) if suite == "S" else end + {"K": 97, "F": 3073}[suite]
                corrupted = bytearray(payload)
                corrupted[end - 1] ^= 1
                tx.vin[0].scriptSig = envelope(bytes(corrupted))
                assert_raises_jsonrpc(-26, "P2MR signature", n.sendrawtransaction, tx.serialize().hex())
            if i == 1:
                assert proposal(tx) is not None
            if path:
                assert_equal(len(good), 9407)
                tx.vin[0].scriptSig = envelope(payload[:2] + bytes([payload[2] ^ 1]) + payload[3:])
                assert_raises_jsonrpc(-26, "P2MR Merkle", n.sendrawtransaction, tx.serialize().hex())
            tx.vin[0].scriptSig = good
            if i == 1:
                assert_equal(proposal(tx), None)
            txid = n.sendrawtransaction(tx.serialize().hex())
            units = {"K": 50, "F": 125, "S": 200 if stateful else 750}
            expected[txid] = sum(units[k] for k in name)
            print(name, stateful, len(path), len(good), len(tx.serialize()), expected[txid])
        sync_mempools(self.nodes[:2])
        tpl = peer.getblocktemplate({"rules": []})
        assert "legacy_p2mr" in tpl["rules"] and "segwit" not in tpl["rules"]
        assert "default_witness_commitment" not in tpl
        assert_equal({t["txid"]: t["p2mrcost"] for t in tpl["transactions"]}, expected)
        tip = peer.generate(1)[0]
        sync_blocks(self.nodes)
        assert_equal(set(old.getblock(tip)["tx"][1:]), set(expected))
        assert_equal(n.getblock(tip, False), old.getblock(tip, False))
        n.invalidateblock(block90)
        assert_equal(n.getblockcount(), 89)
        n.reconsiderblock(block90)
        assert_equal(n.getbestblockhash(), tip)
        stop_node(peer, 1)
        for args in (["-legacyp2mrheight=89"], self.node_args + ["-segwitheight=70"]):
            result = subprocess.run([os.environ["DOGECOIND"], "-datadir=" + os.path.join(self.options.tmpdir, "node1")]
                                    + args, capture_output=True, timeout=15)
            assert result.returncode and (b"profile mismatch" in result.stderr or b"without witness" in result.stderr)
        self.nodes[1] = start_node(1, self.options.tmpdir, self.node_args + ["-reindex"])
        connect_nodes(self.nodes[1], 0)
        sync_blocks(self.nodes)
        assert_equal(self.nodes[1].getbestblockhash(), tip)
        print("11 legacy spends, strict relay, block checks, legacy peer, restart and reindex passed")


if __name__ == "__main__":
    LegacyP2MR().main()
