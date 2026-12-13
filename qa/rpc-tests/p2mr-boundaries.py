#!/usr/bin/env python3
"""Stage boundaries, legacy multisig, wallet guards and datadir identity."""
import hashlib
import os
import subprocess
from test_framework.blocktools import create_block, create_coinbase, add_witness_commitment
from test_framework.mininode import CTransaction, CTxIn, CTxOut, COutPoint, COIN, CTxInWitness
from test_framework.script import CScript, OP_CHECKMULTISIG, OP_HASH160, OP_EQUAL, hash160
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (start_node, stop_node, assert_equal, assert_raises_jsonrpc,
                                 connect_nodes, sync_blocks)


class Boundaries(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        self.args = ["-segwitheight=70", "-p2mrheight=90"]
        self.nodes = [start_node(0, self.options.tmpdir, self.args),
                      start_node(1, self.options.tmpdir, self.args + ["-acceptnonstdtxn=0"])]
        connect_nodes(self.nodes[1], 0)
        self.is_network_split = False

    def run_test(self):
        n, peer = self.nodes
        n.generate(67)
        # 0-of-0 isolates the consumed dummy from all signature operations.
        multi = CScript([0, 0, OP_CHECKMULTISIG])
        wsh = CScript([0, hashlib.sha256(multi).digest()])
        def wrapped(s):
            return CScript([OP_HASH160, hash160(s), OP_EQUAL])
        dest = bytes.fromhex(n.validateaddress(n.getnewaddress())["scriptPubKey"])
        u = n.listunspent()[0]
        fund = CTransaction()
        fund.vin = [CTxIn(COutPoint(int(u["txid"], 16), u["vout"]), b"", 0xffffffff)]
        fund.vout = [CTxOut(10 * COIN, s) for s in (multi, wrapped(multi), wsh, wrapped(wsh))]
        fund.vout.append(CTxOut(int(u["amount"] * COIN) - 41 * COIN, dest))
        parent = n.sendrawtransaction(n.signrawtransaction(fund.serialize().hex())["hex"])
        n.generate(1)
        sync_blocks(self.nodes)

        def spend(index, dummy):
            tx = CTransaction()
            scripts = [CScript([dummy]), CScript([dummy, multi]), b"", CScript([wsh])]
            tx.vin = [CTxIn(COutPoint(int(parent, 16), index), scripts[index], 0xffffffff)]
            tx.vout = [CTxOut(9 * COIN, dest)]
            if index >= 2:
                tx.wit.vtxinwit = [CTxInWitness()]
                tx.wit.vtxinwit[0].scriptWitness.stack = [dummy, multi]
            tx.rehash()
            return tx

        for height in (69, 70, 71):
            tpl = n.getblocktemplate({"rules": ["segwit"]})
            assert_equal(tpl["height"], height)
            for index in range(4):
                for dummy in (b"", b"\x11"):
                    tx = spend(index, dummy)
                    block = create_block(int(n.getbestblockhash(), 16), create_coinbase(height), tpl["curtime"])
                    block.nBits = int(tpl["bits"], 16)
                    block.vtx.append(tx)
                    if height >= 70:
                        add_witness_commitment(block)
                    else:
                        block.hashMerkleRoot = block.calc_merkle_root()
                        block.rehash()
                    result = n.getblocktemplate({"mode": "proposal", "data": block.serialize(True).hex()})
                    valid = index < 2 or (height >= 70 and not dummy)
                    assert (result is None) == valid, (height, index, dummy, result)
            assert_raises_jsonrpc(-26, "Dummy CHECKMULTISIG", n.sendrawtransaction,
                                  spend(0, b"\x11").serialize().hex())
            n.generate(1)
        print("24 block proposals and legacy dummy relay policy passed")
        n.generate(17)
        sync_blocks(self.nodes)
        assert_equal(n.getblockcount(), 88)
        tx = spend(0, b"")
        def funding(root):
            tx.vout[0].scriptPubKey = b"\x52\x20" + root
            return tx.serialize().hex()
        raw = funding(bytes([42]) * 32)
        assert_raises_jsonrpc(-8, "P2MR funding", n.signrawtransaction, raw)
        assert_raises_jsonrpc(-26, "p2mr-funding", peer.sendrawtransaction, raw)
        n.generate(1)
        sync_blocks(self.nodes)
        for root in [bytes(32), bytes(31) + b"\x80"]:
            assert_raises_jsonrpc(-8, "P2MR funding", n.signrawtransaction, funding(root))
            assert_raises_jsonrpc(-26, "p2mr-funding", peer.sendrawtransaction, funding(root))
        n.signrawtransaction(raw)
        # Standard wallet source at H.
        fund.vout = [CTxOut(10 * COIN, b"\x52\x20" + bytes([42]) * 32)]
        u = n.listunspent()[0]
        fund.vin = [CTxIn(COutPoint(int(u["txid"], 16), u["vout"]), b"", 0xffffffff)]
        fund.vout.append(CTxOut(int(u["amount"] * COIN) - 11 * COIN, dest))
        txid = peer.sendrawtransaction(n.signrawtransaction(fund.serialize().hex())["hex"])
        assert_equal(peer.gettxout(txid, 0)["p2mrenforced"], False)
        peer.generate(1)
        sync_blocks(self.nodes)
        assert_equal(n.gettxout(txid, 0)["p2mrenforced"], True)
        # At H+1 the same program remains eligible for fresh wallet inputs.
        u = n.listunspent()[0]
        fund.vin = [CTxIn(COutPoint(int(u["txid"], 16), u["vout"]), b"", 0xffffffff)]
        fund.vout[1].nValue = int(u["amount"] * COIN) - 11 * COIN
        assert_equal(n.signrawtransaction(fund.serialize().hex())["complete"], True)
        print("Funding guards and confirmed output status passed")
        stop_node(peer, 1)
        datadir = os.path.join(self.options.tmpdir, "node1")
        def rejected(args, reason):
            result = subprocess.run([os.environ["DOGECOIND"], "-datadir=" + datadir] + args,
                                    capture_output=True, timeout=15)
            assert result.returncode != 0 and reason in result.stderr, result.stderr
        for args in ([], ["-segwitheight=70"], ["-segwitheight=69", "-p2mrheight=90"],
                     ["-segwitheight=70", "-p2mrheight=91", "-reindex"],
                     ["-segwitheight=70", "-p2mrheight=89"]):
            rejected(args, b"PQ profile mismatch")
        rejected(["-segwitheight=70", "-p2mrheight=70"], b"must be >")
        marker = os.path.join(datadir, "regtest", "pq-profile")
        os.rename(marker, marker + ".hold")
        rejected(self.args, b"Missing PQ profile")
        os.rename(marker + ".hold", marker)
        self.nodes[1] = start_node(1, self.options.tmpdir, self.args)
        assert_equal(self.nodes[1].getbestblockhash(), n.getbestblockhash())
        print("Profile mismatches rejected, unchanged tip reopened")


if __name__ == "__main__":
    Boundaries().main()
