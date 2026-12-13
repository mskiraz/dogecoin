#!/usr/bin/env python3
"""Policy and block checks for the reserved S-protected extension on fresh regtest."""
from test_framework.mininode import CTransaction, CTxIn, CTxInWitness, CTxOut, COutPoint, COIN
from test_framework.p2mr import (T, V, SUITE_S, ShrincsKey, leaf_body, p2mr_script,
                                key_commitment, sign_message, spend_digest)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_jsonrpc, start_node, connect_nodes, sync_blocks


class Upgrade(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        args = ["-segwitheight=70", "-p2mrheight=80"]
        self.nodes = [start_node(0, self.options.tmpdir, args + ["-promiscuousmempoolflags=2049"]),
                      start_node(1, self.options.tmpdir, args)]
        connect_nodes(self.nodes[1], 0)
        self.is_network_split = False

    def run_test(self):
        miner, peer = self.nodes
        miner.generate(90)
        sync_blocks(self.nodes)
        key = ShrincsKey(True)
        body = leaf_body([(SUITE_S, key.pk)]) + bytes([42]) * 32
        root = T("TapLeaf", b"\xd2" + V(body))
        spk = p2mr_script(root)
        dest = bytes.fromhex(miner.validateaddress(miner.getnewaddress())["scriptPubKey"])
        coin = miner.listunspent()[0]
        fund = CTransaction()
        fund.vin = [CTxIn(COutPoint(int(coin["txid"], 16), coin["vout"]), b"", 0xffffffff)]
        fund.vout = [CTxOut(10 * COIN, spk), CTxOut(int(coin["amount"] * COIN) - 11 * COIN, dest)]
        parent = miner.sendrawtransaction(miner.signrawtransaction(fund.serialize().hex())["hex"])
        miner.generate(1)
        sync_blocks(self.nodes)
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(parent, 16), 0), b"", 0xffffffff)]
        tx.vout = [CTxOut(9 * COIN, dest)]
        genesis = bytes.fromhex(miner.getblockhash(0))[::-1]
        d = spend_digest(genesis, tx, [(10 * COIN, spk)], 0, root, root)
        signature = key.sign(sign_message(SUITE_S, key_commitment(SUITE_S, key.pk), d))
        tx.wit.vtxinwit = [CTxInWitness()]

        def raw(sig=signature, extension=b"", path=b"\xd3"):
            tx.wit.vtxinwit[0].scriptWitness.stack = [key.pk, sig, extension, body, path]
            return tx.serialize_with_witness().hex()

        assert_raises_jsonrpc(-26, "reserved for soft-fork upgrades", peer.sendrawtransaction, raw())
        assert_raises_jsonrpc(-26, "P2MR witness malformed", miner.sendrawtransaction, raw(extension=bytes(8193)))
        assert_raises_jsonrpc(-26, "P2MR witness malformed", miner.sendrawtransaction, raw(path=b"\xd5"))
        assert_raises_jsonrpc(-26, "P2MR Merkle path", miner.sendrawtransaction, raw(path=b"\xd3" + bytes(32)))
        bad = signature[:-1] + bytes([signature[-1] ^ 1])
        assert_raises_jsonrpc(-26, "P2MR signature verification failed", miner.sendrawtransaction, raw(bad))
        txid = miner.sendrawtransaction(raw())
        tpl = miner.getblocktemplate({"rules": ["segwit", "p2mr"]})
        assert_equal([t["p2mrcost"] for t in tpl["transactions"] if t["txid"] == txid], [200])
        tip = miner.generate(1)[0]
        sync_blocks(self.nodes)
        assert_equal(peer.getbestblockhash(), tip)
        assert_equal(txid in peer.getblock(tip)["tx"], True)
        print("Reserved leaf passed block validation with S, standard relay declined it")


if __name__ == "__main__":
    Upgrade().main()
