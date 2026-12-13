#!/usr/bin/env python3
"""Full P1 comparison profile. Use fresh keys for each independent policy."""
import itertools
from test_framework.mininode import CTransaction, CTxIn, CTxOut, COutPoint, COIN, CTxInWitness
from test_framework.p2mr import (K1Key, FalconKey, ShrincsKey, SphincsKey, Leaf,
                                 p2mr_script, spend_digest, witness_for)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import start_node, assert_equal, assert_raises_jsonrpc, connect_nodes, sync_blocks


class Matrix(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        self.nodes = [start_node(i, self.options.tmpdir, ["-segwitheight=70", "-p2mrheight=80"])
                      for i in range(2)]
        connect_nodes(self.nodes[1], 0)
        self.is_network_split = False

    def run_test(self):
        n = self.nodes[0]
        n.generate(80)
        genesis = bytes.fromhex(n.getblockhash(0))[::-1]
        dest = bytes.fromhex(n.validateaddress(n.getnewaddress())["scriptPubKey"])
        cases = []
        for length in range(1, 4):
            for suites in itertools.combinations("KFSH", length):
                for stateful in ([False, True] if "S" in suites else [False]):
                    keys = {"K": K1Key, "F": FalconKey, "H": SphincsKey,
                            "S": lambda: ShrincsKey(stateful)}
                    leaf = Leaf([keys[c]() for c in suites])
                    cases.append((suites, stateful, leaf, p2mr_script(leaf.hash)))
        assert_equal(len(cases), 21)
        u = next(x for x in n.listunspent() if x["spendable"] and x["amount"] > 220)
        fund = CTransaction()
        fund.vin = [CTxIn(COutPoint(int(u["txid"], 16), u["vout"]), b"", 0xffffffff)]
        fund.vout = [CTxOut(10 * COIN, item[3]) for item in cases]
        fund.vout.append(CTxOut(int(u["amount"] * COIN) - 211 * COIN, dest))
        parent = n.sendrawtransaction(n.signrawtransaction(fund.serialize().hex())["hex"])
        n.generate(1)
        expected = {}
        negatives = 0
        for index, (suites, stateful, leaf, script) in enumerate(cases):
            tx = CTransaction()
            tx.vin = [CTxIn(COutPoint(int(parent, 16), index), b"", 0xffffffff)]
            tx.vout = [CTxOut(9 * COIN, dest)]
            digest = spend_digest(genesis, tx, [(10 * COIN, script)], 0, leaf.hash, leaf.hash)
            stack = witness_for(leaf, [], digest)
            tx.wit.vtxinwit = [CTxInWitness()]
            tx.wit.vtxinwit[0].scriptWitness.stack = stack
            for i in range(1, 2 * len(suites), 2):
                sig = stack[i]
                stack[i] = sig[:-1] + bytes([sig[-1] ^ 1])
                assert_raises_jsonrpc(-26, "16: mandatory-script-verify-flag-failed (P2MR signature verification failed)",
                                      n.sendrawtransaction,
                                      tx.serialize_with_witness().hex())
                stack[i] = sig
                negatives += 1
            txid = n.sendrawtransaction(tx.serialize_with_witness().hex())
            costs = {"K": 50, "F": 125, "S": 200 if stateful else 750, "H": 550}
            expected[txid] = sum(costs[c] for c in suites)
        assert_equal(negatives, 44)
        tpl = n.getblocktemplate({"rules": ["segwit", "p2mr"]})
        assert_equal({t["txid"]: t["p2mrcost"] for t in tpl["transactions"]}, expected)
        assert_equal(set(n.getblock(n.generate(1)[0])["tx"][1:]), set(expected))
        sync_blocks(self.nodes)
        print("14 policies, 21 signed spends, %d single-signature rejections" % negatives)


if __name__ == "__main__":
    Matrix().main()
