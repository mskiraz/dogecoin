#!/usr/bin/env python3
# Copyright (c) 2026 The Dogecoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""End-to-end regtest test of the DogePQ P2MR prototype with real transactions.

Nodes
  node0  upgraded, miner, -promiscuousmempoolflags so it can mine policy-
         non-standard but consensus-valid spends (pre-activation lookalikes)
  node1  upgraded, default policy; negative cases are submitted here
  node2  UNMODIFIED v1.14.9 (env DOGECOIND_LEGACY), -bip9params=segwit:0:0
         = mainnet-like legacy node that does not advertise NODE_WITNESS
  node3  UNMODIFIED v1.14.9 with default regtest params (advertises
         NODE_WITNESS because regtest segwit nTimeout != 0)

Writes a JSON report (sizes, results) to $P2MR_REPORT if set.
"""

import json
import os
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework import scrypt_auxpow
from pq_pool_evidence import observe
from test_framework.util import (assert_equal, assert_raises_jsonrpc, start_node, connect_nodes, sync_blocks,
                                 JSONRPCException, stop_node)
from test_framework.mininode import (CTransaction, CTxIn, CTxOut, COutPoint, CTxInWitness,
                                     FromHex, COIN)
from test_framework.p2mr import (K1Key, FalconKey, SphincsKey, ShrincsKey, Leaf, merkle_root, p2mr_script,
                                 spend_digest, witness_for, leaf_body, leaf_hash, SUITE_S,
                                 key_commitment, CONTROL_BYTE)

SEGWIT_H = 150
P2MR_H = 200
FEE = COIN  # 1 DOGE, comfortably above regtest minimum relay fee


def tx_sizes(tx):
    total = len(tx.serialize_with_witness())
    stripped = len(tx.serialize_without_witness())
    weight = 3 * stripped + total
    return {"total_bytes": total, "stripped_bytes": stripped, "witness_bytes": total - stripped,
            "weight": weight, "vsize": (weight + 3) // 4}


class P2MRTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 4
        self.setup_clean_chain = True
        self.report = {"cases": [], "sizes": [], "legacy": {}}

    def setup_network(self):
        legacy = os.getenv("DOGECOIND_LEGACY")
        assert legacy, "set DOGECOIND_LEGACY to an unmodified v1.14.9 dogecoind"
        up = ["-segwitheight=%d" % SEGWIT_H, "-p2mrheight=%d" % P2MR_H, "-txindex"]
        self.nodes = [
            start_node(0, self.options.tmpdir, up + ["-promiscuousmempoolflags=2049"]),
            start_node(1, self.options.tmpdir, up, binary=os.getenv("DOGECOIND_ALT")),
            start_node(2, self.options.tmpdir, ["-bip9params=segwit:0:0"], binary=legacy),
            start_node(3, self.options.tmpdir, [], binary=legacy),
        ]
        for i in (1, 2, 3):
            connect_nodes(self.nodes[i], 0)
        self.is_network_split = False

    # ------------------------------------------------------------------ helpers
    def case(self, name, ok, detail=""):
        self.report["cases"].append({"case": name, "result": "PASS" if ok else "FAIL", "detail": detail})
        print(("PASS " if ok else "FAIL ") + name + ((" - " + detail) if detail else ""))
        assert ok, name

    def mine(self, n=1):
        hashes = self.nodes[0].generate(n)
        sync_blocks(self.nodes)
        return hashes

    def mine_aux(self, name, txid, legacy_rpc):
        """Exercise a pool RPC round trip with a local Scrypt parent."""
        node = self.nodes[0]
        job = node.getauxblock() if legacy_rpc else node.createauxblock(node.getnewaddress())
        assert_equal(job["chainid"], 98)
        assert_equal(job["height"], self.height() + 1)
        assert_equal(job["previousblockhash"], node.getbestblockhash())
        target = scrypt_auxpow.reverseHex(job["target"])
        proof = scrypt_auxpow.computeAuxpowWithChainId(job["hash"], target, "98", True)
        submit = node.getauxblock if legacy_rpc else node.submitauxblock
        assert_equal(submit(job["hash"], proof), True)
        sync_blocks(self.nodes)
        blockhash = job["hash"]
        assert_equal(node.getbestblockhash(), blockhash)
        def rpc(peer):
            return lambda method, *args: getattr(peer, method)(*args)
        evidence = observe(rpc(node), rpc(self.nodes[3]), blockhash, txid)
        assert_equal(evidence["height"], job["height"])
        block = node.getblock(blockhash)
        assert_equal("auxpow" in block, True)
        assert_equal(txid in block["tx"], True)
        coinbase = node.getrawtransaction(block["tx"][0], 1)
        assert_equal(any(o["scriptPubKey"]["hex"].startswith("6a24aa21a9ed")
                         for o in coinbase["vout"]), True)
        raw = [peer.getblock(blockhash, False) for peer in self.nodes]
        assert_equal(raw[0], raw[1])
        assert_equal(raw[2], raw[3])
        method = "getauxblock" if legacy_rpc else "createauxblock/submitauxblock"
        self.case("AuxPoW " + method + " " + name, len(raw[0]) > len(raw[2]),
                  "chain 98, height %d, full %d B, stripped %d B" %
                  (job["height"], len(raw[0]) // 2, len(raw[2]) // 2))

    def height(self):
        return self.nodes[0].getblockcount()

    def addr_script(self, node):
        return bytes.fromhex(node.validateaddress(node.getnewaddress())["scriptPubKey"])

    def fund(self, script, amount, node=None, broadcast_to=None):
        """Real wallet transaction: wallet UTXO -> [script amount, change]."""
        node = node or self.nodes[0]
        utxo = [u for u in node.listunspent() if u["amount"] * COIN >= amount + 2 * FEE and u["spendable"]][0]
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(utxo["txid"], 16), utxo["vout"]), b"", 0xffffffff)]
        change = int(utxo["amount"] * COIN) - amount - FEE
        tx.vout = [CTxOut(amount, script), CTxOut(change, self.addr_script(node))]
        signed = node.signrawtransaction(tx.serialize().hex())
        assert signed["complete"]
        txid = (broadcast_to or node).sendrawtransaction(signed["hex"])
        ftx = FromHex(CTransaction(), signed["hex"])
        return {"txid": txid, "n": 0, "value": amount, "spk": script, "tx": ftx}

    def build_spend(self, coin, leaf, path, dest_script=None, fee=FEE, tamper=None, extra_inputs=()):
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(coin["txid"], 16), coin["n"]), b"", 0xffffffff)]
        tx.vin += [CTxIn(COutPoint(int(c["txid"], 16), c["n"]), b"", 0xffffffff) for c in extra_inputs]
        total_in = coin["value"] + sum(c["value"] for c in extra_inputs)
        tx.vout = [CTxOut(total_in - fee, dest_script or self.addr_script(self.nodes[0]))]
        spent = [(coin["value"], coin["spk"])] + [(c["value"], c["spk"]) for c in extra_inputs]
        root = coin["spk"][2:]
        idx = 0
        if tamper == "wrong_amount":
            spent[0] = (spent[0][0] + 1, spent[0][1])
        if tamper == "wrong_index":
            idx = 1
        genesis = self.genesis
        if tamper == "wrong_chain":
            genesis = bytes(32)
        digest = spend_digest(genesis, tx, spent, idx, root, leaf.hash)
        stack = witness_for(leaf, path, digest, tamper=tamper)
        if tamper == "missing_sig":
            stack = stack[2:]
        elif tamper == "extra_item":
            stack = [b"\x00"] + stack
        elif tamper == "bad_path":
            stack[-1] = bytes([CONTROL_BYTE]) + bytes(31)
        elif tamper == "bad_control_byte":
            stack[-1] = b"\xc0" + stack[-1][1:]
        elif tamper == "flip_sig_last_byte":
            stack[-3] = stack[-3][:-1] + bytes([stack[-3][-1] ^ 1])
        elif tamper == "flip_sig_first_byte":
            stack[1] = bytes([stack[1][0] ^ 1]) + stack[1][1:]
        elif tamper == "swap_key":
            other = K1Key()
            stack[0] = other.pk
        elif tamper == "empty_witness":
            stack = []
        tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
        tx.wit.vtxinwit[0].scriptWitness.stack = stack
        return tx

    def send(self, node, tx):
        txid = node.sendrawtransaction(tx.serialize_with_witness().hex())
        self.wait_relay(txid)
        return txid

    def wait_relay(self, txid, timeout=60):
        """Block until the miner (node0) has the transaction in its mempool."""
        deadline = time.time() + timeout
        while txid not in self.nodes[0].getrawmempool():
            assert time.time() < deadline, "tx %s not relayed to node0" % txid
            time.sleep(0.2)

    def expect_reject(self, name, tx, needle, node=None):
        node = node or self.nodes[1]
        try:
            self.send(node, tx)
        except JSONRPCException as e:
            msg = e.error["message"]
            self.case(name, needle in msg, msg)
            return
        self.case(name, False, "accepted unexpectedly")

    def confirmed_height(self, txid):
        info = self.nodes[0].getrawtransaction(txid, 1)
        return self.nodes[0].getblock(info["blockhash"])["height"] if "blockhash" in info else None

    def check_cost(self, txid, expected):
        # Switch client capabilities to force a fresh template at this tip.
        node = self.nodes[0]
        node.getblocktemplate({"rules": []})
        for partial in (["segwit"], ["p2mr"]):
            assert_raises_jsonrpc(-8, "require both", node.getblocktemplate, {"rules": partial})
        template = node.getblocktemplate({"rules": ["segwit", "p2mr"]})
        assert_raises_jsonrpc(-8, "require both", node.getblocktemplate, {"rules": ["segwit"]})
        costs = {item["txid"]: item["p2mrcost"] for item in template["transactions"]}
        assert_equal(costs[txid], expected)
        assert_equal(sum(costs.values()) <= template["p2mrcostlimit"], True)

    def check_rules(self, segwit, p2mr):
        node = self.nodes[0]
        assert_equal(node.getblockchaininfo()["nextblockrules"],
                     {"segwit": segwit, "p2mr": p2mr})
        template = node.getblocktemplate({"rules": ["segwit", "p2mr"]})
        assert_equal("segwit" in template["rules"], segwit)
        assert_equal("p2mr" in template["rules"], p2mr)
        assert_equal(template.get("p2mrcostlimit"), 200000 if p2mr else None)
        assert_equal(template.get("p2mrtxcostlimit"), 20000 if p2mr else None)
        assert_equal("weightlimit" in template, segwit)
        assert_equal("default_witness_commitment" in template, segwit)

    # ------------------------------------------------------------------ test
    def run_test(self):
        n0, n1 = self.nodes[0], self.nodes[1]
        self.genesis = bytes.fromhex(n0.getblockhash(0))[::-1]
        self.mine(140)
        self.check_rules(False, False)

        # --- Phase A: before native witness ---------------------------------
        p, f, h = K1Key(), FalconKey(), SphincsKey()
        leaf_ph = Leaf([p, h])
        lookalike_root = leaf_ph.hash
        wtx = self.build_spend({"txid": "00" * 32, "n": 0, "value": COIN, "spk": p2mr_script(lookalike_root)}, leaf_ph, [])
        # a witness-carrying spend of a non-existent coin is refused before witness activation
        try:
            self.send(n1, wtx)
            self.case("A1 witness tx before stage 1 rejected", False)
        except JSONRPCException as e:
            self.case("A1 witness tx before stage 1 rejected", "no-witness-yet" in e.error["message"], e.error["message"])

        # --- Phase B: stage 1 active, stage 2 inactive -----------------------
        self.mine(SEGWIT_H - 1 - self.height())
        self.check_rules(True, False)
        # The upgraded pair reserves no service bit. Check both legacy profiles.
        services = [int(node.getnetworkinfo()["localservices"], 16) for node in self.nodes]
        assert_equal([bool(v & 8) for v in services], [False, False, False, True])
        assert_equal([bool(v & (1 << 24)) for v in services], [False, False, False, False])
        self.mine()
        # B1: native P2WPKH funded and spent with real wallet signatures
        addr = n0.getnewaddress()
        pkh = bytes.fromhex(n0.validateaddress(addr)["scriptPubKey"])[3:23]
        p2wpkh = b"\x00\x14" + pkh
        c = self.fund(p2wpkh, 10 * COIN)
        self.mine()
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(c["txid"], 16), 0), b"", 0xffffffff)]
        tx.vout = [CTxOut(9 * COIN, self.addr_script(n0))]
        signed = n0.signrawtransaction(tx.serialize().hex(), [{"txid": c["txid"], "vout": 0,
                                       "scriptPubKey": p2wpkh.hex(), "amount": 10}])
        ok = signed["complete"]
        if ok:
            stx = FromHex(CTransaction(), signed["hex"])
            txid = n1.sendrawtransaction(signed["hex"])
            self.wait_relay(txid)
            for rules in ([], ["segwit"], []):
                template = n0.getblocktemplate({"rules": rules})
                assert_equal(txid in [tx["txid"] for tx in template["transactions"]], bool(rules))
                assert_equal("default_witness_commitment" in template, bool(rules))
            self.mine()
            ok = self.confirmed_height(txid) is not None
            self.report["sizes"].append(dict(policy="P2WPKH (witness v0, secp256k1)", inputs=1, **tx_sizes(stx)))
        self.case("B1 native P2WPKH fund+spend after stage 1", ok)

        # B2: P2MR lookalike created before stage 2 (H-1) and identical program at H
        # Use the unmodified wallet for the historical lookalike fixture.
        legacy = self.nodes[2]
        n0.sendtoaddress(legacy.getnewaddress(), 10)
        self.mine(P2MR_H - 2 - self.height())
        sync_blocks(self.nodes)
        early = self.fund(p2mr_script(lookalike_root), 5 * COIN, node=legacy, broadcast_to=n0)
        self.mine()
        assert_equal(self.confirmed_height(early["txid"]), P2MR_H - 1)
        self.check_rules(True, True)
        # B3: before stage 2 a P2MR-shaped spend is only discouraged (policy), not consensus-checked
        tx = self.build_spend(early, leaf_ph, [], tamper="empty_witness")
        self.expect_reject("B3 pre-stage-2 v2 spend is non-standard on default policy", tx, "non-mandatory-script-verify-flag")

        # --- Phase C: stage 2 active ----------------------------------------
        late = self.fund(p2mr_script(lookalike_root), 5 * COIN)
        self.mine()
        assert_equal(self.confirmed_height(late["txid"]), P2MR_H)
        for coin, height in [(early, P2MR_H - 1), (late, P2MR_H)]:
            info = n0.gettxout(coin["txid"], 0)
            assert_equal(info["creationheight"], height)
            assert_equal(info["p2mrenforced"], height >= P2MR_H)
        self.case("C0 identical v2 program created at H-1 and H", True,
                  "heights %d and %d" % (P2MR_H - 1, P2MR_H))
        tx = self.build_spend(late, leaf_ph, [], tamper="empty_witness")
        self.expect_reject("C1 coin created at H: empty witness rejected by P2MR rule", tx, "P2MR witness malformed")
        tx = self.build_spend(early, leaf_ph, [], tamper="empty_witness")
        txid = self.send(n0, tx)
        self.check_cost(txid, 0)
        self.mine()
        self.case("C2 coin created at H-1 keeps legacy unknown-version semantics (mined)",
                  self.confirmed_height(txid) is not None)

        # C3: real spends for every supported policy
        policies = {
            "K": [K1Key()], "F": [FalconKey()], "H": [SphincsKey()],
            "KF": [K1Key(), FalconKey()], "KH": [K1Key(), SphincsKey()],
            "FH": [FalconKey(), SphincsKey()], "KFH": [K1Key(), FalconKey(), SphincsKey()],
        }
        for name, keys in policies.items():
            leaf = Leaf(keys)
            coin = self.fund(p2mr_script(leaf.hash), 20 * COIN)
            self.mine()
            tx = self.build_spend(coin, leaf, [])
            txid = self.send(n1, tx)
            self.check_cost(txid, sum({"K": 50, "F": 125, "H": 550}[c] for c in name))
            self.mine()
            ok = self.confirmed_height(txid) is not None
            self.report["sizes"].append(dict(policy="P2MR %s (single leaf)" % name, inputs=1, **tx_sizes(tx)))
            self.case("C3 spend single-leaf %s" % name, ok)

        # S is the pinned scheme, independent of the SPHINCS+ comparison H.
        for name, keys in [
            ("S stateless", [ShrincsKey()]),
            ("KS stateful", [K1Key(), ShrincsKey(True)]),
            ("KS stateless", [K1Key(), ShrincsKey()]),
            ("FS stateful", [FalconKey(), ShrincsKey(True)]),
            ("KFS stateful", [K1Key(), FalconKey(), ShrincsKey(True)]),
        ]:
            leaf = Leaf(keys)
            coin = self.fund(p2mr_script(leaf.hash), 20 * COIN)
            self.mine()
            tx = self.build_spend(coin, leaf, [])
            stack = tx.wit.vtxinwit[0].scriptWitness.stack
            sig = stack[-3]
            stack[-3] = sig[:-1] + bytes([sig[-1] ^ 1])
            self.expect_reject("S altered " + name, tx, "P2MR signature verification failed")
            stack[-3] = sig
            txid = self.send(n1, tx)
            weights = {"K": 50, "F": 125, "S": 750 if sig[0] == 255 else 200}
            self.check_cost(txid, sum(weights[c] for c in name.split()[0]))
            self.mine_aux(name, txid, legacy_rpc=name in ("S stateless", "KS stateful"))
            self.report["sizes"].append(dict(policy=name, inputs=1, **tx_sizes(tx)))
            self.case("S spend " + name, self.confirmed_height(txid) is not None,
                      "%d signature bytes" % len(sig))

        # C4: OR tree with two leaves (K | H) - each path spends
        kp, kh = K1Key(), SphincsKey()
        lp, lh = Leaf([kp]), Leaf([kh])
        root, paths = merkle_root([lp.hash, lh.hash])
        for leaf, path, label in ((lp, paths[0], "K path"), (lh, paths[1], "H path")):
            coin = self.fund(p2mr_script(root), 20 * COIN)
            self.mine()
            tx = self.build_spend(coin, leaf, path)
            txid = self.send(n1, tx)
            self.mine()
            self.report["sizes"].append(dict(policy="P2MR OR(K,H) via %s" % label, inputs=1, **tx_sizes(tx)))
            self.case("C4 OR(K,H) tree spend via %s" % label, self.confirmed_height(txid) is not None)

        # C5: 5-leaf tree, depth 3 path
        leaves = [Leaf([K1Key()]) for _ in range(4)] + [Leaf([K1Key(), SphincsKey()])]
        root, paths = merkle_root([l.hash for l in leaves])
        coin = self.fund(p2mr_script(root), 20 * COIN)
        self.mine()
        tx = self.build_spend(coin, leaves[4], paths[4])
        txid = self.send(n1, tx)
        self.mine()
        self.report["sizes"].append(dict(policy="P2MR KH leaf in 5-leaf tree (path %d)" % len(paths[4]), inputs=1, **tx_sizes(tx)))
        self.case("C5 5-leaf tree, KH leaf at depth %d" % len(paths[4]), self.confirmed_height(txid) is not None)

        # C6: same-block fund + spend
        leaf = Leaf([K1Key(), FalconKey()])
        coin = self.fund(p2mr_script(leaf.hash), 20 * COIN)
        txid = self.send(n0, self.build_spend(coin, leaf, []))
        self.check_cost(txid, 175)
        self.mine()
        self.case("C6 fund and spend in the same block",
                  self.confirmed_height(coin["txid"]) == self.confirmed_height(txid) == self.height())

        # C7: two P2MR inputs in one tx; digest binds input index
        leaf = Leaf([K1Key()])
        c1 = self.fund(p2mr_script(leaf.hash), 20 * COIN)
        c2 = self.fund(p2mr_script(leaf.hash), 20 * COIN)
        self.mine()
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(c["txid"], 16), 0), b"", 0xffffffff) for c in (c1, c2)]
        tx.vout = [CTxOut(40 * COIN - FEE, self.addr_script(n0))]
        spent = [(c1["value"], c1["spk"]), (c2["value"], c2["spk"])]
        tx.wit.vtxinwit = [CTxInWitness(), CTxInWitness()]
        for i in (0, 1):
            d = spend_digest(self.genesis, tx, spent, i, leaf.hash, leaf.hash)
            tx.wit.vtxinwit[i].scriptWitness.stack = witness_for(leaf, [], d)
        good = CTransaction(tx)
        # swap witnesses -> each signature is now on the wrong input index
        tx.wit.vtxinwit[0].scriptWitness.stack, tx.wit.vtxinwit[1].scriptWitness.stack = \
            tx.wit.vtxinwit[1].scriptWitness.stack, tx.wit.vtxinwit[0].scriptWitness.stack
        self.expect_reject("C7a witnesses swapped between inputs", tx, "P2MR signature verification failed")
        txid = self.send(n1, good)
        self.check_cost(txid, 100)
        self.mine()
        self.report["sizes"].append(dict(policy="P2MR K x2 inputs", inputs=2, **tx_sizes(good)))
        self.case("C7b two P2MR inputs, index-bound signatures", self.confirmed_height(txid) is not None)

        # --- Negative vectors (consensus flag, node1) -------------------------
        leaf = Leaf([K1Key(), FalconKey(), SphincsKey()])
        neg = [self.fund(p2mr_script(leaf.hash), 20 * COIN) for _ in range(14)]
        self.mine()
        vectors = [
            ("N1 missing one signature (KFH, 2 of 3)", "missing_sig", "P2MR witness malformed"),
            ("N2 extra witness item", "extra_item", "P2MR witness malformed"),
            ("N3 substituted K key", "swap_key", "P2MR key does not match"),
            ("N4 signed wrong input amount", "wrong_amount", "P2MR signature verification failed"),
            ("N5 signed wrong input index", "wrong_index", "P2MR signature verification failed"),
            ("N6 signed for another chain (genesis)", "wrong_chain", "P2MR signature verification failed"),
            ("N7 control block not a multiple of 32 bytes", "bad_path", "P2MR witness malformed"),
            ("N8 wrong control byte (0xc0)", "bad_control_byte", "P2MR witness malformed"),
            ("N9 high-s secp256k1 signature (n - s)", "high_s", "P2MR signature verification failed"),
            ("N10 SPHINCS+ signature bit flip", "flip_sig_last_byte", "P2MR signature verification failed"),
            ("N11 secp256k1 signature r bit flip", "flip_sig_first_byte", "P2MR signature verification failed"),
        ]
        for (name, tamper, needle), coin in zip(vectors, neg):
            self.expect_reject(name, self.build_spend(coin, leaf, [], tamper=tamper), needle)
        # N7 with a correct-length but wrong sibling must fail root reconstruction
        coin = neg[11]
        tx = self.build_spend(coin, leaf, [], tamper=None)
        tx.wit.vtxinwit[0].scriptWitness.stack[-1] = bytes([CONTROL_BYTE]) + b"\x11" * 32
        self.expect_reject("N12 extra wrong sibling (root mismatch)", tx, "P2MR Merkle path does not reconstruct")
        # N13 a 5777-byte signature with a stateful indicator is malformed
        s_body = bytes([1, SUITE_S]) + key_commitment(SUITE_S, b"s" * 48)
        s_root = leaf_hash(s_body)
        s_coin = self.fund(p2mr_script(s_root), 20 * COIN)
        self.mine()
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(s_coin["txid"], 16), 0), b"", 0xffffffff)]
        tx.vout = [CTxOut(19 * COIN, self.addr_script(n0))]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [b"s" * 48, b"\x00" * 5777, s_body, bytes([CONTROL_BYTE])]
        self.expect_reject("N13 SHRINCS wrong length for indicator", tx, "P2MR suite unknown")
        # N14 reordered suites in leaf body (F before K)
        kp2, kf2 = K1Key(), FalconKey()
        good_leaf = Leaf([kp2, kf2])
        bad_body = bytes([2]) + bytes([0x53]) + key_commitment(0x53, kf2.pk) + bytes([0x50]) + key_commitment(0x50, kp2.pk)
        bad_coin = self.fund(p2mr_script(leaf_hash(bad_body)), 20 * COIN)
        self.mine()
        tx = self.build_spend(bad_coin, good_leaf, [])
        tx.wit.vtxinwit[0].scriptWitness.stack = [kf2.pk, b"\x00" * 1280, kp2.pk, b"\x00" * 64, bad_body, bytes([CONTROL_BYTE])]
        self.expect_reject("N14 reordered suites in leaf body", tx, "P2MR witness malformed")
        # N15 nothing rejected above is in any mempool
        self.case("N15 rejected spends absent from mempools", len(n1.getrawmempool()) == 0)

        # --- Reorg across H and reindex --------------------------------------
        best = n0.getbestblockhash()
        hash_h = n0.getblockhash(P2MR_H)
        n0.invalidateblock(hash_h)
        self.case("R1 invalidate block H: tip below activation", n0.getblockcount() == P2MR_H - 1)
        n0.reconsiderblock(hash_h)
        self.case("R2 reconsider: original tip restored", n0.getbestblockhash() == best)
        stop_node(n1, 1)
        self.nodes[1] = start_node(1, self.options.tmpdir, ["-segwitheight=%d" % SEGWIT_H, "-p2mrheight=%d" % P2MR_H, "-reindex"], binary=os.getenv("DOGECOIND_ALT"))
        connect_nodes(self.nodes[1], 0)
        sync_blocks(self.nodes[0:2], timeout=180)
        self.case("R3 reindex replays every P2MR block to the same tip", self.nodes[1].getbestblockhash() == best)

        # --- Legacy (unmodified v1.14.9) nodes --------------------------------
        n2_ok = self.nodes[2].getbestblockhash() == best
        self.case("L1 unmodified v1.14.9 without NODE_WITNESS (mainnet-like) follows the chain", n2_ok,
                  "height %d" % self.nodes[2].getblockcount())
        h3 = self.nodes[3].getblockcount()
        tips = self.nodes[3].getchaintips()
        invalid = [t for t in tips if t["status"] == "invalid"]
        self.report["legacy"] = {"node2_height": self.nodes[2].getblockcount(), "node3_height": h3,
                                 "node3_invalid_tips": len(invalid), "best_height": n0.getblockcount()}
        self.case("L2 unchanged v1.14.9 advertising NODE_WITNESS follows stripped blocks",
                  self.nodes[3].getbestblockhash() == best and not invalid, "height %d" % h3)
        # Verify that only the upgraded pair got full witness data.
        boundary = n0.getblockhash(SEGWIT_H)
        raw = [node.getblock(boundary, False) for node in self.nodes]
        self.case("L3 full and stripped representations at activation",
                  raw[0] == raw[1] and raw[2] == raw[3] and len(raw[0]) > len(raw[2]))

        out = os.getenv("P2MR_REPORT")
        if out:
            with open(out, "w") as fh:
                json.dump(self.report, fh, indent=2)


if __name__ == "__main__":
    P2MRTest().main()
