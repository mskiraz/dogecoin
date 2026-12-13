#!/usr/bin/env python3
"""Sync fresh upgraded and legacy peers from a pre-mined regtest chain."""
import os

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, start_node, connect_nodes, sync_blocks


class LateJoin(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 4
        self.setup_clean_chain = True

    def setup_network(self):
        self.up = ["-segwitheight=150", "-p2mrheight=200"]
        self.nodes = [start_node(0, self.options.tmpdir, self.up)]
        self.is_network_split = False

    def run_test(self):
        miner = self.nodes[0]
        miner.generate(237)
        for i, args in enumerate((self.up, [], ["-bip9params=segwit:0:0"]), 1):
            binary = os.environ["DOGECOIND" if i == 1 else "DOGECOIND_LEGACY"]
            self.nodes.append(start_node(i, self.options.tmpdir, args, binary=binary))
            connect_nodes(self.nodes[i], 0)
        sync_blocks(self.nodes, timeout=120)
        for height in (149, 150, 200, 237):
            raw = [node.getblock(miner.getblockhash(height), False) for node in self.nodes]
            print(height, [len(block) // 2 for block in raw])
            assert_equal(raw[0], raw[1])
            assert_equal(raw[2], raw[3])
            assert_equal(len(raw[0]) > len(raw[2]), height >= 150)
        print("Synced", miner.getbestblockhash())


if __name__ == "__main__":
    LateJoin().main()
