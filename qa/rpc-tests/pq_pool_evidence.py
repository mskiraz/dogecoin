#!/usr/bin/env python3
"""Read-only regtest evidence for a pool's accepted AuxPoW job."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path

from test_framework.mininode import CTransaction, FromHex


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def observe(full, legacy, job, txid):
    for rpc in (full, legacy):
        require(rpc("getblockchaininfo")["chain"] == "regtest", "requires regtest")
    block = full("getblock", job, 2)
    height = block["height"]
    require(block["version"] >> 16 == 98 and block["version"] & 256, "wrong AuxPoW version")
    parent = bytes.fromhex(block["auxpow"]["parentblock"])
    require(len(parent) == 80, "invalid parent header")
    txs = block["tx"]
    require(any(t["txid"] == txid and t["hash"] != txid for t in txs[1:]),
            "expected witness spend absent")
    stripped = legacy("getblock", job, 2)
    require([t["txid"] for t in txs] == [t["txid"] for t in stripped["tx"]]
            and all(t["hash"] == t["txid"] for t in stripped["tx"]), "legacy transaction mismatch")
    cb = FromHex(CTransaction(), full("getrawtransaction", txs[0]["txid"]))
    reserved = cb.wit.vtxinwit[0].scriptWitness.stack
    require(len(reserved) == 1 and len(reserved[0]) == 32, "invalid witness reserve")
    leaves = [bytes(32)] + [bytes.fromhex(t["hash"])[::-1] for t in txs[1:]]
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [sha256d(a + b) for a, b in zip(leaves[::2], leaves[1::2])]
    commitment = sha256d(leaves[0] + reserved[0]).hex()
    outputs = [o["scriptPubKey"]["hex"] for o in txs[0]["vout"]]
    matches = [s[12:76] for s in outputs if len(s) >= 76 and s.startswith("6a24aa21a9ed")]
    require(matches and matches[-1] == commitment, "bad witness commitment")
    tip = full("getbestblockhash")
    require(tip == legacy("getbestblockhash") and
            all(rpc("getblockhash", height) == job for rpc in (full, legacy)), "chain disagreement")
    return dict(network="regtest", chain_id=98, height=height, auxiliary_hash=job,
                parent_hash=sha256d(parent)[::-1].hex(), witness_commitment=commitment,
                spend=txid, common_tip=tip, provenance="operator confirmation required")


def client(datadir):
    def call(method, *args):
        cmd = ["dogecoin-cli", "-regtest", "-datadir=" + str(datadir.resolve()), method]
        result = subprocess.check_output(cmd + list(map(str, args)), timeout=30).decode().strip()
        return json.loads(result) if method in ("getblockchaininfo", "getblock") else result
    return call


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("full", type=Path, help="upgraded node datadir with txindex")
    parser.add_argument("legacy", type=Path, help="stripped legacy node datadir")
    parser.add_argument("job", help="auxiliary block hash from the pool job")
    parser.add_argument("txid", help="expected witness transaction ID")
    args = parser.parse_args()
    for value in (args.job, args.txid):
        require(len(value) == 64 and len(bytes.fromhex(value)) == 32, "expected 32-byte hash")
    print(json.dumps(observe(client(args.full), client(args.legacy), args.job, args.txid), indent=2))
