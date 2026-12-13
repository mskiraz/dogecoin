// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// PQ prototype: P2MR consensus-path tests (the same VerifyScript call that
// CScriptCheck makes from ConnectBlock), DIP Appendix B vectors and verifier
// timing.

#include "chainparams.h"
#include "hash.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/pqverify.h"
#include "script/script.h"
#include "script/sigcache.h"
#include "test/test_bitcoin.h"
#include "test/data/shrincs_vectors.h"
#include "script/shrincs.h"
#include "key.h"
#include "pubkey.h"
#include "utilstrencodings.h"

#ifdef ENABLE_LIBOQS
#include <oqs/oqs.h>
#endif

#include <algorithm>
#include <chrono>
#include <boost/test/unit_test.hpp>

typedef std::vector<unsigned char> bytes_t;

namespace {

struct Signer {
    unsigned char suite;
    bytes_t pk;
    virtual bytes_t Sign(const uint256& msg, bool highS = false) const = 0;
    virtual ~Signer() {}
};

//! K: secp256k1 ECDSA, 64-byte compact r||s (libsecp256k1 signs in lower-S form).
struct K1Signer : Signer {
    CKey key;
    K1Signer()
    {
        suite = P2MR_SUITE_SECP256K1;
        key.MakeNewKey(true);
        CPubKey pub = key.GetPubKey();
        pk.assign(pub.begin(), pub.end());
    }
    bytes_t Sign(const uint256& msg, bool highS = false) const
    {
        std::vector<unsigned char> rec;
        BOOST_REQUIRE(key.SignCompact(msg, rec) && rec.size() == 65);
        bytes_t out(rec.begin() + 1, rec.end());
        if (highS) {
            // s' = n - s (big-endian, 32 bytes)
            static const unsigned char N[32] = {0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xfe,
                                                0xba,0xae,0xdc,0xe6,0xaf,0x48,0xa0,0x3b,0xbf,0xd2,0x5e,0x8c,0xd0,0x36,0x41,0x41};
            int borrow = 0;
            for (int i = 31; i >= 0; i--) {
                int d = (int)N[i] - (int)out[32 + i] - borrow;
                borrow = d < 0;
                out[32 + i] = (unsigned char)(d + (borrow ? 256 : 0));
            }
        }
        return out;
    }
};

#ifdef ENABLE_LIBOQS
struct OQSSigner : Signer {
    OQS_SIG* alg;
    bytes_t sk;
    OQSSigner(unsigned char suiteIn, const char* name)
    {
        suite = suiteIn;
        alg = OQS_SIG_new(name);
        BOOST_REQUIRE(alg != NULL);
        pk.resize(alg->length_public_key);
        sk.resize(alg->length_secret_key);
        BOOST_REQUIRE(OQS_SIG_keypair(alg, pk.data(), sk.data()) == OQS_SUCCESS);
    }
    ~OQSSigner() { OQS_SIG_free(alg); }
    bytes_t Sign(const uint256& msg, bool) const
    {
        bytes_t sig(alg->length_signature);
        size_t len = 0;
        BOOST_REQUIRE(OQS_SIG_sign(alg, sig.data(), &len, msg.begin(), 32, sk.data()) == OQS_SUCCESS);
        sig.resize(len);
        return sig;
    }
};
#endif

bytes_t LeafBody(const std::vector<const Signer*>& signers)
{
    bytes_t body(1, (unsigned char)signers.size());
    for (const Signer* s : signers) {
        body.push_back(s->suite);
        uint256 c = P2MRKeyCommitment(s->suite, s->pk);
        body.insert(body.end(), c.begin(), c.end());
    }
    return body;
}

CScript P2MRScript(const uint256& root)
{
    return CScript() << OP_2 << std::vector<unsigned char>(root.begin(), root.end());
}

struct Spend {
    CMutableTransaction tx;
    CTxOut spent;
    uint256 root, leaf;
    bytes_t body;
};

Spend MakeSpend(const std::vector<const Signer*>& signers)
{
    Spend sp;
    sp.body = LeafBody(signers);
    sp.leaf = P2MRLeafHash(sp.body);
    sp.root = sp.leaf;
    sp.spent = CTxOut(10 * COIN, P2MRScript(sp.root));
    sp.tx.vin.resize(1);
    sp.tx.vin[0].prevout = COutPoint(uint256S("0x01"), 0);
    sp.tx.vout.push_back(CTxOut(9 * COIN, CScript() << OP_TRUE));
    return sp;
}

bool Verify(const Spend& sp, const std::vector<const Signer*>& signers, unsigned int flags, ScriptError* err,
            int mutate = 0)
{
    CMutableTransaction mtx = sp.tx;
    // compute digest using a temporary tx (witness does not enter the digest)
    CTransaction txNoWit(mtx);
    PrecomputedTransactionData pre(txNoWit);
    pre.InitP2MR(txNoWit, std::vector<CTxOut>(1, sp.spent), Params().GenesisBlock().GetHash());
    CachingTransactionSignatureChecker digestChecker(&txNoWit, 0, sp.spent.nValue, false, pre);
    uint256 D;
    BOOST_REQUIRE(digestChecker.ComputeP2MRSpendDigest(sp.root, sp.leaf, D));
    std::vector<bytes_t>& stack = mtx.vin[0].scriptWitness.stack;
    stack.clear();
    for (const Signer* s : signers) {
        uint256 msg = P2MRSignMessage(s->suite, P2MRKeyCommitment(s->suite, s->pk), D);
        stack.push_back(s->pk);
        stack.push_back(s->Sign(msg, mutate == 1 && s->suite == P2MR_SUITE_SECP256K1));
    }
    stack.push_back(sp.body);
    stack.push_back(bytes_t(1, P2MR_CONTROL_BYTE));
    if (mutate == 2) stack[1][10] ^= 1;
    if (mutate == 3) mtx.vout[0].nValue -= 1; // changes digest after signing
    CTransaction tx(mtx);
    PrecomputedTransactionData txdata(tx);
    txdata.InitP2MR(tx, std::vector<CTxOut>(1, sp.spent), Params().GenesisBlock().GetHash());
    CachingTransactionSignatureChecker checker(&tx, 0, sp.spent.nValue, false, txdata);
    return VerifyScript(tx.vin[0].scriptSig, sp.spent.scriptPubKey, &tx.vin[0].scriptWitness, flags, checker, err);
}

const unsigned int BLOCK_FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2MR;

} // namespace

BOOST_FIXTURE_TEST_SUITE(p2mr_tests, BasicTestingSetup)

// DIP Appendix B.3: the C++ helpers must reproduce the published vectors.
BOOST_AUTO_TEST_CASE(p2mr_appendix_b_vectors)
{
    bytes_t pkK(33, 'k'), pkS(48, 's');
    bytes_t entryK(1, 0x50), entryS(1, 0x54);
    uint256 cK = P2MRKeyCommitment(0x50, pkK), cS = P2MRKeyCommitment(0x54, pkS);
    entryK.insert(entryK.end(), cK.begin(), cK.end());
    entryS.insert(entryS.end(), cS.begin(), cS.end());
    bytes_t body(1, 2); body.insert(body.end(), entryK.begin(), entryK.end()); body.insert(body.end(), entryS.begin(), entryS.end());
    bytes_t bodyK(1, 1); bodyK.insert(bodyK.end(), entryK.begin(), entryK.end());
    bytes_t bodyS(1, 1); bodyS.insert(bodyS.end(), entryS.begin(), entryS.end());
    uint256 KS = P2MRLeafHash(body), LK = P2MRLeafHash(bodyK), LS = P2MRLeafHash(bodyS);
    uint256 OR = P2MRBranchHash(LK, LS);
    BOOST_CHECK(OR == P2MRBranchHash(LS, LK));
    BOOST_CHECK_EQUAL(HexStr(body), "02501e21c668b50b59b80df68cdde5649c2663bc3a4b3d5725d9dbadc7105393f1a254fc8c943dfe2b8a95b3fd17307e4bcf50c101cf8c1508427d733bb2d5b296706a");
    BOOST_CHECK_EQUAL(HexStr(P2MRScript(KS)), "5220d1ee780e270b9cffbbfa1a96456fdfcdae7717c8914597cd7ddd85a2b2153ec7");
    BOOST_CHECK_EQUAL(HexStr(P2MRScript(OR)), "522080dcf8c4cb20d7df09d163b9aa3be94c673066baa5378b54753c0fa5fc83c34e");
    BOOST_CHECK_EQUAL("d1" + HexStr(LS), "d1ac7f9e17b381bebc2a54d1d9aa54d7aa697ac2c46cdfe75a0476fb3225471a82");
    BOOST_CHECK_EQUAL("d1" + HexStr(LK), "d1e71310073da8278cc93ed4e1e7575aef76b6298342de50426b7d5e72eaa36623");
}

// Same call CScriptCheck makes from ConnectBlock with block flags.
BOOST_AUTO_TEST_CASE(p2mr_consensus_path)
{
    K1Signer p;
    std::vector<const Signer*> sP{&p};
    Spend sp = MakeSpend(sP);
    ScriptError err;
    BOOST_CHECK(Verify(sp, sP, BLOCK_FLAGS, &err));
    BOOST_CHECK(!Verify(sp, sP, BLOCK_FLAGS, &err, 1)); // high-s (n - s) rejected, not normalized
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_SIG);
    BOOST_CHECK(!Verify(sp, sP, BLOCK_FLAGS, &err, 2)); // corrupted r
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_SIG);
    BOOST_CHECK(!Verify(sp, sP, BLOCK_FLAGS, &err, 3)); // output changed after signing
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_SIG);

    // Suite K encoding edge cases, directly against the verifier.
    {
        uint256 m = uint256S("0xabcdef");
        bytes_t good = p.Sign(m);
        BOOST_CHECK(PQVerifySignature(P2MR_SUITE_SECP256K1, p.pk, good, m));
        BOOST_CHECK(!PQVerifySignature(P2MR_SUITE_SECP256K1, p.pk, p.Sign(m, true), m));   // high-S
        bytes_t rOverflow = good; std::fill(rOverflow.begin(), rOverflow.begin() + 32, 0xff);
        BOOST_CHECK(!PQVerifySignature(P2MR_SUITE_SECP256K1, p.pk, rOverflow, m));         // r >= n
        bytes_t sZero = good; std::fill(sZero.begin() + 32, sZero.end(), 0x00);
        BOOST_CHECK(!PQVerifySignature(P2MR_SUITE_SECP256K1, p.pk, sZero, m));             // s == 0
        CPubKey full = p.key.GetPubKey(); full.Decompress();
        BOOST_CHECK(!PQVerifySignature(P2MR_SUITE_SECP256K1, bytes_t(full.begin(), full.end()), good, m)); // uncompressed
        bytes_t der; BOOST_REQUIRE(p.key.Sign(m, der));
        BOOST_CHECK(!PQVerifySignature(P2MR_SUITE_SECP256K1, p.pk, der, m));               // DER not accepted
    }

    // Before stage 2 (no P2MR flag) a v2 program is unknown-version: any witness passes,
    // which is why wallets must not fund P2MR before activation.
    CMutableTransaction junk = sp.tx;
    junk.vin[0].scriptWitness.stack = {bytes_t(1, 0)};
    CTransaction jtx(junk);
    PrecomputedTransactionData jd(jtx);
    CachingTransactionSignatureChecker jc(&jtx, 0, sp.spent.nValue, false, jd);
    BOOST_CHECK(VerifyScript(jtx.vin[0].scriptSig, sp.spent.scriptPubKey, &jtx.vin[0].scriptWitness,
                             SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS, jc, &err));
    BOOST_CHECK(!VerifyScript(jtx.vin[0].scriptSig, sp.spent.scriptPubKey, &jtx.vin[0].scriptWitness,
                              BLOCK_FLAGS, jc, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_WITNESS);

    // The same wrapped v2 program keeps stage-1 semantics on earlier coins.
    const CScript& redeem = sp.spent.scriptPubKey;
    const uint160 id = Hash160(redeem.begin(), redeem.end());
    const CScript wrapped = CScript() << OP_HASH160 << bytes_t(id.begin(), id.end()) << OP_EQUAL;
    const CScript push = CScript() << bytes_t(redeem.begin(), redeem.end());
    Spend wrappedSpend = sp;
    wrappedSpend.spent.scriptPubKey = wrapped;
    wrappedSpend.tx.vin[0].scriptSig = push;
    BOOST_CHECK(Verify(wrappedSpend, sP, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS, &err));
    BOOST_CHECK(!Verify(wrappedSpend, sP, BLOCK_FLAGS, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_WITNESS);

    // All-zero root is falsy under legacy Script: never spendable on any node.
    CTxOut zero(10 * COIN, P2MRScript(uint256()));
    BOOST_CHECK(!VerifyScript(jtx.vin[0].scriptSig, zero.scriptPubKey, &jtx.vin[0].scriptWitness, BLOCK_FLAGS, jc, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_EVAL_FALSE);
}

BOOST_AUTO_TEST_CASE(shrincs_reference_vectors)
{
    const bytes_t pk = ParseHex(SHRINCS_PK);
    const uint256 msg;
    BOOST_REQUIRE(PQSuiteAvailable(P2MR_SUITE_SHRINCS));
    BOOST_CHECK(!VerifyShrincs(pk, bytes_t(), msg));
    for (const char* hex : SHRINCS_SIGS) {
        bytes_t sig = ParseHex(hex);
        BOOST_REQUIRE_EQUAL(sig.size(), ShrincsSignatureSize(sig.front()));
        BOOST_CHECK(PQVerifySignature(P2MR_SUITE_SHRINCS, pk, sig, msg));
        BOOST_CHECK(!VerifyShrincs(pk, sig, uint256S("01")));
        for (unsigned off : {0u, 16u, 32u}) {
            bytes_t other = pk;
            other[off] ^= 1;
            BOOST_CHECK(!VerifyShrincs(other, sig, msg));
        }
        bytes_t altered = sig;
        altered.back() ^= 1;
        BOOST_CHECK(!VerifyShrincs(pk, altered, msg));
        altered = sig;
        altered.front() ^= 1;
        BOOST_CHECK(!VerifyShrincs(pk, altered, msg));
        if (sig[0] == 254) {
            altered = sig;
            altered[17] = 2;
            BOOST_CHECK(!VerifyShrincs(pk, altered, msg));
        }
        sig.push_back(0);
        BOOST_CHECK(!VerifyShrincs(pk, sig, msg));
        sig.resize(sig.size() - 2);
        BOOST_CHECK(!VerifyShrincs(pk, sig, msg));
    }
}

#ifdef ENABLE_LIBOQS
BOOST_AUTO_TEST_CASE(p2mr_falcon_padding_and_timing)
{
    K1Signer p;
    OQSSigner f(P2MR_SUITE_FALCON, OQS_SIG_alg_falcon_padded_1024);
    OQSSigner h(P2MR_SUITE_SLHDSA, OQS_SIG_alg_sphincs_sha2_128s_simple);

    // Falcon-padded: the last byte is zero padding in practice; altering it must fail.
    uint256 msg = uint256S("0x1234");
    bytes_t sig = f.Sign(msg, false);
    BOOST_CHECK(PQVerifySignature(P2MR_SUITE_FALCON, f.pk, sig, msg));
    bytes_t bad = sig; bad.back() ^= 0x01;
    BOOST_CHECK(!PQVerifySignature(P2MR_SUITE_FALCON, f.pk, bad, msg));
    BOOST_CHECK(!PQVerifySignature(P2MR_SUITE_SHRINCS, bytes_t(48, 1), bytes_t(5777, 0), msg));

    // Verification time per suite (median of N), printed for the DIP size/cost table.
    const Signer* all[] = {&p, &f, &h};
    for (const Signer* s : all) {
        bytes_t sg = s->Sign(msg, false);
        std::vector<double> us;
        for (int i = 0; i < 101; i++) {
            auto t0 = std::chrono::steady_clock::now();
            bool ok = PQVerifySignature(s->suite, s->pk, sg, msg);
            auto t1 = std::chrono::steady_clock::now();
            BOOST_REQUIRE(ok);
            us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
        }
        std::sort(us.begin(), us.end());
        printf("P2MR_VERIFY_US suite=0x%02x median=%.1f p99=%.1f pk=%u sig=%u\n", s->suite, us[50], us[99],
               (unsigned)s->pk.size(), (unsigned)sg.size());
    }

    // Baseline: secp256k1 ECDSA (libsecp256k1), as used by legacy P2PKH.
    {
        CKey k; k.MakeNewKey(true);
        std::vector<unsigned char> sg;
        BOOST_REQUIRE(k.Sign(msg, sg));
        CPubKey pub = k.GetPubKey();
        std::vector<double> us;
        for (int i = 0; i < 101; i++) {
            auto t0 = std::chrono::steady_clock::now();
            bool ok = pub.Verify(msg, sg);
            auto t1 = std::chrono::steady_clock::now();
            BOOST_REQUIRE(ok);
            us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
        }
        std::sort(us.begin(), us.end());
        printf("P2MR_VERIFY_US suite=secp256k1 median=%.1f p99=%.1f pk=33 sig=%u\n", us[50], us[99], (unsigned)sg.size());
    }

    // End-to-end PFH through VerifyScript.
    std::vector<const Signer*> sPFH{&p, &f, &h};
    Spend sp = MakeSpend(sPFH);
    ScriptError err;
    BOOST_CHECK(Verify(sp, sPFH, BLOCK_FLAGS, &err));
}
#endif

BOOST_AUTO_TEST_SUITE_END()
