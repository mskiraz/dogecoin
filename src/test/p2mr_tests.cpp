// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// PQ prototype: P2MR consensus-path tests (the same VerifyScript call that
// CScriptCheck makes from ConnectBlock), DIP Appendix B vectors and verifier
// timing.

#include "chainparams.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/pqverify.h"
#include "script/script.h"
#include "script/sigcache.h"
#include "test/test_bitcoin.h"
#include "key.h"
#include "pubkey.h"
#include "utilstrencodings.h"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>
#include <openssl/sha.h>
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

struct P521Signer : Signer {
    EC_KEY* key;
    P521Signer()
    {
        suite = P2MR_SUITE_P521;
        key = EC_KEY_new_by_curve_name(NID_secp521r1);
        BOOST_REQUIRE(EC_KEY_generate_key(key) == 1);
        pk.resize(67);
        BOOST_REQUIRE(EC_POINT_point2oct(EC_KEY_get0_group(key), EC_KEY_get0_public_key(key),
                                         POINT_CONVERSION_COMPRESSED, pk.data(), pk.size(), NULL) == 67);
    }
    ~P521Signer() { EC_KEY_free(key); }
    bytes_t Sign(const uint256& msg, bool highS = false) const
    {
        unsigned char d[64];
        SHA512(msg.begin(), 32, d);
        ECDSA_SIG* sig = ECDSA_do_sign(d, 64, key);
        const BIGNUM *r, *s;
        ECDSA_SIG_get0(sig, &r, &s);
        const BIGNUM* n = EC_GROUP_get0_order(EC_KEY_get0_group(key));
        BIGNUM* half = BN_new(); BN_rshift1(half, n);
        BIGNUM* s2 = BN_dup(s);
        if (BN_cmp(s2, half) > 0) BN_sub(s2, n, s2);
        if (highS) BN_sub(s2, n, s2);
        bytes_t out(132);
        BN_bn2binpad(r, out.data(), 66);
        BN_bn2binpad(s2, out.data() + 66, 66);
        BN_free(half); BN_free(s2); ECDSA_SIG_free(sig);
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
        stack.push_back(s->Sign(msg, mutate == 1 && s->suite == P2MR_SUITE_P521));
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
    bytes_t pkP(67, 'p'), pkS(48, 's');
    bytes_t entryP(1, 0x51), entryS(1, 0x54);
    uint256 cP = P2MRKeyCommitment(0x51, pkP), cS = P2MRKeyCommitment(0x54, pkS);
    entryP.insert(entryP.end(), cP.begin(), cP.end());
    entryS.insert(entryS.end(), cS.begin(), cS.end());
    bytes_t body(1, 2); body.insert(body.end(), entryP.begin(), entryP.end()); body.insert(body.end(), entryS.begin(), entryS.end());
    bytes_t bodyP(1, 1); bodyP.insert(bodyP.end(), entryP.begin(), entryP.end());
    bytes_t bodyS(1, 1); bodyS.insert(bodyS.end(), entryS.begin(), entryS.end());
    uint256 PS = P2MRLeafHash(body), LP = P2MRLeafHash(bodyP), LS = P2MRLeafHash(bodyS);
    uint256 OR = P2MRBranchHash(LP, LS);
    BOOST_CHECK(OR == P2MRBranchHash(LS, LP));
    BOOST_CHECK_EQUAL(HexStr(body), "0251e9db6fde584227f2f5bff9afd09b2d8013b88046d6f59d3154f97a73eb736b7f54fc8c943dfe2b8a95b3fd17307e4bcf50c101cf8c1508427d733bb2d5b296706a");
    BOOST_CHECK_EQUAL(HexStr(P2MRScript(PS)), "522041faa0ee71c6ae9d9d4014901c26e769afca5526b0b5741bef759520b0660ea7");
    BOOST_CHECK_EQUAL(HexStr(P2MRScript(OR)), "522026e1ff4aa47a8fb556002c37b7e122828a628b2972c121ab2069a4288c02de20");
    BOOST_CHECK_EQUAL("d1" + HexStr(LS), "d1ac7f9e17b381bebc2a54d1d9aa54d7aa697ac2c46cdfe75a0476fb3225471a82");
    BOOST_CHECK_EQUAL("d1" + HexStr(LP), "d10cbd451a472910fd77f02b223b798853e61f04b3752b7a4bfa98ef64ca7b23a5");
}

// Same call CScriptCheck makes from ConnectBlock with block flags.
BOOST_AUTO_TEST_CASE(p2mr_consensus_path)
{
    P521Signer p;
    std::vector<const Signer*> sP{&p};
    Spend sp = MakeSpend(sP);
    ScriptError err;
    BOOST_CHECK(Verify(sp, sP, BLOCK_FLAGS, &err));
    BOOST_CHECK(!Verify(sp, sP, BLOCK_FLAGS, &err, 1)); // high-s
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_SIG);
    BOOST_CHECK(!Verify(sp, sP, BLOCK_FLAGS, &err, 2)); // corrupted r
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_SIG);
    BOOST_CHECK(!Verify(sp, sP, BLOCK_FLAGS, &err, 3)); // output changed after signing
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_P2MR_SIG);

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

    // All-zero root is falsy under legacy Script: never spendable on any node.
    CTxOut zero(10 * COIN, P2MRScript(uint256()));
    BOOST_CHECK(!VerifyScript(jtx.vin[0].scriptSig, zero.scriptPubKey, &jtx.vin[0].scriptWitness, BLOCK_FLAGS, jc, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_EVAL_FALSE);
}

#ifdef ENABLE_LIBOQS
BOOST_AUTO_TEST_CASE(p2mr_falcon_padding_and_timing)
{
    P521Signer p;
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
