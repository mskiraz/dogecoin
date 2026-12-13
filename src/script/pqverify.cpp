// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "script/pqverify.h"
#include "script/pq_kat.h"
#include "script/shrincs_vectors.h"
#include "utilstrencodings.h"
#include "script/shrincs.h"
#include "script/interpreter.h"
#include "pubkey.h"


#ifdef ENABLE_LIBOQS
#include <oqs/oqs.h>
#include <memory>
#include <stdexcept>
#endif

namespace {

#ifdef ENABLE_LIBOQS
// Construct once in the startup known-answer checks. Both signature
// descriptors are immutable and OQS_SIG_verify accepts a const descriptor.
const OQS_SIG* Backend(unsigned char suite)
{
    using Handle = std::unique_ptr<OQS_SIG, decltype(&OQS_SIG_free)>;
    static const Handle falcon(OQS_SIG_new(OQS_SIG_alg_falcon_padded_1024), OQS_SIG_free);
    static const Handle sphincs(OQS_SIG_new(OQS_SIG_alg_sphincs_sha2_128s_simple), OQS_SIG_free);
    return suite == P2MR_SUITE_FALCON ? falcon.get() : sphincs.get();
}

bool VerifyOQS(unsigned char suite, const std::vector<unsigned char>& pk, const std::vector<unsigned char>& sig, const uint256& msg)
{
    const OQS_SIG* s = Backend(suite);
    if (!s) throw std::runtime_error("P2MR verifier unavailable");
    return pk.size() == s->length_public_key && sig.size() == s->length_signature &&
           OQS_SIG_verify(s, msg.begin(), 32, sig.data(), sig.size(), pk.data()) == OQS_SUCCESS;
}
#endif

} // namespace

bool PQSuiteAvailable(unsigned char suite)
{
    switch (suite) {
    case P2MR_SUITE_SHRINCS:
    case P2MR_SUITE_SECP256K1: return true;
#ifdef ENABLE_LIBOQS
    case P2MR_SUITE_FALCON:
    case P2MR_SUITE_SLHDSA: return Backend(suite) != nullptr;
#endif
    default: return false;
    }
}

bool PQVerifySignature(unsigned char suite, const std::vector<unsigned char>& pubkey,
                       const std::vector<unsigned char>& sig, const uint256& msg)
{
    switch (suite) {
    case P2MR_SUITE_SHRINCS: return VerifyShrincs(pubkey, sig, msg);
    case P2MR_SUITE_SECP256K1: {
        // K: same curve as legacy outputs; a hedge against PQ-scheme failure only.
        CPubKey pk(pubkey.begin(), pubkey.end());
        return pubkey.size() == 33 && (pubkey[0] == 0x02 || pubkey[0] == 0x03) && pk.VerifyCompactStrict(msg, sig);
    }
#ifdef ENABLE_LIBOQS
    case P2MR_SUITE_FALCON:
    case P2MR_SUITE_SLHDSA: return VerifyOQS(suite, pubkey, sig, msg);
#endif
    default: return false;
    }
}

bool VerifyShrincsPoP(const std::vector<unsigned char>& pk, const std::vector<unsigned char>& sig,
                      const uint256& migrationDigest)
{
    if (pk.size() != 48 || sig.size() != 5777 || sig.front() != 255) return false;
    static const unsigned char tag[] = "DogePoP/Destination/v1";
    const unsigned char suite = P2MR_SUITE_SHRINCS;
    const uint256 commitment = P2MRKeyCommitment(suite, pk);
    uint256 msg;
    CSHA256().Write(tag, sizeof(tag)-1).Write(migrationDigest.begin(), 32)
             .Write(&suite, 1).Write(commitment.begin(), 32).Finalize(msg.begin());
    return VerifyShrincs(pk, sig, msg, ShrincsPurpose::MigrationPoP);
}

bool CheckP2MRBackends()
{
#ifndef ENABLE_LIBOQS
    return false;
#else
    if (std::string(OQS_version()) != "0.12.0") return false;
    auto check = [](unsigned char suite, const char* key, const char* signature) {
        const auto pk = ParseHex(key);
        const auto sig = ParseHex(signature);
        return PQSuiteAvailable(suite) &&
               PQVerifySignature(suite, pk, sig, uint256()) &&
               !PQVerifySignature(suite, pk, sig, uint256S("01"));
    };
    if (!check(P2MR_SUITE_SECP256K1, KAT_K_PK, KAT_K_SIG) ||
        !check(P2MR_SUITE_FALCON, KAT_F_PK, KAT_F_SIG) ||
        !check(P2MR_SUITE_SLHDSA, KAT_H_PK, KAT_H_SIG)) return false;
    for (const char* sig : SHRINCS_SIGS)
        if (!check(P2MR_SUITE_SHRINCS, SHRINCS_PK, sig)) return false;
    return true;
#endif
}
