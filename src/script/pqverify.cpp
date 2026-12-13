// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "script/pqverify.h"
#include "script/shrincs.h"
#include "script/interpreter.h"
#include "pubkey.h"


#ifdef ENABLE_LIBOQS
#include <oqs/oqs.h>
#endif

namespace {

#ifdef ENABLE_LIBOQS
bool VerifyOQS(const char* alg, const std::vector<unsigned char>& pk, const std::vector<unsigned char>& sig, const uint256& msg)
{
    OQS_SIG* s = OQS_SIG_new(alg);
    if (!s) return false;
    bool ok = pk.size() == s->length_public_key && sig.size() == s->length_signature &&
              OQS_SIG_verify(s, msg.begin(), 32, sig.data(), sig.size(), pk.data()) == OQS_SUCCESS;
    OQS_SIG_free(s);
    return ok;
}
#endif

} // namespace

bool PQSuiteAvailable(unsigned char suite)
{
    switch (suite) {
    case P2MR_SUITE_SHRINCS:
    case P2MR_SUITE_SECP256K1: return true;
#ifdef ENABLE_LIBOQS
    case P2MR_SUITE_FALCON: return OQS_SIG_alg_is_enabled(OQS_SIG_alg_falcon_padded_1024);
    case P2MR_SUITE_SLHDSA: return OQS_SIG_alg_is_enabled(OQS_SIG_alg_sphincs_sha2_128s_simple);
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
    case P2MR_SUITE_FALCON: return VerifyOQS(OQS_SIG_alg_falcon_padded_1024, pubkey, sig, msg);
    case P2MR_SUITE_SLHDSA: return VerifyOQS(OQS_SIG_alg_sphincs_sha2_128s_simple, pubkey, sig, msg);
#endif
    default: return false;
    }
}
