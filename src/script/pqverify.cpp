// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "script/pqverify.h"
#include "script/interpreter.h"

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>
#include <openssl/sha.h>

#ifdef ENABLE_LIBOQS
#include <oqs/oqs.h>
#endif

namespace {

/** ECDSA on secp521r1 over SHA-512(msg). Canonical-only (DIP 3.1):
 *  67-byte compressed SEC1 key with x < p and a point on the curve;
 *  r, s as 66-byte big-endian integers with 1 <= r < n and 1 <= s <= n/2. */
bool VerifyP521(const std::vector<unsigned char>& pk, const std::vector<unsigned char>& sig, const uint256& msg)
{
    if (pk.size() != 67 || (pk[0] != 0x02 && pk[0] != 0x03) || sig.size() != 132) return false;
    bool ok = false;
    BN_CTX* ctx = BN_CTX_new();
    EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    EC_POINT* point = group ? EC_POINT_new(group) : NULL;
    EC_KEY* key = EC_KEY_new();
    ECDSA_SIG* esig = ECDSA_SIG_new();
    BIGNUM *p = BN_new(), *a = BN_new(), *b = BN_new(), *x = BN_new(), *halfn = BN_new();
    BIGNUM *r = BN_bin2bn(&sig[0], 66, NULL), *s = BN_bin2bn(&sig[66], 66, NULL);
    do {
        if (!ctx || !group || !point || !key || !esig || !p || !a || !b || !x || !halfn || !r || !s) break;
        if (!EC_GROUP_get_curve_GFp(group, p, a, b, ctx)) break;
        if (!BN_bin2bn(&pk[1], 66, x) || BN_cmp(x, p) >= 0) break;            // x < p
        if (EC_POINT_oct2point(group, point, pk.data(), pk.size(), ctx) != 1) break;
        if (EC_POINT_is_at_infinity(group, point) || EC_POINT_is_on_curve(group, point, ctx) != 1) break;
        const BIGNUM* n = EC_GROUP_get0_order(group);
        if (!n || !BN_rshift1(halfn, n)) break;
        if (BN_is_zero(r) || BN_is_negative(r) || BN_cmp(r, n) >= 0) break;   // 1 <= r < n
        if (BN_is_zero(s) || BN_is_negative(s) || BN_cmp(s, halfn) > 0) break; // 1 <= s <= n/2 (low-s)
        if (!EC_KEY_set_group(key, group) || !EC_KEY_set_public_key(key, point)) break;
        if (!ECDSA_SIG_set0(esig, r, s)) break;
        r = s = NULL; // owned by esig now
        unsigned char digest[SHA512_DIGEST_LENGTH];
        SHA512(msg.begin(), 32, digest);
        ok = (ECDSA_do_verify(digest, sizeof(digest), esig, key) == 1);
    } while (false);
    BN_free(r); BN_free(s); BN_free(p); BN_free(a); BN_free(b); BN_free(x); BN_free(halfn);
    ECDSA_SIG_free(esig); EC_KEY_free(key); EC_POINT_free(point); EC_GROUP_free(group); BN_CTX_free(ctx);
    return ok;
}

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
    case P2MR_SUITE_P521: return true;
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
    case P2MR_SUITE_P521: return VerifyP521(pubkey, sig, msg);
#ifdef ENABLE_LIBOQS
    case P2MR_SUITE_FALCON: return VerifyOQS(OQS_SIG_alg_falcon_padded_1024, pubkey, sig, msg);
    case P2MR_SUITE_SLHDSA: return VerifyOQS(OQS_SIG_alg_sphincs_sha2_128s_simple, pubkey, sig, msg);
#endif
    default: return false; // SHRINCS (0x54) and anything else
    }
}
