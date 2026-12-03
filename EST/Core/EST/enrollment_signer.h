#ifndef ENROLLMENT_SIGNER_H
#define ENROLLMENT_SIGNER_H
#include "est_profile.h"
#if EST_CLASSIC
#include "../Middlewares/ECDSA/p256-cortex-m4.h"
#include "../Middlewares/PQC/common/randombytes.h"
#include "psa/crypto.h"
#include "mbedtls/platform_util.h"
#define SIGNER_ID "ecdsa"
#define SIGNER_NAME "ECDSA"
typedef uint32_t enrollment_private_key[8];
typedef uint8_t enrollment_public_key[65], enrollment_signature[64];

static inline int enrollment_keypair(uint8_t *pk, uint32_t *sk)
{
    uint32_t x[8], y[8];
    do {
        if (randombytes((uint8_t *)sk, 32) != 0) return -1;
    } while (!p256_keygen(x, y, sk));
    pk[0] = 4;
    p256_convert_endianness(pk + 1, x, 32);
    p256_convert_endianness(pk + 33, y, 32);
    return 0;
}

static inline int enrollment_hash(const uint8_t *msg, size_t n, uint8_t hash[32])
{
    size_t size;
    return psa_hash_compute(PSA_ALG_SHA_256, msg, n, hash, 32, &size) == PSA_SUCCESS && size == 32 ? 0 : -1;
}

static inline int enrollment_sign(uint8_t *sig, size_t *size, const uint8_t *msg, size_t n, const uint32_t *sk)
{
    uint8_t hash[32];
    uint32_t k[8], r[8], s[8];
    if (enrollment_hash(msg, n, hash)) return -1;
    bool ok;
    do {
        int ret = randombytes((uint8_t *)k, sizeof(k));
        ok = ret == 0 && p256_sign(r, s, hash, sizeof(hash), sk, k);
        mbedtls_platform_zeroize(k, sizeof(k));
        if (ret != 0) return -1;
    } while (!ok);
    p256_convert_endianness(sig, r, 32);
    p256_convert_endianness(sig + 32, s, 32);
    *size = 64;
    return 0;
}

static inline int enrollment_verify(const uint8_t *sig, size_t size, const uint8_t *msg, size_t n, const uint8_t *pk)
{
    uint32_t r[8], s[8], x[8], y[8];
    uint8_t hash[32];
    if (size != 64 || pk[0] != 4 || enrollment_hash(msg, n, hash)) return -1;
    p256_convert_endianness(x, pk + 1, 32);
    p256_convert_endianness(y, pk + 33, 32);
    p256_convert_endianness(r, sig, 32);
    p256_convert_endianness(s, sig + 32, 32);
    return p256_verify(x, y, hash, sizeof(hash), r, s) ? 0 : -1;
}
#else
#include "../Middlewares/PQC/ml-dsa-44/m4fstack/ml-dsa-44-api.h"
#define SIGNER_ID "mldsa"
#define SIGNER_NAME "ML-DSA"
typedef uint8_t enrollment_public_key[CRYPTO_PUBLICKEYBYTES];
typedef uint8_t enrollment_private_key[CRYPTO_SECRETKEYBYTES];
typedef uint8_t enrollment_signature[CRYPTO_BYTES];
#define enrollment_keypair crypto_sign_keypair
#define enrollment_sign crypto_sign_signature
#define enrollment_verify crypto_sign_verify
#endif
#endif
