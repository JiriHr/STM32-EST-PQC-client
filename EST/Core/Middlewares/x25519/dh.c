#include <string.h>

#include "x25519-cortex-m4.h"
#include "../../common/randombytes.h"

int crypto_dh_keypair(unsigned char *pk, unsigned char *sk) {
    randombytes(sk, 32);
    X25519_calc_public_key(pk, sk);
    return 0;
}

int crypto_dh(unsigned char *ss, const unsigned char *sk, const unsigned char *pk) {
    X25519_calc_shared_secret(ss, sk, pk);
    return 0;
}

int crypto_dh_test(void) {
    unsigned char secret_key_alice[32], secret_key_bob[32];
    unsigned char public_key_alice[32], public_key_bob[32];
    unsigned char shared_secret_alice[32], shared_secret_bob[32];

    crypto_dh_keypair(public_key_alice, secret_key_alice);
    crypto_dh_keypair(public_key_bob, secret_key_bob);

    crypto_dh(shared_secret_alice, secret_key_alice, public_key_bob);
    crypto_dh(shared_secret_bob, secret_key_bob, public_key_alice);

    if (memcmp(shared_secret_alice, shared_secret_bob, 32) == 0) {
        return 0;
    }

    return -1;
}
