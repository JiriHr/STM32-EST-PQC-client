#ifndef DH_H
#define DH_H

#define CRYPTO_DH_SECRETKEYBYTES 32
#define CRYPTO_DH_PUBLICKEYBYTES 32
#define CRYPTO_DH_BYTES 32

int crypto_dh_keypair(unsigned char *pk, unsigned char *sk);
int crypto_dh(unsigned char *ss, const unsigned char *sk, const unsigned char *pk);
int crypto_dh_test(void);

#endif
