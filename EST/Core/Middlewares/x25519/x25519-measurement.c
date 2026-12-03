#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "dh.h"
#include "x25519-measurement.h"
#include "../../common/stack_measure.h"

extern uint32_t cycles_now(void);
extern uint32_t cycles_to_us(uint32_t cycles);

extern uint32_t SystemCoreClock;

/* Linker script symbols (STM32WB55RGVX_FLASH.ld). */
extern uint32_t _sidata; /* FLASH address where .data init image starts */
extern uint32_t _sdata;  /* RAM start of .data */
extern uint32_t _edata;  /* RAM end of .data */
extern uint32_t _sbss;   /* RAM start of .bss */
extern uint32_t _ebss;   /* RAM end of .bss */

#ifndef X25519_BENCH_ROUNDS
#define X25519_BENCH_ROUNDS 10u
#endif

/* ===== Buffers (static to avoid stack distortion) ===== */
static uint8_t alice_pk[CRYPTO_DH_PUBLICKEYBYTES];
static uint8_t alice_sk[CRYPTO_DH_SECRETKEYBYTES];
static uint8_t bob_pk[CRYPTO_DH_PUBLICKEYBYTES];
static uint8_t bob_sk[CRYPTO_DH_SECRETKEYBYTES];
static uint8_t alice_ss[CRYPTO_DH_BYTES];
static uint8_t bob_ss[CRYPTO_DH_BYTES];

/* ===== Static memory (whole-binary) ===== */
static void print_static_memory(void)
{
    const uintptr_t flash_base = 0x08000000u; /* ORIGIN(FLASH) for STM32WB */

    uint32_t data_bytes = (uint32_t)((uintptr_t)&_edata - (uintptr_t)&_sdata);
    uint32_t bss_bytes  = (uint32_t)((uintptr_t)&_ebss  - (uintptr_t)&_sbss);

    /* FLASH used up to start of .data init image */
    uint32_t flash_before_data = (uint32_t)((uintptr_t)&_sidata - flash_base);

    /* .data init image also resides in FLASH */
    uint32_t flash_bytes = flash_before_data + data_bytes;
    uint32_t ram_bytes   = data_bytes + bss_bytes;

    printf("static flash: %lu bytes\n", (unsigned long)flash_bytes);
    printf("static ram:   %lu bytes\n", (unsigned long)ram_bytes);
}

/* ===== Benchmark helpers ===== */
typedef struct {
    uint32_t min_cycles;
    uint32_t max_cycles;
    uint64_t sum_cycles;
    size_t   peak_stack;
} bench_stats_t;

static bench_stats_t bench_op(void (*op)(void), unsigned rounds)
{
    bench_stats_t s;
    s.min_cycles = 0xFFFFFFFFu;
    s.max_cycles = 0u;
    s.sum_cycles = 0u;
    s.peak_stack = 0u;

    for (unsigned i = 0; i < rounds; i++) {
        /* stack (peak over rounds) */
        stack_paint();
        op();
        size_t st = stack_used_bytes();
        if (st > s.peak_stack) {
            s.peak_stack = st;
        }

        /* cycles (avg/min/max) */
        uint32_t t0 = cycles_now();
        op();
        uint32_t t1 = cycles_now();
        uint32_t dt = (uint32_t)(t1 - t0);

        if (dt < s.min_cycles) s.min_cycles = dt;
        if (dt > s.max_cycles) s.max_cycles = dt;
        s.sum_cycles += dt;
    }

    return s;
}

static void print_stats(const char *label, bench_stats_t s, unsigned rounds)
{
    uint32_t avg_cycles = (uint32_t)(s.sum_cycles / (uint64_t)rounds);

    uint32_t avg_us = cycles_to_us(avg_cycles);
    uint32_t min_us = cycles_to_us(s.min_cycles);
    uint32_t max_us = cycles_to_us(s.max_cycles);

    printf("%s:\n"
           "  avg: %lu cycles (%lu us)\n"
           "  min: %lu cycles (%lu us)\n"
           "  max: %lu cycles (%lu us)\n"
           "  peak stack: %u B\n",
           label,
           (unsigned long)avg_cycles, (unsigned long)avg_us,
           (unsigned long)s.min_cycles, (unsigned long)min_us,
           (unsigned long)s.max_cycles, (unsigned long)max_us,
           (unsigned long)s.peak_stack);
}

/* ===== X25519 / DH ops ===== */

/* Full keypair generation: random secret + public key */
static void op_keypair_alice(void)
{
    (void)crypto_dh_keypair(alice_pk, alice_sk);
}

/* One DH shared-secret computation: Alice uses her sk and Bob's pk */
static void op_shared_secret(void)
{
    (void)crypto_dh(alice_ss, alice_sk, bob_pk);
}

/* Complete 2-party exchange */
static void op_full_exchange(void)
{
    (void)crypto_dh_keypair(alice_pk, alice_sk);
    (void)crypto_dh_keypair(bob_pk, bob_sk);

    (void)crypto_dh(alice_ss, alice_sk, bob_pk);
    (void)crypto_dh(bob_ss, bob_sk, alice_pk);
}

/* Validation helper */
static int test_full_exchange(void)
{
    (void)crypto_dh_keypair(alice_pk, alice_sk);
    (void)crypto_dh_keypair(bob_pk, bob_sk);

    (void)crypto_dh(alice_ss, alice_sk, bob_pk);
    (void)crypto_dh(bob_ss, bob_sk, alice_pk);

    return memcmp(alice_ss, bob_ss, CRYPTO_DH_BYTES);
}

void measure_x25519(void)
{
    const unsigned R = (unsigned)X25519_BENCH_ROUNDS;

    print_static_memory();

    if (test_full_exchange() != 0) {
        printf("x25519 self-test: FAILED\n");
        return;
    }
    printf("x25519 self-test: OK\n");

    /* Measure keypair */
    bench_stats_t kp = bench_op(op_keypair_alice, R);
    print_stats("x25519 keypair", kp, R);

    /* Prepare valid Alice/Bob material for shared-secret measurement */
    (void)crypto_dh_keypair(alice_pk, alice_sk);
    (void)crypto_dh_keypair(bob_pk, bob_sk);

    bench_stats_t dh = bench_op(op_shared_secret, R);
    print_stats("x25519 shared secret", dh, R);

    /* Measure full two-party exchange */
    bench_stats_t fx = bench_op(op_full_exchange, R);
    print_stats("x25519 full exchange", fx, R);
}
