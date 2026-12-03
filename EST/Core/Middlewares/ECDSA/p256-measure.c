#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "p256-cortex-m4.h"
#include "../../common/stack_measure.h"

/* Adapt these includes to your project */
#include "../../common/randombytes.h"
#include "sha2.h"   /* provides: sha256(out32, msg, len) */

extern uint32_t cycles_now(void);
extern uint32_t cycles_to_us(uint32_t cycles);


/* Linker script symbols (STM32WB55RGVX_FLASH.ld). */
extern uint32_t _sidata; /* FLASH address where .data init image starts */
extern uint32_t _sdata;  /* RAM start of .data */
extern uint32_t _edata;  /* RAM end of .data */
extern uint32_t _sbss;   /* RAM start of .bss */
extern uint32_t _ebss;   /* RAM end of .bss */

#ifndef ECDSA_BENCH_ROUNDS
#define ECDSA_BENCH_ROUNDS 10u
#endif

/* ===== Test message ===== */
static const uint8_t test_msg[] = "Lenngren P-256 ECDSA benchmark message";

/* ===== Buffers (static to avoid stack distortion) ===== */
static uint32_t ecdsa_priv[8];
static uint32_t ecdsa_pub_x[8];
static uint32_t ecdsa_pub_y[8];
static uint32_t ecdsa_sig_r[8];
static uint32_t ecdsa_sig_s[8];
static uint8_t  ecdsa_hash[32];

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

/* ===== Helpers ===== */

static void hash_test_message(void)
{
    sha256(ecdsa_hash, test_msg, sizeof(test_msg) - 1u);
}

static int ecdsa_generate_keypair(void)
{
    do {
        if (randombytes((uint8_t *)ecdsa_priv, 32) != 0) {
            return -1;
        }
    } while (!p256_keygen(ecdsa_pub_x, ecdsa_pub_y, ecdsa_priv));

    return 0;
}

static int ecdsa_sign_current_hash(void)
{
    uint32_t nonce_k[8];

    do {
        if (randombytes((uint8_t *)nonce_k, 32) != 0) {
            return -1;
        }
    } while (!p256_sign(ecdsa_sig_r, ecdsa_sig_s,
                        ecdsa_hash, sizeof(ecdsa_hash),
                        ecdsa_priv, nonce_k));

    return 0;
}

/* ===== ECDSA ops ===== */

static void op_keygen(void)
{
    (void)ecdsa_generate_keypair();
}

static void op_sign(void)
{
    (void)ecdsa_sign_current_hash();
}

static void op_verify(void)
{
    (void)p256_verify(ecdsa_pub_x, ecdsa_pub_y,
                      ecdsa_hash, sizeof(ecdsa_hash),
                      ecdsa_sig_r, ecdsa_sig_s);
}

/* ===== Validation helper ===== */

static int test_ecdsa(void)
{
    hash_test_message();

    if (ecdsa_generate_keypair() != 0) {
        return -1;
    }

    if (ecdsa_sign_current_hash() != 0) {
        return -2;
    }

    if (!p256_verify(ecdsa_pub_x, ecdsa_pub_y,
                     ecdsa_hash, sizeof(ecdsa_hash),
                     ecdsa_sig_r, ecdsa_sig_s)) {
        return -3;
    }

    return 0;
}

void measure_ecdsa(void)
{
    const unsigned R = (unsigned)ECDSA_BENCH_ROUNDS;

    print_static_memory();

    if (test_ecdsa() != 0) {
        printf("ecdsa self-test: FAILED\n");
        return;
    }
    printf("ecdsa self-test: OK\n");

    /* Measure key generation */
    bench_stats_t kg = bench_op(op_keygen, R);
    print_stats("ecdsa keygen", kg, R);

    /* Prepare valid material for sign/verify measurement */
    hash_test_message();
    if (ecdsa_generate_keypair() != 0) {
        printf("ecdsa setup for sign/verify: FAILED\n");
        return;
    }
    if (ecdsa_sign_current_hash() != 0) {
        printf("ecdsa setup signature: FAILED\n");
        return;
    }

    /* Measure sign */
    bench_stats_t sg = bench_op(op_sign, R);
    print_stats("ecdsa sign", sg, R);

    /* Refresh a valid signature before verify benchmark */
    hash_test_message();
    if (ecdsa_sign_current_hash() != 0) {
        printf("ecdsa setup verify: FAILED\n");
        return;
    }

    /* Measure verify */
    bench_stats_t vf = bench_op(op_verify, R);
    print_stats("ecdsa verify", vf, R);
}
