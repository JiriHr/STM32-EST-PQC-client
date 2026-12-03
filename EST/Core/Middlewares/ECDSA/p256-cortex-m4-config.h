#ifndef P256_CORTEX_M4_CONFIG
#define P256_CORTEX_M4_CONFIG

// Algorithm inclusion settings

#ifndef include_p256_verify
#define include_p256_verify 1
#endif

#ifndef include_p256_sign
#define include_p256_sign 1
#endif

#ifndef include_p256_keygen
#define include_p256_keygen 1
#endif

#ifndef include_p256_ecdh
#define include_p256_ecdh 0
#endif

#ifndef include_p256_raw_scalarmult_generic
#define include_p256_raw_scalarmult_generic 0
#endif

#ifndef include_p256_raw_scalarmult_base
#define include_p256_raw_scalarmult_base 0
#endif

#ifndef include_p256_to_octet_string_uncompressed
#define include_p256_to_octet_string_uncompressed 0
#endif

#ifndef include_p256_to_octet_string_compressed
#define include_p256_to_octet_string_compressed 0
#endif

#ifndef include_p256_to_octet_string_hybrid
#define include_p256_to_octet_string_hybrid 0
#endif

#ifndef include_p256_decompress_point
#define include_p256_decompress_point 0
#endif

#ifndef include_p256_decode_point
#define include_p256_decode_point 0
#endif


// Target settings

#ifndef has_fpu
#ifdef __ARM_FP
#define has_fpu 1
#else
#define has_fpu 0
#endif
#endif

#ifndef has_d_cache
#define has_d_cache 0
#endif

// Optimization settings

#ifndef use_fast_p256_basemult
#define use_fast_p256_basemult 1
#endif

#ifndef use_mul_for_sqr
#define use_mul_for_sqr 0
#endif

// Derived settings (do not modify)
#define include_p256_basemult (include_p256_keygen || include_p256_sign || include_p256_raw_scalarmult_base)
#define include_fast_p256_basemult (use_fast_p256_basemult && include_p256_basemult)
#define include_p256_varmult (include_p256_ecdh || include_p256_raw_scalarmult_generic)
#define include_p256_mult (include_p256_verify || include_p256_basemult || include_p256_varmult)

#endif
