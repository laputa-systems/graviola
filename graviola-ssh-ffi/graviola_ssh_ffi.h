#ifndef GRAVIOLA_SSH_FFI_H
#define GRAVIOLA_SSH_FFI_H

#include <stddef.h>
#include <stdint.h>

typedef struct graviola_ssh_gcm graviola_ssh_gcm;

/* Key length is 16 or 32. NULL denotes invalid input or unsupported CPU.
 * Free successful results exactly once after all concurrent uses have ended. */
graviola_ssh_gcm *graviola_ssh_gcm_new(const uint8_t *key, size_t key_len);
/* AAD length is 0 or 4; aad may be NULL when the length is zero.
 * Each nonce must be unique per key. Inputs must be readable, data and output
 * tag writable; writable regions must not overlap inputs, each other or ctx.
 * Returns 1 on success, 0 on failure; failed authentication clears data. */
int graviola_ssh_gcm_encrypt(const graviola_ssh_gcm *ctx, const uint8_t nonce[12],
    const uint8_t *aad, size_t aad_len, uint8_t *data, size_t len, uint8_t tag[16]);
int graviola_ssh_gcm_decrypt(const graviola_ssh_gcm *ctx, const uint8_t nonce[12],
    const uint8_t *aad, size_t aad_len, uint8_t *data, size_t len, const uint8_t tag[16]);
void graviola_ssh_gcm_free(graviola_ssh_gcm *ctx);

/* All buffers are 32 bytes; output must not overlap either input.
 * Returns 1 on success and 0 for an all-zero secret or another failure. */
int graviola_ssh_x25519(const uint8_t key[32], const uint8_t peer[32], uint8_t output[32]);

/* The 64-byte signing key is the 32-byte seed followed by its public key.
 * Returns 1 on success, 0 on failure. Writable output must not overlap inputs. */
int graviola_ssh_ed25519_public(const uint8_t seed[32], uint8_t public_key[32]);
int graviola_ssh_ed25519_sign(const uint8_t key[64], const uint8_t *message, size_t len, uint8_t signature[64]);
int graviola_ssh_ed25519_verify(const uint8_t public_key[32], const uint8_t signature[64], const uint8_t *message, size_t len);

typedef struct graviola_ssh_chacha graviola_ssh_chacha;
/* Key material must be unique per SSH key exchange or key file. */
graviola_ssh_chacha *graviola_ssh_chacha_new(const uint8_t key[64]);
int graviola_ssh_chacha_length(const graviola_ssh_chacha *ctx, uint32_t seq, const uint8_t input[4], uint8_t output[4]);
int graviola_ssh_chacha_seal(const graviola_ssh_chacha *ctx, uint32_t seq, size_t aad_len, uint8_t *data, size_t len, uint8_t tag[16]);
int graviola_ssh_chacha_open(const graviola_ssh_chacha *ctx, uint32_t seq, size_t aad_len, uint8_t *data, size_t len, const uint8_t tag[16]);
void graviola_ssh_chacha_free(graviola_ssh_chacha *ctx);

#endif
