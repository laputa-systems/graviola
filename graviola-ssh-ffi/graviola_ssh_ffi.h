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

#endif
