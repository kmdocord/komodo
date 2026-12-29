#ifndef KOMODO_SHA256_H
#define KOMODO_SHA256_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KOMODO_SHA256_DIGEST_SIZE 32u

typedef struct KomodoSha256 {
  uint32_t state[8];
  uint64_t length;
  uint8_t buffer[64];
  size_t buffer_length;
} KomodoSha256;

void komodo_sha256_init(KomodoSha256 *ctx);
void komodo_sha256_update(KomodoSha256 *ctx, const uint8_t *data, size_t length);
void komodo_sha256_final(KomodoSha256 *ctx, uint8_t out[KOMODO_SHA256_DIGEST_SIZE]);
int komodo_sha256_file(const char *path, uint8_t out[KOMODO_SHA256_DIGEST_SIZE]);

#ifdef __cplusplus
}
#endif
#endif
