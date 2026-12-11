#ifndef SAE_H
#define SAE_H
#include <stdint.h>
#include <stdlib.h>

struct sae_ctx;
struct sae_ctx *sae_new(const char *pass, const uint8_t own[6], const uint8_t peer[6]);
void sae_free(struct sae_ctx *s);
int  sae_build_commit(struct sae_ctx *s, const uint8_t *token, int tlen, uint8_t *out);  // corpo dopo alg/seq/status
int  sae_process_commit(struct sae_ctx *s, const uint8_t *body, int len);
int  sae_build_confirm(struct sae_ctx *s, uint8_t *out);
int  sae_check_confirm(struct sae_ctx *s, const uint8_t *body, int len);
void sae_get_pmk(struct sae_ctx *s, uint8_t pmk[32], uint8_t pmkid[16]);
void kdf_sha256(const uint8_t *key, int klen, const char *label, const uint8_t *ctx, int clen, uint8_t *out, int bits);

#endif
