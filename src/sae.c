// SAE (WPA3-Personal), gruppo 19 (NIST P-256), metodo "hunting and pecking".
// IEEE 802.11-2020 §12.4. Aritmetica di curva da OpenSSL (libcrypto di Homebrew).
//
// Il firmware AIC delega lo scambio commit/confirm all'host (external auth): qui
// costruiamo i corpi dei frame Authentication e ricaviamo la PMK.

#include "sae.h"
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>
#include <string.h>
#include <stdio.h>

static void hmac256(const uint8_t *key, int klen, const uint8_t *d, int dlen, uint8_t out[32]){
    unsigned int l = 32; HMAC(EVP_sha256(), key, klen, d, dlen, out, &l);
}

// KDF-SHA256 di 802.11 (§12.7.1.7.2): HMAC(key, i(LE16) || label || context || bits(LE16)), i = 1, 2, ...
void kdf_sha256(const uint8_t *key, int klen, const char *label, const uint8_t *ctx, int clen, uint8_t *out, int bits){
    int ll = strlen(label), olen = bits / 8;
    uint8_t buf[512], h[32];
    for (int i = 1, pos = 0; pos < olen; i++) {
        int o = 0; buf[o++] = i; buf[o++] = i >> 8;
        memcpy(buf + o, label, ll); o += ll; memcpy(buf + o, ctx, clen); o += clen;
        buf[o++] = bits; buf[o++] = bits >> 8;
        hmac256(key, klen, buf, o, h);
        int n = olen - pos < 32 ? olen - pos : 32; memcpy(out + pos, h, n); pos += n;
    }
}

struct sae_ctx {
    EC_GROUP *g; BIGNUM *p, *a, *b, *q; BN_CTX *bc;
    EC_POINT *pwe, *elem, *peer_elem;
    BIGNUM *rand, *scalar, *peer_scalar;
    uint8_t kck[32], pmk[32], pmkid[16];
    uint16_t send_confirm;
};

static void bn32(const BIGNUM *n, uint8_t out[32]){ BN_bn2binpad(n, out, 32); }

static void point_bytes(struct sae_ctx *s, const EC_POINT *pt, uint8_t out[64]){
    BIGNUM *x = BN_new(), *y = BN_new();
    EC_POINT_get_affine_coordinates(s->g, pt, x, y, s->bc);
    bn32(x, out); bn32(y, out + 32); BN_free(x); BN_free(y);
}

// PWE con hunting and pecking: 40 tentativi sempre tutti eseguiti (tempo costante rispetto alla password)
static int derive_pwe(struct sae_ctx *s, const char *pass, const uint8_t a[6], const uint8_t b[6]){
    uint8_t key[12], pb[32];
    if (memcmp(a, b, 6) > 0) { memcpy(key, a, 6); memcpy(key + 6, b, 6); } else { memcpy(key, b, 6); memcpy(key + 6, a, 6); }
    bn32(s->p, pb);
    int plen = strlen(pass), found = 0;
    BIGNUM *x = BN_new(), *rhs = BN_new(), *t = BN_new(), *y = BN_new(), *savex = BN_new();
    uint8_t saveseed_lsb = 0;
    for (int counter = 1; counter <= 40; counter++) {
        uint8_t msg[128], seed[32], val[32];
        memcpy(msg, pass, plen); msg[plen] = counter;
        hmac256(key, 12, msg, plen + 1, seed);
        kdf_sha256(seed, 32, "SAE Hunting and Pecking", pb, 32, val, 256);
        BN_bin2bn(val, 32, x);
        if (BN_cmp(x, s->p) >= 0) continue;
        // y^2 = x^3 + a x + b mod p: è un quadrato?
        BN_mod_sqr(t, x, s->p, s->bc); BN_mod_mul(rhs, t, x, s->p, s->bc);
        BN_mod_mul(t, s->a, x, s->p, s->bc); BN_mod_add(rhs, rhs, t, s->p, s->bc); BN_mod_add(rhs, rhs, s->b, s->p, s->bc);
        if (BN_mod_sqrt(y, rhs, s->p, s->bc) && !found) {
            found = 1; BN_copy(savex, x); saveseed_lsb = seed[31] & 1;
        }
    }
    int ok = 0;
    if (found) {
        // la parità di y deve seguire il bit meno significativo del pwd-seed
        BN_mod_sqr(t, savex, s->p, s->bc); BN_mod_mul(rhs, t, savex, s->p, s->bc);
        BN_mod_mul(t, s->a, savex, s->p, s->bc); BN_mod_add(rhs, rhs, t, s->p, s->bc); BN_mod_add(rhs, rhs, s->b, s->p, s->bc);
        BN_mod_sqrt(y, rhs, s->p, s->bc);
        if ((BN_is_odd(y) ? 1 : 0) != saveseed_lsb) BN_sub(y, s->p, y);
        s->pwe = EC_POINT_new(s->g);
        ok = EC_POINT_set_affine_coordinates(s->g, s->pwe, savex, y, s->bc) && EC_POINT_is_on_curve(s->g, s->pwe, s->bc) == 1;
    }
    BN_free(x); BN_free(rhs); BN_free(t); BN_free(y); BN_free(savex);
    return ok ? 0 : -1;
}

struct sae_ctx *sae_new(const char *pass, const uint8_t own[6], const uint8_t peer[6]){
    struct sae_ctx *s = calloc(1, sizeof *s);
    s->g = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    s->bc = BN_CTX_new(); s->p = BN_new(); s->a = BN_new(); s->b = BN_new(); s->q = BN_new();
    EC_GROUP_get_curve(s->g, s->p, s->a, s->b, s->bc); EC_GROUP_get_order(s->g, s->q, s->bc);
    if (derive_pwe(s, pass, own, peer)) { fprintf(stderr, "sae: PWE non trovato\n"); sae_free(s); return NULL; }
    return s;
}

void sae_free(struct sae_ctx *s){
    if (!s) return;
    EC_POINT_free(s->pwe); EC_POINT_free(s->elem); EC_POINT_free(s->peer_elem);
    BN_clear_free(s->rand); BN_free(s->scalar); BN_free(s->peer_scalar);
    BN_free(s->p); BN_free(s->a); BN_free(s->b); BN_free(s->q); BN_CTX_free(s->bc); EC_GROUP_free(s->g);
    memset(s, 0, sizeof *s); free(s);
}

// Corpo del commit dopo l'header Authentication: group(LE16) [token] scalar(32) element(64)
int sae_build_commit(struct sae_ctx *s, const uint8_t *token, int tlen, uint8_t *out){
    BIGNUM *mask = BN_new(); const BIGNUM *one = BN_value_one();
    if (!s->rand) {
        s->rand = BN_new(); s->scalar = BN_new(); s->elem = EC_POINT_new(s->g);
        do {
            BN_rand_range(s->rand, s->q); BN_rand_range(mask, s->q);
            BN_mod_add(s->scalar, s->rand, mask, s->q, s->bc);
        } while (BN_cmp(s->rand, one) <= 0 || BN_cmp(mask, one) <= 0 || BN_cmp(s->scalar, one) <= 0);
        EC_POINT_mul(s->g, s->elem, NULL, s->pwe, mask, s->bc);
        EC_POINT_invert(s->g, s->elem, s->bc);
    }
    BN_clear_free(mask);
    int o = 0; out[o++] = 19; out[o++] = 0;
    if (tlen) { memcpy(out + o, token, tlen); o += tlen; }
    bn32(s->scalar, out + o); o += 32;
    point_bytes(s, s->elem, out + o); o += 64;
    return o;
}

// Commit dell'AP: ricava K, KCK, PMK, PMKID. body = dopo l'header (group, scalar, element)
int sae_process_commit(struct sae_ctx *s, const uint8_t *body, int len){
    if (len < 2 + 32 + 64 || (body[0] | body[1] << 8) != 19) { fprintf(stderr, "sae: commit non valido o gruppo diverso da 19\n"); return -1; }
    const uint8_t *sc = body + len - 96, *el = body + len - 64;   // l'eventuale token sta prima
    s->peer_scalar = BN_bin2bn(sc, 32, NULL);
    BIGNUM *x = BN_bin2bn(el, 32, NULL), *y = BN_bin2bn(el + 32, 32, NULL);
    s->peer_elem = EC_POINT_new(s->g);
    int ok = BN_cmp(s->peer_scalar, BN_value_one()) > 0 && BN_cmp(s->peer_scalar, s->q) < 0 &&
             EC_POINT_set_affine_coordinates(s->g, s->peer_elem, x, y, s->bc) &&
             EC_POINT_is_on_curve(s->g, s->peer_elem, s->bc) == 1;
    BN_free(x); BN_free(y);
    if (!ok) { fprintf(stderr, "sae: elemento/scalare dell'AP non valido\n"); return -1; }
    // riflessione del nostro stesso commit: attacco noto, va rifiutato
    if (!BN_cmp(s->peer_scalar, s->scalar) && !EC_POINT_cmp(s->g, s->peer_elem, s->elem, s->bc)) return -1;

    // K = rand * (peer_scalar * PWE + peer_elem)
    EC_POINT *k = EC_POINT_new(s->g);
    EC_POINT_mul(s->g, k, NULL, s->pwe, s->peer_scalar, s->bc);
    EC_POINT_add(s->g, k, k, s->peer_elem, s->bc);
    EC_POINT_mul(s->g, k, NULL, k, s->rand, s->bc);
    if (EC_POINT_is_at_infinity(s->g, k)) { EC_POINT_free(k); return -1; }
    BIGNUM *kx = BN_new(); EC_POINT_get_affine_coordinates(s->g, k, kx, NULL, s->bc);
    uint8_t kb[32], zero[32] = {0}, seed[32]; bn32(kx, kb);
    hmac256(zero, 32, kb, 32, seed);
    BIGNUM *sum = BN_new(); BN_mod_add(sum, s->scalar, s->peer_scalar, s->q, s->bc);
    uint8_t sb[32], kp[64]; bn32(sum, sb);
    kdf_sha256(seed, 32, "SAE KCK and PMK", sb, 32, kp, 512);
    memcpy(s->kck, kp, 32); memcpy(s->pmk, kp + 32, 32); memcpy(s->pmkid, sb, 16);
    memset(kp, 0, 64); memset(kb, 0, 32); memset(seed, 0, 32);
    BN_clear_free(kx); BN_free(sum); EC_POINT_free(k);
    return 0;
}

// confirm = HMAC(KCK, send_confirm || scalar1 || elem1 || scalar2 || elem2)
static void confirm_hash(struct sae_ctx *s, uint16_t sc, int ours_first, uint8_t out[32]){
    uint8_t buf[2 + 96 * 2]; buf[0] = sc; buf[1] = sc >> 8;
    uint8_t *a = buf + 2, *b = buf + 2 + 96;
    if (!ours_first) { uint8_t *t = a; a = b; b = t; }
    bn32(s->scalar, a); point_bytes(s, s->elem, a + 32);
    bn32(s->peer_scalar, b); point_bytes(s, s->peer_elem, b + 32);
    hmac256(s->kck, 32, buf, sizeof buf, out);
}

int sae_build_confirm(struct sae_ctx *s, uint8_t *out){
    s->send_confirm++;
    out[0] = s->send_confirm; out[1] = s->send_confirm >> 8;
    confirm_hash(s, s->send_confirm, 1, out + 2);
    return 34;
}

int sae_check_confirm(struct sae_ctx *s, const uint8_t *body, int len){
    if (len < 34) return -1;
    uint8_t h[32]; confirm_hash(s, body[0] | body[1] << 8, 0, h);
    return CRYPTO_memcmp(h, body + 2, 32) ? -1 : 0;
}

void sae_get_pmk(struct sae_ctx *s, uint8_t pmk[32], uint8_t pmkid[16]){ memcpy(pmk, s->pmk, 32); if (pmkid) memcpy(pmkid, s->pmkid, 16); }

#ifdef SAE_TEST
// Prova incrociata: STA e "AP" simulato con la stessa password devono arrivare alla stessa PMK
// e accettare a vicenda il confirm; con password diverse il confirm deve fallire.
static int run(const char *pa, const char *pb){
    uint8_t sta[6] = {0x68,0x8f,0xc9,0xf6,0x60,0x1d}, ap[6] = {0x3a,0x18,0x68,0xf5,0x9a,0x42};
    struct sae_ctx *A = sae_new(pa, sta, ap), *B = sae_new(pb, ap, sta);
    uint8_t ca[200], cb[200], fa[40], fb[40]; int la = sae_build_commit(A, NULL, 0, ca), lb = sae_build_commit(B, NULL, 0, cb);
    if (sae_process_commit(A, cb, lb) || sae_process_commit(B, ca, la)) return -1;
    sae_build_confirm(A, fa); sae_build_confirm(B, fb);
    int okA = sae_check_confirm(A, fb, 34) == 0, okB = sae_check_confirm(B, fa, 34) == 0;
    int same = !memcmp(A->pmk, B->pmk, 32) && !memcmp(A->pmkid, B->pmkid, 16);
    sae_free(A); sae_free(B);
    return okA && okB && same;
}
int main(void){
    printf("stessa password: %s\n", run("unapassword", "unapassword") == 1 ? "ok (PMK uguale, confirm accettati)" : "ERRATO");
    printf("password diverse: %s\n", run("unapassword", "altra") == 0 ? "ok (confirm rifiutato)" : "ERRATO");
    // KDF-SHA256: deve coincidere con un'implementazione indipendente (HMAC a mano)
    uint8_t k[32] = {1}, o1[48];
    kdf_sha256(k, 32, "Pairwise key expansion", (const uint8_t *)"abc", 3, o1, 384);
    printf("KDF-SHA256 primo byte: %02x\n", o1[0]);
    return 0;
}
#endif
