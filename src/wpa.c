// Handshake WPA2-PSK (CCMP) lato station, senza wpa_supplicant.
//
// Il firmware AIC è fullmac ma lascia l'handshake a 4 vie all'host: qui calcoliamo PMK/PTK,
// verifichiamo e firmiamo i messaggi EAPOL-Key e ricaviamo la GTK. Crittografia da
// CommonCrypto di macOS (PBKDF2, HMAC-SHA1, AES key unwrap), niente librerie esterne.

#include "wpa.h"
#include "sae.h"
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <CommonCrypto/CommonCrypto.h>
#include <CommonCrypto/CommonKeyDerivation.h>
#include <CommonCrypto/CommonSymmetricKeywrap.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#define KI_TYPE_PAIRWISE 0x0008
#define KI_INSTALL       0x0040
#define KI_ACK           0x0080
#define KI_MIC           0x0100
#define KI_SECURE        0x0200
#define KI_ENCDATA       0x1000
#define KI_VER_AES       0x0002   // HMAC-SHA1 MIC + AES key wrap

static uint16_t be16(const uint8_t *p){ return p[0] << 8 | p[1]; }
static void wbe16(uint8_t *p, uint16_t v){ p[0] = v >> 8; p[1] = v; }

int wpa_pmk(const char *pass, const uint8_t *ssid, int ssid_len, uint8_t pmk[32]){
    return CCKeyDerivationPBKDF(kCCPBKDF2, pass, strlen(pass), ssid, ssid_len,
                                kCCPRFHmacAlgSHA1, 4096, pmk, 32) == kCCSuccess ? 0 : -1;
}

// PRF-SHA1 di 802.11i: HMAC(key, label || 0 || data || counter) concatenati
static void prf(const uint8_t *key, int klen, const char *label, const uint8_t *data, int dlen, uint8_t *out, int olen){
    uint8_t buf[128], h[20]; int ll = strlen(label);
    memcpy(buf, label, ll); buf[ll] = 0; memcpy(buf + ll + 1, data, dlen);
    for (int i = 0, pos = 0; pos < olen; i++) {
        buf[ll + 1 + dlen] = i;
        CCHmac(kCCHmacAlgSHA1, key, klen, buf, ll + 2 + dlen, h);
        int n = olen - pos < 20 ? olen - pos : 20; memcpy(out + pos, h, n); pos += n;
    }
}

static void derive_ptk(struct wpa_sm *s){
    uint8_t d[76]; const uint8_t *a = s->aa, *b = s->spa;
    if (memcmp(a, b, 6) > 0) { const uint8_t *t = a; a = b; b = t; }
    memcpy(d, a, 6); memcpy(d + 6, b, 6);
    const uint8_t *n1 = s->anonce, *n2 = s->snonce;
    if (memcmp(n1, n2, 32) > 0) { const uint8_t *t = n1; n1 = n2; n2 = t; }
    memcpy(d + 12, n1, 32); memcpy(d + 44, n2, 32);
    // KCK 16 | KEK 16 | TK 16: WPA2-PSK usa PRF-SHA1, SAE (AKM 8) la KDF-SHA256
    if (s->akm == 8) kdf_sha256(s->pmk, 32, "Pairwise key expansion", d, 76, s->ptk, 384);
    else prf(s->pmk, 32, "Pairwise key expansion", d, 76, s->ptk, 48);
}

// AES-128-CMAC (RFC 4493) da OpenSSL
static void cmac(const uint8_t *key, const uint8_t *d, int len, uint8_t out[16]){
    EVP_MAC *m = EVP_MAC_fetch(NULL, "CMAC", NULL); EVP_MAC_CTX *c = EVP_MAC_CTX_new(m);
    OSSL_PARAM p[] = { OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER, "AES-128-CBC", 0), OSSL_PARAM_construct_end() };
    size_t ol = 16;
    EVP_MAC_init(c, key, 16, p); EVP_MAC_update(c, d, len); EVP_MAC_final(c, out, &ol, 16);
    EVP_MAC_CTX_free(c); EVP_MAC_free(m);
}

// MIC dell'EAPOL-Key: HMAC-SHA1 troncato (WPA2, versione 2) o AES-CMAC (SAE, versione 0)
static int g_akm;
static void mic(const uint8_t *kck, const uint8_t *frame, int len, uint8_t out[16]){
    if (g_akm == 8) { cmac(kck, frame, len, out); return; }
    uint8_t h[20]; CCHmac(kCCHmacAlgSHA1, kck, 16, frame, len, h); memcpy(out, h, 16);
}

// Costruisce un EAPOL-Key; restituisce la lunghezza. Il MIC viene calcolato sul frame col campo MIC a zero.
static int build_key(struct wpa_sm *s, uint16_t info, const uint8_t *nonce, const uint8_t *kd, int kdlen, uint8_t *out){
    int body = 95 + kdlen;
    if (s->akm == 8) info &= ~0x0007;                       // versione 0: "definita dall'AKM"
    memset(out, 0, 4 + body);
    out[0] = 1; out[1] = 3; wbe16(out + 2, body);          // 802.1X v1, tipo Key
    uint8_t *k = out + 4;
    k[0] = 2;                                               // descrittore RSN
    wbe16(k + 1, info); wbe16(k + 3, 0);                    // key length 0 nei messaggi della station
    memcpy(k + 5, s->replay, 8);
    if (nonce) memcpy(k + 13, nonce, 32);
    wbe16(k + 93, kdlen); if (kdlen) memcpy(k + 95, kd, kdlen);
    if (info & KI_MIC) mic(s->ptk, out, 4 + body, k + 77);
    return 4 + body;
}

// GTK dalla key data decifrata: KDE dd len 00-0f-ac 01 [keyid] [riservato] GTK
// IGTK (PMF): KDE dd len 00-0f-ac 09 [keyid LE16] [IPN 6] IGTK
static int parse_gtk(struct wpa_sm *s, const uint8_t *kd, int len){
    int found = -1;
    for (int i = 0; i + 2 <= len; ) {
        int id = kd[i], l = kd[i + 1];
        if (id == 0xdd && l == 0) break;                    // padding
        if (i + 2 + l > len) break;
        const uint8_t *d = kd + i + 2;
        if (id == 0xdd && l >= 6 && d[0] == 0 && d[1] == 0x0f && d[2] == 0xac && d[3] == 1) {
            s->gtk_idx = d[4] & 3; s->gtk_len = l - 6; if (s->gtk_len > 32) s->gtk_len = 32;
            memcpy(s->gtk, d + 6, s->gtk_len); found = 0;
        }
        if (id == 0xdd && l >= 28 && d[0] == 0 && d[1] == 0x0f && d[2] == 0xac && d[3] == 9) {
            s->igtk_idx = d[4] | d[5] << 8; memcpy(s->igtk, d + 12, 16); s->igtk_set = 1;
        }
        i += 2 + l;
    }
    return found;
}

static int unwrap(struct wpa_sm *s, const uint8_t *in, int len, uint8_t *out, size_t *olen){
    *olen = CCSymmetricUnwrappedSize(kCCWRAPAES, len);
    return CCSymmetricKeyUnwrap(kCCWRAPAES, CCrfc3394_iv, CCrfc3394_ivLen, s->ptk + 16, 16, in, len, out, olen) == kCCSuccess ? 0 : -1;
}

void wpa_init(struct wpa_sm *s, const uint8_t pmk[32], const uint8_t aa[6], const uint8_t spa[6], const uint8_t *rsn_ie, int rsn_len){
    memset(s, 0, sizeof *s);
    memcpy(s->pmk, pmk, 32); memcpy(s->aa, aa, 6); memcpy(s->spa, spa, 6);
    memcpy(s->rsn_ie, rsn_ie, rsn_len); s->rsn_len = rsn_len;
    s->akm = 2;
}

// RSN IE per WPA3-Personal puro: CCMP, AKM SAE, capability MFPR|MFPC (PMF obbligatorio)
int wpa_rsn_ie_sae(uint8_t *out){
    static const uint8_t ie[] = { 0x30, 0x14, 0x01, 0x00,
        0x00, 0x0f, 0xac, 0x04,
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x08,
        0xc0, 0x00 };
    memcpy(out, ie, sizeof ie); return sizeof ie;
}

int wpa_rx_eapol(struct wpa_sm *s, const uint8_t *f, int len, uint8_t *reply, int *rlen){
    *rlen = 0; g_akm = s->akm;
    if (len < 4 + 95 || f[1] != 3) return WPA_IGNORED;
    const uint8_t *k = f + 4; int body = be16(f + 2);
    if (4 + body > len || k[0] != 2) return WPA_IGNORED;
    uint16_t info = be16(k + 1); int kdlen = be16(k + 93);
    if (95 + kdlen > body) return WPA_IGNORED;
    // il replay counter deve crescere (dopo il primo messaggio)
    if (s->have_replay && memcmp(k + 5, s->replay, 8) <= 0) return WPA_IGNORED;

    if (info & KI_MIC) {   // verifica MIC: serve la PTK, quindi solo dopo il messaggio 1
        if (!s->ptk_set) return WPA_ERROR;
        uint8_t tmp[2048], m[16]; if (4 + body > (int)sizeof tmp) return WPA_ERROR;
        memcpy(tmp, f, 4 + body); memset(tmp + 4 + 77, 0, 16);
        mic(s->ptk, tmp, 4 + body, m);
        if (memcmp(m, k + 77, 16)) { fprintf(stderr, "wpa: MIC errato (password sbagliata?)\n"); return WPA_ERROR; }
    }
    memcpy(s->replay, k + 5, 8); s->have_replay = 1;

    if (info & KI_TYPE_PAIRWISE) {
        if ((info & KI_ACK) && !(info & KI_MIC)) {                         // messaggio 1/4
            memcpy(s->anonce, k + 13, 32);
            arc4random_buf(s->snonce, 32);
            derive_ptk(s); s->ptk_set = 1;
            *rlen = build_key(s, KI_VER_AES | KI_TYPE_PAIRWISE | KI_MIC, s->snonce, s->rsn_ie, s->rsn_len, reply);
            return WPA_REPLY;
        }
        if ((info & KI_ACK) && (info & KI_MIC) && (info & KI_INSTALL)) {   // messaggio 3/4
            if (memcmp(k + 13, s->anonce, 32)) return WPA_ERROR;
            if (info & KI_ENCDATA) {
                uint8_t kd[512]; size_t kl;
                if (kdlen > 512 || unwrap(s, k + 95, kdlen, kd, &kl)) { fprintf(stderr, "wpa: unwrap GTK fallito\n"); return WPA_ERROR; }
                if (parse_gtk(s, kd, kl) == 0) s->gtk_set = 1;
            }
            *rlen = build_key(s, KI_VER_AES | KI_TYPE_PAIRWISE | KI_MIC | KI_SECURE, NULL, NULL, 0, reply);
            return WPA_REPLY_INSTALL;
        }
        return WPA_IGNORED;
    }
    // handshake di gruppo (rinnovo GTK): messaggio 1/2 con key data cifrata
    if ((info & KI_ACK) && (info & KI_MIC) && (info & KI_ENCDATA)) {
        uint8_t kd[512]; size_t kl;
        if (kdlen > 512 || unwrap(s, k + 95, kdlen, kd, &kl)) return WPA_ERROR;
        if (parse_gtk(s, kd, kl)) return WPA_ERROR;
        s->gtk_set = 1;
        *rlen = build_key(s, KI_VER_AES | KI_MIC | KI_SECURE, NULL, NULL, 0, reply);
        return WPA_REPLY_GTK;
    }
    return WPA_IGNORED;
}

// RSN IE per WPA2-PSK con CCMP come cifrario di gruppo e a coppie, senza MFP
int wpa_rsn_ie(uint8_t *out){
    static const uint8_t ie[] = { 0x30, 0x14, 0x01, 0x00,
        0x00, 0x0f, 0xac, 0x04,             // gruppo CCMP
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, // 1 cifrario a coppie: CCMP
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, // 1 AKM: PSK
        0x00, 0x00 };                       // capability
    memcpy(out, ie, sizeof ie); return sizeof ie;
}

#ifdef WPA_TEST
// Vettori di prova: PBKDF2 da IEEE 802.11i (H.4.1) e PRF/PTK costruiti con un giro completo locale
int main(void){
    uint8_t pmk[32];
    wpa_pmk("password", (const uint8_t *)"IEEE", 4, pmk);
    static const uint8_t exp[32] = {0xf4,0x2c,0x6f,0xc5,0x2d,0xf0,0xeb,0xef,0x9e,0xbb,0x4b,0x90,0xb3,0x8a,0x5f,0x90,
                                    0x2e,0x83,0xfe,0x1b,0x13,0x5a,0x70,0xe2,0x3a,0xed,0x76,0x2e,0x97,0x10,0xa1,0x2e};
    printf("PBKDF2 802.11i: %s\n", memcmp(pmk, exp, 32) ? "ERRATO" : "ok");
    // PRF: vettore RFC/802.11i H.3 caso 1 (key 0x0b*20, "prefix", "Hi There", 64 byte)
    uint8_t key[20]; memset(key, 0x0b, 20); uint8_t out[64];
    prf(key, 20, "prefix", (const uint8_t *)"Hi There", 8, out, 64);
    static const uint8_t e2[8] = {0xbc,0xd4,0xc6,0x50,0xb3,0x0b,0x96,0x84};
    printf("PRF-SHA1 802.11i: %s\n", memcmp(out, e2, 8) ? "ERRATO" : "ok");
    // key wrap/unwrap RFC 3394 (4.1): KEK 000102..0f, dati 00112233..ff
    uint8_t kek[16], pt[16], ct[24], back[16]; size_t cl = 24, bl = 16;
    for (int i = 0; i < 16; i++) { kek[i] = i; pt[i] = i * 0x11; }
    CCSymmetricKeyWrap(kCCWRAPAES, CCrfc3394_iv, CCrfc3394_ivLen, kek, 16, pt, 16, ct, &cl);
    static const uint8_t e3[8] = {0x1f,0xa6,0x8b,0x0a,0x81,0x12,0xb4,0x47};
    CCSymmetricKeyUnwrap(kCCWRAPAES, CCrfc3394_iv, CCrfc3394_ivLen, kek, 16, ct, 24, back, &bl);
    printf("AES key wrap RFC3394: %s\n", memcmp(ct, e3, 8) || memcmp(back, pt, 16) ? "ERRATO" : "ok");
    // AES-CMAC RFC 4493 esempio 2
    static const uint8_t ck[16] = {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c};
    static const uint8_t cm[16] = {0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a};
    static const uint8_t ce[16] = {0x07,0x0a,0x16,0xb4,0x6b,0x4d,0x41,0x44,0xf7,0x9b,0xdd,0x9d,0xd0,0x4a,0x28,0x7c};
    uint8_t co[16]; cmac(ck, cm, 16, co);
    printf("AES-CMAC RFC4493: %s\n", memcmp(co, ce, 16) ? "ERRATO" : "ok");
    return 0;
}
#endif
