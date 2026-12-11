// Connessione Wi-Fi WPA2-PSK con la chiavetta AIC8800D80 su macOS, tutto in user-space.
//
// Prerequisito: firmware caricato con aic_loadfw (chiavetta a69c:8d81).
// Legge WIFI_SSID e WIFI_PASS da .env. Protocollo: docs/protocollo_fdrv.md e
// docs/protocollo_connessione.md.
//
// Con sudo crea un'interfaccia utun e instrada SOLO la sottorete della rete Wi-Fi
// (internet resta sull'interfaccia principale). Senza sudo fa tutto tranne l'interfaccia:
// utile per provare connessione, handshake e DHCP.

#include <libusb-1.0/libusb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include "wpa.h"
#include "net.h"
#include "sae.h"

#define VID 0xA69C
#define PID_D81 0x8D81
#define IFACE 2

static libusb_context *ctx;
static libusb_device_handle *h;
static unsigned char ep_data_out, ep_msg_out, ep_data_in, ep_msg_in;
static int verbose;
static volatile int stop;

// ---- stato messaggi ----
static volatile int want_id = -1, got_cfm;
static uint8_t cfm_buf[1024]; static int cfm_len;
static volatile int scan_done;
static volatile int connect_ind; static uint8_t conn_ind[852];
static volatile int disconnected; static int disc_reason;
static volatile int ext_auth_req;
static volatile int last_txcfm_idx = -1, last_txcfm_status;

// ---- coda frame dati ricevuti (elaborati nel ciclo principale, non nella callback) ----
#define QN 128
static struct { int len; uint8_t d[2400]; } rxq[QN];
static volatile int rxq_head, rxq_tail;

struct bss { uint8_t bssid[6]; char ssid[33]; int freq, rssi, band; int rsn, group_ccmp, akm_psk, akm_sae; };
static struct bss bsss[256]; static int nbss;

static uint16_t le16(const uint8_t *p){ return p[0] | p[1] << 8; }
static void w16(uint8_t *p, uint16_t v){ p[0] = v; p[1] = v >> 8; }
static void w32(uint8_t *p, uint32_t v){ p[0]=v; p[1]=v>>8; p[2]=v>>16; p[3]=v>>24; }
static double now(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

static void add_result(const uint8_t *p, int plen){
    if (plen < 12) return;
    int flen = le16(p), freq = le16(p + 4), band = p[6]; int8_t rssi = (int8_t)p[9];
    const uint8_t *f = p + 12;
    if (flen < 36 || 12 + flen > plen) return;
    const uint8_t *bssid = f + 16, *ies = f + 36; int ilen = flen - 36;
    char ssid[33] = ""; int rsn = 0, gccmp = 0, psk = 0, sae = 0;
    for (int i = 0; i + 2 <= ilen; ) { int id = ies[i], l = ies[i + 1]; if (i + 2 + l > ilen) break;
        const uint8_t *d = ies + i + 2;
        if (id == 0) { int n = l > 32 ? 32 : l; memcpy(ssid, d, n); ssid[n] = 0; }
        if (id == 48 && l >= 6) { rsn = 1; gccmp = d[5] == 4;
            // AKM: 2 = PSK (WPA2), 8 = SAE (WPA3)
            if (l >= 8) { int pc = le16(d + 6), o = 8 + pc * 4;
                if (o + 2 <= l) { int ac = le16(d + o); o += 2;
                    for (int k = 0; k < ac && o + 4 <= l; k++, o += 4) { if (d[o + 3] == 2) psk = 1; if (d[o + 3] == 8) sae = 1; } } } }
        i += 2 + l; }
    struct bss *b = NULL;
    for (int i = 0; i < nbss; i++) if (!memcmp(bsss[i].bssid, bssid, 6)) { b = &bsss[i]; break; }
    if (!b) { if (nbss >= 256) return; b = &bsss[nbss++]; memcpy(b->bssid, bssid, 6); b->rssi = -127; }
    if (ssid[0]) strcpy(b->ssid, ssid);
    if (rsn) { b->rsn = 1; b->group_ccmp = gccmp; b->akm_psk = psk; b->akm_sae = sae; }
    if (rssi > b->rssi) { b->rssi = rssi; b->freq = freq; b->band = band; }
}

static void handle_msg(const uint8_t *m, int avail){
    if (avail < 12) return;
    int id = le16(m), plen = le16(m + 6); const uint8_t *p = m + 12;
    if (plen > avail - 12) plen = avail - 12;
    if (verbose && id != 0x004f) fprintf(stderr, "  <- 0x%04x (%d byte)\n", id, plen);
    if (id == want_id && !got_cfm) { cfm_len = plen > 1024 ? 1024 : plen; memcpy(cfm_buf, p, cfm_len); got_cfm = 1; return; }
    switch (id) {
    case 0x1004: add_result(p, plen); break;
    case 0x1001: scan_done = 1; break;
    case 0x1802: memset(conn_ind, 0, sizeof conn_ind); memcpy(conn_ind, p, plen < 852 ? plen : 852); connect_ind = 1; break;
    case 0x1805: disc_reason = plen >= 2 ? le16(p) : -1; disconnected = 1; break;
    case 0x1806: ext_auth_req = 1; break;   // il firmware aspetta lo scambio SAE dall'host
    case 0x0044: if (verbose) fprintf(stderr, "  cambio canale: contesto %d\n", p[0]); break;
    case 0x0095: case 0x0096:
        fprintf(stderr, "!! firmware %s: %.*s\n", id == 0x95 ? "PANIC" : "ASSERT", plen > 4 ? plen - 4 : 0, p + 4); break;
    }
}

static void parse_rx(const uint8_t *b, int n){
    int off = 0;
    while (n - off >= 4) {
        const uint8_t *d = b + off; int pkt = le16(d), type = d[2];
        if (!pkt) break;
        if (type & 0x10) {
            int t = type & 0x7f;
            if (t == 0x11) handle_msg(d + 4, n - off - 4);
            else if (t == 0x12 && n - off >= 12) {   // conferma TX dati
                last_txcfm_status = d[4] | d[5] << 8 | d[6] << 16 | d[7] << 24;
                last_txcfm_idx = d[8] & 0x3f;
                if (verbose) fprintf(stderr, "  conferma TX idx %d stato 0x%x\n", last_txcfm_idx, last_txcfm_status);
            }
            else if (t == 0x13 && verbose) fprintf(stderr, "  fwlog: %.*s\n", pkt < n - off - 4 ? pkt : n - off - 4, d + 4);
            off += 4 + ((pkt + 3) & ~3);
        } else {
            int fl = pkt + 60; if (fl > n - off) fl = n - off;
            int nh = (rxq_head + 1) % QN;
            if (nh != rxq_tail && fl <= 2400) { rxq[rxq_head].len = fl; memcpy(rxq[rxq_head].d, d, fl); rxq_head = nh; }
            off += pkt + 60;
        }
    }
}

// Chiavetta staccata: su macOS arriva come NO_DEVICE oppure come errori di trasferimento ripetuti.
// Si chiude subito: alla chiusura del processo macOS toglie da solo utun e le sue route.
static int gone;
static void device_gone(void){
    if (!gone) { gone = 1; printf("chiavetta scollegata: chiudo il collegamento\n"); }
    stop = 1;
}

static void LIBUSB_CALL rx_cb(struct libusb_transfer *t){
    static int errors;
    if (t->status == LIBUSB_TRANSFER_COMPLETED) { errors = 0; if (t->actual_length > 0) parse_rx(t->buffer, t->actual_length); }
    if (t->status == LIBUSB_TRANSFER_NO_DEVICE || (t->status == LIBUSB_TRANSFER_ERROR && ++errors > 8)) { device_gone(); return; }
    if (t->status != LIBUSB_TRANSFER_CANCELLED && libusb_submit_transfer(t) != 0) device_gone();
}
static void start_rx(unsigned char ep, int size, int count){
    for (int i = 0; i < count; i++) {
        struct libusb_transfer *t = libusb_alloc_transfer(0);
        libusb_fill_bulk_transfer(t, h, ep, malloc(size), size, rx_cb, NULL, 0);
        libusb_submit_transfer(t);
    }
}
static void events(int ms){ struct timeval tv = {0, ms * 1000}; libusb_handle_events_timeout(ctx, &tv); }

static int cmd(uint16_t id, uint16_t dest, const void *param, uint16_t plen, uint16_t cfm, double tmo){
    static uint8_t buf[1536]; int tot = 16 + plen;
    memset(buf, 0, tot);
    buf[0] = (12 + plen) & 0xff; buf[1] = ((12 + plen) >> 8) & 0x0f; buf[2] = 0x11;
    w16(buf + 8, id); w16(buf + 10, dest); w16(buf + 12, 100); w16(buf + 14, plen);
    if (plen) memcpy(buf + 16, param, plen);
    want_id = cfm; got_cfm = 0;
    int n, r = libusb_bulk_transfer(h, ep_msg_out, buf, tot, &n, 5000);
    if (r) { fprintf(stderr, "invio 0x%04x fallito: %s\n", id, libusb_error_name(r)); return -1; }
    if (tot % 512 == 0) libusb_bulk_transfer(h, ep_msg_out, buf, 0, &n, 1000);
    double end = now() + tmo;
    while (!got_cfm && now() < end) events(20);
    want_id = -1;
    if (!got_cfm) { fprintf(stderr, "nessuna risposta a 0x%04x (attesa 0x%04x)\n", id, cfm); return -1; }
    return 0;
}

// ---- stato connessione ----
static uint8_t mac[6], ap_bssid[6]; static int vif, ap_idx = -1, ap_qos, port_open;
static int txidx;

// TX dati: [L 12 bit = totale con header][0x01][0] + hostdesc 28 byte + payload senza header Ethernet
static int tx_eth(const uint8_t *f, int len, int want_cfm){
    if (len < 14 || ap_idx < 0) return -1;
    uint8_t b[2048]; int pl = len - 14, tot = 4 + 28 + pl;
    if (tot > 2000) return -1;
    int padded = want_cfm ? (tot + 3) & ~3 : tot;
    memset(b, 0, padded);
    b[0] = padded & 0xff; b[1] = (padded >> 8) & 0x0f; b[2] = 0x01;
    uint8_t *hd = b + 4;
    w16(hd, pl);
    if (want_cfm) { txidx = (txidx + 1) & 0x3f; w32(hd + 4, 0x80000000u | txidx); }
    memcpy(hd + 8, f, 6); memcpy(hd + 14, mac, 6);
    hd[20] = f[12]; hd[21] = f[13];        // ethertype in ordine di rete
    hd[22] = 1; hd[23] = ap_qos ? 0 : 0xff; hd[24] = vif; hd[25] = ap_idx;
    memcpy(b + 32, f + 14, pl);
    int n, r = libusb_bulk_transfer(h, ep_data_out, b, padded, &n, 2000);
    if (!r && padded % 512 == 0) libusb_bulk_transfer(h, ep_data_out, b, 0, &n, 1000);
    if (r == LIBUSB_ERROR_NO_DEVICE || r == LIBUSB_ERROR_IO) device_gone();
    else if (r) fprintf(stderr, "TX dati fallita: %s\n", libusb_error_name(r));
    return r ? -1 : (want_cfm ? txidx : 0);
}
static void net_tx(const uint8_t *f, int len){ if (port_open) tx_eth(f, len, 0); }

// TX di un frame di management 802.11 completo (Authentication SAE) verso l'AP non ancora associato:
// stesso canale dati, hostdesc con staid/tid 0xFF, coda VO e flag TXU_CNTRL_MGMT (0x0008)
static int tx_mgmt(const uint8_t *frame, int len){
    uint8_t b[1024]; int tot = 4 + 28 + len;
    if (tot > (int)sizeof b) return -1;
    memset(b, 0, tot);
    b[0] = tot & 0xff; b[1] = (tot >> 8) & 0x0f; b[2] = 0x01;
    uint8_t *hd = b + 4;
    w16(hd, len); hd[22] = 3; hd[23] = 0xff; hd[24] = vif; hd[25] = 0xff; w16(hd + 26, 0x0008);
    memcpy(b + 32, frame, len);
    int n, r = libusb_bulk_transfer(h, ep_data_out, b, tot, &n, 2000);
    if (!r && tot % 512 == 0) libusb_bulk_transfer(h, ep_data_out, b, 0, &n, 1000);
    if (r == LIBUSB_ERROR_NO_DEVICE || r == LIBUSB_ERROR_IO) device_gone();
    return r ? -1 : 0;
}

// Authentication SAE: header MAC (FC B0 00, addr1/3 = BSSID, addr2 = noi) + alg 3, seq, status, corpo
static int send_sae_auth(int seq, const uint8_t *body, int blen){
    uint8_t f[600]; memset(f, 0, 24);
    f[0] = 0xb0; memcpy(f + 4, ap_bssid, 6); memcpy(f + 10, mac, 6); memcpy(f + 16, ap_bssid, 6);
    f[24] = 3; f[25] = 0; f[26] = seq; f[27] = 0; f[28] = 0; f[29] = 0;
    memcpy(f + 30, body, blen);
    return tx_mgmt(f, 30 + blen);
}

// Converte un frame RX (hw_rxhdr 60 byte + 802.11) in Ethernet. Ritorna la lunghezza o -1.
static int rx_to_eth(const uint8_t *d, int len, uint8_t *eth){
    if (len < 60 + 24) return -1;
    if (!(d[48] & 0x40) || (d[48] & 0x02)) return -1;      // non da inoltrare, o management
    const uint8_t *w = d + 60; int wl = len - 60;
    if ((w[0] & 0x0c) != 0x08) return -1;                  // solo frame dati
    int hl = 24; if (w[0] & 0x80) hl += 2; if (w[1] & 0x80) hl += 4;
    if ((w[1] & 3) == 3) hl += 6;
    int dec = (d[36] >> 2) & 7; if (dec == 3) hl += 8;      // header CCMP ancora presente
    if (w[0] & 0x80 && w[24] & 0x80) return -1;            // A-MSDU: non gestito per ora
    if (wl < hl + 8 || memcmp(w + hl, "\xaa\xaa\x03\x00\x00\x00", 6)) return -1;
    const uint8_t *da = w + 4, *sa = ((w[1] & 3) == 2) ? w + 16 : w + 10;
    int pl = wl - hl - 6;                                   // da ethertype in poi
    memcpy(eth, da, 6); memcpy(eth + 6, sa, 6); memcpy(eth + 12, w + hl + 6, pl);
    return 12 + pl;
}

static void load_env(char *ssid, char *pass){
    FILE *f = fopen(".env", "r"); if (!f) f = fopen("../.env", "r");
    if (!f) { fprintf(stderr, "manca .env con WIFI_SSID e WIFI_PASS\n"); exit(1); }
    char line[256];
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        if (!strncmp(line, "WIFI_SSID=", 10)) strncpy(ssid, line + 10, 32);
        if (!strncmp(line, "WIFI_PASS=", 10)) strncpy(pass, line + 10, 63);
    }
    fclose(f);
}

static void on_sigint(int s){ (void)s; stop = 1; }

static int fill_chans(uint8_t *out, int want5g, int *n24, int *n5){
    static const int f5[] = {5180,5200,5220,5240,5260,5280,5300,5320,5500,5520,5540,5560,5580,5600,5620,5640,5660,5680,5700,5720,5745,5765,5785,5805,5825};
    int k = 0;
    for (int c = 1; c <= 13; c++, k++) { uint8_t *e = out + k * 6; w16(e, 2407 + 5 * c); e[2] = 0; e[3] = 0; e[4] = 20; }
    *n24 = k; *n5 = 0;
    if (want5g) for (int i = 0; i < 25; i++, k++) { uint8_t *e = out + k * 6; w16(e, f5[i]); e[2] = 1; e[3] = f5[i] > 5240 ? 1 : 0; e[4] = 20; (*n5)++; }
    return k;
}

static int fw_init(void){
    uint8_t p[512];
    w32(p, 0x40500000); if (cmd(0x0400, 1, p, 4, 0x0401, 4)) return -1;
    uint8_t ss[4] = {1, 0, 0x20, 0}; if (cmd(0x007B, 0, ss, 4, 0x007C, 4)) return -1;
    int is5g = cfm_buf[0];
    p[0] = 0; if (cmd(0x0080, 0, p, 1, 0x0081, 4)) return -1;
    static const int8_t pw[69] = { 1,
        20,20,20,20,20,20,20,20,18,18,16,16,  20,20,20,20,18,18,16,16,16,16,  20,20,20,20,18,18,16,16,16,16,15,15,
        (int8_t)0x80,(int8_t)0x80,(int8_t)0x80,(int8_t)0x80,20,20,20,20,18,18,16,16,  20,20,20,20,18,18,16,16,16,15,
        20,20,20,20,18,18,16,16,16,15,14,14 };
    memset(p, 0, 95); memcpy(p, pw, 69); if (cmd(0x0077, 0, p, 95, 0x0078, 4)) return -1;
    memset(p, 0, 24); w32(p, 0x0F8F); w32(p + 4, 0x0F0F); w32(p + 8, 0x0C34C008); w32(p + 16, 0x00264203);
    if (cmd(0x0069, 0, p, 24, 0x006A, 8)) return -1;
    w32(p, 1); if (cmd(0x0073, 0, p, 4, 0x0074, 4)) return -1;
    memcpy(mac, cfm_buf, 6);
    if (!(mac[0] | mac[1] | mac[2] | mac[3])) { mac[0] = 0x88; mac[1] = 0; mac[2] = 0x33; mac[3] = 0x77; arc4random_buf(mac + 4, 2); }
    if (cmd(0x0000, 0, NULL, 0, 0x0001, 4)) return -1;
    if (cmd(0x0004, 0, NULL, 0, 0x0005, 4)) return -1;
    memset(p, 0, 112);
    w16(p + 0, 0x0963); p[2] = 0x1F;
    static const uint8_t mcs[16] = {0xFF,0,0,0,1,0,0,0,0,0,0x96,0,1,0,0,0}; memcpy(p + 3, mcs, 16);
    w32(p + 32, 0x03987131); w16(p + 36, 0xFFFE); w16(p + 38, 390); w16(p + 40, 0xFFFE); w16(p + 42, 390);
    static const uint8_t hemac[6] = {0,0,2,0,0,0}; memcpy(p + 44, hemac, 6);
    static const uint8_t hephy[11] = {0x06,0xE0,0x2B,0x58,0x0D,0xC0,0xCF,0x00,0x02,0x30,0x00}; memcpy(p + 50, hephy, 11);
    static const uint8_t hemcs[12] = {0xFE,0xFF,0xFE,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF}; memcpy(p + 62, hemcs, 12);
    static const uint8_t ppe[4] = {0x38,0x1C,0xC7,0x01}; memcpy(p + 74, ppe, 4);
    w16(p + 100, 1000); p[102] = 2; p[103] = 1; p[104] = 1; p[105] = 1; p[107] = 1; p[108] = 1;
    if (cmd(0x1400, 5, p, 112, 0x1401, 4)) return -1;
    uint8_t ch[252]; memset(ch, 0, sizeof ch); int n24, n5;
    fill_chans(ch, is5g, &n24, &n5);
    memset(p, 0, 254); memcpy(p, ch, n24 * 6); memcpy(p + 84, ch + n24 * 6, n5 * 6); p[252] = n24; p[253] = n5;
    if (cmd(0x1402, 5, p, 254, 0x1403, 4)) return -1;
    memset(p, 0, 72); w32(p + 64, 300); w16(p + 68, 20); if (cmd(0x0002, 0, p, 72, 0x0003, 4)) return -1;
    memset(p, 0, 16); p[0] = 1; p[2] = 1; if (cmd(0x0065, 0, p, 16, 0x0066, 4)) return -1;
    memset(p, 0, 10); memcpy(p + 2, mac, 6); if (cmd(0x0006, 0, p, 10, 0x0007, 4)) return -1;
    if (cfm_buf[0]) { fprintf(stderr, "add_if rifiutato\n"); return -1; }
    vif = cfm_buf[1];
    return is5g;
}

static int do_scan(int is5g){
    uint8_t p[376]; memset(p, 0, 376); int n24, n5;
    int nch = fill_chans(p, is5g, &n24, &n5);
    memset(p + 352, 0xFF, 6); p[366] = vif; p[367] = nch; p[368] = 1;
    scan_done = 0; nbss = 0;
    if (cmd(0x1000, 4, p, 376, 0x1009, 4)) return -1;
    double end = now() + 20;
    while (!scan_done && now() < end) events(50);
    return 0;
}

// cipher: 2 = CCMP, 5 = BIP-CMAC-128 (IGTK per PMF)
static int key_add(int sta, int keyidx, const uint8_t *key, int klen, int pairwise, int cipher){
    uint8_t p[44]; memset(p, 0, 44);
    p[0] = keyidx; p[1] = sta; p[4] = klen; memcpy(p + 8, key, klen); p[40] = cipher; p[41] = vif; p[43] = pairwise;
    if (cmd(0x0024, 0, p, 44, 0x0025, 4)) return -1;
    if (cfm_buf[0]) { fprintf(stderr, "key_add rifiutata, status %d\n", cfm_buf[0]); return -1; }
    return 0;
}

int main(int argc, char **argv){
    verbose = argc > 1 && !strcmp(argv[1], "-v");
    // la GUI legge l'output da un file: serve riga per riga, non a blocchi
    setvbuf(stdout, NULL, _IOLBF, 0); setvbuf(stderr, NULL, _IOLBF, 0);
    unlink("run/stop");
    char ssid[33] = "", pass[64] = "";
    // dalla GUI: file usa-e-getta "SSID\npassword\n", cancellato subito; da Terminale: .env
    FILE *cf = fopen("run/cred", "r");
    if (cf) {
        char l1[128] = "", l2[128] = "";
        if (fgets(l1, sizeof l1, cf)) fgets(l2, sizeof l2, cf);
        fclose(cf); unlink("run/cred");
        l1[strcspn(l1, "\r\n")] = 0; l2[strcspn(l2, "\r\n")] = 0;
        strncpy(ssid, l1, 32); strncpy(pass, l2, 63);
        memset(l2, 0, sizeof l2);
    } else load_env(ssid, pass);
    if (!ssid[0] || strlen(pass) < 8) { fprintf(stderr, ".env: servono WIFI_SSID e WIFI_PASS (8-63 caratteri)\n"); return 1; }
    int root = geteuid() == 0;
    signal(SIGINT, on_sigint); signal(SIGTERM, on_sigint);
    signal(SIGHUP, SIG_IGN);   // lanciato dalla GUI: deve sopravvivere alla shell che lo avvia

    libusb_init(&ctx);
    h = libusb_open_device_with_vid_pid(ctx, VID, PID_D81);
    if (!h) { fprintf(stderr, "chiavetta a69c:8d81 non trovata: servono prima aic_switch (sudo) e aic_loadfw\n"); return 1; }
    struct libusb_config_descriptor *c; libusb_get_active_config_descriptor(libusb_get_device(h), &c);
    const struct libusb_interface_descriptor *a = &c->interface[IFACE].altsetting[0];
    for (int i = 0; i < a->bNumEndpoints; i++) {
        unsigned char e = a->endpoint[i].bEndpointAddress; if ((a->endpoint[i].bmAttributes & 3) != 2) continue;
        if (e & 0x80) { if (!ep_data_in) ep_data_in = e; else if (!ep_msg_in) ep_msg_in = e; }
        else { if (!ep_data_out) ep_data_out = e; else if (!ep_msg_out) ep_msg_out = e; }
    }
    if (libusb_claim_interface(h, IFACE)) { fprintf(stderr, "interfaccia occupata (c'è un altro programma aperto?)\n"); return 1; }
    start_rx(ep_msg_in, 2048, 8);
    start_rx(ep_data_in, 20480, 4);
    events(200);

    int is5g = fw_init();
    if (is5g < 0) { fprintf(stderr, "inizializzazione firmware fallita: stacca e ricollega la chiavetta, poi aic_switch e aic_loadfw\n"); return 1; }
    printf("firmware pronto, MAC %02x:%02x:%02x:%02x:%02x:%02x\n", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

    uint8_t pmk[32];
    struct bss *t = NULL;
    for (int tries = 0; tries < 3 && !t; tries++) {
        printf("cerco \"%s\"...\n", ssid);
        if (do_scan(is5g)) return 1;
        for (int i = 0; i < nbss; i++) if (!strcmp(bsss[i].ssid, ssid) && (!t || bsss[i].rssi > t->rssi)) t = &bsss[i];
    }
    if (!t) { fprintf(stderr, "rete \"%s\" non trovata\n", ssid); return 1; }
    if (!t->rsn || !t->group_ccmp || !(t->akm_psk || t->akm_sae)) { fprintf(stderr, "la rete non è WPA2 o WPA3 con CCMP: non supportata\n"); return 1; }
    // reti miste WPA2/WPA3: si usa WPA2 (PSK), già provato; SAE solo per le reti WPA3 pure
    int use_sae = !t->akm_psk && t->akm_sae;
    memcpy(ap_bssid, t->bssid, 6);
    printf("trovata: %02x:%02x:%02x:%02x:%02x:%02x, %d MHz, %d dBm, %s\n", t->bssid[0], t->bssid[1], t->bssid[2], t->bssid[3], t->bssid[4], t->bssid[5], t->freq, t->rssi, use_sae ? "WPA3" : "WPA2");
    if (!use_sae) wpa_pmk(pass, (const uint8_t *)ssid, strlen(ssid), pmk);   // PBKDF2 4096 iterazioni

    uint8_t rsn[64]; int rsn_len = use_sae ? wpa_rsn_ie_sae(rsn) : wpa_rsn_ie(rsn);
    uint8_t p[320]; memset(p, 0, 320);
    p[0] = strlen(ssid); memcpy(p + 1, ssid, p[0]);
    memcpy(p + 34, t->bssid, 6);
    w16(p + 40, t->freq); p[42] = t->band;
    // CONTROL_PORT_HOST | WPA_WPA2_IN_USE, + MFP_IN_USE con WPA3 (PMF obbligatorio)
    w32(p + 48, use_sae ? 0x19 : 0x09);
    p[52] = 0x88; p[53] = 0x8e;
    w16(p + 54, rsn_len); p[59] = use_sae ? 3 : 0; p[60] = 0x01; p[61] = vif;   // auth_type 3 = SAE
    memcpy(p + 64, rsn, rsn_len);
    printf("mi associo...\n");
    if (cmd(0x1800, 6, p, 320, 0x1801, 4)) return 1;
    if (cfm_buf[0]) { fprintf(stderr, "connessione rifiutata dal firmware, status %d\n", cfm_buf[0]); return 1; }

    if (use_sae) {
        // il firmware si porta sul canale e chiede all'host lo scambio SAE (external auth)
        double e1 = now() + 5;
        while (!ext_auth_req && !stop && now() < e1) events(20);
        if (!ext_auth_req) { fprintf(stderr, "il firmware non ha chiesto l'autenticazione WPA3\n"); return 1; }
        printf("autenticazione WPA3 (SAE)...\n");
        struct sae_ctx *sae = sae_new(pass, mac, ap_bssid);
        if (!sae) return 1;
        uint8_t body[512]; int blen = sae_build_commit(sae, NULL, 0, body);
        send_sae_auth(1, body, blen);
        int done = 0, tries = 1, ok = 0; double resend = now() + 1;
        while (!done && !stop) {
            events(10);
            if (now() > resend) {
                if (tries >= 4) { fprintf(stderr, "l'AP non risponde all'autenticazione WPA3\n"); break; }
                send_sae_auth(1, body, blen); tries++; resend = now() + 1;
            }
            while (rxq_tail != rxq_head && !done) {
                const uint8_t *d = rxq[rxq_tail].d; int len = rxq[rxq_tail].len;
                rxq_tail = (rxq_tail + 1) % QN;
                // solo Authentication (FC B0) dall'AP, consegnati come management (byte 48 bit 1)
                if (len < 60 + 30 || !(d[48] & 0x02)) continue;
                const uint8_t *f = d + 60; int fl = len - 60;
                if (f[0] != 0xb0 || memcmp(f + 10, ap_bssid, 6) || (f[24] | f[25] << 8) != 3) continue;
                int seq = f[26] | f[27] << 8, status = f[28] | f[29] << 8;
                const uint8_t *b = f + 30; int bl = fl - 30;
                if (verbose) fprintf(stderr, "  SAE dall'AP: seq %d status %d (%d byte)\n", seq, status, bl);
                if (seq == 1 && status == 76 && bl > 2) {          // l'AP chiede un anti-clogging token
                    blen = sae_build_commit(sae, b + 2, bl - 2, body); send_sae_auth(1, body, blen); resend = now() + 1;
                } else if (seq == 1 && status == 0) {
                    if (sae_process_commit(sae, b, bl)) { done = 1; break; }
                    uint8_t cf[40]; int cl = sae_build_confirm(sae, cf); send_sae_auth(2, cf, cl);
                    resend = now() + 2;
                } else if (seq == 2 && status == 0) {
                    if (sae_check_confirm(sae, b, bl)) fprintf(stderr, "conferma WPA3 dell'AP non valida: password sbagliata?\n");
                    else { sae_get_pmk(sae, pmk, NULL); ok = 1; }
                    done = 1;
                } else {
                    fprintf(stderr, "autenticazione WPA3 rifiutata dall'AP, codice %d%s\n", status,
                            status == 126 ? " (l'AP vuole il metodo H2E, non ancora supportato)" :
                            status == 77 ? " (gruppo crittografico non supportato)" : "");
                    done = 1;
                }
            }
        }
        sae_free(sae);
        // esito al firmware: 0 = prosegui con l'associazione, 1 = fallito
        uint8_t rsp[4] = { vif, 0, ok ? 0 : 1, 0 };
        cmd(0x1807, 6, rsp, 4, 0x180C, 4);
        if (!ok) return 1;
        printf("autenticazione WPA3 riuscita\n");
    }
    memset(pass, 0, sizeof pass);

    double end = now() + 15;
    while (!connect_ind && !stop && now() < end) events(20);
    if (!connect_ind) { fprintf(stderr, "nessuna risposta all'associazione\n"); return 1; }
    int st = le16(conn_ind);
    if (st) { fprintf(stderr, "associazione rifiutata dall'AP, codice 802.11 %d\n", st); return 1; }
    ap_idx = conn_ind[10]; ap_qos = conn_ind[12];
    // RSN IE realmente inviato nell'Association Request: va identico nell'EAPOL 2/4
    int reqlen = le16(conn_ind + 14);
    for (int i = 0; i + 2 <= reqlen && i < 800; ) { const uint8_t *ie = conn_ind + 20 + i;
        if (ie[0] == 48 && ie[1] + 2 <= 64) { rsn_len = ie[1] + 2; memcpy(rsn, ie, rsn_len); break; }
        i += 2 + ie[1]; }
    printf("associato (ap_idx %d, QoS %d). Handshake %s...\n", ap_idx, ap_qos, use_sae ? "WPA3" : "WPA2");

    struct wpa_sm wpa; wpa_init(&wpa, pmk, ap_bssid, mac, rsn, rsn_len);
    if (use_sae) wpa.akm = 8;
    memset(pmk, 0, sizeof pmk);
    net_init(mac, net_tx);
    int ufd = -1;
    if (root) { ufd = net_open_utun(); if (ufd < 0) return 1; }
    else printf("(senza sudo: niente interfaccia di rete, provo solo connessione e DHCP)\n");

    double hs_deadline = now() + 10, last_print = 0;
    int dhcp_started = 0;
    double next_stop_check = 0;
    while (!stop) {
        events(10);
        // la GUI (utente normale) chiede lo stop creando run/stop: niente kill di un processo root
        if (now() > next_stop_check) { next_stop_check = now() + 0.5; if (access("run/stop", F_OK) == 0) { unlink("run/stop"); break; } }
        if (disconnected) { fprintf(stderr, "disconnesso dall'AP (motivo %d)%s\n", disc_reason, disc_reason == 15 ? ": timeout dell'handshake, password sbagliata?" : ""); break; }
        if (!port_open && now() > hs_deadline) { fprintf(stderr, "handshake WPA2 non completato entro 10 s\n"); break; }
        while (rxq_tail != rxq_head) {
            uint8_t eth[2400]; int el = rx_to_eth(rxq[rxq_tail].d, rxq[rxq_tail].len, eth);
            rxq_tail = (rxq_tail + 1) % QN;
            if (el < 14) continue;
            if (eth[12] == 0x88 && eth[13] == 0x8e) {
                uint8_t reply[512]; int rl, res = wpa_rx_eapol(&wpa, eth + 14, el - 14, reply, &rl);
                if (verbose) fprintf(stderr, "  EAPOL ricevuto, esito %d\n", res);
                if (res == WPA_ERROR) { fprintf(stderr, "handshake fallito\n"); stop = 1; break; }
                if (rl) {
                    uint8_t fr[600]; memcpy(fr, ap_bssid, 6); memcpy(fr + 6, mac, 6); fr[12] = 0x88; fr[13] = 0x8e;
                    memcpy(fr + 14, reply, rl);
                    int idx = tx_eth(fr, 14 + rl, 1);
                    if (res == WPA_REPLY_INSTALL) {
                        // il 4/4 deve uscire in chiaro: aspetto la conferma prima di installare la PTK
                        double e2 = now() + 0.3; while (last_txcfm_idx != idx && now() < e2) events(5);
                        if (key_add(ap_idx, 0, wpa.ptk + 32, 16, 1, 2)) { stop = 1; break; }
                        if (wpa.gtk_set && key_add(0xff, wpa.gtk_idx, wpa.gtk, wpa.gtk_len, 0, 2)) { stop = 1; break; }
                        // IGTK (PMF): protegge deauth/disassoc dell'AP; key_idx 4 o 5, BIP-CMAC-128
                        if (wpa.igtk_set && key_add(0xff, wpa.igtk_idx, wpa.igtk, 16, 0, 5)) { stop = 1; break; }
                        uint8_t cp[2] = {ap_idx, 1}; if (cmd(0x1404, 5, cp, 2, 0x1405, 4)) { stop = 1; break; }
                        port_open = 1;
                        printf("handshake completato, porta aperta. Chiedo l'indirizzo IP (DHCP)...\n");
                    }
                    if (res == WPA_REPLY_GTK) {
                        key_add(0xff, wpa.gtk_idx, wpa.gtk, wpa.gtk_len, 0, 2);
                        if (wpa.igtk_set) key_add(0xff, wpa.igtk_idx, wpa.igtk, 16, 0, 5);
                        if (verbose) fprintf(stderr, "  GTK rinnovata\n");
                    }
                }
            } else if (port_open) net_rx_eth(eth, el);
        }
        if (port_open && !dhcp_started) { net_start_dhcp(); dhcp_started = 1; }
        if (port_open) { net_tick(); if (ufd >= 0) net_poll(); }
        if (net_conflict_flag) break;   // stessa rete del Mac: connessione riuscita ma inutile, chiudo
        (void)last_print;
    }

    printf("chiudo la connessione...\n");
    uint8_t dr[4] = {3, 0, vif, 0};
    if (!gone) cmd(0x1803, 6, dr, 4, 0x1804, 2);   // a chiavetta staccata non c'è nessuno a cui dirlo
    libusb_release_interface(h, IFACE);
    return 0;
}
