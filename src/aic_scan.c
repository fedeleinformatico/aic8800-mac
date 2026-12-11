// Scansione reti Wi-Fi con la chiavetta AIC8800D80 su macOS, in user-space via libusb.
//
// Prerequisito: firmware già caricato con aic_loadfw (la chiavetta è a69c:8d81).
// Sequenza ricavata dal driver Linux fdrv, documentata in docs/protocollo_fdrv.md:
// init (stack start, rf calib, mac, reset, me_config, me_chan_config), interfaccia
// station (mm_start, coex, add_if), poi SCANU_START e raccolta dei SCANU_RESULT_IND.

#include <libusb-1.0/libusb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>

#define VID 0xA69C
#define PID_D81 0x8D81
#define IFACE 2

static libusb_context *ctx;
static libusb_device_handle *h;
static unsigned char ep_data_out, ep_msg_out, ep_data_in, ep_msg_in;
static int verbose;

// ---- stato condiviso tra callback RX e codice principale ----
static volatile int want_id = -1, got_cfm;
static uint8_t cfm_buf[1024]; static int cfm_len;
static volatile int scan_done;

struct bss { uint8_t bssid[6]; char ssid[33]; int freq, rssi, band; char sec[8]; };
static struct bss bsss[256]; static int nbss;

static uint16_t le16(const uint8_t *p){ return p[0] | p[1] << 8; }
static void w16(uint8_t *p, uint16_t v){ p[0] = v; p[1] = v >> 8; }
static void w32(uint8_t *p, uint32_t v){ p[0]=v; p[1]=v>>8; p[2]=v>>16; p[3]=v>>24; }

static double now(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

// Sicurezza della rete dagli IE: RSN (48) = WPA2/3, vendor WPA (221 00:50:f2:01) = WPA, bit privacy = WEP
static void security(const uint8_t *ies, int len, uint16_t capab, char *out){
    // AKM 2 = PSK (WPA2), 8 = SAE (WPA3): le reti "di transizione" li offrono entrambi
    // e con PSK ci si collega già; solo SAE senza PSK è WPA3 puro
    int rsn = 0, wpa = 0, sae = 0, psk = 0;
    for (int i = 0; i + 2 <= len; ) {
        int id = ies[i], l = ies[i + 1]; if (i + 2 + l > len) break;
        const uint8_t *d = ies + i + 2;
        if (id == 48) { rsn = 1;
            // cerca AKM 8 (SAE) per distinguere WPA3
            if (l >= 8) { int pc = le16(d + 6), o = 8 + pc * 4;
                if (o + 2 <= l) { int ac = le16(d + o); o += 2;
                    for (int k = 0; k < ac && o + 4 <= l; k++, o += 4) { if (d[o + 3] == 8) sae = 1; if (d[o + 3] == 2) psk = 1; } } } }
        if (id == 221 && l >= 4 && d[0] == 0 && d[1] == 0x50 && d[2] == 0xf2 && d[3] == 1) wpa = 1;
        i += 2 + l;
    }
    strcpy(out, sae && psk ? "WPA2/WPA3" : sae ? "WPA3" : rsn ? "WPA2" : wpa ? "WPA" : (capab & 0x10) ? "WEP" : "aperta");
}

static void add_result(const uint8_t *p, int plen){
    if (plen < 12) return;
    int flen = le16(p), freq = le16(p + 4), band = p[6]; int8_t rssi = (int8_t)p[9];
    const uint8_t *f = p + 12;
    if (flen < 36 || 12 + flen > plen) return;
    const uint8_t *bssid = f + 16; uint16_t capab = le16(f + 34);
    const uint8_t *ies = f + 36; int ilen = flen - 36;
    char ssid[33] = "";
    for (int i = 0; i + 2 <= ilen; ) { int id = ies[i], l = ies[i + 1]; if (i + 2 + l > ilen) break;
        if (id == 0) { int n = l > 32 ? 32 : l; memcpy(ssid, ies + i + 2, n); ssid[n] = 0; break; }
        i += 2 + l; }
    struct bss *b = NULL;
    for (int i = 0; i < nbss; i++) if (!memcmp(bsss[i].bssid, bssid, 6)) { b = &bsss[i]; break; }
    if (!b) { if (nbss >= 256) return; b = &bsss[nbss++]; memcpy(b->bssid, bssid, 6); b->rssi = -127; }
    if (ssid[0] || !b->ssid[0]) strcpy(b->ssid, ssid);
    if (rssi > b->rssi) { b->rssi = rssi; b->freq = freq; b->band = band; }
    security(ies, ilen, capab, b->sec);
}

// messaggio firmware: m punta a ipc_e2a_msg (id, dest, src, param_len, pattern, param)
static void handle_msg(const uint8_t *m, int avail){
    if (avail < 12) return;
    int id = le16(m), plen = le16(m + 6); const uint8_t *p = m + 12;
    if (plen > avail - 12) plen = avail - 12;
    if (verbose) fprintf(stderr, "  <- 0x%04x (%d byte)\n", id, plen);
    if (id == want_id && !got_cfm) {
        cfm_len = plen > 1024 ? 1024 : plen; memcpy(cfm_buf, p, cfm_len); got_cfm = 1; return;
    }
    switch (id) {
    case 0x1004: add_result(p, plen); break;
    case 0x1001: scan_done = 1; break;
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
            if ((type & 0x7f) == 0x11) handle_msg(d + 4, n - off - 4);
            else if ((type & 0x7f) == 0x13 && verbose) fprintf(stderr, "  fwlog: %.*s\n", pkt < n - off - 4 ? pkt : n - off - 4, d + 4);
            off += 4 + ((pkt + 3) & ~3);
        } else off += pkt + 60; // frame dati: per la scansione non servono
    }
}

static void LIBUSB_CALL rx_cb(struct libusb_transfer *t){
    if (t->status == LIBUSB_TRANSFER_COMPLETED && t->actual_length > 0) parse_rx(t->buffer, t->actual_length);
    if (t->status == LIBUSB_TRANSFER_NO_DEVICE) { fprintf(stderr, "chiavetta scollegata\n"); return; }
    if (t->status != LIBUSB_TRANSFER_CANCELLED) libusb_submit_transfer(t);
}

static void start_rx(unsigned char ep, int size, int count){
    for (int i = 0; i < count; i++) {
        struct libusb_transfer *t = libusb_alloc_transfer(0);
        libusb_fill_bulk_transfer(t, h, ep, malloc(size), size, rx_cb, NULL, 0);
        libusb_submit_transfer(t);
    }
}

static void pump(double secs){
    double end = now() + secs;
    while (now() < end) { struct timeval tv = {0, 50000}; libusb_handle_events_timeout(ctx, &tv); }
}

// invia un comando su EP msg e aspetta la CFM; header: [len12][0x11][0][dummy4][id dest src plen][param]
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
    while (!got_cfm && now() < end) { struct timeval tv = {0, 20000}; libusb_handle_events_timeout(ctx, &tv); }
    want_id = -1;
    if (!got_cfm) { fprintf(stderr, "nessuna risposta a 0x%04x (attesa 0x%04x)\n", id, cfm); return -1; }
    return 0;
}

// canali: 2.4 GHz 1-13 (il 14 non è ammesso in Italia); 5 GHz 25 canali.
// Sui 5 GHz trasmettiamo probe solo su 36-48: sugli altri (DFS e 149-165) solo ascolto (CHAN_NO_IR)
static int fill_chans(uint8_t *out, int want5g, int *n24, int *n5){
    static const int f5[] = {5180,5200,5220,5240,5260,5280,5300,5320,5500,5520,5540,5560,5580,5600,5620,5640,5660,5680,5700,5720,5745,5765,5785,5805,5825};
    int k = 0;
    for (int c = 1; c <= 13; c++, k++) { uint8_t *e = out + k * 6; w16(e, 2407 + 5 * c); e[2] = 0; e[3] = 0; e[4] = 20; }
    *n24 = k; *n5 = 0;
    if (want5g) for (int i = 0; i < 25; i++, k++) { uint8_t *e = out + k * 6; w16(e, f5[i]); e[2] = 1; e[3] = f5[i] > 5240 ? 1 : 0; e[4] = 20; (*n5)++; }
    return k;
}

static int cmp_rssi(const void *a, const void *b){ return ((struct bss *)b)->rssi - ((struct bss *)a)->rssi; }

int main(int argc, char **argv){
    verbose = argc > 1 && !strcmp(argv[1], "-v");
    libusb_init(&ctx);
    h = libusb_open_device_with_vid_pid(ctx, VID, PID_D81);
    if (!h) {
        if (libusb_open_device_with_vid_pid(ctx, VID, 0x8D80)) fprintf(stderr, "firmware non caricato: lancia prima aic_loadfw\n");
        else fprintf(stderr, "chiavetta non trovata (se è 1111:1111 va sbloccata con sudo aic_switch)\n");
        return 1;
    }
    struct libusb_config_descriptor *c; libusb_get_active_config_descriptor(libusb_get_device(h), &c);
    const struct libusb_interface_descriptor *a = &c->interface[IFACE].altsetting[0];
    // ruoli per ordine nel descrittore: primo OUT dati, secondo OUT comandi; primo IN dati, secondo IN messaggi
    for (int i = 0; i < a->bNumEndpoints; i++) {
        unsigned char e = a->endpoint[i].bEndpointAddress; if ((a->endpoint[i].bmAttributes & 3) != 2) continue;
        if (e & 0x80) { if (!ep_data_in) ep_data_in = e; else if (!ep_msg_in) ep_msg_in = e; }
        else { if (!ep_data_out) ep_data_out = e; else if (!ep_msg_out) ep_msg_out = e; }
    }
    printf("endpoint: dati out %02x in %02x, comandi out %02x, messaggi in %02x\n", ep_data_out, ep_data_in, ep_msg_out, ep_msg_in);
    int r = libusb_claim_interface(h, IFACE);
    if (r) { fprintf(stderr, "claim interfaccia %d fallito: %s\n", IFACE, libusb_error_name(r)); return 1; }
    start_rx(ep_msg_in, 2048, 8);
    start_rx(ep_data_in, 20480, 4);
    pump(0.2);

    uint8_t p[512];
    // 1. ping: lettura registro chip
    w32(p, 0x40500000);
    if (cmd(0x0400, 1, p, 4, 0x0401, 4)) return 1;
    printf("chip: 0x40500000 = %08x\n", cfm_buf[4] | cfm_buf[5] << 8 | cfm_buf[6] << 16 | (uint32_t)cfm_buf[7] << 24);

    // 2. stack start {1, 0, BIT5, 0}
    uint8_t ss[4] = {1, 0, 0x20, 0};
    if (cmd(0x007B, 0, ss, 4, 0x007C, 4)) return 1;
    int is5g = cfm_buf[0];
    printf("5 GHz supportato: %d, vendor_info 0x%02x\n", is5g, cfm_buf[1]);

    // 3. versione firmware (P=1)
    p[0] = 0;
    if (cmd(0x0080, 0, p, 1, 0x0081, 4)) return 1;
    printf("firmware: %.*s\n", cfm_buf[0] < 63 ? cfm_buf[0] : 63, cfm_buf + 1);

    // 4. potenze TX v3 (union da 95 byte, si riempiono i primi 69)
    static const int8_t pw[69] = { 1,
        20,20,20,20,20,20,20,20,18,18,16,16,  20,20,20,20,18,18,16,16,16,16,  20,20,20,20,18,18,16,16,16,16,15,15,
        (int8_t)0x80,(int8_t)0x80,(int8_t)0x80,(int8_t)0x80,20,20,20,20,18,18,16,16,  20,20,20,20,18,18,16,16,16,15,
        20,20,20,20,18,18,16,16,16,15,14,14 };
    memset(p, 0, 95); memcpy(p, pw, 69);
    if (cmd(0x0077, 0, p, 95, 0x0078, 4)) return 1;

    // 5. calibrazione RF
    memset(p, 0, 24); w32(p, 0x0F8F); w32(p + 4, 0x0F0F); w32(p + 8, 0x0C34C008); w32(p + 12, 0); w32(p + 16, 0x00264203);
    if (cmd(0x0069, 0, p, 24, 0x006A, 8)) return 1;
    printf("calibrazione RF fatta\n");

    // 6. MAC da efuse
    w32(p, 1);
    if (cmd(0x0073, 0, p, 4, 0x0074, 4)) return 1;
    uint8_t mac[6]; memcpy(mac, cfm_buf, 6);
    if (!(mac[0] | mac[1] | mac[2] | mac[3])) { uint8_t m[6] = {0x88, 0, 0x33, 0x77, (uint8_t)rand(), (uint8_t)rand()}; memcpy(mac, m, 6); }
    printf("MAC: %02x:%02x:%02x:%02x:%02x:%02x\n", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

    // 7. reset e versione
    if (cmd(0x0000, 0, NULL, 0, 0x0001, 4)) return 1;
    if (cmd(0x0004, 0, NULL, 0, 0x0005, 4)) return 1;

    // 8. ME_CONFIG (capability HT/VHT/HE come il driver Linux)
    memset(p, 0, 112);
    w16(p + 0, 0x0963); p[2] = 0x1F;
    static const uint8_t mcs[16] = {0xFF,0,0,0,1,0,0,0,0,0,0x96,0,1,0,0,0}; memcpy(p + 3, mcs, 16);
    w32(p + 32, 0x03987131); w16(p + 36, 0xFFFE); w16(p + 38, 390); w16(p + 40, 0xFFFE); w16(p + 42, 390);
    static const uint8_t hemac[6] = {0,0,2,0,0,0}; memcpy(p + 44, hemac, 6);
    static const uint8_t hephy[11] = {0x06,0xE0,0x2B,0x58,0x0D,0xC0,0xCF,0x00,0x02,0x30,0x00}; memcpy(p + 50, hephy, 11);
    static const uint8_t hemcs[12] = {0xFE,0xFF,0xFE,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF}; memcpy(p + 62, hemcs, 12);
    static const uint8_t ppe[4] = {0x38,0x1C,0xC7,0x01}; memcpy(p + 74, ppe, 4);
    w16(p + 100, 1000); p[102] = 2; p[103] = 1; p[104] = 1; p[105] = 1; p[106] = 0; p[107] = 1; p[108] = 1; p[109] = 0;
    if (cmd(0x1400, 5, p, 112, 0x1401, 4)) return 1;

    // 9. ME_CHAN_CONFIG: 14 slot 2.4 + 28 slot 5 GHz, poi i conteggi
    uint8_t ch[252]; memset(ch, 0, sizeof ch); int n24, n5;
    fill_chans(ch, is5g, &n24, &n5);
    memset(p, 0, 254);
    memcpy(p, ch, n24 * 6);
    memcpy(p + 84, ch + n24 * 6, n5 * 6);
    p[252] = n24; p[253] = n5;
    if (cmd(0x1402, 5, p, 254, 0x1403, 4)) return 1;
    printf("configurazione firmware completata\n");

    // 10. interfaccia station
    memset(p, 0, 72); w32(p + 64, 300); w16(p + 68, 20);
    if (cmd(0x0002, 0, p, 72, 0x0003, 4)) return 1;
    memset(p, 0, 16); p[0] = 1; p[2] = 1;
    if (cmd(0x0065, 0, p, 16, 0x0066, 4)) return 1;
    memset(p, 0, 10); p[0] = 0; memcpy(p + 2, mac, 6);
    if (cmd(0x0006, 0, p, 10, 0x0007, 4)) return 1;
    if (cfm_buf[0]) { fprintf(stderr, "add_if rifiutato, status %d\n", cfm_buf[0]); return 1; }
    int vif = cfm_buf[1];
    printf("interfaccia station creata (vif %d)\n", vif);

    // 11. scansione: SSID jolly, bssid broadcast
    memset(p, 0, 376);
    int nch = fill_chans(p, is5g, &n24, &n5);
    memset(p + 352, 0xFF, 6);
    p[366] = vif; p[367] = nch; p[368] = 1;
    printf("scansione su %d canali...\n", nch);
    scan_done = 0;
    if (cmd(0x1000, 4, p, 376, 0x1009, 4)) return 1;
    double end = now() + 20;
    while (!scan_done && now() < end) { struct timeval tv = {0, 50000}; libusb_handle_events_timeout(ctx, &tv); }
    if (!scan_done) printf("(fine scansione non segnalata entro 20 s)\n");

    qsort(bsss, nbss, sizeof bsss[0], cmp_rssi);
    printf("\n%-32s  %-17s  %5s  %4s  %s\n", "SSID", "BSSID", "CANALE", "dBm", "SICUREZZA");
    for (int i = 0; i < nbss; i++) {
        struct bss *b = &bsss[i];
        int chn = b->band == 0 ? (b->freq == 2484 ? 14 : (b->freq - 2407) / 5) : (b->freq - 5000) / 5;
        printf("%-32s  %02x:%02x:%02x:%02x:%02x:%02x  %3d%s  %4d  %s\n", b->ssid[0] ? b->ssid : "(nascosta)",
               b->bssid[0], b->bssid[1], b->bssid[2], b->bssid[3], b->bssid[4], b->bssid[5],
               chn, b->band ? "/5" : "/2", b->rssi, b->sec);
    }
    printf("\n%d reti trovate\n", nbss);
    libusb_release_interface(h, IFACE);
    return 0;
}
