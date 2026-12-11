// Loader firmware user-space per AIC8800D80 (USB a69c:8d80) su macOS, via libusb.
//
// Replica la sequenza del modulo Linux aic_load_fw (aic_compat_8800d80.c):
// system_config -> adid -> patch -> ext patch -> patch table -> fmacfw -> patch_config -> start_app.
// Se va a buon fine la chiavetta si riavvia e ricompare come a69c:8d81, cioè con il
// firmware Wi-Fi in esecuzione: è la prova che il chip si può pilotare dal Mac senza driver.
//
// Uso: aic_loadfw <cartella firmware aic8800D80>

#include <libusb-1.0/libusb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>

#define VID 0xA69C
#define PID_D80 0x8D80

// messaggi del task DBG del firmware (TASK_DBG=1, primo id = 1<<10)
#define DBG_MEM_READ_REQ        0x400
#define DBG_MEM_READ_CFM        0x401
#define DBG_MEM_WRITE_REQ       0x402
#define DBG_MEM_WRITE_CFM       0x403
#define DBG_MEM_BLOCK_WRITE_REQ 0x40B
#define DBG_MEM_BLOCK_WRITE_CFM 0x40C
#define DBG_START_APP_REQ       0x40D
#define TASK_DBG 1
#define DRV_TASK_ID 100

#define RAM_FMAC_FW_ADDR_U02  0x120000
#define ADID_ADDR_U02         0x00201940
#define PATCH_ADDR_U02        0x0020B43c

static libusb_device_handle *h;
static unsigned char ep_out, ep_in;
static int verbose = 0;

static void le32w(uint8_t *p, uint32_t v){ p[0]=v; p[1]=v>>8; p[2]=v>>16; p[3]=v>>24; }
static uint32_t le32r(const uint8_t *p){ return p[0]|p[1]<<8|p[2]<<16|(uint32_t)p[3]<<24; }

// Frame verso il chip: [len+4 (12 bit)] [0x11] [0] [4 byte vuoti] [id dest src param_len] [param]
static int send_msg(uint16_t id, const uint8_t *param, uint16_t plen){
    uint8_t buf[1100]; uint32_t len = 8 + plen;
    memset(buf, 0, sizeof buf);
    buf[0] = (len+4) & 0xff; buf[1] = ((len+4) >> 8) & 0x0f; buf[2] = 0x11; buf[3] = 0;
    uint8_t *m = buf + 8;
    m[0]=id; m[1]=id>>8; m[2]=TASK_DBG; m[3]=0; m[4]=DRV_TASK_ID; m[5]=0; m[6]=plen; m[7]=plen>>8;
    memcpy(m+8, param, plen);
    int tot = len + 8, n = 0;
    int r = libusb_bulk_transfer(h, ep_out, buf, tot, &n, 2000);
    if (r) { fprintf(stderr, "bulk out fallito: %s\n", libusb_error_name(r)); return -1; }
    // Linux usa URB_ZERO_PACKET: se la lunghezza è multipla del pacchetto serve un pacchetto vuoto
    if (tot % 512 == 0) libusb_bulk_transfer(h, ep_out, buf, 0, &n, 1000);
    return 0;
}

// Attende la conferma con l'id richiesto; i frame in arrivo sono [len16][type][x][ipc_e2a_msg]
static int wait_cfm(uint16_t want, uint8_t *out, int outlen){
    uint8_t buf[4096];
    for (int tries = 0; tries < 20; tries++) {
        int n = 0, r = libusb_bulk_transfer(h, ep_in, buf, sizeof buf, &n, 2000);
        if (r == LIBUSB_ERROR_TIMEOUT) continue;
        if (r) { fprintf(stderr, "bulk in fallito: %s\n", libusb_error_name(r)); return -1; }
        int off = 0;
        while (off + 4 <= n) {
            uint8_t *d = buf + off; unsigned pkt = d[0] | d[1] << 8;
            if (!pkt) break;
            unsigned adv;
            if ((d[2] & 0x10) == 0x10) adv = ((pkt + 3) & ~3u) + 4; else adv = (pkt + 60 + 3) & ~3u;
            if ((d[2] & 0x7f) == 0x11 && pkt >= 12) {
                uint16_t id = d[4] | d[5] << 8; uint16_t plen = d[10] | d[11] << 8;
                if (verbose) fprintf(stderr, "  <- msg 0x%x len %u\n", id, plen);
                if (id == want) { if (out) memcpy(out, d + 16, plen < outlen ? plen : outlen); return 0; }
            } else if (verbose) fprintf(stderr, "  <- frame tipo 0x%02x len %u\n", d[2], pkt);
            off += adv;
        }
    }
    fprintf(stderr, "nessuna conferma 0x%x\n", want);
    return -1;
}

static int mem_read(uint32_t addr, uint32_t *val){
    uint8_t p[4]; le32w(p, addr);
    if (send_msg(DBG_MEM_READ_REQ, p, 4)) return -1;
    uint8_t c[8]; if (wait_cfm(DBG_MEM_READ_CFM, c, 8)) return -1;
    *val = le32r(c + 4);
    return 0;
}
static int mem_write(uint32_t addr, uint32_t val){
    uint8_t p[8]; le32w(p, addr); le32w(p + 4, val);
    if (send_msg(DBG_MEM_WRITE_REQ, p, 8)) return -1;
    return wait_cfm(DBG_MEM_WRITE_CFM, NULL, 0);
}
// param_len è sempre la dimensione intera della struct (8 + 1024), come nel driver Linux
static int mem_block_write(uint32_t addr, const uint8_t *data, uint32_t size){
    uint8_t p[8 + 1024]; memset(p, 0, sizeof p);
    le32w(p, addr); le32w(p + 4, size); memcpy(p + 8, data, size);
    if (send_msg(DBG_MEM_BLOCK_WRITE_REQ, p, sizeof p)) return -1;
    return wait_cfm(DBG_MEM_BLOCK_WRITE_CFM, NULL, 0);
}

static uint8_t *load_file(const char *dir, const char *name, long *size){
    char path[1024]; snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "rb"); if (!f) { fprintf(stderr, "manca %s\n", path); return NULL; }
    fseek(f, 0, SEEK_END); *size = ftell(f); fseek(f, 0, SEEK_SET);
    uint8_t *b = malloc(*size + 4); fread(b, 1, *size, f); fclose(f);
    return b;
}

static int upload(const char *dir, const char *name, uint32_t addr){
    long size; uint8_t *b = load_file(dir, name, &size); if (!b) return -1;
    printf("upload %-32s @0x%06x  %ld byte\n", name, addr, size);
    long i = 0;
    if (size > 1024) for (; i < size - 1024; i += 1024)
        if (mem_block_write(addr + i, b + i, 1024)) { free(b); return -1; }
    if (i < size && mem_block_write(addr + i, b + i, size - i)) { free(b); return -1; }
    free(b); return 0;
}

int main(int argc, char **argv){
    if (argc < 2) { fprintf(stderr, "uso: %s <cartella fw aic8800D80> [-v]\n", argv[0]); return 1; }
    const char *dir = argv[1]; verbose = argc > 2;
    libusb_context *ctx; libusb_init(&ctx);
    // dopo lo sblocco la chiavetta impiega qualche secondo a ricomparire come a69c:8d80
    for (int i = 0; i < 30 && !(h = libusb_open_device_with_vid_pid(ctx, VID, PID_D80)); i++) usleep(500000);
    if (!h) { fprintf(stderr, "chiavetta a69c:8d80 non trovata: va prima sbloccata con aic_switch\n"); return 1; }
    libusb_device *dev = libusb_get_device(h);
    printf("velocità USB: %d (3=high, 4=super)\n", libusb_get_device_speed(dev));
    struct libusb_config_descriptor *c; libusb_get_active_config_descriptor(dev, &c);
    const struct libusb_interface_descriptor *a = &c->interface[0].altsetting[0];
    printf("interfacce: %d, classe if0: 0x%02x\n", c->bNumInterfaces, a->bInterfaceClass);
    for (int i = 0; i < a->bNumEndpoints; i++) {
        unsigned char e = a->endpoint[i].bEndpointAddress;
        if ((a->endpoint[i].bmAttributes & 3) == 2) {
            if ((e & 0x80) && !ep_in) ep_in = e;
            if (!(e & 0x80) && !ep_out) ep_out = e;
        }
    }
    printf("endpoint out=0x%02x in=0x%02x\n", ep_out, ep_in);
    int r = libusb_claim_interface(h, 0);
    if (r) { fprintf(stderr, "claim fallito: %s\n", libusb_error_name(r)); return 1; }

    // system_config_8800d80
    uint32_t v;
    if (mem_read(0x40500000, &v)) return 1;
    uint8_t chip_id = (v >> 16) & 0xff; int mcu = ((v >> 25) & 1) == 0;
    printf("0x40500000=%08x  chip_id=0x%02x  mcu=%d  chip H=%d\n", v, chip_id, mcu, (chip_id & 0xC0) == 0xC0);
    if (mcu) {
        if (mem_read(0x40100020, &v) || mem_write(0x40100020, v | 1)) return 1;
    }
    uint8_t rev = chip_id & 0x3f;
    if (rev != 0x3 && rev != 0x7) { fprintf(stderr, "revisione chip 0x%x non prevista (attese U02/U03): mi fermo\n", rev); return 1; }

    // patch table: "AICBT_PT_TAG" + voci {nome[16], tipo, len, len*2 word}
    long ptsize; uint8_t *pt = load_file(dir, "fw_patch_table_8800d80_u02.bin", &ptsize); if (!pt) return 1;
    if (memcmp(pt, "AICBT_PT_TAG", 12)) { fprintf(stderr, "patch table non valida\n"); return 1; }
    struct ent { uint32_t type, len; uint32_t *data; } ents[64]; int ne = 0;
    for (long p = 16; p < ptsize && ne < 64; ) {
        p += 16; uint32_t type = le32r(pt + p); uint32_t len = le32r(pt + p + 4); p += 8;
        ents[ne].type = type; ents[ne].len = (type >= 1000) ? 0 : len; ents[ne].data = (uint32_t *)(pt + p);
        if (type < 1000) p += len * 8;
        ne++;
    }
    uint32_t addr_adid = ADID_ADDR_U02, addr_patch = PATCH_ADDR_U02, ext_nb = 0; uint32_t *ext = NULL;
    if (ne && ents[0].type == 0) { // AICBT_PT_INF: sovrascrive gli indirizzi e limita la voce a 4 coppie
        uint32_t *d = ents[0].data; uint32_t len = ents[0].len, info = len > 4 ? 4 : len, cp = len > 4 ? 5 : len;
        if (cp >= 1) addr_adid = d[1];
        if (cp >= 2) addr_patch = d[3];
        if (cp >= 5) { ext_nb = d[9]; ext = d + cp * 2; }
        ents[0].len = info;
    }
    printf("addr_adid 0x%x  addr_patch 0x%x  ext patch %u\n", addr_adid, addr_patch, ext_nb);

    if (upload(dir, "fw_adid_8800d80_u02.bin", addr_adid)) return 1;
    if (upload(dir, "fw_patch_8800d80_u02.bin", addr_patch)) return 1;
    for (uint32_t i = 0; i < ext_nb; i++) {
        char name[64]; snprintf(name, sizeof name, "fw_patch_8800d80_u02_ext%u.bin", ext[i * 2]);
        if (upload(dir, name, ext[i * 2 + 1])) return 1;
    }
    // patch table: scrive le coppie (indirizzo, valore); la voce BTMODE va riempita coi default D80
    for (int e = 0; e < ne; e++) {
        uint32_t *d = ents[e].data;
        if (ents[e].type == 3) { // AICBT_PT_BTMODE
            d[1] = 1; d[3] = 0xffffffff; d[5] = 0;          // hwinfo<0, hwinfo=-1, cpmode work
            d[7] = 5; d[9] = 1; d[11] = 1500000; d[13] = 1;  // BT only coant, porta MB, 1.5M, flow ctrl
            d[15] = 0; d[17] = 0x6F2F;                      // lpm off, potenza tx
        }
        if (ents[e].type == 6) continue; // versione patch, solo testo
        for (uint32_t i = 0; i < ents[e].len; i++)
            if (mem_write(d[i * 2], d[i * 2 + 1])) return 1;
        if (ents[e].type == 4) usleep(100000); // PWRON
    }
    printf("patch table caricata (%d voci)\n", ne);

    const char *fw = ((chip_id & 0xC0) == 0xC0) ? "fmacfw_8800d80_h_u02.bin" : "fmacfw_8800d80_u02.bin";
    if (upload(dir, fw, RAM_FMAC_FW_ADDR_U02)) return 1;

    // aicwf_patch_config_8800d80
    uint32_t rd_patch_addr = RAM_FMAC_FW_ADDR_U02 + 0x198, config_base, str_base, start_addr = 0x001D7000;
    if (mem_read(rd_patch_addr, &config_base) || mem_read(rd_patch_addr + 8, &str_base)) return 1;
    uint32_t ver; if (mem_read(RAM_FMAC_FW_ADDR_U02 + 0x1C, &ver)) return 1;
    printf("config_base %x  patch_str_base %x  versione fw %08x\n", config_base, str_base, ver);
    if (ver > 0x06090100) { if (mem_read(rd_patch_addr + 12, &start_addr)) return 1; }
    static const uint32_t tbl[][2] = { {0x00b4, 0xf3010000}, {0x0170, 0x0001000A}, {0x0188, 0x1} };
    uint32_t cnt = 3;
    // offset nella struct aic_patch_t: magic 0, pair_start 4, magic2 8, pair_count 12, block_size 48..60
    if (mem_write(str_base + 0, 0x48435450) || mem_write(str_base + 8, 0x50544348) ||
        mem_write(str_base + 4, start_addr) || mem_write(str_base + 12, cnt)) return 1;
    for (uint32_t i = 0; i < cnt; i++)
        if (mem_write(start_addr + 8 * i, tbl[i][0] + config_base) || mem_write(start_addr + 8 * i + 4, tbl[i][1])) return 1;
    for (int i = 0; i < 4; i++) if (mem_write(str_base + 48 + 4 * i, 0)) return 1;
    printf("patch config scritto\n");

    // avvio del firmware: nessuna conferma, il chip si riavvia
    uint8_t p[8]; le32w(p, RAM_FMAC_FW_ADDR_U02); le32w(p + 4, 1);
    send_msg(DBG_START_APP_REQ, p, 8);
    printf("firmware avviato: la chiavetta dovrebbe ricomparire come a69c:8d81\n");
    libusb_release_interface(h, 0); libusb_close(h); libusb_exit(ctx);
    return 0;
}
