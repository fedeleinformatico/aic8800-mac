// Ponte tra la chiavetta (frame Ethernet) e macOS (interfaccia utun, solo IP).
//
// utun è un'interfaccia di livello 3: macOS le passa pacchetti IP, non frame Ethernet.
// Quindi qui facciamo noi quello che farebbe lo stack: ARP (risolvere e rispondere),
// incapsulare/decapsulare Ethernet e prendere l'indirizzo con un client DHCP minimo.
// Si instrada solo la sottorete della seconda rete: internet resta sull'interfaccia
// principale del Mac (hotspot), non tocchiamo la route di default.

#include "net.h"
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#include <net/if_utun.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <ifaddrs.h>

static int ufd = -1;
static char uname_[32];
static uint8_t mymac[6];
static net_tx_fn txfn;

static uint32_t my_ip, netmask, gw_ip, dhcp_server, lease_s;   // network byte order
static uint32_t xid; static int dhcp_state; static double dhcp_next, lease_renew;
static uint32_t offered_ip;
enum { D_IDLE, D_DISCOVER, D_REQUEST, D_BOUND };

struct arp_ent { uint32_t ip; uint8_t mac[6]; double t; };
static struct arp_ent arp[64]; static int narp;
// pacchetto in attesa di risoluzione ARP (uno solo: basta per il primo ping)
static uint8_t pend[2048]; static int pend_len; static uint32_t pend_ip;

static double now(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

static uint16_t csum(const void *d, int len, uint32_t sum){
    const uint8_t *p = d;
    for (; len > 1; len -= 2, p += 2) sum += p[0] << 8 | p[1];
    if (len) sum += p[0] << 8;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return ~sum;
}

int net_open_utun(void){
    ufd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (ufd < 0) { perror("socket utun (serve sudo)"); return -1; }
    struct ctl_info ci = {0}; strncpy(ci.ctl_name, UTUN_CONTROL_NAME, sizeof ci.ctl_name);
    if (ioctl(ufd, CTLIOCGINFO, &ci) < 0) { perror("CTLIOCGINFO"); return -1; }
    struct sockaddr_ctl sc = { .sc_len = sizeof sc, .sc_family = AF_SYSTEM, .ss_sysaddr = AF_SYS_CONTROL, .sc_id = ci.ctl_id, .sc_unit = 0 };
    if (connect(ufd, (struct sockaddr *)&sc, sizeof sc) < 0) { perror("connect utun (serve sudo)"); return -1; }
    socklen_t l = sizeof uname_;
    getsockopt(ufd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, uname_, &l);
    fcntl(ufd, F_SETFL, O_NONBLOCK);
    printf("interfaccia creata: %s\n", uname_);
    return ufd;
}

const char *net_ifname(void){ return uname_; }

static void arp_learn(uint32_t ip, const uint8_t *mac){
    for (int i = 0; i < narp; i++) if (arp[i].ip == ip) { memcpy(arp[i].mac, mac, 6); arp[i].t = now(); return; }
    int i = narp < 64 ? narp++ : 0;
    arp[i].ip = ip; memcpy(arp[i].mac, mac, 6); arp[i].t = now();
}
static const uint8_t *arp_lookup(uint32_t ip){
    for (int i = 0; i < narp; i++) if (arp[i].ip == ip) return arp[i].mac;
    return NULL;
}

static void send_eth(const uint8_t *dst, uint16_t type, const uint8_t *payload, int len){
    uint8_t f[2048]; if (len > 2000) return;
    memcpy(f, dst, 6); memcpy(f + 6, mymac, 6); f[12] = type >> 8; f[13] = type;
    memcpy(f + 14, payload, len);
    txfn(f, 14 + len);
}

static void arp_send(uint16_t op, const uint8_t *tmac, uint32_t tip){
    static const uint8_t bc[6] = {0xff,0xff,0xff,0xff,0xff,0xff}, zero[6] = {0};
    uint8_t a[28] = {0, 1, 8, 0, 6, 4, 0, op};
    memcpy(a + 8, mymac, 6); memcpy(a + 14, &my_ip, 4);
    memcpy(a + 18, op == 1 ? zero : tmac, 6); memcpy(a + 24, &tip, 4);
    send_eth(op == 1 ? bc : tmac, 0x0806, a, 28);
}

// ---- DHCP ----
static void dhcp_send(int type){
    uint8_t p[300 + 28]; memset(p, 0, sizeof p);
    uint8_t *ip = p, *udp = p + 20, *d = p + 28;
    d[0] = 1; d[1] = 1; d[2] = 6; memcpy(d + 4, &xid, 4); d[10] = 0x80;  // flag broadcast: non abbiamo ancora un IP
    memcpy(d + 28, mymac, 6);
    d[236] = 99; d[237] = 130; d[238] = 83; d[239] = 99;
    int o = 240;
    d[o++] = 53; d[o++] = 1; d[o++] = type;
    if (type == 3) {
        d[o++] = 50; d[o++] = 4; memcpy(d + o, &offered_ip, 4); o += 4;
        d[o++] = 54; d[o++] = 4; memcpy(d + o, &dhcp_server, 4); o += 4;
    }
    d[o++] = 55; d[o++] = 3; d[o++] = 1; d[o++] = 3; d[o++] = 51;   // chiede netmask, router, lease
    d[o++] = 12; d[o++] = 9; memcpy(d + o, "aic-wifi6", 9); o += 9;
    d[o++] = 255;
    int dlen = o < 300 ? 300 : o;
    int ulen = 8 + dlen, tlen = 20 + ulen;
    ip[0] = 0x45; ip[2] = tlen >> 8; ip[3] = tlen; ip[8] = 64; ip[9] = 17;
    memset(ip + 16, 0xff, 4);
    uint16_t c = csum(ip, 20, 0); ip[10] = c >> 8; ip[11] = c;
    udp[0] = 0; udp[1] = 68; udp[2] = 0; udp[3] = 67; udp[4] = ulen >> 8; udp[5] = ulen;  // checksum UDP 0 = assente
    static const uint8_t bc[6] = {0xff,0xff,0xff,0xff,0xff,0xff};
    send_eth(bc, 0x0800, p, tlen);
}

void net_start_dhcp(void){
    arc4random_buf(&xid, 4); my_ip = 0; dhcp_state = D_DISCOVER; dhcp_next = 0;
}

int net_conflict_flag;

// Un'altra interfaccia del Mac è già su questa sottorete (es. lo stesso hotspot del Wi-Fi interno)?
// Configurare utun lì ruberebbe le route della connessione principale.
static const char *subnet_in_use(uint32_t ip, uint32_t mask){
    static char name[32]; struct ifaddrs *ifs, *i;
    if (getifaddrs(&ifs)) return NULL;
    const char *found = NULL;
    for (i = ifs; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_INET || !strncmp(i->ifa_name, "utun", 4)) continue;
        uint32_t a = ((struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr;
        if ((a & mask) == (ip & mask)) { strncpy(name, i->ifa_name, sizeof name - 1); found = name; break; }
    }
    freeifaddrs(ifs);
    return found;
}

static void configure_if(void){
    char a[16], g[16], cmd[256];
    struct in_addr x = { my_ip }; strcpy(a, inet_ntoa(x));
    const char *other = subnet_in_use(my_ip, netmask);
    if (other) {
        printf("DHCP: ottenuto %s, ma il Mac è già su questa rete tramite %s: non configuro l'interfaccia per non disturbare la connessione principale\n", a, other);
        net_conflict_flag = 1; return;
    }
    if (ufd < 0) { x.s_addr = gw_ip; printf("DHCP: ottenuto %s (gateway %s) — senza sudo non configuro l'interfaccia\n", a, inet_ntoa(x)); return; }
    x.s_addr = gw_ip ? gw_ip : my_ip; strcpy(g, inet_ntoa(x));
    uint32_t net = my_ip & netmask; x.s_addr = net; char n[16]; strcpy(n, inet_ntoa(x));
    x.s_addr = netmask; char m[16]; strcpy(m, inet_ntoa(x));
    snprintf(cmd, sizeof cmd, "ifconfig %s inet %s %s mtu 1500 up", uname_, a, g); system(cmd);
    snprintf(cmd, sizeof cmd, "route -q -n add -net %s -netmask %s -interface %s", n, m, uname_); system(cmd);
    printf("rete configurata: %s su %s (sottorete %s/%s, gateway %s). Internet resta sull'interfaccia principale.\n", a, uname_, n, m, g);
}

static void dhcp_rx(const uint8_t *d, int len){
    if (len < 240 || d[0] != 2 || memcmp(d + 4, &xid, 4)) return;
    int type = 0; uint32_t sid = 0, mask = 0, rt = 0, lease = 3600;
    for (int o = 240; o + 2 <= len && d[o] != 255; ) {
        if (d[o] == 0) { o++; continue; }
        int t = d[o], l = d[o + 1]; const uint8_t *v = d + o + 2; if (o + 2 + l > len) break;
        if (t == 53) type = v[0];
        if (t == 54 && l == 4) memcpy(&sid, v, 4);
        if (t == 1 && l == 4) memcpy(&mask, v, 4);
        if (t == 3 && l >= 4) memcpy(&rt, v, 4);
        if (t == 51 && l == 4) lease = v[0] << 24 | v[1] << 16 | v[2] << 8 | v[3];
        o += 2 + l;
    }
    if (type == 2 && dhcp_state == D_DISCOVER) {
        memcpy(&offered_ip, d + 16, 4); dhcp_server = sid; dhcp_state = D_REQUEST; dhcp_next = 0;
        struct in_addr x = { offered_ip }; printf("DHCP: offerto %s\n", inet_ntoa(x));
    } else if (type == 5 && dhcp_state >= D_REQUEST) {
        int first = dhcp_state != D_BOUND;
        my_ip = offered_ip; netmask = mask ? mask : htonl(0xffffff00); gw_ip = rt; lease_s = lease;
        dhcp_state = D_BOUND; lease_renew = now() + lease / 2.0;
        if (first) configure_if();
        // annuncio ARP: il gateway impara subito il nostro MAC
        arp_send(1, NULL, gw_ip ? gw_ip : my_ip);
    } else if (type == 6) { printf("DHCP: rifiutato, riprovo\n"); net_start_dhcp(); }
}

// ---- RX dalla chiavetta: frame Ethernet ----
void net_rx_eth(const uint8_t *f, int len){
    if (len < 14) return;
    uint16_t type = f[12] << 8 | f[13]; const uint8_t *p = f + 14; int pl = len - 14;
    if (type == 0x0806 && pl >= 28) {
        uint32_t sip, tip; memcpy(&sip, p + 14, 4); memcpy(&tip, p + 24, 4);
        if (sip) arp_learn(sip, p + 8);
        if (p[7] == 1 && my_ip && tip == my_ip) arp_send(2, p + 8, sip);
        if (pend_len && sip == pend_ip) { send_eth(p + 8, 0x0800, pend, pend_len); pend_len = 0; }
        return;
    }
    if (type != 0x0800 || pl < 20) return;
    int ihl = (p[0] & 15) * 4, tot = p[2] << 8 | p[3]; if (tot > pl) tot = pl;
    if (p[9] == 17 && tot >= ihl + 8 && p[ihl + 2] == 0 && p[ihl + 3] == 68) { dhcp_rx(p + ihl + 8, tot - ihl - 8); return; }
    if (!my_ip) return;
    uint32_t sip; memcpy(&sip, p + 12, 4);
    if ((sip & netmask) == (my_ip & netmask)) arp_learn(sip, f + 6);
    // verso macOS: header utun di 4 byte con la famiglia di indirizzi
    uint8_t out[2048]; out[0] = out[1] = out[2] = 0; out[3] = AF_INET;
    memcpy(out + 4, p, tot); write(ufd, out, tot + 4);
}

// ---- TX da macOS: pacchetti IP letti da utun ----
void net_poll(void){
    uint8_t b[2048];
    for (;;) {
        int n = read(ufd, b, sizeof b);
        if (n <= 4) break;
        if (b[3] != AF_INET || !my_ip) continue;     // solo IPv4 per ora
        const uint8_t *ip = b + 4; int len = n - 4;
        uint32_t dst; memcpy(&dst, ip + 16, 4);
        uint32_t hop = ((dst & netmask) == (my_ip & netmask) || !gw_ip) ? dst : gw_ip;
        static const uint8_t bc[6] = {0xff,0xff,0xff,0xff,0xff,0xff};
        if (dst == (my_ip | ~netmask) || dst == 0xffffffff) { send_eth(bc, 0x0800, ip, len); continue; }
        const uint8_t *mac = arp_lookup(hop);
        if (mac) send_eth(mac, 0x0800, ip, len);
        else { memcpy(pend, ip, len); pend_len = len; pend_ip = hop; arp_send(1, NULL, hop); }
    }
}

void net_tick(void){
    double t = now();
    if ((dhcp_state == D_DISCOVER || dhcp_state == D_REQUEST) && t >= dhcp_next) {
        dhcp_send(dhcp_state == D_DISCOVER ? 1 : 3); dhcp_next = t + 3;
    }
    if (dhcp_state == D_BOUND && t >= lease_renew) { dhcp_state = D_REQUEST; dhcp_next = 0; }
}

void net_init(const uint8_t mac[6], net_tx_fn tx){ memcpy(mymac, mac, 6); txfn = tx; }
int net_fd(void){ return ufd; }
