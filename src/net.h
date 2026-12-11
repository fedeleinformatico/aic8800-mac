#ifndef NET_H
#define NET_H
#include <stdint.h>

typedef void (*net_tx_fn)(const uint8_t *eth_frame, int len);

void net_init(const uint8_t mac[6], net_tx_fn tx);   // tx: manda un frame Ethernet alla chiavetta
int  net_open_utun(void);                            // richiede root
const char *net_ifname(void);
int  net_fd(void);
void net_start_dhcp(void);
void net_rx_eth(const uint8_t *frame, int len);      // frame Ethernet ricevuto (non EAPOL)
void net_poll(void);                                 // legge da utun e trasmette
void net_tick(void);                                 // timer DHCP



extern int net_conflict_flag;   // la rete coincide con quella di un'altra interfaccia del Mac
#endif
