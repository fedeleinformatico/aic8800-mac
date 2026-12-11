#ifndef WPA_H
#define WPA_H
#include <stdint.h>

struct wpa_sm {
    uint8_t pmk[32], aa[6], spa[6];
    uint8_t anonce[32], snonce[32];
    uint8_t ptk[48];              // KCK 0-15, KEK 16-31, TK 32-47
    int ptk_set;
    uint8_t replay[8]; int have_replay;
    uint8_t gtk[32]; int gtk_len, gtk_idx, gtk_set;
    uint8_t igtk[16]; int igtk_idx, igtk_set;   // solo con PMF (WPA3)
    uint8_t rsn_ie[64]; int rsn_len;  // deve coincidere con quello mandato nell'associazione
    int akm;                          // 2 = PSK (WPA2), 8 = SAE (WPA3): cambiano KDF e MIC
};

enum { WPA_IGNORED, WPA_ERROR, WPA_REPLY, WPA_REPLY_INSTALL, WPA_REPLY_GTK };

int  wpa_pmk(const char *pass, const uint8_t *ssid, int ssid_len, uint8_t pmk[32]);
void wpa_init(struct wpa_sm *s, const uint8_t pmk[32], const uint8_t aa[6], const uint8_t spa[6], const uint8_t *rsn_ie, int rsn_len);
// f = payload EAPOL (dopo l'ethertype 888e). Se serve una risposta la scrive in reply.
// WPA_REPLY_INSTALL: dopo aver mandato la risposta installare TK (ptk+32) e GTK e aprire la porta.
int  wpa_rx_eapol(struct wpa_sm *s, const uint8_t *f, int len, uint8_t *reply, int *rlen);
int  wpa_rsn_ie(uint8_t *out);
int  wpa_rsn_ie_sae(uint8_t *out);   // WPA3-only: AKM SAE, PMF obbligatorio

#endif
