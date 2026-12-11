# Protocollo host ↔ firmware AIC8800D80 (D81) su USB — connessione WPA2-PSK e dati

Seconda parte di `docs/protocollo_fdrv.md` (framing, init, scansione: lì le
convenzioni). Riferimenti `file:riga` relativi a
`riferimento/aic8800d80/drivers/aic8800/aic8800_fdrv/`.

Contesto: niente wpa_supplicant; l'handshake a 4 vie lo fa l'host. Il driver Linux
è un fullmac "supplicant in host": il firmware fa autenticazione Open e
associazione, l'host fa l'EAPOL e installa le chiavi con messaggi espliciti. Non
esiste un percorso di offload del 4-way in questo driver (nessun
`set_rekey_data`, nessun `tx_control_port`: `grep` vuoto in tutto il sorgente).

Offset e ID calcolati come nella prima parte, compilando gli header con le `-D` del
Makefile (programma di prova non incluso nel repository). Tutto little-endian, strutture non `packed`, padding a zero.

## 0. Sequenza completa in breve

Dopo init + `MM_START_REQ` + `MM_SET_COEX_REQ` + `MM_ADD_IF_REQ` (prima parte §3-4):

| # | Direzione | Cosa | ID |
|---|---|---|---|
| 1 | → FW (EP 0x02) | `SM_CONNECT_REQ` (SSID, BSSID, canale, flag, RSN IE) | 0x1800 |
| 2 | ← FW | `SM_CONNECT_CFM` `status = 0` (richiesta accettata) | 0x1801 |
| 3 | ← FW | (tipico) `MM_CHANNEL_SWITCH_IND` sul contesto di canale della connessione | 0x0044 |
| 4 | ← FW | `SM_CONNECT_IND` `status_code = 0`, `ap_idx` = indice STA dell'AP | 0x1802 |
| 5 | ← AP (EP 0x81, dati) | EAPOL 1/4 | frame dati, ethertype 0x888E |
| 6 | → AP (EP 0x01, dati) | EAPOL 2/4 (in chiaro), con richiesta di conferma TX | |
| 7 | ← AP | EAPOL 3/4 | |
| 8 | → AP | EAPOL 4/4 (in chiaro), con richiesta di conferma TX | |
| 9 | ← FW | conferma TX tipo 0x12 del 4/4 (consigliato aspettarla) | |
| 10 | → FW | `MM_KEY_ADD_REQ` pairwise (TK) → `MM_KEY_ADD_CFM` | 0x0024 / 0x0025 |
| 11 | → FW | `MM_KEY_ADD_REQ` group (GTK) → `MM_KEY_ADD_CFM` | 0x0024 / 0x0025 |
| 12 | → FW | `ME_SET_CONTROL_PORT_REQ` open = 1 → CFM | 0x1404 / 0x1405 |
| 13 | ↔ | dati (EP 0x01 TX, EP 0x81 RX) | |

L'ordine 8 → 10 → 11 → 12 è quello di wpa_supplicant (invio 4/4, poi PTK, poi GTK,
poi porta autorizzata tramite `NL80211_CMD_SET_STATION` con flag AUTHORIZED, che qui
diventa `ME_SET_CONTROL_PORT_REQ`, `rwnx_main.c:4151-4154`). L'ordine interno di
wpa_supplicant è conoscenza generale, non viene da questo repo.

## 1. `SM_CONNECT_REQ` (0x1800, dest 6 = `TASK_SM`, src 100)

Costruito in `rwnx_send_sm_connect_req` (`rwnx_msg_tx.c:3712-3846`), chiamato da
`rwnx_cfg80211_connect` (`rwnx_main.c:3218-3342`). Prima di esso il driver **non
manda altri messaggi** per WPA2-PSK: l'unico pre-messaggio è l'installazione della
chiave WEP per Shared Key (`rwnx_main.c:3282-3301`). `set_power_mgmt` è disattivato
(`rwnx_main.c:4708-4735`, tutto in `#if 0`), quindi niente `ME_SET_PS_MODE_REQ`.

`struct sm_connect_req` (`lmac_msg.h:2601-2628`), P = **320**, trasferimento 336 byte.

| Off | Dim | Campo | Come lo riempie il driver | Valore per WPA2-PSK CCMP |
|---|---|---|---|---|
| 0 | 33 | `ssid` (`length` u8 + `array[32]`) | `rwnx_msg_tx.c:3784-3786` | lunghezza + byte SSID |
| 33 | 1 | padding | | 0 |
| 34 | 6 | `bssid` | `sme->bssid` oppure ff×6 (`rwnx_msg_tx.c:3772-3775`) | BSSID dalla scansione (byte grezzi) |
| 40 | 6 | `chan` (`mac_chan_def`: freq u16, band u8, flags u8, tx_power s8, pad) | `rwnx_msg_tx.c:3777-3783` | freq del BSS, band 0/1, flags 0, **tx_power 0** (il driver non lo imposta) |
| 46 | 2 | padding | | 0 |
| 48 | 4 | `flags` | `rwnx_msg_tx.c:3748-3769, 3788` | **0x00000009** (vedi sotto) |
| 52 | 2 | `ctrl_port_ethertype` | `sme->crypto.control_port_ethertype` (`rwnx_msg_tx.c:3770`), "in network endianness" (`lmac_msg.h:2611`) | byte **88 8E** (cioè u16 LE 0x8E88) |
| 54 | 2 | `ie_len` | `sme->ie_len` (`rwnx_msg_tx.c:3793`) | 22 (solo RSN IE) |
| 56 | 2 | `listen_interval` | `rwnx_mod_params.listen_itv` = 0 (`rwnx_msg_tx.c:3794`; `rwnx_mod_params.c:62`) | 0 (il FW usa il suo default: da verificare) |
| 58 | 1 | `dont_wait_bcmc` | `!listen_bcmc` = 0 (`rwnx_msg_tx.c:3795`; `rwnx_mod_params.c:63`) | 0 |
| 59 | 1 | `auth_type` | `WLAN_AUTH_OPEN` per AUTOMATIC/OPEN (`rwnx_msg_tx.c:3797-3811`) | **0** |
| 60 | 1 | `uapsd_queues` | `rwnx_mod_params.uapsd_queues` (`rwnx_msg_tx.c:3814`) = `IEEE80211_WMM_IE_STA_QOSINFO_AC_VO` (`rwnx_mod_params.c:69`) | 0x01 (bit0 = VO; vedi `lmac_msg.h:2621`) |
| 61 | 1 | `vif_idx` | `rwnx_vif->vif_index` (`rwnx_msg_tx.c:3776`) | `inst_nbr` di `MM_ADD_IF_CFM` |
| 62 | 2 | padding | | 0 |
| 64 | 256 | `ie_buf` (u32[64]) | copia di `sme->ie` (`rwnx_msg_tx.c:3789-3792`; errore se > 256) | RSN IE, poi zeri |

**Valori di `flags`** (`enum mac_connection_flags`, `lmac_mac.h:449-463`):

| Bit | Valore | Nome | Quando lo mette il driver |
|---|---|---|---|
| 0 | 0x01 | `CONTROL_PORT_HOST` | `sme->crypto.control_port` (`rwnx_msg_tx.c:3754-3755`) |
| 1 | 0x02 | `CONTROL_PORT_NO_ENC` | `sme->crypto.control_port_no_encrypt` (`rwnx_msg_tx.c:3757-3758`) |
| 2 | 0x04 | `DISABLE_HT` | pairwise WEP o **TKIP** (`rwnx_msg_tx.c:3748-3752`) |
| 3 | 0x08 | `WPA_WPA2_IN_USE` | gruppo non WEP (`use_pairwise_key`, `rwnx_msg_tx.c:117-124, 3760-3761`) |
| 4 | 0x10 | `MFP_IN_USE` | solo se `sme->mfp == NL80211_MFP_REQUIRED` (`rwnx_msg_tx.c:3763-3766`) |
| 5 | 0x20 | `REASSOCIATION` | se c'è già un AP associato (`rwnx_vif->sta.ap`, `rwnx_msg_tx.c:3767-3768`) |

Raccomandazione per il tuo caso: **`CONTROL_PORT_HOST | WPA_WPA2_IN_USE` = 0x09**.
- `CONTROL_PORT_HOST` dice al FW che la porta 802.1X la governa l'host (si apre con
  `ME_SET_CONTROL_PORT_REQ`, §3.3). Che cosa faccia esattamente il FW con la porta
  chiusa (scarta i dati non-EAPOL in TX? in RX?) non risulta dal codice host:
  **da verificare**.
- `CONTROL_PORT_NO_ENC` ("control port frame shall be sent unencrypted",
  `lmac_mac.h:453`) farebbe uscire in chiaro anche gli EAPOL successivi (rekey GTK),
  che dopo l'installazione della PTK lo standard vuole cifrati: meglio **non**
  metterlo. Se wpa_supplicant lo imposti o no dipende dalla versione:
  **da verificare**.
- Niente MFP: WPA2-PSK senza PMF.

**RSN IE da mettere in `ie_buf`** (WPA2-PSK, CCMP pairwise e gruppo, senza PMF),
22 byte, formato standard IEEE 802.11 §9.4.2.24:

```
30 14            Element ID 48, lunghezza 20
01 00            versione 1
00 0F AC 04      group cipher suite: CCMP-128
01 00            pairwise count = 1
00 0F AC 04      pairwise: CCMP-128
01 00            AKM count = 1
00 0F AC 02      AKM: PSK
00 00            RSN capabilities (niente MFP, niente pre-auth)
```

- Se l'AP annuncia come gruppo TKIP (reti miste), il group suite deve essere
  `00 0F AC 02` e la GTK sarà TKIP (cipher 1, 32 byte di chiave): il driver non
  cambia `flags` in base al gruppo, solo al pairwise.
- Lo **stesso identico RSN IE** va nel Key Data dell'EAPOL 2/4. Per sicurezza
  prendilo da `assoc_ie_buf` di `SM_CONNECT_IND` (contiene gli IE della Association
  Request realmente trasmessa, §2.2): così vedi anche se il FW ne ha aggiunto/
  modificato qualcosa (**da verificare** la prima volta).
- Rates, HT/VHT/HE capabilities, WMM li aggiunge il FW (il driver passa solo
  `sme->ie`); le capability vengono da `ME_CONFIG_REQ`.

Se `chan.freq = 0xFFFF` (nessun canale) il FW dovrebbe cercare il BSS da solo
(`lmac_msg.h:2607`): meglio passare sempre il canale della scansione.

## 2. Risposte alla connessione

### 2.1 `SM_CONNECT_CFM` (0x1801)

`struct sm_connect_cfm` (1 byte, `lmac_msg.h:2631-2637`): `status`. Interpretazione
in `rwnx_main.c:3324-3339`: 0 `CO_OK` → la procedura parte e seguirà
`SM_CONNECT_IND`; 8 `CO_BUSY`; 9 `CO_OP_IN_PROGRESS`; altro = errore (codici in
`lmac_msg.h:92-104`). Timeout CFM standard 4 s.

### 2.2 `SM_CONNECT_IND` (0x1802)

`struct sm_connect_ind` (`lmac_msg.h:2641-2675`), **P = 852**, pacchetto USB da 868
byte (sta nei 2048 dell'EP 0x82).

| Off | Dim | Campo | Uso |
|---|---|---|---|
| 0 | 2 | `status_code` | codice di stato 802.11 (0 = associato) |
| 2 | 6 | `bssid` | |
| 8 | 1 | `roamed` | 1 = roaming interno del FW |
| 9 | 1 | `vif_idx` | |
| 10 | 1 | **`ap_idx`** | indice STA dell'AP: serve per chiave pairwise, porta, `staid` in TX |
| 11 | 1 | `ch_idx` | contesto di canale (vedi §2.3) |
| 12 | 1 | `qos` | AP con WMM: decide `tid` in TX (§4) |
| 13 | 1 | `acm` | bit ACM per AC |
| 14 | 2 | `assoc_req_ie_len` | |
| 16 | 2 | `assoc_rsp_ie_len` | |
| 18 | 2 | padding | |
| 20 | 800 | `assoc_ie_buf` | IE della Assoc Request seguiti da quelli della Assoc Response (`rwnx_msg_rx.c:939-940`) |
| 820 | 2 | `aid` | |
| 822 | 1 | `band` | |
| 824 | 2 | `center_freq` | primario |
| 826 | 1 | `width` | `PHY_CHNL_BW_*` (`lmac_mac.h:82-96`) |
| 828 | 4 | `center_freq1` | |
| 832 | 4 | `center_freq2` | |
| 836 | 16 | `ac_param[4]` | parametri EDCA |

Cosa fa il driver (`rwnx_rx_sm_connect_ind`, `rwnx_msg_rx.c:914-1152`), tutto lato
host, **nessun messaggio al FW**:
- con `status_code == 0`: crea la voce STA `sta_table[ap_idx]` con `qos`, `acm`,
  `aid`, banda/frequenze (`rwnx_msg_rx.c:949-969`); collega la VIF al contesto
  `ch_idx` (`rwnx_msg_rx.c:971-979`); inizializza le code TX della STA, **ferme se
  `ch_idx` non è il contesto corrente** (`rwnx_msg_rx.c:981-987`); chiama
  `cfg80211_connect_result` e accende la carrier (`rwnx_msg_rx.c:1076-1092,
  1140-1143`);
- con `status_code != 0`: torna DISCONNECTED (`rwnx_msg_rx.c:1053-1061,
  1081-1090`).

Il 4-way parte solo dopo, quando l'AP manda l'EAPOL 1/4.

### 2.3 Contesto di canale e blocco della TX

Il driver tiene le code TX ferme (`RWNX_TXQ_STOP_CHAN`) finché il contesto `ch_idx`
non è quello corrente; il contesto corrente lo aggiorna `MM_CHANNEL_SWITCH_IND`
(0x0044, `struct mm_channel_switch_ind`: `chan_index` u8 @0, `roc` @1, `vif_index`
@2, `roc_tdls` @3, `lmac_msg.h:992-1002`; handler `rwnx_msg_rx.c:90-149`, che fa
`cur_chanctx = chan_idx` a riga 149 e riavvia le code delle VIF con quel
`ch_index` a 113-117). In pratica il FW manda lo switch quando si sintonizza per
autenticarsi, quindi di norma arriva **prima** di `SM_CONNECT_IND` e la TX parte
subito. Nel tuo driver: annota l'ultimo `chan_index` ricevuto e non trasmettere
dati finché non coincide con `ch_idx` (prudente; che il FW scarti la TX fuori
contesto è **da verificare**). `MM_CHANNEL_PRE_SWITCH_IND` (0x0045) segnala il
contrario (uscita dal canale, rilevante solo con più VIF/MCC).

### 2.4 Disconnessione: `SM_DISCONNECT_REQ` / `SM_DISCONNECT_IND`

**`SM_DISCONNECT_REQ`** (0x1803, dest 6), `rwnx_msg_tx.c:3848-3868`;
`struct sm_disconnect_req` (P = 4, `lmac_msg.h:2678-2684`): `reason_code` u16 @0,
`vif_idx` @2, padding @3. CFM `SM_DISCONNECT_CFM` 0x1804 (nessun parametro letto).
`rwnx_close` usa `reason_code = 3` (deauth: STA in uscita, `rwnx_main.c:1606`) e poi
**aspetta** che lo stato esca da DISCONNECTING (`rwnx_main.c:1604-1612`), cosa che
avviene solo nell'handler di `SM_DISCONNECT_IND`: quindi dopo la REQ arriva anche
l'IND (dedotto dal codice).

**`SM_DISCONNECT_IND`** (0x1805): `struct sm_disconnect_ind` (6 byte,
`lmac_msg.h:2695-2704`): `reason_code` u16 @0, `vif_idx` @2, `ft_over_ds` @3,
`reassoc` @4. Arriva anche spontaneamente (deauth/disassoc dell'AP, perdita del
beacon: `MM_CONNECTION_LOSS_IND` 0x0043 esiste nell'enum ma non ha handler, quindi
la perdita di link arriva di fatto come `SM_DISCONNECT_IND`; **da verificare**).
Handler `rwnx_msg_rx.c:1185-1286`: se già disconnesso la ignora (1200-1203); stacca
il BSS da cfg80211, `cfg80211_disconnected`, ferma code e carrier (1232-1239);
butta lo stato di riordino RX della STA (1246-1265); deinizializza le code TX e
invalida `sta_table[ap_idx]` (1270-1276); stato DISCONNECTED (1281-1283). **Nessun
messaggio al FW**, nemmeno `MM_KEY_DEL_REQ`.

## 3. Chiavi e porta

### 3.1 `MM_KEY_ADD_REQ` (0x0024, dest 0) → `MM_KEY_ADD_CFM` (0x0025)

`rwnx_cfg80211_add_key` (`rwnx_main.c:2965-3088`) → `rwnx_send_key_add`
(`rwnx_msg_tx.c:735-774`). `struct mm_key_add_req` (`lmac_msg.h:844-860`), P = **44**:

| Off | Dim | Campo | Pairwise (PTK) | Group (GTK) | Fonte |
|---|---|---|---|---|---|
| 0 | 1 | `key_idx` | 0 (non impostato per le pairwise) | **KeyID della GTK** (dal KDE GTK dell'EAPOL 3/4, di solito 1 o 2) | `rwnx_msg_tx.c:750-757` |
| 1 | 1 | `sta_idx` | **`ap_idx`** da `SM_CONNECT_IND` | **0xFF** | `rwnx_main.c:3000-3013, 3073-3076` |
| 2 | 2 | padding | 0 | 0 | |
| 4 | 1 | `key.length` | 16 | 16 (CCMP) / 32 (TKIP) | `rwnx_msg_tx.c:760` |
| 5 | 3 | padding | 0 | 0 | `struct mac_sec_key`, `lmac_mac.h:311-317` |
| 8 | 32 | `key.array` | **TK** = PTK[32..47] (dopo KCK 16 e KEK 16) | GTK (16 byte per CCMP) | `rwnx_msg_tx.c:761` |
| 40 | 1 | `cipher_suite` | **2** `MAC_CIPHER_CCMP` | 2 (o 1 `MAC_CIPHER_TKIP`) | `rwnx_main.c:3016-3070`; `lmac_mac.h:148-178` |
| 41 | 1 | `inst_nbr` | `vif_idx` | `vif_idx` | `rwnx_msg_tx.c:759` |
| 42 | 1 | `spp` | 0 (mai impostato) | 0 | |
| 43 | 1 | `pairwise` | **1** | **0** | `rwnx_msg_tx.c:758` |

`cipher_suite` (`lmac_mac.h:148-178`): WEP40 0, TKIP 1, CCMP 2, WEP104 3, SMS4 4,
BIP-CMAC-128 5, GCMP-128 6, GCMP-256 7, CCMP-256 8, BIP-GMAC-128 9, BIP-GMAC-256 10,
BIP-CMAC-256 11.

CFM `struct mm_key_add_cfm` (2 byte, `lmac_msg.h:863-869`): `status` @0 (≠0 =
errore, `rwnx_main.c:3079-3082`), `hw_key_idx` @1 (da conservare: serve solo per
`MM_KEY_DEL_REQ`).

Note:
- Il driver **non passa il RSC/PN** (il `seq` della GTK in 3/4 viene ignorato: non
  c'è un campo nella struttura). Il controllo anti-replay lo gestisce il FW per conto
  suo: **da verificare** se parte da zero o dal primo frame ricevuto.
- Per TKIP la chiave è 32 byte (TK 16 + MIC Tx 8 + MIC Rx 8) nell'ordine di cfg80211;
  per CCMP 16.
- `MM_KEY_DEL_REQ` (0x0026, P = 1: `hw_key_idx`, `lmac_msg.h:872-876`;
  `rwnx_msg_tx.c:776-793`), CFM 0x0027. In station il driver la salta salvo durante
  una disconnessione chiesta dall'host (`key_flag`, `rwnx_main.c:3153-3154, 3380`).
  Per il rekey della GTK basta un nuovo `MM_KEY_ADD_REQ` group con il nuovo KeyID.

### 3.2 Quando installare la PTK: la trappola del 4/4

L'EAPOL 4/4 deve uscire **in chiaro**. Il TX dati è asincrono (EP 0x01), i comandi
vanno su un altro EP: se la `MM_KEY_ADD_REQ` pairwise arriva al FW prima che il 4/4
sia trasmesso, il FW potrebbe cifrarlo e l'AP lo scarterebbe. Il driver Linux non
fa niente di speciale (wpa_supplicant installa la chiave subito dopo l'invio), ma
richiede comunque una conferma di TX per ogni EAPOL (§4.4). Consiglio: manda il 4/4
con richiesta di conferma, aspetta il tipo 0x12 con `tx_done`/`acknowledged`, poi
installa la PTK (timeout di sicurezza ~200 ms, mia scelta).

### 3.3 `ME_SET_CONTROL_PORT_REQ` (0x1404, dest 5) → CFM 0x1405

`rwnx_msg_tx.c:3378-3396`; `struct me_set_control_port_req` (P = 2,
`lmac_msg.h:2031-2037`): `sta_idx` @0 = `ap_idx`, `control_port_open` @1 = 1.
Mandato **solo** da `rwnx_cfg80211_change_station` quando cfg80211 cambia il flag
AUTHORIZED (`rwnx_main.c:4151-4154`), cioè quando il supplicant dichiara la porta
autorizzata a fine handshake (dopo PTK e GTK). Per chiudere la porta: open = 0.

### 3.4 Altri messaggi dopo l'handshake

- Il driver Linux **non** manda altro per la sicurezza: niente GTK offload/rekey
  offload (nessuna implementazione), niente `ME_SET_PS_MODE_REQ`.
- **ARP offload** (facoltativo): dopo un DHCP ACK ricevuto, se la pairwise è CCMP il
  driver manda `MM_SET_ARPOFFLOAD_REQ` (0x0061, CFM 0x0062) con
  `struct mm_set_arpoffload_en_req` (P = 8, `lmac_msg.h:1233-1245`): `ipaddr` u32 @0
  (l'indirizzo così com'è nel pacchetto DHCP, cioè byte in ordine di rete),
  `enable` @4 = 1, `vif_idx` @5 (`rwnx_rx.c:1440-1475`; `rwnx_msg_tx.c:1044-1070`).
  Effetto: il FW risponde da solo alle ARP request per quell'IP (presumibile dal nome:
  **da verificare**). Non serve per far funzionare il link.

## 4. TX dati su EP 0x01

### 4.1 Come il driver costruisce un frame

`rwnx_start_xmit` (`rwnx_tx.c:1424-1624`) riceve un frame Ethernet, **toglie i 14
byte dell'header Ethernet** (`skb_pull(skb, 14)`, riga 1523) e mette DA, SA ed
ethertype nel descrittore (righe 1556-1558). `packet_len` = lunghezza del payload
dopo l'header Ethernet (righe 1538, 1588). LLC/SNAP e header 802.11 li costruisce
il FW a partire da `ethertype`.

`rwnx_tx_push` (`rwnx_tx.c:575-715`) completa `ac` e la richiesta di conferma, poi
`aicwf_usb_bus_txdata` (`aicwf_usb.c:1697-1868`) mette l'header USB.

### 4.2 Formato sul filo

```
off 0   header USB (4 byte)
off 4   struct txdesc_api = struct hostdesc (28 byte)
off 32  payload (= frame Ethernet senza i 14 byte di header), packet_len byte
        [+ padding a 4 solo se è richiesta la conferma]
```

**Header USB dati** (`aicwf_usb.c:1755-1758` con conferma, `1767-1772` senza):

| Off | Valore |
|---|---|
| 0 | `L & 0xFF` |
| 1 | `(L >> 8) & 0x0F` |
| 2 | **0x01** (dati) |
| 3 | 0x00 |

Attenzione: qui **L = lunghezza totale del trasferimento, header compreso**
(`skb->len` dopo il push dei 4 byte, `aicwf_usb.c:1767-1768`; `buf_len` che include
l'header, righe 1744-1755). Nei comandi invece il campo vale totale − 4.
- Frame con conferma (EAPOL): L e il trasferimento sono arrotondati a multipli di 4
  con zeri (`aicwf_usb.c:1749-1754`, `TX_ALIGNMENT` 4).
- Frame senza conferma: **nessun padding** (`aicwf_usb.c:1761-1783`).
- ZLP se il totale è multiplo di 512 (`aicwf_usb.c:1842-1844`; libusb su macOS: invio
  manuale come per i comandi).
- Lunghezza a 12 bit: massimo 4095 byte totali (con MTU 1500: 4 + 28 + 1500 = 1532).

**`struct hostdesc`** (`ipc_shared.h:131-173`, `txdesc_api` = solo `host`,
`ipc_shared.h:188-192`), 28 byte:

| Off | Dim | Campo | Valore in station | Fonte |
|---|---|---|---|---|
| 0 | 2 | `packet_len` | byte di payload (senza header Ethernet) | `rwnx_tx.c:1538, 1588` |
| 2 | 2 | `flags_ext` | 0 (mai impostato) | |
| 4 | 4 | `status_desc_addr` | EAPOL: `0x80000000 \| idx` (richiesta conferma); altri: 0 | `rwnx_tx.c:676-701` |
| 8 | 6 | `eth_dest_addr` | DA (BSSID per l'EAPOL, o la destinazione Ethernet: il FW la mette in addr3) | `rwnx_tx.c:1556` |
| 14 | 6 | `eth_src_addr` | SA = MAC della tua VIF | `rwnx_tx.c:1557` |
| 20 | 2 | `ethertype` | byte in ordine di rete: **88 8E** per EAPOL, 08 00 IPv4, 08 06 ARP | `rwnx_tx.c:1558, 676` |
| 22 | 1 | `ac` | coda HW = 1 (`RWNX_HWQ_BE`) per tid 0; vedi sotto | `rwnx_tx.c:615`; `rwnx_tx.h:26-30` |
| 23 | 1 | `tid` | AP QoS: 0 (BE); AP non-QoS: **0xFF** | `rwnx_tx.c:408-432, 1467-1468, 1560` |
| 24 | 1 | `vif_idx` | `vif_idx` | `rwnx_tx.c:1564` |
| 25 | 1 | `staid` | **`ap_idx`**, anche per broadcast/multicast (in station tutto va alla STA dell'AP) | `rwnx_tx.c:306-321, 1559` |
| 26 | 2 | `flags` | 0 (`TXU_CNTRL_*`, `rwnx_tx.h:50-59`: solo 4addr/TDLS/mesh/mgmt/retry) | `rwnx_tx.c:1566-1569` |

`tid`/`ac`: con AP QoS il driver usa `cfg80211_classify8021d` (DSCP per IP, 0 per
tutto il resto, EAPOL compreso) e poi forza a 0 le priorità < 3
(`rwnx_tx.c:413-419, 1467-1468`); `ac` = coda HW dalla tabella TID→AC
(`rwnx_main.c:517-531`: 0→BE 1, 1-2→BK 0, 3→BE 1, 4-5→VI 2, 6-7→VO 3). Per partire:
**tid 0, ac 1 per tutto, EAPOL compreso** (nessuna priorità VO né flag speciali per
l'EAPOL nel driver: l'unica differenza è la richiesta di conferma). Con AP non-QoS:
tid 0xFF, ac 1.

Esempio EAPOL 2/4 di 121 byte (EAPOL header 4 + key frame 95 + RSN IE 22):
totale 4 + 28 + 121 = 153 → arrotondato a 156; header `9C 00 01 00`;
`packet_len` = 121; `status_desc_addr` = 0x80000000 | idx.

### 4.3 Flow control e crediti

- Su USB non c'è controllo a crediti attivo: il decremento dei crediti al push è in
  `#if 0` (`rwnx_tx.c:629-637, 711-713`) e il flow control per STA è compilato solo
  con `CONFIG_PER_STA_FC` (=n, `Makefile:125`; `aicwf_usb.c:1634-1662`). Il driver
  si limita a 200 URB TX in volo (`aicwf_usb.h:99`).
- `ME_TX_CREDITS_UPDATE_IND` (0x140B, `struct me_tx_credits_update_ind`: `sta_idx`,
  `tid`, `credits` s8, 3 byte, `lmac_msg.h:2110-2118`) aggiorna un contatore che non
  frena nulla (`rwnx_msg_rx.c:863-874`): ignorabile.
- `ME_TRAFFIC_IND_REQ` serve solo in modalità AP con client in power save
  (`rwnx_tx.c:30-50`).

Per pochi pacchetti basta mandarli; per traffico sostenuto limita le TX in volo
(il FW potrebbe scartare in caso di esaurimento dei buffer: **da verificare**).

### 4.4 Conferme di TX (tipo 0x12)

Richieste solo per EAPOL (ethertype 0x888E), WAPI (0x88B4) e alcuni management
(`rwnx_tx.c:674-680`). Il driver mette `status_desc_addr = (1 << 31) |
txdesc_free_idx`, con l'indice incrementato a ogni frame (`usb_host.c:62-72`,
riavvolge a 0x40000000).

Pacchetto RX tipo 0x12, gestito da `aicwf_usb_host_tx_cfm_handler`
(`usb_host.c:77-129`, chiamato da `aicwf_txrxif.c:796-797`); dopo i 4 byte di header:

| Off USB | Dim | Campo |
|---|---|---|
| 4 | 4 | `data[0]`: stato (`union rwnx_hw_txstatus`, `hal_desc.h:221-230`): bit0 `tx_done`, bit1 `retry_required`, bit2 `sw_retry_required`, bit3 `acknowledged` |
| 8 | 4 | `data[1]`: indice della richiesta; il driver lo usa modulo 64 (`USB_TXDESC_CNT = NX_TXDESC_CNT = 64`, `usb_host.h:17`, `Makefile:252`) |

Se il bit 31 venga restituito o no in `data[1]` non si vede: confronta solo i 6 bit
bassi. Con `retry_required`/`sw_retry_required` il driver ritrasmette il frame
(`rwnx_tx.c:2359` e seguenti, `rwnx_tx_retry` 731-770). Le conferme **non sono
necessarie** per far funzionare la TX: servono a sapere che il 4/4 è partito (§3.2).

## 5. RX dati su EP 0x81

### 5.1 Avanzamento nel buffer aggregato

Ricontrollato: per D81 il percorso reale è `aicwf_process_rxframes`, ramo USB con
`aicwf_usb_rx_aggr = true` e `CONFIG_PREALLOC_RX_SKB=n` (`aicwf_txrxif.c:725-810`).
I pacchetti dati avanzano di **`pkt_len + 60`, senza arrotondamento**
(`aicwf_txrxif.c:760-775`); anche la variante con prealloc fa lo stesso
(`aicwf_txrxif.c:597-611`). Solo SDIO arrotonda (`aicwf_txrxif.c:495-498`) e l'EP
messaggi (`aicwf_txrxif.c:917-921`). Quindi il tuo `off += pkt + 60` per i dati su
0x81 è quello del driver. Resta **da verificare** su un dump se il FW riempie
`pkt_len` con la lunghezza vera (allora i pacchetti successivi possono iniziare a
indirizzi non multipli di 4) o già arrotondata.

### 5.2 Cosa c'è dopo i 60 byte

L'header USB coincide con la prima parola di `hw_rxhdr` (prima parte §2.4); il
frame inizia a offset 60 (`rwnx_rx.c:2243, 2452`) ed è un **frame 802.11 con il suo
header MAC**, già decifrato dall'HW, non un 802.3. La conversione a 802.3 la fa il
driver (`rwnx_rx.c:2452-2742`):

1. Si considerano solo i frame con `flags_upload` = 1 (byte 48 bit 6,
   `rwnx_rx.c:2283-2284`; il resto non viene inoltrato).
2. Se `flags_is_80211_mpdu` (byte 48 bit 1) è 1 è un frame di management →
   `rwnx_rx_mgmt_any` (`rwnx_rx.c:2745-2747`).
3. Frame dati: `(FC[0] & 0x0F) == 0x08` (`rwnx_rx.c:2466`).
   - `hdr_len` = 24, +2 se QoS (`FC[0] & 0x80`), +4 se HTC (`FC[1] & 0x80`)
     (`rwnx_rx.c:2466-2490`). TID = byte 24 & 0x0F, A-MSDU = byte 24 & 0x80
     (`rwnx_rx.c:2472, 2484-2485`).
   - Indirizzi (`rwnx_rx.c:2512-2518`): FromDS (`FC[1] & 3 == 2`, il caso
     station): DA = addr1 (offset 4), SA = addr3 (offset 16).
   - Header di sicurezza ancora presente: `decr_status` (byte 36 bit 2-4,
     `rwnx_rx.h:47-54, 259`): 0 in chiaro, 3 CCMP-128 → **8 byte di header CCMP
     dopo l'header MAC** (`rwnx_rx.c:2543-2568`).
   - Poi LLC/SNAP `AA AA 03 00 00 00` + ethertype: ethertype a offset
     `hdr_len + 6` (+8 se CCMP) (`rwnx_rx.c:2550, 2566`).
   - Il driver toglie `hdr_len + 8 (+8 CCMP)` byte e rimette un header Ethernet di
     14 byte `[DA][SA][ethertype]` (`rwnx_rx.c:2541, 2736-2742`).
4. A-MSDU: si salta solo l'header MAC (+CCMP) e si scorrono i sottoframe
   `[DA 6][SA 6][len 2 BE][LLC/SNAP 8 con ethertype][payload]`, allineati a 4
   (`rwnx_rx.c:2574-2589, 2154-2210`).
5. Frammenti: riassemblati dal driver (`rwnx_rx.c:2599-2734`); con un AP normale
   sono rari.
6. Riordino: con QoS e `flags_need_reord` (byte 48 bit 5) il driver riordina per
   numero di sequenza (`rwnx_rx.c:2786-2810`): i frame di un A-MPDU possono arrivare
   fuori ordine. Senza riordino TCP funziona lo stesso ma peggio.

**MIC CCMP in coda**: il driver non toglie gli 8 byte di MIC (nessun `skb_trim`,
riga 2549 commentata) e usa `pkt_len` come lunghezza del frame. Se il FW li includa
in `pkt_len` non si vede dal codice: **da verificare** (per IP puoi fidarti del
campo lunghezza dell'header IP).

**Riconoscere un EAPOL**: frame dati con ethertype `88 8E` dopo LLC/SNAP; gli EAPOL
del 4-way arrivano con `decr_status = 0` (in chiaro), quelli del rekey GTK con
`decr_status = 3`. Il driver lo riconosce proprio così (`rwnx_rx.c:2571-2572`).

**Porta chiusa**: il driver host non filtra niente in RX, inoltra tutti i frame
`upload`. Se il FW con `CONTROL_PORT_HOST` scarti i non-EAPOL finché la porta è
chiusa non risulta: **da verificare**. Nel tuo driver scarta tu i non-EAPOL prima
dell'apertura.

**Ordine tra EP**: l'EAPOL 1/4 arriva su 0x81 (dati), `SM_CONNECT_IND` su 0x82
(messaggi). Con due flussi indipendenti l'1/4 può essere elaborato **prima**
dell'IND: tieni da parte gli EAPOL ricevuti prima di `SM_CONNECT_IND` invece di
scartarli.

Altri campi utili di `hw_rxhdr`: `flags_vif_idx` byte 49, `flags_sta_idx` byte 50
(= `ap_idx` per i frame dell'AP), `flags_dst_idx` byte 51, `ga_frame` (multicast)
byte 37 bit 2, `fcs_err` byte 37 bit 0, RSSI byte 14/17.

## 6. Disconnessione

**Pulita, chiesta da te**:
1. chiudi la porta (facoltativo; il driver non lo fa);
2. `SM_DISCONNECT_REQ` `{reason_code = 3, vif_idx}` → `SM_DISCONNECT_CFM` 0x1804;
3. aspetta `SM_DISCONNECT_IND` 0x1805 (il driver aspetta fino a
   `waiting_counter` × 100 ms, `rwnx_main.c:1599-1612`);
4. se chiudi del tutto: `MM_REMOVE_IF_REQ`, `MM_RESET_REQ` ecc. (prima parte §5.5).

Il driver non cancella le chiavi lato FW dopo una disconnessione partita dall'AP;
lo fa solo se la disconnessione l'ha chiesta l'host (`key_flag`, §3.1), tramite
`MM_KEY_DEL_REQ` sulle chiavi di gruppo chieste da cfg80211.

**Se arriva `SM_DISCONNECT_IND` spontanea**: azzera lo stato del 4-way, considera
perse PTK/GTK, `ap_idx` non è più valido, svuota code TX e riordino RX, porta
chiusa. Per riconnetterti rimanda `SM_CONNECT_REQ` (senza `REASSOCIATION`: il
driver lo mette solo se c'è ancora un AP associato, e l'handler lo azzera a
`rwnx_msg_rx.c:1276`) e rifai l'handshake e le chiavi. `reason_code` è il reason
code 802.11 (es. 2 = auth non più valida, 15 = timeout 4-way); 0 = generato
localmente (`rwnx_msg_rx.c:1234-1235`).

## 7. ID dei messaggi (calcolati dagli enum)

| Nome | ID | Nome | ID |
|---|---|---|---|
| MM_KEY_ADD_REQ / CFM | 0x0024 / 0x0025 | SM_CONNECT_REQ / CFM | 0x1800 / 0x1801 |
| MM_KEY_DEL_REQ / CFM | 0x0026 / 0x0027 | SM_CONNECT_IND | 0x1802 |
| MM_CONNECTION_LOSS_IND | 0x0043 | SM_DISCONNECT_REQ / CFM | 0x1803 / 0x1804 |
| MM_CHANNEL_SWITCH_IND / PRE_SWITCH | 0x0044 / 0x0045 | SM_DISCONNECT_IND | 0x1805 |
| MM_SET_ARPOFFLOAD_REQ / CFM | 0x0061 / 0x0062 | SM_EXTERNAL_AUTH_REQUIRED_IND (solo SAE) | 0x1806 |
| ME_SET_CONTROL_PORT_REQ / CFM | 0x1404 / 0x1405 | SM_RSP_TIMEOUT_IND / SM_COEX_TS_TIMEOUT_IND | 0x180A / 0x180B |
| ME_TX_CREDITS_UPDATE_IND | 0x140B | ME_SET_PS_MODE_REQ (non usato) | 0x1413 |

`SM_RSP_TIMEOUT_IND` e `SM_COEX_TS_TIMEOUT_IND` non hanno handler nel driver
(`rwnx_msg_rx.c:1690-1694`): ignorabili.

## 8. Punti incerti

- Comportamento del FW con `CONTROL_PORT_HOST` e porta chiusa (TX e RX).
- Se il FW cifri il 4/4 quando la PTK arriva prima della sua trasmissione.
- RSC/PN della GTK non passato dal driver: gestione anti-replay nel FW.
- MIC CCMP incluso o no in `pkt_len` dei frame RX.
- `pkt_len` dei dati aggregati: lunghezza vera o già arrotondata.
- Bit 31 in `data[1]` delle conferme 0x12; lunghezza `pkt_len` del pacchetto 0x12.
- Valore che wpa_supplicant metterebbe in `control_port_no_encrypt` (irrilevante se
  segui la raccomandazione 0x09).
- `listen_interval = 0`: il FW usa un suo default.
- Se il FW aggiunga di suo un RSN IE (verificabile con `assoc_ie_buf`).
