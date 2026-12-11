# Protocollo host ↔ firmware AIC8800D80 (D81) su USB — WPA3-Personal (SAE) con PMF

Terza parte, dopo `docs/protocollo_fdrv.md` (framing, init, scansione) e
`docs/protocollo_connessione.md` (WPA2-PSK, chiavi, dati). Riferimenti `file:riga`
relativi a `riferimento/aic8800d80/drivers/aic8800/aic8800_fdrv/`. Offset e ID
calcolati compilando gli header come nelle parti precedenti.

Le parti dello standard 802.11 / WPA3 (formato RSN IE, RSNXE, frame SAE, 4-way con
AKM 8) sono conoscenza generale e non vengono dal repository: le segnalo come tali.

## 0. Come il driver Linux gestisce SAE

- Il driver annuncia `NL80211_FEATURE_SAE` (`rwnx_main.c:9343-9345`) e implementa
  l'operazione cfg80211 `external_auth` (`rwnx_main.c:3503-3516`, registrata a
  riga 6742). Non c'è SAE nel firmware né offload: rifiuta una connessione SAE senza
  `CONNECT_REQ_EXTERNAL_AUTH_SUPPORT` (`rwnx_main.c:3302-3307`).
- Schema "external auth":
  1. l'host manda `SM_CONNECT_REQ` con `auth_type` SAE;
  2. il firmware, sul canale del BSS, chiede all'host di autenticarsi
     (`SM_EXTERNAL_AUTH_REQUIRED_IND`);
  3. l'host scambia commit e confirm come frame Authentication grezzi (TX con il
     percorso management, RX inoltrati dal FW);
  4. l'host comunica l'esito (`SM_EXTERNAL_AUTH_REQUIRED_RSP`, solo uno status);
  5. il firmware fa l'associazione e manda `SM_CONNECT_IND`;
  6. il 4-way e le chiavi sono identici al caso WPA2.
- La **PMK SAE non viene mai passata al firmware**: la RSP contiene solo `vif_idx` e
  `status` (`lmac_msg.h:2720-2726`; `rwnx_msg_tx.c:3870-3887`). Il FW non ne ha
  bisogno, perché anche il 4-way lo fa l'host.
- Nessuna operazione PMKSA (`set_pmksa`/`del_pmksa` assenti dalla tabella ops,
  `rwnx_main.c:6684-6746`): il FW non sa niente di PMKSA caching.

## 1. `SM_CONNECT_REQ` per SAE

Stessa struttura della seconda parte §1 (`struct sm_connect_req`, P = 320,
`lmac_msg.h:2601-2628`). Differenze:

| Off | Campo | Valore SAE | Fonte |
|---|---|---|---|
| 48 | `flags` | **0x00000019** = `CONTROL_PORT_HOST` 0x01 \| `WPA_WPA2_IN_USE` 0x08 \| `MFP_IN_USE` 0x10 | `rwnx_msg_tx.c:3754-3766`; `lmac_mac.h:449-463` |
| 54 | `ie_len` | 22 (solo RSN IE) o 25 (RSN IE + RSNXE) | |
| 59 | `auth_type` | **3** (`WLAN_AUTH_SAE`) | `rwnx_msg_tx.c:3806-3809` |
| 64 | `ie_buf` | RSN IE (+ RSNXE) | `rwnx_msg_tx.c:3789-3793` |

Il resto (SSID, BSSID, canale, `ctrl_port_ethertype` 88 8E, `uapsd_queues` 1,
`vif_idx`) come per WPA2.

**`MFP_IN_USE`**: il driver lo mette solo se cfg80211 passa
`sme->mfp == NL80211_MFP_REQUIRED` (`rwnx_msg_tx.c:3763-3766`); `NL80211_MFP_OPTIONAL`
non viene tradotto. Siccome con SAE la PMF è obbligatoria, mettilo sempre. A cosa
serva esattamente nel FW (protezione dei frame robusti, accettazione IGTK) non è
visibile: **da verificare**. Nel resto del driver l'unico altro uso di MFP è
`STA_MFP_CAPA` in `ME_STA_ADD_REQ` (`rwnx_msg_tx.c:3545-3546`), che riguarda AP/TDLS e
non la station. Né `MM_ADD_IF_REQ` né altri messaggi hanno flag PMF.

Cosa fa il driver con `sme->auth_type == SAE` (`rwnx_main.c:3218-3342`): stato
CONNECTING, nessuna chiave preinstallata (quello è solo per Shared Key WEP), poi
`SM_CONNECT_REQ`. Nient'altro.

### 1.1 RSN IE (standard 802.11, non dal repo)

**WPA3-Personal only** (AP con MFPR = 1), 22 byte:

```
30 14            RSN, lunghezza 20
01 00            versione 1
00 0F AC 04      group cipher CCMP-128
01 00            pairwise count 1
00 0F AC 04      pairwise CCMP-128
01 00            AKM count 1
00 0F AC 08      AKM SAE
C0 00            RSN capabilities: MFPR (bit 6) + MFPC (bit 7) = 0x00C0
```

Il Group Management Cipher Suite non si scrive perché il default è BIP-CMAC-128.
Scriverlo richiederebbe anche il campo PMKID Count (`00 00`) prima di
`00 0F AC 06`.

**Transizione WPA2/WPA3** (l'AP annuncia AKM 2 e 8, MFPC = 1, MFPR = 0): se scegli
SAE, usa lo stesso IE con un solo AKM (8). Come capabilities vanno bene sia `C0 00`
(la STA richiede PMF e l'AP la supporta) sia `80 00` (solo MFPC). In entrambi i casi
la PMF viene negoziata. Se invece scegli PSK, vale la seconda parte (AKM 2, flag
0x09). Nella Association Request va **un solo** AKM.

**RSNXE (IE 244)**: serve se usi **SAE-H2E** (hash-to-element: commit con status
126). Lo standard richiede che la STA lo includa nell'Association Request:

```
F4 01 20         RSNXE, lunghezza 1, bit 5 = SAE H2E (bit 0-3 = lunghezza campo - 1 = 0)
```

Va in `ie_buf` dopo l'RSN IE, quindi la scelta H2E / hunting-and-pecking si fa
**prima** di `SM_CONNECT_REQ`, guardando nella scansione l'RSNXE dell'AP (bit 5) e
il BSS Membership Selector 123 (0xFB nei Supported Rates = AP solo H2E). Con
hunting-and-pecking (status 0) l'RSNXE non serve.

**PMKID nell'RSN IE**: lo standard permette (non obbliga) di metterlo
nell'Association Request dopo SAE. Qui `ie_buf` va scritto prima di fare SAE,
quindi non puoi includerlo; un AP conforme accetta l'assenza. **Da verificare** con
i tuoi AP.

L'RSN IE della Association Request trasmessa va anche nel 2/4: prendilo da
`assoc_ie_buf` di `SM_CONNECT_IND` come per WPA2.

## 2. External auth

### 2.1 `SM_EXTERNAL_AUTH_REQUIRED_IND` (0x1806)

`struct sm_external_auth_required_ind` (`lmac_msg.h:2707-2717`), P = **44**:

| Off | Dim | Campo |
|---|---|---|
| 0 | 1 | `vif_idx` |
| 1 | 33 | `ssid` (`length` + `array[32]`) |
| 34 | 6 | `bssid` |
| 40 | 4 | `akm` |

Arriva dopo `SM_CONNECT_CFM` (status 0), quando il FW è pronto a far passare
l'autenticazione: per il driver "fw is on the correct channel"
(`rwnx_main.c:1138-1141`). Handler `rwnx_rx_sm_external_auth_required_ind`
(`rwnx_msg_rx.c:1288-1339`):
- copia BSSID, SSID e `akm` in `cfg80211_external_auth_params` con
  `action = NL80211_EXTERNAL_AUTH_START` (`rwnx_msg_rx.c:1304-1311`) e chiama
  `cfg80211_external_auth_request` (riga 1325), che passa la richiesta a
  wpa_supplicant;
- se la VIF non è una station attiva o la chiamata fallisce, risponde subito
  `SM_EXTERNAL_AUTH_REQUIRED_RSP` con `WLAN_STATUS_UNSPECIFIED_FAILURE`
  (`rwnx_msg_rx.c:1323-1331`);
- altrimenti attiva la modalità external auth (`rwnx_external_auth_enable`,
  `rwnx_main.c:1142-1147`): crea e avvia la coda TX "STA sconosciuta" della VIF su
  HWQ VO con TID_MGT (`rwnx_txq.c:310-319`), così l'host può trasmettere frame
  Authentication verso un AP non ancora associato.

`akm` viene passato tal quale come `key_mgmt_suite`, che in cfg80211 è un suite
selector (0x000FAC08 per SAE). Ma nell'header del FW esiste anche un enum
`mac_akm_suite` dove `MAC_AKM_SAE = 9` (`lmac_mac.h:181-224`, valore calcolato), con
il commento "bit-field" su campi analoghi (`lmac_mac.h:243`). Quale dei due formati
mandi il FW: **da verificare** (logga il valore; per SAE non ti serve).

### 2.2 `SM_EXTERNAL_AUTH_REQUIRED_RSP` (0x1807) → CFM 0x180C

`rwnx_msg_tx.c:3870-3887`, dest 6 (`TASK_SM`); `struct sm_external_auth_required_rsp`
(`lmac_msg.h:2720-2726`), P = **4**:

| Off | Dim | Campo | Valore |
|---|---|---|---|
| 0 | 1 | `vif_idx` | |
| 1 | 1 | padding | 0 |
| 2 | 2 | `status` | codice di stato 802.11: 0 = SAE riuscito; 1 = fallito |

La CFM attesa è **`SM_EXTERNAL_AUTH_REQUIRED_RSP_CFM` = 0x180C**, non 0x1808
(`rwnx_msg_tx.c:3886`; l'enum ha `SM_FT_AUTH_IND` 0x1808, `SM_FT_AUTH_RSP` 0x1809,
`SM_RSP_TIMEOUT_IND` 0x180A, `SM_COEX_TS_TIMEOUT_IND` 0x180B in mezzo,
`lmac_msg.h:2567-2598`).

Il driver la manda da `rwnx_cfg80211_external_auth` (`rwnx_main.c:3503-3516`), con il
solo `params->status` scelto da wpa_supplicant, dopo aver disattivato la modalità
external auth (riga 3513, che deinizializza la coda "STA sconosciuta",
`rwnx_main.c:1154-1161`). Va mandata **dopo** che lo scambio è finito (confirm
dell'AP ricevuto e verificato). Dopo una RSP con status 0 il FW prosegue con
l'associazione e alla fine arriva `SM_CONNECT_IND`. Dopo una RSP con errore
presumibilmente arriva `SM_CONNECT_IND` con `status_code ≠ 0`: **da verificare**.

Timeout del FW se la RSP non arriva: non risulta. `SM_RSP_TIMEOUT_IND` (0x180A) ha
un nome compatibile ma nessun handler nel driver (`rwnx_msg_rx.c:1690-1694`): **da
verificare**. Tieni lo scambio SAE entro poche centinaia di ms per tentativo, come
fanno i supplicant.

## 3. TX dei frame Authentication (commit / confirm)

Percorso del driver: `rwnx_cfg80211_mgmt_tx` (`rwnx_main.c:5183-5330`) →
`rwnx_start_mgmt_xmit` (`rwnx_tx.c:1646-1853`) → `rwnx_tx_push`
(`rwnx_tx.c:575-715`) → `aicwf_usb_bus_txdata`. **Nessun messaggio dedicato**: è
un frame sull'EP **0x01**, con lo stesso header USB e lo stesso `hostdesc` dei
dati, ma con il frame 802.11 completo come payload.

- Verso un AP non ancora associato (`rwnx_sta == NULL`) il frame è ammesso solo se
  è un Authentication e la modalità external auth è attiva
  (`rwnx_main.c:5264-5270`). Altrimenti il driver userebbe una remain-on-channel.
- Coda: con STA sconosciuta e non offchannel, la coda "unknown" della VIF
  (`rwnx_tx.c:1689-1696`), che sta su HWQ VO (`rwnx_txq.c:318`).

**Formato sul filo** (offset dall'inizio del trasferimento):

```
0   header USB: [L & 0xFF, (L >> 8) & 0x0F, 0x01, 0x00], L = 4 + 28 + packet_len
4   hostdesc (28 byte)
32  frame 802.11 completo: header MAC 24 byte + corpo Authentication (senza FCS)
```

Il frame è copiato tal quale (`rwnx_tx.c:1736-1738`) e il driver toglie solo il
proprio headroom (`aicwf_usb.c:1762`). Niente padding, perché gli Authentication non
chiedono conferma (sotto). ZLP se il totale è multiplo di 512.

**`hostdesc` per un frame management** (`rwnx_tx.c:1805-1824` e `615`; offset dalla
seconda parte §4.2):

| Off | Campo | Valore Auth SAE | Fonte |
|---|---|---|---|
| 0 | `packet_len` | lunghezza dell'intero frame 802.11 (24 + corpo) | `rwnx_tx.c:1678, 1819` |
| 2 | `flags_ext` | 0 | |
| 4 | `status_desc_addr` | 0 (nessuna conferma) | `rwnx_tx.c:674-702` |
| 8 | `eth_dest_addr` | non impostato dal driver: metti 0 | |
| 14 | `eth_src_addr` | non impostato: 0 | |
| 20 | `ethertype` | 0 | `rwnx_tx.c:1808` |
| 22 | `ac` | **3** (`RWNX_HWQ_VO`) | `rwnx_txq.c:318`; `rwnx_tx.c:615` |
| 23 | `tid` | **0xFF** | `rwnx_tx.c:1811` |
| 24 | `vif_idx` | `vif_idx` | `rwnx_tx.c:1810` |
| 25 | `staid` | **0xFF** (AP non ancora associato) | `rwnx_tx.c:1809` |
| 26 | `flags` | **0x0008** `TXU_CNTRL_MGMT`; +0x0080 `MGMT_ROBUST` se robusto (gli Authentication non lo sono); +0x0010 `MGMT_NO_CCK` se richiesto | `rwnx_tx.c:1812-1824`; `rwnx_tx.h:50-59` |

**Conferme**: il driver chiede la conferma solo per i management con primo byte
0xD0 (Action), 0x10 e 0x30 (Assoc/Reassoc Response) e per gli EAPOL
(`rwnx_tx.c:674-676`). Un Authentication (0xB0) non ha conferma e non riceve stato di
TX. Se vuoi un riscontro puoi impostare tu `status_desc_addr = 0x80000000 | idx` e
arrotondare a 4 come per gli EAPOL; che il FW lo onori per i management dipende solo
dal FW: **da verificare**.

**Header MAC dell'Authentication** (standard): FC `B0 00`, Duration `00 00`,
Addr1 = BSSID, Addr2 = MAC della VIF, Addr3 = BSSID, Sequence Control `00 00`
(numero di sequenza e durata presumibilmente li riscrive il FW: **da verificare**).

**Corpo** (standard 802.11, SAE):
- Commit: `03 00` (algoritmo SAE), `01 00` (sequenza 1), status `00 00`
  (hunting-and-pecking) o `7E 00` (126, H2E), group `13 00` (19), scalar 32 byte,
  element 64 byte, più gli eventuali campi Anti-Clogging Token, Rejected Groups o
  Password Identifier.
- Confirm: `03 00`, `02 00`, status `00 00`, send-confirm u16, confirm 32 byte.

Le ritrasmissioni (timer di commit/confirm) sono a carico dell'host, come in
wpa_supplicant: il driver non ne fa.

## 4. RX dei frame Authentication dall'AP

Arrivano come **pacchetti dati** (byte 2 dell'header USB con bit 4 = 0) sull'EP
0x81, nello stesso buffer aggregato, con il frame 802.11 a offset 60 come i dati
(`rwnx_rx.c:2451`).

Come riconoscerli nell'`hw_rxhdr` (seconda parte §5.2):
- `flags_upload` = 1 (byte 48 bit 6), altrimenti il driver non li inoltra;
- **`flags_is_80211_mpdu` = 1** (byte 48 bit 1) → `rwnx_rx_mgmt_any`
  (`rwnx_rx.c:2745-2747, 963-986`);
- FC del frame: byte 0 = **0xB0** (Authentication);
- `flags_sta_idx` (byte 50) = 0xFF finché l'AP non è associato; `flags_vif_idx`
  (byte 49) può essere la VIF o 0xFF (con 0xFF il driver lo consegna a tutte le VIF
  attive, `rwnx_rx.c:973-978`).

Il driver non li trasforma: la conversione 802.3 vale solo per i frame dati
(`(FC[0] & 0x0F) == 0x08`, `rwnx_rx.c:2466`). Li passa a `rwnx_rx_mgmt`, che per un
Authentication arriva al ramo finale `cfg80211_rx_mgmt` (`rwnx_rx.c:941-948`).
cfg80211 li consegna a wpa_supplicant perché la station si registra per
Authentication, Action e Probe Request (`rwnx_main.c:432-438`). Il FW non riceve
alcun messaggio di registrazione (`mgmt_frame_register` è commentato,
`rwnx_main.c:6717`): che inoltri gli Authentication solo durante l'external auth è un
comportamento interno del FW, **da verificare** (nel dubbio filtra per FC e BSSID).
Lunghezza del frame = `pkt_len`. Sull'FCS non c'è evidenza; il driver passa
`skb->len` come lunghezza del frame.

Altri management che possono arrivare per questa via: Action (es. SA Query),
Deauth/Disassoc (con reason 6/7 il driver usa `cfg80211_rx_unprot_mlme_mgmt`,
`rwnx_rx.c:924-930`), beacon (`cfg80211_report_obss_beacon`, 895-923).

**Management protetti (PMF, unicast)**: se `FC[1] & 0x40` e il frame non è di
gruppo, il driver toglie gli 8 byte di header CCMP lasciando l'header MAC
(`remove_sec_hdr_mgmt_frame`, `rwnx_rx.c:2131-2152`, chiamata a 2746). Il MIC in
coda non viene toccato (come per i dati: **da verificare** se c'è). Per i
management di gruppo protetti con BIP (MME in coda) il driver non fa nulla. Se il FW
verifichi il BIP non risulta.

## 5. PMF: chiavi e altri messaggi

### 5.1 IGTK

Come la GTK (seconda parte §3.1), `MM_KEY_ADD_REQ` 0x0024, P = 44:

| Off | Campo | Valore IGTK |
|---|---|---|
| 0 | `key_idx` | **KeyID dell'IGTK KDE** (4 o 5) |
| 1 | `sta_idx` | **0xFF** (chiave di gruppo: `mac_addr` NULL, `rwnx_main.c:3008-3013, 3073-3074`) |
| 4 | `key.length` | 16 |
| 8 | `key.array` | IGTK (16 byte) |
| 40 | `cipher_suite` | **5** `MAC_CIPHER_BIP_CMAC_128` (`rwnx_main.c:3029-3031`; `lmac_mac.h:160`) |
| 41 | `inst_nbr` | `vif_idx` |
| 43 | `pairwise` | 0 |

- L'IGTK KDE dell'EAPOL 3/4 (standard) contiene KeyID 2 byte, IPN 6 byte, IGTK 16
  byte. **L'IPN non si può passare**: la struttura non ha campo per il contatore
  (`lmac_msg.h:844-860`) e il driver ignora `params->seq`. Il controllo anti-replay
  BIP, se c'è, lo fa il FW per conto suo: **da verificare**.
- Il driver tiene `vif->key[6]` (`rwnx_defs.h:414`), quindi indici 0-5. **Non
  installare una BIGTK** (beacon protection, KeyID 6/7): andrebbe fuori dall'array e
  il driver non supporta quella funzione. Se l'AP manda un BIGTK KDE, ignoralo.
- `set_default_mgmt_key` non manda nulla (`rwnx_main.c:3196-3208`).
- `rwnx_enable_mfp` esiste ma non viene mai chiamata (`rwnx_main.c:795-799`).
  AES-CMAC è comunque nella lista dei cipher annunciati (`rwnx_main.c:491-506`).

Ordine consigliato dopo il 4/4 confermato: PTK → GTK → IGTK →
`ME_SET_CONTROL_PORT_REQ` (open = 1). Rekey: un nuovo `MM_KEY_ADD_REQ` con il nuovo
KeyID, come per la GTK.

### 5.2 Dati e management con MFP

- **TX dati**: nessuna differenza nel driver (`hostdesc` identico, seconda parte
  §4.2).
- **TX management robusti** (Action SA Query, Deauth, Disassoc verso l'AP associato):
  stesso formato del §3, ma `staid = ap_idx` (la STA è nota,
  `rwnx_main.c:5253-5265`), coda TID 8 = HWQ VO (`rwnx_tx.c:1689-1690`;
  `rwnx_main.c:526-527`), `flags = 0x0088` (MGMT + MGMT_ROBUST, da
  `ieee80211_is_robust_mgmt_frame`, `rwnx_tx.c:1740-1747, 1813-1814`). Le Action
  chiedono conferma (bit31 + padding a 4). Se l'host debba mettere il bit Protected
  nell'FC o lo faccia il FW cifrando: **da verificare** (prova con FC `D0 00` e
  `ROBUST`, poi controlla con uno sniffer).
- **SA Query**: il driver passa le Action (categoria 8) a cfg80211 e non risponde
  da solo. Se l'AP manda una SA Query Request (categoria 8, azione 0), rispondi tu
  con una Response (azione 1) con lo stesso Transaction ID, altrimenti alcuni AP ti
  disassociano. Che il FW risponda già da sé: **da verificare**.
- **Disconnessione**: come per WPA2, `SM_DISCONNECT_REQ`; il Deauth lo costruisce il
  FW (protetto o no: non visibile).

## 6. 4-way handshake con AKM 8 e PMKSA caching

- Per il FW non cambia nulla: gli EAPOL sono frame dati (ethertype 88 8E) trattati
  come nella seconda parte, con conferma TX e invio in chiaro di 2/4 e 4/4. Il driver
  non distingue gli AKM in nessun punto del percorso dati o chiavi.
- Lato host (standard, non dal repo): Key Descriptor Version 0 (AKM-defined), MIC
  AES-128-CMAC a 16 byte, KDF basata su SHA-256, PTK = KCK 16 + KEK 16 + TK 16, key
  wrap AES. PMK = quella di SAE; PMKID = L((commit-scalar + peer-commit-scalar)
  mod r, 0, 128), cioè i primi 128 bit della somma degli scalari modulo l'ordine del
  gruppo (calcolato da te durante SAE).
- **PMKSA caching**: il FW non ne sa niente (§0). Per riusare una PMK SAE lo standard
  prevede Open System con PMKID nell'RSN IE dell'Association Request: con questo FW
  sarebbe `SM_CONNECT_REQ` con `auth_type = 0` e RSN IE con
  `PMKID Count = 1` + PMKID dopo le capabilities. Il driver lo passerebbe senza
  modifiche. Che il FW in quel caso non chieda l'external auth (non dovrebbe, perché
  `auth_type` è Open) è **da verificare**. Per partire: niente caching, SAE completo
  a ogni connessione.

## 7. Sequenza completa

| # | Dir. | Cosa | ID / EP |
|---|---|---|---|
| 0 | | scansione: AKM 8 nell'RSN IE dell'AP, MFPC/MFPR, RSNXE H2E, selector 123 | |
| 1 | → | `SM_CONNECT_REQ` `auth_type 3`, `flags 0x19`, RSN IE AKM 8 caps `C0 00` (+ RSNXE `F4 01 20` se H2E) | 0x1800 / EP 0x02 |
| 2 | ← | `SM_CONNECT_CFM` status 0 | 0x1801 |
| 3 | ← | (tipico) `MM_CHANNEL_SWITCH_IND` | 0x0044 |
| 4 | ← | `SM_EXTERNAL_AUTH_REQUIRED_IND` (vif, ssid, bssid, akm) | 0x1806 |
| 5 | → | Auth commit (seq 1) — hostdesc MGMT, staid 0xFF, tid 0xFF, ac 3 | EP 0x01 |
| 6 | ← | Auth commit dell'AP (`mpdu` = 1, FC 0xB0). Se contiene un anti-clogging token, ripeti il 5 | EP 0x81 |
| 7 | → | Auth confirm (seq 2) | EP 0x01 |
| 8 | ← | Auth confirm dell'AP: verificalo | EP 0x81 |
| 9 | → | `SM_EXTERNAL_AUTH_REQUIRED_RSP` {vif, status 0} | 0x1807 → CFM 0x180C |
| 10 | ← | `SM_CONNECT_IND` status 0, `ap_idx`; Assoc Request in `assoc_ie_buf` | 0x1802 |
| 11 | ↔ | EAPOL 1/4 … 4/4 (AKM 8, MIC CMAC), 2/4 e 4/4 con conferma TX | EP 0x01 / 0x81 |
| 12 | ← | conferma 0x12 del 4/4 | |
| 13 | → | `MM_KEY_ADD_REQ` PTK (sta `ap_idx`, cipher 2, pairwise 1) | 0x0024 |
| 14 | → | `MM_KEY_ADD_REQ` GTK (sta 0xFF, KeyID 1/2, cipher 2) | 0x0024 |
| 15 | → | `MM_KEY_ADD_REQ` IGTK (sta 0xFF, KeyID 4/5, cipher 5) | 0x0024 |
| 16 | → | `ME_SET_CONTROL_PORT_REQ` {`ap_idx`, 1} | 0x1404 |
| 17 | ↔ | dati; rispondi alle SA Query | |

In caso di errore SAE (commit rifiutato, confirm sbagliato, timeout): manda la RSP
con status ≠ 0 (es. 1) e aspetta `SM_CONNECT_IND` con errore o
`SM_DISCONNECT_IND` (**da verificare** quale). Durante l'external auth il driver
rifiuta nuove scansioni (`rwnx_main.c:2946-2949`); `SM_CONNECT_IND` chiude la modalità
external auth (`rwnx_msg_rx.c:943-944`).

## 8. Punti incerti

- Formato di `akm` in `SM_EXTERNAL_AUTH_REQUIRED_IND` (suite selector o enum/bit FW).
- Timeout del FW sull'external auth e significato di `SM_RSP_TIMEOUT_IND`.
- Messaggio che segue una RSP con errore.
- Se il FW inoltri gli Authentication solo durante l'external auth, e se riscriva
  sequenza e durata dei frame management trasmessi.
- Effetto esatto di `MFP_IN_USE` nel FW; bit Protected nei management robusti in TX.
- Gestione di IPN/replay per l'IGTK (non passabile) e verifica BIP in RX.
- Risposta automatica alle SA Query da parte del FW.
- PMKID non includibile nell'Association Request dopo SAE (gli AP conformi lo
  accettano).
- PMKSA caching con `auth_type` Open: comportamento del FW.
- MIC/FCS in coda ai management protetti ricevuti.
