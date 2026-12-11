# Protocollo host ↔ firmware AIC8800D80 (D81) su USB — specifica per la scansione

Ricavata dal driver Linux "fdrv" in
`riferimento/aic8800d80/drivers/aic8800/aic8800_fdrv/` (versione 6.4.3.0, `Makefile:15`).
Tutti i riferimenti `file:riga` sono relativi a quella cartella, salvo indicazione.

Obiettivo: portare il dispositivo `a69c:8d81` (firmware già avviato, interfaccia 2
vendor-specific, EP OUT 0x01/0x02, IN 0x81/0x82) fino a una scansione in station mode.

## 0. Metodo e convenzioni

- Tutto è **little-endian** (host x86/ARM e firmware ARM). Il driver scrive l'header
  USB byte per byte in LE (`rwnx_cmds.c:583-599`).
- Le strutture dei parametri **non sono `packed`**: valgono gli allineamenti naturali
  (u16 a 2, u32 a 4, `bool` = 1 byte). Il padding resta a zero perché i messaggi sono
  allocati con `kzalloc` (`rwnx_msg_tx.c:359`).
- Offset, dimensioni ed ID numerici in questo documento sono stati **calcolati
  compilando gli header del driver** (`lmac_msg.h`, `lmac_mac.h`, `ipc_shared.h`,
  parte di `rwnx_rx.h`) dentro un mio programmino con le stesse `-D` attive nel
  Makefile e stampando `offsetof`/`sizeof`/valori degli enum. Non è stato eseguito
  nulla del repository; il programma di prova non è incluso qui. Dove un valore dipende da come il kernel Linux riempie strutture
  cfg80211, è indicato "valore calcolato a mano".
- "Da verificare" = dedotto dal codice host ma non dimostrabile senza il firmware o un
  dump USB.

## 1. Opzioni di build rilevanti (default del Makefile)

| Opzione | Valore | Riga | Effetto per noi |
|---|---|---|---|
| `CONFIG_RWNX_FULLMAC` | sempre definita | `Makefile:269` | firmware fullmac: la scansione la fa il FW (task SCANU) |
| `CONFIG_USB_SUPPORT` → `AICWF_USB_SUPPORT` | y | `Makefile:71, 297-299` | |
| `CONFIG_USB_MSG_OUT_EP` | **y** | `Makefile:96, 335` | i comandi vanno sul secondo EP OUT |
| `CONFIG_USB_MSG_IN_EP` | **y** | `Makefile:97, 336` | messaggi in arrivo anche sul secondo EP IN |
| `CONFIG_USE_USB_ZERO_PACKET` | y | `Makefile:113, 345` | ZLP quando la lunghezza è multipla di 512 |
| `CONFIG_USB_ALIGN_DATA` | y (salvo `CONFIG_ARCH_SUN60IW2P1`) | `Makefile:87-91, 330` | solo allineamento in memoria del buffer TX dati, non del formato |
| `CONFIG_USB_RX_AGGR` / `CONFIG_USB_TX_AGGR` | n / n | `Makefile:102-103` | ma per D81 l'aggregazione RX viene forzata a runtime (§2.4) |
| `CONFIG_USB_RX_REASSEMBLE` | n | `Makefile:98` | nessun riassemblaggio di frame spezzati |
| `USE_5G` | y | `Makefile:74, 324` | |
| `CONFIG_RADAR_OR_IR_DETECT` | n | `Makefile:75` | flag canale NO_IR/RADAR mai impostati (§5) |
| `CONFIG_COEX` | y | `Makefile:84, 267` | all'apertura si manda `MM_SET_COEX_REQ` |
| `CONFIG_FWLOG_EN` | n | `Makefile:118` | `fwtrace_redir = 0` |
| `CONFIG_POWER_LIMIT`, `CONFIG_TEMP_COMP`, `CONFIG_5M10M` | n | `Makefile:136, 134, 120` | niente messaggi extra |
| `AICWF_ARP_OFFLOAD`, `AICWF_RX_REORDER` | y | `Makefile:72-73, 322-323` | |
| `NX_VIRT_DEV_MAX` | 4 | `Makefile:242` | non entra nei messaggi della scansione |
| `NX_REMOTE_STA_MAX` | 32 | `Makefile:249` | idem |
| `CONFIG_COUNTRY_CODE` / `DEFAULT_COUNTRY_CODE` | "00" | `Makefile:19, 333`; `rwnx_mod_params.c:233-237` | regdomain mondiale permissivo (§5) |
| `CONFIG_RWNX_TL4` | n | `Makefile:49` | `u8_l` = 8 bit, `bool_l` = `bool` (`lmac_types.h:44-51`) |

Altre costanti:

| Costante | Valore | Riga |
|---|---|---|
| `SCAN_CHANNEL_MAX` | 14 + 28 = **42** | `lmac_msg.h:1765`, `lmac_mac.h:99,102` |
| `SCAN_SSID_MAX` | **3** | `lmac_msg.h:1762` |
| `SCANU_MAX_IE_LEN` | 200 (limite annunciato a cfg80211) | `lmac_msg.h:1848`, `rwnx_mod_params.c:1632` |
| `MAC_SSID_LEN` | 32 | `lmac_mac.h:51` |
| `IPC_E2A_MSG_PARAM_SIZE` | 256 parole = 1024 byte | `ipc_shared.h:79,85`; `rwnx_cmds.h:53` |
| `DRV_TASK_ID` | **100 (0x64)** | `lmac_msg.h:113` |
| `CMD_BUF_MAX` | 1536 (buffer comando host) | `aicwf_txrxif.h:22` |
| `RX_HWHRD_LEN` | 60 | `aicwf_txrxif.h:33` |
| `PRODUCT_ID_AIC8800D81` (enum interno) | 5 | `aicwf_usb.h:79-88` |

## 2. Framing USB

### 2.1 Endpoint

Assegnazione in `aicwf_parse_usb` (`aicwf_usb.c:2151-2182`): scorre gli endpoint
**nell'ordine del descrittore**; il primo bulk IN diventa `bulk_in_pipe`, il secondo
`msg_in_pipe` (solo se chip ≠ 8801, quindi sì per D81); il primo bulk OUT diventa
`bulk_out_pipe`, il secondo `msg_out_pipe`.

Con l'ordine che hai rilevato (OUT 0x01, IN 0x81, OUT 0x02, IN 0x82):

| EP | Ruolo nel driver | Uso |
|---|---|---|
| 0x01 OUT | `bulk_out_pipe` | frame dati (TX 802.3/802.11) |
| **0x02 OUT** | `msg_out_pipe` | **comandi `lmac_msg`** (`aicwf_usb.c:1429-1440`) |
| 0x81 IN | `bulk_in_pipe` | dati RX **e anche messaggi** (il parser gestisce entrambi, §2.4) |
| 0x82 IN | `msg_in_pipe` | messaggi firmware (CFM, IND, log) |

Nota: l'ordine conta. Se nel descrittore reale l'ordine fosse diverso (es. 0x02 prima
di 0x01), i ruoli si invertono. Verifica con `bEndpointAddress` nell'ordine in cui
compaiono in `altsetting[0]`.

Il driver richiede `bNumConfigurations == 1` e, con `CONFIG_USB_BT`, 1 o 3
interfacce (`aicwf_usb.c:2097-2139`); classe/sottoclasse/protocollo ff/ff/ff
(`aicwf_usb.c:2141-2149`).

### 2.2 TX di un comando (host → FW) su EP 0x02

Costruito da `aicwf_set_cmd_tx` (`rwnx_cmds.c:564-603`), chiamato con
`len = sizeof(struct lmac_msg) + param_len = 8 + P` (`rwnx_cmds.c:234, 382`;
`rwnx_msg_tx.c:483`).

| Offset | Dim. | Contenuto | Riga |
|---|---|---|---|
| 0 | 1 | `(len + 4) & 0xFF` = `(12 + P) & 0xFF` | `rwnx_cmds.c:583` |
| 1 | 1 | `((len + 4) >> 8) & 0x0F` (lunghezza a **12 bit**) | `rwnx_cmds.c:584` |
| 2 | 1 | **0x11** (`USB_TYPE_CFG_CMD_RSP`) | `rwnx_cmds.c:585`; `aicwf_usb.h:118` |
| 3 | 1 | 0x00 | `rwnx_cmds.c:586` |
| 4 | 4 | **parola dummy** = 0 (buffer azzerato con memset) | `rwnx_cmds.c:582, 588-589` |
| 8 | 2 | `id` del messaggio (LE) | `rwnx_cmds.c:592` |
| 10 | 2 | `dest_id` (task destinatario) | `rwnx_cmds.c:594` |
| 12 | 2 | `src_id` = 100 (`DRV_TASK_ID`) | `rwnx_cmds.c:596` |
| 14 | 2 | `param_len` = P | `rwnx_cmds.c:598` |
| 16 | P | parametri | `rwnx_cmds.c:600` |

- Lunghezza del trasferimento bulk: `len + 8` = **16 + P byte** (`rwnx_cmds.c:602`).
  Il campo lunghezza nei byte 0-1 vale quindi `trasferimento − 4`.
- **Nessun padding** della lunghezza: il driver manda anche lunghezze dispari
  (es. `MM_GET_FW_VERSION_REQ` = 17 byte).
- **ZLP**: con `CONFIG_USE_USB_ZERO_PACKET` l'URB ha `URB_ZERO_PACKET`
  (`aicwf_usb.c:1451-1453`): se 16+P è multiplo di 512 segue un pacchetto a lunghezza
  zero. Nessuno dei messaggi della scansione arriva a un multiplo di 512.
- Timeout di completamento del bulk OUT: 5000 ms (`aicwf_txrxif.h:26`,
  `aicwf_usb.c:1460-1461`).
- Il buffer comando è unico e riusato (`aicwf_txrxif.c:94-106`): un comando alla volta.

Esempio completo, `MM_RESET_REQ` (id 0x0000, dest 0, P = 0), 16 byte:

```
0C 00 11 00  00 00 00 00  00 00 00 00 64 00 00 00
```

Esempio `DBG_MEM_READ_REQ` (id 0x0400, dest 1, P = 4, memaddr 0x40500000), 20 byte:

```
10 00 11 00  00 00 00 00  00 04 01 00 64 00 04 00  00 00 50 40
```

### 2.3 TX dati su EP 0x01 (solo per completezza, non serve alla scansione)

Header di 4 byte: `[len & 0xFF, (len >> 8) & 0x0F, 0x01, 0x00]`, poi `struct
txdesc_api`, poi il frame; lunghezza arrotondata a 4 (`TX_ALIGNMENT`)
(`aicwf_usb.c:1744-1759, 1767-1772`; `aicwf_txrxif.h:27`). Attenzione: in TX il tipo
dati è **0x01**, non `USB_TYPE_DATA` = 0x00.

### 2.4 RX (FW → host)

**Buffer e aggregazione.**
- EP 0x82 (msg): URB da `AICWF_USB_MSG_MAX_PKT_SIZE` = **2048 byte**
  (`aicwf_usb.c:870-881`; `aicwf_usb.h:108`), 100 URB in coda (`aicwf_usb.h:93`).
  Il driver processa **un solo messaggio per trasferimento** (nessun ciclo,
  `aicwf_txrxif.c:905-967`).
- EP 0x81 (dati): per D81 il driver forza `aicwf_usb_rx_aggr = true`
  (`aicwf_usb.c:2339-2341`) anche se `CONFIG_USB_RX_AGGR=n`. Quindi URB da
  `AICWF_USB_AGGR_MAX_PKT_SIZE` = **20480 byte** (`aicwf_usb.c:786-802`;
  `aicwf_usb.h:106`), 20 URB (`aicwf_usb.h:91`), e un trasferimento può contenere
  **più pacchetti concatenati** (ciclo in `aicwf_txrxif.c:741-807`).

**Header comune di ogni pacchetto RX** (primi 4 byte):

| Offset | Dim. | Contenuto |
|---|---|---|
| 0 | 2 | `pkt_len` LE a 16 bit (`aicwf_txrxif.c:748, 906`) |
| 2 | 1 | tipo |
| 3 | 1 | per i dati: `mpdu_cnt`/`ampdu_cnt` (`rwnx_rx.h:240-243`); per i messaggi non usato |

**Classificazione** (`aicwf_txrxif.c:759, 793-800, 916, 955-962`):
- `(byte2 & 0x10) == 0` → **dati** (`USB_TYPE_DATA`, `aicwf_usb.h:116`).
- altrimenti messaggio di configurazione, con `byte2 & 0x7F`:
  - `0x11` `USB_TYPE_CFG_CMD_RSP` → messaggio firmware (`ipc_e2a_msg`): sia le **CFM**
    sia le **IND** usano questo tipo; si distinguono solo dall'`id`.
  - `0x12` `USB_TYPE_CFG_DATA_CFM` → conferme di TX dati (ignorabili per la scansione).
  - `0x13` `USB_TYPE_CFG_PRINT` → testo di log del firmware da offset 4, lunghezza
    `pkt_len` (`rwnx_msg_rx.c:1747-1760`).

**Avanzamento nel buffer aggregato (EP 0x81)**:
- messaggio: salta `4 + roundup(pkt_len, 4)` (`aicwf_txrxif.c:779-783, 803`);
- dati: salta `pkt_len + 60` **senza arrotondare** (`aicwf_txrxif.c:760-761, 775`);
- si ferma quando restano < 2 byte o quando `pkt_len == 0` (`aicwf_txrxif.c:348-362`);
- se `pkt_len > byte rimanenti` interrompe (`aicwf_txrxif.c:751-757`).

Sul percorso EP 0x82 un eventuale pacchetto dati viene invece arrotondato a 4
(`aicwf_txrxif.c:917-921`). L'incongruenza tra i due percorsi è nel codice host:
**da verificare** con un dump se servirà ricevere dati.

**Messaggio firmware (`struct ipc_e2a_msg`, `ipc_shared.h:515-523`) a partire
dall'offset 4 del pacchetto USB** (il driver passa `msg + 4`, `aicwf_txrxif.c:794,
858, 956`):

| Offset nel pacchetto USB | Offset in `ipc_e2a_msg` | Dim. | Campo |
|---|---|---|---|
| 4 | 0 | 2 | `id` |
| 6 | 2 | 2 | `dummy_dest_id` (non usato) |
| 8 | 4 | 2 | `dummy_src_id` (non usato) |
| 10 | 6 | 2 | `param_len` |
| 12 | 8 | 4 | `pattern` (non controllato su USB) |
| **16** | 12 | `param_len` | parametri |

Attenzione all'asimmetria con il TX: in TX la parola extra (dummy) sta **prima**
dell'header `lmac_msg`, in RX la parola extra (`pattern`) sta **dopo** l'header.

Il valore esatto di `pkt_len` per i messaggi non è scritto da nessuna parte nel
driver: il codice lo tratta come "byte dopo i primi 4" (copia `pkt_len + 4` byte,
`aicwf_txrxif.c:785-791`). Presumibilmente `pkt_len = 12 + param_len`: **da
verificare**. Per sicurezza usa `param_len` del messaggio e non `pkt_len` per
leggere i parametri.

Dispatch: `rwnx_rx_handle_msg` → `cmd_mgr_msgind` (`rwnx_msg_rx.c:1735-1745`;
`rwnx_cmds.c:438-488`). Se c'è un comando in attesa con `reqid == msg->id` è la sua
CFM (i parametri vengono copiati nella struttura di risposta, massimo 1024 byte,
`rwnx_cmds.c:466-473`); altrimenti viene chiamato l'handler dell'indicazione, se
esiste nella tabella `msg_hdlrs` (`rwnx_msg_rx.c:1660-1730`). Non ci sono flag
"CFM/IND" nel frame. Nota: il driver Linux indicizza la tabella con `MSG_T(id)`
senza controlli di limite: nel tuo driver scarta gli id con task > 12.

**Frame dati (`struct hw_rxhdr`, 56 byte, `rwnx_rx.h:236-327`)**: l'header USB di 4
byte coincide con la prima parola di `hw_vect` (`len:16`, `reserved:8` "data type is
included", `rwnx_rx.h:238-243`). Il frame 802.11 inizia all'offset **60**
(`msdu_offset = sizeof(hw_rxhdr) + 2 = 58`, più 2 di allineamento:
`rwnx_rx.c:2243, 2452`), coerente con `RX_HWHRD_LEN = 60`. Lunghezza frame = `pkt_len`.
Offset utili (calcolati dal layout dei bitfield GCC):

| Offset | Campo |
|---|---|
| 0-1 | `hwvect.len` (= `pkt_len`) |
| 4-11 | TSF lo/hi |
| 12 | `format_mod` (bit 0-3), `ch_bw` (bit 4-6), `pre_type` (bit 7) |
| 14 | `rssi_leg` (s8) |
| 17 | `rssi1` (s8) |
| 39 | `type` (bit 2-3) / `subtype` (bit 4-7) |
| 40 | `phy_band` (u8), 41 `phy_channel_type`, 42-43 `prim20_freq` |
| 44-47 | `center1_freq`, `center2_freq` |
| 48 | flag: bit0 amsdu, bit1 80211_mpdu, bit2 4addr, bit3 new_peer, bit6 `upload` (= da inoltrare, `rwnx_rx.c:2283-2284`), bit7 monitor |
| 49 | `vif_idx`, 50 `sta_idx`, 51 `dst_idx` |
| 52-55 | `pattern` |

Per la scansione **non servono** i frame dati: i risultati arrivano come messaggi.

### 2.5 Gestione comandi lato host (semantica da riprodurre)

- Ogni comando del flusso di init/scansione è **bloccante**: il driver manda il
  messaggio e aspetta la CFM con `reqid` specifico (`rwnx_msg_tx.c:476-478`;
  `rwnx_cmds.c:201-202, 249-279`). Non esiste un ACK separato (`rwnx_cmds.c:198-200,
  333-338`).
- Timeout CFM: **4000 ms** (`rwnx_cmds.h:24`, `rwnx_cmds.c:259`); in caso di timeout
  il driver segna il command manager come "crashed" (`rwnx_cmds.c:272`).
- Un comando per volta: se uno è in attesa, il successivo viene accodato
  (`rwnx_cmds.c:182-194`). Nel tuo driver basta serializzare.

## 3. Sequenza di inizializzazione per D81 (dopo l'avvio del firmware)

Catena: `aicwf_usb_probe` → `aicwf_bus_start` (sottomette solo gli URB RX, nessun
messaggio: `aicwf_usb.c:1870-1894`) → `aicwf_rwnx_usb_platform_init`
(`usb_host.c:131-153`) → `rwnx_platform_init` (`rwnx_platform.c:3960-3972`) →
`rwnx_cfg80211_init` (`rwnx_main.c:9086`). `rwnx_init_aic` non manda messaggi
(`rwnx_utils.c:23-38`); `testmode` = 0 di default
(`../aic_load_fw/aic_bluetooth_main.c:17`).

### 3.1 Ordine esatto dei messaggi

| # | Messaggio | ID | dest | P (byte) | CFM attesa | Origine |
|---|---|---|---|---|---|---|
| 1 | `DBG_MEM_READ_REQ` | 0x0400 | 1 (DBG) | 4 | `DBG_MEM_READ_CFM` 0x0401 | `system_config_8800d80`, `aicwf_compat_8800d80.c:99-113`; chiamata da `rwnx_main.c:8980-8983` |
| – | caricamento `aic_userconfig_8800d80.txt` (nessun messaggio) | | | | | `rwnx_main.c:8984`; `aicwf_compat_8800d80.c:37-67` |
| 2 | `MM_SET_STACK_START_REQ` | 0x007B | 0 (MM) | 4 | `MM_SET_STACK_START_CFM` 0x007C | `rwnx_main.c:9250-9257` (ramo `USE_5G`, chip ≠ DC/DW/DLN → riga 9256) |
| 3 | `MM_GET_FW_VERSION_REQ` | 0x0080 | 0 | 1 | `MM_GET_FW_VERSION_CFM` 0x0081 | `rwnx_main.c:9276` |
| 4 | `MM_SET_TXPWR_IDX_LVL_REQ` (txpwr lvl v3) | 0x0077 | 0 | 95 | 0x0078 | `rwnx_ic_rf_init` `rwnx_main.c:9383, 9050-9052` → `aicwf_compat_8800d80.c:21` |
| (5) | `MM_SET_TXPWR_LVL_ADJ_REQ` | 0x0089 | 0 | 10 | 0x008A | `aicwf_compat_8800d80.c:24` — **non inviato** con i default (`enable = 0`, `rwnx_msg_tx.c:2783-2785`) |
| (6) | `MM_SET_TXPWR_OFST_REQ` (ofst2x) | 0x0079 | 0 | 86 | 0x007A | `aicwf_compat_8800d80.c:27` — **non inviato** con i default (`rwnx_msg_tx.c:2936, 2958-2960`) |
| 7 | `MM_SET_RF_CALIB_REQ` | 0x0069 | 0 | 24 | `MM_SET_RF_CALIB_CFM` 0x006A | `aicwf_compat_8800d80.c:30` |
| 8 | `MM_GET_MAC_ADDR_REQ` | 0x0073 | 0 | 4 | `MM_GET_MAC_ADDR_CFM` 0x0074 | `rwnx_main.c:9387` |
| 9 | `MM_RESET_REQ` | 0x0000 | 0 | 0 | `MM_RESET_CFM` 0x0001 | `rwnx_main.c:9402` |
| 10 | `MM_VERSION_REQ` | 0x0004 | 0 | 0 | `MM_VERSION_CFM` 0x0005 | `rwnx_main.c:9409` |
| 11 | `ME_CONFIG_REQ` | 0x1400 | 5 (ME) | 112 | `ME_CONFIG_CFM` 0x1401 | `rwnx_main.c:9425-9434` |
| 12 | `ME_CHAN_CONFIG_REQ` | 0x1402 | 5 | 254 | `ME_CHAN_CONFIG_CFM` 0x1403 | `rwnx_main.c:9451-9461` (dopo `wiphy_register` e regdomain) |
| (12b) | `ME_CHAN_CONFIG_REQ` ripetuto | | | | | possibile dal `reg_notifier` (`rwnx_main.c:6823-6832`); per noi superfluo |

Tutti hanno `src_id = 100`. Tra 10 e 11 il driver calcola le capability
(`rwnx_handle_dynparams`, `rwnx_main.c:9413`; `rwnx_mod_params.c:1762-1835`) senza
inviare messaggi (il controllo delle feature FW è in `#if 0`,
`rwnx_mod_params.c:1764-1779`).

### 3.2 Dettaglio dei messaggi di init

**1. `DBG_MEM_READ_REQ`** — `struct dbg_mem_read_req` (`lmac_msg.h:3225-3228`),
costruzione `rwnx_msg_tx.c:4864-4882`.

| Off | Dim | Campo | Valore |
|---|---|---|---|
| 0 | 4 | `memaddr` | 0x40500000 |

CFM `struct dbg_mem_read_cfm` (8 byte, `lmac_msg.h:3231-3235`): `memaddr` @0,
`memdata` @4. Il driver ricava `chip_id = (memdata >> 16) & 0xFF` e
`chip_mcu_id = 1` se il bit 25 è 0 (`aicwf_compat_8800d80.c:110-113`). Per D81 in
modalità normale questi valori **non cambiano nient'altro** (usati solo con
`testmode == 1`, `aicwf_compat_8800d80.c:115-129`). È quindi opzionale, ma è un buon
primo "ping" del canale messaggi.

**`rwnx_plat_userconfig_load_8800d80`: è indispensabile?** No. Se il file manca,
la funzione stampa un errore e **ritorna 0** (`aicwf_compat_8800d80.c:50-55`) e si
usano i default compilati in `userconfig_info` (`rwnx_platform.c:60-208`). Il file
serve solo a cambiare potenze TX, offset e xtal. Il file di riferimento è
`riferimento/aic8800d80/fw/aic8800D80/aic_userconfig_8800d80.txt`; viene letto da
`rwnx_plat_nvram_set_value` (`rwnx_platform.c:2660` e seguenti, chiamata da
`rwnx_platform.c:3255` e seguenti). Differenze pratiche: con il file le potenze v3
sono più basse (18/16/15… invece di 20/18/16…); `lvl_adj_enable=0`, `ofst_enable=0`,
`xtal_enable=0` come nei default, quindi i messaggi 5 e 6 non partono comunque.

**2. `MM_SET_STACK_START_REQ`** — `struct mm_set_stack_start_req` (4 byte,
`lmac_msg.h:1602-1608`), costruzione `rwnx_msg_tx.c:1590-1611`.

| Off | Dim | Campo | Valore D81 |
|---|---|---|---|
| 0 | 1 | `is_stack_start` | 1 |
| 1 | 1 | `efuse_valid` | 0 |
| 2 | 1 | `set_vendor_info` | 0x20 (`CO_BIT(5)`, `ipc_shared.h:27`) |
| 3 | 1 | `fwtrace_redir` | 0 (`fwlog_en = false`, `rwnx_main.c:9238-9242`) |

CFM `struct mm_set_stack_start_cfm` (2 byte, `lmac_msg.h:1610-1614`):
`is_5g_support` @0, `vendor_info` @1. **`is_5g_support` decide se registrare la banda
5 GHz** (`rwnx_main.c:9274, 9284-9289`) e quindi cosa va in ME_CONFIG/ME_CHAN_CONFIG e
nella scansione.

**3. `MM_GET_FW_VERSION_REQ`** — parametro di 1 byte a zero (`rwnx_msg_tx.c:2300`).
CFM `struct mm_get_fw_version_cfm` (64 byte, `lmac_msg.h:2329-2333`):
`fw_version_len` @0, `fw_version[63]` @1 (stringa).

**4. `MM_SET_TXPWR_IDX_LVL_REQ`** (nome storico; trasporta la tabella v3) —
`rwnx_msg_tx.c:2463-2598`. Il parametro è `struct mm_set_txpwr_lvl_req`, che è una
**union** (`lmac_msg.h:1435-1443`): `param_len = sizeof(union) = 95` (la variante più
grande è v4), ma si riempiono solo i primi 69 byte (`txpwr_lvl_conf_v3_t`,
`lmac_msg.h:1397-1406`); i byte 69-94 restano 0.

| Off | Dim | Campo | Default compilato (`rwnx_platform.c:85-105`) |
|---|---|---|---|
| 0 | 1 | `enable` | 1 |
| 1 | 12 | `pwrlvl_11b_11ag_2g4` (1,2,5.5,11,6,9,12,18,24,36,48,54 Mbps) | 20,20,20,20,20,20,20,20,18,18,16,16 |
| 13 | 10 | `pwrlvl_11n_11ac_2g4` MCS0-9 | 20,20,20,20,18,18,16,16,16,16 |
| 23 | 12 | `pwrlvl_11ax_2g4` MCS0-11 | 20,20,20,20,18,18,16,16,16,16,15,15 |
| 35 | 12 | `pwrlvl_11a_5g` (primi 4 n/a) | 0x80,0x80,0x80,0x80,20,20,20,20,18,18,16,16 |
| 47 | 10 | `pwrlvl_11n_11ac_5g` | 20,20,20,20,18,18,16,16,16,15 |
| 57 | 12 | `pwrlvl_11ax_5g` | 20,20,20,20,18,18,16,16,16,15,14,14 |
| 69 | 26 | (resto della union) | 0 |

Valori in dBm, `s8`. Le `loss_*` sono disabilitate (`rwnx_platform.c:127-132`), quindi
nessuna sottrazione (`rwnx_msg_tx.c:2491-2513`). Se `enable == 0` il messaggio non
parte (`rwnx_msg_tx.c:2516-2518`).

**5/6.** Non inviati con i default (vedi tabella). Per riferimento: lvl_adj usa
`txpwr_lvl_adj_conf_t` (10 byte, `lmac_msg.h:1422-1427, 1445-1451`), ofst2x
`struct mm_set_txpwr_ofst_req` (86 byte).

**7. `MM_SET_RF_CALIB_REQ`** — `struct mm_set_rf_calib_req` (24 byte,
`lmac_msg.h:1298-1308`); per D81 si usa il ramo non-v2 (`rwnx_msg_tx.c:1454-1499`).

| Off | Dim | Campo | Valore D81 | Riga |
|---|---|---|---|---|
| 0 | 4 | `cal_cfg_24g` | 0x00000F8F | `rwnx_msg_tx.c:1472-1474` |
| 4 | 4 | `cal_cfg_5g` | 0x00000F0F | idem |
| 8 | 4 | `param_alpha` | 0x0C34C008 | `rwnx_msg_tx.c:1484` |
| 12 | 4 | `bt_calib_en` | 0 | `rwnx_msg_tx.c:1485` |
| 16 | 4 | `bt_calib_param` | 0x00264203 | `rwnx_msg_tx.c:1486` |
| 20 | 1 | `xtal_cap` | 0 (xtal disabilitato) | `rwnx_msg_tx.c:1488-1497`; `rwnx_platform.c:203-207` |
| 21 | 1 | `xtal_cap_fine` | 0 | idem |
| 22 | 2 | padding | 0 | |

CFM `struct mm_set_rf_calib_cfm` (16 byte, `lmac_msg.h:1324-1330`): quattro indirizzi
u32 (rxgain 2.4, rxgain 5, txgain 2.4, txgain 5); il driver non li usa per D81. La
calibrazione può richiedere tempo: il driver la aspetta con il timeout standard di
4 s.

**8. `MM_GET_MAC_ADDR_REQ`** — `struct mm_get_mac_addr_req` (4 byte,
`lmac_msg.h:1341-1344`): `get` (u32) = 1 (`rwnx_msg_tx.c:1520`).
CFM `struct mm_get_mac_addr_cfm` (6 byte, `lmac_msg.h:1346-1349`): MAC in ordine di
rete. Se i primi 4 byte sono tutti 0 l'efuse è vuoto e il driver usa
`88:00:33:77:xx:xx` con gli ultimi 2 byte casuali (`rwnx_main.c:9094, 9119,
9389-9394`). Il MAC finale va in `wiphy->perm_addr` (`rwnx_main.c:9399`) e la prima
interfaccia (indice 0) lo usa così com'è (`rwnx_main.c:2012-2032`).

**9. `MM_RESET_REQ`** — nessun parametro (`rwnx_msg_tx.c:552-564`).

**10. `MM_VERSION_REQ`** — nessun parametro (`rwnx_msg_tx.c:587-599`). CFM
`struct mm_version_cfm` (28 byte, `lmac_msg.h:760-778`): `version_lmac` @0,
`version_machw_1` @4, `version_machw_2` @8, `version_phy_1` @12, `version_phy_2` @16,
`features` @20, `max_sta_nb` @24 (u16), `max_vif_nb` @26.

**11. `ME_CONFIG_REQ`** — `struct me_config_req` (112 byte, `lmac_msg.h:1989-2015`),
costruzione `rwnx_msg_tx.c:3141-3283`. Le capability vengono dalla banda 5 GHz se
`is_5g_support`, altrimenti dalla 2.4 (`rwnx_msg_tx.c:3169-3179`); l'HE sempre dalla
2.4 (stessa struttura condivisa, `rwnx_main.c:344-347, 360, 376`).

| Off | Dim | Campo | Valore D81 (calcolato a mano, kernel ≥ 5.13, 5 GHz presente) | Fonte |
|---|---|---|---|---|
| 0 | 2 | `ht_cap.ht_capa_info` | 0x0963 (LDPC, 20/40, SGI20, SGI40, RX STBC 1, max A-MSDU) | `rwnx_mod_params.c:1157-1199`; `rwnx_msg_tx.c:3199` |
| 2 | 1 | `ht_cap.a_mpdu_param` | 0x1F (factor 64K=3, density 16 µs=7<<2) | `rwnx_main.c:90-91`; `rwnx_msg_tx.c:3200-3202` |
| 3 | 16 | `ht_cap.mcs_rate` | `FF 00 00 00 01 00 00 00 00 00 96 00 01 00 00 00` (MCS0-7 + MCS32, rx_highest 150, tx_params 0x01) | `rwnx_mod_params.c:1164-1195`; `rwnx_main.c:92-96` |
| 20 | 2 | `ht_extended_capa` | 0 | `rwnx_msg_tx.c:3205` |
| 24 | 4 | `tx_beamforming_capa` | 0 | `rwnx_msg_tx.c:3206` |
| 28 | 1 | `asel_capa` | 0 | `rwnx_msg_tx.c:3207` |
| 32 | 4 | `vht_cap.vht_capa_info` | 0x03987131 | `rwnx_mod_params.c:1039-1076`; `rwnx_main.c:102-103` |
| 36 | 2 | `vht_cap.rx_mcs_map` | 0xFFFE (1 SS, MCS0-9) | `rwnx_mod_params.c:1102-1112` |
| 38 | 2 | `vht_cap.rx_highest` | 390 (0x0186) | `rwnx_mod_params.c:250-263, 1106` |
| 40 | 2 | `vht_cap.tx_mcs_map` | 0xFFFE | `rwnx_mod_params.c:1114-1125` |
| 42 | 2 | `vht_cap.tx_highest` | 390 | idem |
| 44 | 6 | `he_cap.mac_cap_info` | `00 00 02 00 00 00` | `rwnx_mod_params.c:1367` |
| 50 | 11 | `he_cap.phy_cap_info` | `06 E0 2B 58 0D C0 CF 00 02 30 00` | `rwnx_mod_params.c:1368-1453` (valori dei bit uguali a `lmac_mac.h:466-493`) |
| 62 | 12 | `he_cap.mcs_supp` rx80,tx80,rx160,tx160,rx80p80,tx80p80 | `FE FF FE FF FF FF FF FF FF FF FF FF` | `rwnx_mod_params.c:1455-1489` |
| 74 | 25 | `he_cap.ppe_thres` | `38 1C C7 01` + 21×00 | `rwnx_main.c:157`; `rwnx_mod_params.c:1368-1377` |
| 100 | 2 | `tx_lft` | 1000 (0x03E8) | `rwnx_tx.h:36`; `rwnx_mod_params.c:66` |
| 102 | 1 | `phy_bw_max` | 2 (`PHY_CHNL_BW_80`, `use_80` forzato per D81) | `rwnx_msg_tx.c:3258-3264`; `rwnx_mod_params.c:1794-1802` |
| 103 | 1 | `ht_supp` | 1 | |
| 104 | 1 | `vht_supp` | 1 | |
| 105 | 1 | `he_supp` | 1 | |
| 106 | 1 | `he_ul_on` | 0 | `rwnx_mod_params.c:39` |
| 107 | 1 | `ps_on` | 1 | `rwnx_mod_params.c:65` |
| 108 | 1 | `ant_div_on` | 1 | `rwnx_mod_params.c:90` |
| 109 | 1 | `dpsm` | 0 | `rwnx_mod_params.c:74` |
| 110 | 2 | padding | 0 | |

Questi valori sono quelli che il driver Linux manderebbe; per la sola scansione
probabilmente il firmware è tollerante, ma non posso verificarlo. Su kernel < 5.13 o
< 4.20 cambiano alcuni bit HE (`rwnx_mod_params.c:1397-1448`).

**12. `ME_CHAN_CONFIG_REQ`** — `struct me_chan_config_req` (254 byte,
`lmac_msg.h:2018-2028`), costruzione `rwnx_msg_tx.c:3285-3376`. Elementi
`struct mac_chan_def` (6 byte, `lmac_mac.h:116-126`):

| Off | Dim | Campo |
|---|---|---|
| 0 | 2 | `freq` (MHz) |
| 2 | 1 | `band` (0 = 2.4 GHz, 1 = 5 GHz; `lmac_mac.h:71-79`, coincide con `NL80211_BAND_*`) |
| 3 | 1 | `flags` (bit0 `CHAN_NO_IR`, bit1 `CHAN_DISABLED`, bit2 `CHAN_RADAR`; `lmac_mac.h:105-113`) |
| 4 | 1 | `tx_power` (dBm, s8) |
| 5 | 1 | padding |

| Off | Dim | Campo | Valore |
|---|---|---|---|
| 0 | 84 | `chan2G4[14]` | 2412, 2417, … 2472 (passo 5), 2484; band 0, flags 0, tx_power 20 |
| 84 | 168 | `chan5G[28]` | 5180, 5200, 5220, 5240, 5260, 5280, 5300, 5320, 5500, 5520, 5540, 5560, 5580, 5600, 5620, 5640, 5660, 5680, 5700, 5720, 5745, 5765, 5785, 5805, 5825 (25 voci); band 1, flags 0, tx_power 20; voci 25-27 a zero |
| 252 | 1 | `chan2G4_cnt` | 14 |
| 253 | 1 | `chan5G_cnt` | 25 (0 se `is_5g_support == 0`) |

Fonti: tabelle canali `rwnx_main.c:220-250, 253-340` con `n_channels` 14 e 25
(`rwnx_main.c:352, 368`); flags = `CHAN_DISABLED` solo se il canale è disabilitato,
gli altri flag compaiono solo con `CONFIG_RADAR_OR_IR_DETECT` (`rwnx_msg_tx.c:135-149,
3324-3327`); `tx_power = min(max_power, 127)` (`rwnx_msg_tx.c:151-154, 3330`).
`max_power` parte da 30 (`rwnx_main.c:199-202`) e il regdomain "00" del driver
(`regdb.c:33-42`, 2380-2520 MHz e 5140-5980 MHz, 20 dBm, nessun flag) lo porta a 20
(valore dedotto dal comportamento di cfg80211, **da verificare**; se il regdomain non
venisse applicato sarebbe 30). Il country code (`ccode`) è usato solo con
`CONFIG_POWER_LIMIT` (`rwnx_msg_tx.c:3290-3318`), quindi qui è irrilevante.

## 4. Apertura dell'interfaccia (station)

Il driver crea `wlan0` in `rwnx_cfg80211_init` senza messaggi
(`rwnx_main.c:9473-9474`). I messaggi partono in `rwnx_open` (`rwnx_main.c:1334-1488`):

| # | Messaggio | ID | dest | P | CFM | Riga |
|---|---|---|---|---|---|---|
| 13 | `MM_START_REQ` (solo se è la prima interfaccia) | 0x0002 | 0 | 72 | `MM_START_CFM` 0x0003 | `rwnx_main.c:1358-1362` |
| 14 | `MM_SET_COEX_REQ` | 0x0065 | 0 | 16 | `MM_SET_COEX_CFM` 0x0066 | `rwnx_main.c:1370-1374` |
| 15 | `MM_ADD_IF_REQ` | 0x0006 | 0 | 10 | `MM_ADD_IF_CFM` 0x0007 | `rwnx_main.c:1431-1447` |

**`MM_START_REQ`** — `struct mm_start_req` (72 byte, `lmac_msg.h:566-574`),
`rwnx_msg_tx.c:566-585`.

| Off | Dim | Campo | Valore |
|---|---|---|---|
| 0 | 64 | `phy_cfg.parameters[16]` | tutto 0 (`rwnx_hw->phy.cfg` non viene mai riempito: l'unico punto è in `#if 0`, `rwnx_mod_params.c:1691-1718`) |
| 64 | 4 | `uapsd_timeout` | 300 (`rwnx_mod_params.c:44`; l'azzeramento condizionato a `rwnx_mod_params.c:454-456` è dentro una funzione mai chiamata) |
| 68 | 2 | `lp_clk_accuracy` | 20 (`rwnx_mod_params.c:64`) |
| 70 | 2 | padding | 0 |

**`MM_SET_COEX_REQ`** — `struct mm_set_coex_req` (16 byte, `lmac_msg.h:1254-1262`),
`rwnx_msg_tx.c:1097-1123`, chiamata con `(0, 1)`.

| Off | Dim | Campo | Valore |
|---|---|---|---|
| 0 | 1 | `bt_on` | 1 |
| 1 | 1 | `disable_coexnull` | 0 |
| 2 | 1 | `enable_nullcts` | 1 |
| 3 | 1 | `enable_periodic_timer` | 0 |
| 4 | 1 | `coex_timeslot_set` | 0 |
| 8 | 8 | `coex_timeslot[2]` | 0, 0 |

È legato alla coesistenza col Bluetooth (interfacce 0/1); per la scansione
probabilmente non è indispensabile ma il driver lo manda sempre.

**`MM_ADD_IF_REQ`** — `struct mm_add_if_req` (10 byte, `lmac_msg.h:658-666`),
`rwnx_msg_tx.c:601-655`.

| Off | Dim | Campo | Valore |
|---|---|---|---|
| 0 | 1 | `type` | 0 = `MM_STA` (`lmac_msg.h:428-440`) |
| 1 | 1 | padding | 0 |
| 2 | 6 | `addr` | MAC dell'interfaccia (byte grezzi, `memcpy` in `rwnx_msg_tx.c:615`) |
| 8 | 1 | `p2p` | 0 (`rwnx_main.c:1432` passa `false`) |
| 9 | 1 | padding | 0 |

CFM `struct mm_add_if_cfm` (2 byte, `lmac_msg.h:744-750`): `status` @0 (0 = ok,
`rwnx_main.c:1437-1440`), `inst_nbr` @1 = **indice VIF** da usare come `vif_idx` nella
scansione (`rwnx_main.c:1444`).

Le uniche altre azioni di `rwnx_open` riguardano DC/DW, P2P, AP_VLAN e monitor
(`rwnx_main.c:1364-1369, 1384-1427, 1459-1476`): non si applicano.

## 5. Scansione

Ingresso: `rwnx_cfg80211_scan` (`rwnx_main.c:2895-2958`) → `rwnx_send_scanu_req`
(`rwnx_msg_tx.c:4088-4224`).

### 5.1 IE aggiuntivi (opzionale): `SCANU_VENDOR_IE_REQ`

Solo se la richiesta cfg80211 porta IE (`param->ie`, `rwnx_msg_tx.c:4170-4196`). Per
una prima scansione minima: **non mandarlo** e lasciare `add_ies = add_ie_len = 0`.
Per riferimento: ID 0x1007, dest 4, `struct scanu_vendor_ie_req` (260 byte,
`lmac_msg.h:1876-1881`): `add_ie_len` u16 @0, `vif_idx` @2, `ie[256]` @3. CFM
`SCANU_VENDOR_IE_CFM` 0x1008. Va mandato **prima** di `SCANU_START_REQ`. Quali IE
metta di suo il firmware nelle probe request (rates, HT…) non risulta dal codice host:
**da verificare**.

### 5.2 `SCANU_START_REQ` — ID 0x1000, dest 4 (`TASK_SCANU`), src 100, P = 376

`struct scanu_start_req` (`lmac_msg.h:1851-1874`):

| Off | Dim | Campo | Valore per scansione completa in station | Riga |
|---|---|---|---|---|
| 0 | 252 | `chan[42]` (`mac_chan_def`, 6 byte l'uno) | 39 voci: 14 canali 2.4 GHz poi 25 canali 5 GHz, stesse frequenze di §3.2-12; `band` 0/1; `flags` 0; `tx_power` 20 (`max_reg_power`); voci 39-41 a zero | `rwnx_msg_tx.c:4207-4214` |
| 252 | 99 | `ssid[3]` (`mac_ssid`: `length` u8 + `array[32]`, 33 byte, `lmac_mac.h:54-60`) | ssid[0]: length 0 (SSID jolly = probe broadcast); ssid[1..2] a zero | `rwnx_msg_tx.c:4118-4122` |
| 351 | 1 | padding | 0 | |
| 352 | 6 | `bssid` | FF FF FF FF FF FF (`mac_addr_bcst`) | `rwnx_msg_tx.c:30, 4111` |
| 358 | 2 | padding | 0 | |
| 360 | 4 | `add_ies` | 0 | `rwnx_msg_tx.c:4191-4192, 4199-4200` |
| 364 | 2 | `add_ie_len` | 0 | idem |
| 366 | 1 | `vif_idx` | `inst_nbr` da `MM_ADD_IF_CFM` (di solito 0) | `rwnx_msg_tx.c:4108` |
| 367 | 1 | `chan_cnt` | 39 (14 se niente 5 GHz) | `rwnx_msg_tx.c:4109` |
| 368 | 1 | `ssid_cnt` | 1 | `rwnx_msg_tx.c:4110` |
| 369 | 1 | `no_cck` | 0 | `rwnx_msg_tx.c:4112` |
| 370 | 2 | padding | 0 | |
| 372 | 4 | `duration` | 0 (mai impostato: il FW usa il suo default) | `lmac_msg.h:1872-1873` |

Trasferimento USB: 392 byte, header `84 01 11 00`.

Note:
- `ssid_cnt` e SSID: con `iw dev wlan0 scan` cfg80211 passa 1 SSID vuoto (scansione
  attiva broadcast). Con `ssid_cnt = 0` cosa faccia il firmware (scansione passiva?)
  non risulta dal codice: **da verificare**. Con `CONFIG_RADAR_OR_IR_DETECT` attivo,
  `ssid_cnt == 0` imposterebbe `CHAN_NO_IR` su tutti i canali (`rwnx_msg_tx.c:4114-4117`),
  il che fa pensare che `NO_IR` significhi "solo ascolto".
- L'ordine dei canali è quello in cui cfg80211 li elenca (banda 2.4 poi 5).
- Il canale 14 (2484) e i canali DFS 5 GHz non hanno alcun flag nel regdomain "00"
  del driver (`regdb.c:38-40`), quindi il FW li sonda attivamente. In Italia il
  canale 14 non è ammesso e sui DFS non si dovrebbe trasmettere senza CAC: valuta di
  escludere il 14 e di mettere `CHAN_NO_IR` (bit0) sui DFS (52-64, 100-144). Che il FW
  rispetti `CHAN_NO_IR` in scansione è plausibile ma **da verificare**.

### 5.3 Cosa arriva

1. **`SCANU_START_CFM_ADDTIONAL` (0x1009)** — è la CFM che `rwnx_send_scanu_req`
   aspetta (`rwnx_msg_tx.c:4217`), con il timeout normale di 4 s. Non ha handler
   (`rwnx_msg_rx.c:1680-1683`) e il driver non ne legge i parametri (`cfm = NULL`):
   struttura **sconosciuta**. Dato che una scansione su 39 canali dura più di 4 s,
   è quasi certo che arrivi subito, come "richiesta accettata": **da verificare**.
2. **`SCANU_RESULT_IND` (0x1004)**, una per ogni beacon/probe response ricevuto,
   gestita da `rwnx_rx_scanu_result_ind` (`rwnx_msg_rx.c:712-839`).
3. **`SCANU_START_CFM` (0x1001)** — fine scansione: nessun comando la aspetta, quindi
   viene trattata come indicazione da `rwnx_rx_scanu_start_cfm`
   (`rwnx_msg_rx.c:645-710`), che chiama `cfg80211_scan_done` e azzera `scanning`.
   Parametri `struct scanu_start_cfm` (3 byte, `lmac_msg.h:1884-1892`): `vif_idx` @0,
   `status` @1, `result_cnt` @2 (il driver non li legge).

**`struct scanu_result_ind`** (`lmac_msg.h:1895-1913`), dall'offset 16 del pacchetto
USB:

| Off param | Off USB | Dim | Campo |
|---|---|---|---|
| 0 | 16 | 2 | `length` = lunghezza del frame 802.11 in `payload` |
| 2 | 18 | 2 | `framectrl` (copia del Frame Control: 0x0080 beacon, 0x0050 probe response) |
| 4 | 20 | 2 | `center_freq` (MHz) |
| 6 | 22 | 1 | `band` (0 = 2.4, 1 = 5) |
| 7 | 23 | 1 | `sta_idx` (0xFF se sconosciuto) |
| 8 | 24 | 1 | `inst_nbr` (VIF, 0xFF se sconosciuto) |
| 9 | 25 | 1 | `rssi` (s8, **dBm**; il driver lo moltiplica per 100 per cfg80211, `rwnx_msg_rx.c:769`) |
| 10 | 26 | 2 | padding |
| 12 | 28 | `length` | `payload`: frame di management completo dal Frame Control |

Dentro `payload` (layout standard `ieee80211_mgmt`, usato in
`rwnx_msg_rx.c:719, 759-769`):

| Off nel frame | Dim | Campo |
|---|---|---|
| 0 | 2 | Frame Control |
| 2 | 2 | Duration |
| 4 | 6 | DA |
| 10 | 6 | SA |
| **16** | 6 | **BSSID** (`mgmt->bssid`) |
| 22 | 2 | Seq ctrl |
| 24 | 8 | Timestamp (il driver lo sovrascrive col tempo di boot) |
| 32 | 2 | Beacon interval |
| 34 | 2 | Capability |
| **36** | `length − 36` | **IE**: l'SSID è l'IE 0 (`[0x00, len, ssid…]`), il canale "vero" è nell'IE 3 (DS Parameter Set) o nell'HT Operation (IE 61) |

Il canale si ottiene da `center_freq`: 2.4 GHz `ch = (f − 2407) / 5`, eccetto
2484 → 14; 5 GHz `ch = (f − 5000) / 5`. Il driver usa `ieee80211_get_channel` con la
frequenza (`rwnx_msg_rx.c:740`) e `ieee80211_frequency_to_channel` solo nei log
(`rwnx_msg_tx.c:4209`). Attenzione: un AP sul canale adiacente può essere ricevuto
con `center_freq` di un canale vicino; se vuoi il canale dichiarato dall'AP leggi
l'IE 3.

Se `length` contenga o no l'FCS non è scritto; il driver calcola la lunghezza degli
IE come `length − 36` senza togliere 4 byte, quindi presumibilmente **senza FCS**.

### 5.4 Annullare la scansione

`SCANU_CANCEL_REQ` 0x100A, dest 4, P = 0 (`struct scan_cancel_req` vuota,
`lmac_msg.h:1805-1807`; `rwnx_msg_tx.c:4226-4240`) → `SCANU_CANCEL_CFM` 0x100B,
`status` u8. Il driver Linux non ne ha bisogno in condizioni normali (lo manda solo
alla chiusura se sta scansionando, `rwnx_main.c:1584`).

### 5.5 Chiusura pulita (per riferimento)

`rwnx_close`: eventuale `SCANU_CANCEL_REQ`, poi `MM_REMOVE_IF_REQ` (0x0008,
`struct mm_remove_if_req` = `inst_nbr` u8, `lmac_msg.h:753-757`), e se era l'ultima
interfaccia `MM_RESET_REQ`, `ME_CONFIG_REQ`, `ME_CHAN_CONFIG_REQ`
(`rwnx_main.c:1584, 1622, 1632, 1691-1705`). Alla rimozione del driver
`MM_SET_STACK_START_REQ` con tutti i campi a 0 (`rwnx_main.c:9617`).

## 6. Messaggi che il firmware può mandare spontaneamente

Tutti con tipo USB 0x11 salvo dove indicato. Gestione minima consigliata: loggare
l'ID e ignorare, salvo dove scritto.

| ID | Nome | Cosa fare | Rif. |
|---|---|---|---|
| tipo 0x13 | log firmware (testo) | stampare come stringa (lunghezza `pkt_len`) | `rwnx_msg_rx.c:1747-1760`; `aicwf_txrxif.c:799-800` |
| tipo 0x12 | `USB_TYPE_CFG_DATA_CFM` | ignorare (riguarda TX dati) | `aicwf_txrxif.c:796-797` |
| 0x1004 | `SCANU_RESULT_IND` | risultato di scansione | §5.3 |
| 0x1001 | `SCANU_START_CFM` | fine scansione | §5.3 |
| 0x004F | `MM_CHANNEL_SURVEY_IND` | facoltativo: `freq` u16 @0, `noise_dbm` s8 @2, `chan_time_ms` u32 @4, `chan_time_busy_ms` u32 @8 (12 byte); quando venga mandata non risulta dal codice host | `lmac_msg.h:1174-1184`; `rwnx_msg_rx.c:317-346` |
| 0x0095 | `MM_FW_PANIC_IND` | errore grave: `len` u32 @0, `info[384]` @4 (versione FW nei primi 36 byte, poi registri e stack) | `lmac_msg.h:1711-1715`; `rwnx_msg_rx.c:1608-1641` |
| 0x0096 | `MM_FW_ASSERT_IND` | `len` u32 @0, testo @4 | `lmac_msg.h:1717-1721`; `rwnx_msg_rx.c:1643-1656` |
| 0x0408 | `DBG_ERROR_IND` | errore LMAC/MAC HW (handler vuoto nel driver) | `rwnx_msg_rx.c:1587-1594, 1708-1710` |
| 0x0044 / 0x0045 | `MM_CHANNEL_SWITCH_IND` / `PRE_SWITCH_IND` | ignorare (contesti di canale, con connessione o ROC) | `rwnx_msg_rx.c:1661-1662` |
| 0x0048 | `MM_REMAIN_ON_CHANNEL_EXP_IND` | ignorare | `rwnx_msg_rx.c:1663` |
| 0x0049 / 0x004A / 0x004D | PS change / traffic req / P2P PS | ignorare (AP/P2P) | `rwnx_msg_rx.c:1664-1666` |
| 0x004E / 0x0058 / 0x0059 | CSA counter / finish / traffic | ignorare | `rwnx_msg_rx.c:1667-1669` |
| 0x0055 / 0x0057 / 0x0060 | P2P NoA / RSSI status / packet loss | ignorare | `rwnx_msg_rx.c:1671-1673` |
| 0x007D / 0x008B | `MM_APM_STALOSS_IND` / `MM_RADAR_DETECT_IND` | ignorare | `rwnx_msg_rx.c:1674-1675` |
| 0x1406 / 0x140B | ME TKIP MIC failure / TX credits update | ignorare | `rwnx_msg_rx.c:1685-1688` |
| 0x1802 / 0x1805 / 0x1806 | SM connect / disconnect / ext auth | solo dopo una connessione | `rwnx_msg_rx.c:1690-1694` |
| 0x0C0x, 0x240x | TDLS / MESH | ignorare | `rwnx_msg_rx.c:1699-1717` |
| altri | qualsiasi ID senza comando in attesa | ignorare | `rwnx_cmds.c:484-485` |

Durante l'init vera e propria il driver non prevede indicazioni particolari: ogni
passo aspetta solo la sua CFM. È possibile che arrivino righe di log (tipo 0x13)
anche con `fwtrace_redir = 0` (il driver le stampa comunque come "FWLOG-OVFL" quando
il log non è abilitato, `rwnx_msg_rx.c:1754-1757`).

## 7. Trappole

1. **Endpoint per ordine, non per numero** (§2.1): comandi su 0x02, ma devi
   **leggere sia 0x82 sia 0x81**, perché il parser del driver accetta messaggi da
   entrambi (`aicwf_txrxif.c:778-806, 940-967`).
2. **Due "parole extra" in posizioni diverse**: TX = `hdr(4) + dummy(4) + lmac_msg(8)
   + param`; RX = `hdr(4) + id/dest/src/len(8) + pattern(4) + param` (§2.2, §2.4).
3. **Lunghezza nell'header TX a 12 bit** (`& 0x0F` sul byte alto,
   `rwnx_cmds.c:584`) e uguale a `trasferimento − 4`; in RX è a 16 bit pieni.
4. **D81 = RX aggregato su 0x81** anche se il Makefile dice `CONFIG_USB_RX_AGGR=n`
   (`aicwf_usb.c:2340`): buffer da 20480 e più pacchetti per trasferimento.
5. **`param_len` di `MM_SET_TXPWR_IDX_LVL_REQ` = 95**, non 69: è `sizeof` di una union
   (`lmac_msg.h:1435-1443`).
6. **`MM_GET_FW_VERSION_REQ` ha P = 1**, non 0 (`rwnx_msg_tx.c:2300`).
7. **Padding interno delle strutture**: es. in `scanu_start_req` 1 byte a 351, 2 a
   358, 2 a 370; in `mm_add_if_req` `addr` sta a offset 2, non 1; in
   `mm_set_coex_req` `coex_timeslot` sta a 8. Usa strutture C con gli stessi tipi
   (senza `packed`) oppure gli offset di questo documento.
8. **`mac_addr` è `u16 array[3]`** (`lmac_mac.h:44-48`) ma il driver ci copia i 6 byte
   grezzi: scrivi i byte del MAC nell'ordine naturale.
9. **Endianness**: tutto LE. `framectrl`, `center_freq`, `length` nei risultati sono
   LE; i campi dentro il frame 802.11 seguono lo standard (anch'esso LE).
10. **Dipendenze da macro** (valori per questa build): `SCAN_CHANNEL_MAX = 42`,
    `SCAN_SSID_MAX = 3`, `MAC_DOMAINCHANNEL_24G_MAX = 14`,
    `MAC_DOMAINCHANNEL_5G_MAX = 28`, `MAC_SSID_LEN = 32`, `NX_VIRT_DEV_MAX = 4`,
    `NX_REMOTE_STA_MAX = 32`, `IPC_E2A_MSG_PARAM_SIZE = 256` parole,
    `CONFIG_RWNX_TL4` spento (con TL4 `u8_l`/`bool_l` diventerebbero 16 bit e tutti gli
    offset cambierebbero, `lmac_types.h:44-51`).
11. **ZLP su macOS**: il driver Linux delega lo ZLP al flag `URB_ZERO_PACKET`. In libusb
    l'equivalente `LIBUSB_TRANSFER_ADD_ZERO_PACKET` è documentato come supportato solo
    su Linux (da verificare per la tua versione di libusb): se un comando arrivasse a
    un multiplo di 512 byte, manda a mano un bulk OUT di lunghezza 0. Per i messaggi di
    questa specifica non succede.
12. **Timeout**: CFM 4000 ms (`rwnx_cmds.h:24`); completamento bulk OUT 5000 ms
    (`aicwf_txrxif.h:26`). Per la fine scansione il driver non ha timeout proprio;
    nel tuo driver mettine uno di sicurezza (es. 15 s: mia scelta, non del driver).
13. **Un comando alla volta**: il FW riceve i comandi in sequenza e il driver non ne
    manda un secondo prima della CFM del primo (§2.5). Durante la scansione,
    tra `SCANU_START_CFM_ADDTIONAL` e `SCANU_START_CFM`, il driver Linux rifiuta una
    seconda scansione (`rwnx_main.c:2935-2944`).
14. **Messaggi più grandi di 2048 byte** sull'EP 0x82 non sono previsti
    (`CONFIG_USB_RX_REASSEMBLE=n`): un beacon enorme potrebbe arrivare troncato.
    Il driver limita comunque i parametri copiati a 1024 byte (`rwnx_cmds.c:466-470`).
15. **`is_5g_support`**: se la CFM di `MM_SET_STACK_START_REQ` riporta 0, niente 5 GHz in
    ME_CONFIG/ME_CHAN_CONFIG/scansione (`chan5G_cnt = 0`, `chan_cnt = 14`), e le
    capability HT/VHT di ME_CONFIG vengono prese dalla banda 2.4
    (`rwnx_msg_tx.c:3174-3178`). Il driver riempie la VHT della 2.4 con la stessa
    logica della 5 GHz (`rwnx_mod_params.c:939-1034`, `vht_supported = true`): i valori
    dovrebbero coincidere con quelli di §3.2-11, ma non li ho ricontrollati riga per
    riga.

## 8. Punti incerti (riepilogo)

- Ordine di arrivo di `SCANU_START_CFM_ADDTIONAL` (presunto subito) e
  `SCANU_START_CFM` (presunto a fine scansione), e struttura di ADDTIONAL.
- Valore esatto di `pkt_len` nei messaggi RX (presunto `12 + param_len`).
- Avanzamento senza arrotondamento dei frame dati nel buffer aggregato (§2.4).
- `tx_power = 20` nei canali dipende da come cfg80211 applica il regdomain del driver.
- Valori di `ME_CONFIG_REQ` calcolati a mano per kernel ≥ 5.13; il firmware potrebbe
  accettare anche valori diversi.
- Comportamento del FW con `ssid_cnt = 0` e con `CHAN_NO_IR` in scansione.
- IE che il FW aggiunge di suo alle probe request.
- Supporto ZLP di libusb su macOS.

## Appendice — ID dei messaggi usati (calcolati dagli enum, `lmac_msg.h`)

Task (`lmac_msg.h:30-67`): MM 0, DBG 1, SCAN 2, TDLS 3, SCANU 4, ME 5, SM 6, APM 7,
BAM 8, MESH 9, RXU 10, RM 11, API 12. ID = `(task << 10) | indice`
(`lmac_msg.h:124-127`). Negli enum MM, SCANU, ME e DBG non ci sono `#ifdef` che
spostano gli indici (l'unico `#ifdef` di `lmac_msg.h`, riga 1233, avvolge solo due
strutture ARP).

| Nome | ID | Nome | ID |
|---|---|---|---|
| MM_RESET_REQ / CFM | 0x0000 / 0x0001 | MM_SET_RF_CALIB_REQ / CFM | 0x0069 / 0x006A |
| MM_START_REQ / CFM | 0x0002 / 0x0003 | MM_GET_MAC_ADDR_REQ / CFM | 0x0073 / 0x0074 |
| MM_VERSION_REQ / CFM | 0x0004 / 0x0005 | MM_SET_TXPWR_IDX_LVL_REQ / CFM | 0x0077 / 0x0078 |
| MM_ADD_IF_REQ / CFM | 0x0006 / 0x0007 | MM_SET_TXPWR_OFST_REQ / CFM | 0x0079 / 0x007A |
| MM_REMOVE_IF_REQ / CFM | 0x0008 / 0x0009 | MM_SET_STACK_START_REQ / CFM | 0x007B / 0x007C |
| MM_SET_COEX_REQ / CFM | 0x0065 / 0x0066 | MM_GET_FW_VERSION_REQ / CFM | 0x0080 / 0x0081 |
| MM_SET_TXPWR_LVL_ADJ_REQ / CFM | 0x0089 / 0x008A | MM_FW_PANIC_IND / ASSERT_IND | 0x0095 / 0x0096 |
| DBG_MEM_READ_REQ / CFM | 0x0400 / 0x0401 | DBG_ERROR_IND | 0x0408 |
| SCANU_START_REQ / CFM | 0x1000 / 0x1001 | SCANU_RESULT_IND | 0x1004 |
| SCANU_VENDOR_IE_REQ / CFM | 0x1007 / 0x1008 | SCANU_START_CFM_ADDTIONAL | 0x1009 |
| SCANU_CANCEL_REQ / CFM | 0x100A / 0x100B | ME_CONFIG_REQ / CFM | 0x1400 / 0x1401 |
| ME_CHAN_CONFIG_REQ / CFM | 0x1402 / 0x1403 | MM_CHANNEL_SURVEY_IND | 0x004F |
