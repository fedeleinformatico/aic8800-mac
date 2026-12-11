# aic8800-mac — AIC8800 USB Wi-Fi 6 dongles on Apple Silicon Macs, without a driver

Cheap "AX1800 / AX900 Wi-Fi 6" USB dongles based on the **AIC8800D80** chip ship with a
Windows-only driver. On Apple Silicon Macs there is no driver at all, and third-party
Wi-Fi kernel drivers are not possible there.

This project drives the dongle **entirely from user space** through libusb: no kernel
extension, no DriverKit entitlement, no lowered system security. The typical use is a
**second Wi-Fi connection**: the Mac's built-in Wi-Fi stays on your internet network
while the dongle joins another one (a show-control LAN, a projector, a headset, an
installation network…). Only that network's subnet is routed through the dongle.

> **Status: working prototype.** Tested on a MacBook Pro M4 (macOS 27) with one
> AIC8800D80 dongle (chip revision U03). Use at your own risk.

<p align="center">
  <img src="docs/img/barra-dei-menu.png" width="820" alt="The app lives in the macOS menu bar; clicking its icon opens the panel">
</p>

<p align="center">
  <img src="docs/img/pannello-attiva.png" width="260" alt="Menu bar app: dongle to activate">
  <img src="docs/img/pannello-reti.png" width="260" alt="Menu bar app: available networks">
  <img src="docs/img/pannello-connessa.png" width="260" alt="Menu bar app: connected">
</p>
<p align="center"><sub>A menu bar app (Italian UI): the icon sits in the top bar next to the
system ones; the panel lets you activate the dongle, pick a network and connect.
Sample data, not real networks.</sub></p>

| Feature | Status |
|---|---|
| Mode switch (USB storage → Wi-Fi) | ✅ tested (needs `sudo`) |
| Firmware upload | ✅ tested, no `sudo` |
| Scan, 2.4 + 5 GHz | ✅ tested |
| WPA2-Personal (CCMP), mixed WPA2/WPA3 networks | ✅ tested, incl. DHCP and traffic |
| WPA3-Personal only (SAE hunting-and-pecking, PMF/IGTK) | ✅ tested on an Android hotspot, incl. DHCP and traffic |
| Menu bar app | ✅ tested |
| IPv6, SAE H2E, A-MSDU RX, RX reordering, roaming | ❌ not implemented |

## How it works

```
USB 1111:1111 (fake CD with Windows driver)
   │  sudo src/aic_switch        two vendor SCSI commands
   ▼
USB a69c:8d80 (bootloader)
   │  src/aic_loadfw             patches + full-MAC firmware via debug memory writes
   ▼
USB a69c:8d81 (firmware running)
   │  sudo src/aic_wifi          init, scan, connect, WPA2/WPA3 handshake in user space,
   ▼                             data path ⇄ utun interface (ARP + DHCP done by the program)
utunN with an address on the second network
```

The chip is a full-MAC design: association and encryption run in the firmware, while
the host does the 4-way handshake (and SAE for WPA3), exactly like `wpa_supplicant`
would on Linux. Everything is reimplemented in `src/`:

| File | Role |
|---|---|
| `src/aic_switch.c` | mode switch from USB storage to Wi-Fi |
| `src/aic_loadfw.c` | firmware loader |
| `src/aic_scan.c` | standalone scan |
| `src/aic_wifi.c` | firmware init, connection, keys, data path |
| `src/wpa.c` | WPA2/WPA3 4-way and group handshake (no wpa_supplicant) |
| `src/sae.c` | SAE (WPA3) on P-256, hunting-and-pecking |
| `src/net.c` | utun interface, ARP, minimal DHCP client |
| `gui/AICWifi.swift` | SwiftUI menu bar app driving the tools above |
| `docs/` | byte-level protocol notes derived from the Linux driver (Italian) |

## Requirements

- Apple Silicon Mac, macOS 13 or later
- Xcode Command Line Tools (`xcode-select --install`)
- Homebrew packages: `brew install libusb openssl@3`
- An AIC8800D80 dongle (shows up as USB `1111:1111` "AIC", then `a69c:8d80`)

## Build

```bash
scripts/get_firmware.sh     # downloads firmware + reference Linux driver (~5 MB) into riferimento/
make -C src                 # command line tools
make -C src test            # crypto self-tests (official vectors + simulated SAE exchange)
gui/build.sh                # menu bar app → "Wi-Fi AX1800.app" in the project folder
```

Keep the app in the project folder: it finds the tools next to itself.

## Use

**App:** open `Wi-Fi AX1800.app`, click the icon in the menu bar → *Attiva chiavetta*
(asks for the Mac password once) → pick a network → enter its password → *Connetti*
(asks for the Mac password again: creating the network interface needs root).
Wi-Fi passwords are stored in the macOS Keychain, only after a successful connection.

**Known limitation:** the Mac password is asked every time (on each activation and each
connection). The planned fix is a small privileged helper (LaunchDaemon) installed once:
root-owned binaries in a protected system folder, accepting only three commands
(activate, connect, disconnect) and only from the user who installed it, removable from
the app. Not implemented yet.

**Command line**, from the project folder:

```bash
sudo src/aic_switch                                  # after every replug
src/aic_loadfw riferimento/aic8800d80/fw/aic8800D80  # after every replug
src/aic_scan
sudo src/aic_wifi        # reads WIFI_SSID / WIFI_PASS from .env; Ctrl+C to disconnect
```

Without `sudo`, `aic_wifi` connects, completes the handshake and gets a DHCP lease but
does not create the interface: handy for testing.

## Security notes

- Root is used only to switch the USB mode and to create the `utun` interface.
- Only the subnet of the dongle's network is routed through it; the default route is
  never touched. If that subnet is already reachable through another interface of the
  Mac, the interface is not configured.
- The Wi-Fi password never appears on a command line: the app hands it over through a
  one-shot file readable only by the user, deleted as soon as it is read.

## Credits and license

Protocol details were derived by reading the GPL-2.0 Linux driver published at
[shenmintao/aic8800d80](https://github.com/shenmintao/aic8800d80) (based on the AIC /
Radxa driver). This repository contains no code or firmware from it; the firmware
files belong to AICSemi and are downloaded by `scripts/get_firmware.sh`.

Released under the **GNU General Public License v2.0**, like the driver it was derived
from. Not affiliated with AICSemi, Apple or any dongle vendor.

---

## In italiano

Le chiavette USB Wi-Fi 6 "AX1800" con chip **AIC8800D80** non hanno driver per i Mac con
chip Apple. Questo progetto le fa funzionare come **seconda scheda Wi-Fi** senza driver
di sistema: il Wi-Fi interno resta sulla rete con internet, la chiavetta si collega a
un'altra rete e solo quella sottorete passa da lei.

Per iniziare: `scripts/get_firmware.sh`, poi `make -C src` e `gui/build.sh`, poi apri
l'app *Wi-Fi AX1800* dalla barra dei menu. Stato: WPA2 e WPA3 provati e funzionanti
(WPA3 su un hotspot Android; la variante SAE H2E non è implementata). Le note tecniche in `docs/` sono
in italiano.

Limite noto: l'app chiede la password del Mac a ogni attivazione e a ogni connessione.
La soluzione prevista è un piccolo servizio da amministratore (LaunchDaemon) installato
una volta sola: programmi di proprietà di root in una cartella di sistema protetta, solo
tre comandi (attiva, connetti, disconnetti) accettati solo dall'utente che l'ha
installato, disinstallabile dall'app. Non ancora fatto.
