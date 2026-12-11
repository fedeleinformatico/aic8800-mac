SSL = /opt/homebrew/opt/openssl@3
CFLAGS = -O2 -Wall -Wno-unused-result -Wno-deprecated-declarations -I/opt/homebrew/include -I$(SSL)/include
LDFLAGS = -L/opt/homebrew/lib -lusb-1.0
# OpenSSL solo per aic_wifi: curve ellittiche SAE e AES-CMAC di WPA3
SSL_LD = -L$(SSL)/lib -lcrypto

all: aic_switch aic_loadfw aic_scan aic_wifi

aic_switch: aic_switch.c
	clang $(CFLAGS) $< -o $@ $(LDFLAGS)
aic_loadfw: aic_loadfw.c
	clang $(CFLAGS) $< -o $@ $(LDFLAGS)
aic_scan: aic_scan.c
	clang $(CFLAGS) $< -o $@ $(LDFLAGS)
# compilato su file temporaneo e poi rinominato: non tocca un aic_wifi in esecuzione
aic_wifi: aic_wifi.c wpa.c net.c sae.c wpa.h net.h sae.h
	clang $(CFLAGS) aic_wifi.c wpa.c net.c sae.c -o $@.tmp $(LDFLAGS) $(SSL_LD) && mv $@.tmp $@

# prove crittografiche (vettori ufficiali + scambio SAE simulato)
test:
	mkdir -p .prove
	clang $(CFLAGS) -DWPA_TEST wpa.c sae.c -o .prove/wpa_test $(SSL_LD) && .prove/wpa_test
	clang $(CFLAGS) -DSAE_TEST sae.c -o .prove/sae_test $(SSL_LD) && .prove/sae_test

.PHONY: all test
