#!/bin/bash
# Scarica firmware e driver Linux di riferimento (shenmintao/aic8800d80, GPL-2.0 per il codice;
# i file del firmware sono di AIC e non vengono ridistribuiti in questo repository).
# Versione fissata: quella con cui il progetto è stato provato.
set -euo pipefail
cd "$(dirname "$0")/.."
COMMIT=139780f220e8d9b3fe59d453996f208fc77ab9da
DEST=riferimento/aic8800d80
if [ -d "$DEST/fw/aic8800D80" ]; then echo "firmware già presente in $DEST"; exit 0; fi
mkdir -p "$DEST"
echo "scarico shenmintao/aic8800d80 @ ${COMMIT:0:7} (circa 5 MB)..."
curl -fsSL "https://codeload.github.com/shenmintao/aic8800d80/tar.gz/$COMMIT" | tar -xz -C "$DEST" --strip-components=1
# controllo che i file siano quelli provati
echo "23f2bed2ac0e8f7bda8f36df7defd30d9b928c97867f6f0f01f28d89dd78d670  $DEST/fw/aic8800D80/fmacfw_8800d80_u02.bin" | shasum -a 256 -c -
echo "firmware pronto in $DEST/fw/aic8800D80"
