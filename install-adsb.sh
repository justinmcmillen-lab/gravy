#!/bin/sh
# Adds ADS-B (aircraft) to Gravy: an RTL-SDR USB dongle + readsb decoder.
#   sudo sh install-adsb.sh
# Plug the RTL-SDR (with a 1090 MHz antenna) into the USB-A port first.
set -e
if [ "$(id -u)" -ne 0 ]; then
  echo "Please run with sudo:  sudo sh install-adsb.sh"; exit 1
fi
apt-get update
apt-get install -y rtl-sdr curl

# Stop the TV-tuner driver from grabbing the dongle.
echo 'blacklist dvb_usb_rtl28xxu' > /etc/modprobe.d/gravy-rtlsdr.conf
modprobe -r dvb_usb_rtl28xxu 2>/dev/null || true

if ! command -v readsb >/dev/null 2>&1 && [ ! -x /usr/bin/readsb ]; then
  echo "== Installing readsb (wiedehopf's installer). On the CardputerZero this"
  echo "   builds from source and can take 10-20 minutes - leave it plugged in. =="
  curl -fsSL https://github.com/wiedehopf/adsb-scripts/raw/master/readsb-install.sh -o /tmp/readsb-install.sh
  bash /tmp/readsb-install.sh
fi
# Only run readsb while its stick is plugged in (no restart loop without it).
sh "$(dirname "$0")/install-readsb-hotplug.sh" || true
systemctl enable --now readsb || true

echo "Checking for aircraft data..."
for i in $(seq 1 15); do
  if [ -f /run/readsb/aircraft.json ]; then
    echo "readsb is running. Open Gravy and press A for the Sky screen."
    exit 0
  fi
  sleep 2
done
echo "readsb didn't start yet. Is the dongle plugged in?  Check:  rtl_test -t"
echo "and:  journalctl -u readsb -n 30"
