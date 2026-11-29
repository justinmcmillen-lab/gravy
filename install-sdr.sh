#!/bin/sh
# SDR extras for Gravy: tire/433 sensors, NOAA weather alerts, APRS, airband,
# spectrum, 978 MHz UAT aircraft and weather-balloon (radiosonde) tracking.
#   sudo sh install-sdr.sh
# Then in Gravy press R and give each dongle a job. Everything here only
# receives - nothing transmits.
#   --no-uat   skip building the 978 MHz receiver (skipped automatically on
#              devices with under ~1 GB of RAM, like the CardputerZero)
#   --uat      build it anyway
set -e
if [ "$(id -u)" -ne 0 ]; then
  echo "Please run with sudo:  sudo sh install-sdr.sh"; exit 1
fi
APPUSER="${SUDO_USER:-pi}"

echo "== Radio tools =="
apt-get update
apt-get install -y rtl-sdr rtl-433 multimon-ng git curl wget build-essential \
  python3-pip python3-venv libusb-1.0-0-dev librtlsdr-dev alsa-utils
echo 'blacklist dvb_usb_rtl28xxu' > /etc/modprobe.d/gravy-rtlsdr.conf
modprobe -r dvb_usb_rtl28xxu 2>/dev/null || true
for g in plugdev audio; do getent group "$g" >/dev/null && usermod -aG "$g" "$APPUSER" || true; done

echo "== 978 MHz UAT receiver (dump978-fa, built from FlightAware's source) =="
MEM_MB=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
SKIP_UAT=no
case " $* " in *" --no-uat "*) SKIP_UAT=yes ;; esac
if [ "$SKIP_UAT" = no ] && [ "$MEM_MB" -lt 900 ] && ! command -v dump978-fa >/dev/null 2>&1; then
  case " $* " in *" --uat "*) ;; *)
    echo "   Skipping: this device has ${MEM_MB} MB of RAM and building dump978 needs about 1 GB"
    echo "   (it would swap to the SD card for hours). Everything else still works."
    echo "   To try anyway:  sudo sh install-sdr.sh --uat"
    SKIP_UAT=yes ;;
  esac
fi
if [ "$SKIP_UAT" = no ] && ! command -v dump978-fa >/dev/null 2>&1; then
  if wget -qO /tmp/install-dump978-fa.sh \
       https://raw.githubusercontent.com/abcd567a/piaware-ubuntu-debian-amd64/master/install-dump978-fa.sh; then
    bash /tmp/install-dump978-fa.sh || echo "!! UAT build failed - everything else still works."
  fi
fi
systemctl disable --now dump978-fa skyaware978 >/dev/null 2>&1 || true   # until a dongle gets the job

echo "== Weather balloons (radiosonde_auto_rx) =="
AR=/opt/radiosonde_auto_rx
if [ ! -d "$AR" ]; then
  git clone --depth 1 https://github.com/projecthorus/radiosonde_auto_rx "$AR" || true
fi
if [ -d "$AR/auto_rx" ]; then
  ( cd "$AR/auto_rx" && sh ./build.sh ) || echo "!! balloon decoder build failed"
  [ -f "$AR/auto_rx/station.cfg" ] || cp "$AR/auto_rx/station.cfg.example" "$AR/auto_rx/station.cfg"
  pip3 install --break-system-packages -r "$AR/auto_rx/requirements.txt" || true
  # Send position summaries to Gravy (UDP 55672); don't upload anywhere.
  sed -i -E 's/^payload_summary_enabled *=.*/payload_summary_enabled = True/' "$AR/auto_rx/station.cfg"
  sed -i -E 's/^sondehub_enabled *=.*/sondehub_enabled = False/' "$AR/auto_rx/station.cfg"
  chown -R "$APPUSER" "$AR"
  cat > /etc/systemd/system/gravy-autorx.service <<UNIT
[Unit]
Description=Gravy weather-balloon receiver (radiosonde_auto_rx)
After=network.target

[Service]
User=$APPUSER
WorkingDirectory=$AR/auto_rx
ExecStart=/usr/bin/python3 auto_rx.py -t 0
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
fi

echo "== Dongle job switcher =="
cat > /usr/local/sbin/gravy-sdr <<'HELPER'
#!/bin/sh
# gravy-sdr adsb|uat|sonde <serial|off>     point a receiver service at a dongle
# gravy-sdr serials <count>                 give each dongle its own serial
role="$1"; ser="$2"
case "$ser" in *[!A-Za-z0-9]*) echo "bad serial"; exit 2 ;; esac
case "$role" in
  adsb)
    F=/etc/default/readsb
    if [ "$ser" = off ]; then systemctl stop readsb; exit 0; fi
    [ -f "$F" ] || exit 1
    if grep -q -- '--device ' "$F"; then
      sed -i -E "s/--device [^ \"]+/--device $ser/" "$F"
    else
      sed -i -E "s/^RECEIVER_OPTIONS=\"/RECEIVER_OPTIONS=\"--device $ser /" "$F"
    fi
    systemctl enable readsb >/dev/null 2>&1; systemctl restart readsb ;;
  uat)
    F=/etc/default/dump978-fa
    if [ "$ser" = off ]; then systemctl stop dump978-fa skyaware978; exit 0; fi
    [ -f "$F" ] || exit 1
    sed -i -E "s/driver=rtlsdr[^ \"]*/driver=rtlsdr,serial=$ser/" "$F"
    systemctl enable dump978-fa skyaware978 >/dev/null 2>&1
    systemctl restart dump978-fa skyaware978 ;;
  sonde)
    F=/opt/radiosonde_auto_rx/auto_rx/station.cfg
    if [ "$ser" = off ]; then systemctl stop gravy-autorx; exit 0; fi
    [ -f "$F" ] || exit 1
    sed -i -E "0,/^device_idx *=.*/s//device_idx = $ser/" "$F"
    systemctl restart gravy-autorx ;;
  serials)
    systemctl stop readsb dump978-fa skyaware978 gravy-autorx 2>/dev/null
    pkill -x rtl_433; pkill -x rtl_fm; pkill -x rtl_power; sleep 1
    n="${ser:-1}"; i=0
    while [ "$i" -lt "$n" ]; do
      printf 'y\n' | rtl_eeprom -d "$i" -s "$(printf 'GRAVY%03d' $((i+1)))" || true
      i=$((i+1))
    done ;;
  *) echo "usage: gravy-sdr adsb|uat|sonde <serial|off> | serials <count>"; exit 2 ;;
esac
HELPER
chmod 755 /usr/local/sbin/gravy-sdr
echo "$APPUSER ALL=(root) NOPASSWD: /usr/local/sbin/gravy-sdr" > /etc/sudoers.d/gravy-sdr
chmod 440 /etc/sudoers.d/gravy-sdr
visudo -cf /etc/sudoers.d/gravy-sdr >/dev/null || rm -f /etc/sudoers.d/gravy-sdr

echo
echo "Done. Restart (sudo reboot), open Gravy, press R and give each dongle a job."
echo "If two dongles show the same serial, press E there to fix it, then replug them."
