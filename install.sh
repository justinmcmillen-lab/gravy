#!/bin/sh
# Gravy installer for the M5Stack CardputerZero.
# Run from this folder:   sudo sh install.sh
set -e

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run with sudo:  sudo sh install.sh"; exit 1
fi
HERE="$(cd "$(dirname "$0")" && pwd)"
APPUSER="${SUDO_USER:-pi}"
ROOT=/usr/share/APPLaunch

echo "== Installing Python parts (needs Wi-Fi) =="
apt-get update
apt-get install -y python3 python3-bleak python3-evdev python3-serial \
  python3-pil python3-numpy fonts-dejavu-core bluez i2c-tools alsa-utils

echo "== Removing the old Biscuit Deck test version, if present =="
rm -f "$ROOT/applications/biscuitdeck.desktop" "$ROOT/bin/run-biscuitdeck" \
      "$ROOT/share/images/biscuitdeck.png"
rm -rf "$ROOT/share/biscuitdeck"

echo "== Copying Gravy =="
install -d "$ROOT/share/gravy" "$ROOT/bin" "$ROOT/applications" "$ROOT/share/images"
install -m 755 "$HERE/gravy.py" "$ROOT/share/gravy/gravy.py"
install -m 644 "$HERE/gravy.png" "$ROOT/share/images/gravy.png"

cat > "$ROOT/bin/run-gravy" <<'EOF'
#!/bin/sh
exec /usr/bin/python3 /usr/share/APPLaunch/share/gravy/gravy.py "$@" >>"$HOME/gravy.log" 2>&1
EOF
chmod 755 "$ROOT/bin/run-gravy"

cat > "$ROOT/applications/gravy.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Gravy
Comment=Biscuit Pro wardriving + LoRa chat
Exec=bin/run-gravy
Icon=share/images/gravy.png
Terminal=false
EOF

echo "== Bluetooth timing the Biscuit Pro accepts =="
# The Pro asks for a 60 ms connection interval with an 8 s supervision timeout. Linux's default
# limit is 50 ms, so it refused and the Pro hung up ("Invalid LL Parameters") over and over.
BTCONF=/etc/bluetooth/main.conf
if [ -f "$BTCONF" ]; then
  cp -n "$BTCONF" "$BTCONF.gravy-bak" 2>/dev/null || true
  python3 - "$BTCONF" <<'PY'
import re, sys
p = sys.argv[1]
lines = open(p).read().splitlines()
want = {"MinConnectionInterval": "24", "MaxConnectionInterval": "80",
        "ConnectionLatency": "0", "ConnectionSupervisionTimeout": "600"}
lines = [l for l in lines if not any(re.match(r"\s*%s\s*=" % k, l) for k in want)]
if not any(l.strip() == "[LE]" for l in lines):
    lines += ["", "[LE]"]
i = [n for n, l in enumerate(lines) if l.strip() == "[LE]"][0]
for k, v in reversed(list(want.items())):
    lines.insert(i + 1, "%s=%s" % (k, v))
open(p, "w").write("\n".join(lines) + "\n")
PY
  systemctl restart bluetooth 2>/dev/null || true
fi

echo "== Let Gravy switch the Cardputer's Wi-Fi (it shares the radio with Bluetooth) =="
cat > /usr/local/sbin/gravy-wifi <<'EOF'
#!/bin/sh
# gravy-wifi on | off  - Gravy turns Wi-Fi off so Bluetooth can reach the Biscuit.
R=$(command -v rfkill || echo /usr/sbin/rfkill)
case "$1" in
  on)  exec "$R" unblock wifi ;;
  off) exec "$R" block wifi ;;
  *)   echo "usage: gravy-wifi on|off"; exit 2 ;;
esac
EOF
chmod 755 /usr/local/sbin/gravy-wifi
echo "$APPUSER ALL=(root) NOPASSWD: /usr/local/sbin/gravy-wifi" > /etc/sudoers.d/gravy-wifi
chmod 440 /etc/sudoers.d/gravy-wifi
visudo -cf /etc/sudoers.d/gravy-wifi >/dev/null || rm -f /etc/sudoers.d/gravy-wifi

echo "== Let Gravy scan with the Cardputer's own Wi-Fi (Settings > Scan with) =="
cat > /usr/local/sbin/gravy-wifiscan <<'EOF'
#!/bin/sh
# gravy-wifiscan [iface] - one Wi-Fi scan for Gravy (iw needs root to scan).
IF="${1:-wlan0}"
case "$IF" in *[!a-z0-9]*|"") echo "bad interface"; exit 2 ;; esac
IW=$(command -v iw || echo /usr/sbin/iw)
exec "$IW" dev "$IF" scan
EOF
chmod 755 /usr/local/sbin/gravy-wifiscan
command -v iw >/dev/null 2>&1 || apt-get install -y iw >/dev/null 2>&1 || true
echo "$APPUSER ALL=(root) NOPASSWD: /usr/local/sbin/gravy-wifiscan" > /etc/sudoers.d/gravy-wifiscan
chmod 440 /etc/sudoers.d/gravy-wifiscan
visudo -cf /etc/sudoers.d/gravy-wifiscan >/dev/null || rm -f /etc/sudoers.d/gravy-wifiscan

echo "== Let Gravy keep the screen on =="
# The launcher turns the backlight off when it thinks you're idle; Gravy (group video) turns it back on.
cat > /etc/udev/rules.d/90-gravy-backlight.rules <<'EOF'
SUBSYSTEM=="backlight", ACTION=="add", RUN+="/bin/chgrp video /sys%p/brightness", RUN+="/bin/chmod g+w /sys%p/brightness"
EOF
for b in /sys/class/backlight/*/brightness; do
  [ -e "$b" ] && chgrp video "$b" && chmod g+w "$b" || true
done

echo "== Cap power (GPS + LoRa) at every boot =="
# The cap's 5 V supply is off by default, so its GPS is silent until it's on.
cat > /usr/local/sbin/gravy-cap-power <<'EOF'
#!/bin/sh
# Turn the CardputerZero cap port's 5 V on (or off) and switch in the
# Cap LoRa-1262 antenna (P0 of the PI4IOE5V6408 at I2C 0x43).
LED=/sys/class/leds/ext_5v_out/brightness
if [ "$1" = off ]; then
  [ -w "$LED" ] && echo 0 > "$LED"
  exit 0
fi
[ -w "$LED" ] && echo 1 > "$LED"
sleep 1
if command -v i2cget >/dev/null 2>&1 && i2cget -y 1 0x43 0x01 >/dev/null 2>&1; then
  v=$(i2cget -y 1 0x43 0x05) && i2cset -y 1 0x43 0x05 $(( v | 1 ))
  v=$(i2cget -y 1 0x43 0x03) && i2cset -y 1 0x43 0x03 $(( v | 1 ))
  v=$(i2cget -y 1 0x43 0x07) && i2cset -y 1 0x43 0x07 $(( v & 254 ))
fi
exit 0
EOF
chmod 755 /usr/local/sbin/gravy-cap-power

cat > /etc/systemd/system/gravy-cap-power.service <<'EOF'
[Unit]
Description=Gravy: power the cap port and switch in the LoRa antenna
ConditionPathExists=/sys/class/leds/ext_5v_out/brightness
Before=meshtasticd.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/gravy-cap-power on

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable gravy-cap-power.service >/dev/null 2>&1 || true
systemctl start gravy-cap-power.service >/dev/null 2>&1 || true

echo "== Let Gravy turn the screen backlight on =="
cat > /etc/udev/rules.d/90-gravy-backlight.rules <<'EOF'
SUBSYSTEM=="backlight", RUN+="/bin/chgrp video /sys%p/brightness", RUN+="/bin/chmod g+w /sys%p/brightness"
EOF
udevadm control --reload-rules 2>/dev/null || true
udevadm trigger --subsystem-match=backlight 2>/dev/null || true

echo "== Permissions for $APPUSER (Bluetooth, GPS serial, screen, keyboard) =="
for g in bluetooth dialout video input audio; do
  getent group "$g" >/dev/null && usermod -aG "$g" "$APPUSER" || true
done
systemctl enable --now bluetooth >/dev/null 2>&1 || true

# The cap GPS talks on /dev/serial0. A login console there would swallow
# the GPS data, so turn that console off (backups are kept).
CMDLINE=/boot/firmware/cmdline.txt; [ -f "$CMDLINE" ] || CMDLINE=/boot/cmdline.txt
if [ -f "$CMDLINE" ] && grep -Eq 'console=(serial0|ttyS0|ttyAMA0),' "$CMDLINE"; then
  cp "$CMDLINE" "$CMDLINE.gravy-bak"
  sed -i -E 's/ ?console=(serial0|ttyS0|ttyAMA0),[0-9]+//g' "$CMDLINE"
fi
CONFIG=/boot/firmware/config.txt; [ -f "$CONFIG" ] || CONFIG=/boot/config.txt
if [ -f "$CONFIG" ] && ! grep -q '^enable_uart=1' "$CONFIG"; then
  cp "$CONFIG" "$CONFIG.gravy-bak"
  echo "enable_uart=1" >> "$CONFIG"
fi
systemctl disable --now serial-getty@ttyS0.service >/dev/null 2>&1 || true
systemctl disable --now serial-getty@serial0.service >/dev/null 2>&1 || true

echo
echo "Done! Gravy is installed."
echo "For LoRa chat, also run:   sudo sh install-lora.sh YourName"
echo "Then restart:              sudo reboot"
