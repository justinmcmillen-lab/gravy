#!/bin/sh
# Start readsb (ADS-B) only while its RTL-SDR stick is plugged in.
#   sudo sh install-readsb-hotplug.sh
#
# - Plug the stick in: readsb starts. Pull it out: readsb stops.
# - If readsb is started without its stick (at boot, or by Gravy's R screen),
#   it is skipped cleanly instead of failing and restarting every 15 seconds.
# - Works with Gravy's dongle jobs: readsb's stick is the serial in
#   /etc/default/readsb (--device). Other sticks don't start it.
# Undo: sudo sh install-readsb-hotplug.sh --remove
set -e
if [ "$(id -u)" -ne 0 ]; then
  echo "Please run with sudo:  sudo sh install-readsb-hotplug.sh"; exit 1
fi
HELPER=/usr/local/sbin/readsb-hotplug
RULE=/etc/udev/rules.d/99-readsb-hotplug.rules
DROPIN=/etc/systemd/system/readsb.service.d/hotplug.conf

if [ "$1" = "--remove" ]; then
  rm -f "$HELPER" "$RULE" "$DROPIN"
  rmdir /etc/systemd/system/readsb.service.d 2>/dev/null || true
  systemctl daemon-reload; udevadm control --reload-rules
  echo "Removed. readsb is back to plain systemctl control."; exit 0
fi

cat > "$HELPER" <<'HELPER'
#!/bin/sh
# readsb-hotplug add|remove <serial>   called by udev when an RTL-SDR stick comes or goes
# readsb-hotplug check                 readsb's ExecCondition: exit 0 only if its stick is plugged in
F=/etc/default/readsb
want=$(grep -oE -- '--device [^ "]+' "$F" 2>/dev/null | awk '{print $2}')

# --device may be a serial (00000001, GRAVY001) or a small index (0, 1): an index or none means any stick.
any() { [ -z "$want" ] || echo "$want" | grep -qE '^[0-9]{1,2}$'; }

plugged() {   # serial of every RTL-SDR stick plugged in ("-" if it has none)
  for d in /sys/bus/usb/devices/*; do
    [ -f "$d/idVendor" ] || continue
    udevadm info -q property -p "$d" 2>/dev/null | grep -qx 'ID_SOFTWARE_RADIO=1' || continue
    cat "$d/serial" 2>/dev/null || echo "-"
  done
}

case "$1" in
  add)
    if any || [ "$2" = "$want" ]; then systemctl --no-block start readsb.service; fi ;;
  remove)
    if [ "$2" = "$want" ] || { any && [ -z "$(plugged)" ]; }; then systemctl --no-block stop readsb.service; fi ;;
  check)
    s=$(plugged)
    [ -n "$s" ] || { echo "readsb: no RTL-SDR stick plugged in, not starting"; exit 1; }
    if any || echo "$s" | grep -qx "$want"; then exit 0; fi
    echo "readsb: its stick ($want) isn't plugged in, not starting"; exit 1 ;;
  *) echo "usage: readsb-hotplug add|remove <serial> | check"; exit 2 ;;
esac
exit 0
HELPER
chmod 755 "$HELPER"

# The rtl-sdr package marks every RTL-SDR stick it knows with ID_SOFTWARE_RADIO=1.
cat > "$RULE" <<'RULE'
# Start/stop readsb when an RTL-SDR stick is plugged in or pulled out (install-readsb-hotplug.sh).
ACTION=="add", SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", ENV{ID_SOFTWARE_RADIO}=="1", RUN+="/usr/local/sbin/readsb-hotplug add %E{ID_SERIAL_SHORT}"
ACTION=="remove", SUBSYSTEM=="usb", ENV{DEVTYPE}=="usb_device", ENV{ID_SOFTWARE_RADIO}=="1", RUN+="/usr/local/sbin/readsb-hotplug remove %E{ID_SERIAL_SHORT}"
RULE

mkdir -p "$(dirname "$DROPIN")"
cat > "$DROPIN" <<'DROPIN'
# Only start when readsb's RTL-SDR stick is plugged in (install-readsb-hotplug.sh).
[Service]
ExecCondition=+/usr/local/sbin/readsb-hotplug check
DROPIN

udevadm verify "$RULE" >/dev/null 2>&1 || udevadm verify "$RULE" || true
systemctl daemon-reload
udevadm control --reload-rules

echo "Installed. Testing: starting readsb now ..."
before=$(systemctl show readsb -p NRestarts --value)
systemctl start readsb.service || true
sleep 20
state=$(systemctl show readsb -p ActiveState --value); after=$(systemctl show readsb -p NRestarts --value)
if "$HELPER" check >/dev/null; then
  echo "Stick is plugged in: readsb is $state."
else
  echo "No stick: readsb is $state, restarts $before -> $after (should not change)."
fi
echo "Done. Plug the stick in and readsb starts; pull it out and it stops."
