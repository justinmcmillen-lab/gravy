#!/bin/sh
# Adds LoRa chat to Gravy, for BOTH networks:
#   MeshCore   - also what Squatch Mesh devices run (radio service: meshcore-pi)
#   Meshtastic - (radio service: meshtasticd)
# The cap has one radio, so only one runs at a time. Gravy's N key switches.
#
#   sudo sh install-lora.sh YourName [REGION]
#
# REGION: US (default) or EU. Screw the antenna onto the cap BEFORE running
# this: transmitting without an antenna can damage the radio.
set -e

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run with sudo:  sudo sh install-lora.sh YourName"; exit 1
fi
NAME="${1:-Gravy}"
REGION="${2:-US}"
APPUSER="${SUDO_USER:-pi}"
HOMEDIR=$(getent passwd "$APPUSER" | cut -d: -f6)
SHORT=$(printf '%s' "$NAME" | tr -cd 'A-Za-z0-9' | cut -c1-4 | tr 'a-z' 'A-Z')
[ -n "$SHORT" ] || SHORT=GRVY

echo "== Tools =="
apt-get update
apt-get install -y curl gpg git i2c-tools python3-pip python3-venv python3-rpi-lgpio python3-lgpio
for g in gpio spi i2c; do
  getent group "$g" >/dev/null && usermod -aG "$g" "$APPUSER" || true
done

echo "== Python libraries Gravy uses to talk to the radio =="
pip3 install --break-system-packages --upgrade meshtastic meshcore

# ---------------------------------------------------------------- Meshtastic
echo "== Meshtastic radio service (meshtasticd) =="
if ! command -v meshtasticd >/dev/null 2>&1; then
  echo 'deb http://download.opensuse.org/repositories/network:/Meshtastic:/beta/Debian_13/ /' \
    > /etc/apt/sources.list.d/network:Meshtastic:beta.list
  curl -fsSL https://download.opensuse.org/repositories/network:Meshtastic:beta/Debian_13/Release.key \
    | gpg --dearmor > /etc/apt/trusted.gpg.d/network_Meshtastic_beta.gpg
  apt-get update
  apt-get install -y meshtasticd
fi
mkdir -p /etc/meshtasticd/config.d
if grep -lqs -i 'cardputer' /etc/meshtasticd/config.d/*.yaml 2>/dev/null; then
  echo "A CardputerZero radio config already exists - keeping it."
else
  cat > /etc/meshtasticd/config.d/gravy-cap-lora1262.yaml <<'EOF'
# Gravy: M5Stack CardputerZero + Cap LoRa-1262 (SX1262)
# GPS is deliberately NOT set here: Gravy reads the cap's GPS itself.
Lora:
  Module: sx1262
  DIO2_AS_RF_SWITCH: true
  DIO3_TCXO_VOLTAGE: 3.0
  IRQ: 23
  Busy: 22
  Reset: 26
  spidev: spidev0.1
  spiSpeed: 1000000
  gpiochip: 0
EOF
fi
mkdir -p /etc/systemd/system/meshtasticd.service.d
cat > /etc/systemd/system/meshtasticd.service.d/gravy.conf <<'EOF'
[Unit]
Wants=gravy-cap-power.service
After=gravy-cap-power.service
Conflicts=gravy-meshcore.service
EOF

# ---------------------------------------------------------------- MeshCore
echo "== MeshCore radio service (meshcore-pi, set up by cardputer-mc) =="
CMDIR="$HOMEDIR/.local/share/cardputer-mc"
if [ ! -f "$CMDIR/config.toml" ]; then
  sudo -u "$APPUSER" -H sh -c 'cd ~ && curl -fsSLO https://raw.githubusercontent.com/bramgn/cardputer-mc/master/cardputer-mc && chmod +x cardputer-mc && ./cardputer-mc install --name "$0" -y' "$NAME" || true
fi
PIPY=$(find "$CMDIR" -maxdepth 3 -name meshcore.py -path '*meshcore-pi*' | head -n 1)
VENVPY="$CMDIR/venv/bin/python"
if [ -z "$PIPY" ] || [ ! -x "$VENVPY" ] || [ ! -f "$CMDIR/config.toml" ]; then
  echo "!! MeshCore setup didn't finish (meshcore-pi not found under $CMDIR)."
  echo "   Meshtastic will still work. Send Claude the output above."
  MC_OK=no
else
  MC_OK=yes
  if [ "$REGION" = US ]; then
    # MeshCore USA/Canada preset: 910.525 MHz, BW 62.5 kHz, SF7, CR5
    cp "$CMDIR/config.toml" "$CMDIR/config.toml.gravy-bak"
    sed -i -E \
      -e 's/^([[:space:]]*frequency[[:space:]]*=[[:space:]]*).*/\1910525000/' \
      -e 's/^([[:space:]]*sf[[:space:]]*=[[:space:]]*).*/\17/' \
      -e 's/^([[:space:]]*bw[[:space:]]*=[[:space:]]*).*/\162500/' \
      -e 's/^([[:space:]]*cr[[:space:]]*=[[:space:]]*).*/\15/' \
      -e 's/^([[:space:]]*txpower[[:space:]]*=[[:space:]]*).*/\122/' \
      "$CMDIR/config.toml"
  fi
  # meshcore-pi bundles its own pure25519 (a linked sub-folder) - fetch it, and make sure
  # the unrelated "pure25519" from PyPI isn't shadowing it.
  PIDIR=$(dirname "$PIPY")
  sudo -u "$APPUSER" git -C "$PIDIR" submodule update --init --recursive || true
  sudo -u "$APPUSER" "$CMDIR/venv/bin/pip" uninstall -y pure25519 >/dev/null 2>&1 || true
  sudo -u "$APPUSER" "$CMDIR/venv/bin/pip" install --quiet pycryptodome aiotools \
    pyserial-asyncio typing-extensions LoRaRF || echo "!! couldn't add meshcore-pi's Python pieces"
  # LoRaRF pulls in the old RPi.GPIO, which can't watch pins on new kernels ("Failed to add edge
  # detection" the first time MeshCore transmits). Use rpi-lgpio, its drop-in replacement, instead.
  # Both own the same RPi/GPIO files, so reinstall rpi-lgpio after removing the old one.
  sudo -u "$APPUSER" "$CMDIR/venv/bin/pip" uninstall -y RPi.GPIO >/dev/null 2>&1 || true
  sudo -u "$APPUSER" "$CMDIR/venv/bin/pip" install --quiet --force-reinstall --no-deps rpi-lgpio \
    || echo "!! couldn't install rpi-lgpio for meshcore-pi"
  # LoRaRF reads a pin before claiming it, which the Pi's lgpio refuses ("GPIO not allocated").
  # Giving each output pin a starting level skips that read.
  LRF=$(sudo -u "$APPUSER" "$CMDIR/venv/bin/python" -c "import LoRaRF,os;print(os.path.dirname(LoRaRF.__file__))" 2>/dev/null)
  [ -n "$LRF" ] && sed -i -E 's/gpio\.setup\(([a-z_]+), gpio\.OUT\)/gpio.setup(\1, gpio.OUT, initial=gpio.HIGH)/' "$LRF"/SX12*.py
  # The CardputerZero image ships its own Meshtastic ("meshzero") that grabs the LoRa pins.
  for u in $(systemctl list-unit-files --no-legend 2>/dev/null | awk '{print $1}' | grep -i meshzero); do
    systemctl disable --now "$u" 2>/dev/null || true
  done
  ARGS="$CMDIR/config.toml"            # meshcore-pi takes its config file as the first argument
  # Its modified pure25519 lives a level down inside lib/ - find the folder that holds the package.
  ED=$(find "$PIDIR/lib" -name eddsa.py 2>/dev/null | head -n 1)
  PYP="$PIDIR/lib"
  [ -n "$ED" ] && PYP="$(dirname "$(dirname "$ED")"):$PIDIR/lib"
  # Also register the bundled libraries with the venv itself (a .pth file),
  # so they load even if systemd's PYTHONPATH is ignored.
  SP=$(sudo -u "$APPUSER" "$CMDIR/venv/bin/python" -c "import site;print(site.getsitepackages()[0])")
  echo "$PYP" | tr ':' '\n' | sudo -u "$APPUSER" tee "$SP/meshcore-lib.pth" >/dev/null
  cat > /etc/systemd/system/gravy-meshcore.service <<EOF
[Unit]
Description=Gravy MeshCore radio (meshcore-pi on the Cap LoRa-1262)
Wants=gravy-cap-power.service
After=gravy-cap-power.service
Conflicts=meshtasticd.service
StartLimitIntervalSec=600
StartLimitBurst=5

[Service]
User=$APPUSER
SupplementaryGroups=gpio spi i2c
WorkingDirectory=$CMDIR
Environment=PYTHONPATH=$PYP
ExecStart=$VENVPY $PIPY $ARGS
Restart=on-failure
RestartSec=30

[Install]
WantedBy=multi-user.target
EOF
fi

# ---------------------------------------------------------------- switcher
cat > /usr/local/sbin/gravy-lora <<'EOF'
#!/bin/sh
# Pick which LoRa network the cap's radio runs: meshcore | meshtastic | off
case "$1" in
  meshcore)   systemctl disable --now meshtasticd >/dev/null 2>&1
              systemctl enable --now gravy-meshcore ;;
  meshtastic) systemctl disable --now gravy-meshcore >/dev/null 2>&1
              systemctl enable --now meshtasticd ;;
  off)        systemctl disable --now gravy-meshcore meshtasticd >/dev/null 2>&1 ;;
  *)          echo "usage: gravy-lora meshcore|meshtastic|off"; exit 2 ;;
esac
EOF
chmod 755 /usr/local/sbin/gravy-lora
echo "$APPUSER ALL=(root) NOPASSWD: /usr/local/sbin/gravy-lora" > /etc/sudoers.d/gravy-lora
chmod 440 /etc/sudoers.d/gravy-lora
visudo -cf /etc/sudoers.d/gravy-lora >/dev/null || rm -f /etc/sudoers.d/gravy-lora

CONFIG=/boot/firmware/config.txt; [ -f "$CONFIG" ] || CONFIG=/boot/config.txt
if [ -f "$CONFIG" ]; then
  grep -q '^dtparam=spi=on' "$CONFIG" || echo 'dtparam=spi=on' >> "$CONFIG"
  grep -q '^dtparam=i2c_arm=on' "$CONFIG" || echo 'dtparam=i2c_arm=on' >> "$CONFIG"
fi
systemctl daemon-reload
[ -x /usr/local/sbin/gravy-cap-power ] && /usr/local/sbin/gravy-cap-power on || true

# ---------------------------------------------------------------- first-time Meshtastic settings
echo "== Setting up Meshtastic (region $REGION, name $NAME) =="
/usr/local/sbin/gravy-lora meshtastic || true
ok=no
for i in $(seq 1 20); do
  if meshtastic --host localhost --info >/dev/null 2>&1; then ok=yes; break; fi
  sleep 3
done
if [ "$ok" = yes ]; then
  meshtastic --host localhost --set lora.region "$REGION" || true
  sleep 8
  meshtastic --host localhost --set-owner "$NAME" --set-owner-short "$SHORT" || true
else
  echo "!! meshtasticd didn't answer. Log: journalctl -u meshtasticd -n 40"
fi

# Start on MeshCore (Squatch Mesh is MeshCore) unless it failed to install.
if [ "$MC_OK" = yes ]; then
  /usr/local/sbin/gravy-lora meshcore || true
  NET=meshcore
else
  NET=meshtastic
fi
CFGDIR="$HOMEDIR/.config/gravy"
sudo -u "$APPUSER" mkdir -p "$CFGDIR"
if [ -f "$CFGDIR/config.json" ]; then
  sudo -u "$APPUSER" python3 - "$CFGDIR/config.json" "$NET" <<'EOF'
import json, sys
p, net = sys.argv[1], sys.argv[2]
c = json.load(open(p)); c["lora_net"] = net; json.dump(c, open(p, "w"), indent=2)
EOF
else
  echo "{\"lora_net\": \"$NET\"}" | sudo -u "$APPUSER" tee "$CFGDIR/config.json" >/dev/null
fi

echo
echo "LoRa is set up. Gravy starts on: $NET   (press N in Gravy to switch)"
echo "Restart now:  sudo reboot"
