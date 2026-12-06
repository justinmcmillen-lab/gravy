# Gravy

**A wardriving and signals app for the M5Stack CardputerZero** - goes with your Biscuit.
By Justin McMillen. Version 0.27.1.

Gravy runs on the CardputerZero's Linux and pairs with a **Biscuit Pro** (or DIY Biscuit) wardriver over
Bluetooth - or scans with the Cardputer's own Wi-Fi and Bluetooth when there's no Biscuit around.

## What it does

- **Wardriving**: Wi-Fi and Bluetooth finds with GPS, logged to WiGLE CSV files and uploaded to WiGLE and WDGWars.
- **Alerts**: flags trackers, smart glasses, police gear, card-skimmer modules, Flock cameras and devices that
  seem to follow you. Fox-hunt any device with Geiger-counter clicks.
- **Map**: you, your path, your finds and mesh nodes on offline roads (OpenStreetMap data).
- **LoRa chat**: MeshCore (Squatch Mesh) and Meshtastic, public channel and direct messages, on the Cap LoRa-1262
  and/or USB LoRa boards (both networks at once). With the cap off, MeshCore chat goes
  through your home server's radio (meshcore-hub) over Tailscale, or always (R in
  the Terminus chat, where P/S/L/H also send ping/status/last/help). Mesh nodes with distance and direction.
  Colour emoji in the chat, with the same 272-emoji picker as Squatch Mesh (→ opens it).
- **SDR**: ADS-B/UAT aircraft, NOAA weather alerts, 433/915 MHz sensors, APRS, weather balloons, airband,
  spectrum and signal hunt with RTL-SDR dongles.
- **Learn**: press right on anything for a plain-English explanation, plus 18 short lessons on radio signals.
- **Built for a tiny keyboard**: arrow-key list menus (F/X/Z/C), text sizes, themes (Hacker with code rain,
  Gravy, Light, Night, Matrix, Cyberpunk), battery saver and a live power readout.

## Install (on the CardputerZero, connected to the internet)

```
git clone https://github.com/justinmcmillen-lab/gravy.git
cd gravy
sudo sh install.sh
sudo sh install-lora.sh YourName   # optional: LoRa chat (antenna on the cap first!)
sudo sh install-adsb.sh            # optional: aircraft (RTL-SDR dongle)
sudo sh install-sdr.sh             # optional: everything else for SDR dongles
sudo reboot
```

Then open **Gravy** from the launcher. Updating: `git pull && sudo sh install.sh` - settings and logs are kept.

The full guide (every screen, key, setting and troubleshooting tip) is in [README.txt](README.txt).

## Notes

- Gravy only listens. Logging broadcast beacons is legal in the US; connecting to or breaking into networks
  you don't own is not. Use privacy zones so your home and work don't get uploaded.
- Map data © OpenStreetMap contributors (ODbL), downloaded once from a public Overpass server.
- Don't look at the screen while driving.

## License

MIT - see [LICENSE](LICENSE).
