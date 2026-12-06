GRAVY v0.27.2 - goes with your Biscuit
By Justin McMillen

INSTALL (on the CardputerZero, connected to Wi-Fi)
  unzip gravy.zip
  cd gravy
  sudo sh install.sh
  sudo sh install-lora.sh YourName        (optional: LoRa chat; antenna on first!)
  sudo sh install-adsb.sh                 (optional: aircraft, needs an RTL-SDR dongle)
  sudo sh install-sdr.sh                  (optional: everything else for SDR dongles)
                                          add EU after your name if you're in Europe
  sudo reboot
Then open "Gravy" from the launcher. It starts with Matrix-style code rain that leaves
"Gravy" spelled out in glowing code - press any key to skip it.

UPDATING FROM AN OLDER GRAVY
  Just  sudo sh install.sh  again. Your settings and logs are kept.

WHAT'S NEW IN 0.27.2
  - Home > Terminus opens the chat with Terminus in one press (no @,
    which needs Sym). Terminus is also first in Direct messages.

WHAT'S NEW IN 0.27.1
  - Shortcuts in the chat with Terminus (message box empty): P ping,
    S status, L last, H help, R route, E emoji.
  - R: send MeshCore through Terminus over Tailscale even with the cap on.
  See LORA THROUGH TERMINUS below.

WHAT'S NEW IN 0.26.0
  - Emoji in the LoRa chat: messages show emoji in colour, and → in the
    chat opens an emoji picker with the same 272 emoji as Squatch Mesh.
    See EMOJI below.

WHAT'S NEW IN 0.25.0
  - LoRa without the cap: when the cap is off and no USB board is on
    MeshCore, MeshCore chat goes through Terminus's radio (meshcore-hub)
    over Tailscale. See LORA THROUGH TERMINUS below.

WHAT'S NEW IN 0.24.3
  - ADS-B starts when you plug the RTL-SDR stick in and stops when you pull
    it out (install-readsb-hotplug.sh, run by install-adsb.sh). Without the
    stick readsb no longer fails and restarts every 15 seconds.
  - Gravy stops looking for the Biscuit if it isn't found within a minute,
    instead of searching (and using battery) forever. The top bar says
    "Not found". Settings > Look for Biscuit looks again for another minute.
    A dropped Biscuit gets a fresh minute to reconnect.

WHAT'S NEW IN 0.24
  - Wardrive without the Biscuit: Settings > Scan with > Cardputer radios
    scans with the Cardputer's own Wi-Fi and Bluetooth and logs to the same
    WiGLE files.

WHAT'S NEW IN 0.23
  - Map (Home > Map, or the M tab): you, your path, Biscuit finds, mesh nodes
    like your Squatch pager, and real roads and town names that work
    offline. Follows you while driving and keeps the screen on.

WHAT'S NEW IN 0.22
  - Direct messages (DMs) on MeshCore and Meshtastic. Home > Direct messages
    lists the people your radio knows, newest first, with unread counts.
    Pick one to open a private conversation. In the public chat, typing @
    opens the list. DMs no longer get mixed into the public chat.
  - gravy.log records every DM sent and received and every new contact
    heard, so a lost DM can be tracked down.
  - Home > Mesh nodes: everyone your radio has heard, with how far away and
    which direction for nodes that share a location (like a T-LoRa Pager
    running Squatch Mesh).
  - GPS from a USB LoRa board: if the cap's GPS has no fix, Gravy uses the
    position of a USB LoRa board that has its own GPS. The top bar then
    says "GPS LoRa". Settings > GPS from LoRa board turns this off.

WHAT'S NEW IN 0.21
  - Battery: Settings > Battery saver (one switch), Brightness, Screen off
    after, and a Power use page that shows what's draining the battery.
  - Bigger text: Settings > Text size (Normal, Large, Extra large).
  - The Cardputer's own battery is shown at the top right (icon + percent,
    yellow bolt while charging, blinks below 10%). The percent next to
    "Biscuit" on the left is the Biscuit Pro's battery.
  - LoRa only: Settings > Look for Biscuit > off stops all Biscuit
    Bluetooth searching.
  - Plugging in a LoRa board in bootloader mode no longer crashes Gravy, and
    every way Gravy can close is written to gravy.log with the reason.

WHAT'S NEW IN 0.20
  - Biscuit won't stay connected? The Cardputer's Wi-Fi and Bluetooth share
    one radio chip, and busy Wi-Fi can starve Bluetooth (the Pro drops with
    "Connection Timeout"). New setting: Settings > Cardputer Wi-Fi.
  - The Biscuit Pro kept hanging up because Linux refused its connection
    timing (it asks for 60 ms; Linux allowed 50 ms). install.sh now sets
    Bluetooth to accept it (and a 6 s timeout) in /etc/bluetooth/main.conf.
  - Hold ESC for 1.5 seconds to quit Gravy from anywhere.
  - Gravy keeps the screen on (the launcher was turning it off).

WHAT'S NEW IN 0.19
  - USB LoRa boards: plug in a XIAO ESP32-S3 or XIAO nRF52840 (with the
    Wio-SX1262), a RAK or a T-Echo. Gravy asks each one whether it runs
    Meshtastic or MeshCore and uses it. With the cap on one network and a
    board on the other, you're on both at once. See BATTERY (Settings)
  Battery saver   One switch: 40% brightness, screen off after 1 minute, no
                  code rain, Cardputer Wi-Fi off, slower screen updates and a
                  slower Biscuit search. Turning it off puts your own
                  settings back.
  Brightness      100 / 70 / 40 / 20%.
  Screen off after  never / 30 s / 1 / 2 / 5 min. Any key wakes the screen
                  (that key press only wakes it). New alerts and LoRa
                  messages wake it too. Gravy keeps scanning, logging and
                  making sounds with the screen off.
  Power use       Live battery readings (percent, how many mA the Cardputer
                  is drawing, time left), what's using power right now,
                  the biggest users, and a
                  button to turn off all SDR dongle jobs (each dongle can pull
                  more power than the whole Cardputer).
  Searching for a Biscuit that isn't there now slows down after a few tries.

TEXT SIZE (Settings > Text size)
  Normal, Large or Extra large. Lists, explanations, lessons and chat get
  bigger; on screens with columns (WiFi, Bluetooth, Aircraft) the least
  important columns step aside so names stay readable. The top and bottom
  bars stay normal size.

LORA ONLY (Settings > Look for Biscuit)
  Off: Gravy stops looking for the Biscuit entirely (no Bluetooth
  searching), which saves battery and leaves the radio free. The top bar
  says "Biscuit off". Turn it back on the same way.
  On: Gravy looks for one minute. If no Biscuit turns up it stops and the
  top bar says "Not found"; select Look for Biscuit to look again. Change
  the minute in ~/.config/gravy/config.json: "biscuit_search_secs": 120
  (0 = keep looking forever, like before 0.24.3).

CARDPUTER WI-FI (Settings > Cardputer Wi-Fi)
  The CardputerZero's Wi-Fi and Bluetooth share one radio chip and antenna.
  When Wi-Fi is busy, Bluetooth doesn't get enough turns and the Biscuit
  can't stay connected. Three choices (C cycles them):
    Auto          (default) Wi-Fi stays on, but if the Biscuit fails to
                  connect 3 times in a row, Gravy turns Wi-Fi off and says so.
    Off in Gravy  Wi-Fi is off the whole time Gravy is running.
    Keep on       Gravy never touches Wi-Fi.
  Uploads turn Wi-Fi back on for the moment they need it, then off again.
  Quitting Gravy turns Wi-Fi back on if Gravy turned it off.
  If you SSH in over Wi-Fi, you'll lose that connection while Wi-Fi is off -
  use the Ethernet port or USB, or pick "Keep on" while you're tinkering.
  By hand:  sudo rfkill block wifi   /   sudo rfkill unblock wifi

DIRECT MESSAGES
  Home > Direct messages (or type @ in the public chat). Pick a person and
  press right (C). What you type there goes only to them; ESC goes back to
  the list. Incoming DMs show up there with an unread count, and the home
  list and chat header show how many are new.
  Who's listed: everyone your radio has heard - MeshCore contacts (people
  who sent an advert; repeaters and rooms are left out) or Meshtastic nodes
  - plus anyone you've swapped DMs with.
  MeshCore: a DM is encrypted for one person, so BOTH radios need each other
  in their contacts. If a DM fails with "not in contacts", ask them to send
  an advert, and send /advert in the public chat so they can add you.
  The check mark means your radio sent it, not that it arrived.

SCANNING WITHOUT THE BISCUIT (Settings > Scan with)
  Biscuit           (normal) the Biscuit Pro does the scanning.
  Cardputer radios  the Cardputer scans with its own Wi-Fi and Bluetooth.
                    SPACE starts and stops it, just like with the Biscuit.
  With Cardputer radios, finds go to the same WiFi / Bluetooth lists, alerts,
  radar, map and WiGLE log files (marked "CardputerZero built-in radios").
  Things to know:
    - Wi-Fi 2.4 GHz only (the Cardputer's chip has no 5 GHz), a sweep every
      ~6 seconds. Bluetooth is Low Energy only (no Classic).
    - Range is shorter than the Biscuit's antennas.
    - Flock, Pineapple, Pwnagotchi and the other special scans need the
      Biscuit; those modes fall back to plain Wi-Fi + Bluetooth.
    - Scan mode still picks what to scan: WiFi modes = Wi-Fi only,
      Bluetooth modes = Bluetooth only, Wardrive All = both.
    - Gravy stops looking for the Biscuit while this is on (its Bluetooth
      is busy scanning), and turns the Cardputer's Wi-Fi on while scanning
      even if Settings > Cardputer Wi-Fi says off.
    - You still need a GPS fix for anything to be logged.

MAP (Home > Map)
  North is up. The map follows you (gold arrow when moving, dot when still)
  with distance rings around you and a scale bar. Shown on it:
    gold line        your path (the last hour or so)
    blue / green     WiFi / Bluetooth finds, where the Biscuit logged them
    yellow / red     flagged devices / Flock cameras
    purple diamond   mesh nodes with a location (off-screen ones sit at the
                     edge, pointing their way)
  Keys: up / down zoom (from about 600 m across to 80 km), right switches
  what's shown (everything, mesh nodes, Biscuit finds, roads only), left
  goes back. Mesh nodes > a node > "Show on the map" centres the map on
  that node instead of you.
  With no GPS fix it centres on your last fix, then a mesh node, then your
  latest find. While you're moving faster than 5 mph with the map up, the
  screen won't turn itself off. Code rain stays off on the map.
  Roads: Settings > Map roads > roads within 1, 5, 10 or 20 miles. It needs
  internet once (Ethernet if plugged in, otherwise Gravy turns Wi-Fi on just
  for that). The Overpass service queues requests when it's busy, so 1 mile is
  quickest (good for a test), 5 miles takes about a minute, 10 miles a few minutes, 20 miles longer. Progress
  shows at the bottom right of the map. After that the map works offline.
  Dirt tracks are left out to keep it small and quick. The roads are
  OpenStreetMap data (© OpenStreetMap contributors) fetched once from the
  Overpass service. OpenStreetMap's own map pictures can't be saved for
  offline use under their rules, which is why Gravy draws roads itself.
  Please don't look at the map while driving - glance when stopped.

MESH NODES (Home > Mesh nodes)
  Every node your radio has heard on the current network. Nodes that share
  a location are listed first with an arrow, distance and direction from
  you (for example "↓ 2.8 mi S · 5m ago"); you need your own GPS fix for
  distance and direction. Press right for details: exact location, when
  it was shared, hops, signal, and a button to send that node a DM.
  MeshCore (and Squatch Mesh) radios put their location in their adverts,
  so a node's spot only updates when it sends a new advert. On the pager,
  turn on location sharing and send an advert after moving. Meshtastic
  radios send their position on a timer.

GPS FROM A LORA BOARD (Settings > GPS from LoRa board)
  When the cap's GPS (or a USB GPS) has no fix, Gravy borrows the position
  of a USB-connected LoRa board that has its own GPS and reports it -
  Meshtastic boards, or MeshCore boards running Companion USB firmware.
  The top bar says "GPS LoRa" and the GPS screen names the board. These
  positions are also used for logging, so turn this off if the board has a
  typed-in location instead of a real GPS fix.

USB LORA BOARDS below.

WHAT'S NEW IN 0.18
  - Menus you scroll with the arrow keys (F Z X C), plus "explain this" on
    anything and a Learn section with 18 short lessons on signals.
  - New Hacker theme with code rain behind every screen (Settings > Code rain
    turns the rain off and saves battery).
  - Steadier Biscuit Bluetooth link: drawing no longer holds up Bluetooth,
    reconnects back off instead of hammering, and every drop is logged with
    a reason (Biscuit Pro screen > right arrow).
  - A screen that hits bad data shows an error instead of closing Gravy.
  - SDR jobs that keep failing wait longer between retries and say why
    (for example "dongle busy").

ARROW KEYS
  The arrows are printed on four letter keys:
     F = up     X = down     Z = left (back)     C = right (open)
  (The real arrow keys and ENTER / ESC work too.)
  Everything is a list:
     up / down    move through the list
     right        open it, or "explain this" on the picked item
     left         go back
  HOME lists every screen with a live count: Start/Stop scanning, Scan mode,
  Dashboard, WiFi, Bluetooth, Alerts, Radar, Biscuit Pro, GPS, LoRa chat,
  Aircraft, Radio, Uploads, Learn about signals and Settings.
  On a WiFi, Bluetooth, Alerts or Aircraft list, press right on anything to
  see what it is in plain English (channel, band, security, signal strength,
  rough distance, whether its address is random...) with actions at the top:
  Fox-hunt it, Mark as mine, and links to the matching lesson.
  On the other screens, right opens that screen's actions and a lesson.
  Q quits (from anywhere you're not typing). Holding ESC for 1.5 seconds
  quits from anywhere, even mid-chat.

  Since F, Z, X and C are arrows now, hold SHIFT for their old jobs:
     Shift+F  hunt the picked device (or stop the hunt / spectrum signal hunt)
     Shift+Z  add a privacy zone (GPS screen)    Shift+X  remove it
     Shift+C  add/remove this screen from auto-cycle (Radio weather page: rescan)

LEARN ABOUT SIGNALS
  Home > Learn about signals (or press ? anywhere for the screen you're on).
  Short lessons: radio waves and frequency, reading dBm, WiFi bands and
  channels, WiFi security, MAC addresses and randomizing, Bluetooth Classic
  vs BLE, trackers, GPS, LoRa and meshes, SDR, ADS-B, weather radio alerts,
  APRS, 315/433/915 MHz sensors, weather balloons, airband, reading a
  waterfall, and wardriving rules of the road.

OTHER SHORTCUTS (still work)
  SPACE  start / stop scanning     M  pick scan mode     T  next theme
  N      switch LoRa network (MeshCore <-> Meshtastic)
  1 Dash  2 WiFi  3 Bluetooth  4 Biscuit Pro + Nodes  5 GPS  6 LoRa chat  7 Upload  8 Radar  9 Alerts  0 Hunt
  A      Sky: ADS-B + UAT aircraft
  R      Radio: SDR dongle jobs, weather alerts, sensors, APRS, balloons...
  I      mark the picked device as yours ("mine")
  S      all sounds on / off      V  sound settings
  ; .    scroll up / down          , /   page up / down
  [  ]   previous / next screen

AUTO-CYCLE (Settings > Auto-cycle screens)
  Gravy flips through screens by itself. A gold bar along the bottom shows
  time to the next one, and the clock turns gold. Shift+C adds or removes the
  screen you're on (starts with Dash, Radar, Alerts, Sky, WiFi, Bluetooth).
  -  =   show each screen 2 s shorter / longer (default 8 s)
  Using the keyboard holds the current screen, and Gravy never flips away
  while you're in a menu or typing. A police, "followed" or weather alert
  jumps to the Alerts screen and stays there an extra 12 seconds.

LORA CHAT (screen 6)
  Two networks, one radio - only one at a time:
    MeshCore    talks to MeshCore radios, including Squatch Mesh devices.
                US preset: 910.525 MHz, 62.5 kHz, SF7, CR5. Public channel.
                Send /advert to announce yourself so people can find you.
    Meshtastic  talks to Meshtastic radios on the Primary channel.
  N (or TAB inside the chat) switches; it takes ~10 seconds.
  Just type. ENTER sends, BACKSPACE deletes, arrow up/down scrolls,
  ESC goes back to the home list. Shift and Caps work.
  Ticks: ... sending   ✓ sent   ✗ failed
  Top bar shows MC or MT plus how many unread messages.

EMOJI
  Emoji in messages are drawn in colour (from the Noto Color Emoji font,
  already on the CardputerZero).
  To send one: in the chat press the right arrow → (or E in the Terminus chat). A grid opens with the same
  272 emoji as Squatch Mesh: your recent picks first, then the popular
  ones (👍 ❤️ 😂 😊 🙏 🔥 ...), then the rest.
    arrows or W A S D   move
    ENTER or SPACE      put it in your message
    ESC                 close
  An emoji takes 4 of the message's 150 (MeshCore) or 200 (Meshtastic)
  bytes; the counter in the corner counts them.

LORA THROUGH TERMINUS
  Terminus, the home server, has its own MeshCore radio and runs
  meshcore-hub. When this Cardputer has no MeshCore radio up (the cap is
  off or unplugged, no USB board on MeshCore), the MeshCore chat uses
  Terminus's radio instead, over Tailscale:
    - The chat header says "· via Terminus".
    - What you send goes out from Terminus's radio, under Terminus's name,
      on the Public channel or as a DM to a contact Terminus knows.
    - What Terminus hears shows up here (not the pager's position reports
      or its ping/status/last/help commands).
    - When the cap or a USB board is on MeshCore again, it takes over.
  Needs Tailscale on (the Cardputer and Terminus on the same tailnet).

  THE CHAT WITH TERMINUS
  Open it with Home > Terminus (it shows the route: LoRa or via
  Tailscale), or from Home > Direct messages, where it's at the top.
  With the message box empty, letters are shortcuts (shown in the box):
    P  ping     S  status (uptime, load, services)
    L  last     (what Terminus heard lately)
    H  help
    R  route: "own radio first" (the above) or "always through
       Terminus", even with the cap on. Kept across restarts; if
       Terminus can't be reached, your own radio is used.
    E  emoji picker
  Once you've typed something, letters type as usual.
  With your own MeshCore radio on, P/S/L/H go to Terminus as DMs over
  LoRa and the answer arrives in this chat. Going through Terminus (no
  radio, or R), they're answered over Tailscale on a page instead (ping
  then shows the round-trip time).
  Settings > LoRa radios shows whether Terminus can be reached.
  config.json: "lora_terminus": false turns it off; "terminus_url" is
  where meshcore-hub is (default http://terminus:8095, its Tailscale name).

USB LORA BOARDS
  Plug a LoRa board into the Cardputer's USB port. Gravy finds it by its USB
  maker ID (Espressif, Seeed XIAO, Adafruit/RAK nRF52) and asks it what it
  runs - no setup. It remembers the answer, so next time it connects in a
  couple of seconds.
  The board needs one of these firmwares (flash it from a computer with
  Chrome, board plugged into the computer):
    Meshtastic   flasher.meshtastic.org
    MeshCore     flasher.meshcore.co.uk  - pick "Companion USB" (not Repeater,
                 not Bluetooth Companion)
  For the XIAO + Wio-SX1262 kit pick "Seeed XIAO ESP32S3" or "Seeed XIAO
  nRF52840" with the Wio-SX1262 in the flasher.
  Using them:
    - The chat shows one network at a time. TAB says "TAB: MeshCore ✓" when
      another radio is already on that network: the flip is instant. Without
      the ✓, the cap switches (about 10 s), like before.
    - The chat header says which radio is talking, e.g. "· USB XIAO nRF52840".
    - Settings > LoRa radios lists every radio: its network, status and name
      on the mesh, and can re-check a board you just reflashed.
    - The same message heard by two radios is only shown once.
  Gravy's GPS search skips these boards, so they never get mistaken for a GPS.
  If a board isn't found, add its port to config.json: "lora_ports":
  ["/dev/ttyACM0"]. To stop Gravy using a port: "not_lora_ports": [...].
  Needs the meshtastic and meshcore Python libraries, which
  install-lora.sh installs. Without the cap's LoRa set up, you can add just
  the libraries with:
      sudo pip3 install --break-system-packages meshtastic meshcore
  Several boards plus an SDR dongle can be too much for the Cardputer's USB
  port - use a powered USB hub.

UPLOADS (screen 7) - WiGLE and WDGWars
  1. Get your keys:
       WiGLE:   wigle.net/account -> "API Name" (starts with AID) and "API Token"
       WDGWars: wdgwars.pl/profile -> your 64-character API key
  2. On screen 7 press K, type them in (TAB moves between boxes), ENTER saves.
     Or edit ~/.config/gravy/config.json over SSH:
       "wigle_api_name", "wigle_api_token", "wdgwars_key"
  3. Connect the CardputerZero to Wi-Fi, then on screen 7 press:
       U  upload every new log to both sites
       W  WiGLE only        D  WDGWars only
  Each log shows W ✓ / D ✓ once that site has it, so nothing is sent twice.
  The log that's still recording is skipped - stop the scan first.
  Note: uploads send network names, addresses and GPS locations to those sites.

RADAR (screen 8)
  A sweeping radar: every new network or device pops up as a blip.
  Closer to the middle = stronger signal. Blue = WiFi, green = Bluetooth,
  purple = found by a Node, red = Flock. Blips fade out after 90 seconds.

SOUNDS (press V)
  Soft, rounded tones on a calm pentatonic scale - made for long drives.
  Each kind of sound has its own voice and volume:
    New WiFi          Drop      (a water-drop note)
    New Bluetooth     Marimba   (a lower wooden note)
    Node find         Pluck
    New aircraft      Bell      (two soft notes)
    Notable device    Marimba   (two rising notes)
    Police / followed Bell      (four falling bells)
    Flock camera      Bell      (two notes)
    Weather warning   Bell      (falling bells, twice)
    LoRa message      Marimba   (a little rising chime)
    Hunt clicks       Soft click
  On the Sounds screen: ; . pick a row, ENTER changes the voice (Drop,
  Marimba, Bell, Pluck, Soft click, Off), , and / change its volume,
  SPACE plays it. The top row is the master volume. S mutes everything.
  New-find sounds are spaced out so a busy street never turns into a rattle.
  Plugging in headphones moves the sound to the headphone jack.

ALERTS (screen 9) - known devices
  Gravy recognises these on sight, from public signals (registered MAC
  prefixes, Bluetooth company IDs, and known WiFi / device names):
    Police    Axon body cams & Tasers (MAC 00:25:DF, Bluetooth ID 0x034D,
              AB2-/AB3-/AB4-/AXON- pairing WiFi)   -> red/blue banner + bell alert
    Flock     license-plate cameras (from the Biscuit's own Flock detection)
    Glasses   Meta / Ray-Ban smart glasses
    Trackers  AirTag, Tile, Samsung SmartTag, Chipolo
    Skimmers  common Bluetooth skimmer modules (HC-05/06, RN42...)
    Drones    DJI, Tello, Skydio, Parrot
    Tools     Flipper Zero, Pwnagotchi, WiFi Pineapple (Mark VII, Pager...)
    Cameras   Ring cameras in setup mode
  Pwnagotchis and Pineapples are also flagged during a normal wardrive
  (Pwnagotchi's DE:AD:BE:EF:DE:AD beacon, Pineapple MAC prefixes and
  Pineapple_ management networks). For a deeper look, press M and pick
  "Pwnagotchi scan" (shows its name and pwnd count) or "Pineapple scan"
  (the Biscuit's own rogue-AP checks - catches Pagers using random MACs).
  A "?" after a name means a weaker match (worth a second look, not proof).
  They also show highlighted in the WiFi/Bluetooth lists and as diamonds on
  the radar.

  ADD YOUR OWN: create ~/.config/gravy/signatures.json, for example:
    [
      {"label": "Motorola radio", "cat": "police", "oui": ["AA:BB:CC"]},
      {"label": "Shop camera", "cat": "camera", "ssid_prefix": ["CAM-"]},
      {"label": "Something BLE", "cat": "tracker", "name_prefix": ["Thing"],
       "company": ["0x1234"], "conf": "high"}
    ]
  Categories: police, tracker, glasses, skimmer, drone, camera, tool.
  Restart Gravy after editing.

FOX HUNT (screen 0)
  On the WiFi (2), Bluetooth (3) or Alerts (9) screen, move the highlight
  with up / down, press right and pick "Fox-hunt it" (or press Shift+F).
  The Hunt screen shows the signal big, a meter, hot/warm/cold,
  closer/farther, and a graph of the last minute - and the speaker ticks
  faster the closer you get. Right > "Stop the hunt" (or Shift+F) stops it.
  Tip: for quicker updates pick a single-radio mode with M
  (Bluetooth for a tag or body cam, WiFi 2.4 GHz for a hotspot).

"AM I BEING FOLLOWED?"
  While you drive, Gravy remembers where it hears each device. If the same
  one turns up in 3+ places at least 0.8 km apart over 10+ minutes, you get a
  "Following you?" alert (bell alert) on screen 9. A WiFi network doing that is
  flagged as a "Mobile hotspot following?".
  Your own phone, earbuds and truck will do this too - pick them in a list
  and press I once to mark them "mine"; they're never flagged again.
  Many phones change their Bluetooth address every few minutes, so this
  works best on gear that doesn't (trackers, body cams, car hotspots).
  Tune it in config.json: follow_spots, follow_km, follow_minutes.

PRIVACY ZONES
  On the GPS screen (5), press right > "Add a privacy zone here" (or
  Shift+Z) to make a 300 m privacy zone where you're
  standing (the first one is called Home). Inside a zone nothing is written
  to your WiGLE/WDGWars logs, so your house never ends up on a public map.
  The dashboard says when you're in one. "Remove the zone I'm in" (or Shift+X)
  removes it.
  Change the size in config.json ("radius_m").

BISCUIT HEALTH (screen 4)
  Model and serial, battery, scanner-chip temperature (°C and °F), whether
  the scanner chip is linked, firmware versions for both chips, CPU speed,
  free memory, which firmware slot is running, how many Nodes are live, and
  the result of the last firmware update. Refreshes every 5 s while open.
  V switches to the Node list, R refreshes now. Right shows the Bluetooth
  link history: every connect and drop, with the time and the reason.

  FIRMWARE UPDATE: press U (or Settings > Biscuit firmware update). Gravy fills in the Wi-Fi the Cardputer is on;
  type the password, TAB to the channel (SPACE = stable/beta), ENTER, then
  Y to confirm. The Biscuit downloads and installs the update itself over
  that Wi-Fi - keep it powered and in range. Progress shows on screen 4;
  Right > "Cancel firmware update" cancels while that's still possible. The password isn't saved.
  (Node firmware is still updated from the Biscuit Manager app.)

SKY / ADS-B (press A)
  Needs an RTL-SDR USB dongle with a 1090 MHz antenna in the USB-A port, and
  install-adsb.sh run once (it builds the readsb decoder - 10-20 minutes).
  Shows each aircraft: callsign, altitude, speed, direction, distance from
  you (with a GPS fix), squawk code and type. Alerts:
    EMERGENCY / hijack / radio-failure squawks (7700 / 7500 / 7600) -> bell alert
    a helicopter under 2,500 ft within 5 km of you -> chirp
  Every aircraft with a position is logged once per session to
  ~/wardrive/adsb-DATE.json in WDGWars' aircraft format, and screen 7
  uploads it to WDGWars with your other logs (✈ rows; WiGLE doesn't take
  aircraft). You can also drag that file into the upload page on wdgwars.pl.

RADIO (press R) - jobs for your SDR dongles
  Everything here only listens; Gravy never transmits on any of it.
  Run  sudo sh install-sdr.sh  once (the 978 and balloon decoders build from
  source, so allow 20-40 minutes). More than one dongle needs a powered USB hub.
  Left / right (or TAB) flip between pages; ? explains the page you're on:

  DONGLES   Every RTL-SDR plugged in, by serial number. Pick one with ; .
            and press ENTER to cycle its job:
              ADS-B 1090 · UAT 978 · Sensors/TPMS · Weather radio · Airband
              audio · APRS · Weather balloons · Spectrum · Off
            One dongle per job; Gravy remembers. If two show the same serial,
            press E to give each its own (GRAVY001...), then replug them.
  WEATHER   Finds your strongest NOAA Weather Radio station and decodes its
            alerts. Warnings (tornado, severe storm, blizzard, flash flood...)
            get a full banner + weather bells; watches a chime; weekly tests are just
            listed. L plays the broadcast, Shift+C rescans stations. Logged to
            ~/wardrive/weather-alerts.log.
  SENSORS   rtl_433 on 315 / 433 / 915 MHz: tire-pressure sensors (with psi),
            weather stations, doorbells, remotes... Tire sensors feed
            "Am I being followed?" - a car whose tires keep showing up across
            town triggers "Car following you?". Logged to sensors-DATE.jsonl
            (no location stored inside privacy zones).
  APRS      Ham radio position reports on 144.390 MHz: stations, distance,
            weather stations (WX) and their latest message.
  BALLOONS  Weather Service radiosondes (400-406 MHz): altitude, rising /
            falling / landed?, distance and direction from you - go find one.
  AIRBAND   Pilots and towers (AM). ; . pick a frequency, ENTER tunes,
            L mutes, - and = change squelch. Add your airport's frequencies
            to "airband" in config.json as ["Name", 118.7].
  SPECTRUM  A live waterfall of a band (; . changes band: 433, 315, 915,
            2 m, FRS/GMRS, airband, 70 cm, weather, balloons, FM). Shift+F turns on
            signal hunt: the speaker ticks faster as the strongest signal gets
            stronger - walk it down like a fox hunt.
  The 978 MHz UAT dongle adds small planes and helicopters to the Sky screen
  (marked UAT) and to your WDGWars aircraft log.

THEMES (press T, or Settings > Theme)
  Hacker (green terminal + code rain) > Gravy (dark gold) > Light > Night (all
  red, easy on your eyes while driving) > Matrix (green code + rain) >
  Cyberpunk (neon). Your pick is remembered. Settings > Code rain turns the
  falling code off (the screen then only redraws when something changes,
  which is easier on the battery).

GPS
  Uses a USB GPS dongle if one is plugged in, otherwise the cap's GPS.
  Force one in ~/.config/gravy/config.json:  "gps": "cap" / "usb" / "none"

NODES
  Pair nodes to the Biscuit Pro once in the Biscuit Manager phone app:
  Settings > Node Management > Manager, then Nearby > Start > Add to Memory.
  Close the phone app afterwards. Node finds show a purple N.

FILES
  ~/wardrive/gravy-DATE.wiglecsv   upload at wigle.net (only finds with a GPS fix)
  ~/wardrive/flock-DATE.csv        Flock detections
  ~/.config/gravy/chat.jsonl       LoRa chat history
  ~/.config/gravy/uploads.json     which logs went to which site
  ~/gravy.log                      errors and Biscuit connects/drops, with times

IF SOMETHING'S OFF
  No sound: check the volume with  alsamixer  and test with
      speaker-test -t sine -l 1
  GPS says "no GPS found": check the cap power service:
      systemctl status gravy-cap-power
  LoRa says "no radio service":   journalctl -u meshtasticd -n 40
  If the CardputerZero settings have a HAT/expansion port USB-vs-GPIO
  option, set it to GPIO (USB mode disconnects pins the radio needs).
  MeshCore says "no radio service":  journalctl -u gravy-meshcore -n 40
  Don't run another LoRa app (MeshZero, cardputer-mc chat, the built-in
  LoRa app) at the same time - only one program can use the radio.
