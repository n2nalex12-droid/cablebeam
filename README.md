# CableBeam

Cross-platform (**Windows & Linux**) high-speed direct PC-to-PC transfer tool built in Rust for huge files, nested folders (like **120–150 GB+ games / RDR2**), and `.zip` archives.

## Key Features
- **Multi-Transport Auto-Detection**:
  - **USB4 / Thunderbolt™ 3/4 P2P Networking** (10–40 Gbps over USB-C to USB-C)
  - **Linux USB Dual-Role / Gadget Mode** (`CDC-NCM` / `RNDIS` over passive USB-C)
  - **USB Host-to-Host Bridge Cables** (Prolific `PL27A1` / `PL25A1`, Genesys, etc. via pure-Rust `nusb`)
  - **Direct Ethernet / USB-to-Ethernet / LAN Fallback** (zero-config `169.254.x.x` + UDP discovery)
- **Built for 150 GB+ Game Folders (No Pre-Zip Needed)**:
  - Streams entire nested directory trees directly without consuming double disk space.
  - **Exact-Chunk Resume**: 4 MiB chunks verified with **BLAKE3**. If a cable disconnects mid-transfer, reconnecting automatically skips verified chunks and resumes cleanly.
  - **Adaptive Zstd Compression**: Samples the first 64 KiB of each file and automatically bypasses compression on already-compressed packs (`.rpf`, `.zip`, `.pak`, `.mp4`), saturating link bandwidth without CPU bottlenecks.
  - **Parallel Multi-Stream TLS 1.3**: Encrypts traffic with ephemeral TLS 1.3 + mutual **6-digit PIN** challenge-response (PIN is never transmitted in plaintext).
  - **Parallel Multi-Link Transfer (Multipath Scheduler)**: When the same PC is reachable over several links at once (USB4/Thunderbolt, USB gadget, USB-to-Ethernet, LAN/Wi-Fi), one transfer uses all of them together. Data streams are shared by link speed, and a dead link fails over to the others. On the Web UI, type the peer IP once: every discovered link for that peer is used automatically.
- **Single Self-Contained Binary + Offline Web UI**:
  - Works with zero external runtime dependencies on both Windows and Linux.

---

## Screenshots (Real Offline Web UI)

The exact same dashboard is embedded inside both Windows (`cablebeam-windows-x86_64.exe`) and Linux (`cablebeam-linux-x86_64`) binaries (Windows shows the `WINDOWS` badge and `D:\...` paths).

| Send Tab | Folder Browser Modal |
| :---: | :---: |
| ![CableBeam Send Tab](docs/screenshots/send-tab.png) | ![CableBeam Folder Browser Modal](docs/screenshots/folder-browser.png) |

| Receive Tab (Listening) | Cable Doctor Tab |
| :---: | :---: |
| ![CableBeam Receive Tab](docs/screenshots/receive-tab.png) | ![CableBeam Cable Doctor Tab](docs/screenshots/cable-doctor.png) |

---

## Prebuilt Binaries
Download directly from **[GitHub Releases (`v0.1.0`)](https://github.com/n2nalex12-droid/cablebeam/releases/tag/v0.1.0)** (also mirrored in [`dist/`](dist/)):
- **Linux (`x86_64`)**: [cablebeam-linux-x86_64](https://github.com/n2nalex12-droid/cablebeam/releases/download/v0.1.0/cablebeam-linux-x86_64)
- **Windows (`x86_64`)**: [cablebeam-windows-x86_64.exe](https://github.com/n2nalex12-droid/cablebeam/releases/download/v0.1.0/cablebeam-windows-x86_64.exe)
- **Checksums**: [SHA256SUMS.txt](https://github.com/n2nalex12-droid/cablebeam/releases/download/v0.1.0/SHA256SUMS.txt)

---

## Quick Start

### 1. Check Your Cable & Hardware (`doctor`)
Run this on both PCs first to verify whether your USB ports/cable form a direct USB4/Thunderbolt, USB Gadget, USB Bridge, or Direct Ethernet link:

```bash
# Linux
./cablebeam-linux-x86_64 doctor

# Windows (PowerShell / CMD)
.\cablebeam-windows-x86_64.exe doctor
```

> **Important Hardware Note**: Two standard PCs are both USB Hosts. A passive USB-C to USB-C cable only transfers data directly when both PCs support **USB4/Thunderbolt P2P Networking** or one PC (Linux) acts as a **USB Gadget (UDC)**. For standard USB 3.x host-only ports, use an **active USB Host-to-Host Bridge cable** (e.g., PL27A1/PL25A1) or a **USB-to-Ethernet / direct Ethernet cable**. Never use passive USB-A to USB-A cables.

### 2. Launch the Drag-and-Drop Web UI
Double-click `cablebeam-windows-x86_64.exe` on Windows or run:
```bash
./cablebeam-linux-x86_64 ui
```
It opens a local dashboard (`http://127.0.0.1:47822`) with:
- **Send** (server-side folder/file browser + drag-and-drop + Peer Radar + PIN)
- **Receive** (destination picker + auto-generated PIN + Start/Stop listening)
- **Transfers** (live throughput chart, ETA, resumed GB counter, Cancel)
- **Cable Doctor** (hardware diagnostics + OS setup commands)

### 3. CLI Mode (Great for Headless Linux or Scripts)

**On Receiver PC:**
```bash
# Network / USB4 / Ethernet / Gadget IP mode:
./cablebeam-linux-x86_64 receive --out ~/Games --pin 482910

# Or raw USB Bridge cable mode:
./cablebeam-linux-x86_64 receive --usb --out ~/Games --pin 482910
```

**On Sender PC:**
```bash
# Send an entire 150 GB game folder over 4 parallel streams:
./cablebeam-linux-x86_64 send "D:\Games\Red Dead Redemption 2" --to 169.254.10.2:47820 --pin 482910 --streams 4

# Or over a USB Bridge cable:
./cablebeam-linux-x86_64 send "D:\Games\Red Dead Redemption 2" --to usb://auto --pin 482910

# Or over several links to the same PC at once (comma-separated, 4 links = 4 cables):
./cablebeam-linux-x86_64 send "D:\Games\Red Dead Redemption 2" --to "169.254.10.2,169.254.20.2,169.254.30.2,192.168.1.5:47820" --pin 482910 --streams 8
```

> A raw `usb://` bridge target cannot be mixed with network targets in the same send. Use either the bridge alone or network links.

---

## Linux USB Helpers
- **Non-root USB Bridge access (`udev`)**:
  ```bash
  ./cablebeam-linux-x86_64 setup-udev | sudo tee /etc/udev/rules.d/99-cablebeam.rules
  sudo udevadm control --reload-rules && sudo udevadm trigger
  ```
- **USB Device mode (make the PC look like a USB network adapter, like a phone)**:
  On a Linux PC with a USB Device Controller (UDC):
  ```bash
  sudo ./cablebeam-linux-x86_64 device-mode --action start
  # or start it together with the receiver:
  sudo ./cablebeam-linux-x86_64 receive --device-mode --pin 482910
  ```
  The PC gets a `usb0` interface with a `169.254.x.y` address. Connect the USB-C cable to the other PC. That PC sees a new USB network adapter, and CableBeam discovery finds it. Check or stop it with `device-mode --action status` / `--action stop`.
- **Printer script only (older way, optional)**:
  ```bash
  ./cablebeam-linux-x86_64 setup-gadget --mode ncm > cablebeam-gadget.sh
  chmod +x cablebeam-gadget.sh && sudo ./cablebeam-gadget.sh
  ```

## Windows Firewall Rule (if prompted or blocked)
Run in Administrator PowerShell/CMD:
```powershell
netsh advfirewall firewall add rule name="CableBeam" dir=in action=allow protocol=TCP localport=47820
```

---

## Building from Source
```bash
# Run all tests & clippy
cargo test --workspace
cargo clippy --workspace --all-targets --no-deps -- -D warnings

# Release build (Linux)
cargo build --release --target x86_64-unknown-linux-gnu

# Cross-compile release build (Windows x86_64)
cargo build --release --target x86_64-pc-windows-gnu
```
