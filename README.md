# 🎯 StunHunter

**StunHunter** is a lightweight, plug-and-play network traffic scanner built for **Windows 10 and Windows 11**, specifically engineered to intercept and dissect **STUN (Session Traversal Utilities for NAT)** packets.

No complex CLI flags or manual config files required — just install the packet capture driver, launch the executable, and immediately see mapped public IPs, IP classifications (residential, datacenter, mobile/VPN), and approximate geolocation in real time.

---

## ⚡ Key Features

* **Zero-Config Launch:** Simply run `StunHunter.exe` — built specifically for fast, frictionless operation on Windows 10/11.
* **Targeted STUN Inspection:** Filters and parses STUN protocol packets (WebRTC, VoIP, P2P sessions) without cluttering output with unrelated traffic.
* **IP Type Classification:** Distinguishes between residential ISPs, hosting/datacenters, mobile networks, and proxy/VPN nodes.
* **Approximate Geolocation:** Resolves extracted public IP addresses to country, region, city, and network provider.

---

## 🛠️ Requirements & Quick Start

### 1. System Requirements
* **OS:** Windows 10 or Windows 11 (x64)
* **Driver:** [Npcap](https://npcap.com/#download) (required for raw packet capture on Windows)

### 2. Setup & Run
1. Download and install **Npcap** from the official website: [npcap.com/#download](https://npcap.com/#download)  
   *(Tip: during installation, keeping default options or enabling **"Install Npcap in WinPcap API-compatible Mode"** is recommended).*
2. Download the latest `StunHunter.exe` from the [Releases](../../releases) page.
3. Run `StunHunter.exe` as **Administrator** (required by Npcap to capture network interface traffic).

---

## ⚠️ Disclaimer

**For educational, network diagnostics, and authorized security auditing purposes only.**  
Capturing or analyzing traffic on networks you do not own or do not have explicit permission to monitor may violate local laws and privacy regulations. The author assumes no liability for misuse.

---

## 📄 License

Distributed under the MIT License. See `LICENSE` for more information.
