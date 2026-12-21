<div align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-dark.png">
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-light.png">
    <img alt="StunHunter Logo" src="assets/logo-light.png" width="120">
  </picture>

  <h1>StunHunter</h1>
</div>

Lightweight C utility for capturing and analyzing STUN packets in real time on Windows 10 and Windows 11. It inspects network frames on the fly, extracts public IP addresses, classifies the connection type (residential ISP, datacenter/hosting, mobile, VPN), and checks approximate geolocation.

## Technical Overview
* **Language:** C (Win32 API / Winsock2)
* **Packet Capture:** Npcap / WinPcap (`wpcap`, `Packet.lib`)
* **Protocol Parsing:** Raw Ethernet/IPv4/UDP header dissection and RFC 5389 STUN message parsing

## Quick Start (Prebuilt Binary)
1. Install [Npcap](https://npcap.com) (enable **WinPcap API-compatible Mode** during setup).
2. Download `Stun_Hunter.exe` from the **[Releases](../../releases)** page (or use the binary in the repository).
3. Run `Stun_Hunter.exe` to extract the self-extracting archive.
4. Run `stun_logger.exe` as **Administrator** to allow raw packet capture.

## Building from Source
Ensure you have a C compiler (MinGW-w64 / GCC or MSVC) and the Npcap SDK headers/libraries available in your project directory:

```bash
gcc global-stunner.c -o stun_logger.exe -I. -L. -lwpcap -lPacket -lws2_32
