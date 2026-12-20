# StunHunter

STUN protocol traffic scanner for Windows 10 and Windows 11. Captures STUN packets on the fly, extracts public IPs, identifies the IP type (residential ISP, hosting/datacenter, mobile, VPN), and resolves approximate geolocation.

No CLI flags or configuration files needed.

## Setup and Usage

1. Download and install Npcap from https://npcap.com (WinPcap API-compatible mode is recommended if your build relies on legacy APIs).
2. Download `StunHunter.exe` from the Releases section.
3. Run `StunHunter.exe` as Administrator.

## Disclaimer

Intended for network diagnostics and authorized testing only. Do not capture traffic on networks you do not own or have explicit permission to monitor.

## License

MIT
