# Package catalog

The installer checks all listed package names against the APT repositories already configured on the Ubuntu host. A package is installed only when APT reports an installable candidate and it is not already installed.

Package availability varies by Ubuntu release, architecture, and enabled repository components. This catalog is therefore a list of requested package names, not a guarantee that every package exists on every system.

| Domain | APT package names |
|---|---|
| Base and development | git, curl, wget, ca-certificates, gnupg, unzip, zip, p7zip-full, build-essential, gcc, g++, make, cmake, pkg-config, python3, python3-pip, python3-venv, golang-go, ruby-full, perl, default-jdk, jq, tmux, screen |
| Network foundations | net-tools, iproute2, dnsutils, traceroute, tcpdump, whois, netcat-openbsd, socat |
| Reconnaissance | nmap, masscan, netdiscover, arp-scan, dnsenum, dnsrecon, theharvester, recon-ng, amass, fierce, smbclient, enum4linux-ng, whatweb, wafw00f |
| Web assessment | sqlmap, nikto, ffuf, gobuster, dirb, wfuzz, commix, sslscan, sslyze |
| Password auditing | john, hashcat, hydra, crunch, cewl, wordlists, hashid |
| Network analysis | wireshark, tshark, ettercap-text-only, bettercap, aircrack-ng, kismet, dsniff |
| Exploitation support | exploitdb, impacket-scripts, python3-scapy, gdb |
| Forensics and reverse engineering | binwalk, foremost, sleuthkit, autopsy, radare2, strace, ltrace, xxd, hexedit, yara, libimage-exiftool-perl |

## Not installed by this APT-only script

The following are examples of tools that may require a separate installation path, external vendor package, language-specific package, or release-dependent procedure:

- Burp Suite Community / Professional
- OWASP ZAP
- Metasploit Framework
- BloodHound
- Nuclei, Subfinder, httpx, Katana
- Prowler, ScoutSuite
- Some OSINT applications

They are intentionally not installed by downloading and executing remote scripts. Use the official project or vendor documentation, verify package signatures and checksums where provided, and review compatibility with the target Ubuntu release before adding them.

## Why there is no Kali repository

Kali is a separate Debian-derived distribution with its own repository and dependency set. Mixing Kali repositories into Ubuntu can replace core packages or create dependency conflicts. This project uses Ubuntu's repositories only.
