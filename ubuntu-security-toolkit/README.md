# Ubuntu Security Toolkit

A curated, Ubuntu-native security toolkit installer for a penetration-testing and defensive-security workstation.

> **Scope:** This project installs packages that are available from the Ubuntu APT repositories already configured on the machine. It does **not** turn Ubuntu into Kali Linux, and it does not attempt to install every Kali package.

## Why this project exists

Kali Linux and Ubuntu share many upstream security tools, but their package sets and repositories are different. Adding Kali repositories to an Ubuntu installation can create dependency conflicts and destabilize the operating system. This installer takes the safer approach: use Ubuntu's own repositories, detect package availability, install what is available, and report what is not.

## Features

- Uses the machine's existing Ubuntu APT sources only.
- Checks package availability before installation.
- Skips packages with no APT candidate on the current system.
- Supports a simulated installation with the --dry-run option.
- Writes an installation log and a package inventory.
- Does not add Kali repositories, third-party APT sources, PPAs, or run remote shell installers.
- Does not run scans or attack network targets.

## Repository layout

~~~text
ubuntu-security-toolkit/
├── README.md
├── install.sh
├── INSTALLATION.md
└── PACKAGE-CATALOG.md
~~~

## Quick start

From a terminal on Ubuntu:

~~~bash
git clone https://github.com/SiddhSamarth/Elevate-Labs-Projects.git
cd Elevate-Labs-Projects/ubuntu-security-toolkit

chmod +x install.sh

# Refresh package indexes, check candidates, and simulate installation
./install.sh --dry-run

# Review the package list, then install interactively
./install.sh --install
~~~

To skip the confirmation prompt:

~~~bash
./install.sh --install --yes
~~~

The script must be run as a normal user with working sudo access. Do not run it as root.

## Tool coverage

| Domain | Examples |
|---|---|
| Foundations | Git, Python, Go, Ruby, Java, build tools |
| Reconnaissance | Nmap, Masscan, Netdiscover, DNS utilities, WhatWeb |
| Web assessment | SQLmap, Nikto, FFUF, Gobuster, Dirb, Wfuzz |
| Password auditing | John the Ripper, Hashcat, Hydra, Crunch |
| Network analysis | Wireshark, TShark, tcpdump, Aircrack-ng |
| Exploitation support | ExploitDB, Impacket scripts, Scapy, GDB |
| Forensics / reverse engineering | Binwalk, Foremost, Sleuth Kit, Autopsy, Radare2, YARA |

The exact set installed depends on the Ubuntu release, architecture, enabled repository components, and package availability. See PACKAGE-CATALOG.md.

## Installation outputs

The installer writes files under:

~~~text
~/.local/state/ubuntu-security-toolkit/
├── installation.log
└── package-inventory.txt
~~~

## Important limitations

- The installer only installs APT packages. Tools such as Burp Suite, OWASP ZAP, Metasploit Framework, BloodHound, Nuclei, Subfinder, httpx, Katana, Prowler, and some OSINT tools may need a separate, release-specific installation procedure. They are not silently fetched by this script.
- A package being installed does not guarantee every optional feature is usable. Wireless monitor mode and packet injection depend on adapter chipset, firmware, drivers, and permissions.
- Wireshark capture permissions may require a deliberate local configuration decision. The script does not automatically grant packet-capture privileges.
- Review package names and the dry-run output before installing on a managed or corporate laptop.

## Authorized use

Use these tools only on systems, applications, and networks that you own or are explicitly authorized to assess. This repository installs tools; it does not authorize testing a target. Follow your employer's policies and obtain written scope before conducting security assessments.

## Documentation

- [Installation guide](INSTALLATION.md)
- [Package catalog and coverage](PACKAGE-CATALOG.md)
