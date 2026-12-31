# Installation guide

This guide covers installation on Ubuntu using the system's existing APT repositories.

## 1. Requirements

- Ubuntu (64-bit recommended).
- A working internet connection.
- A normal user account with sudo privileges.
- Sufficient free disk space for the selected packages and their dependencies.

The script checks that /etc/os-release identifies Ubuntu. It does not require Kali Linux and must not be run as root.

## 2. Get the project

Clone the portfolio repository:

~~~bash
git clone https://github.com/SiddhSamarth/Elevate-Labs-Projects.git
cd Elevate-Labs-Projects/ubuntu-security-toolkit
~~~

Or, when the repository is already cloned, enter the directory:

~~~bash
cd /path/to/Elevate-Labs-Projects/ubuntu-security-toolkit
~~~

## 3. Review the installer

Read the script before running it:

~~~bash
less install.sh
~~~

Make it executable:

~~~bash
chmod +x install.sh
~~~

## 4. Simulate first (recommended)

Run:

~~~bash
./install.sh --dry-run
~~~

The script will:
1. Verify that the OS is Ubuntu and that it is not running as root.
2. Refresh APT package indexes.
3. Check each package against the configured APT sources.
4. Separate packages into already-installed, available, and unavailable groups.
5. Ask APT to simulate the installation transaction without installing packages.

Review the terminal output and the generated inventory before proceeding.

## 5. Install available packages

Run the interactive installation:

~~~bash
./install.sh --install
~~~

Review the package count and confirm at the prompt.

To proceed without the prompt after reviewing the dry run:

~~~bash
./install.sh --install --yes
~~~

The installer uses sudo apt-get install --no-install-recommends. It does not run apt upgrade, add external repositories, import signing keys, or download third-party install scripts.

## 6. Review the results

The installer stores its log and package inventory outside the repository:

~~~text
~/.local/state/ubuntu-security-toolkit/installation.log
~/.local/state/ubuntu-security-toolkit/package-inventory.txt
~~~

Read them with:

~~~bash
less ~/.local/state/ubuntu-security-toolkit/installation.log
less ~/.local/state/ubuntu-security-toolkit/package-inventory.txt
~~~

Check selected tools:

~~~bash
nmap --version
sqlmap --version
ffuf -V
gobuster version
hydra -h
john --list=build-info
wireshark --version
tshark --version
~~~

A command may have a different name from its APT package. Check the tool's own help output if a version flag differs.

## 7. Wireshark capture permissions

Wireshark may be installed but packet capture may remain restricted for non-root users. This is intentional: packet-capture access is a security-sensitive privilege.

Review the Ubuntu package's prompt and official documentation. Do not grant capture permissions on a managed work laptop without authorization. The installer does not automatically add the user to the wireshark group.

## 8. Wireless tooling

Aircrack-ng and Kismet availability does not guarantee monitor mode or packet injection. These features depend on the wireless adapter chipset, driver, firmware, kernel, and hardware capabilities. Many built-in laptop adapters do not support every feature.

## 9. Troubleshooting

### A package is marked unavailable

The package may not exist for the current Ubuntu release, CPU architecture, or enabled APT components. The script deliberately skips it. Do not add Kali repositories to work around this.

### APT reports an unmet dependency

Stop and inspect the APT output. Do not force-install packages or mix Ubuntu and Kali repositories. Confirm that the machine's package sources are appropriate for its Ubuntu release.

### The installer exits because it is not Ubuntu

The script is intentionally limited to Ubuntu. Use the package manager and official instructions for your actual distribution.

### The script is not executable

Run:

~~~bash
chmod +x install.sh
~~~

### Need to check APT package availability manually

~~~bash
apt-cache policy nmap sqlmap ffuf wireshark
apt-cache search '<package-name>'
~~~

## 10. Safe-use reminder

Only assess systems for which you have explicit authorization and a defined scope. Installing a security tool does not grant permission to scan, exploit, intercept, or test any system or network.
