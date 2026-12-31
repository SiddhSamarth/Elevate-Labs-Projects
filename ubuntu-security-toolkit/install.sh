#!/usr/bin/env bash
#
# Ubuntu Security Toolkit
# Installs available security packages from the machine's existing Ubuntu APT sources.
# Does not add Kali repositories or third-party package sources.
#

set -Eeuo pipefail

APP_NAME="ubuntu-security-toolkit"
STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/${APP_NAME}"
LOG_FILE="$STATE_DIR/installation.log"
REPORT_FILE="$STATE_DIR/package-inventory.txt"

MODE=""
ASSUME_YES=0

usage() {
    cat <<'USAGE'
Ubuntu Security Toolkit installer

Usage:
  ./install.sh --dry-run
  ./install.sh --install [--yes]
  ./install.sh --help

Options:
  --dry-run   Check package availability and simulate the APT transaction.
  --install   Install available packages after an interactive confirmation.
  --yes       Skip the confirmation prompt (only valid with --install).
  --help      Show this help message.

Run as a normal user with sudo access. Do not run as root.
USAGE
}

fail() {
    printf '[ERROR] %s\n' "$*" >&2
    exit 1
}

on_error() {
    local exit_code=$?
    printf '[ERROR] Failed at line %s (exit code %s). See %s\n' "${BASH_LINENO[0]:-unknown}" "$exit_code" "$LOG_FILE" >&2
    exit "$exit_code"
}
trap on_error ERR

while (($#)); do
    case "$1" in
        --dry-run)
            [[ -z "$MODE" ]] || fail "Choose only one mode: --dry-run or --install."
            MODE="dry-run"
            ;;
        --install)
            [[ -z "$MODE" ]] || fail "Choose only one mode: --dry-run or --install."
            MODE="install"
            ;;
        --yes)
            ASSUME_YES=1
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            usage
            fail "Unknown option: $1"
            ;;
    esac
    shift
done

[[ -n "$MODE" ]] || { usage; exit 2; }
[[ "$MODE" == "install" || "$ASSUME_YES" -eq 0 ]] || fail "--yes can only be used with --install."

[[ "$EUID" -ne 0 ]] || fail "Run as a normal user, not root."
command -v sudo >/dev/null 2>&1 || fail "sudo is required."
command -v apt-get >/dev/null 2>&1 || fail "APT is not available."

[[ -r /etc/os-release ]] || fail "Cannot read /etc/os-release."
# shellcheck disable=SC1091
source /etc/os-release
[[ "${ID:-}" == "ubuntu" ]] || fail "This script is intended for Ubuntu. Detected: ${PRETTY_NAME:-unknown OS}."

mkdir -p "$STATE_DIR"
touch "$LOG_FILE"
exec > >(tee -a "$LOG_FILE") 2>&1

printf '\n============================================================\n'
printf ' Ubuntu Security Toolkit\n'
printf '============================================================\n'
printf 'OS: %s\n' "${PRETTY_NAME:-Ubuntu}"
printf 'Architecture: %s\n' "$(dpkg --print-architecture)"
printf 'Mode: %s\n' "$MODE"
printf 'Date: %s\n' "$(date --iso-8601=seconds)"
printf 'APT sources: existing system configuration only\n\n'

# Package groups. APT candidates are checked on the target Ubuntu release;
# unavailable names are reported and skipped rather than treated as fatal.
BASE_PACKAGES=(
    git curl wget ca-certificates gnupg
    unzip zip p7zip-full
    build-essential gcc g++ make cmake pkg-config
    python3 python3-pip python3-venv
    golang-go ruby-full perl default-jdk
    jq tmux screen
    net-tools iproute2 dnsutils traceroute tcpdump whois
    netcat-openbsd socat
)

RECON_PACKAGES=(
    nmap masscan netdiscover arp-scan
    dnsenum dnsrecon theharvester recon-ng amass fierce
    smbclient enum4linux-ng whatweb wafw00f
)

WEB_PACKAGES=(
    sqlmap nikto ffuf gobuster dirb wfuzz commix
    sslscan sslyze
)

PASSWORD_PACKAGES=(
    john hashcat hydra crunch cewl wordlists hashid
)

NETWORK_PACKAGES=(
    wireshark tshark ettercap-text-only bettercap
    aircrack-ng kismet dsniff
)

EXPLOITATION_PACKAGES=(
    exploitdb impacket-scripts python3-scapy gdb
)

FORENSICS_PACKAGES=(
    binwalk foremost sleuthkit autopsy radare2
    strace ltrace xxd hexedit yara
    libimage-exiftool-perl
)

ALL_PACKAGES=(
    "${BASE_PACKAGES[@]}"
    "${RECON_PACKAGES[@]}"
    "${WEB_PACKAGES[@]}"
    "${PASSWORD_PACKAGES[@]}"
    "${NETWORK_PACKAGES[@]}"
    "${EXPLOITATION_PACKAGES[@]}"
    "${FORENSICS_PACKAGES[@]}"
)

declare -a TO_INSTALL=()
declare -a ALREADY_INSTALLED=()
declare -a UNAVAILABLE=()
declare -A SEEN=()

printf '[1/4] Refreshing APT package indexes...\n'
sudo -v
sudo apt-get update

printf '\n[2/4] Checking package availability...\n'

for package in "${ALL_PACKAGES[@]}"; do
    # Avoid duplicate checks where a package appears in more than one group.
    [[ -n "${SEEN[$package]+x}" ]] && continue
    SEEN["$package"]=1

    status="$(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null || true)"
    candidate="$(apt-cache policy "$package" 2>/dev/null | awk '$1 == "Candidate:" {print $2; exit}')"

    if [[ "$status" == "installed" ]]; then
        ALREADY_INSTALLED+=("$package")
        printf '[installed] %s\n' "$package"
    elif [[ -n "$candidate" && "$candidate" != "(none)" ]]; then
        TO_INSTALL+=("$package")
        printf '[available] %s\n' "$package"
    else
        UNAVAILABLE+=("$package")
        printf '[missing]   %s (no APT candidate)\n' "$package"
    fi
done

{
    printf 'Ubuntu Security Toolkit package inventory\n'
    printf 'Generated: %s\n' "$(date --iso-8601=seconds)"
    printf 'OS: %s\n' "${PRETTY_NAME:-Ubuntu}"
    printf '\nAlready installed (%s):\n' "${#ALREADY_INSTALLED[@]}"
    printf '%s\n' "${ALREADY_INSTALLED[@]:-none}"
    printf '\nAvailable to install (%s):\n' "${#TO_INSTALL[@]}"
    printf '%s\n' "${TO_INSTALL[@]:-none}"
    printf '\nUnavailable in configured APT sources (%s):\n' "${#UNAVAILABLE[@]}"
    printf '%s\n' "${UNAVAILABLE[@]:-none}"
} > "$REPORT_FILE"

printf '\n[3/4] Package summary\n'
printf 'Already installed: %s\n' "${#ALREADY_INSTALLED[@]}"
printf 'Available to install: %s\n' "${#TO_INSTALL[@]}"
printf 'Unavailable: %s\n' "${#UNAVAILABLE[@]}"

if [[ "${#TO_INSTALL[@]}" -eq 0 ]]; then
    printf '\nNo additional APT packages are available to install.\n'
    printf 'Inventory: %s\n' "$REPORT_FILE"
    exit 0
fi

if [[ "$MODE" == "dry-run" ]]; then
    printf '\n[4/4] Simulating APT installation; no packages will be installed.\n'
    sudo apt-get --simulate install --no-install-recommends "${TO_INSTALL[@]}"
    printf '\nDry run complete. Review the package inventory and simulation output.\n'
else
    printf '\n[4/4] Installing available packages.\n'
    printf 'The installer will not run apt upgrade or change APT sources.\n'

    if [[ "$ASSUME_YES" -ne 1 ]]; then
        [[ -t 0 ]] || fail "No interactive terminal. Re-run with --install --yes if you have reviewed the package list."
        read -r -p "Install ${#TO_INSTALL[@]} available packages? [y/N] " answer
        [[ "$answer" =~ ^[Yy]([Ee][Ss])?$ ]] || {
            printf 'Installation cancelled. Inventory: %s\n' "$REPORT_FILE"
            exit 0
        }
    fi

    sudo apt-get install --no-install-recommends -y "${TO_INSTALL[@]}"
    printf '\nAPT installation completed.\n'
fi

printf '\n============================================================\n'
printf ' Finished\n'
printf ' Log:       %s\n' "$LOG_FILE"
printf ' Inventory: %s\n' "$REPORT_FILE"
printf '============================================================\n'
printf 'Note: this installs available Ubuntu packages, not the complete Kali toolset.\n'
printf 'Use security tools only on systems you own or are authorized to assess.\n'
