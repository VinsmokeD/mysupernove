#!/bin/bash
# ==========================================
# SUPERNOVA Setup & Installation Script
# ==========================================
# Stop on the first error, on unset variables and on failures inside pipes
set -euo pipefail

# 1. Root Privilege Check
# Ensure the script is executed with administrative (root) privileges to allow system modifications.
if [ "$EUID" -ne 0 ]; then
  echo "[!] Please run as root (use sudo bash install.sh)"
  exit 1
fi

# Always work from the folder this script lives in, wherever it is started from
TOOL_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
cd "$TOOL_DIR"

echo "[*] Cleaning Windows CRLF formats..."
# 2. Format Cleanup
# Remove hidden Windows carriage return (\r) characters from the Python script
# This prevents the "bad interpreter" error when running on Linux systems.
sed -i 's/\r$//' main.py

echo "[*] Installing Python dependencies..."
# pysmb is optional (only the SMB check needs it), so a failed install is a warning, not a stop.
# Try a normal install first; only fall back to --break-system-packages on distros that
# block pip (PEP 668), and say so instead of hiding the error.
if ! pip3 install -r requirements.txt; then
  echo "[!] Normal pip install failed; retrying with --break-system-packages."
  echo "[!] A virtual environment (python3 -m venv) is the cleaner option."
  pip3 install -r requirements.txt --break-system-packages || \
    echo "[!] Could not install pysmb. Everything except the SMB check will still work."
fi

echo "[*] Installing SUPERNOVA Scanner..."

# 3. Execution Permissions
# Grant execute permissions to the main Python script so it can run as a standalone program.
chmod +x main.py

# 4. Global Command Link (Symlink)
# Create a symbolic link in /usr/local/bin to main.py in this folder.
# This allows the tool to be executed globally just by typing 'supernova' in any terminal.
ln -sf "$TOOL_DIR/main.py" /usr/local/bin/supernova

echo "[+] Installation complete!"
echo "[+] You can now run the tool from anywhere by typing: supernova"
echo "[i] The link points into $TOOL_DIR. Keep that folder writable only by you,"
echo "    because anyone who can edit it can change what 'supernova' runs."
