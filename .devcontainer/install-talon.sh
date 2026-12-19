#!/usr/bin/env bash
# GitHub Codespaces and dev containers: installs the PUBLISHED Talon release
# with that release's own installer, on linux/amd64, the platform of the
# verified installer path (docs/installation.md). macOS and Windows users get
# the installation a Linux server gets without installing anything locally.
#
# Run by postCreateCommand (.devcontainer/devcontainer.json). The Dev
# container workflow (.github/workflows/devcontainer.yml) builds the container
# the same way and runs the release's fleet quickstart acceptance in it.
#
# The release below is the one README.md and docs/QUICKSTART.md pin:
# scripts/check-readme-quickstart.sh reads this file with them, so a new
# release fails the Docs check until this pin follows it too.
set -euo pipefail

INSTALLER_URL=https://github.com/dativo-io/talon/releases/download/v1.18.4/install.sh
export TALON_VERSION=v1.18.4

platform="$(uname -s)/$(uname -m)"
if [ "$platform" != "Linux/x86_64" ]; then
  echo "install-talon: this container runs $platform. Talon publishes its Linux archive for linux/amd64 only." >&2
  echo "  GitHub Codespaces runs linux/amd64. On a Mac with Apple silicon, install the darwin/arm64 archive natively instead (docs/installation.md)." >&2
  exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# The installer asset and its digest come from the release; the release
# workflow verified before publication that the asset is scripts/install.sh at
# the tag. The installer then verifies the archive and the executable.
curl -fsSL --retry 3 --retry-delay 2 -o "$work/install.sh" "$INSTALLER_URL"
curl -fsSL --retry 3 --retry-delay 2 -o "$work/install.sh.sha256" "$INSTALLER_URL.sha256"
(cd "$work" && sha256sum -c install.sh.sha256)
# Codespaces sets GITHUB_TOKEN; the installer of v1.18.3 and earlier sends it
# with its one api.github.com request, and later installers make none for a pin.
INSTALL_DIR="$HOME/.local/bin" sh "$work/install.sh"
