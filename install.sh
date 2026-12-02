#!/bin/sh
# Install onair from a GitHub release.
#
#   curl -fsSL https://raw.githubusercontent.com/phspagiari/onair/main/install.sh | sh
#
# Environment:
#   ONAIR_VERSION      release tag to install, e.g. v0.1.0 (default: the latest release)
#   ONAIR_INSTALL_DIR  directory for the binary (default: /usr/local/bin when it is
#                      writable, otherwise ~/.local/bin)
#
# It never uses sudo. The archive is checked against the release's checksums.txt
# before anything is installed; a mismatch or a missing entry stops the install.

set -eu

repo="phspagiari/onair"

say() { printf 'onair-install: %s\n' "$*"; }
die() { printf 'onair-install: error: %s\n' "$*" >&2; exit 1; }

# Everything runs inside main, which is called on the last line: a download cut
# short by the network cannot run half a script.
main() {
  [ "$(uname -s)" = "Darwin" ] || die "onair runs on macOS only"

  case "$(uname -m)" in
    arm64) arch=arm64 ;;
    x86_64)
      # A shell under Rosetta reports x86_64 on Apple silicon; install the native build.
      if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = "1" ]; then
        arch=arm64
      else
        arch=amd64
      fi
      ;;
    *) die "unsupported architecture $(uname -m)" ;;
  esac

  tag="${ONAIR_VERSION:-}"
  if [ -z "$tag" ]; then
    # The latest-release page redirects to /releases/tag/<tag>; reading the redirect
    # needs no API token and has no API rate limit.
    url=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$repo/releases/latest") ||
      die "cannot reach github.com"
    tag=${url##*/}
  fi
  case "$tag" in
    v[0-9]*.[0-9]*.[0-9]*) ;;
    *) die "no release found (got '$tag'); set ONAIR_VERSION=vX.Y.Z" ;;
  esac

  version=${tag#v}
  archive="onair_${version}_darwin_${arch}.tar.gz"
  base="https://github.com/$repo/releases/download/$tag"

  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT INT TERM

  say "downloading $archive ($tag)"
  curl -fsSL -o "$tmp/$archive" "$base/$archive" || die "download failed: $base/$archive"
  curl -fsSL -o "$tmp/checksums.txt" "$base/checksums.txt" || die "download failed: $base/checksums.txt"

  want=$(awk -v f="$archive" '$2 == f { print $1 }' "$tmp/checksums.txt")
  [ -n "$want" ] || die "$archive is not listed in checksums.txt"
  got=$(shasum -a 256 "$tmp/$archive" | awk '{ print $1 }')
  [ "$want" = "$got" ] || die "checksum mismatch for $archive (want $want, got $got)"
  say "checksum ok"

  tar -xzf "$tmp/$archive" -C "$tmp" onair || die "cannot unpack $archive"

  dir="${ONAIR_INSTALL_DIR:-}"
  if [ -z "$dir" ]; then
    if [ -d /usr/local/bin ] && [ -w /usr/local/bin ]; then
      dir=/usr/local/bin
    else
      dir="$HOME/.local/bin"
    fi
  fi
  mkdir -p "$dir" || die "cannot create $dir"
  [ -w "$dir" ] || die "$dir is not writable; set ONAIR_INSTALL_DIR to a directory you own"

  # curl sets no quarantine flag, so macOS runs the unnotarised binary as is.
  install -m 0755 "$tmp/onair" "$dir/onair" || die "cannot write $dir/onair"
  say "installed $("$dir/onair" --version) to $dir/onair"

  case ":$PATH:" in
    *":$dir:"*) ;;
    *) say "$dir is not on your PATH; add it, e.g.: echo 'export PATH=\"$dir:\$PATH\"' >> ~/.zshrc" ;;
  esac

  if ! id -Gn | tr ' ' '\n' | grep -qx admin; then
    say "note: your user is not in the admin group, so the sensor panel will show unknown"
  fi
}

main "$@"
