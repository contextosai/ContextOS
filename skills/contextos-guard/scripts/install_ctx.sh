#!/usr/bin/env bash
# Installs the `ctx` binary from one pinned ContextOS release, without root.
# Downloads the archive from GitHub, checks it against the SHA-256 below and unpacks
# only `ctx` and its licences into ~/.local/share/contextos/<tag>/. It installs no
# hooks and changes no settings or PATH. Prints the path of the installed binary.
set -euo pipefail

TAG="v0.1.0-alpha.30"
case "$(uname -s)-$(uname -m)" in
    Darwin-arm64)
        target=aarch64-apple-darwin
        sha=357ffa52987210bf09b6e2aa221a78ba47d8044a07b0d8ee15df3f21b9e33472 ;;
    Linux-aarch64 | Linux-arm64)
        target=aarch64-unknown-linux-gnu
        sha=527ebc3db7dfb7953e444e2d2122f922289a1adb24893af66354a85f65c3964b ;;
    Linux-x86_64)
        target=x86_64-unknown-linux-gnu
        sha=6d7df92fedfbc1dfefa3bd1d63cbe91e05eaf71afc0c7ab872df6d2790ad08c6 ;;
    *)
        echo "no ContextOS release for $(uname -s) $(uname -m); build it from source: https://github.com/contextosai/ContextOS" >&2
        exit 2 ;;
esac

dest="$HOME/.local/share/contextos/$TAG"
if [[ -x "$dest/bin/ctx" ]]; then
    echo "$dest/bin/ctx"
    exit 0
fi

name="contextos-$TAG-$target"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
curl --proto '=https' --tlsv1.2 -fsSL --retry 2 -o "$work/archive.tar.gz" \
    "https://github.com/contextosai/ContextOS/releases/download/$TAG/$name.tar.gz"
if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$work/archive.tar.gz")"
else
    actual="$(shasum -a 256 "$work/archive.tar.gz")"
fi
actual="${actual%% *}"
if [[ "$actual" != "$sha" ]]; then
    echo "checksum mismatch for $name.tar.gz: expected $sha, got $actual; nothing was installed" >&2
    exit 1
fi

tar xzf "$work/archive.tar.gz" -C "$work" \
    "$name/bin/ctx" "$name/LICENSE" "$name/NOTICE" "$name/THIRD_PARTY_NOTICES.txt"
"$work/$name/bin/ctx" --version >&2
mkdir -p "$dest/bin"
cp "$work/$name/LICENSE" "$work/$name/NOTICE" "$work/$name/THIRD_PARTY_NOTICES.txt" "$dest/"
# Moved into place last, so an interrupted install leaves no partial binary behind.
cp "$work/$name/bin/ctx" "$dest/bin/ctx.partial"
mv "$dest/bin/ctx.partial" "$dest/bin/ctx"
echo "$dest/bin/ctx"
