#!/bin/sh
# Install the two local encoders. Each is verified and usable independently.
set -eu
umask 077
"$(dirname "$0")/install-pititinga.sh"

root="${XDG_DATA_HOME:-$HOME/.local/share}/pico-personal/models"
name=pt.wiki.bpe.vs25000.d100.w2v.bin
dest="$root/$name"
verify() {
    printf '%s  %s\n' "$1" "$2" | sha256sum -c -
}
if [ ! -e "$dest" ] && [ ! -L "$dest" ]; then
    tmp=$(mktemp -d "$root/.bpemb.XXXXXXXX")
    trap 'rm -f "$tmp/archive.tar.gz" "$tmp/weights"; rmdir "$tmp"' EXIT
    curl -fsSL --proto '=https' --retry 2 "https://bpemb.h-its.org/pt/$name.tar.gz" -o "$tmp/archive.tar.gz"
    verify a57d873c938651cd1e333bdd973c2d9a58c09b7c15f6b409797ac883ecb249f0 "$tmp/archive.tar.gz"
    tar -xOzf "$tmp/archive.tar.gz" "data/pt/$name" > "$tmp/weights"
    verify 171558ff62d4ca0094e0264d1d6f4e1125c6b1ddcf8e788e1cdd28cd3e4d23cc "$tmp/weights"
    ln -T "$tmp/weights" "$dest"
else
    verify 171558ff62d4ca0094e0264d1d6f4e1125c6b1ddcf8e788e1cdd28cd3e4d23cc "$dest"
fi
printf 'BPEmb ready in %s\n' "$dest"
