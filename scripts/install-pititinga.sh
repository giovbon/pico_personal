#!/bin/sh
# Install the verified FP32 export. The API and hook never fetch weights.
set -eu
umask 077
revision=3049cbc5b064851de495418a5769fa16136401cd
base="https://huggingface.co/altomar-br/pititinga-1/resolve/$revision"
root="${XDG_DATA_HOME:-$HOME/.local/share}/pico-personal/models"
dest="$root/pititinga-1"
verify() (
    cd "$1"
    sha256sum -c - <<'HASHES'
0bfc300b77c58e0b187f25f322360b43b58b1e2945170b2772d2a660266eaf08  tokenizer.json
825584e3ea370bdb46873ae1b888602954e721f1e1aa7675f3e7b7b928aa0f4b  model.safetensors
HASHES
)
if [ -e "$dest" ] || [ -L "$dest" ]; then
    verify "$dest" || { echo "Unexpected files in $dest. Leaving them untouched." >&2; exit 1; }
else
    mkdir -p "$root"
    tmp=$(mktemp -d "$root/.pititinga.XXXXXXXX")
    trap 'rm -f "$tmp/tokenizer.json" "$tmp/model.safetensors"; rmdir "$tmp"' EXIT
    for name in tokenizer.json model.safetensors; do
        curl -fsSL --proto '=https' --retry 2 "$base/$name" -o "$tmp/$name"
    done
    verify "$tmp"
    mv -T "$tmp" "$dest"
    trap - EXIT
fi
printf 'Pititinga-1 ready in %s\n' "$dest"
