#!/bin/sh
set -eu
cd "$(dirname "$0")"
data=${XDG_DATA_HOME:-"$HOME/.local/share"}
bin="$HOME/.local/bin"
install -Dm755 sshore "$bin/sshore"
install -Dm644 sshore.svg "$data/icons/hicolor/scalable/apps/sshore.svg"
install -Dm644 sshore.desktop "$data/applications/sshore.desktop"
for file in LICENSE-* THIRD-PARTY.txt; do
    install -Dm644 "$file" "$data/sshore/licenses/$file"
done
printf 'Installed %s\n' "$bin/sshore"
case ":${PATH}:" in
    *:"$bin":*) ;;
    *) printf 'Add %s to PATH in your desktop session to launch sshore.\n' "$bin" ;;
esac
