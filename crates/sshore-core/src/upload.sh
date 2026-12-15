# Run by sh on the destination. stdin contains one validated public key line.
set -eu
umask 077
export LC_ALL=C
IFS= read -r key
cd "${HOME:?}"
if [ -L .ssh ] || [ -L .ssh/authorized_keys ]; then
    echo "sshore: refusing to follow a symlink for .ssh or authorized_keys" >&2
    exit 1
fi
mkdir -p .ssh
cd ./.ssh
file=authorized_keys
if [ -e "$file" ]; then
    if [ ! -f "$file" ]; then
        echo "sshore: authorized_keys is not a regular file" >&2
        exit 1
    fi

    # Ignore comments and skip an optional options field, which may contain
    # quoted spaces. Never add an unrestricted copy of a restricted key.
    type=${key%% *}
    rest=${key#* }
    found=$(awk -v type="$type" -v blob="${rest%% *}" '
        /^[ \t]*#/ { next }
        {
            sub(/\r$/, "")
            if ($1 != type) {
                sub(/^[ \t]*/, "")
                quoted = 0
                for (i = 1; i <= length($0); i++) {
                    c = substr($0, i, 1)
                    if (c == "\\" && substr($0, i+1, 1) == "\"") i++
                    else if (c == "\"") quoted = !quoted
                    else if (!quoted && c ~ /[ \t]/) break
                }
                $0 = substr($0, i+1)
            }
            if ($1 == type && $2 == blob) { print "yes"; exit }
        }
    ' "$file")
    if [ "$found" = yes ]; then
        printf '\nsshore:present\n'
        exit 0
    fi
    # Do not join the new key to an unterminated last line.
    last=$(tail -c 1 "$file")
    if [ -n "$last" ]; then printf '\n' >> "$file"; fi
fi
printf '%s\n' "$key" >> "$file"
printf '\nsshore:added\n'
