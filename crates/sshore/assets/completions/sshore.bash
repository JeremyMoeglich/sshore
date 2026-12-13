_sshore() {
    local cur=${COMP_WORDS[COMP_CWORD]} host quoted
    COMPREPLY=()
    if (( COMP_CWORD == 1 )); then
        COMPREPLY=( $(compgen -W 'connect list --wait --completions --help --version' -- "$cur") )
    elif (( COMP_CWORD == 2 )); then
        case ${COMP_WORDS[1]} in
            connect)
                while IFS= read -r host; do
                    [[ $host == "$cur"* ]] || continue
                    printf -v quoted '%q' "$host"
                    COMPREPLY+=("$quoted")
                done < <(command sshore list 2>/dev/null)
                ;;
            --completions) COMPREPLY=( $(compgen -W 'bash zsh fish powershell' -- "$cur") ) ;;
        esac
    fi
}
complete -F _sshore sshore
