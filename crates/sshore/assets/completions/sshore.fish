complete -c sshore -f
complete -c sshore -n __fish_is_first_arg -a connect -d 'Connect in this terminal'
complete -c sshore -n __fish_is_first_arg -a list -d 'List configured SSH aliases'
complete -c sshore -n __fish_is_first_arg -l wait -d 'Run a separate window'
complete -c sshore -n 'not __fish_seen_subcommand_from connect list' -l completions -r -a 'bash zsh fish powershell'
complete -c sshore -n __fish_is_first_arg -s h -l help -d 'Show help'
complete -c sshore -n __fish_is_first_arg -s V -l version -d 'Show the version'
complete -c sshore -n 'test (count (commandline -opc)) -eq 2; and __fish_seen_subcommand_from connect' -a '(command sshore list 2>/dev/null)'
