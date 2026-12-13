# Tab completion

With `sshore` on your PATH, run the line for your shell. To keep it enabled, add the same line to the indicated startup file.

| Shell | Startup file | Command |
| --- | --- | --- |
| Zsh | `~/.zshrc` after `compinit` | `source <(sshore --completions zsh)` |
| Bash | `~/.bashrc` | `source <(sshore --completions bash)` |
| Fish | `~/.config/fish/config.fish` | `sshore --completions fish \| source` |
| PowerShell | `$PROFILE` | `sshore --completions powershell \| Out-String \| Invoke-Expression` |

If Zsh completion is disabled, run `autoload -Uz compinit && compinit` first.

Type `sshore c` and press Tab to complete `connect`. Press Tab again for host aliases, or type part of a name first. For example, `sshore connect bas` completes to `sshore connect bastion` when that's the only match.

The scripts run `sshore list` at completion time. You can run it yourself to see each alias on its own line. It reads the local SSH config and its includes, skips wildcard and negated patterns, and returns each name once. It doesn't start the GUI, sync files, open KeePass or connect to a server.
