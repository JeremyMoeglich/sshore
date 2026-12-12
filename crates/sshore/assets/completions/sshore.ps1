Register-ArgumentCompleter -Native -CommandName sshore, sshore.exe -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $before = @($commandAst.CommandElements | Where-Object { $_.Extent.EndOffset -lt $cursorPosition })
    $choices = if ($before.Count -eq 1) {
        'connect', '--wait', '--completions', '--help', '--version'
    } elseif ($before.Count -eq 2) {
        switch ($before[1].Extent.Text) {
            'connect'       { sshore --completions --aliases }
            '--completions' { 'bash', 'zsh', 'fish', 'powershell' }
        }
    }
    foreach ($name in $choices) {
        if (!$name.StartsWith($wordToComplete, [StringComparison]::OrdinalIgnoreCase)) { continue }
        $text = $name
        if ($name -notmatch '^[a-zA-Z0-9._-]+$') {
            $text = "'" + [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($name) + "'"
        }
        [System.Management.Automation.CompletionResult]::new($text, $name, 'ParameterValue', $name)
    }
}
