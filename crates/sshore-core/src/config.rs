//! Lossless `ssh_config` model.
//!
//! Every line keeps its original text, so writing a [`ConfigFile`] back reproduces the input
//! except for normalisations: UTF-8 without byte-order mark, `\n` line endings, and a final
//! newline. Structure such as host blocks and their descriptions is derived from the lines,
//! never stored separately.

use std::ops::Range;

/// One physical line of an `ssh_config` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    text: String,
    kind: LineKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineKind {
    Blank,
    /// `#` comment; holds the text after `#` with surrounding whitespace trimmed.
    Comment(String),
    /// `Keyword args...` or `Keyword=args...`
    Directive { keyword: String, args: Vec<String> },
}

impl Line {
    pub fn parse(text: &str) -> Self {
        let content = text.trim();
        let kind = if content.is_empty() {
            LineKind::Blank
        } else if let Some(comment) = content.strip_prefix('#') {
            LineKind::Comment(comment.trim().to_string())
        } else {
            let (keyword, rest) = split_keyword(content);
            LineKind::Directive { keyword: keyword.to_string(), args: split_args(rest).unwrap_or_else(|args| args) }
        };
        Self { text: text.to_string(), kind }
    }

    /// The line as written, without line ending.
    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn kind(&self) -> &LineKind {
        &self.kind
    }

    /// The directive's keyword and arguments, if this line is a directive.
    pub fn directive(&self) -> Option<(&str, &[String])> {
        match &self.kind {
            LineKind::Directive { keyword, args } => Some((keyword, args)),
            _ => None,
        }
    }

    /// A directive's trailing comment: from an unquoted argument starting with `#` to the end.
    pub fn comment(&self) -> Option<&str> {
        if !matches!(self.kind, LineKind::Directive { .. }) {
            return None;
        }
        let mut quote: Option<char> = None;
        let mut previous = ' ';
        let mut escaped = false;
        for (index, c) in self.text.char_indices() {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' | '\'' if quote == Some(c) => quote = None,
                '"' | '\'' if quote.is_none() => quote = Some(c),
                '#' if quote.is_none() && matches!(previous, ' ' | '\t' | '=') && !self.text[..index].trim().is_empty() => {
                    return Some(self.text[index..].trim_end());
                }
                _ => {}
            }
            previous = c;
        }
        None
    }

    /// A directive with an unterminated quote, which ssh refuses.
    pub fn unterminated_quote(&self) -> bool {
        matches!(self.kind, LineKind::Directive { .. }) && split_args(split_keyword(self.text.trim()).1).is_err()
    }

    fn is_keyword(&self, name: &str) -> bool {
        self.directive().is_some_and(|(keyword, _)| keyword.eq_ignore_ascii_case(name))
    }
}

/// `Keyword value`, `Keyword=value` and `Keyword = value` are all valid.
fn split_keyword(content: &str) -> (&str, &str) {
    let end = content.find(|c: char| c.is_whitespace() || c == '=').unwrap_or(content.len());
    let rest = content[end..].trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
    (&content[..end], rest)
}

/// Splits arguments like OpenSSH's `argv_split`: space or tab separated, `"..."` and `'...'`
/// quote, a backslash escapes a quote, a backslash, or (outside quotes) a space, and an unquoted
/// argument starting with `#` ends the line. `Err` carries the arguments read before an
/// unterminated quote, which ssh refuses.
fn split_args(rest: &str) -> Result<Vec<String>, Vec<String>> {
    let mut args = Vec::new();
    let mut chars = rest.chars().peekable();
    loop {
        while chars.next_if(|&c| c == ' ' || c == '\t').is_some() {}
        if matches!(chars.peek(), None | Some('#')) {
            return Ok(args);
        }
        let mut current = String::new();
        let mut quote: Option<char> = None;
        while let Some(c) = chars.next() {
            match c {
                '\\' if matches!(chars.peek(), Some('"' | '\'' | '\\')) || (quote.is_none() && chars.peek() == Some(&' ')) => {
                    current.push(chars.next().unwrap())
                }
                ' ' | '\t' if quote.is_none() => break,
                '"' | '\'' if quote.is_none() => quote = Some(c),
                c if quote == Some(c) => quote = None,
                c => current.push(c),
            }
        }
        args.push(current);
        if quote.is_some() {
            return Err(args);
        }
    }
}

/// A parsed `ssh_config` file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigFile {
    lines: Vec<Line>,
}

impl ConfigFile {
    pub fn parse(text: &str) -> Self {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        Self { lines: text.lines().map(Line::parse).collect() }
    }

    pub fn from_lines(lines: Vec<Line>) -> Self {
        Self { lines }
    }

    pub fn lines(&self) -> &[Line] {
        &self.lines
    }

    /// The file's text: every line followed by `\n`.
    pub fn to_text(&self) -> String {
        self.lines.iter().flat_map(|line| [line.text(), "\n"]).collect()
    }

    /// `Host` and `Match` blocks in file order.
    pub fn blocks(&self) -> Vec<Block> {
        let headers: Vec<usize> = (0..self.lines.len())
            .filter(|&i| self.lines[i].is_keyword("Host") || self.lines[i].is_keyword("Match"))
            .collect();
        headers
            .iter()
            .enumerate()
            .map(|(n, &header)| {
                let end = headers.get(n + 1).copied().unwrap_or(self.lines.len());
                Block { header, body: header + 1..end, description: self.description_above(header) }
            })
            .collect()
    }

    /// Contiguous plain comment lines directly above `header` (no blank line in between),
    /// excluding commented-out directives and `#@` metadata.
    fn description_above(&self, header: usize) -> Range<usize> {
        let mut start = header;
        while start > 0 {
            match self.lines[start - 1].kind() {
                LineKind::Comment(text) if is_description_text(text) && !self.lines[start - 1].text.trim_start().starts_with("#@") => {
                    start -= 1
                }
                _ => break,
            }
        }
        start..header
    }
}

fn is_description_text(text: &str) -> bool {
    let (word, rest) = split_keyword(text);
    // "#HostName foo" is a disabled directive, not a description
    !(KEYWORDS.iter().any(|k| k.eq_ignore_ascii_case(word)) && !rest.is_empty())
}

/// A `Host` or `Match` block: the header line plus following lines up to the next header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    header: usize,
    body: Range<usize>,
    description: Range<usize>,
}

impl Block {
    pub fn header(&self) -> usize {
        self.header
    }

    pub fn body(&self) -> Range<usize> {
        self.body.clone()
    }

    pub fn description_lines(&self) -> Range<usize> {
        self.description.clone()
    }

    /// Host patterns for a `Host` block, `None` for `Match`.
    pub fn host_patterns<'a>(&self, file: &'a ConfigFile) -> Option<&'a [String]> {
        let line = &file.lines[self.header];
        line.is_keyword("Host").then(|| line.directive().map(|(_, args)| args)).flatten()
    }

    /// `Host *` or `Match all`: the block applies to every connection.
    pub fn matches_all(&self, file: &ConfigFile) -> bool {
        match file.lines[self.header].directive() {
            Some((keyword, [arg])) if keyword.eq_ignore_ascii_case("Host") => arg == "*",
            Some((keyword, [arg])) if keyword.eq_ignore_ascii_case("Match") => arg.eq_ignore_ascii_case("all"),
            _ => false,
        }
    }

    /// The description comment joined with newlines.
    pub fn description(&self, file: &ConfigFile) -> String {
        file.lines[self.description.clone()]
            .iter()
            .filter_map(|line| match line.kind() {
                LineKind::Comment(text) => Some(text.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Directives inside the block (not the header).
    pub fn directives<'a>(&self, file: &'a ConfigFile) -> impl Iterator<Item = (&'a str, &'a [String])> {
        file.lines[self.body.clone()].iter().filter_map(Line::directive)
    }
}

/// `true` for a concrete alias, `false` for wildcard or negated patterns.
pub fn is_concrete_pattern(pattern: &str) -> bool {
    !pattern.starts_with('!') && !pattern.contains(['*', '?'])
}

/// Whether ssh knows `keyword`: current keywords, and old ones it still accepts or ignores.
pub fn is_known_keyword(keyword: &str) -> bool {
    KEYWORDS.iter().chain(OLD_KEYWORDS).any(|known| known.eq_ignore_ascii_case(keyword))
}

/// Whether `keyword` is one of ssh's [`OLD_KEYWORDS`], whose arguments are not checked.
pub fn is_old_keyword(keyword: &str) -> bool {
    OLD_KEYWORDS.iter().any(|known| known.eq_ignore_ascii_case(keyword))
}

/// Keywords ssh still reads (as aliases, ignored, or as "unsupported"), and those added by
/// common vendor patches (Debian's and Fedora's GSSAPI key exchange, Apple's keychain).
const OLD_KEYWORDS: &[&str] = &[
    "ChallengeResponseAuthentication", "Cipher", "CompressionLevel", "DSAAuthentication", "FallBackToRsh",
    "GlobalKnownHostsFile2", "GSSAPIClientIdentity", "GSSAPIKexAlgorithms", "GSSAPIKeyExchange",
    "GSSAPIRenewalForcesRekey", "GSSAPIServerIdentity", "GSSAPITrustDns", "HostbasedAcceptedKeyTypes",
    "HostbasedKeyTypes", "IdentityFile2", "Protocol", "PubkeyAcceptedKeyTypes", "RhostsRSAAuthentication",
    "RSAAuthentication", "SkeyAuthentication", "SmartcardDevice", "TISAuthentication", "UseBlacklistedKeys",
    "UseKeychain", "UsePrivilegedPort", "UseRoaming", "UseRsh", "UserKnownHostsFile2",
];

/// ssh_config keywords, used to tell commented-out directives from descriptions.
const KEYWORDS: &[&str] = &[
    "Host", "Match", "AddKeysToAgent", "AddressFamily", "BatchMode", "BindAddress", "BindInterface",
    "CanonicalDomains", "CanonicalizeFallbackLocal", "CanonicalizeHostname", "CanonicalizeMaxDots",
    "CanonicalizePermittedCNAMEs", "CASignatureAlgorithms", "CertificateFile", "ChannelTimeout",
    "CheckHostIP", "Ciphers", "ClearAllForwardings", "Compression", "ConnectionAttempts",
    "ConnectTimeout", "ControlMaster", "ControlPath", "ControlPersist", "DynamicForward",
    "EnableEscapeCommandline", "EnableSSHKeysign", "EscapeChar", "ExitOnForwardFailure",
    "FingerprintHash", "ForkAfterAuthentication", "ForwardAgent", "ForwardX11",
    "ForwardX11Timeout", "ForwardX11Trusted", "GatewayPorts", "GlobalKnownHostsFile",
    "GSSAPIAuthentication", "GSSAPIDelegateCredentials", "HashKnownHosts", "HostbasedAcceptedAlgorithms",
    "HostbasedAuthentication", "HostKeyAlgorithms", "HostKeyAlias", "HostName", "IdentitiesOnly",
    "IdentityAgent", "IdentityFile", "IgnoreUnknown", "Include", "IPQoS",
    "KbdInteractiveAuthentication", "KbdInteractiveDevices", "KexAlgorithms", "KnownHostsCommand",
    "LocalCommand", "LocalForward", "LogLevel", "LogVerbose", "MACs", "NoHostAuthenticationForLocalhost",
    "NumberOfPasswordPrompts", "ObscureKeystrokeTiming", "PasswordAuthentication", "PermitLocalCommand",
    "PermitRemoteOpen", "PKCS11Provider", "Port", "PreferredAuthentications", "ProxyCommand",
    "ProxyJump", "ProxyUseFdpass", "PubkeyAcceptedAlgorithms", "PubkeyAuthentication", "RefuseConnection", "RekeyLimit",
    "RemoteCommand", "RemoteForward", "RequestTTY", "RequiredRSASize", "RevokedHostKeys",
    "SecurityKeyProvider", "SendEnv", "ServerAliveCountMax", "ServerAliveInterval", "SessionType",
    "SetEnv", "StdinNull", "StreamLocalBindMask", "StreamLocalBindUnlink", "StrictHostKeyChecking",
    "SyslogFacility", "TCPKeepAlive", "Tag", "Tunnel", "TunnelDevice", "UpdateHostKeys", "User",
    "UserKnownHostsFile", "VerifyHostKeyDNS", "VersionAddendum", "VisualHostKey", "WarnWeakCrypto", "XAuthLocation",
];

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "# global\nInclude shared.conf\n\n# Build server\n# second line\nHost build b2 *.lan\n  HostName=10.0.0.5\n\tUser \"build user\"\n#HostName old\nHost *\n  ServerAliveInterval 30\n";

    #[test]
    fn round_trips_text() {
        assert_eq!(ConfigFile::parse(SAMPLE).to_text(), SAMPLE);
        // normalised: no BOM, LF line endings, final newline
        assert_eq!(ConfigFile::parse("\u{feff}Host a\r\n  User b").to_text(), "Host a\n  User b\n");
    }

    #[test]
    fn parses_directives_and_blocks() {
        let file = ConfigFile::parse(SAMPLE);
        let blocks = file.blocks();
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].host_patterns(&file).unwrap(), ["build", "b2", "*.lan"]);
        assert_eq!(blocks[0].description(&file), "Build server\nsecond line");
        let directives: Vec<_> = blocks[0].directives(&file).collect();
        assert_eq!(directives[0], ("HostName", &["10.0.0.5".to_string()][..]));
        assert_eq!(directives[1], ("User", &["build user".to_string()][..]));
        // the commented-out directive above `Host *` is not a description
        assert_eq!(blocks[1].description(&file), "");
    }
}
