# ssh_config: complete reference for sshore

Covers OpenSSH client 10.6p2 (man page dated 2026-09-20). Behaviours marked **(verified)** were checked with `ssh -F <file> -G` on 10.6p2. Version history and platform differences are in [§5](#5-versions-and-platforms).

Each keyword has a suggested **sshore treatment**:

| Tier | Meaning |
|---|---|
| **Form** | A field in the host editor. |
| **Show** | Read-only in host details, from sshore's own evaluation of the config. |
| **Raw** | Kept byte-for-byte. Editable only as raw text (an "other directives" area or the external editor). |
| **Launch** | Affects how sshore starts a session or answers askpass, so sshore has to account for it. |
| **Sync✗** | Not allowed in content pulled by `#@sync`. The safe default is an allowlist, so this marks the cases that matter most. |

Every keyword is at least **Raw**. A lossless tree means sshore never needs to understand a keyword in order to keep it.

---

## 1. How ssh reads its configuration

### Sources and precedence
1. Command line: `-o Key=Value`, plus flags such as `-p`, `-l`, `-i`, `-J`, `-L`.
2. `~/.ssh/config`.
3. `/etc/ssh/ssh_config`, which on most distros includes `/etc/ssh/ssh_config.d/*.conf` at the top.

`-F file` replaces both files. `-F none` reads no file. Every directive keeps the **first value obtained**, so specific blocks go first and `Host *` defaults go last.

**Accumulating keywords** are the exception. Each occurrence adds to a list: `IdentityFile`, `CertificateFile`, `LocalForward`, `RemoteForward`, `DynamicForward`, `SendEnv` (a `-pattern` removes earlier entries). **(verified)** The rest are first-wins, including multi-value ones: `SetEnv` keeps only the first directive, and a second `SetEnv` line or block is ignored completely. The same holds for `UserKnownHostsFile`, `GlobalKnownHostsFile`, `CanonicalDomains`, `PermitRemoteOpen`, `ChannelTimeout`, `IgnoreUnknown` and `LogVerbose`. **(verified, SetEnv)**

`ProxyJump` and `ProxyCommand` compete: whichever appears first wins and blocks the other. **(verified)**

### Lexing
- One directive per line. There is no line continuation. Lines were limited to 1,023 bytes up to 7.4 and to 4,095 bytes in 7.5–7.7. Since 7.8 there is no limit.
- Keywords are case-insensitive. **(verified)** Arguments are case-sensitive.
- The separator is whitespace or a single `=`, optionally surrounded by whitespace (`User=bob`).
- Arguments split shell-style. Double quotes group words (`User "bob smith"`, `IdentityFile "~/my key"`). **(verified)**
- A `#` at the start of a line is a comment in every version. A trailing `# comment` depends on the keyword and the version:
  - In 8.7 and later, an unquoted `#` that starts a new token ends the line (`User bob # x` gives `bob`, **verified**). `abc#def` and `"#x"` stay literal.
  - The command keywords (`ProxyCommand`, `LocalCommand`, `RemoteCommand`, `KnownHostsCommand`) keep the raw tail, including any `#`.
  - 8.5–8.6 cut the line at the first `#`. Older versions could reject the trailing text.
- Leading and trailing whitespace is ignored, and indentation has no meaning. A directive under `Host a` belongs to it whether or not it is indented. **(verified)**
- CRLF line endings work. **(verified)**
- A **UTF-8 BOM is fatal**: `Bad configuration option: \357\273\277host`. **(verified)** Older Notepad wrote a BOM, and Windows PowerShell 5.1 `>`/`Out-File` writes UTF-16 with a BOM, which ssh cannot read at all. sshore should detect both on read and never write either.
- An unknown keyword is fatal: `terminating, 1 bad configuration options`. **(verified)** This happens **even under a `Host` that doesn't match and inside a conditional `Include`**, because inactive blocks are still parsed. It breaks every ssh invocation, not just one host. `IgnoreUnknown pattern,…` covers unknown *keywords* that appear after it, and only where it applies: in a block that does not match, it has no effect. **(verified)** It does not cover unknown values or unknown `Match` criteria.
- Removed keywords split two ways. Some are ignored silently (`Protocol`, `UseRoaming`). Others log `Unsupported option` and continue (`RSAAuthentication`). **(verified)**
- Invalid values are fatal, for example `Bad port '70000'`. **(verified)**

### Value types
| Type | Forms |
|---|---|
| flag | `yes`/`no`, also `true`/`false` **(verified)** |
| multistate | keyword-specific words. Many accept `no`/`off` and `yes` as aliases. `ssh -G` prints a normalised form, e.g. `StrictHostKeyChecking off` → `false`. **(verified)** |
| time | seconds, or units `s m h d w` combined (`1h30m`). `-G` prints seconds (`10m` → `600`). **(verified)** |
| size | bytes with `K`/`M`/`G` (`RekeyLimit`) |
| `none` | disables path- or command-type options (`ProxyJump none`, `IdentityAgent none`, `ControlPath none`, …) |
| algorithm list | comma list. A `+` prefix appends to the default, `-` removes (wildcards allowed) and `^` prepends. |
| pattern-list | comma list of patterns, `!` negates (see Patterns) |
| path | `~` expands, as do tokens and `${ENV}` for the keywords listed below |
| command | rest of the line, run through the user's shell: `ProxyCommand`, `LocalCommand`, `RemoteCommand` (remote), `KnownHostsCommand` (run directly, not via shell), `Match exec` |

### Host blocks
`Host pattern [pattern …]`: the block applies if any pattern matches and no negated pattern matches. A negated pattern on its own never matches.
- Matching is against the **name exactly as typed** (after `CanonicalizeHostname` on the second pass), and it is **case-sensitive**. `Host MyBox` matches `ssh MyBox` but not `ssh mybox`. **(verified)** `-G` lowercases the default `hostname` it prints. **(verified)**
- Patterns: `*` matches any run of characters and `?` matches one. There are no character classes. `Host a b !c *.lan` works as expected. **(verified)**
- The same alias can appear in several blocks and files. Values merge by first-wins in reading order.

### Match blocks
`Match criteria…`: every criterion must hold (AND). Criteria can be negated with `!`, and arguments are pattern-lists.

| Criterion | Matches | Notes |
|---|---|---|
| `all` | always | alone, or right after `canonical`/`final` |
| `canonical` | only on the re-parse after hostname canonicalisation | |
| `final` | forces a final re-parse and matches only there | |
| `exec "cmd"` | the command exits 0 | **Runs at parse time, including under `ssh -G`.** **(verified)** Accepts tokens. |
| `localnetwork CIDR,…` | an active local interface address | for roaming. Not trustworthy for security decisions. |
| `host` | the target **after** `HostName` substitution | |
| `originalhost` | the name as typed | |
| `user` | remote user | |
| `localuser` | local user | |
| `tagged` | a `Tag` directive or `ssh -P tag` **(verified)** | `""` matches "no tag" |
| `command` | requested remote command or subsystem name (`sftp`) | `""` matches none |
| `sessiontype` | `shell`, `exec`, `subsystem`, `none` | `-G` evaluates as `shell` **(verified)** |
| `version` | ssh's version string, e.g. `OpenSSH_10.*` | Cannot guard newer syntax: older clients fail on the criterion itself. Windows reports `OpenSSH_for_Windows_…`. |

Write criteria as `criterion argument`, not `criterion=argument`. The `=` form regressed in 9.8 and still does not work for every criterion. A block ends at the next `Host` or `Match`. A file ends the blocks it contains, but not the block it was included from (see Include).

### Include
`Include path …`
- Globs (lexical order), tokens, `${ENV}`, and `~` (user config only) are allowed.
- A **relative path resolves to `~/.ssh`** for the user config and `/etc/ssh` for the system config, regardless of where the including file is.
- A glob or path that matches nothing is skipped silently. **(verified)**
- Allowed anywhere, including inside a `Host` or `Match` block:
  - **Inside a block that does not match**, nothing in the included file applies, including its own `Host`/`Match` blocks. **(verified)**
  - **Inside a block that matches**, the included file is read in place. Its `Host` and `Match` lines open new blocks. After the file ends, the enclosing block's condition is **restored**, so directives after the `Include` still belong to the enclosing block. **(verified)**
  - Consequence: an `Include` written after `Host foo` belongs to `foo`. To make it unconditional, put `Match all` before it.
- Maximum nesting depth is 16.

### Tokens
Expanded at use time with no shell quoting. That is the user's responsibility.

| Token | Value | Token | Value |
|---|---|---|---|
| `%%` | literal `%` | `%k` | HostKeyAlias, else original host |
| `%C` | hash of `%l%h%p%r%j` | `%L` / `%l` | local hostname, short / with domain |
| `%d` | local home | `%n` | original host as typed |
| `%f` | server host-key fingerprint | `%p` | remote port |
| `%H` | known_hosts name being searched | `%r` | remote user |
| `%h` | remote hostname | `%T` | tun/tap interface or `NONE` |
| `%I` | KnownHostsCommand reason | `%t` | host key type |
| `%i` | local uid | `%u` | local user |
| `%j` | ProxyJump value | `%K` | base64 host key |

Where they are accepted:
- `%%`, `%C`, `%d`, `%h`, `%i`, `%j`, `%k`, `%L`, `%l`, `%n`, `%p`, `%r`, `%u`: `CertificateFile`, `ControlPath`, `IdentityAgent`, `IdentityFile`, `Include`, `KnownHostsCommand`, `LocalForward`, `Match exec`, `RemoteCommand`, `RemoteForward`, `RevokedHostKeys`, `UserKnownHostsFile`, `VersionAddendum`.
- `User`: the same set except `%r` and `%C`.
- `KnownHostsCommand` additionally takes `%f`, `%H`, `%I`, `%K`, `%t`.
- `LocalCommand`: all tokens.
- `HostName`: `%%` and `%h`. **(verified: `HostName %h.example.com`)**
- `ProxyCommand` and `ProxyJump`: `%%`, `%h`, `%n`, `%p`, `%r`.

`${VAR}` is expanded in:
- `CertificateFile`, `ControlPath`, `IdentityAgent`, `IdentityFile`, `UserKnownHostsFile`, `KnownHostsCommand`, `ForwardAgent` and `RevokedHostKeys`;
- `Include` (9.9+);
- `User`, `SetEnv` values and `VersionAddendum` (10.0+);
- the Unix-socket paths of `LocalForward`/`RemoteForward`.

What happens when a variable is unset depends on the keyword. It is fatal for `User`, `UserKnownHostsFile` and `RevokedHostKeys`, and `Include` skips the path and reports it. `ssh -G` prints `IdentityFile ${UNSET}` unexpanded. **(verified)** Token sets also grew over time. Notably `%C` includes `%j` since 9.6, so ControlPath socket names changed across that upgrade.

### Permissions and files
- `~/.ssh/config` and the files it includes must be owned by the user and not writable by group or others, otherwise ssh refuses with "Bad owner or permissions". The check does not apply to `-F` files. **(verified: no error with -F)** On Windows the same check runs against ACLs.
- `/etc/ssh/ssh_config` must be world-readable.

### `ssh -G`
`ssh -G` prints the fully resolved configuration for one destination, without connecting.
- Keywords come out lowercase, one per line. Accumulated values repeat the line.
- Defaults are included and values are normalised (time in seconds, flags as `yes`/`no`/`true`/`false`).
- It **executes `Match exec`** **(verified)**, so it can be slow or have side effects.
- `sessiontype`/`command` matching uses `shell` and an empty command unless you pass them.

---

## 2. Keywords

Defaults are for 10.6. "→" marks the sshore suggestion.

### 2.1 Target identity and name resolution
| Keyword | Values (default) | Notes | sshore |
|---|---|---|---|
| `Host` | patterns | block start. See §1. | structural: list entries come from literal patterns |
| `Match` | criteria | block start | structural: see §3.1 |
| `HostName` | name/IP, `%h` | the real target. Commonly a pure alias mapping. | **Form**, **Show** |
| `User` | name (local user) | tokens and env allowed | **Form**, **Show**. Part of the KDBX key `user@alias`. |
| `Port` | 1–65535 (22) | | **Form**, **Show** |
| `HostKeyAlias` | name | name used for known_hosts and certificates | Raw. Show if set. |
| `AddressFamily` | `any`/`inet`/`inet6` | | Raw |
| `BindAddress` / `BindInterface` | addr / ifname | source address | Raw |
| `ConnectTimeout` | seconds (system TCP) | covers the TCP connect and the handshake | Raw. Optionally a sshore-wide default. |
| `ConnectionAttempts` | int (1) | one per second | Raw |
| `CanonicalizeHostname` | `no`/`yes`/`always`/`none` | When on, ssh re-parses the whole config with the canonical name. `none` also disables ProxyJump. | Raw. Warn that list entries may resolve differently. **Sync✗** |
| `CanonicalDomains` | suffix list | | Raw |
| `CanonicalizeFallbackLocal` | flag (yes) | | Raw |
| `CanonicalizeMaxDots` | int (1) | | Raw |
| `CanonicalizePermittedCNAMEs` | `src:dst,…` (none) | | Raw |
| `Tag` | name | for `Match tagged`. `ssh -P` sets it too. | Raw. Could later map to a sshore "profile". |
| `RefuseConnection` | message | ssh exits with this message before connecting (client 10.1+) | **Launch**: show the message in the UI and disable Connect. |

### 2.2 Routing
| Keyword | Values | Notes | sshore |
|---|---|---|---|
| `ProxyJump` | `[user@]host[:port]` or `ssh://…`, comma chain, `none` | Each hop is an ssh connection that **uses that hop's own config block**. Competes with ProxyCommand. | **Form** (pick from known aliases), **Show**. **Launch**: hops can prompt for passwords, see §3.4. |
| `ProxyCommand` | shell command, `none` | arbitrary local execution. stdin/stdout carry the transport. | Raw, **Show**. **Sync✗** |
| `ProxyUseFdpass` | flag (no) | the proxy passes back a connected fd | Raw. **Sync✗** |

### 2.3 User authentication
| Keyword | Values (default) | Notes | sshore |
|---|---|---|---|
| `PreferredAuthentications` | list (`gssapi-with-mic,hostbased,publickey,keyboard-interactive,password`) | order of methods tried | **Form**, as an auth mode preset (key / password / both). **Launch** |
| `PubkeyAuthentication` | `yes`/`no`/`unbound`/`host-bound` | `host-bound` is needed for restricted agent forwarding | **Form**: `no` is the native marker for a "password host". |
| `PasswordAuthentication` | flag (yes) | | **Form**, in the auth preset |
| `KbdInteractiveAuthentication` | flag (yes) | alias `ChallengeResponseAuthentication` (deprecated) | Raw. **Launch**: kbd-interactive password prompts also go through askpass. |
| `KbdInteractiveDevices` | list (server's) | `pam`, `bsdauth` | Raw |
| `NumberOfPasswordPrompts` | int (3) | | **Launch**: sshore should pass `-o NumberOfPasswordPrompts=1` only when it supplies the password, otherwise leave it alone. |
| `BatchMode` | flag (no) | disables every prompt, **askpass included** | **Launch**: if `yes`, password hosts cannot work. Warn. |
| `GSSAPIAuthentication` | flag (no) | Kerberos | Raw |
| `GSSAPIDelegateCredentials` | flag (no) | forwards the Kerberos TGT | Raw. **Sync✗** |
| `HostbasedAuthentication` | flag (no) | | Raw. **Sync✗** |
| `EnableSSHKeysign` | flag (no) | only meaningful in the system file | Raw. **Sync✗** |

### 2.4 Keys, agents, hardware tokens
| Keyword | Values (default) | Notes | sshore |
|---|---|---|---|
| `IdentityFile` | path, `none`. **Accumulates.** | default list `id_rsa`, `id_ecdsa`, `id_ecdsa_sk`, `id_ed25519`, `id_ed25519_sk`, `id_mldsa44_ed25519`. Can point at a `.pub` whose private key lives in the agent. `-cert.pub` is picked up automatically. | **Form** (list with file picker), **Show** |
| `IdentitiesOnly` | flag (no) | offer only the configured keys. Avoids "Too many authentication failures". | **Form** (checkbox next to IdentityFile) |
| `CertificateFile` | path. **Accumulates.** | | Raw, **Show** |
| `IdentityAgent` | socket path, `SSH_AUTH_SOCK`, `$VAR`, `none` | selects an agent (e.g. 1Password, KeePassXC, gpg-agent) | Raw, **Show**. **Sync✗** |
| `AddKeysToAgent` | `no`/`yes`/`ask`/`confirm`[time]/time | `ask` needs askpass | Raw. **Launch**: interacts with an askpass override (see §3.4). |
| `ForwardAgent` | `no`/`yes`/socket path/`$VAR` | anyone with root on the remote can use the agent's keys | **Form** (with a warning), **Show**. **Sync✗** (or `no` only) |
| `PKCS11Provider` | library path, `none` | **loads a shared library into ssh** | Raw. **Sync✗** |
| `SecurityKeyProvider` | library path or `$VAR` | **loads a shared library**, used for FIDO keys | Raw. **Sync✗** |

### 2.5 Host key verification
| Keyword | Values (default) | Notes | sshore |
|---|---|---|---|
| `StrictHostKeyChecking` | `ask` / `accept-new` / `yes` / `no`=`off` | `no` accepts changed keys (MITM) | Raw, **Show** if not `ask`. **Sync✗** |
| `UserKnownHostsFile` | paths, `none` (`~/.ssh/known_hosts ~/.ssh/known_hosts2`) | `/dev/null` is a common insecure trick | Raw. **Sync✗** |
| `GlobalKnownHostsFile` | paths (`/etc/ssh/ssh_known_hosts{,2}`) | A team could ship a managed known_hosts this way, which is a good sync use case if sshore controls the path. | Raw. **Sync✗** unless sshore writes it. |
| `KnownHostsCommand` | command (executed) | runs several times per connection | Raw. **Sync✗** |
| `CheckHostIP` | flag (no) | also records IPs | Raw |
| `HashKnownHosts` | flag (no; many distros set yes) | | Raw |
| `UpdateHostKeys` | `yes`/`no`/`ask` | on by default unless known_hosts is overridden. `ask` is incompatible with ControlPersist. | Raw |
| `VerifyHostKeyDNS` | `no`/`ask`/`yes` | trusts SSHFP records signed with DNSSEC | Raw. **Sync✗** (`yes`) |
| `RevokedHostKeys` | path (KRL or key list) | **a missing file makes every host fail** | Raw. A team-managed KRL is another sync use case. |
| `NoHostAuthenticationForLocalhost` | flag (no) | | Raw |
| `VisualHostKey` | flag (no) | ASCII-art fingerprint | Raw |
| `FingerprintHash` | `sha256`/`md5` | | Raw |

### 2.6 Cryptography
All except `RekeyLimit`, `RequiredRSASize`, `WarnWeakCrypto` and `Compression` take an algorithm list with the `+`/`-`/`^` modifiers. `ssh -Q <kind>` lists what the local build supports, so **values are build-dependent**.

| Keyword | Notes | sshore |
|---|---|---|
| `Ciphers` | default chacha20-poly1305, aes-gcm, aes-ctr. CBC and 3DES are opt-in. | Raw. **Sync✗** for `+` with legacy ciphers. |
| `MACs` | etm variants preferred | Raw |
| `KexAlgorithms` | default starts with `mlkem768x25519-sha256`, then `sntrup761x25519` (post-quantum hybrids) | Raw. Legacy routers need `+diffie-hellman-group1-sha1` etc. **Sync✗** for downgrades. |
| `HostKeyAlgorithms` | includes `ssh-mldsa44-ed25519`. `ssh-rsa` (SHA-1) is opt-in. | Raw. Old NAS/switch gear needs `+ssh-rsa`. |
| `PubkeyAcceptedAlgorithms` | formerly `PubkeyAcceptedKeyTypes` | Raw |
| `HostbasedAcceptedAlgorithms` | formerly `HostbasedKeyTypes` | Raw |
| `CASignatureAlgorithms` | for certificates | Raw |
| `RequiredRSASize` | bits (1024), can only be raised | Raw |
| `RekeyLimit` | `size [time]` (`default none`) | Raw |
| `WarnWeakCrypto` | `yes`/`no`/`no-pq-kex` | warns on non-post-quantum KEX | Raw. Relevant to legacy hosts: the warning shows in sshore's terminal. |
| `Compression` | flag (no) | | Raw |

### 2.7 Forwarding and tunnels
| Keyword | Values | Notes | sshore |
|---|---|---|---|
| `LocalForward` | `[bind:]port host:port`, Unix paths. **Accumulates.** | `[v6]` brackets | **Form** (list of port forwards), **Show** |
| `RemoteForward` | `[bind:]port [host:port]`. **Accumulates.** | no destination makes it a remote SOCKS proxy | **Form**, **Show**. **Sync✗** (exposes local services to the server) |
| `DynamicForward` | `[bind:]port`. **Accumulates.** | local SOCKS4/5 proxy | **Form**, **Show** |
| `GatewayPorts` | flag (no) | binds local forwards on all interfaces | Raw. **Sync✗** |
| `ExitOnForwardFailure` | flag (no) | | Raw. Possibly **Form** next to forwards. |
| `ClearAllForwardings` | flag (no) | scp and sftp set it | Raw |
| `PermitRemoteOpen` | `host:port…`/`any`/`none` | limits destinations of a remote-SOCKS `RemoteForward` | Raw |
| `StreamLocalBindMask` | octal (0177) | | Raw |
| `StreamLocalBindUnlink` | flag (no) | | Raw |
| `ForwardX11` | flag (no) | | Raw, perhaps **Form**. **Sync✗** |
| `ForwardX11Trusted` | flag (no; Debian/Ubuntu patch the default to yes) | full display access | Raw. **Sync✗** |
| `ForwardX11Timeout` | time (20m) | | Raw |
| `XAuthLocation` | path (`/usr/bin/xauth`) | **executed** | Raw. **Sync✗** |
| `Tunnel` | `no`/`yes`/`point-to-point`/`ethernet` | tun/tap VPN, needs root on both ends | Raw. **Sync✗** |
| `TunnelDevice` | `local[:remote]` (`any:any`) | | Raw |

### 2.8 Connection multiplexing
| Keyword | Values | Notes | sshore |
|---|---|---|---|
| `ControlMaster` | `no`/`yes`/`ask`/`auto`/`autoask` | Shares one TCP and auth session. `auto` gives the second terminal to a password host **without a second password prompt**. Not on Windows. | Raw, **Show**. **Launch**: see §3.4. |
| `ControlPath` | path with tokens, `none` | use `%C` and a private directory | Raw. **Sync✗** (socket hijack) |
| `ControlPersist` | `no`/`yes`/`0`/time | the master lingers in the background | Raw. **Launch** |

### 2.9 Session behaviour
| Keyword | Values (default) | Notes | sshore |
|---|---|---|---|
| `RequestTTY` | `no`/`yes`/`force`/`auto` | | Raw. **Launch**: `no` gives a broken interactive terminal. |
| `RemoteCommand` | command (remote shell) | e.g. `tmux new -A -s main`. Breaks scp/sftp/rsync to that alias: a command-line command plus RemoteCommand is an error. Scoping it with `Match sessiontype shell` needs 10.0. | **Form** ("command on connect"), **Show**. See §3.2. |
| `SessionType` | `default`/`none`/`subsystem` | `none` = `-N` (forward only) | Raw. Could back a "tunnel only" host type. **Launch** |
| `StdinNull` | flag (no) | `-n` | Raw. **Launch**: breaks an interactive session. |
| `ForkAfterAuthentication` | flag (no) | `-f`: goes to the background after auth | Raw. **Launch**: the terminal closes immediately. Useful only for tunnel hosts. |
| `SetEnv` | `NAME=VALUE …`. **First directive wins.** **(verified)** | the server must `AcceptEnv` it. Tokens and env allowed. | **Form** (key/value list) |
| `SendEnv` | name patterns. **Accumulates.** `-pat` removes. | Distros send `LANG LC_*` by default. | Raw. **Sync✗** for broad patterns (`SendEnv *` leaks local secrets). |
| `EscapeChar` | char, `^X`, `none` (`~`) | | Raw |
| `EnableEscapeCommandline` | flag (no) | `~C` command line | Raw |
| `LocalCommand` | command (local shell) | runs after connecting. Needs `PermitLocalCommand yes`. | Raw. **Sync✗** |
| `PermitLocalCommand` | flag (no) | also enables the `!cmd` escape | Raw. **Sync✗** |

### 2.10 Liveness, timeouts, network quality
| Keyword | Values (default) | Notes | sshore |
|---|---|---|---|
| `ServerAliveInterval` | seconds (0 = off) | | **Form** ("keepalive"), or a sshore-wide default via `Host *` |
| `ServerAliveCountMax` | int (3) | | Raw |
| `TCPKeepAlive` | `transport`=`yes`/`all`/`no` | | Raw |
| `ChannelTimeout` | `type=interval …`, `global=` | closes idle channels | Raw |
| `IPQoS` | DSCP name/number/`none`, one or two values (`ef none`) | Some broken routers need `IPQoS none` or `throughput`. | Raw |
| `ObscureKeystrokeTiming` | `yes`/`no`/`interval:ms` (20 ms) | | Raw |

### 2.11 Logging and parser control
| Keyword | Values | Notes | sshore |
|---|---|---|---|
| `LogLevel` | `QUIET`…`DEBUG3` (`INFO`) | `QUIET` hides banners and errors | Raw. sshore can pass `-v` itself for a "debug connect". |
| `LogVerbose` | `file:func:line` patterns | | Raw |
| `SyslogFacility` | (`USER`) | | Raw |
| `VersionAddendum` | text, tokens | appended to the client banner | Raw |
| `IgnoreUnknown` | pattern-list | Must come before the unknown keywords. Standard fix for Apple's `UseKeychain`. | Raw. sshore should recognise it when validating. |
| `Include` | paths | see §1 | structural |

### 2.12 Vendor and distro additions (not in upstream)
These are unknown upstream and therefore fatal there unless covered by `IgnoreUnknown`. Details are in §5.
- **Apple:** `UseKeychain`.
- **Debian/Ubuntu, Fedora/RHEL** (GSSAPI key-exchange patch): `GSSAPIKeyExchange`, `GSSAPIClientIdentity`, `GSSAPIServerIdentity`, `GSSAPIRenewalForcesRekey`, `GSSAPITrustDns`, `GSSAPIKexAlgorithms`.
- Distros also change **defaults** in their shipped `/etc/ssh/ssh_config`, for example `SendEnv LANG LC_*`, `HashKnownHosts yes`, `GSSAPIAuthentication yes`, and the Fedora crypto-policies include.

---

## 3. Decisions for sshore

### 3.1 What becomes a list entry
ssh has no notion of "a host". It only has patterns that match a typed name. Options:

1. **Only literal patterns** (no `*`, `?` or `!`). Every literal in `Host a b` becomes its own entry, and `Host a b` shows as two entries that share one block. *Recommended.* It matches what a user can actually type.
2. Wildcard and negated blocks (`Host *.lan`, `Host *`) become **rules**, not entries. Show them in the file or category view (the "selected category options" spot) as "defaults applied to N hosts".
3. `Match` blocks are always rules. `Match host x` / `Match originalhost x` with a literal could be listed, but that is rare. *Recommend: rules only.*
4. Duplicates: the same alias defined in several places is one entry that points to every defining block. The first block wins per keyword, so the details pane shows the evaluated values rather than any one block.
5. Case: aliases are case-sensitive. **(verified)** Search can be case-insensitive, but `MyBox` and `mybox` are two different entries.

### 3.2 Host editor (implemented: `crates/sshore-core/src/edit.rs`, `crates/sshore/src/editor.rs`)
Form fields: **name, description comment, file (changing it moves the host), HostName, User, Port, ProxyJump, auth mode, IdentityFile (+ IdentitiesOnly), the KeePass password.** Every other line of the block (comments included) is edited as text under "Other settings", so nothing is out of reach. A `Host` line naming several hosts is one block: the form edits it for all of them, unless the host is split off onto its own line first. Rules (`Host *` and other patterns, `Match` blocks, a file's lines before its first block) are edited as text with a live list of the hosts they apply to. Whole files are edited as text.

The auth mode maps to native directives:

| Mode | Directives |
|---|---|
| Key, then password | none (ssh's default) |
| Key only | `PasswordAuthentication no`, `KbdInteractiveAuthentication no` |
| Password | `PubkeyAuthentication no` |

Candidates for more form fields, now in the text area: forwards, ForwardAgent (with a warning), SetEnv, ServerAliveInterval, and RemoteCommand. Scoping RemoteCommand with `Match sessiontype shell` would be ideal, but older clients (Windows inbox 9.5, RHEL 9.9, Ubuntu 24.04) fail on the **whole file** because of it; alternatives are a separate alias (`Host foo-tmux`) or sshore passing the command at launch (`ssh -t foo -- cmd`).

### 3.3 Details pane
- Values come from sshore's own evaluation of the files (`crates/sshore-core/src/effective.rs`), never from `ssh -G`: it would run `Match exec` on every selection, give no provenance, and fail for every host on one bad line. Each value shows the file and line it comes from, or "default".
- `Match` criteria that depend on the moment of connecting (`exec`, `localnetwork`, `canonical` with `CanonicalizeHostname`, `version`) are never evaluated. Their blocks count as not matching, and what they would set is shown under the value as "If …".
- **Read from** lists every part of the config that applied to the host, in reading order: the file tops, its own block, other blocks naming it, and the rules. Each says which settings it decided, which of its values lost to an earlier one (and where that one is), and its condition. A rule's page lists the hosts it applies to with what of it they do not use; for a `Host` pattern it also names the hosts whose HostName matches but whose alias does not, since `Host` compares the name typed after ssh.
- Known limit: a block decided by a value that a condition may change (a `Match host` after a conditional `HostName`) is shown as decided by the unconditional value.
- Tests compare the evaluation with `ssh -F <file> -G` on sample configs, where ssh is installed.

### 3.4 Launch and askpass interactions
| Situation | Effect | Suggestion |
|---|---|---|
| `ProxyJump` / `ProxyCommand ssh -W` hops | Each hop is its own ssh and may ask for its own password through the same askpass, with the prompt `user@hop's password:`. | Implemented: askpass matches the prompt's `user@host` against every hop resolved at launch. |
| `ControlMaster auto` + `ControlPersist` | The second session reuses the master: no prompt. The master inherits the env of the first launch, including `SSH_ASKPASS`. | Implemented: a lingering master finds the connection's state file gone and answers nothing from KeePass. |
| `BatchMode yes` | askpass is never called | warn on password hosts |
| `NumberOfPasswordPrompts` | | override to 1 only when sshore supplies the password |
| `RefuseConnection` | ssh exits with the message | show it and disable Connect |
| `RequestTTY no`, `SessionType none`, `StdinNull`, `ForkAfterAuthentication` | the terminal is useless or closes | warn, or treat the host as "tunnel only" (no terminal, sshore holds the process) |
| `AddKeysToAgent ask`, `ControlMaster ask`, `UpdateHostKeys ask` | also go through askpass | askpass must answer only password prompts and pass everything else to the tty (already in the design) |
| `LogLevel QUIET` | ssh errors are hidden | the exit-255 "press Enter" pause becomes confusing. Optionally re-run with `-v`. |

### 3.5 `#@sync` content policy
Use an **allowlist**, not a denylist, because new keywords keep appearing (§5).

**Proposed allowlist for pulled files:**
- `Host` with literal patterns only
- `HostName`, `User`, `Port`, `ProxyJump` (to aliases defined in the same file), `IdentityFile`, `IdentitiesOnly`, `PreferredAuthentications`, `PubkeyAuthentication`, `PasswordAuthentication`, `KbdInteractiveAuthentication`, `LocalForward`, `DynamicForward`, `ServerAliveInterval`, `ServerAliveCountMax`, `ConnectTimeout`, `SetEnv`, `RemoteCommand`, `RequestTTY`, `HostKeyAlias`
- comments

Reject everything else, specifically:
- local code execution: `ProxyCommand`, `LocalCommand`, `PermitLocalCommand`, `Match exec`, `KnownHostsCommand`, `PKCS11Provider`, `SecurityKeyProvider`, `XAuthLocation`, `ProxyUseFdpass`
- trust downgrades: `StrictHostKeyChecking`, `UserKnownHostsFile`, `GlobalKnownHostsFile`, `VerifyHostKeyDNS`, `CanonicalizeHostname`, algorithm `+` additions
- data exposure: `ForwardAgent`, `ForwardX11*`, `RemoteForward`, `GatewayPorts`, `SendEnv`, `ControlPath`, `IdentityAgent`, `Tunnel`, `GSSAPIDelegateCredentials`
- scope escape: `Include`, `Host *` or any wildcard pattern, `Match`, `IgnoreUnknown`

**Placement matters as much as content.** The first value wins, so a synced file included *before* personal entries could redefine `Host prod`. Include it after the personal hosts and before the user's `Host *`, preceded by `Match all`. Also flag aliases the synced file defines that already exist elsewhere.

### 3.6 Writer rules (for edits)
- **Line format:**
  - two-space indentation and canonical keyword casing (`HostName`, not `hostname`);
  - `Keyword value`, no `=`;
  - quote values that contain spaces;
  - **no trailing comments** (older versions read them as part of the value, see §5).
- **File format:** LF line endings, **no BOM**, and mode 0600 for new files.
- **Where new blocks go (implemented):** before the first `Match` block or `Host` pattern that matches the new name, else before the trailing blocks that name no host, so they are not shadowed. A moved host takes its lines along unchanged, except what was edited.
- **Version gate:** check every keyword, value and `Match` criterion sshore writes against the version floor of the clients that will read the file (§5). An unsupported one breaks *all* hosts on that machine, not just the edited one.
- **Safe writes (implemented):** a save that adds something ssh would refuse (unknown keyword, bad value, extra arguments, unclosed quote, bad `Match`) anywhere in the files it writes is blocked; problems the files already had are shown but do not block. The rules are tested against the installed ssh. A file changed on disk since editing began is not overwritten, and a move checks both files before writing either. Writes go through symlinks, keep the file's permissions (on Windows its ACL, through `ReplaceFileW`), replace it atomically, and keep the previous content in sshore's data directory (`config-backups`, newest 10 per file).

### 3.7 Things ssh_config cannot express
These need sshore metadata or sshore settings:
- passwords and any reference to a secret
- descriptions (use comments)
- grouping or tags other than files (`Tag` is only a `Match` switch)
- ordering or favourites
- per-host terminal or profile
- sync sources
- "tunnel only" host type (approximated by `SessionType none`)

---

## 4. Other consumers of the same file
Other tools parse `~/.ssh/config` too, usually incompletely. Anything sshore writes should stay readable by them:
- **VS Code Remote-SSH, JetBrains Gateway:** run real `ssh`, but list hosts with their own parser. Literal `Host` entries work; `Match` and `Include` support varies.
- **Paramiko** (Ansible's paramiko mode, many Python tools): `SSHConfig` supports `Host`, `Match` (partially) and tokens, but not `Include`.
- **libssh** (used by GNOME, KDE and others): supports a subset that includes `Include` and `Match`. Unknown keywords are ignored.
- **Go `x/crypto/ssh`:** reads no config. Tools add `kevinburke/ssh_config`, which supports `Include` but not `Match`.
- **git, rsync, scp, sftp, Ansible (default):** run `ssh` itself, so they get the full semantics. They are also the tools a careless `RemoteCommand` breaks.

---

## 5. Versions and platforms
Snapshot from 2026-12-10, compiled from the upstream parser tags, release notes and vendor package records. The authority is always the `ssh` executable sshore launches: `ssh -V`, `ssh -Q <kind>`, `ssh -G`.

### What is deployed
| Platform | Client |
|---|---|
| Arch | 10.6p2 |
| Debian 13 | 10.0p1 (backports 10.6p2) |
| Ubuntu 26.04 / 24.04 / 22.04 | 10.2p1 / 9.6p1 / 8.9p1 |
| RHEL 9.9 and 10.3 | 9.9p1 (crypto-policies include, downstream GSSAPI-kex keywords) |
| Fedora 45 / 44 / 43 | 10.6p1 / 10.2p1 / 10.0p1 |
| **Windows 10/11 inbox**, December 2026 updates | **OpenSSH_for_Windows_9.5p2**, with backports. Older installs may be 7.7, 8.1 or 8.6. The GitHub preview is 10.4p1. |
| macOS 27.2 / 26 / 15 | 10.5p1 / 10.0p2–10.3p1 / 9.8p1–9.9p2 |

**Practical floor: 9.5** (Windows inbox). Ubuntu 22.04 (8.9) is the next oldest you are likely to meet.

### Keywords and syntax newer than 8.0
These are the ones a writer must gate. Anything not listed predates 8.0.

| Since | Keyword or syntax |
|---|---|
| 8.0 | `Match final` |
| 8.1 | `^` (prepend) algorithm modifier. `+` dates from 7.0, `-` from 7.5. |
| 8.2 | `SecurityKeyProvider`; `ForwardAgent` with a path or `$VAR` |
| 8.4 | `AddKeysToAgent` lifetimes; `${ENV}` in identity, cert, control and known-hosts paths; `SSH_ASKPASS_REQUIRE` |
| 8.5 | `KnownHostsCommand`, `LogVerbose`, `PermitRemoteOpen`; `PubkeyAcceptedAlgorithms` (renamed from `PubkeyAcceptedKeyTypes`, which still works); `UserKnownHostsFile none`; `CheckHostIP` default → no; `UpdateHostKeys` on by default |
| 8.7 | `ForkAfterAuthentication`, `SessionType`, `StdinNull`; `HostbasedAcceptedAlgorithms`; shell-like quoting tokenizer; trailing comments |
| 8.8 | `ssh-rsa` (RSA/SHA-1) signatures off by default |
| 8.9 | `PubkeyAuthentication unbound`/`host-bound` |
| 9.1 | `RequiredRSASize`; `SetEnv` first-wins |
| 9.2 | `EnableEscapeCommandline` (`~C` off by default) |
| 9.4 | `Tag`, `Match tagged`, `Match localnetwork` |
| 9.5 | `ObscureKeystrokeTiming` |
| 9.6 | client `ChannelTimeout` (`global` from 9.7); `%j`; `%C` includes `%j` |
| 9.9 | `%` and `${ENV}` in `Include`; `mlkem768x25519` KEX |
| 10.0 | `Match version`, `Match sessiontype`, `Match command`; `VersionAddendum` (client); tokens and env in `User` and `SetEnv`; DSA removed |
| 10.1 | `RefuseConnection` (client), `WarnWeakCrypto`; `IPQoS` default `ef` |
| 10.3 | `RevokedHostKeys` with several files |
| 10.6 | `TCPKeepAlive transport`/`all`; `ssh-mldsa44-ed25519` in the defaults |

Legacy spellings are still accepted:
- Silent no-ops: `Protocol`, `Cipher`, `UseRoaming`, `UsePrivilegedPort`, `KeepAlive`→`TCPKeepAlive`, `*KnownHostsFile2`.
- Mapped to their replacement: `ChallengeResponseAuthentication`/`TISAuthentication`/`SKeyAuthentication`→`KbdInteractiveAuthentication`, `DSAAuthentication`→`PubkeyAuthentication`, `SmartcardDevice`→`PKCS11Provider`.
- "Unsupported option" warnings that do not abort: `RSAAuthentication`, `RhostsRSAAuthentication`, `CompressionLevel`.

### Windows (Win32-OpenSSH)
- **Config paths:** `%USERPROFILE%\.ssh\config` and `%PROGRAMDATA%\ssh\ssh_config`. Permissions are checked against ACLs.
- **Paths inside the config:** write them quoted with forward slashes (`"C:/Users/A B/.ssh/key"`).
- **Missing features:**
  - `ControlMaster`/`ControlPersist`/`-O`, so a second terminal to a password host prompts again;
  - `ProxyUseFdpass`, `Tunnel`, `BindInterface`, X11;
  - Unix-socket forwards.
- **Commands:** `ProxyCommand` is spawned without a POSIX shell, so pipes and shell quoting are not portable. Prefer `ProxyJump`.
- **Agent:** the `ssh-agent` service on `\\.\pipe\openssh-ssh-agent`.
- **Askpass:** the 10.4 source implements `SSH_ASKPASS` and `SSH_ASKPASS_REQUIRE=force`. The behaviour of the 9.5 inbox build is **unverified**, and older 8.x builds differed. This is the remaining open question for password hosts on Windows. Test it on a real machine with an `.exe` helper path.

### macOS
- Apple's `/usr/bin/ssh` adds **`UseKeychain`**, which upstream clients reject. Shared files need `IgnoreUnknown UseKeychain` before it.
- The agent is started by launchd, and `ssh-add --apple-use-keychain` loads keys.
- A Homebrew `ssh` earlier on `PATH` behaves like upstream.

### Linux distros
- System files change the effective defaults: `SendEnv LANG LC_*`, `HashKnownHosts yes`, `GSSAPIAuthentication yes`, Debian's `ForwardX11Trusted yes`, and the RHEL/Fedora crypto-policies include for algorithms and minimum key sizes.
- RHEL and Ubuntu parse the GSSAPI key-exchange keywords (`GSSAPIKexAlgorithms`, …). Older RHEL also had `RSAMinSize`.
