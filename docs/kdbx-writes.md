# KDBX writes

## Why sshore keeps the KDF salt for content edits

For an existing KDBX 4.0 or 4.1 database unlocked with a password, a key file,
or both, sshore keeps the authenticated KDF salt when it edits host entries.
This deliberately departs from the [KDBX recommendation to regenerate marked
fields on every save](https://keepass.info/help/kb/kdbx.html).
[KeePass generates a fresh Argon2 salt on each save](https://keepass.info/help/kb/kdbx_4.html).
Readers obtain the salt from the file header. They need no special support to
open a file written by sshore.

## What costs time

Let `T = KDF(composite key, salt, parameters)`. The composite key is formed
from the master credentials. The SSH password in an entry belongs to the
encrypted payload and never enters that computation. Changing just an entry
leaves every input to the KDF unchanged unless the writer rotates the salt.

A fresh salt requires a new derivation. Our previous writer paid for it twice,
once to encrypt and once to reopen the result with the master credentials.
Keeping the newly derived value just for verification would still leave one
full derivation on every save. Preparing the next salt and key in the background
would spend CPU and memory on unlocks that only launch SSH and would still make
a quick first edit or consecutive edits wait. We chose to derive once at unlock
and reuse that result for content edits. Unlock keeps the database's full work
factor. We perform no speculative derivation at startup.

## What rotates and why

The [KDBX key schedule](https://keepass.info/help/kb/kdbx.html) uses a separate
random master seed for each encryption. Both writer paths in
[the KDBX writer](../vendor/keepass/src/format/kdbx4/dump.rs) generate a new
master seed, cipher IV or nonce, and inner random stream key on every write.
The seed changes both the encryption key derived from `SHA-256(seed || T)`
and the HMAC key material derived from `SHA-512(seed || T || 0x01)`. We
authenticate the new header and encrypted blocks with those new keys.

A random salt per independent database prevents one expensive password
derivation from serving many unrelated databases and defeats precomputation
before the salt is known. Across revisions with unchanged credentials, anyone
holding an older copy can keep testing guesses against that copy. A correct
master password still works on later revisions with the same master inputs,
even if each has a different salt. Rotating the salt cannot revoke those old
copies or force someone to restart that search.

There are real costs to our choice.

- A leak of **only T** can expose every revision using those same inputs,
  including later writes. Per-save rotation limits such a leak to the revisions
  using that salt. The unlocked editor already retains the hashed master key
  elements so it can reopen external changes. A full compromise of that state
  defeats rotation, but a partial leak can expose T alone. We accept the wider
  exposure of that particular leak for faster edits.
- The public salt can link revisions even without decryption. This persists
  across app restarts. Locking drops the cache and does not rewrite the file.
- Independent forks that keep a salt but change credentials can share work
  across password guesses. Creation, cloning into a separate database, changing
  master credentials or changing KDF settings must use ordinary `Database::save`,
  which generates a new salt. A byte-for-byte external copy is indistinguishable
  from the original by its contents alone.
- [KeePassXC uses the transform seed as a hardware challenge](https://github.com/keepassxreboot/keepassxc/commit/df728083cc147f9669d11b6306999b36c4a79fae).
  A fixed challenge would make a captured response reusable as the token's
  contribution to later versions. The token secret stays outside the process,
  so the argument about already retaining all inputs does not apply.
  `parse_for_update` excludes challenge-response keys and responses.

## What the writer checks

[The update API](../vendor/keepass/src/format/kdbx4/update.rs) returns an opaque
key only after successful authentication and parsing. The cache is process-local.
It never goes into the keyring, handover, index or backups. The last owner
zeroizes its stored KDF output on drop. A write already running can retain its
own reference until it finishes. Its result cannot unlock a locked UI.

[The store](../crates/sshore-core/src/store.rs) checks the canonical path and
rereads the file before editing. It authenticates and parses the bytes on disk
even when the timestamp is unchanged. The version and root group UUID must
match. A changed salt or KDF configuration requires a fresh derivation with
the retained master inputs and successful authentication of the current file.
A failed authentication stops the write. A compatible external edit is thus
preserved, and an external salt rotation is never undone.

## Who owns a terminal save

On Connect, the UI creates a [private return directory](../crates/sshore-core/src/handover/save.rs)
on demand. A filesystem watcher wakes the UI when a request arrives. There is
no polling in the idle UI and no service left behind when the app closes.

The existing encrypted handover includes a separate random ticket for each
eligible host and user, including jump hosts and hosts without stored passwords.
The UI retains the matching permit for at most ten minutes of use. Locking,
relinking or replacing the unlock revokes outstanding permits. Neither the
database key nor the cached KDF output crosses this channel.

After explicit consent in the terminal, askpass publishes only the new password
as an encrypted request. The app supplies the alias, user and destination from
its own permit. Request and reply use XChaCha20-Poly1305 with independent random
nonces. The request has a protocol label as associated data. The reply uses the
request nonce as associated data so a receipt belongs to one attempt. As with
the outgoing handover, this assumes the local user account is trusted.

The request file decides who may write.

1. The UI claims the file by rename only when its write worker is available.
   Other requests stay pending. On a normal close the app joins the active
   worker, which sends the receipt itself.
2. If the UI is gone or no claim arrives within two seconds, askpass tries to
   remove the still-pending file. Only a successful withdrawal, or failure to
   publish in the first place, allows a local write. The existing askpass
   process checks the keyring and prompts for the database password if needed.
3. After a claim, a missing receipt means an unknown outcome. At thirty seconds
   askpass tells the user to check KeePass. It never retries automatically.

Both paths check the database and group UUIDs from the ticket and compare the
current password with the version offered for replacement. Consent to create
an entry cannot overwrite a password added while the prompt was open. SSH
receives the typed password after this exchange, so saving still precedes
confirmation that SSH accepted it.

## Background refresh and merging

While unlocked, sshore watches the database's parent directory so the watch
survives atomic replacement. It coalesces events for 100 ms and also checks
every 30 seconds in case a filesystem misses notifications. A worker compares
the SHA-256 digest of the encrypted file with the exact bytes used for the
current view. A password-only change can leave the entry index, length and
timestamp unchanged. A different digest triggers an authenticated read. A
matching digest is only a way to skip idle refresh work. Saves always reread
and authenticate the current file.

The UI accepts refresh results only for the unlock and write generation that
requested them. A local write supersedes an older refresh and schedules a new
check after the write. A steady failure to authenticate or a replaced database
locks the UI. A changed KDF salt requires a new derivation in the worker.

To merge, sshore applies just the requested changes to the latest file. For
example, a new password can coexist with a teammate's new notes on that same
entry. If the requested password is already present, no second write or history
item is needed. A conflicting password stops the write. The open form retains
the typed value and offers **Use KeePass** to discard it or **Keep my edit** to
allow a subsequent explicit save against the refreshed version. A rename also
checks which entry IDs, titles and usernames are involved before it changes them.

This is a merge of pending sshore edits with the current file. It cannot
reconcile independent copies saved elsewhere or force another program to merge
its own stale snapshot. A host rename in SSH config and the KDBX update also
remain separate file transactions.

## Committing a write

sshore implements the [KDBX write lock v1 protocol](kdbx-write-lock.md).
For `Team.kdbx` it takes an exclusive OS lock on `.Team.kdbx.write-lock`
before rereading the database. It retries contention every 20 ms for up to
ten seconds. The empty lock file stays in place. Earlier development builds
used a different name and cannot coordinate with this version.

Before replacement we parse the new bytes, require the same version, KDF
settings, salt and root, verify header and block authentication, and check the
edited entries. This checks the serialized file with the cached T. It does
**not** independently rederive T from the master credentials. Tests therefore
also reopen written data through the ordinary reader.

With backups enabled, the store syncs the encrypted original first. It stages
the verified replacement in a unique file in the database directory. It applies the file permissions and
syncs the staged file. It compares the original bytes with the live file one
last time. A mismatch discards the staged file and retries the merge with
the same initial expectations, up to three attempts total. On a match, it
renames the staged file into place (ReplaceFileW on Windows). On Unix it also syncs the containing directories. A directory sync error after
replacement means the new file is visible but crash durability is unconfirmed.

The lock covers all of these steps. An external writer such as KeePassXC can
still change the file between the final comparison and replacement. Independent
copies synchronized between machines do not share an OS lock either.

## Recovery copies

An atomic replacement protects against a partial write. A complete, valid
KDBX can still contain an unintended edit or lose metadata the writer does
not model. The previous file is useful for recovering those details. By
default sshore keeps one pre-write copy per database in `keepass-backups/`,
limiting the number of historical snapshots copied to this machine.

Each copy contains the entire encrypted database, including other groups.
Changing credentials or deleting entries in the live file cannot change an
old copy. Set the top-level `keepass_backups` count in `settings.toml` to zero
to disable new copies. That does not delete existing backups. With a positive
count, rotation runs after the new backup has been written successfully.
