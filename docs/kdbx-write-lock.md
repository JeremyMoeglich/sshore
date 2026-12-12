# KDBX write lock v1

This is an optional coordination protocol for applications editing the same
database file. It is independent of the KDBX format. Any writer can participate
using its operating system's file locks. Readers can continue opening the
database without taking a lock.

Two writers can both check the same original, both replace it, and both observe
their own successful saves. The second replacement can erase the first edit.
The lock serializes the read, merge and replacement among participating writers.

## File name and lifetime

Resolve the existing database to its absolute canonical path, following
symbolic links. In the same directory, prefix the complete final filename
with one literal dot and append the literal suffix `.write-lock`. Preserve the
extension, case and native filename units. Do not normalize or hash the name.

| Database after resolution | Lock file |
| --- | --- |
| `/vault/Team.kdbx` | `/vault/.Team.kdbx.write-lock` |
| `/vault/.personal` | `/vault/..personal.write-lock` |
| `C:\Vault\Team 01.KDBX` | `C:\Vault\.Team 01.KDBX.write-lock` |

Open the lock file for reading and writing, creating it if absent without
truncation. Require an empty regular file. Reject symbolic links, Windows
reparse points and unexpected contents. Never put a PID, timestamp, user name,
key, or other data in it. All intended writers need read and write access.

**Keep the lock file in place, even when idle.** Its presence says nothing
about lock ownership. Never delete, rename, replace or break it to recover a
lock. A waiting process could still hold the old file open and a new process
could then acquire a different lock. Keep this file out of sync and backup
jobs that replace files.

## Native operations

| Platform | Required exclusive lock |
| --- | --- |
| Unix, including Linux and macOS | [`flock(fd, LOCK_EX)`](https://man7.org/linux/man-pages/man2/flock.2.html) on the whole file. For a nonblocking attempt add `LOCK_NB`. POSIX `fcntl` record locks alone can be independent of `flock`. |
| Windows | Open with `OPEN_ALWAYS` and at least `FILE_SHARE_READ \| FILE_SHARE_WRITE`. Use [`LockFileEx`](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-lockfileex) with `LOCKFILE_EXCLUSIVE_LOCK` at offset zero covering at least byte zero. A one-byte range is sufficient even on an empty file. Larger ranges starting at zero interoperate. For a nonblocking attempt add `LOCKFILE_FAIL_IMMEDIATELY`. |

Use a separate open handle per writer and prevent handle inheritance. On
contention, wait, retry, or cancel. Timeout and backoff are local policy.
If the file cannot be opened, locking fails, or the timeout expires, abort
the save. Never proceed as if the lock had been acquired.

## Transaction

1. Acquire the lock before reading the revision used to build the update.
   Confirm that the configured path still resolves to the locked target.
2. Read and authenticate the current database. Merge pending edits into this
   revision, checking for conflicts against the version the user edited.
   If a conflict needs user input, release the lock and start over after the
   decision.
3. Stage and verify the updated file in the same directory. Flush it and
   compare the live database with the revision from step 2 immediately before
   replacement. If it changed, discard the staged file and restart from step 2
   under the lock or abort.
4. Atomically replace the database and complete any directory sync before
   releasing the lock. Release it on every exit path by closing all handles,
   or explicitly unlock with `LOCK_UN` or `UnlockFileEx` for the acquired range.

The lock does not cover user editing time. It covers the full commit, including
the reread after waiting. Locking only the rename would still allow overwriting
a newer edit with an older snapshot.

## Interoperability check

Open `Team.kdbx` through a symlink in one application and through its resolved
path in another. Hold the lock in the first application. The second must report
contention both before and after the first replaces the database. After release,
the second must be able to acquire the existing lock file and see the newly
committed database. Repeat with the applications reversed.

This protocol coordinates writers sharing the same lock file and compatible
OS locking semantics. It cannot cover different hard-link names, independent
synchronized copies, or a writer that ignores the protocol. Such a writer can
still race the final comparison and replacement. Test locking across clients
before relying on it on a network filesystem.
