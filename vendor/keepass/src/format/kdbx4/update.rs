//! sshore: opt-in, in-place KDBX 4 edits. The normal save path always generates a new KDF salt.
//!
//! The KDBX spec recommends rotating the KDF salt on every save. Here the master inputs and
//! KDF settings stay fixed. A distinct salt per database prevents sharing password-guess work
//! across unrelated databases. Someone with an old copy can already test guesses against it.
//! Keeping the authenticated salt lets us skip the KDF on both write and verification. We
//! still rotate the master seed (new encryption and MAC keys), IV and inner stream key.
//!
//! Cost: disclosure of JUST the transformed key covers all revisions using that salt. This
//! is narrower than disclosure of the master inputs already held by the unlocked editor.
//! Never apply this to challenge-response, where the salt can also be the token challenge.
//! See docs/kdbx-writes.md for the decision, boundaries and verification guarantees.

use crate::{
    config::{DatabaseVersion, KdfConfig},
    db::{Database, DatabaseOpenError, DatabaseSaveError, GroupId},
    DatabaseKey,
};

use super::parse::{parse_with_key, KeySource, Transformed};

/// A capability to rewrite an authenticated database with its existing KDF parameters.
/// No serialization, debug representation, or public constructor from raw key bytes.
pub struct UpdateKey {
    derived: Transformed,
    config: KdfConfig,
    version: DatabaseVersion,
    root: GroupId,
}

impl Database {
    /// Like `parse`, but retain the authenticated KDF result for edits to this file.
    /// Unsupported versions and hardware-backed keys get the ordinary open path.
    pub fn parse_for_update(
        data: &[u8],
        key: DatabaseKey,
    ) -> Result<(Self, Option<UpdateKey>), DatabaseOpenError> {
        if !DatabaseVersion::parse(data)?.supports_save() || key.uses_challenge_response() {
            return Self::parse(data, key).map(|db| (db, None));
        }
        let (db, derived) = parse_with_key(data, KeySource::Derive(&key))?;
        let update = UpdateKey {
            derived,
            config: db.config.kdf_config.clone(),
            version: db.config.version.clone(),
            root: db.root().id(),
        };
        Ok((db, Some(update)))
    }
}

impl UpdateKey {
    fn matches(&self, db: &Database) -> bool {
        db.config.version == self.version && db.root().id() == self.root && db.config.kdf_config == self.config
    }

    /// Re-encrypt a content edit. Use `Database::save` for clones and key or KDF changes.
    pub fn save(&self, db: &Database, writer: &mut dyn std::io::Write) -> Result<(), DatabaseSaveError> {
        if !self.matches(db) {
            return Err(DatabaseSaveError::MismatchedUpdateKey);
        }
        db.check_save()?;
        super::dump::dump_with_key(db, &self.derived, writer)
    }

    /// Reparse the serialized header, authenticate the header and blocks, and decode the payload.
    /// The KDF inputs in the new header must exactly match those authenticated at unlock.
    pub fn verify(&self, data: &[u8]) -> Result<Database, DatabaseOpenError> {
        if DatabaseVersion::parse(data)? != self.version {
            return Err(DatabaseOpenError::MismatchedUpdateKey);
        }
        let (db, _) = parse_with_key(data, KeySource::Cached(&self.config, &self.derived))?;
        if !self.matches(&db) {
            return Err(DatabaseOpenError::MismatchedUpdateKey);
        }
        Ok(db)
    }
}
