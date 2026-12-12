use thiserror::Error;

use crate::{config::DatabaseVersion, db::Database, DatabaseKey, CURRENT_TARGET_DATABASE_VERSION};

impl DatabaseVersion {
    /// sshore: check the file header before offering to save in the terminal.
    pub fn supports_save(&self) -> bool {
        matches!(self, Self::KDB4(0 | 1))
    }
}

impl Database {
    /// Upgrades the database to the current format version supported for saving.
    pub fn upgrade(&mut self) -> Result<(), DatabaseUpgradeError> {
        let can_upgrade = match (&self.config.version, &CURRENT_TARGET_DATABASE_VERSION) {
            (DatabaseVersion::KDB4(current), DatabaseVersion::KDB4(target)) => current < target,
            _ => false,
        };

        if can_upgrade {
            self.config.version = CURRENT_TARGET_DATABASE_VERSION;
            return Ok(());
        }

        if self.config.version == CURRENT_TARGET_DATABASE_VERSION {
            return Ok(());
        }

        Err(DatabaseUpgradeError {
            from_version: self.config.version.clone(),
            to_version: CURRENT_TARGET_DATABASE_VERSION,
        })
    }

    // sshore: never change the version of a shared database or silently discard metadata.
    /// Check whether this database is representable in its current format.
    pub fn check_save(&self) -> Result<(), DatabaseSaveError> {
        if !self.config.version.supports_save() {
            return Err(DatabaseSaveError::UnsupportedVersion(self.config.version.clone()));
        }
        if self.config.version == DatabaseVersion::KDB4(1) {
            return Ok(());
        }

        fn dated(item: &crate::db::CustomDataItem) -> bool {
            item.last_modification_time.is_some()
        }

        fn needs_41(entry: &crate::db::Entry) -> bool {
            !entry.quality_check
                || entry.previous_parent_group.is_some()
                || entry.custom_data.values().any(dated)
                || entry.history.as_ref().is_some_and(|h| h.entries.iter().any(needs_41))
        }

        if self.meta.custom_data.values().any(dated)
            || self.custom_icons.values().any(|icon| icon.name.is_some() || icon.last_modification_time.is_some())
            || self.groups.values().any(|g| {
                !g.tags.is_empty() || g.previous_parent_group.is_some() || g.custom_data.values().any(dated)
            })
            || self.entries.values().any(needs_41)
        {
            return Err(DatabaseSaveError::RequiresKdbx41);
        }
        Ok(())
    }

    /// Saves the database to the given destination, using the provided key for encryption.
    pub fn save(
        &self,
        destination: &mut dyn std::io::Write,
        key: DatabaseKey,
    ) -> Result<(), DatabaseSaveError> {
        use crate::format::kdbx4::dump_kdbx4;

        dump_kdbx4(self, &key, destination)
    }
}

/// Error returned when a database cannot be upgraded to the current version.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("Upgrading database from {from_version} to {to_version} is not supported")]
pub struct DatabaseUpgradeError {
    /// Version of the database before the attempted upgrade.
    pub from_version: DatabaseVersion,

    /// Version to which the database would have been upgraded.
    pub to_version: DatabaseVersion,
}

/// Errors that can occur during saving of the database to a KDBX file
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DatabaseSaveError {
    /// I/O errors that can occur while writing the database to the destination, such as file system errors
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// Errors related to XML serialization of the database
    #[error(transparent)]
    Serialization(#[from] quick_xml::SeError),

    /// Errors related to database key operations
    #[error(transparent)]
    Key(#[from] crate::key::DatabaseKeyError),

    /// Errors related to encryption operations
    #[error(transparent)]
    Cryptography(#[from] crate::crypt::CryptographyError),

    /// Errors related to random number generation
    #[error(transparent)]
    Random(#[from] getrandom::Error),

    /// Attempted to save a database with an unsupported version.
    #[error("This file uses {0}. Saving requires KDBX 4.0 or 4.1.")]
    UnsupportedVersion(DatabaseVersion),

    /// A 4.0 file cannot encode the supplied metadata without a format change.
    #[error("This KDBX 4.0 file contains metadata that requires KDBX 4.1.")]
    RequiresKdbx41,

    /// The file identity or key derivation settings changed since unlock.
    #[error("The KeePass database or its KDF settings changed. Reopen it before saving.")]
    MismatchedUpdateKey,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_other_versions_before_writing() {
        let mut db = Database::new();
        for version in [DatabaseVersion::KDB3(1), DatabaseVersion::KDB4(2)] {
            db.config.version = version;
            let mut output = Vec::new();
            let result = db.save(&mut output, DatabaseKey::new().with_password("test"));
            assert!(matches!(result, Err(DatabaseSaveError::UnsupportedVersion(_))));
            assert!(output.is_empty());
        }
    }

    #[test]
    fn kdbx40_preserves_version_and_refuses_newer_metadata() {
        let mut db = Database::new();
        db.config.version = DatabaseVersion::KDB4(0);
        let key = DatabaseKey::new().with_password("test");
        let mut output = Vec::new();
        db.save(&mut output, key.clone()).unwrap();
        assert_eq!(Database::get_version(&mut output.as_slice()).unwrap(), db.config.version);

        db.root_mut().tags.push("requires 4.1".into());
        output.clear();
        assert!(matches!(db.save(&mut output, key), Err(DatabaseSaveError::RequiresKdbx41)));
        assert!(output.is_empty());
    }

    #[test]
    fn kdbx40_database_can_be_upgraded_and_saved() {
        let mut db = Database::new();
        db.config.version = DatabaseVersion::KDB4(0);
        let key = DatabaseKey::new().with_password("test");
        let mut output = Vec::new();

        db.upgrade().unwrap();
        db.save(&mut output, key.clone()).unwrap();

        let reopened = Database::open(&mut output.as_slice(), key).unwrap();
        assert_eq!(reopened.config.version, CURRENT_TARGET_DATABASE_VERSION);
        assert_eq!(db.config.version, CURRENT_TARGET_DATABASE_VERSION);
    }

    #[test]
    fn upgrade_does_not_downgrade_a_newer_database() {
        let mut db = Database::new();
        db.config.version = DatabaseVersion::KDB4(2);

        let error = db.upgrade().unwrap_err();

        assert_eq!(error.from_version, DatabaseVersion::KDB4(2));
        assert_eq!(error.to_version, CURRENT_TARGET_DATABASE_VERSION);
        assert_eq!(db.config.version, DatabaseVersion::KDB4(2));
    }

    #[test]
    fn upgrading_current_database_is_a_noop() {
        let mut db = Database::new();

        db.upgrade().unwrap();

        assert_eq!(db.config.version, CURRENT_TARGET_DATABASE_VERSION);
    }

    #[test]
    fn upgrade_does_not_convert_older_major_versions() {
        let mut db = Database::new();
        db.config.version = DatabaseVersion::KDB3(1);

        let error = db.upgrade().unwrap_err();

        assert_eq!(error.from_version, DatabaseVersion::KDB3(1));
        assert_eq!(error.to_version, CURRENT_TARGET_DATABASE_VERSION);
        assert_eq!(db.config.version, DatabaseVersion::KDB3(1));
    }
}
