//! The registry store (ADR 0016): versioned JSON records in the vault
//! bucket, under `control/registry/`, changed only by conditional writes.
//!
//! [`RegistryStore::open`] checks the store's schema version once, at
//! startup, and the `Vault*` backends are built from the store it returns.
//! A backend keeps nothing in memory: every call reads the records it needs,
//! so every instance over one bucket answers alike, and a restart loses
//! nothing.
//!
//! * **Stored forms.** Each record kind has a stored form of its own,
//!   separate from the API types, which carries the schema version
//!   (`"schema": 1`) and is read with unknown fields refused.
//! * **Unreadable means unavailable.** A record that does not parse, names
//!   another schema version or contradicts itself fails the call with the
//!   trait's `Unavailable`, never as absent, as does any store failure.
//! * **Create-only** writes make keys and new records. A key that already
//!   exists means another call made it, and the call goes on with the
//!   winner's id, so racing creates make one record and none fails.
//! * **Update if unchanged** for every change: a call reads the record and
//!   its version, computes the change, and writes it on condition that the
//!   record is still at that version. A failed precondition means another
//!   write landed, so it reads again and recomputes. A guarantee's check
//!   and its change are inside one such write.
//! * **No deletes.** `object_store` has no conditional delete.

use std::fmt;
use std::sync::Arc;

use bytes::Bytes;
use futures::{StreamExt, TryStreamExt};
use platform_storage::{ObjectVersion, StorageError, TenantPaths, VaultPath, VaultStore};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{BudgetError, CatalogError, TenancyError};

mod budget;
mod catalog;
mod grants;
mod tenants;

pub use budget::VaultBudgetLedger;
pub use catalog::VaultCatalogRegistry;
pub use grants::VaultGrantRegistry;
pub use tenants::VaultTenantRegistry;

/// The schema version of the store and of every stored form this binary
/// reads and writes.
pub const SCHEMA_VERSION: u32 = 1;

/// Largest record read; a larger object is unreadable.
const MAX_RECORD_BYTES: usize = 4 * 1024 * 1024;

/// Failed preconditions one update accepts before it gives up as
/// unavailable. Each means another write to the record landed, so only a
/// record written that often for the whole call reaches it, and the route's
/// time limit ends the call first.
pub(crate) const MAX_UPDATE_ATTEMPTS: usize = 1_000;

/// Reads a listing makes at once.
const READ_CONCURRENCY: usize = 16;

/// A store call failed, could not reach the store, or found a record it
/// cannot read. Each registry trait reports it as its error type's
/// `Unavailable`. The cause is logged where it happens.
#[derive(Debug)]
pub(crate) struct Unavailable;

impl From<Unavailable> for TenancyError {
    fn from(_: Unavailable) -> Self {
        TenancyError::Unavailable
    }
}

impl From<Unavailable> for BudgetError {
    fn from(_: Unavailable) -> Self {
        BudgetError::Unavailable
    }
}

impl From<Unavailable> for CatalogError {
    fn from(_: Unavailable) -> Self {
        CatalogError::Unavailable
    }
}

/// The `schema` field of every stored form: written as [`SCHEMA_VERSION`]
/// and read only as it, so a record of another version is unreadable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Schema;

impl Serialize for Schema {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(SCHEMA_VERSION)
    }
}

impl<'de> Deserialize<'de> for Schema {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let version = u32::deserialize(deserializer)?;
        if version == SCHEMA_VERSION {
            Ok(Schema)
        } else {
            Err(serde::de::Error::custom(format_args!(
                "schema version {version}, not {SCHEMA_VERSION}"
            )))
        }
    }
}

/// `control/registry/schema.json`: the last migration applied.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredSchema {
    schema: u32,
}

/// Why [`RegistryStore::open`] refused the store. Each refuses startup.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    /// The store could not be read or written.
    #[error("registry store unreachable")]
    Unreachable(#[source] StorageError),
    /// The store's schema record does not parse.
    #[error("registry store schema record is unreadable")]
    Unreadable,
    /// A newer binary wrote the store, and this one cannot read it.
    #[error(
        "registry store schema version {stored} is newer than version {supported}, the newest this binary reads"
    )]
    Newer { stored: u32, supported: u32 },
}

/// The registry store, opened at the schema version this binary reads: the
/// vault the registries live in. Clones share the vault.
#[derive(Clone)]
pub struct RegistryStore {
    vault: Arc<dyn VaultStore>,
}

/// What an [`update`](RegistryStore::update) step decided about the record
/// it read.
pub(crate) enum Change<T, R> {
    /// Write `T`, the changed record, and answer `R` once it is written.
    Write(T, R),
    /// Write nothing, and answer `R`.
    Keep(R),
}

impl RegistryStore {
    /// Opens the registry store in `vault`, before serving: a new store gets
    /// [`SCHEMA_VERSION`] by a create-only write, a store at that version is
    /// served, and a newer, unreadable or unreachable one is refused.
    /// Version 1 is the first, so no store is older yet; the first migration
    /// comes with version 2 (ADR 0016).
    pub async fn open(vault: Arc<dyn VaultStore>) -> Result<Self, OpenError> {
        let path = TenantPaths::registry_schema();
        let stored = match vault.get(&path).await {
            Ok(bytes) => parse_schema(&bytes)?,
            Err(StorageError::NotFound) => {
                let schema = StoredSchema {
                    schema: SCHEMA_VERSION,
                };
                let bytes = serde_json::to_vec(&schema).expect("a schema record serializes");
                match vault.put_if_absent(&path, bytes.into()).await {
                    Ok(()) => SCHEMA_VERSION,
                    // Another instance made the store first.
                    Err(StorageError::AlreadyExists) => {
                        parse_schema(&vault.get(&path).await.map_err(OpenError::Unreachable)?)?
                    }
                    Err(err) => return Err(OpenError::Unreachable(err)),
                }
            }
            Err(err) => return Err(OpenError::Unreachable(err)),
        };
        if stored > SCHEMA_VERSION {
            return Err(OpenError::Newer {
                stored,
                supported: SCHEMA_VERSION,
            });
        }
        Ok(Self { vault })
    }

    /// The tenant registry, which seeds each new tenant with
    /// `default_connectors`, each disabled.
    pub fn tenants(&self, default_connectors: Vec<String>) -> VaultTenantRegistry {
        VaultTenantRegistry::new(self.clone(), default_connectors)
    }

    /// The grant registry.
    pub fn grants(&self) -> VaultGrantRegistry {
        VaultGrantRegistry::new(self.clone())
    }

    /// The budget ledger.
    pub fn budgets(&self) -> VaultBudgetLedger {
        VaultBudgetLedger::new(self.clone())
    }

    /// The own-data query budgets (ADR 0018), apart from grants' budgets.
    pub fn own_data_budgets(&self) -> VaultBudgetLedger {
        VaultBudgetLedger::own_data(self.clone())
    }

    /// The catalog: listings and access requests.
    pub fn catalog(&self) -> VaultCatalogRegistry {
        VaultCatalogRegistry::new(self.clone())
    }

    /// The record at `path` and the version it was read at; `None` if there
    /// is none.
    pub(crate) async fn read<T: DeserializeOwned>(
        &self,
        path: &VaultPath,
    ) -> Result<Option<(T, ObjectVersion)>, Unavailable> {
        match self.vault.get_versioned(path).await {
            Ok(object) => Ok(Some((decode(path, &object.bytes)?, object.version))),
            Err(StorageError::NotFound) => Ok(None),
            Err(err) => Err(failed(path, &err)),
        }
    }

    /// Each record at `paths`, in the order given, read a few at a time;
    /// `None` for one that is not there.
    pub(crate) async fn read_each<T: DeserializeOwned + Send>(
        &self,
        paths: Vec<VaultPath>,
    ) -> Result<Vec<Option<T>>, Unavailable> {
        futures::stream::iter(paths)
            .map(|path| async move { Ok(self.read::<T>(&path).await?.map(|(record, _)| record)) })
            .buffered(READ_CONCURRENCY)
            .try_collect()
            .await
    }

    /// Create-only write of `record` at `path`: `true` if this call made it,
    /// `false` if an object was there first, which is left as it is.
    pub(crate) async fn create<T: Serialize>(
        &self,
        path: &VaultPath,
        record: &T,
    ) -> Result<bool, Unavailable> {
        match self.vault.put_if_absent(path, encode(path, record)?).await {
            Ok(()) => Ok(true),
            Err(StorageError::AlreadyExists) => Ok(false),
            Err(err) => Err(failed(path, &err)),
        }
    }

    /// Create-only write of an empty object at `path`, a marker whose path
    /// is all it says. One that exists already is left as it is.
    pub(crate) async fn mark(&self, path: &VaultPath) -> Result<(), Unavailable> {
        match self.vault.put_if_absent(path, Bytes::new()).await {
            Ok(()) | Err(StorageError::AlreadyExists) => Ok(()),
            Err(err) => Err(failed(path, &err)),
        }
    }

    /// The uniqueness key at `path`: `key`, by a create-only write, or the
    /// key another call made first. Also says whether this call made it.
    pub(crate) async fn claim<K: Serialize + DeserializeOwned>(
        &self,
        path: &VaultPath,
        key: K,
    ) -> Result<(K, bool), Unavailable> {
        if self.create(path, &key).await? {
            return Ok((key, true));
        }
        match self.read(path).await? {
            Some((existing, _)) => Ok((existing, false)),
            // Keys are never deleted, so the one just found is still there.
            None => Err(unreadable(path, &"a key vanished")),
        }
    }

    /// Changes the record at `path`: reads it, lets `change` decide, and
    /// writes what it returns on condition that the record is unchanged
    /// since the read, reading and deciding again when another write landed
    /// first. `None` if there is no record.
    pub(crate) async fn update<T, R, F>(
        &self,
        path: &VaultPath,
        mut change: F,
    ) -> Result<Option<R>, Unavailable>
    where
        T: Serialize + DeserializeOwned + Send,
        R: Send,
        F: FnMut(T) -> Result<Change<T, R>, Unavailable> + Send,
    {
        for _ in 0..MAX_UPDATE_ATTEMPTS {
            let Some((current, version)) = self.read::<T>(path).await? else {
                return Ok(None);
            };
            if let Some(answer) = self.apply(path, change(current)?, &version).await? {
                return Ok(Some(answer));
            }
        }
        Err(gave_up(path))
    }

    /// As [`update`](Self::update), except that with no record at `path`
    /// it writes the one `create` makes, create-only, and answers what
    /// `create` says. Racing calls settle: a create that finds a record
    /// changes that one instead.
    pub(crate) async fn upsert<T, R, C, F>(
        &self,
        path: &VaultPath,
        mut create: C,
        mut change: F,
    ) -> Result<R, Unavailable>
    where
        T: Serialize + DeserializeOwned + Send,
        R: Send,
        C: FnMut() -> (T, R) + Send,
        F: FnMut(T) -> Result<Change<T, R>, Unavailable> + Send,
    {
        for _ in 0..MAX_UPDATE_ATTEMPTS {
            match self.read::<T>(path).await? {
                None => {
                    let (record, answer) = create();
                    if self.create(path, &record).await? {
                        return Ok(answer);
                    }
                    // Another call created it first: change theirs.
                }
                Some((current, version)) => {
                    if let Some(answer) = self.apply(path, change(current)?, &version).await? {
                        return Ok(answer);
                    }
                }
            }
        }
        Err(gave_up(path))
    }

    /// Carries out one step's decision about the record read at `version`:
    /// the answer, or `None` when another write landed first and the caller
    /// must read again.
    async fn apply<T: Serialize, R>(
        &self,
        path: &VaultPath,
        change: Change<T, R>,
        version: &ObjectVersion,
    ) -> Result<Option<R>, Unavailable> {
        let (next, answer) = match change {
            Change::Keep(answer) => return Ok(Some(answer)),
            Change::Write(next, answer) => (next, answer),
        };
        match self
            .vault
            .put_if_unchanged(path, encode(path, &next)?, version)
            .await
        {
            Ok(()) => Ok(Some(answer)),
            // Another write landed since the read: read it and decide again.
            Err(StorageError::PreconditionFailed) => Ok(None),
            Err(err) => Err(failed(path, &err)),
        }
    }

    /// One update-if-unchanged write of `record` over the object read at
    /// `version`: `true` if written, `false` if another write landed first.
    /// For a caller whose decision needs reads `update`'s step cannot make.
    pub(crate) async fn replace<T: Serialize>(
        &self,
        path: &VaultPath,
        record: &T,
        version: &ObjectVersion,
    ) -> Result<bool, Unavailable> {
        match self
            .vault
            .put_if_unchanged(path, encode(path, record)?, version)
            .await
        {
            Ok(()) => Ok(true),
            Err(StorageError::PreconditionFailed) => Ok(false),
            Err(err) => Err(failed(path, &err)),
        }
    }

    /// The path of every object under `prefix`.
    pub(crate) async fn list(&self, prefix: &VaultPath) -> Result<Vec<VaultPath>, Unavailable> {
        self.vault
            .list(prefix)
            .await
            .map_err(|err| failed(prefix, &err))
    }
}

/// An update that kept losing to other writes.
pub(crate) fn gave_up(path: &VaultPath) -> Unavailable {
    failed(
        path,
        &format_args!("{MAX_UPDATE_ATTEMPTS} failed preconditions in a row"),
    )
}

/// The version in a schema record; versions start at 1.
fn parse_schema(bytes: &[u8]) -> Result<u32, OpenError> {
    if !is_object(bytes) {
        return Err(OpenError::Unreadable);
    }
    match serde_json::from_slice::<StoredSchema>(bytes) {
        Ok(StoredSchema { schema }) if schema >= 1 => Ok(schema),
        _ => Err(OpenError::Unreadable),
    }
}

/// Whether `bytes` starts a JSON object, as every stored form is: serde
/// would also read a struct from an array of its fields, which no writer
/// makes.
fn is_object(bytes: &[u8]) -> bool {
    bytes.trim_ascii_start().first() == Some(&b'{')
}

fn encode<T: Serialize>(path: &VaultPath, record: &T) -> Result<Bytes, Unavailable> {
    serde_json::to_vec(record)
        .map(Bytes::from)
        .map_err(|err| failed(path, &err))
}

fn decode<T: DeserializeOwned>(path: &VaultPath, bytes: &[u8]) -> Result<T, Unavailable> {
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(unreadable(path, &"larger than any record"));
    }
    if !is_object(bytes) {
        return Err(unreadable(path, &"not a JSON object"));
    }
    // The error's class and position only: its message can quote the
    // record.
    serde_json::from_slice(bytes).map_err(|err| {
        unreadable(
            path,
            &format_args!(
                "{:?} error at line {} column {}",
                err.classify(),
                err.line(),
                err.column()
            ),
        )
    })
}

/// A store call failed: logged for the operator, reported as unavailable.
fn failed(path: &VaultPath, error: &dyn fmt::Display) -> Unavailable {
    tracing::warn!(%path, %error, "registry store call failed");
    Unavailable
}

/// A record that cannot be read, because it does not parse or contradicts
/// itself: logged for the operator, reported as unavailable, never as
/// absent.
pub(crate) fn unreadable(path: &VaultPath, reason: &dyn fmt::Display) -> Unavailable {
    tracing::error!(%path, %reason, "unreadable registry record");
    Unavailable
}

/// A write a backend cannot make because the call names something no
/// record can be stored under (an id the registries never mint, or a
/// dataset that is not a slug). The value is not logged: it can be the
/// caller's text.
pub(crate) fn unstorable(what: &'static str) -> Unavailable {
    tracing::error!(
        what,
        "a registry write named something no record is stored under"
    );
    Unavailable
}

/// Whether every time a record holds is RFC 3339, as the backends write
/// them.
pub(crate) fn times_are_rfc3339<'a>(times: impl IntoIterator<Item = &'a String>) -> bool {
    times
        .into_iter()
        .all(|time| chrono::DateTime::parse_from_rfc3339(time).is_ok())
}

/// Vaults for the backends' tests.
#[cfg(test)]
pub(crate) mod testing {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use bytes::Bytes;
    use platform_storage::{
        ObjectStoreVault, ObjectVersion, StorageError, StorageUsage, VaultEntry, VaultPath,
        VaultStore, VersionedObject,
    };

    /// An in-memory vault whose writes fail, as unavailable, once `allowed`
    /// of them have succeeded, and whose reads and listings fail when
    /// `reads_fail` is set.
    pub(crate) struct FailingVault {
        pub(crate) inner: ObjectStoreVault,
        allowed: AtomicUsize,
        reads_fail: bool,
    }

    impl FailingVault {
        /// Every write and read fails.
        pub(crate) fn down() -> Self {
            Self::after_writes(0, true)
        }

        /// The first `allowed` writes succeed, then every write fails.
        pub(crate) fn after_writes(allowed: usize, reads_fail: bool) -> Self {
            Self {
                inner: ObjectStoreVault::new_in_memory(),
                allowed: AtomicUsize::new(allowed),
                reads_fail,
            }
        }

        fn write(&self) -> Result<(), StorageError> {
            let allowed = self
                .allowed
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
            allowed
                .map(|_| ())
                .map_err(|_| StorageError::Unavailable("simulated outage".into()))
        }

        fn read(&self) -> Result<(), StorageError> {
            if self.reads_fail {
                Err(StorageError::Unavailable("simulated outage".into()))
            } else {
                Ok(())
            }
        }

        /// Let writes through again.
        pub(crate) fn recover(&self) {
            self.allowed.store(usize::MAX, Ordering::SeqCst);
        }

        /// From now on, the next `writes` writes succeed and then every
        /// write fails.
        pub(crate) fn fail_after(&self, writes: usize) {
            self.allowed.store(writes, Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl VaultStore for FailingVault {
        async fn put(&self, path: &VaultPath, bytes: Bytes) -> Result<(), StorageError> {
            self.write()?;
            self.inner.put(path, bytes).await
        }
        async fn put_if_absent(&self, path: &VaultPath, bytes: Bytes) -> Result<(), StorageError> {
            self.write()?;
            self.inner.put_if_absent(path, bytes).await
        }
        async fn put_if_unchanged(
            &self,
            path: &VaultPath,
            bytes: Bytes,
            version: &ObjectVersion,
        ) -> Result<(), StorageError> {
            self.write()?;
            self.inner.put_if_unchanged(path, bytes, version).await
        }
        async fn get(&self, path: &VaultPath) -> Result<Bytes, StorageError> {
            self.read()?;
            self.inner.get(path).await
        }
        async fn get_versioned(&self, path: &VaultPath) -> Result<VersionedObject, StorageError> {
            self.read()?;
            self.inner.get_versioned(path).await
        }
        async fn delete(&self, path: &VaultPath) -> Result<(), StorageError> {
            self.write()?;
            self.inner.delete(path).await
        }
        async fn list(&self, prefix: &VaultPath) -> Result<Vec<VaultPath>, StorageError> {
            self.read()?;
            self.inner.list(prefix).await
        }
        async fn list_entries(&self, prefix: &VaultPath) -> Result<Vec<VaultEntry>, StorageError> {
            self.read()?;
            self.inner.list_entries(prefix).await
        }
        async fn usage(&self, prefix: &VaultPath) -> Result<StorageUsage, StorageError> {
            self.read()?;
            self.inner.usage(prefix).await
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use platform_storage::ObjectStoreVault;

    use super::testing::FailingVault;
    use super::*;

    fn memory() -> Arc<dyn VaultStore> {
        Arc::new(ObjectStoreVault::new_in_memory())
    }

    async fn schema_of(vault: &dyn VaultStore) -> serde_json::Value {
        let bytes = vault
            .get(&TenantPaths::registry_schema())
            .await
            .expect("the schema record");
        serde_json::from_slice(&bytes).expect("JSON")
    }

    #[tokio::test]
    async fn a_new_store_gets_the_schema_version_and_opens_again() {
        let vault = memory();
        RegistryStore::open(vault.clone()).await.expect("open");
        assert_eq!(schema_of(&*vault).await, serde_json::json!({ "schema": 1 }));
        RegistryStore::open(vault.clone())
            .await
            .expect("a store at this version opens");
        assert_eq!(schema_of(&*vault).await, serde_json::json!({ "schema": 1 }));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn instances_opening_a_new_store_at_once_all_open_it() {
        let vault = memory();
        let mut opens = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let vault = vault.clone();
            opens.spawn(async move { RegistryStore::open(vault).await.map(|_| ()) });
        }
        while let Some(opened) = opens.join_next().await {
            opened.expect("task").expect("every instance opens");
        }
        assert_eq!(schema_of(&*vault).await, serde_json::json!({ "schema": 1 }));
    }

    #[tokio::test]
    async fn a_newer_store_is_refused_naming_both_versions() {
        let vault = memory();
        vault
            .put(
                &TenantPaths::registry_schema(),
                Bytes::from_static(br#"{"schema":2}"#),
            )
            .await
            .expect("seed");
        let refused = RegistryStore::open(vault).await.err().expect("refused");
        assert!(
            matches!(
                refused,
                OpenError::Newer {
                    stored: 2,
                    supported: 1
                }
            ),
            "{refused:?}"
        );
        let shown = refused.to_string();
        assert!(shown.contains('2') && shown.contains('1'), "{shown}");
    }

    #[tokio::test]
    async fn an_unreadable_schema_record_is_refused() {
        for bad in [
            &b"not json"[..],
            br#"{}"#,
            br#"{"schema":0}"#,
            br#"{"schema":-1}"#,
            br#"{"schema":1.5}"#,
            br#"{"schema":"1"}"#,
            br#"{"schema":1,"extra":true}"#,
            br#"[1]"#,
        ] {
            let vault = memory();
            vault
                .put(&TenantPaths::registry_schema(), Bytes::copy_from_slice(bad))
                .await
                .expect("seed");
            let refused = RegistryStore::open(vault).await.err();
            assert!(
                matches!(refused, Some(OpenError::Unreadable)),
                "{}: {refused:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[tokio::test]
    async fn an_unreachable_store_is_refused() {
        let refused = RegistryStore::open(Arc::new(FailingVault::down()))
            .await
            .err();
        assert!(
            matches!(refused, Some(OpenError::Unreachable(_))),
            "{refused:?}"
        );
        // Reads work but the first write fails: a new store cannot be made.
        let refused = RegistryStore::open(Arc::new(FailingVault::after_writes(0, false)))
            .await
            .err();
        assert!(
            matches!(refused, Some(OpenError::Unreachable(_))),
            "{refused:?}"
        );
    }

    #[test]
    fn stored_forms_read_only_this_schema_version() {
        #[derive(Debug, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Form {
            #[allow(dead_code)]
            schema: Schema,
        }
        assert!(serde_json::from_str::<Form>(r#"{"schema":1}"#).is_ok());
        for other in [
            r#"{"schema":0}"#,
            r#"{"schema":2}"#,
            r#"{"schema":"1"}"#,
            r#"{}"#,
        ] {
            assert!(serde_json::from_str::<Form>(other).is_err(), "{other}");
        }
        assert_eq!(serde_json::to_string(&Schema).expect("serialize"), "1");
    }

    #[tokio::test]
    async fn an_update_reads_again_after_a_lost_race_and_applies_once() {
        #[derive(Serialize, Deserialize)]
        struct Counter {
            n: u64,
        }
        let store = RegistryStore::open(memory()).await.expect("open");
        let path = TenantPaths::registry_tenant(platform_core::TenantId::generate());
        assert!(
            store
                .create(&path, &Counter { n: 0 })
                .await
                .expect("create")
        );
        assert!(
            !store
                .create(&path, &Counter { n: 9 })
                .await
                .expect("create"),
            "a second create finds the first"
        );

        // The first attempt's write loses to one made after its read, so the
        // step runs again on the new value.
        let mut seen = Vec::new();
        let sneak = store.clone();
        let sneak_path = path.clone();
        let answer = store
            .update(&path, |counter: Counter| {
                seen.push(counter.n);
                if seen.len() == 1 {
                    let (sneak, sneak_path) = (sneak.clone(), sneak_path.clone());
                    // Runs on another thread so this step stays synchronous.
                    std::thread::spawn(move || {
                        let runtime = tokio::runtime::Builder::new_current_thread()
                            .build()
                            .expect("runtime");
                        runtime.block_on(async move {
                            sneak
                                .update(&sneak_path, |c: Counter| {
                                    Ok(Change::Write(Counter { n: c.n + 10 }, ()))
                                })
                                .await
                                .expect("sneak in")
                        })
                    })
                    .join()
                    .expect("thread");
                }
                Ok(Change::Write(Counter { n: counter.n + 1 }, counter.n + 1))
            })
            .await
            .expect("update");
        assert_eq!(seen, vec![0, 10], "the step ran again on the new value");
        assert_eq!(answer, Some(11));
        let (stored, _) = store
            .read::<Counter>(&path)
            .await
            .expect("read")
            .expect("record");
        assert_eq!(stored.n, 11, "both writes applied, each once");

        let missing = TenantPaths::registry_tenant(platform_core::TenantId::generate());
        let none = store
            .update(&missing, |c: Counter| Ok(Change::Write(c, ())))
            .await
            .expect("update");
        assert!(none.is_none(), "no record, nothing written");
        assert!(
            store
                .read::<Counter>(&missing)
                .await
                .expect("read")
                .is_none()
        );
    }

    #[tokio::test]
    async fn unreadable_records_are_unavailable_never_absent() {
        #[derive(Debug, Serialize, Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Form {
            schema: Schema,
            n: u64,
        }
        let store = RegistryStore::open(memory()).await.expect("open");
        let mut distinct = HashSet::new();
        for (i, bad) in [
            r#"not json"#,
            r#"{"schema":2,"n":1}"#,
            r#"{"schema":1,"n":1,"more":0}"#,
            r#"{"schema":1,"n":-1}"#,
            r#"{"schema":1,"n":1.0}"#,
            r#"{"schema":1,"n":1e3}"#,
            r#"{"schema":1,"n":18446744073709551616}"#,
            r#"{"schema":1}"#,
            r#"[1,1]"#,
        ]
        .into_iter()
        .enumerate()
        {
            let path = TenantPaths::registry_tenant(platform_core::TenantId::generate());
            assert!(distinct.insert(path.clone()));
            store
                .vault
                .put(&path, Bytes::copy_from_slice(bad.as_bytes()))
                .await
                .expect("seed");
            assert!(
                store.read::<Form>(&path).await.is_err(),
                "case {i}: {bad} was read"
            );
            assert!(
                store
                    .update(&path, |f: Form| Ok(Change::Write(f, ())))
                    .await
                    .is_err(),
                "case {i}: {bad} was updated"
            );
        }
        let max = TenantPaths::registry_tenant(platform_core::TenantId::generate());
        store
            .vault
            .put(
                &max,
                Bytes::from_static(br#"{"schema":1,"n":18446744073709551615}"#),
            )
            .await
            .expect("seed");
        let (form, _) = store.read::<Form>(&max).await.expect("read").expect("form");
        assert_eq!(form.n, u64::MAX, "every u64 reads back exactly");
    }

    #[tokio::test]
    async fn a_store_failure_is_unavailable() {
        let vault = Arc::new(FailingVault::after_writes(1, false));
        let store = RegistryStore::open(vault.clone()).await.expect("open");
        let path = TenantPaths::registry_tenant(platform_core::TenantId::generate());
        assert!(store.create(&path, &1u64).await.is_err(), "write refused");
        let down = RegistryStore {
            vault: Arc::new(FailingVault::down()),
        };
        assert!(down.read::<u64>(&path).await.is_err());
        assert!(down.list(&TenantPaths::registry_tenants()).await.is_err());
        assert!(down.claim(&path, 1u64).await.is_err());
    }
}
