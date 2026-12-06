//! Research datasets as complete, versioned snapshots (ADR 0003).
//!
//! A snapshot's sealed objects are written under a new [`SnapshotVersion`],
//! then its plaintext [`SnapshotRecord`], then a sealed manifest listing the
//! objects. Queries read only the newest snapshot that has a manifest, so a
//! write that stops partway changes nothing they see, and repeated writes
//! never stack copies of the same rows. The record and the manifest are
//! written create-only, so a version keeps the first record stored for it
//! and commits once. After the commit, everything the new snapshot does not
//! list is deleted.
//!
//! Two writers share the layout: [`SnapshotWriter`] seals a connector
//! sync's Parquet in the enclave, and [`crate::upload::commit_upload`]
//! stores what a steward's browser already sealed (ADR 0012). Which one
//! wrote a dataset follows from its slug ([`DatasetKind`]), and fixes the
//! `info` string its objects open under ([`object_info`]).
//!
//! Readers find the current snapshot from manifest paths alone, without
//! opening anything: [`holds`] for one dataset, and [`held_datasets`] and
//! [`held_dataset`] for a tenant's datasets, decide it with one function,
//! and [`read_record`] reads a snapshot's plaintext record.
//!
//! A steward deletes a dataset by recording its deletion first
//! ([`record_deletion`]), then deleting what is stored under it
//! ([`Deletion::delete_stored`]). The marker stays: from the moment it is
//! written the tenant no longer holds the dataset, neither writer commits a
//! snapshot of it, and a research query reads none
//! ([`deletion_recorded`]). A deletion that stops partway, or ciphertext a
//! writer stored after it, is listed as unfinished
//! ([`TenantDatasets::unfinished_deletions`]) until a repeat finishes it.
//!
//! The manifest is sealed to the tenant and bound to tenant, dataset and
//! version, so it cannot be moved between them. HPKE seals to a public key,
//! so this binds but does not authenticate: an operator holding the
//! tenant's public key can still forge a whole snapshot, as with any
//! connector object (`docs/THREAT_MODEL.md`).

use std::collections::{BTreeMap, HashMap, HashSet};

use bytes::Bytes;
use platform_core::{
    ConnectorSlug, DatasetKind, DeclaredSchema, ObjectId, SnapshotVersion, TenantId,
};
use platform_crypto::{EnvelopeSuite, TenantPublicKey, hpke_seal_to_tenant};
use platform_storage::{
    SnapshotRecord, StorageError, TenantPaths, VaultEntry, VaultPath, VaultStore,
};
use platform_telemetry::{AuditKind, security_audit_event};
use serde::{Deserialize, Serialize};

use crate::pipeline::{PipelineError, WrittenObject, envelope_info};

/// What a manifest commits: the objects of one snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotManifest {
    pub version: SnapshotVersion,
    pub objects: Vec<ObjectId>,
}

/// HPKE `info` binding for a snapshot manifest sealed under `suite`
/// ([`platform_crypto::info::snapshot_manifest`]), for both dataset kinds.
pub fn manifest_info(
    suite: EnvelopeSuite,
    tenant: &TenantId,
    slug: &ConnectorSlug,
    version: &SnapshotVersion,
) -> Vec<u8> {
    platform_crypto::info::snapshot_manifest(suite, tenant, slug, version)
}

/// HPKE `info` binding for one object of `slug`'s snapshots sealed under
/// `suite`: a connector's objects are sealed under
/// [`platform_crypto::info::connector_object`], an upload's under
/// [`platform_crypto::info::steward_upload`].
pub fn object_info(
    suite: EnvelopeSuite,
    tenant: &TenantId,
    slug: &ConnectorSlug,
    object: &ObjectId,
) -> Vec<u8> {
    match slug.kind() {
        DatasetKind::Connector => envelope_info(suite, tenant, slug, object),
        DatasetKind::Upload => platform_crypto::info::steward_upload(suite, tenant, slug, object),
    }
}

/// The newest committed snapshot of `tenant`'s `slug` among `paths`: the
/// newest version with a manifest there, and that manifest's path. Paths
/// that are not one of its manifests are ignored. [`newest_manifest`] (and
/// through it [`holds`]), [`held_datasets`] and [`held_dataset`] all decide
/// with this, so the dataset listing and "holds" cannot disagree.
fn newest_committed<'a>(
    tenant: TenantId,
    slug: &ConnectorSlug,
    paths: impl IntoIterator<Item = &'a VaultPath>,
) -> Option<(SnapshotVersion, &'a VaultPath)> {
    paths
        .into_iter()
        .filter_map(|path| {
            TenantPaths::connector_manifest_version(tenant, slug, path).map(|v| (v, path))
        })
        .max_by(|a, b| a.0.cmp(&b.0))
}

/// The newest committed snapshot of `tenant`'s `slug`: its version and the
/// path of its manifest, found from the manifest paths alone (nothing is
/// opened). `None` if no snapshot was ever committed.
pub async fn newest_manifest(
    vault: &dyn VaultStore,
    tenant: TenantId,
    slug: &ConnectorSlug,
) -> Result<Option<(SnapshotVersion, VaultPath)>, StorageError> {
    let manifests = vault
        .list(&TenantPaths::connector_manifests_prefix(tenant, slug))
        .await?;
    Ok(newest_committed(tenant, slug, &manifests).map(|(version, path)| (version, path.clone())))
}

/// Whether `tenant` holds the dataset `slug`: it has a committed snapshot,
/// and its deletion is not recorded. This is the one definition of "holds"
/// (publishing a listing refuses a dataset the steward does not hold, and
/// [`held_datasets`] lists exactly the datasets held). A storage failure is
/// an error, never `false`.
pub async fn holds(
    vault: &dyn VaultStore,
    tenant: TenantId,
    slug: &ConnectorSlug,
) -> Result<bool, StorageError> {
    if deletion_recorded(vault, tenant, slug).await? {
        return Ok(false);
    }
    Ok(newest_manifest(vault, tenant, slug).await?.is_some())
}

/// Whether `tenant`'s steward deleted its dataset `slug`
/// ([`record_deletion`]): then the tenant no longer holds it, neither
/// writer commits a snapshot of it, and a research query refuses it. A
/// storage failure is an error, never `false`.
pub async fn deletion_recorded(
    vault: &dyn VaultStore,
    tenant: TenantId,
    slug: &ConnectorSlug,
) -> Result<bool, StorageError> {
    match vault
        .get(&TenantPaths::dataset_deletion(tenant, slug))
        .await
    {
        Ok(_) => Ok(true),
        Err(StorageError::NotFound) => Ok(false),
        Err(err) => Err(err),
    }
}

/// Records that `tenant`'s steward deletes its dataset `slug`: an empty
/// marker outside the dataset's prefix, written before anything is deleted
/// and never removed. Writing it again changes nothing, so a deletion that
/// stopped partway records it again and carries on. The [`Deletion`] it
/// returns deletes what is stored.
pub async fn record_deletion(
    vault: &dyn VaultStore,
    tenant: TenantId,
    slug: &ConnectorSlug,
) -> Result<Deletion, StorageError> {
    vault
        .put(&TenantPaths::dataset_deletion(tenant, slug), Bytes::new())
        .await?;
    Ok(Deletion {
        tenant,
        slug: slug.clone(),
    })
}

/// A dataset whose deletion is recorded, so one no research query reads
/// and neither writer commits to any more: only [`record_deletion`] makes
/// one, so nothing is deleted before the marker exists.
#[derive(Debug)]
pub struct Deletion {
    tenant: TenantId,
    slug: ConnectorSlug,
}

/// What [`Deletion::delete_stored`] deleted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeletedObjects {
    /// Snapshot manifests.
    pub manifests: usize,
    /// Everything else that was stored under the dataset's prefix: its
    /// snapshots' objects and their plaintext records.
    pub objects: usize,
}

impl Deletion {
    /// The deleted dataset.
    pub fn slug(&self) -> &ConnectorSlug {
        &self.slug
    }

    /// Deletes everything stored under the dataset's prefix. Every manifest
    /// goes first, oldest to newest, as pruning removes superseded ones: a
    /// snapshot leaves the read path before its objects go, the current
    /// snapshot is the last to leave it, and no older one becomes current
    /// meanwhile. Then every other object under the prefix goes, the
    /// snapshots' objects and records included. Stops at the first failed
    /// delete; a repeat finishes the job, since an object another call
    /// deleted first is not an error.
    pub async fn delete_stored(
        &self,
        vault: &dyn VaultStore,
    ) -> Result<DeletedObjects, StorageError> {
        let (tenant, slug) = (self.tenant, &self.slug);
        let mut deleted = DeletedObjects::default();
        let mut manifests: Vec<(SnapshotVersion, VaultPath)> = vault
            .list(&TenantPaths::connector_manifests_prefix(tenant, slug))
            .await?
            .into_iter()
            .filter_map(|path| {
                TenantPaths::connector_manifest_version(tenant, slug, &path)
                    .map(|version| (version, path))
            })
            .collect();
        manifests.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, path) in &manifests {
            if delete_if_present(vault, path).await? {
                deleted.manifests += 1;
            }
        }
        for path in vault
            .list(&TenantPaths::connector_prefix(tenant, slug))
            .await?
        {
            if delete_if_present(vault, &path).await? {
                deleted.objects += 1;
            }
        }
        Ok(deleted)
    }
}

/// Deletes `path`; `false` if another call deleted it first.
async fn delete_if_present(vault: &dyn VaultStore, path: &VaultPath) -> Result<bool, StorageError> {
    match vault.delete(path).await {
        Ok(()) => Ok(true),
        Err(StorageError::NotFound) => Ok(false),
        Err(err) => Err(err),
    }
}

/// One object stored under a dataset's current snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredObject {
    pub object: ObjectId,
    /// Its size as stored: the sealed envelope's length.
    pub ciphertext_bytes: u64,
}

/// A dataset its tenant holds, as storage describes it: nothing is opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldDataset {
    pub slug: ConnectorSlug,
    /// The current snapshot: the newest committed one.
    pub version: SnapshotVersion,
    /// The objects stored at the current snapshot's version, by id. The
    /// manifest is sealed, so these are the objects stored there, not the
    /// ones it lists. The commit's pruning makes them the same, except for
    /// an object stored at the version after the commit or one whose
    /// deletion failed (both unlisted), or a listed object that is missing,
    /// on which queries fail closed (ADR 0012). Objects of superseded
    /// snapshots and of writes not yet committed are left out.
    pub objects: Vec<StoredObject>,
}

/// The dataset `slug` of `tenant` as `entries`, the listed paths under it,
/// describe it: its newest committed snapshot and the objects stored at
/// that version. `None` if no snapshot is committed. [`held_datasets`] and
/// [`held_dataset`] both describe a dataset with this.
fn describe_held(
    tenant: TenantId,
    slug: ConnectorSlug,
    entries: &[VaultEntry],
) -> Option<HeldDataset> {
    let (version, _) = newest_committed(tenant, &slug, entries.iter().map(|entry| &entry.path))?;
    let mut objects: Vec<StoredObject> = entries
        .iter()
        .filter_map(|entry| {
            let (at, object) =
                TenantPaths::connector_snapshot_object_parts(tenant, &slug, &entry.path)?;
            (at == version).then_some(StoredObject {
                object,
                ciphertext_bytes: entry.size,
            })
        })
        .collect();
    objects.sort_by_key(|stored| stored.object);
    Some(HeldDataset {
        slug,
        version,
        objects,
    })
}

/// A tenant's research datasets as storage describes them
/// ([`tenant_datasets`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantDatasets {
    /// Every dataset the tenant holds, by slug.
    pub held: Vec<HeldDataset>,
    /// Every dataset whose deletion is recorded but which still has
    /// something stored under it, by slug: a deletion that stopped partway,
    /// or one a writer stored to after it finished. Repeating the deletion
    /// finishes it.
    pub unfinished_deletions: Vec<ConnectorSlug>,
}

/// Every dataset `tenant` holds, connectors' and uploads' alike, and every
/// deletion of one that is unfinished, by slug, from one listing of the
/// tenant's datasets and one of its deletion markers (nothing is opened). A
/// dataset is held exactly when [`holds`] is true for it: both decide with
/// the same function on the same manifest paths and markers. A storage
/// failure is an error, never an empty list.
///
/// That listing returns every path under the tenant's datasets, superseded
/// snapshots that pruning has not removed yet included, so nothing here
/// bounds it: a caller's cap bounds only what it returns and reads next,
/// as with the drive listing (v1 has no pagination).
pub async fn tenant_datasets(
    vault: &dyn VaultStore,
    tenant: TenantId,
) -> Result<TenantDatasets, StorageError> {
    let deleted: HashSet<ConnectorSlug> = vault
        .list(&TenantPaths::dataset_deletions(tenant))
        .await?
        .iter()
        .filter_map(|path| TenantPaths::dataset_deletion_of(tenant, path))
        .collect();
    let mut by_dataset: HashMap<ConnectorSlug, Vec<VaultEntry>> = HashMap::new();
    for entry in vault
        .list_entries(&TenantPaths::connectors_root(tenant))
        .await?
    {
        if let Some(slug) = TenantPaths::connector_of(tenant, &entry.path) {
            by_dataset.entry(slug).or_default().push(entry);
        }
    }
    let mut held = Vec::new();
    let mut unfinished_deletions = Vec::new();
    for (slug, entries) in by_dataset {
        // Every slug here has something stored under it.
        if deleted.contains(&slug) {
            unfinished_deletions.push(slug);
        } else if let Some(dataset) = describe_held(tenant, slug, &entries) {
            held.push(dataset);
        }
    }
    held.sort_by(|a, b| a.slug.as_str().cmp(b.slug.as_str()));
    unfinished_deletions.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    Ok(TenantDatasets {
        held,
        unfinished_deletions,
    })
}

/// Every dataset `tenant` holds, by slug ([`tenant_datasets`]).
pub async fn held_datasets(
    vault: &dyn VaultStore,
    tenant: TenantId,
) -> Result<Vec<HeldDataset>, StorageError> {
    Ok(tenant_datasets(vault, tenant).await?.held)
}

/// The dataset `slug` of `tenant` as storage describes it now, from its
/// deletion marker and one listing of its own paths, the same way
/// [`tenant_datasets`] describes each dataset. `None` if `tenant` does not
/// hold it.
pub async fn held_dataset(
    vault: &dyn VaultStore,
    tenant: TenantId,
    slug: &ConnectorSlug,
) -> Result<Option<HeldDataset>, StorageError> {
    if deletion_recorded(vault, tenant, slug).await? {
        return Ok(None);
    }
    let entries = vault
        .list_entries(&TenantPaths::connector_prefix(tenant, slug))
        .await?;
    Ok(describe_held(tenant, slug.clone(), &entries))
}

/// What a valid record says: the snapshot's envelope suite and, for an
/// upload, the row cap and schema the steward declared (`None` for a
/// connector's snapshot).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownRecord {
    pub suite: EnvelopeSuite,
    pub row_cap: Option<u64>,
    pub schema: Option<DeclaredSchema>,
}

/// What a snapshot's plaintext record says, read without opening anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recorded {
    /// A valid record (ADR 0012): well formed, written for this snapshot,
    /// and naming a suite this build reads.
    Known(KnownRecord),
    /// A record that is malformed, written for another snapshot, or names a
    /// suite this build does not read. A query refuses the snapshot.
    Unreadable,
    /// No record at this version: a newer commit pruned it, or it was never
    /// written. A query refuses the snapshot if it is still the current one.
    Missing,
}

impl Recorded {
    /// What a valid record says.
    pub fn known(self) -> Option<KnownRecord> {
        match self {
            Self::Known(record) => Some(record),
            Self::Unreadable | Self::Missing => None,
        }
    }
}

/// What the record of `tenant`'s snapshot `version` of `slug` says. Reads
/// only the record; a storage failure is an error.
pub async fn read_record(
    vault: &dyn VaultStore,
    tenant: TenantId,
    slug: &ConnectorSlug,
    version: &SnapshotVersion,
) -> Result<Recorded, StorageError> {
    match vault
        .get(&TenantPaths::connector_record(tenant, slug, version))
        .await
    {
        Ok(bytes) => Ok(SnapshotRecord::parse(&bytes, version)
            .ok()
            .and_then(|record| {
                Some(KnownRecord {
                    suite: EnvelopeSuite::from_id(&record.suite).ok()?,
                    row_cap: record.row_cap,
                    schema: record.schema,
                })
            })
            .map_or(Recorded::Unreadable, Recorded::Known)),
        Err(StorageError::NotFound) => Ok(Recorded::Missing),
        Err(err) => Err(err),
    }
}

/// Writes one connector snapshot. Nothing it writes is visible to queries
/// until [`commit`](Self::commit) stores the manifest. It refuses a slug in
/// the upload namespace: those datasets are written only by uploads.
pub struct SnapshotWriter<'a> {
    vault: &'a dyn VaultStore,
    tenant: TenantId,
    key: &'a TenantPublicKey,
    slug: ConnectorSlug,
    version: SnapshotVersion,
    objects: Vec<ObjectId>,
}

impl<'a> SnapshotWriter<'a> {
    pub fn begin(
        vault: &'a dyn VaultStore,
        tenant: TenantId,
        key: &'a TenantPublicKey,
        slug: ConnectorSlug,
    ) -> Self {
        Self {
            vault,
            tenant,
            key,
            slug,
            version: SnapshotVersion::generate(),
            objects: Vec::new(),
        }
    }

    pub fn version(&self) -> &SnapshotVersion {
        &self.version
    }

    fn connector_only(&self) -> Result<(), PipelineError> {
        match self.slug.kind() {
            DatasetKind::Connector => Ok(()),
            DatasetKind::Upload => Err(PipelineError::UploadNamespace),
        }
    }

    /// Seal one dataset's Parquet into the snapshot.
    pub async fn put(
        &mut self,
        dataset: &str,
        parquet: &[u8],
    ) -> Result<WrittenObject, PipelineError> {
        self.connector_only()?;
        let object = ObjectId::generate();
        let info = envelope_info(self.key.suite(), &self.tenant, &self.slug, &object);
        let envelope =
            hpke_seal_to_tenant(self.key, &info, parquet).map_err(|_| PipelineError::Seal)?;
        let ciphertext_bytes = envelope.len();
        let path =
            TenantPaths::connector_snapshot_object(self.tenant, &self.slug, &self.version, object);
        self.vault
            .put(&path, envelope.into())
            .await
            .map_err(|e| PipelineError::Storage(e.to_string()))?;
        self.objects.push(object);
        Ok(WrittenObject {
            dataset: dataset.to_owned(),
            object,
            path: path.as_str().to_owned(),
            ciphertext_bytes,
        })
    }

    /// Store the record and then the manifest, which makes this the
    /// snapshot queries read, then delete superseded snapshots.
    pub async fn commit(self) -> Result<SnapshotVersion, PipelineError> {
        self.connector_only()?;
        let manifest = SnapshotManifest {
            version: self.version.clone(),
            objects: self.objects,
        };
        let plaintext = serde_json::to_vec(&manifest).map_err(|_| PipelineError::Seal)?;
        let info = manifest_info(self.key.suite(), &self.tenant, &self.slug, &self.version);
        let envelope =
            hpke_seal_to_tenant(self.key, &info, &plaintext).map_err(|_| PipelineError::Seal)?;
        let record = SnapshotRecord {
            version: self.version.clone(),
            suite: self.key.suite().id().to_owned(),
            row_cap: None,
            schema: None,
        };
        match commit_snapshot(
            self.vault,
            self.tenant,
            &self.slug,
            &record,
            envelope.into(),
            &manifest.objects,
        )
        .await
        {
            Ok(()) => Ok(self.version),
            Err(CommitError::Deleted) => {
                security_audit_event(
                    AuditKind::ConnectorSync,
                    Some(self.tenant),
                    "denied",
                    &format!(
                        "connector={} snapshot={} reason=dataset_deleted",
                        self.slug, self.version
                    ),
                );
                Err(PipelineError::DatasetDeleted)
            }
            Err(CommitError::Storage(err)) => Err(PipelineError::Storage(err.to_string())),
        }
    }
}

/// Why [`commit_snapshot`] committed nothing.
#[derive(Debug, thiserror::Error)]
pub(crate) enum CommitError {
    /// The dataset's deletion is recorded ([`record_deletion`]).
    #[error("the dataset was deleted")]
    Deleted,
    #[error(transparent)]
    Storage(#[from] StorageError),
}

/// The audit kind and the detail label for `slug`'s snapshot events: a
/// connector's are part of its sync, an upload's are vault writes.
fn audit_labels(slug: &ConnectorSlug) -> (AuditKind, &'static str) {
    match slug.kind() {
        DatasetKind::Connector => (AuditKind::ConnectorSync, "connector"),
        DatasetKind::Upload => (AuditKind::DataAccess, "dataset"),
    }
}

/// Commit a snapshot whose `objects` are already stored: write its
/// plaintext `record`, then the sealed `manifest` (the commit), then prune
/// what the snapshot does not list. Shared by both writers, so the order
/// cannot drift.
///
/// Both writes are create-only. A record already stored at the version is
/// kept if it equals `record`: an earlier attempt at the version stored it
/// and stopped before its manifest, and this is its retry. If the stored
/// record differs, or the version is already committed, this fails with
/// [`StorageError::AlreadyExists`] and prunes nothing, so a second write at
/// one version replaces neither the snapshot nor its record, and deletes
/// none of its objects.
///
/// A dataset whose deletion is recorded is not committed
/// ([`CommitError::Deleted`]): the marker is checked just before the
/// manifest is written. A deletion recorded after that check, by another
/// process, deletes the snapshot this commits, or lists it as an
/// unfinished deletion until a repeat does; either way no research query
/// reads it.
pub(crate) async fn commit_snapshot(
    vault: &dyn VaultStore,
    tenant: TenantId,
    slug: &ConnectorSlug,
    record: &SnapshotRecord,
    manifest: Bytes,
    objects: &[ObjectId],
) -> Result<(), CommitError> {
    let version = &record.version;
    write_record(vault, tenant, slug, record).await?;
    if deletion_recorded(vault, tenant, slug).await? {
        return Err(CommitError::Deleted);
    }
    vault
        .put_if_absent(
            &TenantPaths::connector_manifest(tenant, slug, version),
            manifest,
        )
        .await?;
    let (kind, label) = audit_labels(slug);
    security_audit_event(
        kind,
        Some(tenant),
        "committed",
        &format!(
            "{label}={slug} snapshot={version} objects={}",
            objects.len()
        ),
    );
    prune_superseded(vault, tenant, slug, version, objects).await;
    Ok(())
}

/// Store `record` create-only, or keep the record already stored at its
/// version if that one is equal. A stored record that differs, cannot be
/// parsed, or is gone again (a newer commit pruned it) fails with
/// [`StorageError::AlreadyExists`].
async fn write_record(
    vault: &dyn VaultStore,
    tenant: TenantId,
    slug: &ConnectorSlug,
    record: &SnapshotRecord,
) -> Result<(), StorageError> {
    let path = TenantPaths::connector_record(tenant, slug, &record.version);
    match vault.put_if_absent(&path, record.to_bytes()).await {
        Err(StorageError::AlreadyExists) => {}
        written => return written,
    }
    match vault.get(&path).await {
        Ok(stored)
            if SnapshotRecord::parse(&stored, &record.version)
                .is_ok_and(|stored| stored == *record) =>
        {
            Ok(())
        }
        Ok(_) | Err(StorageError::NotFound) => Err(StorageError::AlreadyExists),
        Err(err) => Err(err),
    }
}

/// Delete everything outside the `current` snapshot, whose objects are
/// `current_objects`. Older manifests go first, so an old snapshot leaves
/// the read path before its objects go. Then older objects and records go,
/// including those of writes that never committed, and so do objects at
/// `current` that it does not list: an earlier attempt at the same version
/// left them when it stopped before its manifest. Newer versions may be in
/// progress and are left alone. Failures leave stale objects behind, which
/// queries never read; the next commit retries.
pub async fn prune_superseded(
    vault: &dyn VaultStore,
    tenant: TenantId,
    slug: &ConnectorSlug,
    current: &SnapshotVersion,
    current_objects: &[ObjectId],
) {
    let (kind, label) = audit_labels(slug);
    let mut failed = false;
    match vault
        .list(&TenantPaths::connector_manifests_prefix(tenant, slug))
        .await
    {
        Ok(paths) => {
            for path in paths {
                let stale = TenantPaths::connector_manifest_version(tenant, slug, &path)
                    .is_some_and(|version| version < *current);
                if stale && vault.delete(&path).await.is_err() {
                    failed = true;
                }
            }
        }
        Err(_) => failed = true,
    }

    // Objects pruned per superseded version, and at `current` those it does
    // not list.
    let mut pruned: BTreeMap<SnapshotVersion, usize> = BTreeMap::new();
    let mut uncommitted = 0usize;
    match vault
        .list(&TenantPaths::connector_snapshots_prefix(tenant, slug))
        .await
    {
        Ok(paths) => {
            for path in paths {
                let Some((version, object)) =
                    TenantPaths::connector_snapshot_object_parts(tenant, slug, &path)
                else {
                    continue;
                };
                let superseded = version < *current;
                let unlisted = version == *current && !current_objects.contains(&object);
                if !superseded && !unlisted {
                    continue;
                }
                if vault.delete(&path).await.is_err() {
                    failed = true;
                } else if superseded {
                    *pruned.entry(version).or_default() += 1;
                } else {
                    uncommitted += 1;
                }
            }
        }
        Err(_) => failed = true,
    }
    match vault
        .list(&TenantPaths::connector_records_prefix(tenant, slug))
        .await
    {
        Ok(paths) => {
            for path in paths {
                let Some(version) = TenantPaths::connector_record_version(tenant, slug, &path)
                else {
                    continue;
                };
                if version >= *current {
                    continue;
                }
                if vault.delete(&path).await.is_ok() {
                    pruned.entry(version).or_default();
                } else {
                    failed = true;
                }
            }
        }
        Err(_) => failed = true,
    }

    for (version, objects) in pruned {
        security_audit_event(
            kind,
            Some(tenant),
            "pruned",
            &format!("{label}={slug} superseded_snapshot={version} objects={objects}"),
        );
    }
    if uncommitted > 0 {
        security_audit_event(
            kind,
            Some(tenant),
            "pruned",
            &format!("{label}={slug} snapshot={current} uncommitted_objects={uncommitted}"),
        );
    }
    if failed {
        security_audit_event(
            kind,
            Some(tenant),
            "prune_failed",
            &format!("{label}={slug} stale snapshots remain; queries read only the newest"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use platform_crypto::TenantKeypair;
    use platform_storage::{ObjectStoreVault, StorageUsage, VaultEntry};

    fn slug(raw: &str) -> ConnectorSlug {
        ConnectorSlug::new(raw).expect("slug")
    }

    #[test]
    fn objects_open_under_the_info_of_their_dataset_kind() {
        let tenant = TenantId::generate();
        let object = ObjectId::generate();
        let connector = slug("quickbooks");
        let upload = slug("upload_cohorts");
        for suite in [EnvelopeSuite::Hpk1, EnvelopeSuite::Hpk2] {
            assert_eq!(
                object_info(suite, &tenant, &connector, &object),
                platform_crypto::info::connector_object(suite, tenant, &connector, object)
            );
            assert_eq!(
                object_info(suite, &tenant, &upload, &object),
                platform_crypto::info::steward_upload(suite, tenant, &upload, object)
            );
        }
    }

    #[tokio::test]
    async fn connector_writer_refuses_the_upload_namespace() {
        let vault = ObjectStoreVault::new_in_memory();
        let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
        let key = keypair.public_key();
        let tenant = TenantId::generate();
        let mut writer = SnapshotWriter::begin(&vault, tenant, &key, slug("upload_cohorts"));
        assert!(matches!(
            writer.put("rows", b"parquet").await,
            Err(PipelineError::UploadNamespace)
        ));
        assert!(matches!(
            writer.commit().await,
            Err(PipelineError::UploadNamespace)
        ));
        let stored = vault
            .list(&TenantPaths::tenant_root(tenant))
            .await
            .expect("list");
        assert!(stored.is_empty(), "nothing may be written: {stored:?}");
    }

    #[tokio::test]
    async fn a_commit_writes_a_record_and_holds_follows_the_manifest() {
        let vault = ObjectStoreVault::new_in_memory();
        // Not the current suite: the record names the suite the key seals
        // under.
        let keypair = TenantKeypair::generate(EnvelopeSuite::Hpk1);
        let key = keypair.public_key();
        let tenant = TenantId::generate();
        let health = slug("health");
        assert!(!holds(&vault, tenant, &health).await.expect("holds"));

        let mut writer = SnapshotWriter::begin(&vault, tenant, &key, health.clone());
        writer.put("rows", b"parquet").await.expect("put");
        // Objects alone are not a snapshot.
        assert!(!holds(&vault, tenant, &health).await.expect("holds"));
        let version = writer.commit().await.expect("commit");
        assert!(holds(&vault, tenant, &health).await.expect("holds"));
        assert!(
            !holds(&vault, TenantId::generate(), &health)
                .await
                .expect("holds"),
            "another tenant holds nothing"
        );
        assert_eq!(
            newest_manifest(&vault, tenant, &health)
                .await
                .expect("newest")
                .map(|(v, _)| v),
            Some(version.clone())
        );

        let record = vault
            .get(&TenantPaths::connector_record(tenant, &health, &version))
            .await
            .expect("record");
        let record = SnapshotRecord::parse(&record, &version).expect("parse");
        assert_eq!(record.suite, "HPK1");
        assert_eq!((record.row_cap, record.schema), (None, None));
    }

    /// The datasets [`held_datasets`] lists, by slug.
    async fn listed(vault: &dyn VaultStore, tenant: TenantId) -> Vec<String> {
        held_datasets(vault, tenant)
            .await
            .expect("list")
            .into_iter()
            .map(|held| held.slug.to_string())
            .collect()
    }

    #[tokio::test]
    async fn held_datasets_lists_exactly_the_datasets_held() {
        let vault = ObjectStoreVault::new_in_memory();
        let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
        let key = keypair.public_key();
        let tenant = TenantId::generate();
        assert!(listed(&vault, tenant).await.is_empty());

        // A committed snapshot of two objects.
        let health = slug("health");
        let mut writer = SnapshotWriter::begin(&vault, tenant, &key, health.clone());
        let rows = writer.put("rows", b"parquet").await.expect("put");
        let more = writer.put("more", b"more parquet").await.expect("put");
        let version = writer.commit().await.expect("commit");
        // Objects and a record without a manifest: a write that stopped.
        let stopped = slug("upload_stopped");
        let stopped_version = SnapshotVersion::generate();
        vault
            .put(
                &TenantPaths::connector_snapshot_object(
                    tenant,
                    &stopped,
                    &stopped_version,
                    ObjectId::generate(),
                ),
                Bytes::from_static(b"sealed"),
            )
            .await
            .expect("put");
        let record = SnapshotRecord {
            version: stopped_version.clone(),
            suite: EnvelopeSuite::CURRENT.id().to_owned(),
            row_cap: None,
            schema: None,
        };
        vault
            .put(
                &TenantPaths::connector_record(tenant, &stopped, &stopped_version),
                record.to_bytes(),
            )
            .await
            .expect("put");

        let held = held_datasets(&vault, tenant).await.expect("list");
        let mut expected = vec![
            StoredObject {
                object: rows.object,
                ciphertext_bytes: rows.ciphertext_bytes as u64,
            },
            StoredObject {
                object: more.object,
                ciphertext_bytes: more.ciphertext_bytes as u64,
            },
        ];
        expected.sort_by_key(|stored| stored.object);
        assert_eq!(
            held,
            vec![HeldDataset {
                slug: health.clone(),
                version,
                objects: expected,
            }]
        );
        // "Holds", the listing and one dataset read again agree.
        for dataset in [&health, &stopped, &slug("never")] {
            let listed = held.iter().find(|held| held.slug == *dataset);
            assert_eq!(
                holds(&vault, tenant, dataset).await.expect("holds"),
                listed.is_some(),
                "{dataset}"
            );
            assert_eq!(
                held_dataset(&vault, tenant, dataset).await.expect("read"),
                listed.cloned(),
                "{dataset}"
            );
        }
        assert!(
            listed(&vault, TenantId::generate()).await.is_empty(),
            "another tenant holds nothing"
        );
        assert_eq!(
            held_dataset(&vault, TenantId::generate(), &health)
                .await
                .expect("read"),
            None
        );
    }

    #[tokio::test]
    async fn held_datasets_describe_only_the_current_snapshot() {
        let vault = ObjectStoreVault::new_in_memory();
        let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
        let key = keypair.public_key();
        let tenant = TenantId::generate();
        let health = slug("health");
        let mut current = None;
        for _ in 0..2 {
            let mut writer = SnapshotWriter::begin(&vault, tenant, &key, health.clone());
            let written = writer.put("rows", b"parquet").await.expect("put");
            current = Some((writer.commit().await.expect("commit"), written));
        }
        let (version, written) = current.expect("committed");
        // An object a failed prune left at a superseded version, and one a
        // newer write stored before stopping.
        let superseded: SnapshotVersion = "00000000000000000001-0123456789abcdef0123456789abcdef"
            .parse()
            .expect("version");
        for at in [superseded, SnapshotVersion::generate()] {
            vault
                .put(
                    &TenantPaths::connector_snapshot_object(
                        tenant,
                        &health,
                        &at,
                        ObjectId::generate(),
                    ),
                    Bytes::from_static(b"not counted"),
                )
                .await
                .expect("put");
        }

        let held = held_datasets(&vault, tenant).await.expect("list");
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].version, version);
        assert_eq!(
            held[0].objects,
            vec![StoredObject {
                object: written.object,
                ciphertext_bytes: written.ciphertext_bytes as u64,
            }]
        );
    }

    #[tokio::test]
    async fn read_record_reads_only_a_valid_record() {
        let vault = ObjectStoreVault::new_in_memory();
        let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
        let key = keypair.public_key();
        let tenant = TenantId::generate();
        let health = slug("health");
        let mut writer = SnapshotWriter::begin(&vault, tenant, &key, health.clone());
        writer.put("rows", b"parquet").await.expect("put");
        let version = writer.commit().await.expect("commit");
        // A connector's record names only its suite.
        assert_eq!(
            read_record(&vault, tenant, &health, &version)
                .await
                .expect("read"),
            Recorded::Known(KnownRecord {
                suite: EnvelopeSuite::CURRENT,
                row_cap: None,
                schema: None,
            })
        );

        // An upload's record also gives what the steward declared.
        let path = TenantPaths::connector_record(tenant, &health, &version);
        let declared = format!(
            r#"{{"version":"{version}","suite":"HPK2","row_cap":12,"schema":[{{"name":"n","type":"int64"}}]}}"#
        );
        vault.put(&path, declared.into()).await.expect("put");
        let schema = DeclaredSchema::new(vec![platform_core::DeclaredColumn {
            name: "n".into(),
            column_type: platform_core::ColumnType::Int64,
        }])
        .expect("schema");
        assert_eq!(
            read_record(&vault, tenant, &health, &version)
                .await
                .expect("read")
                .known(),
            Some(KnownRecord {
                suite: EnvelopeSuite::Hpk2,
                row_cap: Some(12),
                schema: Some(schema),
            })
        );

        // A record that is malformed, written for another snapshot, or names
        // a suite this build does not read says nothing.
        let other = SnapshotVersion::generate();
        for stored in [
            Bytes::from_static(b"not json"),
            Bytes::from(format!(r#"{{"version":"{other}","suite":"HPK1"}}"#)),
            Bytes::from(format!(r#"{{"version":"{version}","suite":"HPK9"}}"#)),
            Bytes::from(format!(
                r#"{{"version":"{version}","suite":"HPK9","row_cap":12,"schema":[{{"name":"n","type":"int64"}}]}}"#
            )),
        ] {
            vault.put(&path, stored.clone()).await.expect("put");
            let recorded = read_record(&vault, tenant, &health, &version)
                .await
                .expect("read");
            assert_eq!(recorded, Recorded::Unreadable, "{stored:?}");
            assert_eq!(recorded.known(), None);
        }
        // A missing record is told apart: a newer commit may have pruned it.
        vault.delete(&path).await.expect("delete");
        let recorded = read_record(&vault, tenant, &health, &version)
            .await
            .expect("read");
        assert_eq!(recorded, Recorded::Missing);
        assert_eq!(recorded.known(), None);
    }

    #[tokio::test]
    async fn pruning_removes_superseded_records_with_their_snapshots() {
        let vault = ObjectStoreVault::new_in_memory();
        let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
        let key = keypair.public_key();
        let tenant = TenantId::generate();
        let health = slug("health");
        for _ in 0..3 {
            let mut writer = SnapshotWriter::begin(&vault, tenant, &key, health.clone());
            writer.put("rows", b"parquet").await.expect("put");
            writer.commit().await.expect("commit");
        }
        for prefix in [
            TenantPaths::connector_manifests_prefix(tenant, &health),
            TenantPaths::connector_snapshots_prefix(tenant, &health),
            TenantPaths::connector_records_prefix(tenant, &health),
        ] {
            assert_eq!(
                vault.list(&prefix).await.expect("list").len(),
                1,
                "{prefix}"
            );
        }
    }

    /// An in-memory vault that records each delete, and fails every delete
    /// after the first `allowed`, as an outage would.
    struct RecordedDeletes {
        inner: ObjectStoreVault,
        deleted: std::sync::Mutex<Vec<VaultPath>>,
        allowed: std::sync::atomic::AtomicUsize,
    }

    impl RecordedDeletes {
        fn new() -> Self {
            Self {
                inner: ObjectStoreVault::new_in_memory(),
                deleted: std::sync::Mutex::new(Vec::new()),
                allowed: std::sync::atomic::AtomicUsize::new(usize::MAX),
            }
        }

        fn allow(&self, deletes: usize) {
            self.allowed
                .store(deletes, std::sync::atomic::Ordering::SeqCst);
        }

        fn deleted(&self) -> Vec<VaultPath> {
            self.deleted.lock().expect("deleted").clone()
        }
    }

    #[async_trait::async_trait]
    impl VaultStore for RecordedDeletes {
        async fn put(&self, path: &VaultPath, ciphertext: Bytes) -> Result<(), StorageError> {
            self.inner.put(path, ciphertext).await
        }
        async fn put_if_absent(
            &self,
            path: &VaultPath,
            ciphertext: Bytes,
        ) -> Result<(), StorageError> {
            self.inner.put_if_absent(path, ciphertext).await
        }
        async fn get(&self, path: &VaultPath) -> Result<Bytes, StorageError> {
            self.inner.get(path).await
        }
        async fn delete(&self, path: &VaultPath) -> Result<(), StorageError> {
            let allowed = self.allowed.try_update(
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
                |n| n.checked_sub(1),
            );
            if allowed.is_err() {
                return Err(StorageError::Unavailable("simulated outage".into()));
            }
            self.deleted.lock().expect("deleted").push(path.clone());
            self.inner.delete(path).await
        }
        async fn list(&self, prefix: &VaultPath) -> Result<Vec<VaultPath>, StorageError> {
            self.inner.list(prefix).await
        }
        async fn list_entries(&self, prefix: &VaultPath) -> Result<Vec<VaultEntry>, StorageError> {
            self.inner.list_entries(prefix).await
        }
        async fn usage(&self, prefix: &VaultPath) -> Result<StorageUsage, StorageError> {
            self.inner.usage(prefix).await
        }
    }

    /// Commits a snapshot of `slug` with one object, then stores, as a
    /// failed prune and a write that stopped would leave them, an older
    /// committed snapshot and an object at a version never committed.
    /// Returns the current version and the older one.
    async fn dataset_with_leftovers(
        vault: &dyn VaultStore,
        tenant: TenantId,
        slug: &ConnectorSlug,
    ) -> (SnapshotVersion, SnapshotVersion) {
        let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
        let key = keypair.public_key();
        let mut writer = SnapshotWriter::begin(vault, tenant, &key, slug.clone());
        writer.put("rows", b"parquet").await.expect("put");
        let current = writer.commit().await.expect("commit");
        let older: SnapshotVersion = "00000000000000000001-0123456789abcdef0123456789abcdef"
            .parse()
            .expect("version");
        for path in [
            TenantPaths::connector_manifest(tenant, slug, &older),
            TenantPaths::connector_record(tenant, slug, &older),
            TenantPaths::connector_snapshot_object(tenant, slug, &older, ObjectId::generate()),
            TenantPaths::connector_snapshot_object(
                tenant,
                slug,
                &SnapshotVersion::generate(),
                ObjectId::generate(),
            ),
        ] {
            vault
                .put(&path, Bytes::from_static(b"left behind"))
                .await
                .expect("put");
        }
        (current, older)
    }

    #[tokio::test]
    async fn a_deletion_removes_every_manifest_first_then_everything_else_and_stays_recorded() {
        let vault = RecordedDeletes::new();
        let tenant = TenantId::generate();
        let health = slug("health");
        let (current, older) = dataset_with_leftovers(&vault, tenant, &health).await;
        // Another dataset of the tenant's, which the deletion leaves alone.
        let other = slug("odoo");
        dataset_with_leftovers(&vault, tenant, &other).await;
        assert!(holds(&vault, tenant, &health).await.expect("holds"));
        assert!(
            !deletion_recorded(&vault, tenant, &health)
                .await
                .expect("read")
        );

        let deletion = record_deletion(&vault, tenant, &health)
            .await
            .expect("record");
        assert_eq!(deletion.slug(), &health);
        // From here the tenant no longer holds it, and until it is gone its
        // deletion is unfinished.
        assert!(
            deletion_recorded(&vault, tenant, &health)
                .await
                .expect("read")
        );
        assert!(!holds(&vault, tenant, &health).await.expect("holds"));
        assert_eq!(
            held_dataset(&vault, tenant, &health).await.expect("read"),
            None
        );
        let datasets = tenant_datasets(&vault, tenant).await.expect("list");
        assert_eq!(
            datasets.held.iter().map(|d| &d.slug).collect::<Vec<_>>(),
            [&other]
        );
        assert_eq!(datasets.unfinished_deletions, std::slice::from_ref(&health));

        let deleted = deletion.delete_stored(&vault).await.expect("delete");
        // Two manifests; the current snapshot's object and record, and the
        // older snapshot's and the stopped write's three objects.
        assert_eq!(
            deleted,
            DeletedObjects {
                manifests: 2,
                objects: 5
            }
        );
        let order = vault.deleted();
        assert_eq!(
            order[..2],
            [
                TenantPaths::connector_manifest(tenant, &health, &older),
                TenantPaths::connector_manifest(tenant, &health, &current),
            ],
            "every manifest first, the current one last of them"
        );
        assert!(
            vault
                .list(&TenantPaths::connector_prefix(tenant, &health))
                .await
                .expect("list")
                .is_empty(),
            "nothing is left under the dataset"
        );
        assert!(
            deletion_recorded(&vault, tenant, &health)
                .await
                .expect("read"),
            "the marker stays"
        );
        let datasets = tenant_datasets(&vault, tenant).await.expect("list");
        assert!(datasets.unfinished_deletions.is_empty(), "it finished");
        assert_eq!(datasets.held.len(), 1);
        assert!(holds(&vault, tenant, &other).await.expect("holds"));

        // Deleting again finds nothing to do.
        let again = record_deletion(&vault, tenant, &health)
            .await
            .expect("record again")
            .delete_stored(&vault)
            .await
            .expect("delete again");
        assert_eq!(again, DeletedObjects::default());
    }

    #[tokio::test]
    async fn a_deletion_stopped_by_a_failed_delete_is_unfinished_until_a_repeat() {
        let vault = RecordedDeletes::new();
        let tenant = TenantId::generate();
        let health = slug("health");
        dataset_with_leftovers(&vault, tenant, &health).await;
        let deletion = record_deletion(&vault, tenant, &health)
            .await
            .expect("record");
        // Stops after the older manifest, then after the current one and an
        // object, then two objects later, with two objects still stored.
        for allowed in [1, 2, 2] {
            vault.allow(allowed);
            assert!(matches!(
                deletion.delete_stored(&vault).await,
                Err(StorageError::Unavailable(_))
            ));
            assert!(!holds(&vault, tenant, &health).await.expect("holds"));
            assert_eq!(
                tenant_datasets(&vault, tenant)
                    .await
                    .expect("list")
                    .unfinished_deletions,
                std::slice::from_ref(&health),
                "after {allowed} deletes"
            );
        }
        vault.allow(usize::MAX);
        deletion.delete_stored(&vault).await.expect("the repeat");
        assert!(
            vault
                .list(&TenantPaths::connector_prefix(tenant, &health))
                .await
                .expect("list")
                .is_empty()
        );
        assert!(
            tenant_datasets(&vault, tenant)
                .await
                .expect("list")
                .unfinished_deletions
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_connector_writer_does_not_commit_a_deleted_dataset() {
        let vault = ObjectStoreVault::new_in_memory();
        let keypair = TenantKeypair::generate(EnvelopeSuite::CURRENT);
        let key = keypair.public_key();
        let tenant = TenantId::generate();
        let health = slug("health");
        let mut writer = SnapshotWriter::begin(&vault, tenant, &key, health.clone());
        writer.put("rows", b"parquet").await.expect("put");
        // Deleted while the sync was writing.
        record_deletion(&vault, tenant, &health)
            .await
            .expect("record");
        assert!(matches!(
            writer.commit().await,
            Err(PipelineError::DatasetDeleted)
        ));
        assert!(
            vault
                .list(&TenantPaths::connector_manifests_prefix(tenant, &health))
                .await
                .expect("list")
                .is_empty(),
            "no manifest, so nothing is committed"
        );
        assert!(!holds(&vault, tenant, &health).await.expect("holds"));
        // What it stored is listed as an unfinished deletion, which a
        // repeat of the deletion removes.
        assert_eq!(
            tenant_datasets(&vault, tenant)
                .await
                .expect("list")
                .unfinished_deletions,
            [health]
        );
    }

    /// A vault whose reads find nothing, as if a newer commit pruned what a
    /// create-only write had just found.
    struct PrunedOnRead(ObjectStoreVault);

    #[async_trait::async_trait]
    impl VaultStore for PrunedOnRead {
        async fn put(&self, path: &VaultPath, ciphertext: Bytes) -> Result<(), StorageError> {
            self.0.put(path, ciphertext).await
        }
        async fn put_if_absent(
            &self,
            path: &VaultPath,
            ciphertext: Bytes,
        ) -> Result<(), StorageError> {
            self.0.put_if_absent(path, ciphertext).await
        }
        async fn get(&self, _path: &VaultPath) -> Result<Bytes, StorageError> {
            Err(StorageError::NotFound)
        }
        async fn delete(&self, path: &VaultPath) -> Result<(), StorageError> {
            self.0.delete(path).await
        }
        async fn list(&self, prefix: &VaultPath) -> Result<Vec<VaultPath>, StorageError> {
            self.0.list(prefix).await
        }
        async fn list_entries(&self, prefix: &VaultPath) -> Result<Vec<VaultEntry>, StorageError> {
            self.0.list_entries(prefix).await
        }
        async fn usage(&self, prefix: &VaultPath) -> Result<StorageUsage, StorageError> {
            self.0.usage(prefix).await
        }
    }

    #[tokio::test]
    async fn a_record_unlike_the_one_stored_at_its_version_is_refused() {
        let vault = ObjectStoreVault::new_in_memory();
        let tenant = TenantId::generate();
        let health = slug("health");
        let record = SnapshotRecord {
            version: SnapshotVersion::generate(),
            suite: EnvelopeSuite::CURRENT.id().to_owned(),
            row_cap: None,
            schema: None,
        };
        let path = TenantPaths::connector_record(tenant, &health, &record.version);
        write_record(&vault, tenant, &health, &record)
            .await
            .expect("first write");
        // A retry storing the same record goes through.
        write_record(&vault, tenant, &health, &record)
            .await
            .expect("retry");

        // Another record is refused, and the stored one is kept.
        let other = SnapshotRecord {
            row_cap: Some(1),
            ..record.clone()
        };
        assert!(matches!(
            write_record(&vault, tenant, &health, &other).await,
            Err(StorageError::AlreadyExists)
        ));
        assert_eq!(vault.get(&path).await.expect("get"), record.to_bytes());

        // So is any record when the stored one cannot be parsed.
        vault
            .put(&path, Bytes::from_static(b"not json"))
            .await
            .expect("put");
        assert!(matches!(
            write_record(&vault, tenant, &health, &record).await,
            Err(StorageError::AlreadyExists)
        ));
        assert_eq!(
            vault.get(&path).await.expect("get"),
            Bytes::from_static(b"not json")
        );

        // And when the stored record is gone by the time it is read, even
        // though it was the same.
        vault.put(&path, record.to_bytes()).await.expect("put");
        assert!(matches!(
            write_record(&PrunedOnRead(vault), tenant, &health, &record).await,
            Err(StorageError::AlreadyExists)
        ));
    }
}
