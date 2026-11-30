//! [`CatalogRegistry`] in the registry store.
//!
//! ```text
//! control/registry/listings/{listing}.json                 listing and its data dictionary
//! control/registry/listing-keys/{steward}/{dataset}.json   its listing id
//! control/registry/requests/{request}.json                 access request
//! control/registry/requests-of/{tenant}/{request}          the tenant is a party (empty)
//! control/registry/pending/{listing}/{researcher}.json     id of the researcher's pending request
//! ```
//!
//! A publish claims the listing's key, then writes the listing create-only
//! or changes the one there with an update-if-unchanged write, so racing
//! publishes make one listing holding one racer's details. A request goes
//! through the researcher's pending key on the listing: with no key, a
//! create-only write makes it name a new request; naming a Pending request,
//! that request is the answer; naming a resolved one, an update-if-unchanged
//! write moves it to a new request. A new request's party markers are
//! written, then its record, create-only, and the first record written
//! wins, so racing requests make one, and a request whose creation stopped
//! is finished by the next. Resolving is an update-if-unchanged write of the
//! request that acts only on a Pending one. An approval reads the listing
//! first: a withdrawal that lands between that read and the approval's write
//! does not stop it, as one landing just after the approval would not.

use async_trait::async_trait;
use platform_core::{ColumnType, ConnectorSlug, RecordId, TenantId};
use platform_storage::{TenantPaths, VaultPath};
use serde::{Deserialize, Serialize};

use super::{
    Change, MAX_UPDATE_ATTEMPTS, RegistryStore, Schema, Unavailable, gave_up, times_are_rfc3339,
    unreadable, unstorable,
};
use crate::{
    AccessRequest, CatalogError, CatalogRegistry, DataDictionary, DatasetListing, DictionaryColumn,
    ListingDetails, RequestStatus, Resolution, TenancyError, now_iso,
};

/// [`CatalogRegistry`] over the registry store: durable, and the same for
/// every instance over one bucket.
pub struct VaultCatalogRegistry {
    store: RegistryStore,
}

/// A listing's stored record.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredListing {
    schema: Schema,
    listing_id: RecordId,
    steward: TenantId,
    dataset: ConnectorSlug,
    title: String,
    description: String,
    license_fee_cents: u64,
    compute_rate_cents: u64,
    grant_budget: u64,
    data_dictionary: StoredDictionary,
    published: bool,
    created_at: String,
    updated_at: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredDictionary {
    table: String,
    columns: Vec<StoredColumn>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredColumn {
    name: String,
    #[serde(rename = "type")]
    column_type: ColumnType,
    description: String,
}

/// A listing's uniqueness key: the listing it maps to.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListingKey {
    schema: Schema,
    listing_id: RecordId,
}

/// An access request's stored record.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRequest {
    schema: Schema,
    request_id: RecordId,
    listing_id: RecordId,
    steward: TenantId,
    researcher: TenantId,
    dataset: ConnectorSlug,
    note: String,
    status: StoredStatus,
    approved_budget: Option<u64>,
    approved_generation: Option<u64>,
    created_at: String,
    updated_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum StoredStatus {
    Pending,
    Approved,
    Denied,
}

/// A researcher's pending key on a listing: its pending request, or its
/// last, now resolved.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingKey {
    schema: Schema,
    request_id: RecordId,
}

impl StoredDictionary {
    fn of(dictionary: &DataDictionary) -> Self {
        Self {
            table: dictionary.table.clone(),
            columns: dictionary
                .columns
                .iter()
                .map(|column| StoredColumn {
                    name: column.name.clone(),
                    column_type: column.column_type,
                    description: column.description.clone(),
                })
                .collect(),
        }
    }

    fn dictionary(&self) -> DataDictionary {
        DataDictionary {
            table: self.table.clone(),
            columns: self
                .columns
                .iter()
                .map(|column| DictionaryColumn {
                    name: column.name.clone(),
                    column_type: column.column_type,
                    description: column.description.clone(),
                })
                .collect(),
        }
    }
}

impl StoredListing {
    fn new(
        listing: RecordId,
        steward: TenantId,
        dataset: ConnectorSlug,
        details: &ListingDetails,
    ) -> Self {
        let now = now_iso();
        let mut stored = Self {
            schema: Schema,
            listing_id: listing,
            steward,
            dataset,
            title: String::new(),
            description: String::new(),
            license_fee_cents: 0,
            compute_rate_cents: 0,
            grant_budget: 0,
            data_dictionary: StoredDictionary {
                table: String::new(),
                columns: Vec::new(),
            },
            published: true,
            created_at: now.clone(),
            updated_at: now,
        };
        stored.replace(details);
        stored
    }

    /// Replaces every detail and publishes the listing: a re-publish.
    fn replace(&mut self, details: &ListingDetails) {
        self.title = details.title.clone();
        self.description = details.description.clone();
        self.license_fee_cents = details.license_fee_cents;
        self.compute_rate_cents = details.compute_rate_cents;
        self.grant_budget = details.grant_budget;
        self.data_dictionary = StoredDictionary::of(&details.data_dictionary);
        self.published = true;
        self.updated_at = now_iso();
    }

    /// The listing, if it is the one stored for `listing`, its times are
    /// RFC 3339 and (when given) it is `key`'s: a key naming another
    /// steward's or dataset's listing contradicts itself.
    fn checked(
        self,
        listing: RecordId,
        key: Option<(TenantId, &ConnectorSlug)>,
        path: &VaultPath,
    ) -> Result<Self, Unavailable> {
        if self.listing_id != listing {
            return Err(unreadable(path, &"the record names another listing"));
        }
        if !times_are_rfc3339([&self.created_at, &self.updated_at]) {
            return Err(unreadable(path, &"a time is not RFC 3339"));
        }
        if let Some((steward, dataset)) = key
            && (self.steward, &self.dataset) != (steward, dataset)
        {
            return Err(unreadable(
                path,
                &"a listing key names another steward's or dataset's listing",
            ));
        }
        Ok(self)
    }

    fn listing(&self) -> DatasetListing {
        DatasetListing {
            listing_id: self.listing_id.to_string(),
            steward_tenant: self.steward,
            connector: self.dataset.to_string(),
            title: self.title.clone(),
            description: self.description.clone(),
            license_fee_cents: self.license_fee_cents,
            compute_rate_cents: self.compute_rate_cents,
            grant_budget: self.grant_budget,
            data_dictionary: self.data_dictionary.dictionary(),
            published: self.published,
            created_at_iso: self.created_at.clone(),
            updated_at_iso: self.updated_at.clone(),
        }
    }
}

impl StoredRequest {
    /// The request, if it is the one stored for `request`, its times are
    /// RFC 3339 and its approval fields match its status: an approved
    /// request has its budget and generation, any other has neither.
    fn checked(self, request: RecordId, path: &VaultPath) -> Result<Self, Unavailable> {
        if self.request_id != request {
            return Err(unreadable(path, &"the record names another request"));
        }
        if !times_are_rfc3339([&self.created_at, &self.updated_at]) {
            return Err(unreadable(path, &"a time is not RFC 3339"));
        }
        let approved = self.status == StoredStatus::Approved;
        if self.approved_budget.is_some() != approved
            || self.approved_generation.is_some() != approved
        {
            return Err(unreadable(
                path,
                &"the approval's budget and generation do not match its status",
            ));
        }
        Ok(self)
    }

    fn request(&self) -> AccessRequest {
        AccessRequest {
            request_id: self.request_id.to_string(),
            listing_id: self.listing_id.to_string(),
            steward_tenant: self.steward,
            researcher_tenant: self.researcher,
            connector: self.dataset.to_string(),
            note: self.note.clone(),
            status: match self.status {
                StoredStatus::Pending => RequestStatus::Pending,
                StoredStatus::Approved => RequestStatus::Approved,
                StoredStatus::Denied => RequestStatus::Denied,
            },
            approved_budget: self.approved_budget,
            approved_generation: self.approved_generation,
            created_at_iso: self.created_at.clone(),
            updated_at_iso: self.updated_at.clone(),
        }
    }
}

impl VaultCatalogRegistry {
    pub(super) fn new(store: RegistryStore) -> Self {
        Self { store }
    }

    /// The listing `listing`, checked; `None` if it does not exist.
    async fn listing(&self, listing: RecordId) -> Result<Option<StoredListing>, Unavailable> {
        let path = TenantPaths::registry_listing(listing);
        match self.store.read::<StoredListing>(&path).await? {
            Some((stored, _)) => stored.checked(listing, None, &path).map(Some),
            None => Ok(None),
        }
    }

    /// The request `request`, checked; `None` if it does not exist.
    async fn request(&self, request: RecordId) -> Result<Option<StoredRequest>, Unavailable> {
        let path = TenantPaths::registry_request(request);
        match self.store.read::<StoredRequest>(&path).await? {
            Some((stored, _)) => stored.checked(request, &path).map(Some),
            None => Ok(None),
        }
    }

    /// Writes new request `request` of `researcher` on `listing`: its party
    /// markers, then its record, create-only. The first record written
    /// wins, so a racer that wrote it first is returned instead.
    async fn finish_request(
        &self,
        request: RecordId,
        listing: &StoredListing,
        researcher: TenantId,
        note: &str,
    ) -> Result<AccessRequest, Unavailable> {
        for tenant in [listing.steward, researcher] {
            self.store
                .mark(&TenantPaths::registry_request_marker(tenant, request))
                .await?;
        }
        let now = now_iso();
        let stored = StoredRequest {
            schema: Schema,
            request_id: request,
            listing_id: listing.listing_id,
            steward: listing.steward,
            researcher,
            dataset: listing.dataset.clone(),
            note: note.to_owned(),
            status: StoredStatus::Pending,
            approved_budget: None,
            approved_generation: None,
            created_at: now.clone(),
            updated_at: now,
        };
        let path = TenantPaths::registry_request(request);
        if self.store.create(&path, &stored).await? {
            return Ok(stored.request());
        }
        match self.request(request).await? {
            Some(existing) => Ok(existing.request()),
            None => Err(unreadable(&path, &"a record vanished")),
        }
    }
}

#[async_trait]
impl CatalogRegistry for VaultCatalogRegistry {
    async fn publish(
        &self,
        steward: TenantId,
        connector: &str,
        details: ListingDetails,
    ) -> Result<DatasetListing, TenancyError> {
        let Ok(dataset) = ConnectorSlug::new(connector) else {
            return Err(unstorable("a listing of something that is not a dataset slug").into());
        };
        let key = ListingKey {
            schema: Schema,
            listing_id: RecordId::generate(),
        };
        let (key, _) = self
            .store
            .claim(&TenantPaths::registry_listing_key(steward, &dataset), key)
            .await?;
        let listing = key.listing_id;
        let path = TenantPaths::registry_listing(listing);
        let published = self
            .store
            .upsert(
                &path,
                || {
                    let stored = StoredListing::new(listing, steward, dataset.clone(), &details);
                    let answer = stored.listing();
                    (stored, answer)
                },
                |stored: StoredListing| {
                    let mut record = stored.checked(listing, Some((steward, &dataset)), &path)?;
                    record.replace(&details);
                    let answer = record.listing();
                    Ok(Change::Write(record, answer))
                },
            )
            .await?;
        Ok(published)
    }

    async fn unpublish(
        &self,
        steward: TenantId,
        listing_id: &str,
    ) -> Result<Option<DatasetListing>, TenancyError> {
        let Ok(listing) = listing_id.parse::<RecordId>() else {
            return Ok(None);
        };
        let path = TenantPaths::registry_listing(listing);
        let withdrawn = self
            .store
            .update(&path, |stored: StoredListing| {
                let mut record = stored.checked(listing, None, &path)?;
                // Another steward's listing looks like no listing at all.
                if record.steward != steward {
                    return Ok(Change::Keep(None));
                }
                record.published = false;
                record.updated_at = now_iso();
                let answer = record.listing();
                Ok(Change::Write(record, Some(answer)))
            })
            .await?;
        Ok(withdrawn.flatten())
    }

    async fn list_published(&self) -> Result<Vec<DatasetListing>, TenancyError> {
        let paths = self.store.list(&TenantPaths::registry_listings()).await?;
        let mut listings = Vec::with_capacity(paths.len());
        for path in &paths {
            match TenantPaths::registry_listing_of(path) {
                Some(listing) => listings.push(listing),
                None => return Err(unreadable(path, &"not a listing's path").into()),
            }
        }
        let stored = self.store.read_each::<StoredListing>(paths.clone()).await?;
        let mut published = Vec::new();
        for ((listing, path), stored) in listings.into_iter().zip(&paths).zip(stored) {
            // Listings are never deleted, so one is missing only if an
            // operator removed it since the listing.
            let Some(stored) = stored else { continue };
            let record = stored.checked(listing, None, path)?;
            if record.published {
                published.push(record.listing());
            }
        }
        published.sort_by(|a, b| a.created_at_iso.cmp(&b.created_at_iso));
        Ok(published)
    }

    async fn get_listing(&self, listing_id: &str) -> Result<Option<DatasetListing>, TenancyError> {
        let Ok(listing) = listing_id.parse::<RecordId>() else {
            return Ok(None);
        };
        Ok(self.listing(listing).await?.map(|stored| stored.listing()))
    }

    async fn request_access(
        &self,
        listing_id: &str,
        researcher: TenantId,
        note: &str,
    ) -> Result<AccessRequest, CatalogError> {
        // Unknown and unpublished are the same from outside.
        let Ok(listing) = listing_id.parse::<RecordId>() else {
            return Err(CatalogError::NotFound);
        };
        let Some(record) = self
            .listing(listing)
            .await?
            .filter(|record| record.published)
        else {
            return Err(CatalogError::NotFound);
        };
        if record.steward == researcher {
            return Err(CatalogError::SelfRequest);
        }
        let pending = TenantPaths::registry_pending(listing, researcher);
        for _ in 0..MAX_UPDATE_ATTEMPTS {
            let Some((key, version)) = self.store.read::<PendingKey>(&pending).await? else {
                let request = RecordId::generate();
                let key = PendingKey {
                    schema: Schema,
                    request_id: request,
                };
                if self.store.create(&pending, &key).await? {
                    return Ok(self
                        .finish_request(request, &record, researcher, note)
                        .await?);
                }
                // Another call made the key first: read it.
                continue;
            };
            let request = key.request_id;
            let Some(existing) = self.request(request).await? else {
                // A request whose creation stopped, or one still running.
                return Ok(self
                    .finish_request(request, &record, researcher, note)
                    .await?);
            };
            if existing.listing_id != listing || existing.researcher != researcher {
                return Err(unreadable(
                    &pending,
                    &"a pending key names another listing's or researcher's request",
                )
                .into());
            }
            if existing.status == StoredStatus::Pending {
                return Ok(existing.request());
            }
            // Resolved history never blocks a fresh request: the key moves
            // to a new one, unless another call moved it first.
            let fresh = RecordId::generate();
            let moved = PendingKey {
                schema: Schema,
                request_id: fresh,
            };
            if self.store.replace(&pending, &moved, &version).await? {
                return Ok(self
                    .finish_request(fresh, &record, researcher, note)
                    .await?);
            }
        }
        Err(gave_up(&pending).into())
    }

    async fn list_requests_for(
        &self,
        tenant: TenantId,
    ) -> Result<Vec<AccessRequest>, TenancyError> {
        let markers = self
            .store
            .list(&TenantPaths::registry_request_markers(tenant))
            .await?;
        let mut requests = Vec::with_capacity(markers.len());
        for marker in &markers {
            match TenantPaths::registry_request_marker_of(tenant, marker) {
                Some(request) => requests.push(request),
                None => return Err(unreadable(marker, &"not a request marker's path").into()),
            }
        }
        let paths = requests
            .iter()
            .map(|request| TenantPaths::registry_request(*request))
            .collect();
        let stored = self.store.read_each::<StoredRequest>(paths).await?;
        let mut out = Vec::with_capacity(stored.len());
        for ((request, marker), stored) in requests.into_iter().zip(&markers).zip(stored) {
            // A marker is written before its record: a request whose
            // creation stopped, or one still running, is not listed yet.
            let Some(stored) = stored else { continue };
            let record = stored.checked(request, &TenantPaths::registry_request(request))?;
            if record.steward != tenant && record.researcher != tenant {
                return Err(
                    unreadable(marker, &"a marker names a request of other parties").into(),
                );
            }
            out.push(record.request());
        }
        out.sort_by(|a, b| a.created_at_iso.cmp(&b.created_at_iso));
        Ok(out)
    }

    async fn get_request(&self, request_id: &str) -> Result<Option<AccessRequest>, TenancyError> {
        let Ok(request) = request_id.parse::<RecordId>() else {
            return Ok(None);
        };
        Ok(self.request(request).await?.map(|stored| stored.request()))
    }

    async fn resolve(
        &self,
        steward: TenantId,
        request_id: &str,
        resolution: Resolution,
    ) -> Result<Option<AccessRequest>, TenancyError> {
        let Ok(request) = request_id.parse::<RecordId>() else {
            return Ok(None);
        };
        let Some(found) = self
            .request(request)
            .await?
            .filter(|r| r.steward == steward && r.status == StoredStatus::Pending)
        else {
            return Ok(None);
        };
        // An approval needs the listing still published, and records its
        // included budget unless the steward overrides it.
        let included = match resolution {
            Resolution::Deny => None,
            Resolution::Approve { .. } => match self.listing(found.listing_id).await? {
                Some(listing) if listing.published => Some(listing.grant_budget),
                Some(_) => return Ok(None),
                None => {
                    return Err(unreadable(
                        &TenantPaths::registry_request(request),
                        &"the request names a listing that does not exist",
                    )
                    .into());
                }
            },
        };
        let path = TenantPaths::registry_request(request);
        let resolved = self
            .store
            .update(&path, |stored: StoredRequest| {
                let mut record = stored.checked(request, &path)?;
                if record.steward != steward || record.status != StoredStatus::Pending {
                    return Ok(Change::Keep(None));
                }
                match (resolution, included) {
                    (
                        Resolution::Approve {
                            budget_override,
                            revocation_generation,
                        },
                        Some(included),
                    ) => {
                        record.status = StoredStatus::Approved;
                        record.approved_budget = Some(budget_override.unwrap_or(included));
                        record.approved_generation = Some(revocation_generation);
                    }
                    (Resolution::Deny, _) => record.status = StoredStatus::Denied,
                    // An approval always read its listing above.
                    (Resolution::Approve { .. }, None) => return Ok(Change::Keep(None)),
                }
                record.updated_at = now_iso();
                let answer = record.request();
                Ok(Change::Write(record, Some(answer)))
            })
            .await?;
        Ok(resolved.flatten())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;
    use platform_storage::{ObjectStoreVault, VaultStore};

    use super::*;
    use crate::store::testing::FailingVault;

    async fn catalog_over(vault: Arc<dyn VaultStore>) -> VaultCatalogRegistry {
        RegistryStore::open(vault)
            .await
            .expect("open the store")
            .catalog()
    }

    fn memory() -> Arc<dyn VaultStore> {
        Arc::new(ObjectStoreVault::new_in_memory())
    }

    fn details(title: &str, columns: &[(&str, ColumnType, &str)]) -> ListingDetails {
        ListingDetails {
            title: title.to_owned(),
            description: "de-identified cohort extracts".to_owned(),
            license_fee_cents: 120_000,
            compute_rate_cents: 40,
            grant_budget: 25,
            data_dictionary: DataDictionary {
                table: "health".to_owned(),
                columns: columns
                    .iter()
                    .map(|(name, column_type, description)| DictionaryColumn {
                        name: (*name).to_owned(),
                        column_type: *column_type,
                        description: (*description).to_owned(),
                    })
                    .collect(),
            },
        }
    }

    fn approve(budget_override: Option<u64>, revocation_generation: u64) -> Resolution {
        Resolution::Approve {
            budget_override,
            revocation_generation,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn vault_catalog_passes_the_conformance_checks() {
        let catalog = catalog_over(memory()).await;
        crate::conformance::catalog_registry_conformance(Arc::new(catalog)).await;
    }

    /// Two catalogs over one bucket, as two instances are, taking turns call
    /// by call.
    struct TakingTurns {
        instances: [VaultCatalogRegistry; 2],
        next: AtomicUsize,
    }

    impl TakingTurns {
        fn instance(&self) -> &VaultCatalogRegistry {
            &self.instances[self.next.fetch_add(1, Ordering::Relaxed) % 2]
        }
    }

    #[async_trait]
    impl CatalogRegistry for TakingTurns {
        async fn publish(
            &self,
            steward: TenantId,
            connector: &str,
            details: ListingDetails,
        ) -> Result<DatasetListing, TenancyError> {
            self.instance().publish(steward, connector, details).await
        }
        async fn unpublish(
            &self,
            steward: TenantId,
            listing_id: &str,
        ) -> Result<Option<DatasetListing>, TenancyError> {
            self.instance().unpublish(steward, listing_id).await
        }
        async fn list_published(&self) -> Result<Vec<DatasetListing>, TenancyError> {
            self.instance().list_published().await
        }
        async fn get_listing(
            &self,
            listing_id: &str,
        ) -> Result<Option<DatasetListing>, TenancyError> {
            self.instance().get_listing(listing_id).await
        }
        async fn request_access(
            &self,
            listing_id: &str,
            researcher: TenantId,
            note: &str,
        ) -> Result<AccessRequest, CatalogError> {
            self.instance()
                .request_access(listing_id, researcher, note)
                .await
        }
        async fn list_requests_for(
            &self,
            tenant: TenantId,
        ) -> Result<Vec<AccessRequest>, TenancyError> {
            self.instance().list_requests_for(tenant).await
        }
        async fn get_request(
            &self,
            request_id: &str,
        ) -> Result<Option<AccessRequest>, TenancyError> {
            self.instance().get_request(request_id).await
        }
        async fn resolve(
            &self,
            steward: TenantId,
            request_id: &str,
            resolution: Resolution,
        ) -> Result<Option<AccessRequest>, TenancyError> {
            self.instance()
                .resolve(steward, request_id, resolution)
                .await
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_instances_over_one_bucket_pass_the_conformance_checks() {
        let bucket = memory();
        let catalog = TakingTurns {
            instances: [
                catalog_over(bucket.clone()).await,
                catalog_over(bucket).await,
            ],
            next: AtomicUsize::new(0),
        };
        crate::conformance::catalog_registry_conformance(Arc::new(catalog)).await;
    }

    #[tokio::test]
    async fn a_restart_reads_back_every_listing_and_request() {
        let bucket = memory();
        let (steward, researcher, other) = (
            TenantId::generate(),
            TenantId::generate(),
            TenantId::generate(),
        );
        let columns = [
            ("condition", ColumnType::String, "diagnosis group"),
            ("age", ColumnType::Int64, ""),
        ];
        let (listing, approved, pending, listed) = {
            let catalog = catalog_over(bucket.clone()).await;
            let listing = catalog
                .publish(steward, "health", details("Cohorts", &columns))
                .await
                .expect("publish");
            let request = catalog
                .request_access(&listing.listing_id, researcher, "IRB 44-A")
                .await
                .expect("request");
            let approved = catalog
                .resolve(steward, &request.request_id, approve(Some(u64::MAX), 3))
                .await
                .expect("approve")
                .expect("pending");
            let pending = catalog
                .request_access(&listing.listing_id, other, "")
                .await
                .expect("request");
            let listed = catalog.list_requests_for(steward).await.expect("list");
            (listing, approved, pending, listed)
        };
        assert_eq!(listed.len(), 2);

        let reopened = catalog_over(bucket).await;
        assert_eq!(
            reopened
                .get_listing(&listing.listing_id)
                .await
                .expect("get"),
            Some(listing.clone()),
            "the listing and its data dictionary read back exactly"
        );
        assert_eq!(listing.data_dictionary.columns.len(), 2);
        assert_eq!(
            reopened.list_published().await.expect("list"),
            vec![listing.clone()]
        );
        assert_eq!(
            reopened
                .get_request(&approved.request_id)
                .await
                .expect("get"),
            Some(approved.clone()),
            "the approval with its budget and generation"
        );
        assert_eq!(
            (approved.approved_budget, approved.approved_generation),
            (Some(u64::MAX), Some(3))
        );
        assert_eq!(
            reopened.list_requests_for(steward).await.expect("list"),
            listed
        );
        assert_eq!(
            reopened
                .request_access(&listing.listing_id, other, "again")
                .await
                .expect("request"),
            pending,
            "a pending request stays the one returned"
        );
        let fresh = reopened
            .request_access(&listing.listing_id, researcher, "follow-up")
            .await
            .expect("request");
        assert_ne!(
            fresh.request_id, approved.request_id,
            "resolved history does not block a fresh request after the restart"
        );
    }

    #[tokio::test]
    async fn records_are_versioned_json_under_control_registry() {
        let bucket = memory();
        let catalog = catalog_over(bucket.clone()).await;
        let (steward, researcher) = (TenantId::generate(), TenantId::generate());
        let listing = catalog
            .publish(
                steward,
                "health",
                details("Cohorts", &[("age", ColumnType::Int64, "years")]),
            )
            .await
            .expect("publish");
        let listing_id: RecordId = listing.listing_id.parse().expect("a record id");
        let slug = ConnectorSlug::new("health").expect("slug");
        let key: serde_json::Value = serde_json::from_slice(
            &bucket
                .get(&TenantPaths::registry_listing_key(steward, &slug))
                .await
                .expect("the listing key"),
        )
        .expect("JSON");
        assert_eq!(
            key,
            serde_json::json!({ "schema": 1, "listing_id": listing_id })
        );
        let stored: serde_json::Value = serde_json::from_slice(
            &bucket
                .get(&TenantPaths::registry_listing(listing_id))
                .await
                .expect("the listing"),
        )
        .expect("JSON");
        assert_eq!(stored["schema"], 1);
        assert_eq!(stored["license_fee_cents"], 120_000);
        assert_eq!(
            stored["data_dictionary"],
            serde_json::json!({
                "table": "health",
                "columns": [{ "name": "age", "type": "int64", "description": "years" }],
            })
        );

        let request = catalog
            .request_access(&listing.listing_id, researcher, "a note")
            .await
            .expect("request");
        let request_id: RecordId = request.request_id.parse().expect("a record id");
        let pending: serde_json::Value = serde_json::from_slice(
            &bucket
                .get(&TenantPaths::registry_pending(listing_id, researcher))
                .await
                .expect("the pending key"),
        )
        .expect("JSON");
        assert_eq!(
            pending,
            serde_json::json!({ "schema": 1, "request_id": request_id })
        );
        for tenant in [steward, researcher] {
            assert!(
                bucket
                    .get(&TenantPaths::registry_request_marker(tenant, request_id))
                    .await
                    .expect("a marker per party")
                    .is_empty()
            );
        }
        let stored: serde_json::Value = serde_json::from_slice(
            &bucket
                .get(&TenantPaths::registry_request(request_id))
                .await
                .expect("the request"),
        )
        .expect("JSON");
        assert_eq!(stored["status"], "pending");
        assert_eq!(stored["note"], "a note");
        assert_eq!(stored["approved_generation"], serde_json::Value::Null);
    }

    #[tokio::test]
    async fn an_unreadable_or_inconsistent_record_fails_closed() {
        let bucket = memory();
        let catalog = catalog_over(bucket.clone()).await;
        let (steward, researcher) = (TenantId::generate(), TenantId::generate());
        let listing = catalog
            .publish(steward, "health", details("Cohorts", &[]))
            .await
            .expect("publish");
        let listing_id: RecordId = listing.listing_id.parse().expect("id");
        let listing_path = TenantPaths::registry_listing(listing_id);
        let good_listing: serde_json::Value =
            serde_json::from_slice(&bucket.get(&listing_path).await.expect("listing"))
                .expect("JSON");
        let request = catalog
            .request_access(&listing.listing_id, researcher, "")
            .await
            .expect("request");
        let request_id: RecordId = request.request_id.parse().expect("id");
        let request_path = TenantPaths::registry_request(request_id);
        let good_request: serde_json::Value =
            serde_json::from_slice(&bucket.get(&request_path).await.expect("request"))
                .expect("JSON");
        let with = |good: &serde_json::Value, changes: &[(&str, serde_json::Value)]| {
            let mut record = good.clone();
            for (field, value) in changes {
                record[*field] = value.clone();
            }
            Bytes::from(record.to_string())
        };

        let bad_listings = [
            with(&good_listing, &[("schema", 2.into())]),
            with(&good_listing, &[("extra", true.into())]),
            with(
                &good_listing,
                &[("listing_id", RecordId::generate().to_string().into())],
            ),
            with(&good_listing, &[("created_at", "today".into())]),
            with(&good_listing, &[("grant_budget", (-5).into())]),
            with(
                &good_listing,
                &[(
                    "data_dictionary",
                    serde_json::json!({ "table": "health", "columns": [{ "name": "a", "type": "complex", "description": "" }] }),
                )],
            ),
        ];
        for (i, bad) in bad_listings.into_iter().enumerate() {
            bucket.put(&listing_path, bad).await.expect("corrupt");
            assert!(
                matches!(
                    catalog.get_listing(&listing.listing_id).await,
                    Err(TenancyError::Unavailable)
                ),
                "listing case {i}"
            );
            assert!(
                matches!(
                    catalog.list_published().await,
                    Err(TenancyError::Unavailable)
                ),
                "listing case {i}"
            );
            assert!(
                matches!(
                    catalog
                        .publish(steward, "health", details("Again", &[]))
                        .await,
                    Err(TenancyError::Unavailable)
                ),
                "listing case {i}"
            );
            assert!(
                matches!(
                    catalog
                        .request_access(&listing.listing_id, TenantId::generate(), "")
                        .await,
                    Err(CatalogError::Unavailable)
                ),
                "listing case {i}"
            );
        }
        // A listing key naming another steward's listing.
        bucket
            .put(&listing_path, with(&good_listing, &[]))
            .await
            .expect("restore");
        let stranger = TenantId::generate();
        let slug = ConnectorSlug::new("health").expect("slug");
        bucket
            .put(
                &TenantPaths::registry_listing_key(stranger, &slug),
                Bytes::from(
                    serde_json::json!({ "schema": 1, "listing_id": listing_id }).to_string(),
                ),
            )
            .await
            .expect("plant a key");
        assert!(matches!(
            catalog
                .publish(stranger, "health", details("Theirs", &[]))
                .await,
            Err(TenancyError::Unavailable)
        ));

        let bad_requests = [
            with(&good_request, &[("schema", 2.into())]),
            with(
                &good_request,
                &[("request_id", RecordId::generate().to_string().into())],
            ),
            with(&good_request, &[("approved_budget", 5.into())]),
            with(&good_request, &[("status", "approved".into())]),
            with(
                &good_request,
                &[("status", "approved".into()), ("approved_budget", 5.into())],
            ),
            with(&good_request, &[("status", "lost".into())]),
            with(&good_request, &[("updated_at", "later".into())]),
        ];
        for (i, bad) in bad_requests.into_iter().enumerate() {
            bucket.put(&request_path, bad).await.expect("corrupt");
            assert!(
                matches!(
                    catalog.get_request(&request.request_id).await,
                    Err(TenancyError::Unavailable)
                ),
                "request case {i}"
            );
            assert!(
                matches!(
                    catalog.list_requests_for(researcher).await,
                    Err(TenancyError::Unavailable)
                ),
                "request case {i}"
            );
            assert!(
                matches!(
                    catalog
                        .resolve(steward, &request.request_id, Resolution::Deny)
                        .await,
                    Err(TenancyError::Unavailable)
                ),
                "request case {i}"
            );
            assert!(
                matches!(
                    catalog
                        .request_access(&listing.listing_id, researcher, "")
                        .await,
                    Err(CatalogError::Unavailable)
                ),
                "request case {i}"
            );
        }
        // A pending key naming another researcher's request.
        bucket
            .put(&request_path, with(&good_request, &[]))
            .await
            .expect("restore");
        let other = TenantId::generate();
        bucket
            .put(
                &TenantPaths::registry_pending(listing_id, other),
                Bytes::from(
                    serde_json::json!({ "schema": 1, "request_id": request_id }).to_string(),
                ),
            )
            .await
            .expect("plant a key");
        assert!(matches!(
            catalog.request_access(&listing.listing_id, other, "").await,
            Err(CatalogError::Unavailable)
        ));
    }

    #[tokio::test]
    async fn a_request_whose_creation_stopped_is_finished_by_the_next() {
        let vault = Arc::new(FailingVault::after_writes(usize::MAX, false));
        let catalog = catalog_over(vault.clone()).await;
        let (steward, researcher) = (TenantId::generate(), TenantId::generate());
        let listing = catalog
            .publish(steward, "health", details("Cohorts", &[]))
            .await
            .expect("publish");
        // The pending key is written, then writes fail.
        vault.fail_after(1);
        assert!(matches!(
            catalog
                .request_access(&listing.listing_id, researcher, "first")
                .await,
            Err(CatalogError::Unavailable)
        ));
        assert!(
            catalog
                .list_requests_for(researcher)
                .await
                .expect("list")
                .is_empty(),
            "a request whose creation stopped is not listed"
        );
        vault.recover();
        let request = catalog
            .request_access(&listing.listing_id, researcher, "second")
            .await
            .expect("the next request finishes it");
        let listing_id: RecordId = listing.listing_id.parse().expect("id");
        let key: serde_json::Value = serde_json::from_slice(
            &vault
                .get(&TenantPaths::registry_pending(listing_id, researcher))
                .await
                .expect("key"),
        )
        .expect("JSON");
        assert_eq!(key["request_id"], request.request_id, "under the key's id");
        assert_eq!(request.status, RequestStatus::Pending);
        assert_eq!(
            catalog.list_requests_for(steward).await.expect("list"),
            vec![request]
        );
    }

    #[tokio::test]
    async fn ids_no_record_is_stored_under_find_nothing() {
        let catalog = catalog_over(memory()).await;
        let (steward, researcher) = (TenantId::generate(), TenantId::generate());
        let listing = catalog
            .publish(steward, "health", details("Cohorts", &[]))
            .await
            .expect("publish");
        let request = catalog
            .request_access(&listing.listing_id, researcher, "")
            .await
            .expect("request");
        for id in [
            listing.listing_id.to_uppercase(),
            "../listings/x".to_owned(),
            String::new(),
        ] {
            assert_eq!(catalog.get_listing(&id).await.expect("get"), None);
            assert_eq!(
                catalog.unpublish(steward, &id).await.expect("unpublish"),
                None
            );
            assert!(matches!(
                catalog.request_access(&id, researcher, "").await,
                Err(CatalogError::NotFound)
            ));
        }
        for id in [request.request_id.to_uppercase(), "nope".to_owned()] {
            assert_eq!(catalog.get_request(&id).await.expect("get"), None);
            assert_eq!(
                catalog
                    .resolve(steward, &id, approve(None, 0))
                    .await
                    .expect("resolve"),
                None
            );
        }
        assert!(matches!(
            catalog
                .publish(steward, "Not A Slug", details("x", &[]))
                .await,
            Err(TenancyError::Unavailable)
        ));
        assert_eq!(
            catalog
                .get_request(&request.request_id)
                .await
                .expect("get")
                .map(|r| r.status),
            Some(RequestStatus::Pending),
            "the request is untouched"
        );
    }

    #[tokio::test]
    async fn a_store_outage_is_unavailable_never_not_found() {
        let catalog = catalog_over(memory()).await;
        let (steward, researcher) = (TenantId::generate(), TenantId::generate());
        let listing = catalog
            .publish(steward, "health", details("Cohorts", &[]))
            .await
            .expect("publish");
        let down = RegistryStore {
            vault: Arc::new(FailingVault::down()),
        }
        .catalog();
        let id = &listing.listing_id;
        for result in [
            down.publish(steward, "health", details("x", &[]))
                .await
                .map(|_| ()),
            down.unpublish(steward, id).await.map(|_| ()),
            down.list_published().await.map(|_| ()),
            down.get_listing(id).await.map(|_| ()),
            down.list_requests_for(steward).await.map(|_| ()),
            down.get_request(id).await.map(|_| ()),
            down.resolve(steward, id, Resolution::Deny)
                .await
                .map(|_| ()),
        ] {
            assert!(
                matches!(result, Err(TenancyError::Unavailable)),
                "{result:?}"
            );
        }
        assert!(matches!(
            down.request_access(id, researcher, "").await,
            Err(CatalogError::Unavailable)
        ));
    }
}
