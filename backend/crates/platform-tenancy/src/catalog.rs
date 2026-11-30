//! Dataset catalog and access requests.
//!
//! A steward publishes a listing for a dataset it holds (a connector's or a
//! steward upload's); researchers browse published listings and request
//! access; the steward
//! approves (minting a grant and budget) or denies. Publishing is an explicit
//! opt-in to discoverability: unpublished datasets are indistinguishable
//! from nonexistent ones.
//!
//! Prices are integer cents; the display currency is configuration.
//!
//! A listing carries a data dictionary: the table name a query uses and the
//! columns the steward describes. The server cannot read a dataset's schema
//! without decrypting it, so the steward declares what researchers see.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use async_trait::async_trait;
use platform_core::{ColumnType, TenantId};
use serde::Serialize;

use crate::{TenancyError, new_id, now_iso};

/// Steward-authored, deliberately public listing metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DatasetListing {
    pub listing_id: String,
    pub steward_tenant: TenantId,
    /// Dataset selector: the dataset's slug under the steward's prefix, a
    /// connector's or an upload's (`upload_…`, ADR 0012).
    pub connector: String,
    pub title: String,
    pub description: String,
    /// One-time access (license) fee for an approved grant, in cents.
    pub license_fee_cents: u64,
    /// Compute rate per query-budget unit, in cents.
    pub compute_rate_cents: u64,
    /// Query-budget units included when a request is approved.
    pub grant_budget: u64,
    pub data_dictionary: DataDictionary,
    pub published: bool,
    pub created_at_iso: String,
    pub updated_at_iso: String,
}

/// How a researcher queries a listed dataset: the SQL table name and the
/// columns its steward chose to describe. Schema metadata only, never data
/// values; the API bounds it like the listing's other text.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DataDictionary {
    /// The dataset's SQL table name: its slug, double-quoted where SQL
    /// needs it (`health`, `"crm-2"`). Derived from the slug, not
    /// steward-set.
    pub table: String,
    /// The described columns, in the steward's order; empty when the
    /// steward described none.
    pub columns: Vec<DictionaryColumn>,
}

/// One column of a [`DataDictionary`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DictionaryColumn {
    /// The column's exact name.
    pub name: String,
    /// Its type family, as a declared schema names it.
    #[serde(rename = "type")]
    pub column_type: ColumnType,
    /// The steward's note on the column; empty when there is none.
    pub description: String,
}

/// The steward-settable fields of a listing (everything but identity).
#[derive(Debug, Clone)]
pub struct ListingDetails {
    pub title: String,
    pub description: String,
    pub license_fee_cents: u64,
    pub compute_rate_cents: u64,
    pub grant_budget: u64,
    pub data_dictionary: DataDictionary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestStatus {
    Pending,
    Approved,
    Denied,
}

/// A researcher's request for access to a published listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccessRequest {
    pub request_id: String,
    pub listing_id: String,
    pub steward_tenant: TenantId,
    pub researcher_tenant: TenantId,
    /// The listing's dataset slug.
    pub connector: String,
    /// Researcher-stated purpose (bounded at the API edge; may be empty).
    pub note: String,
    pub status: RequestStatus,
    /// The query budget the approval granted: the steward's override, else
    /// the listing's included budget. Recorded in the same step as the
    /// approval, so a retry finishes the same decision. `None` unless
    /// approved.
    pub approved_budget: Option<u64>,
    /// The revocation generation of the researcher's grant on the dataset
    /// when the steward approved (0 if there was no grant yet), recorded in
    /// the same step as the approval. A first approval re-activates only a
    /// grant still at it, and a retry is refused once the grant has moved
    /// past it. `None` unless approved. Kept out of API responses.
    #[serde(skip_serializing)]
    pub approved_generation: Option<u64>,
    pub created_at_iso: String,
    pub updated_at_iso: String,
}

/// How [`CatalogRegistry::resolve`] resolves a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    /// Approve, recording the query budget (`budget_override`, else the
    /// listing's included budget) and the revocation generation of the
    /// researcher's grant on the dataset as the steward's decision saw it.
    Approve {
        budget_override: Option<u64>,
        revocation_generation: u64,
    },
    /// Deny.
    Deny,
}

#[derive(Debug, thiserror::Error)]
pub enum CatalogError {
    /// Unknown or unpublished listing — indistinguishable by design.
    #[error("listing not found")]
    NotFound,
    /// A steward cannot request access to its own dataset.
    #[error("cannot request access to your own dataset")]
    SelfRequest,
    /// The catalog's store failed, could not be reached, or holds a record
    /// the backend cannot read. Never "not found".
    #[error("catalog backend unavailable")]
    Unavailable,
}

/// Checked for every backend by `conformance::catalog_registry_conformance`.
#[async_trait]
pub trait CatalogRegistry: Send + Sync {
    /// Publish (or re-publish) a listing. Upsert per (steward, connector):
    /// the listing id is stable, details (the data dictionary included) are
    /// replaced, `published` is set. Concurrent publishes make one listing.
    async fn publish(
        &self,
        steward: TenantId,
        connector: &str,
        details: ListingDetails,
    ) -> Result<DatasetListing, TenancyError>;

    /// Withdraw a listing. Steward-only; unknown ids and other stewards'
    /// listings are indistinguishable (`None`). Existing grants are untouched.
    async fn unpublish(
        &self,
        steward: TenantId,
        listing_id: &str,
    ) -> Result<Option<DatasetListing>, TenancyError>;

    /// Every published listing (the researcher-browsable catalog).
    async fn list_published(&self) -> Result<Vec<DatasetListing>, TenancyError>;

    /// Lookup regardless of published state (steward/approval flows).
    async fn get_listing(&self, listing_id: &str) -> Result<Option<DatasetListing>, TenancyError>;

    /// File an access request against a published listing. An existing
    /// Pending request from the same researcher is returned unchanged, and
    /// concurrent requests make one; resolved history never blocks a fresh
    /// request. An unknown and an unpublished listing are both
    /// [`CatalogError::NotFound`].
    async fn request_access(
        &self,
        listing_id: &str,
        researcher: TenantId,
        note: &str,
    ) -> Result<AccessRequest, CatalogError>;

    /// Every request where the tenant is researcher or steward.
    async fn list_requests_for(&self, tenant: TenantId)
    -> Result<Vec<AccessRequest>, TenancyError>;

    /// The request `request_id`, in any status, whoever its parties are.
    /// The caller checks that the tenant asking is one, and answers anyone
    /// else as it answers an unknown id.
    async fn get_request(&self, request_id: &str) -> Result<Option<AccessRequest>, TenancyError>;

    /// Resolve a Pending request (approve or deny). Only the listing's
    /// steward may; unknown ids, other stewards' requests, and
    /// already-resolved requests are indistinguishable (`None`). Approved
    /// and Denied requests are never re-resolved: Denied is terminal, and a
    /// caller retrying an approval's grant and budget steps finds the
    /// Approved request with [`get_request`]. An approval records, in the
    /// same step, its query budget (`approved_budget`: the override, else
    /// the listing's included budget) and the revocation generation it was
    /// decided at (`approved_generation`). A request whose listing is no
    /// longer published cannot be approved (`None`, and it stays Pending);
    /// it can be denied.
    ///
    /// [`get_request`]: CatalogRegistry::get_request
    async fn resolve(
        &self,
        steward: TenantId,
        request_id: &str,
        resolution: Resolution,
    ) -> Result<Option<AccessRequest>, TenancyError>;
}

/// In-memory registry; not durable across restarts.
#[derive(Default)]
pub struct InMemoryCatalogRegistry {
    inner: Mutex<Inner>,
}

impl InMemoryCatalogRegistry {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().expect("catalog lock")
    }
}

#[derive(Default)]
struct Inner {
    listings: HashMap<String, DatasetListing>,
    requests: HashMap<String, AccessRequest>,
}

#[async_trait]
impl CatalogRegistry for InMemoryCatalogRegistry {
    async fn publish(
        &self,
        steward: TenantId,
        connector: &str,
        details: ListingDetails,
    ) -> Result<DatasetListing, TenancyError> {
        let mut inner = self.lock();
        let now = now_iso();
        if let Some(existing) = inner
            .listings
            .values_mut()
            .find(|l| l.steward_tenant == steward && l.connector == connector)
        {
            existing.title = details.title;
            existing.description = details.description;
            existing.license_fee_cents = details.license_fee_cents;
            existing.compute_rate_cents = details.compute_rate_cents;
            existing.grant_budget = details.grant_budget;
            existing.data_dictionary = details.data_dictionary;
            existing.published = true;
            existing.updated_at_iso = now;
            return Ok(existing.clone());
        }
        let listing = DatasetListing {
            listing_id: new_id(),
            steward_tenant: steward,
            connector: connector.to_owned(),
            title: details.title,
            description: details.description,
            license_fee_cents: details.license_fee_cents,
            compute_rate_cents: details.compute_rate_cents,
            grant_budget: details.grant_budget,
            data_dictionary: details.data_dictionary,
            published: true,
            created_at_iso: now.clone(),
            updated_at_iso: now,
        };
        inner
            .listings
            .insert(listing.listing_id.clone(), listing.clone());
        Ok(listing)
    }

    async fn unpublish(
        &self,
        steward: TenantId,
        listing_id: &str,
    ) -> Result<Option<DatasetListing>, TenancyError> {
        match self.lock().listings.get_mut(listing_id) {
            Some(listing) if listing.steward_tenant == steward => {
                listing.published = false;
                listing.updated_at_iso = now_iso();
                Ok(Some(listing.clone()))
            }
            _ => Ok(None),
        }
    }

    async fn list_published(&self) -> Result<Vec<DatasetListing>, TenancyError> {
        let mut out: Vec<_> = self
            .lock()
            .listings
            .values()
            .filter(|l| l.published)
            .cloned()
            .collect();
        out.sort_by(|a, b| a.created_at_iso.cmp(&b.created_at_iso));
        Ok(out)
    }

    async fn get_listing(&self, listing_id: &str) -> Result<Option<DatasetListing>, TenancyError> {
        Ok(self.lock().listings.get(listing_id).cloned())
    }

    async fn request_access(
        &self,
        listing_id: &str,
        researcher: TenantId,
        note: &str,
    ) -> Result<AccessRequest, CatalogError> {
        let mut inner = self.lock();
        let (steward, connector) = match inner.listings.get(listing_id) {
            Some(l) if l.published => (l.steward_tenant, l.connector.clone()),
            // Unknown and unpublished are the same from outside.
            _ => return Err(CatalogError::NotFound),
        };
        if steward == researcher {
            return Err(CatalogError::SelfRequest);
        }
        if let Some(pending) = inner.requests.values().find(|r| {
            r.listing_id == listing_id
                && r.researcher_tenant == researcher
                && r.status == RequestStatus::Pending
        }) {
            return Ok(pending.clone());
        }
        let now = now_iso();
        let request = AccessRequest {
            request_id: new_id(),
            listing_id: listing_id.to_owned(),
            steward_tenant: steward,
            researcher_tenant: researcher,
            connector,
            note: note.to_owned(),
            status: RequestStatus::Pending,
            approved_budget: None,
            approved_generation: None,
            created_at_iso: now.clone(),
            updated_at_iso: now,
        };
        inner
            .requests
            .insert(request.request_id.clone(), request.clone());
        Ok(request)
    }

    async fn list_requests_for(
        &self,
        tenant: TenantId,
    ) -> Result<Vec<AccessRequest>, TenancyError> {
        let mut out: Vec<_> = self
            .lock()
            .requests
            .values()
            .filter(|r| r.steward_tenant == tenant || r.researcher_tenant == tenant)
            .cloned()
            .collect();
        out.sort_by(|a, b| a.created_at_iso.cmp(&b.created_at_iso));
        Ok(out)
    }

    async fn get_request(&self, request_id: &str) -> Result<Option<AccessRequest>, TenancyError> {
        Ok(self.lock().requests.get(request_id).cloned())
    }

    async fn resolve(
        &self,
        steward: TenantId,
        request_id: &str,
        resolution: Resolution,
    ) -> Result<Option<AccessRequest>, TenancyError> {
        let mut inner = self.lock();
        let Inner { listings, requests } = &mut *inner;
        match requests.get_mut(request_id) {
            Some(request)
                if request.steward_tenant == steward
                    && request.status == RequestStatus::Pending =>
            {
                match resolution {
                    Resolution::Approve {
                        budget_override,
                        revocation_generation,
                    } => {
                        let Some(listing) = listings
                            .get(&request.listing_id)
                            .filter(|listing| listing.published)
                        else {
                            return Ok(None);
                        };
                        request.status = RequestStatus::Approved;
                        request.approved_budget = budget_override.or(Some(listing.grant_budget));
                        request.approved_generation = Some(revocation_generation);
                    }
                    Resolution::Deny => request.status = RequestStatus::Denied,
                }
                request.updated_at_iso = now_iso();
                Ok(Some(request.clone()))
            }
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn in_memory_catalog_passes_the_conformance_checks() {
        crate::conformance::catalog_registry_conformance(Arc::new(
            InMemoryCatalogRegistry::default(),
        ))
        .await;
    }
}
