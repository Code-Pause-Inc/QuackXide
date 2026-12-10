import { useEffect, useMemo, useRef, useState } from "react";
import { brand } from "../../config/brand";
import type { DatasetUploadFields, KeySetupResult } from "../../lib/crypto/protocol";
import { DriveWorkerClient } from "../../lib/crypto/workerClient";
import { readFooterInWorker } from "../../lib/datasets/footerClient";
import { errorMessage } from "../../lib/format";
import {
  type AccessRequestView,
  type BudgetView,
  type CatalogView,
  type ConnectorView,
  type DatasetListingView,
  type GrantView,
  type ListingView,
  ResearchClient,
  formatMoney,
  formatRate,
  shortId,
  tenantFromJwt,
} from "../../lib/research/client";
import { exampleQuery, quotedTableName } from "../../lib/research/dictionary";
import { runSealedQuery } from "../../lib/research/sealedQuery";
import KeySetupGate from "../KeySetupGate";
import DataDictionaryPanel from "./DataDictionaryPanel";
import DatasetList from "./DatasetList";
import DatasetUploadForm from "./DatasetUploadForm";
import IssuedGrantRow from "./IssuedGrantRow";
import RequestRow from "./RequestRow";
import PublishForm from "./PublishForm";
import QueryPanel from "./QueryPanel";
import { inputCls, primaryBtnCls, quietBtnCls } from "./styles";
import { Meter, SectionLabel, StatusChip } from "./ui";

// Research portal for both roles. Researchers see authorized datasets and the
// priced catalog, each with its data dictionary, query what they are granted
// (sealed to the verified enclave, with the result opened in the crypto
// worker after key setup, ADR 0010), and can request access;
// stewards upload and delete datasets, review requests, manage listings, and
// top up or revoke issued access. The token is pasted in (or prefilled from
// VITE_DEV_JWT) for development.

const NOTE_MAX = 1000;
/** A development build may send the plain query instead of the sealed one,
 *  when the researcher asks: the local stack (`devstack`) serves no
 *  attestation key set, so a sealed query cannot verify the enclave there.
 *  A release bundle (`vite build --mode release`, ADR 0009) leaves it out,
 *  so no SQL leaves the page in the clear. */
const PLAIN_QUERY_AVAILABLE = import.meta.env.MODE !== "release";

const RESEARCH_ACK_KEY = "research-key-acknowledged";
const researchAckKey = (identityKey: string) => `${RESEARCH_ACK_KEY}:${identityKey}`;

/** Where the researcher's key setup stands. Queries run only when `ready`. */
export type ResearchKeyState =
  | { phase: "idle" | "loading" | "ready" | "unsupported" }
  | { phase: "gate" | "refused"; info: KeySetupResult }
  | { phase: "failed"; error: string };

/** The key state a finished key setup leaves: a refused enrollment (the
 *  account's key is on another device), a browser that cannot hold a hybrid
 *  key, an enrollment that did not complete, or a key that is ready once the
 *  researcher has acknowledged the briefing on this browser. */
export function researchKeyState(info: KeySetupResult, acknowledged: boolean): ResearchKeyState {
  if (info.enrollment === "refused") return { phase: "refused", info };
  if (!info.hpkeKeyAvailable) return { phase: "unsupported" };
  if (info.enrollment === "unavailable") {
    // A key, but no service to enroll it with: only a development build on
    // the default local vault, which a release build refuses.
    return {
      phase: "failed",
      error:
        "this development build uses the local vault, which enrolls no key with the service. " +
        "Set VITE_VAULT_MODE=http and restart the dev server, or send queries in the clear (above)",
    };
  }
  if (info.enrollment !== "enrolled") {
    return { phase: "failed", error: "your key could not be enrolled with the service" };
  }
  return acknowledged ? { phase: "ready" } : { phase: "gate", info };
}

/** Why queries are not offered yet, under the authorized datasets. */
function KeyStatus({ keys, onRetry }: { keys: ResearchKeyState; onRetry: () => void }) {
  switch (keys.phase) {
    case "loading":
      return <p className="mt-3 text-xs text-slate-500">Preparing your key…</p>;
    case "gate":
    case "refused":
      return (
        <p className="mt-3 text-xs text-slate-500">
          Queries open once your key is set up on this device (above).
        </p>
      );
    case "unsupported":
      return (
        <p role="alert" className="mt-3 rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
          This browser cannot run the encryption module that opens sealed results, so it cannot
          receive them, and no query is sent from it. Use a current version of Chrome, Edge,
          Firefox or Safari.
        </p>
      );
    case "failed":
      return (
        <div role="alert" className="mt-3 rounded-md border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
          <p>Your key could not be set up: {keys.error}. No query is sent until it is.</p>
          <button type="button" onClick={onRetry} className="mt-1 font-semibold underline">
            Try again
          </button>
        </div>
      );
    default:
      return null;
  }
}

interface PortalData {
  catalog: CatalogView;
  grants: GrantView[];
  budgets: Record<string, BudgetView>;
  /** Active grants the API says have no budget (404), as opposed to a budget
   *  that failed to load. */
  unfunded: Set<string>;
  requests: AccessRequestView[];
  /** The steward's stored datasets; null when they failed to load, which
   *  `datasetsError` explains. */
  datasets: DatasetListingView | null;
  datasetsError: string | null;
  /** Connector columns for the publish form's pre-fill; empty when they
   *  failed to load, which leaves the columns to the steward. */
  connectors: ConnectorView[];
}

function findListing(
  listings: ListingView[],
  steward: string,
  connector: string,
): ListingView | undefined {
  return listings.find((l) => l.steward_tenant === steward && l.connector === connector);
}

export default function ResearchPortal() {
  const [token, setToken] = useState(import.meta.env.VITE_DEV_JWT ?? "");
  const [data, setData] = useState<PortalData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [requestingId, setRequestingId] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [showPublishForm, setShowPublishForm] = useState(false);
  const [showUploadForm, setShowUploadForm] = useState(false);
  const [uploadTarget, setUploadTarget] = useState("");
  /** The crypto worker that sets up keys, seals uploads and queries, and
   *  opens results, started on first use. */
  const workerRef = useRef<DriveWorkerClient | null>(null);
  const [keys, setKeys] = useState<ResearchKeyState>({ phase: "idle" });
  /** Whether key setup has started since the portal last connected. */
  const keySetupStarted = useRef(false);
  const [plainQuery, setPlainQuery] = useState(false);

  useEffect(() => () => workerRef.current?.terminate(), []);

  const me = useMemo(() => tenantFromJwt(token), [token]);
  const client = () => new ResearchClient(brand.apiBaseUrl, token);

  const worker = () => {
    workerRef.current ??= new DriveWorkerClient();
    return workerRef.current;
  };

  /** Seal and upload in the crypto worker, under this portal's token. */
  const uploadDataset = async (fields: DatasetUploadFields) => {
    await worker().setSession(token);
    return worker().uploadDataset(fields);
  };

  /** Create and enroll this browser's key for the signed-in researcher if it
   *  has none, in the crypto worker, as the drive does. */
  const setUpKeys = async () => {
    keySetupStarted.current = true;
    setKeys({ phase: "loading" });
    try {
      await worker().setSession(token);
      const info = await worker().setupKeys();
      const acknowledged = localStorage.getItem(researchAckKey(info.identityKey)) === "1";
      setKeys(researchKeyState(info, acknowledged));
    } catch (err) {
      setKeys({ phase: "failed", error: errorMessage(err, "key setup failed") });
    }
  };

  /** A researcher with access sets up a key before the first query: on
   *  connecting, or when a later reload first finds their grant (once a
   *  steward approves their request, say). */
  const setUpKeysOnFirstGrant = (loaded: PortalData) => {
    if (keySetupStarted.current) return;
    const researcher = tenantFromJwt(token);
    if (loaded.grants.some((g) => g.researcher_tenant === researcher && !g.revoked)) {
      void setUpKeys();
    }
  };

  const refresh = async () => {
    const c = client();
    // A listing that fails leaves the rest of the portal usable.
    const datasets = c.datasets().then(
      (listing) => ({ listing, error: null }),
      (err: unknown) => ({ listing: null, error: errorMessage(err, "failed to load your datasets") }),
    );
    // Only a pre-fill: failing to load it leaves the rest usable.
    const connectors = c.connectors().catch((): ConnectorView[] => []);
    const [catalog, grants, requests] = await Promise.all([
      c.catalog(),
      c.grants(),
      c.myRequests(),
    ]);
    const active = grants.filter((g) => !g.revoked);
    // `undefined` when the read failed: neither funded nor unfunded.
    const budgetList = await Promise.all(
      active.map(async (g) => {
        try {
          return [g.grant_id, await c.budget(g.grant_id)] as const;
        } catch {
          return [g.grant_id, undefined] as const;
        }
      }),
    );
    const budgets: Record<string, BudgetView> = {};
    const unfunded = new Set<string>();
    for (const [grantId, budget] of budgetList) {
      if (budget) budgets[grantId] = budget;
      else if (budget === null) unfunded.add(grantId);
    }
    const stored = await datasets;
    const next: PortalData = {
      catalog,
      grants,
      budgets,
      unfunded,
      requests,
      connectors: await connectors,
      datasets: stored.listing,
      datasetsError: stored.error,
    };
    setData(next);
    setUpKeysOnFirstGrant(next);
    return next;
  };

  const connect = async () => {
    setError(null);
    setLoading(true);
    // Each connection sets up keys afresh, for whoever the token names.
    keySetupStarted.current = false;
    setKeys({ phase: "idle" });
    try {
      await refresh();
    } catch (err) {
      setError(errorMessage(err, "failed to load the portal"));
      setData(null);
    } finally {
      setLoading(false);
    }
  };

  /** Runs an action, then reloads everything from the API. */
  const act = async (key: string, run: () => Promise<unknown>) => {
    setBusy(key);
    setError(null);
    try {
      await run();
      await refresh();
      return true;
    } catch (err) {
      setError(errorMessage(err, "action failed"));
      return false;
    } finally {
      setBusy(null);
    }
  };

  const submitRequest = async (listingId: string) => {
    const ok = await act(`request:${listingId}`, () =>
      client().requestAccess(listingId, note.trim()),
    );
    if (ok) {
      setRequestingId(null);
      setNote("");
    }
  };

  const authorized = useMemo(() => {
    if (!data || !me) return [];
    return data.grants
      .filter((g) => g.researcher_tenant === me && !g.revoked)
      .map((grant) => ({
        grant,
        listing: findListing(data.catalog.listings, grant.steward_tenant, grant.connector),
        budget: data.budgets[grant.grant_id],
      }));
  }, [data, me]);

  /** My latest request per listing; the API returns requests oldest-first. */
  const requestByListing = useMemo(() => {
    const map = new Map<string, AccessRequestView>();
    if (!data || !me) return map;
    for (const request of data.requests) {
      if (request.researcher_tenant === me) map.set(request.listing_id, request);
    }
    return map;
  }, [data, me]);

  const incomingPending = useMemo(
    () =>
      !data || !me
        ? []
        : data.requests.filter((r) => r.steward_tenant === me && r.status === "pending"),
    [data, me],
  );

  /** My approvals that left no grant, or an active grant the API says has no
   *  budget (a 502 from the grant or budget step); approving again finishes
   *  them. Revoked grants are left out: the API refuses to retry past a revoke.
   *  A budget that failed to load counts as neither. */
  const unfinishedApprovals = useMemo(() => {
    if (!data || !me) return [];
    return data.requests.filter((r) => {
      if (r.steward_tenant !== me || r.status !== "approved") return false;
      const grant = data.grants.find(
        (g) =>
          g.steward_tenant === me &&
          g.researcher_tenant === r.researcher_tenant &&
          g.connector === r.connector,
      );
      return !grant || data.unfunded.has(grant.grant_id);
    });
  }, [data, me]);

  const myListings = useMemo(
    () => (!data || !me ? [] : data.catalog.listings.filter((l) => l.steward_tenant === me)),
    [data, me],
  );

  const issuedGrants = useMemo(
    () =>
      !data || !me ? [] : data.grants.filter((g) => g.steward_tenant === me && !g.revoked),
    [data, me],
  );

  const listingTitleFor = (steward: string, connector: string): string =>
    (data && findListing(data.catalog.listings, steward, connector)?.title) ?? connector;

  const hasActiveAccess = (listing: ListingView) =>
    authorized.some(
      (a) =>
        a.grant.steward_tenant === listing.steward_tenant &&
        a.grant.connector === listing.connector,
    );

  return (
    <section className="space-y-4">
      <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
        <label
          htmlFor="research-token"
          className="block text-xs font-medium uppercase tracking-widest text-slate-400"
        >
          Research access token
        </label>
        <div className="mt-2 flex gap-2">
          <input
            id="research-token"
            type="password"
            value={token}
            onChange={(ev) => setToken(ev.target.value)}
            placeholder="Bearer JWT issued for your tenant"
            className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
          />
          <button
            type="button"
            onClick={connect}
            disabled={!token || loading}
            className="rounded-lg bg-teal-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-teal-400 disabled:opacity-40"
          >
            {loading ? "Loading…" : "Open portal"}
          </button>
        </div>
      </div>

      {error && (
        <p role="alert" className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-200">
          {error}
        </p>
      )}

      {data && !plainQuery && (keys.phase === "gate" || keys.phase === "refused") && (
        <KeySetupGate
          purpose="research"
          info={keys.info}
          onAcknowledge={() => {
            localStorage.setItem(researchAckKey(keys.info.identityKey), "1");
            setKeys({ phase: "ready" });
          }}
        />
      )}

      {data && (
        <div className="rounded-2xl bg-white text-slate-900 shadow-sm ring-1 ring-slate-200">
          <header className="border-b border-slate-100 px-6 py-5">
            <h1 className="text-base font-semibold tracking-tight">Research data access</h1>
            <p className="mt-1 text-xs text-slate-500">
              Datasets remain sealed to their stewards. Queries return aggregate results only;
              small cohorts are suppressed before release.
            </p>
          </header>

          <div className="px-6 py-5">
            <SectionLabel>Authorized datasets</SectionLabel>
            {PLAIN_QUERY_AVAILABLE && authorized.length > 0 && (
              <label className="mt-2 flex items-center gap-2 text-[11px] text-slate-500">
                <input
                  type="checkbox"
                  checked={plainQuery}
                  onChange={(ev) => setPlainQuery(ev.target.checked)}
                />
                Send queries in the clear (development build only, for the local stack, which
                cannot attest an enclave)
              </label>
            )}
            {authorized.length > 0 && !plainQuery && <KeyStatus keys={keys} onRetry={setUpKeys} />}
            {authorized.length === 0 ? (
              <p className="mt-3 text-sm text-slate-500">
                None yet. Request access from the catalog below; approved datasets appear here
                with their query allowance.
              </p>
            ) : (
              <ul className="mt-3 divide-y divide-slate-100">
                {authorized.map(({ grant, listing, budget }) => (
                  <li key={grant.grant_id} className="py-4">
                    <div className="flex items-center gap-6">
                      <div className="min-w-0 flex-1">
                        <p className="truncate text-sm font-medium">
                          {listing?.title ?? grant.connector}
                        </p>
                        <p className="mt-0.5 text-xs text-slate-500">
                          steward {shortId(grant.steward_tenant)} · dataset {grant.connector}
                        </p>
                      </div>
                      <div className="w-48">
                        <p className="text-right text-xs tabular-nums text-slate-600">
                          {budget
                            ? `${budget.remaining} of ${budget.limit} queries left`
                            : "allowance unavailable"}
                        </p>
                        <div className="mt-1.5">
                          <Meter spent={budget?.spent ?? 0} limit={budget?.limit ?? 0} />
                        </div>
                      </div>
                      <StatusChip tone="active" label="Active" />
                    </div>
                    {listing ? (
                      <>
                        <DataDictionaryPanel dictionary={listing.data_dictionary} />
                        {(plainQuery || keys.phase === "ready") && (
                          <QueryPanel
                            initialSql={exampleQuery(listing.data_dictionary.table)}
                            table={listing.data_dictionary.table}
                            budget={budget}
                            run={(sql) =>
                              plainQuery
                                ? client()
                                    .researchQuery(grant.steward_tenant, grant.connector, sql)
                                    .then((view) => ({ view, sealed: false }))
                                : runSealedQuery(worker(), token, grant, sql)
                            }
                            onRan={() =>
                              refresh().then(
                                () => undefined,
                                (err: unknown) =>
                                  setError(errorMessage(err, "failed to reload the portal")),
                              )
                            }
                          />
                        )}
                      </>
                    ) : (
                      <DataDictionaryPanel
                        dictionary={{ table: quotedTableName(grant.connector), columns: [] }}
                        withdrawn
                      />
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="border-t border-slate-100 px-6 py-5">
            <SectionLabel>Dataset catalog</SectionLabel>
            {data.catalog.listings.length === 0 ? (
              <p className="mt-3 text-sm text-slate-500">No datasets are currently published.</p>
            ) : (
              <ul className="mt-3 divide-y divide-slate-100">
                {data.catalog.listings.map((listing) => {
                  const currency = data.catalog.currency;
                  const request = requestByListing.get(listing.listing_id);
                  const own = me !== null && listing.steward_tenant === me;
                  const active = hasActiveAccess(listing);
                  const open = requestingId === listing.listing_id;
                  return (
                    <li key={listing.listing_id} className="py-4">
                      <div className="flex items-start gap-6">
                        <div className="min-w-0 flex-1">
                          <p className="text-sm font-medium">{listing.title}</p>
                          {listing.description && (
                            <p className="mt-1 text-xs leading-relaxed text-slate-500">
                              {listing.description}
                            </p>
                          )}
                          <p className="mt-1.5 text-xs text-slate-400">
                            steward {shortId(listing.steward_tenant)} · includes{" "}
                            {listing.grant_budget} queries
                          </p>
                        </div>
                        <div className="text-right">
                          <p className="text-sm font-medium tabular-nums">
                            {formatMoney(listing.license_fee_cents, currency)}
                            <span className="ml-1 text-xs font-normal text-slate-400">
                              license
                            </span>
                          </p>
                          <p className="mt-0.5 text-xs tabular-nums text-slate-500">
                            {formatRate(listing.compute_rate_cents, currency)}
                          </p>
                        </div>
                        <div className="w-36 text-right">
                          {own ? (
                            <StatusChip tone="own" label="Your dataset" />
                          ) : active ? (
                            <StatusChip tone="active" label="Access active" />
                          ) : request?.status === "pending" ? (
                            <StatusChip tone="pending" label="Pending" />
                          ) : (
                            <div className="space-y-1.5">
                              {request?.status === "denied" && (
                                <StatusChip tone="declined" label="Declined" />
                              )}
                              <button
                                type="button"
                                onClick={() => {
                                  setRequestingId(open ? null : listing.listing_id);
                                  setNote("");
                                }}
                                className="w-full rounded-lg border border-teal-600 px-3 py-1.5 text-xs font-semibold text-teal-700 hover:bg-teal-50"
                              >
                                {request?.status === "denied"
                                  ? "Request again"
                                  : "Request access"}
                              </button>
                            </div>
                          )}
                        </div>
                      </div>
                      <DataDictionaryPanel dictionary={listing.data_dictionary} />
                      {open && !own && !active && request?.status !== "pending" && (
                        <div className="mt-3 flex gap-2 rounded-lg bg-slate-50 p-3 ring-1 ring-slate-100">
                          <input
                            type="text"
                            value={note}
                            onChange={(ev) => setNote(ev.target.value)}
                            maxLength={NOTE_MAX}
                            placeholder="Purpose of access (e.g. IRB / protocol reference) — optional"
                            className={`${inputCls} flex-1`}
                          />
                          <button
                            type="button"
                            onClick={() => submitRequest(listing.listing_id)}
                            disabled={busy !== null}
                            className={primaryBtnCls}
                          >
                            {busy === `request:${listing.listing_id}`
                              ? "Sending…"
                              : "Submit request"}
                          </button>
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </div>

          <footer className="border-t border-slate-100 px-6 py-3 text-[11px] text-slate-500">
            Aggregate-only queries · small-cohort suppression · every query is metered against
            your allowance and audited. Billing is handled by {brand.publicName} on behalf of
            data stewards.
          </footer>
        </div>
      )}

      {data && (
        <div className="rounded-2xl bg-white text-slate-900 shadow-sm ring-1 ring-slate-200">
          <header className="border-b border-slate-100 px-6 py-5">
            <h1 className="text-base font-semibold tracking-tight">Data stewardship</h1>
            <p className="mt-1 text-xs text-slate-500">
              Publish datasets to the catalog, review access requests, and manage issued
              access. Your data never leaves its sealed form; approvals only permit metered
              aggregate queries.
            </p>
          </header>

          {incomingPending.length > 0 && (
            <div className="px-6 py-5">
              <SectionLabel>Access requests</SectionLabel>
              <ul className="mt-3 divide-y divide-slate-100">
                {incomingPending.map((request) => (
                  <RequestRow
                    key={request.request_id}
                    title={listingTitleFor(request.steward_tenant, request.connector)}
                    researcher={request.researcher_tenant}
                    when={request.created_at_iso.slice(0, 10)}
                    note={request.note ? `“${request.note}”` : "No purpose stated."}
                  >
                    <button
                      type="button"
                      disabled={busy !== null}
                      onClick={() =>
                        act(`approve:${request.request_id}`, () =>
                          client().approveRequest(request.request_id),
                        )
                      }
                      className={primaryBtnCls}
                    >
                      {busy === `approve:${request.request_id}` ? "Approving…" : "Approve"}
                    </button>
                    <button
                      type="button"
                      disabled={busy !== null}
                      onClick={() =>
                        act(`deny:${request.request_id}`, () =>
                          client().denyRequest(request.request_id),
                        )
                      }
                      className={quietBtnCls}
                    >
                      Decline
                    </button>
                  </RequestRow>
                ))}
              </ul>
            </div>
          )}

          {unfinishedApprovals.length > 0 && (
            <div
              className={`px-6 py-5 ${incomingPending.length > 0 ? "border-t border-slate-100" : ""}`}
            >
              <SectionLabel>Unfinished approvals</SectionLabel>
              <p className="mt-1 text-xs text-slate-500">
                These approvals did not finish issuing access or its query allowance. Retry
                to finish them.
              </p>
              <ul className="mt-3 divide-y divide-slate-100">
                {unfinishedApprovals.map((request) => (
                  <RequestRow
                    key={request.request_id}
                    title={listingTitleFor(request.steward_tenant, request.connector)}
                    researcher={request.researcher_tenant}
                    when={`approved ${request.updated_at_iso.slice(0, 10)}`}
                  >
                    <button
                      type="button"
                      disabled={busy !== null}
                      onClick={() =>
                        act(`approve:${request.request_id}`, () =>
                          client().approveRequest(request.request_id),
                        )
                      }
                      className={primaryBtnCls}
                    >
                      {busy === `approve:${request.request_id}` ? "Retrying…" : "Retry approval"}
                    </button>
                  </RequestRow>
                ))}
              </ul>
            </div>
          )}

          <div
            className={`px-6 py-5 ${incomingPending.length > 0 || unfinishedApprovals.length > 0 ? "border-t border-slate-100" : ""}`}
          >
            <div className="flex items-center justify-between">
              <SectionLabel>Stored datasets</SectionLabel>
              <button
                type="button"
                onClick={() => {
                  setUploadTarget("");
                  setShowUploadForm(!showUploadForm);
                }}
                disabled={!data.datasets}
                className={quietBtnCls}
              >
                {showUploadForm ? "Close" : "Upload a dataset"}
              </button>
            </div>
            {data.datasetsError && (
              <p role="alert" className="mt-3 text-xs text-rose-600">
                Your datasets could not be loaded: {data.datasetsError}
              </p>
            )}
            {data.datasets && showUploadForm && (
              <DatasetUploadForm
                key={uploadTarget}
                datasets={data.datasets.datasets}
                maxBytes={data.datasets.dataset_max_bytes}
                initialDataset={uploadTarget}
                readFooter={(file) => readFooterInWorker(file)}
                onUpload={uploadDataset}
                onUploaded={() => {
                  refresh().catch((err: unknown) =>
                    setError(errorMessage(err, "failed to reload the portal")),
                  );
                }}
              />
            )}
            {data.datasets && (
              <DatasetList
                datasets={data.datasets.datasets}
                unfinishedDeletions={data.datasets.unfinished_deletions}
                busy={busy !== null}
                deleting={busy?.startsWith("delete:") ? busy.slice("delete:".length) : null}
                onReupload={(dataset) => {
                  setUploadTarget(dataset);
                  setShowUploadForm(true);
                }}
                onDelete={(dataset) =>
                  act(`delete:${dataset}`, () => client().deleteDataset(dataset))
                }
              />
            )}
          </div>

          <div className="border-t border-slate-100 px-6 py-5">
            <div className="flex items-center justify-between">
              <SectionLabel>Published listings</SectionLabel>
              <button
                type="button"
                onClick={() => setShowPublishForm(!showPublishForm)}
                className={quietBtnCls}
              >
                {showPublishForm ? "Close" : "Publish a dataset"}
              </button>
            </div>
            {showPublishForm && (
              <PublishForm
                busy={busy === "publish"}
                currency={data.catalog.currency}
                datasets={data.datasets?.datasets.map((d) => d.dataset) ?? []}
                connectors={data.connectors}
                uploads={data.datasets?.datasets ?? []}
                onPublish={(body) =>
                  act("publish", () => client().publishListing(body)).then(
                    (ok) => ok && setShowPublishForm(false),
                  )
                }
              />
            )}
            {myListings.length === 0 ? (
              <p className="mt-3 text-sm text-slate-500">
                Nothing published. Listings make a sealed dataset discoverable — with your
                license fee and compute rate — without exposing any of its contents.
              </p>
            ) : (
              <ul className="mt-3 divide-y divide-slate-100">
                {myListings.map((listing) => (
                  <li key={listing.listing_id} className="flex items-center gap-6 py-4">
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-sm font-medium">{listing.title}</p>
                      <p className="mt-0.5 text-xs text-slate-500">
                        dataset {listing.connector} · includes {listing.grant_budget} queries
                      </p>
                    </div>
                    <p className="text-xs tabular-nums text-slate-600">
                      {formatMoney(listing.license_fee_cents, data.catalog.currency)} license ·{" "}
                      {formatRate(listing.compute_rate_cents, data.catalog.currency)}
                    </p>
                    <button
                      type="button"
                      disabled={busy !== null}
                      onClick={() =>
                        act(`withdraw:${listing.listing_id}`, () =>
                          client().withdrawListing(listing.listing_id),
                        )
                      }
                      className={quietBtnCls}
                    >
                      {busy === `withdraw:${listing.listing_id}` ? "Withdrawing…" : "Withdraw"}
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>

          {issuedGrants.length > 0 && (
            <div className="border-t border-slate-100 px-6 py-5">
              <SectionLabel>Issued access</SectionLabel>
              <ul className="mt-3 divide-y divide-slate-100">
                {issuedGrants.map((grant) => (
                  <IssuedGrantRow
                    key={grant.grant_id}
                    grant={grant}
                    budget={data.budgets[grant.grant_id]}
                    title={listingTitleFor(grant.steward_tenant, grant.connector)}
                    busy={busy !== null}
                    onTopUp={(grantId, additional) =>
                      act(`topup:${grantId}`, () => client().topUpBudget(grantId, additional))
                    }
                    onRevoke={(grantId) =>
                      act(`revoke:${grantId}`, () => client().revokeGrant(grantId))
                    }
                  />
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
