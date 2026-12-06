import { useState } from "react";
import { formatBytes } from "../../lib/format";
import type { DatasetView } from "../../lib/research/client";
import { dangerBtnCls, quietBtnCls } from "./styles";

/** A snapshot's write time as UTC, to the minute. */
function writtenAt(iso: string): string {
  return `${iso.slice(0, 16).replace("T", " ")} UTC`;
}

/** The steward's stored datasets, as storage holds them: ids, sizes and
 *  suites of ciphertext, never contents (`GET /api/v1/datasets`), and the
 *  deletions that did not finish. */
export default function DatasetList({
  datasets,
  unfinishedDeletions = [],
  busy = false,
  deleting = null,
  onReupload,
  onDelete,
}: {
  datasets: DatasetView[];
  /** Deleted datasets with something still stored under them, which
   *  deleting again finishes. */
  unfinishedDeletions?: string[];
  /** Another action is running: every button waits. */
  busy?: boolean;
  /** The dataset being deleted, if any. */
  deleting?: string | null;
  /** Opens the upload form for an uploaded dataset. */
  onReupload?: (dataset: string) => void;
  /** Deletes a dataset, once the steward has confirmed it. */
  onDelete?: (dataset: string) => void;
}) {
  if (datasets.length === 0 && unfinishedDeletions.length === 0) {
    return (
      <p className="mt-3 text-sm text-slate-500">
        No stored datasets. Upload a Parquet file: it is sealed on this device, and only the
        ciphertext is stored.
      </p>
    );
  }
  return (
    <ul className="mt-3 divide-y divide-slate-100" aria-label="Stored datasets">
      {datasets.map((d) => (
        <DatasetRow
          key={d.dataset}
          dataset={d}
          busy={busy}
          deleting={deleting === d.dataset}
          onReupload={onReupload}
          onDelete={onDelete}
        />
      ))}
      {unfinishedDeletions.map((dataset) => (
        <li key={`unfinished:${dataset}`} className="flex items-center gap-6 py-3">
          <div className="min-w-0 flex-1">
            <p className="truncate font-mono text-sm font-medium">{dataset}</p>
            <p className="mt-0.5 text-xs text-rose-600">
              Deletion did not finish. Nothing of it can be queried; delete it again to remove what
              is still stored.
            </p>
          </div>
          {onDelete && (
            <button
              type="button"
              disabled={busy}
              onClick={() => onDelete(dataset)}
              aria-label={`Finish deleting ${dataset}`}
              className={quietBtnCls}
            >
              {deleting === dataset ? "Deleting…" : "Finish deleting"}
            </button>
          )}
        </li>
      ))}
    </ul>
  );
}

/** One stored dataset, with re-upload for an upload and a two-step delete:
 *  the first click asks, the second deletes. */
function DatasetRow({
  dataset: d,
  busy,
  deleting,
  onReupload,
  onDelete,
}: {
  dataset: DatasetView;
  busy: boolean;
  deleting: boolean;
  onReupload?: (dataset: string) => void;
  onDelete?: (dataset: string) => void;
}) {
  const [confirmDelete, setConfirmDelete] = useState(false);
  return (
    <li className="py-3">
      <div className="flex items-center gap-6">
        <div className="min-w-0 flex-1">
          <p className="truncate font-mono text-sm font-medium">{d.dataset}</p>
          <p className="mt-0.5 text-xs text-slate-500">
            {d.object_count} {d.object_count === 1 ? "object" : "objects"} ·{" "}
            {formatBytes(d.ciphertext_bytes)} ciphertext · {d.suite ?? "record unreadable"} ·{" "}
            written {writtenAt(d.written_at)}
          </p>
        </div>
        <div className="flex items-center gap-1.5">
          {onReupload && d.dataset.startsWith("upload_") && !confirmDelete && (
            <button
              type="button"
              onClick={() => onReupload(d.dataset)}
              aria-label={`Re-upload ${d.dataset}`}
              className={quietBtnCls}
            >
              Re-upload
            </button>
          )}
          {onDelete && (
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                if (confirmDelete) onDelete(d.dataset);
                setConfirmDelete(!confirmDelete);
              }}
              aria-label={confirmDelete ? `Confirm deleting ${d.dataset}` : `Delete ${d.dataset}`}
              className={confirmDelete ? dangerBtnCls : quietBtnCls}
            >
              {deleting ? "Deleting…" : confirmDelete ? "Confirm delete" : "Delete"}
            </button>
          )}
          {confirmDelete && (
            <button type="button" onClick={() => setConfirmDelete(false)} className={quietBtnCls}>
              Cancel
            </button>
          )}
        </div>
      </div>
      {confirmDelete && (
        <p className="mt-2 text-xs text-rose-600">
          Deleting withdraws its listing, declines pending requests, revokes every grant on it and
          deletes its stored ciphertext. This cannot be undone, and its name cannot be used again.
          {!d.dataset.startsWith("upload_") && (
            <> The {d.dataset} connector will not sync for this tenant again.</>
          )}
        </p>
      )}
    </li>
  );
}
