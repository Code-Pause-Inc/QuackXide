// Main-thread promise API over the crypto worker; correlates requests with
// responses so UI code never touches postMessage.

import { resolveVaultConfig } from "../../config/vault";
import type { DatasetUploadResult } from "./datasetUpload";
import type { ResearchQueryFields } from "./researchQuery";
import type {
  DatasetUploadFields,
  DownloadResult,
  DriveFileSummary,
  EnclaveStatus,
  KeySetupResult,
  OpenedResearchResult,
  ResearchQueryAnswer,
  WorkerRequest,
  WorkerResponse,
} from "./protocol";

type ProgressHandler = (done: number, total: number) => void;

/** Omit distributed over a union (plain Omit collapses union members). */
type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;

interface Pending {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  onProgress?: ProgressHandler;
}

export class DriveWorkerClient {
  private readonly worker: Worker;
  private readonly pending = new Map<number, Pending>();
  private nextId = 1;

  constructor() {
    this.worker = new Worker(new URL("./worker.ts", import.meta.url), { type: "module" });
    this.worker.onmessage = (ev: MessageEvent) => this.onMessage(ev.data as WorkerResponse);
    // Development: the UI thread supplies the build-time dev token. Posted
    // first, so the worker has it before any other request. A malformed token
    // leaves the worker without a session, and vault calls report that.
    const devJwt = resolveVaultConfig(import.meta.env).devJwt;
    if (devJwt) this.setSession(devJwt).catch(() => undefined);
  }

  terminate(): void {
    this.worker.terminate();
    for (const entry of this.pending.values()) {
      entry.reject(new Error("crypto worker terminated"));
    }
    this.pending.clear();
  }

  private onMessage(msg: WorkerResponse): void {
    const entry = this.pending.get(msg.id);
    if (!entry) return;
    if (msg.type === "progress") {
      entry.onProgress?.(msg.done, msg.total);
      return;
    }
    this.pending.delete(msg.id);
    if (msg.type === "result") {
      entry.resolve(msg.result);
    } else {
      entry.reject(new Error(msg.message));
    }
  }

  private call<T>(
    req: DistributiveOmit<WorkerRequest, "id">,
    onProgress?: ProgressHandler,
  ): Promise<T> {
    const id = this.nextId;
    this.nextId += 1;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, { resolve: resolve as (v: unknown) => void, reject, onProgress });
      this.worker.postMessage({ ...req, id } as WorkerRequest);
    });
  }

  /** Deliver or replace the session bearer token. A refreshed token takes
   *  effect for the next vault request without restarting the worker. */
  setSession(token: string): Promise<null> {
    return this.call<null>({ op: "session", token });
  }

  /** Verify the enclave (cached) and report its key id and expiry. */
  verifyEnclave(): Promise<EnclaveStatus> {
    return this.call<EnclaveStatus>({ op: "verifyEnclave" });
  }

  invalidateEnclave(): Promise<void> {
    return this.call<void>({ op: "invalidateEnclave" });
  }

  /** Seal a research query to the verified enclave and send it. Resolves
   *  with a handle to its sealed result, which stays in the worker, or the
   *  API's refusal. */
  researchQuery(fields: ResearchQueryFields): Promise<ResearchQueryAnswer> {
    return this.call<ResearchQueryAnswer>({ op: "researchQuery", ...fields });
  }

  /** Check a sealed result against the request it answers and open it, in
   *  the worker. Resolves with the result, or with why it was discarded. */
  openResearchResult(resultId: string): Promise<OpenedResearchResult> {
    return this.call<OpenedResearchResult>({ op: "openResearchResult", resultId });
  }

  /** Create this browser's keys for the signed-in identity if it has none,
   *  and enroll the public key (create-once). The drive and the research
   *  portal both start here. */
  setupKeys(): Promise<KeySetupResult> {
    return this.call<KeySetupResult>({ op: "setupKeys" });
  }

  upload(file: File, onProgress?: ProgressHandler): Promise<DriveFileSummary> {
    return this.call<DriveFileSummary>({ op: "upload", file }, onProgress);
  }

  list(): Promise<DriveFileSummary[]> {
    return this.call<DriveFileSummary[]>({ op: "list" });
  }

  download(objectId: string, onProgress?: ProgressHandler): Promise<DownloadResult> {
    return this.call<DownloadResult>({ op: "download", objectId }, onProgress);
  }

  remove(objectId: string): Promise<{ objectId: string }> {
    return this.call<{ objectId: string }>({ op: "remove", objectId });
  }

  /** Seal a Parquet file in the worker and upload it as a dataset. */
  uploadDataset(fields: DatasetUploadFields): Promise<DatasetUploadResult> {
    return this.call<DatasetUploadResult>({ op: "uploadDataset", ...fields });
  }
}
