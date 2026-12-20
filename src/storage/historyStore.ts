import {
  DEFAULT_DOH_ENDPOINT,
  IANA_ROOT_TRUST_ANCHORS,
  type TrustAnchor,
} from '../dns/constants';
import type { AnalysisSnapshot, SpfDomainNode, ValidationStatus } from '../dns/types';

const HISTORY_STORAGE_KEY = 'digdeep:history:v1';
const IDB_MIGRATED_FLAG_KEY = 'digdeep:history:migrated-idb:v1';
const SETTINGS_STORAGE_KEY = 'digdeep:settings:v1';
const THEME_STORAGE_KEY = 'digdeep:theme:v1';

export const IDB_DATABASE_NAME = 'digdeep-archive-db';
export const IDB_DATABASE_VERSION = 1;
export const IDB_SNAPSHOTS_STORE = 'snapshots';

const MAX_DEFAULT_SNAPSHOTS = 60;
const MAX_INDEXEDDB_SNAPSHOTS = 500;
const ESTIMATED_LOCALSTORAGE_QUOTA = 5 * 1024 * 1024; // 5 MiB typical browser quota
const ESTIMATED_INDEXEDDB_QUOTA = 250 * 1024 * 1024; // 250 MiB logical soft bar for browser disk archive

export interface UserSettings {
  dohEndpoint: string;
  customDohEndpoints: string[];
  trustAnchors: TrustAnchor[];
  showSoaAndNs: boolean;
  showStandbyKeys: boolean;
  layoutDirection: 'TB' | 'LR';
  /** Dock Inspect Wire / Dissect Hex in a right-hand split drawer on xl+ (>= 1280px) viewports */
  dockWireDrawerDesktop?: boolean;
}

export const DEFAULT_USER_SETTINGS: UserSettings = {
  dohEndpoint: DEFAULT_DOH_ENDPOINT,
  customDohEndpoints: [],
  trustAnchors: IANA_ROOT_TRUST_ANCHORS,
  showSoaAndNs: false,
  showStandbyKeys: true,
  layoutDirection: 'TB',
  dockWireDrawerDesktop: true,
};

export function loadTheme(): 'dark' | 'light' {
  try {
    const val = localStorage.getItem(THEME_STORAGE_KEY);
    if (val === 'light' || val === 'dark') return val;
  } catch {
    // ignore storage errors
  }
  return 'dark';
}

export function saveTheme(theme: 'dark' | 'light'): void {
  try {
    localStorage.setItem(THEME_STORAGE_KEY, theme);
  } catch {
    // ignore
  }
}

export function loadUserSettings(): UserSettings {
  try {
    const raw = localStorage.getItem(SETTINGS_STORAGE_KEY);
    if (!raw) return DEFAULT_USER_SETTINGS;
    const parsed = JSON.parse(raw) as Partial<UserSettings>;
    // Ensure built-in IANA anchors stay up to date while preserving enabled flags and custom anchors
    const savedAnchors = Array.isArray(parsed.trustAnchors) ? parsed.trustAnchors : [];
    const mergedAnchors: TrustAnchor[] = IANA_ROOT_TRUST_ANCHORS.map((builtin) => {
      const match = savedAnchors.find((a) => a.id === builtin.id);
      return match ? { ...builtin, enabled: match.enabled } : builtin;
    });
    for (const custom of savedAnchors) {
      if (!custom.builtin && !mergedAnchors.some((m) => m.id === custom.id)) {
        mergedAnchors.push(custom);
      }
    }
    return {
      dohEndpoint: parsed.dohEndpoint || DEFAULT_DOH_ENDPOINT,
      customDohEndpoints: Array.isArray(parsed.customDohEndpoints)
        ? parsed.customDohEndpoints.filter((u): u is string => typeof u === 'string')
        : [],
      trustAnchors: mergedAnchors,
      showSoaAndNs: Boolean(parsed.showSoaAndNs),
      showStandbyKeys: parsed.showStandbyKeys ?? true,
      layoutDirection: parsed.layoutDirection === 'LR' ? 'LR' : 'TB',
      dockWireDrawerDesktop: parsed.dockWireDrawerDesktop ?? true,
    };
  } catch {
    return DEFAULT_USER_SETTINGS;
  }
}

export function saveUserSettings(settings: UserSettings): void {
  try {
    localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(settings));
  } catch {
    // ignore
  }
}

function spfNodeHasBogus(node: SpfDomainNode | undefined): boolean {
  if (!node) return false;
  if (node.dnssecStatus === 'bogus') return true;
  return node.terms.some((t) => spfNodeHasBogus(t.childNode));
}

export function normalizeLegacySnapshotStatus(snap: AnalysisSnapshot): AnalysisSnapshot {
  if (snap.overallStatus !== 'bogus') {
    return snap;
  }
  const mode = snap.mode ?? 'dnssec';
  if (mode !== 'mail' && mode !== 'web' && !snap.emailDane) {
    return snap;
  }

  const anyZoneBogus = snap.zones.some(
    (z) =>
      z.status === 'bogus' ||
      z.rrsets.some((r) => r.status === 'bogus') ||
      z.negativeNodes.some((n) => n.status === 'bogus') ||
      z.dnskeys.some((k) => k.status === 'bogus') ||
      z.dsVerifications.some((d) => d.status === 'bogus') ||
      z.zonemd?.dnssecStatus === 'bogus'
  );
  if (anyZoneBogus || snap.consensusAnalysis?.overallVerdict === 'dnssec-bogus') {
    return snap;
  }

  const m = snap.mailAnalysis;
  const anyMailDnssecBogus = Boolean(
    m &&
      (m.mxDnssecStatus === 'bogus' ||
        m.mxHosts.some(
          (h) =>
            h.ipv4Status === 'bogus' ||
            h.ipv6Status === 'bogus' ||
            h.dane.dnssecStatus === 'bogus' ||
            h.addresses.some((a) => a.ptrDnssecStatus === 'bogus')
        ) ||
        spfNodeHasBogus(m.spf.rootNode) ||
        m.dmarc.dnssecStatus === 'bogus' ||
        m.dkim.selectors.some((s) => s.dnssecStatus === 'bogus') ||
        m.mtaSts.dnssecStatus === 'bogus' ||
        m.tlsRpt.dnssecStatus === 'bogus' ||
        m.bimi.dnssecStatus === 'bogus' ||
        (m.srvDiscovery?.services.some((svc) => svc.dnssecStatus === 'bogus') ?? false))
  );
  if (anyMailDnssecBogus) return snap;

  const w = snap.webAnalysis;
  const anyWebDnssecBogus = Boolean(
    w &&
      (w.addressDnssecStatus === 'bogus' ||
        w.httpsDnssecStatus === 'bogus' ||
        w.caa.dnssecStatus === 'bogus' ||
        w.caa.hops.some((h) => h.dnssecStatus === 'bogus') ||
        w.webDane.dnssecStatus === 'bogus' ||
        w.sshfp.dnssecStatus === 'bogus')
  );
  if (anyWebDnssecBogus) return snap;

  const ed = snap.emailDane;
  const anyEmailDnssecBogus = Boolean(
    ed && (ed.openpgpkey?.dnssecStatus === 'bogus' || ed.smimea?.dnssecStatus === 'bogus')
  );
  if (anyEmailDnssecBogus) return snap;

  if (snap.zones.length === 0 && !m && !w && !ed) {
    return snap;
  }

  return {
    ...snap,
    overallStatus: 'policy-error',
  };
}

/**
 * Normalizes a single user-entered incident/investigation tag (e.g. `"#INC-482 "` -> `"inc-482"`).
 */
export function normalizeSnapshotTag(raw: string): string {
  return raw
    .trim()
    .replace(/^#+/, '')
    .toLowerCase()
    .replace(/\s+/g, '-')
    .replace(/[^a-z0-9._:/-]/g, '')
    .replace(/^-+|-+$/g, '')
    .slice(0, 36);
}

/**
 * Normalizes and deduplicates an array of snapshot tags (max 16 tags per snapshot).
 */
export function normalizeSnapshotTags(tags: readonly string[] | undefined): string[] {
  if (!Array.isArray(tags)) return [];
  const out: string[] = [];
  for (const raw of tags) {
    if (typeof raw !== 'string') continue;
    const clean = normalizeSnapshotTag(raw);
    if (clean && !out.includes(clean)) {
      out.push(clean);
      if (out.length >= 16) break;
    }
  }
  return out;
}

function normalizeSnapshotRecord(snap: AnalysisSnapshot): AnalysisSnapshot {
  const statusNorm = normalizeLegacySnapshotStatus(snap);
  const cleanTags = normalizeSnapshotTags(statusNorm.tags);
  const cleanNote =
    typeof statusNorm.note === 'string' && statusNorm.note.trim().length > 0
      ? statusNorm.note.trim().slice(0, 280)
      : undefined;

  const next: AnalysisSnapshot = { ...statusNorm };
  if (cleanTags.length > 0) {
    next.tags = cleanTags;
  } else {
    delete next.tags;
  }
  if (cleanNote !== undefined) {
    next.note = cleanNote;
  } else {
    delete next.note;
  }
  return next;
}

export function hasIndexedDbSupport(): boolean {
  return (
    typeof globalThis !== 'undefined' &&
    typeof globalThis.indexedDB !== 'undefined' &&
    globalThis.indexedDB !== null &&
    typeof globalThis.indexedDB.open === 'function'
  );
}

export function hasMigratedToIndexedDbFlag(): boolean {
  try {
    return localStorage.getItem(IDB_MIGRATED_FLAG_KEY) === '1';
  } catch {
    return false;
  }
}

let idbHydrated = false;
let idbFailed = false;
let idbSnapshotsCache: AnalysisSnapshot[] | null = null;
let idbHydratePromise: Promise<AnalysisSnapshot[]> | null = null;
const pendingIdbOps = new Set<Promise<void>>();
const snapshotBytesMemo = new WeakMap<AnalysisSnapshot, number>();

function estimateSnapshotBytes(snap: AnalysisSnapshot): number {
  const cached = snapshotBytesMemo.get(snap);
  if (cached !== undefined) return cached;
  try {
    const approx = JSON.stringify(snap).length * 2;
    snapshotBytesMemo.set(snap, approx);
    return approx;
  } catch {
    return 0;
  }
}

function readLegacyLocalStorageSnapshots(): AnalysisSnapshot[] {
  try {
    const raw = localStorage.getItem(HISTORY_STORAGE_KEY);
    if (!raw) return [];
    const list = JSON.parse(raw);
    if (!Array.isArray(list)) return [];
    return (list as AnalysisSnapshot[])
      .map(normalizeSnapshotRecord)
      .sort((a, b) => b.capturedAt - a.capturedAt);
  } catch {
    return [];
  }
}

function applySoftSnapshotRetention(
  snapshots: readonly AnalysisSnapshot[],
  maxUnpinnedCap: number
): AnalysisSnapshot[] {
  const working = snapshots
    .map(normalizeSnapshotRecord)
    .sort((a, b) => b.capturedAt - a.capturedAt);
  if (working.length <= maxUnpinnedCap) {
    return working;
  }
  const pinned = working.filter((s) => s.pinned);
  const unpinned = working.filter((s) => !s.pinned);
  const allowedUnpinned = Math.max(5, maxUnpinnedCap - pinned.length);
  return [...pinned, ...unpinned.slice(0, allowedUnpinned)].sort(
    (a, b) => b.capturedAt - a.capturedAt
  );
}

function openArchiveDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    try {
      const req = globalThis.indexedDB.open(IDB_DATABASE_NAME, IDB_DATABASE_VERSION);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(IDB_SNAPSHOTS_STORE)) {
          db.createObjectStore(IDB_SNAPSHOTS_STORE, { keyPath: 'id' });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error ?? new Error('Failed to open IndexedDB archive'));
      req.onblocked = () => reject(new Error('IndexedDB archive upgrade blocked'));
    } catch (err) {
      reject(err);
    }
  });
}

function readAllFromIdbStore(db: IDBDatabase): Promise<AnalysisSnapshot[]> {
  return new Promise((resolve, reject) => {
    try {
      const tx = db.transaction(IDB_SNAPSHOTS_STORE, 'readonly');
      const store = tx.objectStore(IDB_SNAPSHOTS_STORE);
      if (typeof store.getAll === 'function') {
        const req = store.getAll();
        req.onsuccess = () => {
          const rows = Array.isArray(req.result) ? (req.result as AnalysisSnapshot[]) : [];
          resolve(rows);
        };
        req.onerror = () => reject(req.error ?? new Error('Failed to read IndexedDB snapshots'));
      } else {
        const rows: AnalysisSnapshot[] = [];
        const req = store.openCursor();
        req.onsuccess = () => {
          const cursor = req.result;
          if (cursor) {
            rows.push(cursor.value as AnalysisSnapshot);
            cursor.continue();
          } else {
            resolve(rows);
          }
        };
        req.onerror = () =>
          reject(req.error ?? new Error('Failed to iterate IndexedDB snapshots'));
      }
    } catch (err) {
      reject(err);
    }
  });
}

function writeSnapshotSetToIdb(
  db: IDBDatabase,
  retained: readonly AnalysisSnapshot[],
  replaceAll: boolean,
  deletedIds: readonly string[] = []
): Promise<void> {
  return new Promise((resolve, reject) => {
    try {
      const tx = db.transaction(IDB_SNAPSHOTS_STORE, 'readwrite');
      const store = tx.objectStore(IDB_SNAPSHOTS_STORE);
      if (replaceAll) {
        store.clear();
      } else {
        for (const delId of deletedIds) {
          store.delete(delId);
        }
      }
      for (const snap of retained) {
        store.put(snap);
      }
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error('IndexedDB transaction failed'));
      tx.onabort = () => reject(tx.error ?? new Error('IndexedDB transaction aborted'));
    } catch (err) {
      reject(err);
    }
  });
}

function enqueueIdbOperation(task: () => Promise<void>): void {
  const op = task().finally(() => {
    pendingIdbOps.delete(op);
  });
  pendingIdbOps.add(op);
}

function mergeDuplicateSnapshot(
  olderEntry: AnalysisSnapshot,
  newerEntry: AnalysisSnapshot
): AnalysisSnapshot {
  const mergedTags = normalizeSnapshotTags([
    ...(newerEntry.tags ?? []),
    ...(olderEntry.tags ?? []),
  ]);
  return normalizeSnapshotRecord({
    ...olderEntry,
    ...newerEntry,
    pinned: newerEntry.pinned ?? olderEntry.pinned,
    note: newerEntry.note ?? olderEntry.note,
    ...(mergedTags.length > 0 ? { tags: mergedTags } : {}),
  });
}

/**
 * Asynchronously opens the IndexedDB snapshot archive, transparently migrates any existing
 * `localStorage` (`digdeep:history:v1`) snapshots into IndexedDB (freeing the 5 MiB `localStorage`
 * blob only after the IndexedDB transaction commits), and populates the in-memory cache.
 * Falls back cleanly to `localStorage` if IndexedDB is unavailable or blocked.
 */
export function hydrateSnapshotsFromIndexedDb(): Promise<AnalysisSnapshot[]> {
  if (!hasIndexedDbSupport() || idbFailed) {
    return Promise.resolve(loadSnapshots());
  }
  if (idbHydrated && idbSnapshotsCache !== null) {
    return Promise.resolve([...idbSnapshotsCache]);
  }
  if (idbHydratePromise) {
    return idbHydratePromise;
  }

  idbHydratePromise = (async () => {
    let db: IDBDatabase | null = null;
    try {
      db = await openArchiveDatabase();
      const idbRows = await readAllFromIdbStore(db);
      const legacyLocalRows = readLegacyLocalStorageSnapshots();
      const preHydrationCache = idbSnapshotsCache ?? [];

      const byId = new Map<string, AnalysisSnapshot>();
      // Order: legacy localStorage -> IndexedDB -> any pre-hydration writes made during boot
      for (const s of legacyLocalRows) {
        if (s && typeof s.id === 'string') {
          byId.set(s.id, normalizeSnapshotRecord(s));
        }
      }
      for (const s of idbRows) {
        if (s && typeof s.id === 'string') {
          const prev = byId.get(s.id);
          byId.set(
            s.id,
            prev ? mergeDuplicateSnapshot(prev, normalizeSnapshotRecord(s)) : normalizeSnapshotRecord(s)
          );
        }
      }
      for (const s of preHydrationCache) {
        if (s && typeof s.id === 'string') {
          const prev = byId.get(s.id);
          byId.set(
            s.id,
            prev ? mergeDuplicateSnapshot(prev, normalizeSnapshotRecord(s)) : normalizeSnapshotRecord(s)
          );
        }
      }

      const retained = applySoftSnapshotRetention(
        Array.from(byId.values()),
        MAX_INDEXEDDB_SNAPSHOTS
      );

      const needsWriteBack =
        legacyLocalRows.length > 0 ||
        preHydrationCache.length > 0 ||
        retained.length !== idbRows.length;

      if (needsWriteBack) {
        await writeSnapshotSetToIdb(db, retained, true);
      }

      if (legacyLocalRows.length > 0 || !hasMigratedToIndexedDbFlag()) {
        try {
          localStorage.setItem(IDB_MIGRATED_FLAG_KEY, '1');
          localStorage.removeItem(HISTORY_STORAGE_KEY);
        } catch {
          // Ignore restricted storage errors after IndexedDB commit
        }
      }

      idbSnapshotsCache = retained;
      idbHydrated = true;
      return [...retained];
    } catch {
      idbFailed = true;
      idbHydrated = false;
      idbSnapshotsCache = null;
      return readLegacyLocalStorageSnapshots();
    } finally {
      try {
        db?.close();
      } catch {
        // ignore close errors
      }
      idbHydratePromise = null;
    }
  })();

  return idbHydratePromise;
}

/**
 * Waits for any in-flight IndexedDB hydration and background write/delete transactions to settle.
 */
export async function flushPendingIndexedDbWrites(): Promise<void> {
  if (idbHydratePromise) {
    await idbHydratePromise;
  }
  while (pendingIdbOps.size > 0) {
    await Promise.all(Array.from(pendingIdbOps));
  }
}

/**
 * Resets module-level IndexedDB cache flags (used in unit/JSDOM test teardown).
 */
export function resetSnapshotStoreForTests(): void {
  idbHydrated = false;
  idbFailed = false;
  idbSnapshotsCache = null;
  idbHydratePromise = null;
  pendingIdbOps.clear();
}

export function loadSnapshots(): AnalysisSnapshot[] {
  if (idbSnapshotsCache !== null) {
    return [...idbSnapshotsCache];
  }
  return readLegacyLocalStorageSnapshots();
}

function writeLocalStorageSnapshotsWithEviction(
  snapshots: AnalysisSnapshot[]
): AnalysisSnapshot[] {
  let working = applySoftSnapshotRetention(snapshots, MAX_DEFAULT_SNAPSHOTS);

  // Handle QuotaExceededError gracefully by trimming oldest unpinned entries
  for (let attempt = 0; attempt < 15; attempt++) {
    try {
      localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(working));
      return working;
    } catch {
      const oldestUnpinnedIdx = working.map((s) => Boolean(s.pinned)).lastIndexOf(false);
      if (oldestUnpinnedIdx !== -1 && working.length > 1) {
        working.splice(oldestUnpinnedIdx, 1);
      } else if (working.length > 1) {
        working.pop();
      } else {
        break;
      }
    }
  }
  return working;
}

function persistSnapshotMutation(
  nextCandidates: AnalysisSnapshot[],
  options: { replaceAll?: boolean; upserted?: AnalysisSnapshot[]; deletedIds?: string[] }
): AnalysisSnapshot[] {
  if (hasIndexedDbSupport() && !idbFailed) {
    const previousIds = new Set((idbSnapshotsCache ?? []).map((s) => s.id));
    const retained = applySoftSnapshotRetention(nextCandidates, MAX_INDEXEDDB_SNAPSHOTS);
    const retainedIds = new Set(retained.map((s) => s.id));
    const evictedIds: string[] = [];
    for (const pid of previousIds) {
      if (!retainedIds.has(pid)) evictedIds.push(pid);
    }
    const allDeletedIds = Array.from(new Set([...(options.deletedIds ?? []), ...evictedIds]));
    idbSnapshotsCache = retained;

    enqueueIdbOperation(async () => {
      if (!idbHydrated) {
        await hydrateSnapshotsFromIndexedDb();
        if (idbFailed) {
          writeLocalStorageSnapshotsWithEviction(retained);
          return;
        }
      }
      let db: IDBDatabase | null = null;
      try {
        db = await openArchiveDatabase();
        const toWrite = options.replaceAll
          ? retained
          : (options.upserted ?? retained).filter((s) => retainedIds.has(s.id));
        await writeSnapshotSetToIdb(db, toWrite, Boolean(options.replaceAll), allDeletedIds);
      } catch {
        idbFailed = true;
        idbHydrated = false;
        idbSnapshotsCache = null;
        writeLocalStorageSnapshotsWithEviction(retained);
      } finally {
        try {
          db?.close();
        } catch {
          // ignore
        }
      }
    });

    return [...retained];
  }

  return writeLocalStorageSnapshotsWithEviction(nextCandidates);
}

export function saveSnapshot(snapshot: AnalysisSnapshot): AnalysisSnapshot[] {
  const existing = loadSnapshots();
  const prev = existing.find((s) => s.id === snapshot.id);
  const merged = normalizeSnapshotRecord(
    prev
      ? {
          ...snapshot,
          pinned: snapshot.pinned ?? prev.pinned,
          note: snapshot.note !== undefined ? snapshot.note : prev.note,
          tags: snapshot.tags !== undefined ? snapshot.tags : prev.tags,
        }
      : snapshot
  );
  const rest = existing.filter((s) => s.id !== merged.id);
  return persistSnapshotMutation([merged, ...rest], { upserted: [merged] });
}

export function updateSnapshotMeta(
  id: string,
  patch: Pick<Partial<AnalysisSnapshot>, 'pinned' | 'note' | 'tags'>
): AnalysisSnapshot[] {
  let updatedItem: AnalysisSnapshot | undefined;
  const current = loadSnapshots().map((s) => {
    if (s.id !== id) return s;
    const nextRecord = normalizeSnapshotRecord({
      ...s,
      ...(patch.pinned !== undefined ? { pinned: patch.pinned } : {}),
      ...(patch.note !== undefined ? { note: patch.note } : {}),
      ...(patch.tags !== undefined ? { tags: patch.tags } : {}),
    });
    updatedItem = nextRecord;
    return nextRecord;
  });
  return persistSnapshotMutation(current, {
    upserted: updatedItem ? [updatedItem] : [],
  });
}

export function deleteSnapshot(id: string): AnalysisSnapshot[] {
  const current = loadSnapshots().filter((s) => s.id !== id);
  return persistSnapshotMutation(current, { deletedIds: [id] });
}

export function clearUnpinnedSnapshots(): AnalysisSnapshot[] {
  const existing = loadSnapshots();
  const pinnedOnly = existing.filter((s) => s.pinned);
  const deletedIds = existing.filter((s) => !s.pinned).map((s) => s.id);
  return persistSnapshotMutation(pinnedOnly, { replaceAll: true, deletedIds });
}

export function saveSnapshotsBatch(batch: AnalysisSnapshot[]): AnalysisSnapshot[] {
  if (batch.length === 0) return loadSnapshots();
  const normalizedBatch = batch.map(normalizeSnapshotRecord);
  const batchIds = new Set(normalizedBatch.map((s) => s.id));
  const current = loadSnapshots().filter((s) => !batchIds.has(s.id));
  return persistSnapshotMutation([...normalizedBatch, ...current], {
    upserted: normalizedBatch,
  });
}

export function importSnapshotsFromJson(jsonText: string): AnalysisSnapshot[] {
  const parsed = JSON.parse(jsonText);
  const incoming: AnalysisSnapshot[] = Array.isArray(parsed)
    ? parsed
    : parsed && typeof parsed === 'object' && Array.isArray(parsed.snapshots)
      ? parsed.snapshots
      : [parsed];
  const valid = incoming.filter(
    (s) =>
      s &&
      typeof s === 'object' &&
      typeof s.targetName === 'string' &&
      Array.isArray(s.zones) &&
      Array.isArray(s.queries)
  );
  if (valid.length === 0) {
    throw new Error('No valid DigDeep snapshot objects found in JSON file');
  }
  const existing = loadSnapshots();
  const byId = new Map<string, AnalysisSnapshot>();
  for (const s of existing) byId.set(s.id, s);
  const upserted: AnalysisSnapshot[] = [];
  for (const s of valid) {
    const prev = byId.get(s.id);
    const norm = prev
      ? mergeDuplicateSnapshot(prev, normalizeSnapshotRecord(s))
      : normalizeSnapshotRecord(s);
    byId.set(norm.id, norm);
    upserted.push(norm);
  }
  return persistSnapshotMutation(Array.from(byId.values()), { upserted });
}

export function getStorageStats(): {
  snapshotCount: number;
  usedBytes: number;
  quotaBytes: number;
  percentUsed: number;
  backend: 'indexeddb' | 'localstorage';
} {
  if (hasIndexedDbSupport() && !idbFailed) {
    const snapshots = loadSnapshots();
    const usedBytes = snapshots.reduce((sum, s) => sum + estimateSnapshotBytes(s), 0);
    return {
      snapshotCount: snapshots.length,
      usedBytes,
      quotaBytes: ESTIMATED_INDEXEDDB_QUOTA,
      percentUsed: Math.min(
        100,
        Math.round((usedBytes / ESTIMATED_INDEXEDDB_QUOTA) * 1000) / 10
      ),
      backend: 'indexeddb',
    };
  }

  try {
    let chars = 0;
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (!k) continue;
      const v = localStorage.getItem(k) ?? '';
      chars += k.length + v.length;
    }
    const usedBytes = chars * 2; // UTF-16 code units in DOMString storage
    const snapshots = loadSnapshots();
    return {
      snapshotCount: snapshots.length,
      usedBytes,
      quotaBytes: ESTIMATED_LOCALSTORAGE_QUOTA,
      percentUsed: Math.min(100, Math.round((usedBytes / ESTIMATED_LOCALSTORAGE_QUOTA) * 1000) / 10),
      backend: 'localstorage',
    };
  } catch {
    return {
      snapshotCount: 0,
      usedBytes: 0,
      quotaBytes: ESTIMATED_LOCALSTORAGE_QUOTA,
      percentUsed: 0,
      backend: 'localstorage',
    };
  }
}

export interface SnapshotDiff {
  older: AnalysisSnapshot;
  newer: AnalysisSnapshot;
  statusChanged: boolean;
  zoneChanges: {
    zoneName: string;
    change: 'added' | 'removed' | 'modified' | 'unchanged';
    oldStatus?: ValidationStatus;
    newStatus?: ValidationStatus;
    oldSerial?: number;
    newSerial?: number;
    addedKeys: number[];
    removedKeys: number[];
    addedDs: number[];
    removedDs: number[];
  }[];
  recordChanges: {
    name: string;
    typeName: string;
    addedRecords: string[];
    removedRecords: string[];
    oldSignerTags: number[];
    newSignerTags: number[];
  }[];
  findingChanges: {
    added: string[];
    resolved: string[];
  };
}

/**
 * Compares two historic snapshots client-side to highlight key rollovers, SOA serial bumps,
 * delegation changes, record edits, and DNSSEC status regressions/fixes.
 */
export function diffSnapshots(a: AnalysisSnapshot, b: AnalysisSnapshot): SnapshotDiff {
  const [older, newer] = a.capturedAt <= b.capturedAt ? [a, b] : [b, a];

  const allZoneNames = Array.from(
    new Set([...older.zones.map((z) => z.zoneName), ...newer.zones.map((z) => z.zoneName)])
  );

  const zoneChanges: SnapshotDiff['zoneChanges'] = allZoneNames.map((zn) => {
    const oz = older.zones.find((z) => z.zoneName === zn);
    const nz = newer.zones.find((z) => z.zoneName === zn);
    if (!oz && nz) {
      return {
        zoneName: zn,
        change: 'added',
        newStatus: nz.status,
        newSerial: nz.soa?.serial,
        addedKeys: nz.dnskeys.filter((k) => k.role !== 'missing').map((k) => k.keyTag),
        removedKeys: [],
        addedDs: nz.dsVerifications.map((d) => d.ds.keyTag),
        removedDs: [],
      };
    }
    if (oz && !nz) {
      return {
        zoneName: zn,
        change: 'removed',
        oldStatus: oz.status,
        oldSerial: oz.soa?.serial,
        addedKeys: [],
        removedKeys: oz.dnskeys.filter((k) => k.role !== 'missing').map((k) => k.keyTag),
        addedDs: [],
        removedDs: oz.dsVerifications.map((d) => d.ds.keyTag),
      };
    }
    const oldKeys = new Set(oz!.dnskeys.filter((k) => k.role !== 'missing').map((k) => k.keyTag));
    const newKeys = new Set(nz!.dnskeys.filter((k) => k.role !== 'missing').map((k) => k.keyTag));
    const addedKeys = Array.from(newKeys).filter((k) => !oldKeys.has(k));
    const removedKeys = Array.from(oldKeys).filter((k) => !newKeys.has(k));

    const oldDs = new Set(oz!.dsVerifications.map((d) => d.ds.keyTag));
    const newDs = new Set(nz!.dsVerifications.map((d) => d.ds.keyTag));
    const addedDs = Array.from(newDs).filter((d) => !oldDs.has(d));
    const removedDs = Array.from(oldDs).filter((d) => !newDs.has(d));

    const modified =
      oz!.status !== nz!.status ||
      oz!.soa?.serial !== nz!.soa?.serial ||
      addedKeys.length > 0 ||
      removedKeys.length > 0 ||
      addedDs.length > 0 ||
      removedDs.length > 0;

    return {
      zoneName: zn,
      change: modified ? 'modified' : 'unchanged',
      oldStatus: oz!.status,
      newStatus: nz!.status,
      oldSerial: oz!.soa?.serial,
      newSerial: nz!.soa?.serial,
      addedKeys,
      removedKeys,
      addedDs,
      removedDs,
    };
  });

  // Compare non-NSEC RRsets
  const collectRrMap = (snap: AnalysisSnapshot) => {
    const m = new Map<string, { name: string; typeName: string; values: Set<string>; signers: number[] }>();
    for (const z of snap.zones) {
      for (const rr of z.rrsets) {
        if (rr.typeName === 'NSEC' || rr.typeName === 'NSEC3' || rr.typeName === 'DNSKEY' || rr.typeName === 'DS') {
          continue;
        }
        const key = `${rr.name}|${rr.typeName}`;
        m.set(key, {
          name: rr.name,
          typeName: rr.typeName,
          values: new Set(rr.records.map((r) => r.rdataText)),
          signers: Array.from(new Set(rr.rrsigs.map((s) => s.signerKeyTag))),
        });
      }
    }
    return m;
  };

  const oldRrs = collectRrMap(older);
  const newRrs = collectRrMap(newer);
  const allRrKeys = Array.from(new Set([...oldRrs.keys(), ...newRrs.keys()]));
  const recordChanges: SnapshotDiff['recordChanges'] = [];

  for (const k of allRrKeys) {
    const o = oldRrs.get(k);
    const n = newRrs.get(k);
    const name = n?.name ?? o!.name;
    const typeName = n?.typeName ?? o!.typeName;
    const oVals = o?.values ?? new Set<string>();
    const nVals = n?.values ?? new Set<string>();
    const addedRecords = Array.from(nVals).filter((v) => !oVals.has(v));
    const removedRecords = Array.from(oVals).filter((v) => !nVals.has(v));
    const oldSignerTags = o?.signers ?? [];
    const newSignerTags = n?.signers ?? [];
    const signersChanged = oldSignerTags.join(',') !== newSignerTags.join(',');

    if (addedRecords.length > 0 || removedRecords.length > 0 || signersChanged) {
      recordChanges.push({
        name,
        typeName,
        addedRecords,
        removedRecords,
        oldSignerTags,
        newSignerTags,
      });
    }
  }

  const oldTitles = new Set(older.findings.map((f) => `[${f.severity.toUpperCase()}] ${f.title}`));
  const newTitles = new Set(newer.findings.map((f) => `[${f.severity.toUpperCase()}] ${f.title}`));

  return {
    older,
    newer,
    statusChanged: older.overallStatus !== newer.overallStatus,
    zoneChanges,
    recordChanges,
    findingChanges: {
      added: Array.from(newTitles).filter((t) => !oldTitles.has(t)),
      resolved: Array.from(oldTitles).filter((t) => !newTitles.has(t)),
    },
  };
}
