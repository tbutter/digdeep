import { beforeEach, describe, expect, it } from 'vitest';
import {
  buildChainGraph,
  computeDefaultCanvasHeight,
  computeDefaultGraphTransform,
  computeFitAllGraphTransform,
} from '../../graph/layout';
import {
  clearUnpinnedSnapshots,
  deleteSnapshot,
  diffSnapshots,
  flushPendingIndexedDbWrites,
  getStorageStats,
  hasMigratedToIndexedDbFlag,
  hydrateSnapshotsFromIndexedDb,
  IDB_DATABASE_NAME,
  IDB_SNAPSHOTS_STORE,
  importSnapshotsFromJson,
  loadSnapshots,
  normalizeSnapshotTag,
  normalizeSnapshotTags,
  resetSnapshotStoreForTests,
  saveSnapshot,
  saveSnapshotsBatch,
  updateSnapshotMeta,
} from '../../storage/historyStore';
import { parseDeepLinkParams } from '../../urlState';
import { runDnsvizAnalysis } from '../analyzer';
import { RR_TYPES } from '../constants';
import { bytesToHex } from '../encoding';
import { classifyDroppedDnsArtifact } from '../fileDropRouter';
import type { AnalysisSnapshot } from '../types';
import { buildDnsQuery } from '../wire';

// Provide a standard Web Storage API shim in Node test runtime
const store = new Map<string, string>();
Object.defineProperty(globalThis, 'localStorage', {
  value: {
    get length() {
      return store.size;
    },
    clear() {
      store.clear();
    },
    getItem(key: string) {
      return store.has(key) ? store.get(key)! : null;
    },
    key(index: number) {
      return Array.from(store.keys())[index] ?? null;
    },
    removeItem(key: string) {
      store.delete(key);
    },
    setItem(key: string, value: string) {
      store.set(key, String(value));
    },
  },
  configurable: true,
});

describe('Graph Layout Engine & LocalStorage History Store', () => {
  beforeEach(() => {
    localStorage.clear();
    delete (globalThis as { indexedDB?: unknown }).indexedDB;
    resetSnapshotStoreForTests();
  });

  it(
    'builds non-overlapping zone/node DAG and persists/diffs snapshots in localStorage',
    async () => {
      const snap1 = await runDnsvizAnalysis('cloudflare.com', { queryTypes: ['A'] });
      const graph = buildChainGraph(snap1, { showSoaAndNs: true, showStandbyKeys: true });

      expect(graph.zones.length).toBe(3);
      expect(graph.nodes.length).toBeGreaterThanOrEqual(5);
      expect(graph.edges.length).toBeGreaterThanOrEqual(4);

      // Verify zero pairwise bounding-box overlap among nodes
      for (let i = 0; i < graph.nodes.length; i++) {
        for (let j = i + 1; j < graph.nodes.length; j++) {
          const a = graph.nodes[i];
          const b = graph.nodes[j];
          const overlapX = a.x < b.x + b.width && a.x + a.width > b.x;
          const overlapY = a.y < b.y + b.height && a.y + a.height > b.y;
          expect(overlapX && overlapY).toBe(false);
        }
      }

      // Verify default zoom scales widest box to 90% width and standard canvas height fits full graph
      const allBoxes = [...graph.zones, ...graph.nodes];
      const widestBox = allBoxes.reduce((best, item) =>
        item.width > best.width ? item : best
      );
      for (const vpWidth of [1400, 390] as const) {
        const canvasHeight = computeDefaultCanvasHeight(graph, vpWidth);
        const defaultTx = computeDefaultGraphTransform(graph, vpWidth, canvasHeight);
        expect(widestBox.width * defaultTx.scale).toBeCloseTo(vpWidth * 0.9, 5);
        const renderedLeft = defaultTx.x + widestBox.x * defaultTx.scale;
        expect(Math.abs(renderedLeft - vpWidth * 0.05)).toBeLessThanOrEqual(1);

        // Every zone & node must fit cleanly inside [0, canvasHeight] at default zoom
        for (const box of allBoxes) {
          const topPx = defaultTx.y + box.y * defaultTx.scale;
          const bottomPx = defaultTx.y + (box.y + box.height) * defaultTx.scale;
          expect(topPx).toBeGreaterThanOrEqual(24);
          expect(bottomPx).toBeLessThanOrEqual(canvasHeight - 20);
        }
      }

      const fitAllTx = computeFitAllGraphTransform(graph, 1400, 800);
      expect(graph.width * fitAllTx.scale).toBeLessThanOrEqual(1400);
      expect(graph.height * fitAllTx.scale).toBeLessThanOrEqual(800);

      // Persist in localStorage
      saveSnapshot(snap1);
      expect(loadSnapshots()).toHaveLength(1);
      expect(getStorageStats().usedBytes).toBeGreaterThan(1000);

      // Pin snap1 and save a second snapshot (dnssec-failed.org)
      updateSnapshotMeta(snap1.id, { pinned: true });
      const snap2 = await runDnsvizAnalysis('dnssec-failed.org', { queryTypes: ['A'] });
      saveSnapshot(snap2);
      expect(loadSnapshots()).toHaveLength(2);

      // Diff two snapshots
      const diff = diffSnapshots(snap1, snap2);
      expect(diff.statusChanged).toBe(true);
      expect(diff.zoneChanges.some((z) => z.change !== 'unchanged')).toBe(true);

      // Clear unpinned leaves pinned snap1 intact
      const afterClear = clearUnpinnedSnapshots();
      expect(afterClear).toHaveLength(1);
      expect(afterClear[0].id).toBe(snap1.id);

      // Export & re-import JSON
      const exported = JSON.stringify([snap2]);
      const afterImport = importSnapshotsFromJson(exported);
      expect(afterImport).toHaveLength(2);

      deleteSnapshot(snap1.id);
      expect(loadSnapshots()).toHaveLength(1);
    },
    25000
  );

  it('migrates localStorage snapshots to IndexedDB once, persists incident tags/notes across reloads, retains >60 snapshots, and falls back gracefully (#69)', async () => {
    const makeOfflineSnap = (idx: number, overrides: Partial<AnalysisSnapshot> = {}): AnalysisSnapshot => ({
      id: `snap-idb-${idx}`,
      version: 18,
      targetName: `host-${idx}.example.org.`,
      displayDomain: `host-${idx}.example.org`,
      queryTypes: ['A'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      capturedAt: 1700000000000 + idx * 1000,
      validatedAt: 1700000000000 + idx * 1000,
      durationMs: 25,
      overallStatus: 'secure',
      overallSummary: 'Signed.',
      zones: [],
      cnameEdges: [],
      findings: [],
      queries: [],
      trustAnchorsUsed: [],
      ...overrides,
    });

    // Minimal in-memory IDBFactory shim supporting open, onupgradeneeded, getAll, put, delete, clear
    const createMemoryIndexedDb = (shouldFail = false) => {
      const databases = new Map<string, Map<string, Map<string, unknown>>>();

      const factory = {
        _databases: databases,
        open(dbName: string, _version?: number) {
          const req: {
            result?: unknown;
            error?: Error | null;
            onupgradeneeded: (() => void) | null;
            onsuccess: (() => void) | null;
            onerror: (() => void) | null;
            onblocked: (() => void) | null;
          } = {
            onupgradeneeded: null,
            onsuccess: null,
            onerror: null,
            onblocked: null,
          };

          queueMicrotask(() => {
            if (shouldFail) {
              req.error = new Error('IndexedDB disabled in private context');
              req.onerror?.();
              return;
            }
            const isNew = !databases.has(dbName);
            if (isNew) {
              databases.set(dbName, new Map());
            }
            const dbStores = databases.get(dbName)!;

            const db = {
              objectStoreNames: {
                contains: (name: string) => dbStores.has(name),
              },
              createObjectStore(name: string, _opts?: { keyPath?: string }) {
                if (!dbStores.has(name)) {
                  dbStores.set(name, new Map());
                }
                return {};
              },
              close() {},
              transaction(storeName: string, _mode?: string) {
                const backing = dbStores.get(storeName);
                if (!backing) throw new Error(`Missing objectStore ${storeName}`);
                const tx: {
                  error: Error | null;
                  oncomplete: (() => void) | null;
                  onerror: (() => void) | null;
                  onabort: (() => void) | null;
                  objectStore: (name: string) => unknown;
                } = {
                  error: null,
                  oncomplete: null,
                  onerror: null,
                  onabort: null,
                  objectStore() {
                    return {
                      getAll() {
                        const getReq: {
                          result?: unknown[];
                          error?: Error | null;
                          onsuccess: (() => void) | null;
                          onerror: (() => void) | null;
                        } = { onsuccess: null, onerror: null };
                        queueMicrotask(() => {
                          getReq.result = Array.from(backing.values()).map((v) =>
                            structuredClone(v)
                          );
                          getReq.onsuccess?.();
                        });
                        return getReq;
                      },
                      put(val: { id: string }) {
                        backing.set(val.id, structuredClone(val));
                      },
                      delete(key: string) {
                        backing.delete(key);
                      },
                      clear() {
                        backing.clear();
                      },
                    };
                  },
                };
                queueMicrotask(() => {
                  tx.oncomplete?.();
                });
                return tx;
              },
            };

            req.result = db;
            if (isNew) {
              req.onupgradeneeded?.();
            }
            req.onsuccess?.();
          });

          return req;
        },
      };

      return factory;
    };

    try {
      // 1. Seed 2 legacy snapshots directly in localStorage before enabling IndexedDB
      const legacy1 = makeOfflineSnap(1, { pinned: true, note: 'Legacy pinned baseline' });
      const legacy2 = makeOfflineSnap(2);
      localStorage.setItem('digdeep:history:v1', JSON.stringify([legacy2, legacy1]));
      expect(hasMigratedToIndexedDbFlag()).toBe(false);

      // 2. Enable IndexedDB and hydrate -> transparently migrates & clears legacy localStorage blob
      const memIdb = createMemoryIndexedDb(false);
      Object.defineProperty(globalThis, 'indexedDB', {
        value: memIdb,
        configurable: true,
      });
      resetSnapshotStoreForTests();

      const hydrated = await hydrateSnapshotsFromIndexedDb();
      expect(hydrated).toHaveLength(2);
      expect(hydrated[0]!.id).toBe('snap-idb-2');
      expect(hydrated[1]!.id).toBe('snap-idb-1');
      expect(hydrated[1]!.pinned).toBe(true);
      expect(localStorage.getItem('digdeep:history:v1')).toBeNull();
      expect(hasMigratedToIndexedDbFlag()).toBe(true);
      expect(getStorageStats().backend).toBe('indexeddb');

      // 3. Tag normalization + incident tag/note metadata persistence across simulated page reload
      expect(normalizeSnapshotTag('  #INC-482  ')).toBe('inc-482');
      expect(normalizeSnapshotTags(['#Cutover Nov', 'cutover-nov', 'INC_482'])).toEqual([
        'cutover-nov',
        'inc_482',
      ]);

      updateSnapshotMeta('snap-idb-2', {
        tags: ['#INC-482', 'Cutover Nov'],
        note: 'Post-rollover verification',
        pinned: true,
      });
      await flushPendingIndexedDbWrites();

      // Verify raw backing IndexedDB store contains the updated record
      const rawBacking = memIdb._databases
        .get(IDB_DATABASE_NAME)
        ?.get(IDB_SNAPSHOTS_STORE);
      expect(rawBacking?.size).toBe(2);

      // Simulate browser reload (clear in-memory module cache while keeping memIdb)
      resetSnapshotStoreForTests();
      const reloaded = await hydrateSnapshotsFromIndexedDb();
      const updatedSnap2 = reloaded.find((s) => s.id === 'snap-idb-2')!;
      expect(updatedSnap2.tags).toEqual(['inc-482', 'cutover-nov']);
      expect(updatedSnap2.note).toBe('Post-rollover verification');
      expect(updatedSnap2.pinned).toBe(true);

      // 4. IndexedDB retains >60 unpinned snapshots (exceeding legacy 60-item localStorage cap)
      const batch80 = Array.from({ length: 80 }, (_, idx) => makeOfflineSnap(100 + idx));
      const afterBatch = saveSnapshotsBatch(batch80);
      await flushPendingIndexedDbWrites();
      expect(afterBatch.length).toBe(82);

      resetSnapshotStoreForTests();
      const reloaded82 = await hydrateSnapshotsFromIndexedDb();
      expect(reloaded82.length).toBe(82);

      // 5. Graceful fallback to localStorage if IndexedDB open fails
      localStorage.clear();
      Object.defineProperty(globalThis, 'indexedDB', {
        value: createMemoryIndexedDb(true),
        configurable: true,
      });
      resetSnapshotStoreForTests();

      const fallbackHydrated = await hydrateSnapshotsFromIndexedDb();
      expect(fallbackHydrated).toEqual([]);
      expect(getStorageStats().backend).toBe('localstorage');

      saveSnapshot(makeOfflineSnap(999, { tags: ['fallback-tag'], note: 'Stored in localStorage' }));
      expect(loadSnapshots()).toHaveLength(1);
      expect(loadSnapshots()[0]!.tags).toEqual(['fallback-tag']);
      expect(localStorage.getItem('digdeep:history:v1')).not.toBeNull();
    } finally {
      delete (globalThis as { indexedDB?: unknown }).indexedDB;
      resetSnapshotStoreForTests();
      localStorage.clear();
    }
  });

  it('classifies dropped DNS artifacts (.digdeep.gz, .json portfolio/snapshot, .eml, .zone, .hex/binary wire) and parses PWA share_target URLs (#69)', () => {
    const enc = new TextEncoder();

    // 1. Frozen .digdeep.gz magic bytes
    const gzBytes = new Uint8Array([0x1f, 0x8b, 0x08, 0x00, 0xaa, 0xbb]);
    const gzClassified = classifyDroppedDnsArtifact('incident.digdeep.gz', gzBytes);
    expect(gzClassified.kind).toBe('frozen-gzip');

    // 2. Portfolio JSON export
    const portfolioJson = JSON.stringify({
      matrix: [{ domain: 'cloudflare.com' }, { domain: 'ietf.org' }],
      snapshots: [],
    });
    const portfolioClassified = classifyDroppedDnsArtifact(
      'digdeep-portfolio.json',
      enc.encode(portfolioJson)
    );
    expect(portfolioClassified.kind).toBe('portfolio-json');
    if (portfolioClassified.kind === 'portfolio-json') {
      expect(portfolioClassified.domains).toEqual(['cloudflare.com', 'ietf.org']);
    }

    // 3. Single & array Snapshot JSON export
    const singleSnapJson = JSON.stringify({
      id: 'snap-drop-1',
      version: 18,
      targetName: 'ietf.org.',
      displayDomain: 'ietf.org',
      queryTypes: ['A'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      capturedAt: 1700000000000,
      validatedAt: 1700000000000,
      durationMs: 12,
      overallStatus: 'secure',
      overallSummary: 'OK',
      zones: [],
      cnameEdges: [],
      findings: [],
      queries: [],
      trustAnchorsUsed: [],
    });
    const snapClassified = classifyDroppedDnsArtifact('ietf.json', enc.encode(singleSnapJson));
    expect(snapClassified.kind).toBe('snapshot-json');
    if (snapClassified.kind === 'snapshot-json') {
      expect(snapClassified.snapshotCount).toBe(1);
    }

    // 4. .eml message with DKIM-Signature + body preserved for bh= body-hash verification
    const rawEml = [
      'Return-Path: <bounce@example.org>',
      'Received: from mail.example.org (mail.example.org [192.0.2.25]) by mx.receiver.test with ESMTPS;',
      'DKIM-Signature: v=1; a=rsa-sha256; d=example.org; s=sel2026; c=relaxed/relaxed; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; h=from:to:subject:date; b=AABBCC==',
      'From: Security Ops <secops@example.org>',
      'To: noc@receiver.test',
      'Subject: DNSSEC Key Rollover Notice',
      'Date: Sun, 20 Dec 2026 10:00:00 +0000',
      '',
      'Hello NOC team — body text preserved verbatim for DKIM bh= verification.',
    ].join('\r\n');
    const emlClassified = classifyDroppedDnsArtifact('rollover-notice.eml', enc.encode(rawEml));
    expect(emlClassified.kind).toBe('email-headers');
    if (emlClassified.kind === 'email-headers') {
      expect(emlClassified.targetDomain).toBe('example.org');
      expect(emlClassified.dkimSelectors).toEqual(['sel2026']);
      expect(emlClassified.rawEmail).toContain(
        'Hello NOC team — body text preserved verbatim for DKIM bh= verification.'
      );
    }

    // 5. RFC 1035 BIND Master Zonefile with multi-line SOA, $ORIGIN, $TTL, comments & apex RRsets
    const rawZone = `
; Zone dump for cutover verification
$ORIGIN cutover.example.net.
$TTL 3600
@   IN  SOA ns1.cutover.example.net. hostmaster.cutover.example.net. (
            2026122005 ; serial
            7200       ; refresh
            1800       ; retry
            1209600    ; expire
            300        ; minimum
        )
    IN  NS   ns1.cutover.example.net.
    IN  A    192.0.2.100
    IN  AAAA 2001:db8::100
    IN  MX   10 mail.cutover.example.net.
    IN  CAA  0 issue "letsencrypt.org"
www IN  A    192.0.2.101
`;
    const zoneClassified = classifyDroppedDnsArtifact(
      'cutover.example.net.zone',
      enc.encode(rawZone)
    );
    expect(zoneClassified.kind).toBe('zonefile');
    if (zoneClassified.kind === 'zonefile') {
      expect(zoneClassified.apexDomain).toBe('cutover.example.net');
      expect(zoneClassified.soaSerial).toBe(2026122005);
      expect(zoneClassified.recordCount).toBe(7);
      expect(zoneClassified.rrTypes).toEqual(['SOA', 'NS', 'A', 'AAAA', 'MX', 'CAA']);
    }

    // 6. DNS wire packet — both .hex text and raw binary application/dns-message bytes
    const rawWirePacket = buildDnsQuery('cloudflare.com', RR_TYPES.AAAA, { doBit: true });
    const hexClassified = classifyDroppedDnsArtifact(
      'query.hex',
      enc.encode(bytesToHex(rawWirePacket))
    );
    expect(hexClassified.kind).toBe('wire-packet');
    if (hexClassified.kind === 'wire-packet') {
      expect(hexClassified.wireParsed.qname).toBe('cloudflare.com');
      expect(hexClassified.wireParsed.qtypeName).toBe('AAAA');
    }

    const binClassified = classifyDroppedDnsArtifact('query.bin', rawWirePacket);
    expect(binClassified.kind).toBe('wire-packet');
    if (binClassified.kind === 'wire-packet') {
      expect(binClassified.wireParsed.qname).toBe('cloudflare.com');
      expect(binClassified.wireParsed.qtypeName).toBe('AAAA');
    }

    // 7. PWA Web Share Target query-param extraction
    const sharedHttps = parseDeepLinkParams(
      '?url=https%3A%2F%2Fcloudflare.com%2Flearning%2Fdns%2Fwhat-is-dnssec%2F&title=What+is+DNSSEC'
    );
    expect(sharedHttps.hasDeepLink).toBe(true);
    expect(sharedHttps.viaShareTarget).toBe(true);
    expect(sharedHttps.name).toBe('cloudflare.com');

    const sharedProseIpv6 = parseDeepLinkParams(
      '?text=Investigate+endpoint+https%3A%2F%2F%5B2606%3A4700%3A4700%3A%3A1111%5D%3A443%2Fdns-query.'
    );
    expect(sharedProseIpv6.name).toBe('2606:4700:4700::1111');
    expect(sharedProseIpv6.viaShareTarget).toBe(true);

    const sharedEmail = parseDeepLinkParams('?text=Verify+DANE+keys+for+security%40ietf.org+now');
    expect(sharedEmail.name).toBe('security@ietf.org');

    const sharedHostnameInText = parseDeepLinkParams(
      '?text= intermittent+SERVFAIL+reported+on+api.iana.org.+at+10%3A45+UTC'
    );
    expect(sharedHostnameInText.name).toBe('api.iana.org');

    const sharedDigDeepUrl = parseDeepLinkParams(
      '?url=https%3A%2F%2Fdigdeep.butter.eu%2F%3Fname%3Dbis.org%26mode%3Dmail%26dkim%3Dselector1'
    );
    expect(sharedDigDeepUrl.name).toBe('bis.org');
    expect(sharedDigDeepUrl.mode).toBe('mail');
    expect(sharedDigDeepUrl.dkimSelectors).toEqual(['selector1']);
    expect(sharedDigDeepUrl.viaShareTarget).toBe(true);

    // Foreign e-commerce URL with ?name= query param must extract the site's hostname, not "shoes"
    const sharedForeignQuery = parseDeepLinkParams(
      '?url=https%3A%2F%2Fshop.example.com%2Fcatalog%3Fname%3Dshoes'
    );
    expect(sharedForeignQuery.name).toBe('shop.example.com');
  });
});
