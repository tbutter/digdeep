import { beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../../App';
import { HistoryPanel } from '../../components/HistoryPanel';
import {
  clearUnpinnedSnapshots,
  deleteSnapshot,
  flushPendingIndexedDbWrites,
  getStorageStats,
  hasIndexedDbSupport,
  hasMigratedToIndexedDbFlag,
  hydrateSnapshotsFromIndexedDb,
  IDB_DATABASE_NAME,
  IDB_SNAPSHOTS_STORE,
  loadSnapshots,
  normalizeSnapshotTag,
  normalizeSnapshotTags,
  resetSnapshotStoreForTests,
  saveSnapshot,
  saveSnapshotsBatch,
  updateSnapshotMeta,
} from '../../storage/historyStore';
import {
  extractSharedTargetFromParams,
  parseDeepLinkParams,
} from '../../urlState';
import { RR_TYPES } from '../constants';
import { bytesToBase64Url } from '../encoding';
import { classifyDroppedDnsArtifact } from '../fileDropRouter';
import {
  buildFrozenPermalink,
  decodeFrozenPermalinkHash,
  decodeFrozenSnapshotBytes,
  encodeFrozenSnapshotBytes,
} from '../frozenPermalink';
import type { AnalysisSnapshot } from '../types';
import { buildDnsQuery } from '../wire';

const memStorage = new Map<string, string>();
Object.defineProperty(globalThis, 'localStorage', {
  value: {
    get length() {
      return memStorage.size;
    },
    clear() {
      memStorage.clear();
    },
    getItem(key: string) {
      return memStorage.has(key) ? memStorage.get(key)! : null;
    },
    key(index: number) {
      return Array.from(memStorage.keys())[index] ?? null;
    },
    removeItem(key: string) {
      memStorage.delete(key);
    },
    setItem(key: string, value: string) {
      memStorage.set(key, String(value));
    },
  },
  configurable: true,
});

function makeSnapshotFixture(
  idx: number,
  overrides: Partial<AnalysisSnapshot> = {}
): AnalysisSnapshot {
  return {
    id: `snap-69-${idx}`,
    version: 18,
    targetName: `node-${idx}.example.org.`,
    displayDomain: `node-${idx}.example.org`,
    queryTypes: ['A', 'AAAA'],
    dohEndpoint: 'https://1.1.1.1/dns-query',
    capturedAt: 1700000000000 + idx * 1000,
    validatedAt: 1700000000000 + idx * 1000,
    durationMs: 18,
    overallStatus: 'secure',
    overallSummary: 'DNSSEC chain verified.',
    zones: [
      {
        zoneName: 'example.org.',
        parentZone: 'org.',
        depth: 2,
        status: 'secure',
        statusReason: 'Signed',
        nsecMode: 'NSEC',
        dnskeys: [],
        dsVerifications: [],
        trustAnchorMatches: [],
        rrsets: [],
        negativeNodes: [],
        nameservers: [],
      },
    ],
    cnameEdges: [],
    findings: [],
    queries: [],
    trustAnchorsUsed: [],
    ...overrides,
  };
}

interface MockIdbOptions {
  failOpen?: boolean;
  failWriteTransactions?: boolean;
  omitGetAll?: boolean;
}

function createMockIndexedDb(opts: MockIdbOptions = {}) {
  const databases = new Map<string, Map<string, Map<string, unknown>>>();
  let failWrites = Boolean(opts.failWriteTransactions);

  return {
    _databases: databases,
    setFailWrites(next: boolean) {
      failWrites = next;
    },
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
        if (opts.failOpen) {
          req.error = new Error('Simulated IndexedDB open failure');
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
          createObjectStore(name: string) {
            if (!dbStores.has(name)) {
              dbStores.set(name, new Map());
            }
            return {};
          },
          close() {},
          transaction(storeName: string, mode?: string) {
            const backing = dbStores.get(storeName);
            if (!backing) throw new Error(`Object store ${storeName} does not exist`);
            const isReadWrite = mode === 'readwrite';

            const tx: {
              error: Error | null;
              oncomplete: (() => void) | null;
              onerror: (() => void) | null;
              onabort: (() => void) | null;
              objectStore: () => Record<string, unknown>;
            } = {
              error: null,
              oncomplete: null,
              onerror: null,
              onabort: null,
              objectStore() {
                const storeApi: Record<string, unknown> = {
                  openCursor() {
                    const entries = Array.from(backing.values()).map((v) => structuredClone(v));
                    let cursorIdx = 0;
                    const cursorReq: {
                      result: { value: unknown; continue: () => void } | null;
                      error: Error | null;
                      onsuccess: (() => void) | null;
                      onerror: (() => void) | null;
                    } = {
                      result: null,
                      error: null,
                      onsuccess: null,
                      onerror: null,
                    };

                    const advance = () => {
                      queueMicrotask(() => {
                        if (cursorIdx < entries.length) {
                          cursorReq.result = {
                            value: entries[cursorIdx]!,
                            continue: () => {
                              cursorIdx++;
                              advance();
                            },
                          };
                        } else {
                          cursorReq.result = null;
                        }
                        cursorReq.onsuccess?.();
                      });
                    };
                    advance();
                    return cursorReq;
                  },
                  put(val: { id: string }) {
                    if (!failWrites) {
                      backing.set(val.id, structuredClone(val));
                    }
                  },
                  delete(key: string) {
                    if (!failWrites) {
                      backing.delete(key);
                    }
                  },
                  clear() {
                    if (!failWrites) {
                      backing.clear();
                    }
                  },
                };

                if (!opts.omitGetAll) {
                  storeApi.getAll = () => {
                    const getReq: {
                      result?: unknown[];
                      error?: Error | null;
                      onsuccess: (() => void) | null;
                      onerror: (() => void) | null;
                    } = { onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      getReq.result = Array.from(backing.values()).map((v) => structuredClone(v));
                      getReq.onsuccess?.();
                    });
                    return getReq;
                  };
                }

                return storeApi;
              },
            };

            queueMicrotask(() => {
              if (isReadWrite && failWrites) {
                tx.error = new Error('Simulated IndexedDB QuotaExceededError');
                tx.onerror?.();
              } else {
                tx.oncomplete?.();
              }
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
}

describe('IndexedDB Archive, Incident Tags, Universal File Drop Router & PWA Share Target (#69)', () => {
  beforeEach(() => {
    memStorage.clear();
    delete (globalThis as { indexedDB?: unknown }).indexedDB;
    resetSnapshotStoreForTests();
  });

  it('handles openCursor fallback, pre-hydration write merging, 500-snapshot soft cap with pinned protection, mid-session write error fallback, and frozen tag round-trip', async () => {
    // 1. Tag & note normalization edge cases (36-char tag cap, 16-tag cap, empty removal)
    expect(normalizeSnapshotTag('###Cutover / Window: 2026-12!!  ')).toBe(
      'cutover-/-window:-2026-12'
    );
    expect(normalizeSnapshotTag('---')).toBe('');
    expect(normalizeSnapshotTag('a'.repeat(60)).length).toBe(36);
    const twentyTags = Array.from({ length: 20 }, (_, i) => `#Tag-${i}`);
    expect(normalizeSnapshotTags(twentyTags)).toHaveLength(16);

    // 2. Seed legacy localStorage AND perform a synchronous pre-hydration saveSnapshot before hydrate resolves
    const legacyShared = makeSnapshotFixture(1, {
      pinned: true,
      tags: ['legacy-inc'],
      note: 'Legacy incident note',
    });
    const legacyOnly = makeSnapshotFixture(2, {
      tags: ['cutover-nov'],
    });
    localStorage.setItem('digdeep:history:v1', JSON.stringify([legacyShared, legacyOnly]));

    const cursorOnlyIdb = createMockIndexedDb({ omitGetAll: true });
    Object.defineProperty(globalThis, 'indexedDB', {
      value: cursorOnlyIdb,
      configurable: true,
    });
    resetSnapshotStoreForTests();
    expect(hasIndexedDbSupport()).toBe(true);

    // Pre-hydration write updates snap-69-1 with an extra tag and adds snap-69-3 before hydrateSnapshotsFromIndexedDb() is awaited
    saveSnapshot(
      makeSnapshotFixture(1, {
        capturedAt: legacyShared.capturedAt + 500,
        tags: ['post-check'],
      })
    );
    saveSnapshot(makeSnapshotFixture(3, { tags: ['fresh-boot'] }));

    const hydrated = await hydrateSnapshotsFromIndexedDb();
    expect(hydrated).toHaveLength(3);
    expect(localStorage.getItem('digdeep:history:v1')).toBeNull();
    expect(hasMigratedToIndexedDbFlag()).toBe(true);

    // Duplicate ID merged tags, preserved legacy pin + note, and kept newer capturedAt
    const merged1 = hydrated.find((s) => s.id === 'snap-69-1')!;
    expect(merged1.pinned).toBe(true);
    expect(merged1.note).toBe('Legacy incident note');
    expect(merged1.tags).toEqual(['post-check', 'legacy-inc']);

    // Verify openCursor path reads all 3 rows cleanly on reload when getAll is unavailable
    resetSnapshotStoreForTests();
    const viaCursor = await hydrateSnapshotsFromIndexedDb();
    expect(viaCursor).toHaveLength(3);
    expect(viaCursor.find((s) => s.id === 'snap-69-2')?.tags).toEqual(['cutover-nov']);

    // Clearing tags & whitespace note strips empty properties from persisted record
    updateSnapshotMeta('snap-69-1', { tags: [], note: '   ' });
    await flushPendingIndexedDbWrites();
    const cleaned1 = loadSnapshots().find((s) => s.id === 'snap-69-1')!;
    expect(cleaned1.tags).toBeUndefined();
    expect(cleaned1.note).toBeUndefined();

    // 3. Soft 500-snapshot cap in IndexedDB preserves all pinned snapshots while evicting oldest unpinned
    clearUnpinnedSnapshots();
    deleteSnapshot('snap-69-1');
    await flushPendingIndexedDbWrites();
    expect(loadSnapshots()).toHaveLength(0);

    const pinnedFifteen = Array.from({ length: 15 }, (_, idx) =>
      makeSnapshotFixture(10 + idx, {
        pinned: true,
        capturedAt: 1700000000000 + idx * 100, // older timestamps, must NEVER be evicted
        tags: ['pinned-baseline'],
      })
    );
    const unpinned510 = Array.from({ length: 510 }, (_, idx) =>
      makeSnapshotFixture(100 + idx, {
        pinned: false,
        capturedAt: 1700100000000 + idx * 100,
      })
    );
    const after525 = saveSnapshotsBatch([...pinnedFifteen, ...unpinned510]);
    await flushPendingIndexedDbWrites();
    expect(after525.length).toBe(500);
    expect(after525.filter((s) => s.pinned).length).toBe(15);
    // Oldest unpinned (idx 0 -> snap-69-100) evicted; newest unpinned (idx 509 -> snap-69-609) retained
    expect(after525.some((s) => s.id === 'snap-69-100')).toBe(false);
    expect(after525.some((s) => s.id === 'snap-69-609')).toBe(true);

    // 4. Mid-session IndexedDB write failure gracefully falls back to localStorage without losing recent edits
    const smallSetIdb = createMockIndexedDb();
    Object.defineProperty(globalThis, 'indexedDB', {
      value: smallSetIdb,
      configurable: true,
    });
    memStorage.clear();
    resetSnapshotStoreForTests();
    await hydrateSnapshotsFromIndexedDb();

    saveSnapshot(makeSnapshotFixture(701, { tags: ['before-quota-err'] }));
    await flushPendingIndexedDbWrites();
    expect(
      smallSetIdb._databases.get(IDB_DATABASE_NAME)?.get(IDB_SNAPSHOTS_STORE)?.size
    ).toBe(1);
    expect(getStorageStats().backend).toBe('indexeddb');

    // Simulate IndexedDB transaction failure on next write
    smallSetIdb.setFailWrites(true);
    saveSnapshot(makeSnapshotFixture(702, { tags: ['rescued-to-localstorage'] }));
    await flushPendingIndexedDbWrites();

    expect(getStorageStats().backend).toBe('localstorage');
    expect(loadSnapshots().map((s) => s.id)).toEqual(['snap-69-702', 'snap-69-701']);
    expect(localStorage.getItem('digdeep:history:v1')).toContain('rescued-to-localstorage');

    // 5. Frozen .digdeep.gz and #snap= permalinks preserve incident tags & note offline
    const taggedIncidentSnap = makeSnapshotFixture(888, {
      tags: ['inc-482', 'cutover-nov'],
      note: 'Frozen during authoritative NS switch',
    });
    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockRejectedValue(new Error('Offline frozen decode must not call fetch'));
    try {
      const gzBytes = await encodeFrozenSnapshotBytes(taggedIncidentSnap);
      const decodedFromGz = await decodeFrozenSnapshotBytes(gzBytes);
      expect(decodedFromGz.tags).toEqual(['inc-482', 'cutover-nov']);
      expect(decodedFromGz.note).toBe('Frozen during authoritative NS switch');

      const permalink = await buildFrozenPermalink('https://digdeep.butter.eu/', taggedIncidentSnap, {
        name: taggedIncidentSnap.displayDomain,
        types: taggedIncidentSnap.queryTypes,
        dohEndpoint: taggedIncidentSnap.dohEndpoint,
        tab: 'graph',
      });
      const { snapshot: decodedFromHash } = await decodeFrozenPermalinkHash(permalink.url!);
      expect(decodedFromHash.tags).toEqual(['inc-482', 'cutover-nov']);
      expect(decodedFromHash.note).toBe('Frozen during authoritative NS switch');
      expect(fetchSpy).not.toHaveBeenCalled();
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it('accurately classifies edge-case DNS drop artifacts and rejects malformed or unrelated files', () => {
    const enc = new TextEncoder();

    // 1. Empty 0-byte file
    const emptyRes = classifyDroppedDnsArtifact('empty.zone', new Uint8Array(0));
    expect(emptyRes.kind).toBe('unsupported');
    if (emptyRes.kind === 'unsupported') {
      expect(emptyRes.reason).toContain('0 bytes');
    }

    // 2. Gzip magic header detected even without .gz extension
    const rawGzipMagic = new Uint8Array([0x1f, 0x8b, 0x08, 0x00, 0x01, 0x02]);
    const magicGz = classifyDroppedDnsArtifact('capture-without-ext.bin', rawGzipMagic);
    expect(magicGz.kind).toBe('frozen-gzip');

    // 3. Portfolio JSON with `domains` string array AND embedded snapshots, plus unrelated JSON rejection
    const embeddedSnap = makeSnapshotFixture(50, { tags: ['fleet-audit'] });
    const domainsPortfolio = classifyDroppedDnsArtifact(
      'domains-bundle.json',
      enc.encode(
        JSON.stringify({
          domains: ['  cloudflare.com ', 'ietf.org', 'cloudflare.com', ''],
          snapshots: [embeddedSnap],
        })
      )
    );
    expect(domainsPortfolio.kind).toBe('portfolio-json');
    if (domainsPortfolio.kind === 'portfolio-json') {
      expect(domainsPortfolio.domains).toEqual(['cloudflare.com', 'ietf.org']);
      expect(domainsPortfolio.embeddedSnapshotsJson).not.toBeNull();
      expect(domainsPortfolio.summaryLabel).toContain('1 archived snapshot');
    }

    // `{ snapshots: [...] }` envelope without matrix/domains -> snapshot-json
    const wrappedSnaps = classifyDroppedDnsArtifact(
      'archive-envelope.json',
      enc.encode(JSON.stringify({ snapshots: [makeSnapshotFixture(51), makeSnapshotFixture(52)] }))
    );
    expect(wrappedSnaps.kind).toBe('snapshot-json');
    if (wrappedSnaps.kind === 'snapshot-json') {
      expect(wrappedSnaps.snapshotCount).toBe(2);
    }

    // Arbitrary non-DigDeep JSON falls through cleanly to unsupported
    const arbitraryJson = classifyDroppedDnsArtifact(
      'package.json',
      enc.encode(JSON.stringify({ name: 'some-app', version: '1.0.0' }))
    );
    expect(arbitraryJson.kind).toBe('unsupported');

    // 4. Minimal .eml without DKIM-Signature (uses .eml RFC 5322 From: fallback) + multi-hop ARC/DKIM .txt
    const minimalEml = [
      'From: NOC Alert <alerts@ops.example.co.uk>',
      'To: oncall@example.net',
      'Subject: Plain unsigned alert',
      'Date: Sun, 20 Dec 2026 11:00:00 +0000',
      'Message-ID: <msg-123@ops.example.co.uk>',
      '',
      'Plain message body.',
    ].join('\r\n');
    const minEmlRes = classifyDroppedDnsArtifact('unsigned-alert.eml', enc.encode(minimalEml));
    expect(minEmlRes.kind).toBe('email-headers');
    if (minEmlRes.kind === 'email-headers') {
      expect(minEmlRes.targetDomain).toBe('ops.example.co.uk');
      expect(minEmlRes.fromAddress).toBe('alerts@ops.example.co.uk');
      expect(minEmlRes.rawEmail).toContain('Plain message body.');
    }

    const arcTxtHeaders = [
      'Authentication-Results: mx.google.com; dkim=pass header.i=@corp.example.io header.s=s2026',
      'ARC-Seal: i=1; a=rsa-sha256; d=forwarder.example.net; s=arc1; cv=none; b=AAAA==',
      'ARC-Message-Signature: i=1; a=rsa-sha256; d=forwarder.example.net; s=arc1; bh=BBBB==; h=from:subject; b=CCCC==',
      'ARC-Authentication-Results: i=1; forwarder.example.net; spf=pass',
      'DKIM-Signature: v=1; a=rsa-sha256; d=corp.example.io; s=s2026; bh=DDDD==; h=from:to; b=EEEE==',
      'From: <billing@corp.example.io>',
    ].join('\n');
    const arcRes = classifyDroppedDnsArtifact('headers-paste.txt', enc.encode(arcTxtHeaders));
    expect(arcRes.kind).toBe('email-headers');
    if (arcRes.kind === 'email-headers') {
      expect(arcRes.targetDomain).toBe('corp.example.io');
      expect(arcRes.dkimSelectors).toContain('s2026');
      expect(arcRes.arcSetCount).toBe(1);
    }

    // 5. Complex RFC 1035 BIND zonefiles:
    //    - Semicolons & parentheses inside quoted TXT strings (DMARC/DKIM) must NOT be stripped
    //    - <CLASS> <TTL> and <TTL> <CLASS> orderings
    //    - db.<domain> filename origin inference when $ORIGIN is omitted
    //    - DNSSEC meta-types (RRSIG, NSEC, NSEC3) excluded from queryable rrTypes
    const trickyDbZone = [
      '; BIND db.payments.example.org without explicit $ORIGIN',
      '$TTL 1h',
      '@       IN  3600 SOA ns1.payments.example.org. dns.payments.example.org. (',
      '                2026122099 ; serial with comment',
      '                1h 15m 1w 5m )',
      '        3600 IN  NS  ns1.payments.example.org.',
      '        IN       A   198.51.100.42',
      '        IN       TXT "v=spf1 ip4:198.51.100.0/24 -all"',
      '        IN       HTTPS 1 . alpn="h2,h3"',
      '        IN       RRSIG A 13 3 3600 20270101000000 20261201000000 12345 payments.example.org. AAAA==',
      '        IN       NSEC _dmarc.payments.example.org. A NS SOA TXT HTTPS RRSIG NSEC',
      '_dmarc  300  IN  TXT "v=DMARC1; p=reject; rua=mailto:dmarc@payments.example.org (primary)"',
    ].join('\n');
    const dbZoneRes = classifyDroppedDnsArtifact(
      'db.payments.example.org',
      enc.encode(trickyDbZone)
    );
    expect(dbZoneRes.kind).toBe('zonefile');
    if (dbZoneRes.kind === 'zonefile') {
      expect(dbZoneRes.apexDomain).toBe('payments.example.org');
      expect(dbZoneRes.soaSerial).toBe(2026122099);
      expect(dbZoneRes.rrTypes).toEqual(['SOA', 'NS', 'A', 'TXT', 'HTTPS']);
      expect(dbZoneRes.rrTypes).not.toContain('RRSIG');
      expect(dbZoneRes.rrTypes).not.toContain('NSEC');
    }

    // AXFR / `dig` output without $ORIGIN or .zone extension
    const axfrDump = [
      '; <<>> DiG 9.18.28 <<>> @ns1.axfr.example.io axfr.example.io AXFR',
      'axfr.example.io.     3600 IN SOA ns1.axfr.example.io. admin.axfr.example.io. 2026010101 7200 3600 1209600 300',
      'axfr.example.io.     3600 IN NS  ns1.axfr.example.io.',
      'axfr.example.io.     300  IN A   203.0.113.10',
      'mail.axfr.example.io. 300 IN A   203.0.113.25',
    ].join('\n');
    const axfrRes = classifyDroppedDnsArtifact('axfr-output.txt', enc.encode(axfrDump));
    expect(axfrRes.kind).toBe('zonefile');
    if (axfrRes.kind === 'zonefile') {
      expect(axfrRes.apexDomain).toBe('axfr.example.io');
      expect(axfrRes.soaSerial).toBe(2026010101);
      expect(axfrRes.rrTypes).toEqual(['SOA', 'NS', 'A']);
    }

    // 6. Wire Packet formats: xxd hex dump, RFC 8484 ?dns= URL, base64url .wire, and PNG binary rejection
    const queryWire = buildDnsQuery('dnssec.iana.org', RR_TYPES.DNSKEY, { doBit: true });
    const xxdLines: string[] = [];
    for (let off = 0; off < queryWire.length; off += 16) {
      const slice = Array.from(queryWire.slice(off, off + 16));
      const hexCols = slice.map((b) => b.toString(16).padStart(2, '0')).join(' ').padEnd(47, ' ');
      const asciiCols = slice.map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : '.')).join('');
      xxdLines.push(`${off.toString(16).padStart(4, '0')}: ${hexCols}  ${asciiCols}`);
    }
    const hexDumpText = xxdLines.join('\n');
    const hexDumpRes = classifyDroppedDnsArtifact('packet-hexdump.txt', enc.encode(hexDumpText));
    expect(hexDumpRes.kind).toBe('wire-packet');
    if (hexDumpRes.kind === 'wire-packet') {
      expect(hexDumpRes.wireParsed.qname).toBe('dnssec.iana.org');
      expect(hexDumpRes.wireParsed.qtypeName).toBe('DNSKEY');
    }

    const dohUrlText = `https://1.1.1.1/dns-query?dns=${bytesToBase64Url(queryWire)}`;
    const dohUrlRes = classifyDroppedDnsArtifact('doh-request.txt', enc.encode(dohUrlText));
    expect(dohUrlRes.kind).toBe('wire-packet');
    if (dohUrlRes.kind === 'wire-packet') {
      expect(dohUrlRes.wireParsed.detectedFormat).toBe('doh-url');
      expect(dohUrlRes.wireParsed.qname).toBe('dnssec.iana.org');
    }

    const b64WireRes = classifyDroppedDnsArtifact(
      'payload.wire',
      enc.encode(bytesToBase64Url(queryWire))
    );
    expect(b64WireRes.kind).toBe('wire-packet');
    if (b64WireRes.kind === 'wire-packet') {
      expect(b64WireRes.wireParsed.qname).toBe('dnssec.iana.org');
    }

    // Binary PNG header bytes must NOT be misclassified as a DNS wire packet
    const fakePngBytes = new Uint8Array([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
      0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    ]);
    const pngRes = classifyDroppedDnsArtifact('screenshot.png', fakePngBytes);
    expect(pngRes.kind).toBe('unsupported');
  });

  it('covers the full PWA Web Share Target extraction matrix in urlState.ts', () => {
    // 1. Explicit ?name= takes precedence over ?url=
    const explicitWins = parseDeepLinkParams(
      '?name=explicit.example.org&url=https%3A%2F%2Fignored.example.com%2F'
    );
    expect(explicitWins.name).toBe('explicit.example.org');
    expect(explicitWins.viaShareTarget).toBeUndefined();

    // 2. Sentence punctuation around URLs & bracketed IPv6 URLs (with & without port)
    expect(
      parseDeepLinkParams('?text=(See+https%3A%2F%2Fdnsviz.net%2Fd%2Fietf.org%2Fdnssec%2F%2C+thanks!)')
        .name
    ).toBe('dnsviz.net');
    expect(
      parseDeepLinkParams('?url=https%3A%2F%2F%5B2620%3Afe%3A%3Afe%5D%2Fdns-query').name
    ).toBe('2620:fe::fe');

    // 3. mailto: with percent-encoded address & angle-bracketed email in text
    expect(
      parseDeepLinkParams('?url=mailto%3Aalice%2Bdns%40ietf.org%3Fsubject%3DDS').name
    ).toBe('alice+dns@ietf.org');
    expect(
      parseDeepLinkParams('?text=Escalating+to+%3Cdns-noc%40ripe.net%3E+for+review.').name
    ).toBe('dns-noc@ripe.net');

    // 4. Raw IPv4, raw IPv6, reverse .in-addr.arpa, host:port, and punycode IDN
    expect(parseDeepLinkParams('?text=1.1.1.1').name).toBe('1.1.1.1');
    expect(parseDeepLinkParams('?text=Resolver+2606%3A4700%3A4700%3A%3A1111+timeout').name).toBe(
      '2606:4700:4700::1111'
    );
    expect(parseDeepLinkParams('?text=1.1.1.1.in-addr.arpa.').name).toBe('1.1.1.1.in-addr.arpa');
    expect(parseDeepLinkParams('?text=ns1.cloudflare.com%3A53').name).toBe('ns1.cloudflare.com');
    expect(parseDeepLinkParams('?title=IDN+check+xn--mnchen-3ya.de').name).toBe(
      'xn--mnchen-3ya.de'
    );

    // 5. Self-hosted DigDeep share link (non-digdeep hostname, identified by mode/types/doh params)
    const unwrappedSelfHosted = parseDeepLinkParams(
      '?text=Here+is+the+trace%3A+https%3A%2F%2Fdns-tools.corp.internal%2F%3Fname%3Dietf.org%26types%3DMX%2CTXT%26doh%3D9.9.9.9%26tab%3Daudit'
    );
    expect(unwrappedSelfHosted.viaShareTarget).toBe(true);
    expect(unwrappedSelfHosted.name).toBe('ietf.org');
    expect(unwrappedSelfHosted.types).toEqual(['MX', 'TXT']);
    expect(unwrappedSelfHosted.dohEndpoint).toBe('https://9.9.9.9/dns-query');
    expect(unwrappedSelfHosted.tab).toBe('audit');

    // 6. Fallback share_url / share_text / share_title aliases
    expect(
      extractSharedTargetFromParams(new URLSearchParams('share_text=trace+quad9.net+please'))
        .targetName
    ).toBe('quad9.net');

    // 7. Plain conversational text without any domain, URL, IP, or email -> no false positive deep link
    const plainWords = parseDeepLinkParams('?title=Meeting+Notes&text=Hello+team+everything+looks+good');
    expect(plainWords.hasDeepLink).toBe(false);
    expect(plainWords.name).toBeNull();
  });

  it(
    'hydrates App from IndexedDB on boot and handles interactive HistoryPanel tag/note UX + App drop routing for .json, .eml, .zone, overlay drop, and unsupported files',
    async () => {
      const { JSDOM } = (await import('jsdom' as string)) as {
        JSDOM: new (markup?: string, opts?: { url?: string }) => {
          window: Window & typeof globalThis;
        };
      };
      const dom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>', {
        url: 'https://digdeep.test/?tab=history',
      });

      const prevWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
      const prevDocument = Object.getOwnPropertyDescriptor(globalThis, 'document');
      const prevOnline = Object.getOwnPropertyDescriptor(globalThis.navigator, 'onLine');

      Object.defineProperty(globalThis, 'window', {
        value: dom.window,
        configurable: true,
      });
      Object.defineProperty(globalThis, 'document', {
        value: dom.window.document,
        configurable: true,
      });
      Object.defineProperty(globalThis.navigator, 'onLine', {
        value: false,
        configurable: true,
      });
      (
        dom.window as unknown as {
          matchMedia: () => {
            matches: boolean;
            addEventListener: () => void;
            removeEventListener: () => void;
          };
        }
      ).matchMedia = () => ({
        matches: false,
        addEventListener: () => {},
        removeEventListener: () => {},
      });
      (globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT =
        true;

      // Seed legacy localStorage snapshot, then enable IndexedDB before <App /> mounts
      const bootSnap = makeSnapshotFixture(1, {
        targetName: 'migrated-boot.example.org.',
        displayDomain: 'migrated-boot.example.org',
        tags: ['inc-900', 'cutover-dec'],
        note: 'Boot migrated from localStorage into IndexedDB',
      });
      const secondSnap = makeSnapshotFixture(2, {
        targetName: 'secondary.example.org.',
        displayDomain: 'secondary.example.org',
        capturedAt: bootSnap.capturedAt - 5000,
      });
      localStorage.setItem('digdeep:history:v1', JSON.stringify([bootSnap, secondSnap]));

      const mockIdb = createMockIndexedDb();
      Object.defineProperty(globalThis, 'indexedDB', {
        value: mockIdb,
        configurable: true,
      });
      resetSnapshotStoreForTests();

      try {
        const { act } = await import('react');
        const { createRoot } = await import('react-dom/client');
        const container = dom.window.document.getElementById('root')!;
        const root = createRoot(container);

        // 1. Standalone <HistoryPanel /> interactions: search by #tag & note, card #tag click, Add Tag chip, remove chip, Cancel
        const recordedPatches: Array<{
          id: string;
          patch: { pinned?: boolean; note?: string; tags?: string[] };
        }> = [];
        await act(async () => {
          root.render(
            <HistoryPanel
              snapshots={[bootSnap, secondSnap]}
              activeSnapshotId={bootSnap.id}
              onSelectSnapshot={() => {}}
              onReprobe={() => {}}
              onTogglePin={() => {}}
              onUpdateMeta={(id, patch) => recordedPatches.push({ id, patch })}
              onDelete={() => {}}
              onClearUnpinned={() => {}}
              onImportJson={() => {}}
            />
          );
        });

        expect(
          container.querySelector('[data-testid="history-storage-backend-label"]')?.textContent
        ).toContain('Client-Side IndexedDB Archive');

        const nativeInputSetter = Object.getOwnPropertyDescriptor(
          dom.window.HTMLInputElement.prototype,
          'value'
        )!.set!;

        // Search input filters by `#cutover-dec` and by note substring
        const searchBox = container.querySelector(
          'input[placeholder*="Filter snapshots"]'
        ) as HTMLInputElement;
        expect(searchBox).toBeTruthy();

        await act(async () => {
          nativeInputSetter.call(searchBox, '#cutover-dec');
          searchBox.dispatchEvent(new dom.window.Event('input', { bubbles: true }));
        });
        expect(container.querySelectorAll('[data-testid="history-snapshot-card"]').length).toBe(1);

        await act(async () => {
          nativeInputSetter.call(searchBox, 'Boot migrated from localStorage');
          searchBox.dispatchEvent(new dom.window.Event('input', { bubbles: true }));
        });
        expect(container.querySelectorAll('[data-testid="history-snapshot-card"]').length).toBe(1);

        await act(async () => {
          nativeInputSetter.call(searchBox, '');
          searchBox.dispatchEvent(new dom.window.Event('input', { bubbles: true }));
        });
        expect(container.querySelectorAll('[data-testid="history-snapshot-card"]').length).toBe(2);

        // Clicking a #tag badge directly on a snapshot card filters by that tag (and clicking again clears)
        const cardTagBtn = container.querySelector(
          '[data-testid="history-card-tag"][data-tag="inc-900"]'
        ) as HTMLButtonElement;
        expect(cardTagBtn).toBeTruthy();
        await act(async () => {
          cardTagBtn.click();
        });
        expect(container.querySelectorAll('[data-testid="history-snapshot-card"]').length).toBe(1);
        await act(async () => {
          cardTagBtn.click();
        });
        expect(container.querySelectorAll('[data-testid="history-snapshot-card"]').length).toBe(2);

        // Open editor on bootSnap: remove `#inc-900` chip, add `#resolved` via Add Tag button, then click Cancel -> zero patches emitted
        const firstEditBtn = container.querySelectorAll(
          '[data-testid="history-edit-meta-btn"]'
        )[0] as HTMLButtonElement;
        await act(async () => {
          firstEditBtn.click();
        });
        expect(container.querySelectorAll('[data-testid="history-draft-tag-chip"]').length).toBe(2);

        const removeFirstChipBtn = container.querySelectorAll(
          '[data-testid="history-draft-tag-remove"]'
        )[0] as HTMLButtonElement;
        await act(async () => {
          removeFirstChipBtn.click();
        });
        expect(container.querySelectorAll('[data-testid="history-draft-tag-chip"]').length).toBe(1);

        const tagInput = container.querySelector(
          '[data-testid="history-tag-input"]'
        ) as HTMLInputElement;
        const addTagBtn = container.querySelector(
          '[data-testid="history-tag-add-btn"]'
        ) as HTMLButtonElement;
        await act(async () => {
          nativeInputSetter.call(tagInput, '#resolved');
          tagInput.dispatchEvent(new dom.window.Event('input', { bubbles: true }));
        });
        await act(async () => {
          addTagBtn.click();
        });
        expect(container.querySelectorAll('[data-testid="history-draft-tag-chip"]').length).toBe(2);

        const cancelBtn = container.querySelector(
          '[data-testid="history-meta-cancel-btn"]'
        ) as HTMLButtonElement;
        await act(async () => {
          cancelBtn.click();
        });
        expect(container.querySelector('[data-testid="history-meta-editor"]')).toBeNull();
        expect(recordedPatches).toHaveLength(0);

        // 2. Mount full <App /> and verify async IndexedDB migration on boot
        await act(async () => {
          root.render(<App />);
          await new Promise((r) => setTimeout(r, 30));
        });
        await flushPendingIndexedDbWrites();

        expect(localStorage.getItem('digdeep:history:v1')).toBeNull();
        expect(hasMigratedToIndexedDbFlag()).toBe(true);
        expect(container.textContent).toContain('migrated-boot.example.org');
        expect(container.textContent).toContain('Client-Side IndexedDB Archive');

        // 3. Nested dragenter (depth 2) + inner dragleave (depth 1 keeps overlay open) + Escape dismisses overlay
        const makeDragEvt = (type: string, files: File[] = [], relatedTarget: EventTarget | null = dom.window.document.body) => {
          const evt = new dom.window.Event(type, {
            bubbles: true,
            cancelable: true,
          }) as unknown as DragEvent;
          Object.defineProperty(evt, 'dataTransfer', {
            value: { types: ['Files'], files },
          });
          Object.defineProperty(evt, 'relatedTarget', {
            value: relatedTarget,
          });
          return evt;
        };

        await act(async () => {
          dom.window.dispatchEvent(makeDragEvt('dragenter'));
          dom.window.dispatchEvent(makeDragEvt('dragenter'));
        });
        expect(
          container.querySelector('[data-testid="global-file-drop-overlay"]')
        ).not.toBeNull();

        // First dragleave (moving across child element) decrements depth 2 -> 1, keeping overlay visible
        await act(async () => {
          dom.window.dispatchEvent(makeDragEvt('dragleave', [], dom.window.document.body));
        });
        expect(
          container.querySelector('[data-testid="global-file-drop-overlay"]')
        ).not.toBeNull();

        // Pressing Escape dismisses the dropzone overlay cleanly
        await act(async () => {
          dom.window.dispatchEvent(
            new dom.window.KeyboardEvent('keydown', { key: 'Escape', bubbles: true })
          );
        });
        expect(container.querySelector('[data-testid="global-file-drop-overlay"]')).toBeNull();

        // 4. Drag over & drop a Snapshot .json directly onto the rendered overlay element itself
        await act(async () => {
          dom.window.dispatchEvent(makeDragEvt('dragenter'));
        });
        const overlayEl = container.querySelector(
          '[data-testid="global-file-drop-overlay"]'
        ) as HTMLDivElement;
        expect(overlayEl).toBeTruthy();

        const droppedJsonSnap = makeSnapshotFixture(77, {
          targetName: 'dropped-json.example.com.',
          displayDomain: 'dropped-json.example.com',
          tags: ['from-drop'],
        });
        const jsonSnapFile = new File([JSON.stringify(droppedJsonSnap)], 'single-snap.json', {
          type: 'application/json',
        });
        await act(async () => {
          overlayEl.dispatchEvent(makeDragEvt('drop', [jsonSnapFile]));
          await new Promise((r) => setTimeout(r, 25));
        });
        expect(container.querySelector('[data-testid="global-file-drop-overlay"]')).toBeNull();
        expect(container.textContent).toContain('dropped-json.example.com');
        expect(container.textContent).toContain('Imported 1 snapshot from single-snap.json');

        // 5. Drop an .eml file onto window -> switches App to Mail mode, sets domain & DKIM selector
        const emlFile = new File(
          [
            [
              'DKIM-Signature: v=1; a=rsa-sha256; d=mail-drop.example.net; s=dkim2026; bh=AAAA==; h=from:subject; b=BBBB==',
              'From: Security <sec@mail-drop.example.net>',
              'Subject: Dropped EML verification',
              '',
              'Body text.',
            ].join('\r\n'),
          ],
          'alert.eml',
          { type: 'message/rfc822' }
        );
        await act(async () => {
          dom.window.dispatchEvent(makeDragEvt('drop', [emlFile]));
          await new Promise((r) => setTimeout(r, 25));
        });
        expect(container.textContent).toContain('Loaded alert.eml');
        expect(container.textContent).toContain('mail-drop.example.net');

        // 6. Drop a BIND .zone file with an EXTRA_TYPE (`TLSA`) -> switches to DNSSEC mode, populates apex & expands extra RR types
        const zoneFile = new File(
          [
            [
              '$ORIGIN zone-drop.example.io.',
              '$TTL 300',
              '@ IN SOA ns1.zone-drop.example.io. hostmaster.zone-drop.example.io. 2026122011 3600 900 604800 300',
              '@ IN A 192.0.2.77',
              '@ IN TLSA 3 1 1 0123456789abcdef',
            ].join('\n'),
          ],
          'zone-drop.example.io.zone',
          { type: 'text/plain' }
        );
        await act(async () => {
          dom.window.dispatchEvent(makeDragEvt('drop', [zoneFile]));
          await new Promise((r) => setTimeout(r, 25));
        });
        expect(container.textContent).toContain(
          'Parsed BIND zonefile zone-drop.example.io.zone → zone-drop.example.io'
        );
        expect(container.textContent).toContain('SOA serial 2026122011');

        // 7. Drop an unsupported file -> shows clear user-facing error banner
        const pdfFile = new File(['%PDF-1.7 random non-dns content'], 'report.pdf', {
          type: 'application/pdf',
        });
        await act(async () => {
          dom.window.dispatchEvent(makeDragEvt('drop', [pdfFile]));
          await new Promise((r) => setTimeout(r, 25));
        });
        expect(container.textContent).toContain('Unrecognized DNS artifact "report.pdf"');

        await act(async () => {
          root.unmount();
        });
      } finally {
        delete (globalThis as { indexedDB?: unknown }).indexedDB;
        resetSnapshotStoreForTests();
        memStorage.clear();
        if (prevOnline) Object.defineProperty(globalThis.navigator, 'onLine', prevOnline);
        if (prevDocument) {
          Object.defineProperty(globalThis, 'document', prevDocument);
        } else {
          delete (globalThis as { document?: unknown }).document;
        }
        if (prevWindow) Object.defineProperty(globalThis, 'window', prevWindow);
      }
    },
    25_000
  );
});
