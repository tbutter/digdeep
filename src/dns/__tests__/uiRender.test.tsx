import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { App } from '../../App';
import { AuditPanel } from '../../components/AuditPanel';
import { ChainGraphView, prepareExportSvgElement } from '../../components/ChainGraphView';
import { ConsensusView } from '../../components/ConsensusView';
import { CryptoBlob, formatMiddleEllipsis } from '../../components/CryptoBlob';
import { EmailDaneCard } from '../../components/EmailDaneCard';
import { EmailHeaderVerifierCard } from '../../components/EmailHeaderVerifierCard';
import { GraphInspector } from '../../components/GraphInspector';
import { HistoryPanel } from '../../components/HistoryPanel';
import {
  HostnameBadge,
  inferDefaultQueryTypesForHostname,
  parseHostnameToken,
} from '../../components/HostnameBadge';
import {
  ensureIpAsnInfoLoaded,
  getCachedOrInitialIpInfo,
  IpAsnHoverCardContent,
  IpHoverBadge,
  parseIpToken,
  seedIpAsnCacheFromSnapshot,
} from '../../components/IpHoverBadge';
import { LiveWatchView } from '../../components/LiveWatchView';
import { MailAnalysisView } from '../../components/MailAnalysisView';
import { PortfolioView, type PortfolioDrillDownTab } from '../../components/PortfolioView';
import { ReportExportModal } from '../../components/ReportExportModal';
import { ResponsesPanel } from '../../components/ResponsesPanel';
import { ReverseDnsCard } from '../../components/ReverseDnsCard';
import { SettingsModal } from '../../components/SettingsModal';
import { StatusBadge } from '../../components/StatusBadge';
import { WebAnalysisView } from '../../components/WebAnalysisView';
import {
  resetWireGridWidthPreference,
  WirePacketDissectorView,
} from '../../components/WireDissectorView';
import {
  isWideWireDrawerViewport,
  WireSideDrawer,
} from '../../components/WireSideDrawer';
import { isHealthyIntermediateParentZone, ZonesPanel } from '../../components/ZonesPanel';
import {
  buildChainGraph,
  buildZoneBreadcrumbs,
  computeTrustLineage,
  computeZoneFocusTransform,
} from '../../graph/layout';
import { DEFAULT_USER_SETTINGS, loadSnapshots, saveSnapshot } from '../../storage/historyStore';
import {
  buildDeepLinkSearch,
  buildShareUrl,
  parseDeepLinkParams,
} from '../../urlState';
import { evaluateSnapshotFromLogs, runDnsvizAnalysis } from '../analyzer';
import { buildCommandPaletteItems, filterCommandPaletteItems } from '../commandPalette';
import { evaluateConsensusFromSnapshotData, runConsensusAnalysis } from '../consensusAnalyzer';
import { CONSENSUS_DOH_RESOLVERS, RR_TYPES } from '../constants';
import { base64ToBytes, bytesToBase64, bytesToHex, hexToBytes } from '../encoding';
import { buildFrozenPermalink, encodeFrozenSnapshotBytes } from '../frozenPermalink';
import { runMailAnalysis } from '../mailAnalyzer';
import {
  computePortfolioAsnConcentration,
  extractPortfolioPosture,
  type PortfolioBatchState,
  type PortfolioDomainRow,
} from '../portfolioAnalyzer';
import {
  buildWatchTickSample,
  detectWatchTransitions,
  type TtlWatchState,
} from '../ttlWatch';
import type { AnalysisSnapshot, DohQueryLog, ZoneAnalysis } from '../types';
import { runWebAnalysis } from '../webAnalyzer';
import { buildDnsQuery, parseDnsPacket } from '../wire';
import { dissectDnsWirePacket } from '../wireDissector';
import {
  computeWireQueryCategoryCounts,
  filterDohQueryLogs,
  findAuditFindingWireQuery,
  findConsensusResolverWireQuery,
  findEcsRegionWireQueries,
  findGraphSelectionWireQuery,
} from '../wireQueryFilter';

// Minimal localStorage shim for HistoryPanel stats
const mem = new Map<string, string>();
Object.defineProperty(globalThis, 'localStorage', {
  value: {
    get length() {
      return mem.size;
    },
    clear: () => mem.clear(),
    getItem: (k: string) => mem.get(k) ?? null,
    key: (i: number) => Array.from(mem.keys())[i] ?? null,
    removeItem: (k: string) => mem.delete(k),
    setItem: (k: string, v: string) => mem.set(k, String(v)),
  },
  configurable: true,
});

describe('UI Component Rendering on Real 1.1.1.1 Snapshots', () => {
  it(
    'renders ChainGraphView, AuditPanel, ResponsesPanel, ZonesPanel, HistoryPanel, and SettingsModal cleanly',
    async () => {
      const [cfSnap, bogusSnap] = await Promise.all([
        runDnsvizAnalysis('www.iana.org', { queryTypes: ['A'] }),
        runDnsvizAnalysis('dnssec-failed.org', { queryTypes: ['A'] }),
      ]);

      const graphHtml = renderToStaticMarkup(
        <ChainGraphView
          snapshot={cfSnap}
          theme="dark"
          filters={{ showSoaAndNs: true, showStandbyKeys: true }}
          onChangeFilters={() => {}}
        />
      );
      expect(graphHtml).toContain('<svg');
      expect(graphHtml).toContain('iana.org.');
      expect(graphHtml).toContain('cloudflare.net.');
      expect(graphHtml).toContain('lg:flex-1');
      expect(graphHtml).toMatch(/min-height:\d+px/);

      const bogusGraphHtml = renderToStaticMarkup(
        <ChainGraphView
          snapshot={bogusSnap}
          theme="light"
          filters={{ showSoaAndNs: false, showStandbyKeys: true }}
          onChangeFilters={() => {}}
        />
      );
      expect(bogusGraphHtml).toContain('MISSING KEY');

      const auditHtml = renderToStaticMarkup(
        <AuditPanel
          snapshot={bogusSnap}
          onJumpToGraphTarget={() => {}}
          onInspectWireQuery={() => {}}
        />
      );
      expect(auditHtml).toContain('DS_NO_MATCHING_DNSKEY');
      expect(auditHtml).toContain('Inspect CD=0 Wire Packet');
      expect(auditHtml).toContain('Inspect Wire');

      const responsesHtml = renderToStaticMarkup(<ResponsesPanel snapshot={cfSnap} />);
      expect(responsesHtml).toContain('HEADER');
      expect(responsesHtml).toContain('application/dns-message');
      expect(responsesHtml).toContain('Zonefile (.zone)');
      expect(responsesHtml).toContain('Export .zone');
      expect(responsesHtml).toContain('dig +dnssec +multi');
      expect(responsesHtml).toContain('Decode ?dns= / Hex');
      expect(responsesHtml).toContain('data-testid="wire-query-search"');
      expect(responsesHtml).toContain('data-testid="wire-filter-pill-all"');
      expect(responsesHtml).toContain('data-testid="wire-filter-pill-target"');
      expect(responsesHtml).toContain('data-testid="wire-filter-pill-dnssec"');
      expect(responsesHtml).toContain('data-testid="wire-filter-pill-errors"');

      const dnskeyQuery =
        cfSnap.queries.find((q) => q.qtypeName === 'DNSKEY' && q.qname === 'iana.org.') ??
        cfSnap.queries[0];
      const focusedHexHtml = renderToStaticMarkup(
        <ResponsesPanel
          snapshot={cfSnap}
          focusedQuery={{ queryId: dnskeyQuery.id, mode: 'hex-resp', seq: 1 }}
        />
      );
      expect(focusedHexHtml).toContain(
        `DNS Response Wire — ${dnskeyQuery.qname} ${dnskeyQuery.qtypeName}`
      );
      expect(focusedHexHtml).toContain('16-Bit Header Flags Register');

      const compressedQuery =
        cfSnap.queries.find(
          (q) => dissectDnsWirePacket(base64ToBytes(q.wireBase64)).compressionJumps.length > 0
        ) ?? cfSnap.queries[0];
      const dissectedLive = dissectDnsWirePacket(base64ToBytes(compressedQuery.wireBase64));
      const dissectorHtml = renderToStaticMarkup(
        <WirePacketDissectorView dissected={dissectedLive} packetLabel="Live Response Wire" />
      );
      expect(dissectorHtml).toContain('16-Bit Header Flags Register');
      expect(dissectorHtml).toContain('Decoded Packet Structure');
      expect(dissectorHtml).toContain('Copy ?dns= Base64url');
      expect(dissectorHtml).toContain('RFC 1035 §4.1.4 Compression Pointer Jumps');
      expect(dissectorHtml).toContain('0xC0xx pointer');
      expect(dissectorHtml).toContain('data-testid="wire-inspector-banner"');
      expect(dissectorHtml).toContain('sticky top-0 z-20');
      expect(dissectorHtml).toContain('data-wire-sizer="candidate"');
      expect(dissectorHtml).toContain('Pointer Trace:');
      expect(dissectorHtml).toContain('data-testid="wire-hex-grid"');
      expect(dissectorHtml).toContain('data-bytes-per-row="16"');
      expect(dissectorHtml).toContain('data-testid="wire-grid-width-8"');
      expect(dissectorHtml).toContain('data-testid="wire-grid-width-16"');
      expect(dissectorHtml).toContain('data-testid="wire-grid-ruler"');

      const zonesHtml = renderToStaticMarkup(<ZonesPanel snapshot={cfSnap} />);
      expect(zonesHtml).toContain('. (Root Zone)');
      expect(zonesHtml).toContain('RFC 1912 / 2308 OK');
      expect(zonesHtml).toContain('IN SYNC WITH PARENT DS');
      expect(zonesHtml).toContain('AS13335');
      expect(zonesHtml).toContain('RFC 1035 Master Zonefile Export');
      expect(zonesHtml).toContain('Export Zonefile (.zone)');
      expect(zonesHtml).toContain('data-testid="zones-jump-bar"');
      expect(zonesHtml).toContain('data-testid="zone-jump-chip-root"');
      expect(zonesHtml).toContain('data-testid="zones-toggle-all"');
      expect(zonesHtml).toContain('data-testid="zone-toggle-root"');

      const inspectorHtml = renderToStaticMarkup(
        <GraphInspector
          selection={{ kind: 'zone', zone: cfSnap.zones[0] }}
          dohEndpoint={cfSnap.dohEndpoint}
          capturedAt={cfSnap.capturedAt}
          validatedAt={cfSnap.validatedAt}
          queries={cfSnap.queries}
          onInspectWireQuery={() => {}}
          onClose={() => {}}
        />
      );
      expect(inspectorHtml).toContain('CLI Reproducer');
      expect(inspectorHtml).toContain('dig +dnssec +multi');
      expect(inspectorHtml).toContain('Recorded DoH Wire Packet');
      expect(inspectorHtml).toContain('Inspect dig');
      expect(inspectorHtml).toContain('Dissect Hex');

      const historyHtml = renderToStaticMarkup(
        <HistoryPanel
          snapshots={[cfSnap, bogusSnap]}
          activeSnapshotId={cfSnap.id}
          onSelectSnapshot={() => {}}
          onReprobe={() => {}}
          onTogglePin={() => {}}
          onDelete={() => {}}
          onClearUnpinned={() => {}}
          onImportJson={() => {}}
        />
      );
      expect(historyHtml).toContain('Compare Snapshots');

      const settingsHtml = renderToStaticMarkup(
        <SettingsModal
          open={true}
          settings={DEFAULT_USER_SETTINGS}
          activeSnapshot={cfSnap}
          onClose={() => {}}
          onSaveSettings={() => {}}
          onReverifyAtTime={() => {}}
        />
      );
      expect(settingsHtml).toContain('IANA Root KSK-2024 (#38696)');
    },
    25000
  );

  it('ships valid PWA manifest, icons, service worker, and offline-ready App shell', () => {
    const fs = (
      globalThis as unknown as {
        process: {
          getBuiltinModule: (id: string) => {
            existsSync: (p: URL) => boolean;
            readFileSync: (p: URL, enc?: string) => string | Uint8Array;
          };
        };
      }
    ).process.getBuiltinModule('node:fs');

    const manifestUrl = new URL('../../../public/manifest.webmanifest', import.meta.url);
    expect(fs.existsSync(manifestUrl)).toBe(true);

    const manifest = JSON.parse(fs.readFileSync(manifestUrl, 'utf8') as string) as {
      name: string;
      short_name: string;
      start_url: string;
      scope: string;
      display: string;
      icons: Array<{ src: string; sizes: string; type: string; purpose: string }>;
      share_target?: {
        action: string;
        method: string;
        params: { title?: string; text?: string; url?: string };
      };
    };
    expect(manifest.short_name).toBe('DigDeep');
    expect(manifest.display).toBe('standalone');
    expect(manifest.start_url).toBe('./');
    expect(manifest.scope).toBe('./');
    expect(manifest.icons.length).toBeGreaterThanOrEqual(4);
    expect(manifest.share_target?.action).toBe('./');
    expect(manifest.share_target?.method).toBe('GET');
    expect(manifest.share_target?.params).toEqual({
      title: 'title',
      text: 'text',
      url: 'url',
    });

    for (const icon of manifest.icons) {
      const rel = icon.src.replace(/^\.\//, '');
      const iconUrl = new URL(`../../../public/${rel}`, import.meta.url);
      expect(fs.existsSync(iconUrl)).toBe(true);
      const bytes = fs.readFileSync(iconUrl) as Uint8Array;
      expect(bytes.byteLength).toBeGreaterThan(100);
      if (icon.type === 'image/png') {
        const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
        expect(view.getUint32(0, false)).toBe(0x89504e47);
        const width = view.getUint32(16, false);
        const height = view.getUint32(20, false);
        expect(`${width}x${height}`).toBe(icon.sizes);
      }
    }

    const indexHtml = fs.readFileSync(new URL('../../../index.html', import.meta.url), 'utf8') as string;
    expect(indexHtml).toContain('rel="manifest" href="./manifest.webmanifest"');
    expect(indexHtml).toContain('name="theme-color"');
    expect(indexHtml).toContain('viewport-fit=cover');

    const indexCss = fs.readFileSync(new URL('../../index.css', import.meta.url), 'utf8') as string;
    expect(indexCss).toContain('env(safe-area-inset-top');
    expect(indexCss).toContain('env(safe-area-inset-bottom');

    const swCode = fs.readFileSync(new URL('../../../public/sw.js', import.meta.url), 'utf8') as string;
    expect(swCode).toContain('digdeep-shell-v50');
    expect(swCode).toContain('application/dns-message');

    // Verify App renders offline badge, clear button, and synchronized PSL overlay when navigator.onLine is false
    Object.defineProperty(globalThis, 'window', {
      value: {
        location: { search: '', href: 'https://example.test/' },
        matchMedia: () => ({ matches: false }),
        addEventListener: () => {},
        removeEventListener: () => {},
      },
      configurable: true,
    });
    const prevOnline = Object.getOwnPropertyDescriptor(globalThis.navigator, 'onLine');
    Object.defineProperty(globalThis.navigator, 'onLine', {
      value: false,
      configurable: true,
    });
    try {
      const appHtml = renderToStaticMarkup(<App />);
      expect(appHtml).toContain('Offline · Local History');
      expect(appHtml).toContain('safe-area-header');
      expect(appHtml).toContain('safe-area-footer');
      expect(appHtml).toContain('value="digdeep.butter.eu"');
      expect(appHtml).toContain('data-testid="omnibox-clear-button"');
      expect(appHtml).toContain('aria-label="Clear search input"');
      expect(appHtml).toContain('data-testid="search-public-suffix"');
      expect(appHtml).toContain('>eu</span>');
      expect(appHtml).not.toContain('data-testid="omnibox-dropdown"');
      expect(appHtml).not.toContain('Presets:');
    } finally {
      if (prevOnline) {
        Object.defineProperty(globalThis.navigator, 'onLine', prevOnline);
      }
    }
  });

  it(
    'appends DigDeep · digdeep.fyi attribution footer to exported SVG/PNG diagrams without overlapping graph',
    async () => {
      const snap = await runDnsvizAnalysis('dnssec-failed.org', { queryTypes: ['A'] });
      const filters = { showSoaAndNs: false, showStandbyKeys: true };
      const graph = buildChainGraph(snap, filters);

      const html = renderToStaticMarkup(
        <ChainGraphView
          snapshot={snap}
          theme="dark"
          filters={filters}
          onChangeFilters={() => {}}
        />
      );
      const { JSDOM } = (await import('jsdom' as string)) as {
        JSDOM: new (markup: string) => { window: { document: Document } };
      };
      const dom = new JSDOM(html);
      const svgEl = dom.window.document.querySelector('svg') as unknown as SVGSVGElement;
      expect(svgEl).toBeTruthy();

      const { clone, exportWidth, exportHeight } = prepareExportSvgElement(
        svgEl,
        snap,
        graph,
        'dark'
      );
      expect(exportWidth).toBeGreaterThanOrEqual(graph.width);
      expect(exportHeight).toBe(graph.height + 42);

      const serialized = clone.outerHTML;
      expect(serialized).toContain('data-export-attribution="true"');
      expect(serialized).toContain('DigDeep');
      expect(serialized).toContain('digdeep.fyi');
      expect(serialized).toContain('dnssec-failed.org [A]');
      expect(serialized).toContain('BOGUS');
      expect(serialized).toContain('1.1.1.1 DoH');
    },
    20000
  );

  it('parses and builds deep-link URLs, guards untrusted DoH params, and renders Copy Link UI', async () => {
    const shareUrl = buildShareUrl('https://digdeep.fyi/', {
      name: 'dnssec-failed.org',
      types: ['A', 'AAAA'],
      dohEndpoint: 'https://9.9.9.9/dns-query',
      tab: 'audit',
      focus: 'zone:dnssec-failed.org.',
      showSoaAndNs: true,
      showStandbyKeys: false,
    });
    expect(shareUrl).toBe(
      'https://digdeep.fyi/?name=dnssec-failed.org&types=A,AAAA&doh=9.9.9.9&tab=audit'
    );

    const graphShareUrl = buildShareUrl('https://digdeep.fyi/', {
      name: 'www.iana.org',
      types: ['A'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      tab: 'graph',
      focus: 'zone:iana.org.',
      showSoaAndNs: true,
      showStandbyKeys: false,
    });
    expect(graphShareUrl).toBe(
      'https://digdeep.fyi/?name=www.iana.org&types=A&doh=1.1.1.1&focus=zone%3Aiana.org.&soa=1&standby=0'
    );

    // History tab normalizes to graph in shared URLs while preserving clean default address bar
    const historyShare = buildShareUrl('https://digdeep.fyi/', {
      name: 'cloudflare.com',
      types: ['A'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      tab: 'history',
    });
    expect(historyShare).toBe('https://digdeep.fyi/?name=cloudflare.com&types=A&doh=1.1.1.1');

    const addressBarDefault = buildDeepLinkSearch({
      name: 'cloudflare.com',
      types: ['A', 'AAAA'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      tab: 'graph',
    });
    expect(addressBarDefault).toBe('?name=cloudflare.com&types=A,AAAA');

    // Mail mode deep links omit types and default to 'mail' tab cleanly
    const mailBarDefault = buildDeepLinkSearch({
      name: 'ietf.org',
      mode: 'mail',
      types: ['MX', 'TXT'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      tab: 'mail',
    });
    expect(mailBarDefault).toBe('?name=ietf.org&mode=mail');

    const mailShare = buildShareUrl('https://digdeep.fyi/', {
      name: 'ietf.org',
      mode: 'mail',
      types: ['MX', 'TXT'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      tab: 'history',
    });
    expect(mailShare).toBe('https://digdeep.fyi/?name=ietf.org&mode=mail&doh=1.1.1.1');

    const parsedMail = parseDeepLinkParams('?name=ietf.org&mode=mail&tab=graph');
    expect(parsedMail.mode).toBe('mail');
    expect(parsedMail.tab).toBe('graph');

    // Web mode deep links round-trip cleanly
    const webBarDefault = buildDeepLinkSearch({
      name: 'cloudflare.com',
      mode: 'web',
      types: ['A', 'AAAA', 'HTTPS', 'CAA'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      tab: 'web',
    });
    expect(webBarDefault).toBe('?name=cloudflare.com&mode=web');

    const parsedWeb = parseDeepLinkParams('?name=cloudflare.com&tab=web');
    expect(parsedWeb.mode).toBe('web');
    expect(parsedWeb.tab).toBe('web');

    // Consensus mode deep links round-trip cleanly
    const consensusBarDefault = buildDeepLinkSearch({
      name: 'dnssec-failed.org',
      mode: 'consensus',
      types: ['A', 'AAAA', 'SOA', 'DNSKEY', 'DS'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      tab: 'consensus',
    });
    expect(consensusBarDefault).toBe('?name=dnssec-failed.org&mode=consensus');

    const parsedConsensus = parseDeepLinkParams('?name=dnssec-failed.org&tab=consensus');
    expect(parsedConsensus.mode).toBe('consensus');
    expect(parsedConsensus.tab).toBe('consensus');

    // Custom DKIM selectors imply mail mode and round-trip in share URLs
    const parsedDkim = parseDeepLinkParams('?name=ietf.org&dkim=ietf1,mail');
    expect(parsedDkim.mode).toBe('mail');
    expect(parsedDkim.dkimSelectors).toEqual(['ietf1', 'mail']);

    const dkimShare = buildShareUrl('https://digdeep.fyi/', {
      name: 'ietf.org',
      mode: 'mail',
      types: ['MX', 'TXT'],
      dkimSelectors: ['ietf1', 'mail'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      tab: 'mail',
    });
    expect(dkimShare).toBe('https://digdeep.fyi/?name=ietf.org&mode=mail&dkim=ietf1,mail&doh=1.1.1.1');

    // Parse preset DoH shortLabel
    const parsedPreset = parseDeepLinkParams(
      '?name=dnssec-failed.org&types=a,dnskey&doh=unfiltered.joindns4.eu&tab=audit'
    );
    expect(parsedPreset.name).toBe('dnssec-failed.org');
    expect(parsedPreset.types).toEqual(['A', 'DNSKEY']);
    expect(parsedPreset.dohEndpoint).toBe('https://unfiltered.joindns4.eu/dns-query');
    expect(parsedPreset.isUntrustedCustomDoh).toBe(false);
    expect(parsedPreset.tab).toBe('audit');

    // Flag unknown external HTTPS DoH as untrusted; reject loopback/private hosts
    const parsedExternal = parseDeepLinkParams('?name=example.com&doh=https://doh.example.net/dns-query');
    expect(parsedExternal.dohEndpoint).toBe('https://doh.example.net/dns-query');
    expect(parsedExternal.isUntrustedCustomDoh).toBe(true);

    const parsedSaved = parseDeepLinkParams(
      '?name=example.com&doh=https://doh.example.net/dns-query',
      ['https://doh.example.net/dns-query']
    );
    expect(parsedSaved.isUntrustedCustomDoh).toBe(false);

    const parsedLoopback = parseDeepLinkParams('?name=example.com&doh=https://127.0.0.1/dns-query');
    expect(parsedLoopback.dohEndpoint).toBeNull();

    // Render App with saved snapshot + deep-link query params -> shows Copy Link button and active resolver
    const snap = await runDnsvizAnalysis('www.iana.org', { queryTypes: ['A'] });
    mem.clear();
    saveSnapshot(snap);

    Object.defineProperty(globalThis, 'window', {
      value: {
        location: {
          search: '?name=www.iana.org&types=A&doh=9.9.9.9&tab=responses',
          href: 'https://digdeep.fyi/?name=www.iana.org&types=A&doh=9.9.9.9&tab=responses',
        },
        matchMedia: () => ({ matches: false }),
        addEventListener: () => {},
        removeEventListener: () => {},
      },
      configurable: true,
    });

    const appHtml = renderToStaticMarkup(<App />);
    expect(appHtml).toContain('Copy Link');
    expect(appHtml).toContain('9.9.9.9 DoH');
    expect(appHtml).toContain('application/dns-message');

    // Render App with untrusted custom DoH -> shows confirmation prompt
    Object.defineProperty(globalThis, 'window', {
      value: {
        location: {
          search: '?name=www.iana.org&doh=https://custom-doh.example/dns-query',
          href: 'https://digdeep.fyi/?name=www.iana.org&doh=https://custom-doh.example/dns-query',
        },
        matchMedia: () => ({ matches: false }),
        addEventListener: () => {},
        removeEventListener: () => {},
      },
      configurable: true,
    });
    const untrustedHtml = renderToStaticMarkup(<App />);
    expect(untrustedHtml).toContain('https://custom-doh.example/dns-query');
    expect(untrustedHtml).toContain('Use &amp; Run Trace');
  }, 20000);

  it('ships complete SEO metadata, 1200x630 OpenGraph card, JSON-LD schema, robots.txt, sitemap.xml, and opensearch.xml', () => {
    const fs = (
      globalThis as unknown as {
        process: {
          getBuiltinModule: (id: string) => {
            existsSync: (p: URL) => boolean;
            readFileSync: (p: URL, enc?: string) => string | Uint8Array;
          };
        };
      }
    ).process.getBuiltinModule('node:fs');

    // Validate 1200x630 OpenGraph PNG image
    const ogCardUrl = new URL('../../../public/og-card.png', import.meta.url);
    expect(fs.existsSync(ogCardUrl)).toBe(true);
    const ogBytes = fs.readFileSync(ogCardUrl) as Uint8Array;
    const ogView = new DataView(ogBytes.buffer, ogBytes.byteOffset, ogBytes.byteLength);
    expect(ogView.getUint32(0, false)).toBe(0x89504e47);
    expect(ogView.getUint32(16, false)).toBe(1200);
    expect(ogView.getUint32(20, false)).toBe(630);

    // Validate index.html SEO, OpenGraph, Twitter Card, JSON-LD, and crawlable shell
    const indexHtml = fs.readFileSync(
      new URL('../../../index.html', import.meta.url),
      'utf8'
    ) as string;
    expect(indexHtml).toContain('rel="canonical" href="https://digdeep.fyi/"');
    expect(indexHtml).toContain('property="og:image" content="https://digdeep.fyi/og-card.png"');
    expect(indexHtml).toContain('property="og:image:width" content="1200"');
    expect(indexHtml).toContain('property="og:image:height" content="630"');
    expect(indexHtml).toContain('name="twitter:card" content="summary_large_image"');
    expect(indexHtml).toContain('type="application/opensearchdescription+xml"');
    expect(indexHtml).toContain('<h1');
    expect(indexHtml).toContain('<noscript>');
    expect(indexHtml).toContain('OPENPGPKEY');
    expect(indexHtml).toContain('SMIMEA');
    expect(indexHtml).toContain('Certificate Transparency');
    expect(indexHtml).toContain('0xC0xx');

    const jsonLdMatch = /<script type="application\/ld\+json">([\s\S]*?)<\/script>/.exec(indexHtml);
    expect(jsonLdMatch).toBeTruthy();
    const schema = JSON.parse(jsonLdMatch![1]) as {
      '@type': string;
      url: string;
      potentialAction: { '@type': string; target: string };
    };
    expect(schema['@type']).toBe('WebApplication');
    expect(schema.url).toBe('https://digdeep.fyi/');
    expect(schema.potentialAction.target).toBe('https://digdeep.fyi/?name={search_term_string}');

    // Validate robots.txt, sitemap.xml, and opensearch.xml
    const robotsTxt = fs.readFileSync(
      new URL('../../../public/robots.txt', import.meta.url),
      'utf8'
    ) as string;
    expect(robotsTxt).toContain('Sitemap: https://digdeep.fyi/sitemap.xml');

    const sitemapXml = fs.readFileSync(
      new URL('../../../public/sitemap.xml', import.meta.url),
      'utf8'
    ) as string;
    expect(sitemapXml).toContain('<loc>https://digdeep.fyi/</loc>');
    expect(sitemapXml).toContain('dnssec-failed.org');

    const openSearchXml = fs.readFileSync(
      new URL('../../../public/opensearch.xml', import.meta.url),
      'utf8'
    ) as string;
    expect(openSearchXml).toContain('https://digdeep.fyi/?name={searchTerms}');
  });

  it(
    'renders MailAnalysisView and multi-branch ChainGraphView on live ietf.org Mail + DANE + SPF snapshot',
    async () => {
      const mailSnap = await runMailAnalysis('ietf.org');
      expect(mailSnap.mode).toBe('mail');
      expect(mailSnap.mailAnalysis).toBeDefined();

      const mailHtml = renderToStaticMarkup(
        <MailAnalysisView
          snapshot={mailSnap}
          onJumpToGraphTarget={() => {}}
          onOpenChainGraph={() => {}}
        />
      );
      expect(mailHtml).toContain('SMTP DANE (RFC 7672)');
      expect(mailHtml).toContain('SPF Policy (RFC 7208)');
      expect(mailHtml).toContain('DKIM Keys (RFC 6376)');
      expect(mailHtml).toContain('DMARC Policy (RFC 7489)');
      expect(mailHtml).toContain('_mta-sts.ietf.org');
      expect(mailHtml).toContain('_smtp._tls.ietf.org');
      expect(mailHtml).toContain('default._bimi.ietf.org');
      expect(mailHtml).toContain('v=BIMI1');
      expect(mailHtml).toContain('_25._tcp.');
      expect(mailHtml).toContain('v=spf1');
      expect(mailHtml).toContain('Interactive SPF Sender IP Evaluator');
      expect(mailHtml).toContain('Test Sender IPv4 / IPv6 Address');
      expect(mailHtml).toContain('_dmarc.ietf.org');
      expect(mailHtml).toContain('mail._domainkey.ietf.org');
      expect(mailHtml).toContain('data-testid="mail-scorecard-jump-mx-dane"');
      expect(mailHtml).toContain('data-testid="mail-scorecard-jump-dane"');
      expect(mailHtml).toContain('data-testid="mail-scorecard-jump-spf"');
      expect(mailHtml).toContain('data-testid="mail-scorecard-jump-dkim"');
      expect(mailHtml).toContain('data-testid="mail-scorecard-jump-dmarc"');
      expect(mailHtml).toContain('data-testid="mail-section-jump-bar"');
      expect(mailHtml).toContain('data-testid="mail-toggle-all-sections"');
      expect(mailHtml).toContain('data-testid="mail-section-toggle-mx-dane"');
      expect(mailHtml).toContain('data-testid="mail-section-toggle-spf"');
      expect(mailHtml).toContain('data-testid="mail-section-toggle-dmarc"');
      expect(mailHtml).toContain('data-testid="mail-section-toggle-dkim"');
      expect(mailHtml).toContain('data-testid="mail-section-toggle-mta-sts"');
      expect(mailHtml).toContain('data-testid="mail-section-toggle-srv"');

      const graphHtml = renderToStaticMarkup(
        <ChainGraphView
          snapshot={mailSnap}
          theme="dark"
          filters={{ showSoaAndNs: false, showStandbyKeys: true }}
          onChangeFilters={() => {}}
        />
      );
      expect(graphHtml).toContain('<svg');
      expect(graphHtml).toContain('TLSA');

      const rdnsSnap = await runDnsvizAnalysis('1.1.1.1');
      expect(rdnsSnap.reverseDns).toBeDefined();
      const rdnsHtml = renderToStaticMarkup(
        <ReverseDnsCard
          reverseDns={rdnsSnap.reverseDns!}
          onJumpToGraphTarget={() => {}}
          onTraceHostname={() => {}}
        />
      );
      expect(rdnsHtml).toContain('1.1.1.1.in-addr.arpa');
      expect(rdnsHtml).toContain('one.one.one.one');
      expect(rdnsHtml).toContain('FCrDNS VERIFIED ✓');
      expect(rdnsHtml).toContain('AS13335');
      expect(rdnsHtml).toContain('1.1.1.0/24');
      expect(rdnsHtml).toContain('RPKI VALID ✓');

      const emailSnap = await runDnsvizAnalysis('paul@nohats.ca');
      expect(emailSnap.emailDane).toBeDefined();
      const emailHtml = renderToStaticMarkup(
        <EmailDaneCard
          emailDane={emailSnap.emailDane!}
          onJumpToGraphTarget={() => {}}
          onInspectDomainMail={() => {}}
        />
      );
      expect(emailHtml).toContain('DANE Email Identity');
      expect(emailHtml).toContain('paul@nohats.ca');
      expect(emailHtml).toContain('0357513deb903a056e74a7e475247fc1ffe31d8be4c1d4a31f58dd47');
      expect(emailHtml).toContain('OPENPGPKEY');
      expect(emailHtml).toContain('SMIMEA');
      expect(emailHtml).toContain('DANE USABLE ✓');
      expect(emailHtml).toContain('Copy .asc');

      const webSnap = await runWebAnalysis('cloudflare.com');
      expect(webSnap.mode).toBe('web');
      expect(webSnap.webAnalysis).toBeDefined();
      const tracedSubdomains: string[] = [];
      const webHtml = renderToStaticMarkup(
        <WebAnalysisView
          snapshot={webSnap}
          onJumpToGraphTarget={() => {}}
          onOpenChainGraph={() => {}}
          onTraceDomain={(d) => tracedSubdomains.push(d)}
        />
      );
      expect(webHtml).toContain('HTTPS / SVCB &amp; ECH');
      expect(webHtml).toContain('CAA Policy (RFC 8659)');
      expect(webHtml).toContain(
        'Certificate Transparency (CT) ↔ CAA Policy Cross-Check &amp; Subdomain Discovery'
      );
      expect(webHtml).toContain('Web DANE (_443._tcp)');
      expect(webHtml).toContain('SSHFP (RFC 4255)');
      expect(webHtml).toContain('HTTPS Priority 1');
      expect(webHtml).toContain('h3');
      expect(webHtml).toContain('data-testid="web-scorecard-jump-https"');
      expect(webHtml).toContain('data-testid="web-scorecard-jump-caa"');
      expect(webHtml).toContain('data-testid="web-scorecard-jump-dane"');
      expect(webHtml).toContain('data-testid="web-scorecard-jump-sshfp"');
      expect(webHtml).toContain('data-testid="web-section-jump-bar"');
      expect(webHtml).toContain('data-testid="web-toggle-all-sections"');
      expect(webHtml).toContain('data-testid="web-section-toggle-https"');
      expect(webHtml).toContain('data-testid="web-section-toggle-caa"');
      expect(webHtml).toContain('data-testid="web-section-toggle-ct"');
      expect(webHtml).toContain('data-testid="web-section-toggle-dane"');
      expect(webHtml).toContain('data-testid="web-section-toggle-sshfp"');
      if (webSnap.ctLogFetch?.ok) {
        expect(webHtml).toContain('CT ↔ CAA COMPLIANT');
        expect(webHtml).toContain('CAA AUTHORIZED ✓');
      }

      const consensusSnap = await runConsensusAnalysis('iana.org');
      expect(consensusSnap.mode).toBe('consensus');
      expect(consensusSnap.consensusAnalysis).toBeDefined();
      expect(consensusSnap.consensusAnalysis?.ecsGeo).toBeDefined();
      const consensusHtml = renderToStaticMarkup(
        <ConsensusView
          snapshot={consensusSnap}
          onOpenChainGraph={() => {}}
          onOpenWireResponses={() => {}}
          onInspectWireQuery={() => {}}
        />
      );
      expect(consensusHtml).toContain('Multi-Resolver DoH Matrix for');
      expect(consensusHtml).toContain('Protective Filtering &amp; EDE');
      expect(consensusHtml).toContain('SOA Serial Propagation');
      expect(consensusHtml).toContain('DNSKEY &amp; Answer Sync');
      expect(consensusHtml).toContain('EDNS Client Subnet (ECS — RFC 7871)');
      expect(consensusHtml).toContain('71.252.0.0/24');
      expect(consensusHtml).toContain('0.0.0.0/0');
      expect(consensusHtml).toContain('Interactive Custom ECS Subnet Probe');
      expect(consensusHtml).toContain('Latency &amp; Wire');
      expect(consensusHtml).toContain('1.1.1.1');
      expect(consensusHtml).toContain('8.8.8.8');
      expect(consensusHtml).toContain('9.9.9.9');

      // Verify DoH Wire Waterfall category counts, search filters, and cross-tab query resolvers on Consensus snapshot
      const consensusResponsesHtml = renderToStaticMarkup(
        <ResponsesPanel snapshot={consensusSnap} />
      );
      expect(consensusResponsesHtml).toContain('data-testid="wire-filter-pill-consensus"');
      expect(consensusResponsesHtml).toContain('data-testid="wire-filter-pill-ecs"');

      const counts = computeWireQueryCategoryCounts(consensusSnap.queries);
      expect(counts.all).toBe(consensusSnap.queries.length);
      expect(counts.ecs).toBeGreaterThanOrEqual(14);
      expect(counts.consensus).toBeGreaterThan(0);
      expect(counts.dnssec).toBeGreaterThan(0);
      expect(counts.target).toBeGreaterThan(0);

      const ecsFiltered = filterDohQueryLogs(consensusSnap.queries, 'ecs', '71.252.0.0/24');
      expect(ecsFiltered.length).toBe(1);
      expect(ecsFiltered[0].ecsSubnet).toBe('71.252.0.0/24');

      const reachableSecondary = consensusSnap.consensusAnalysis!.resolvers.find(
        (r) => r.reachable && r.endpoint !== consensusSnap.dohEndpoint
      );
      expect(reachableSecondary).toBeDefined();
      const secondaryFiltered = filterDohQueryLogs(
        consensusSnap.queries,
        'consensus',
        `${reachableSecondary!.shortLabel} a`
      );
      expect(secondaryFiltered.length).toBeGreaterThanOrEqual(1);
      const providerFiltered = filterDohQueryLogs(
        consensusSnap.queries,
        'consensus',
        reachableSecondary!.provider
      );
      expect(providerFiltered.length).toBeGreaterThanOrEqual(1);

      const firstResolverRow = consensusSnap.consensusAnalysis!.resolvers[0];
      expect(findConsensusResolverWireQuery(firstResolverRow, consensusSnap)).toBeDefined();

      const firstEcsRow = consensusSnap.consensusAnalysis!.ecsGeo!.regions[0];
      const ecsRowQueries = findEcsRegionWireQueries(firstEcsRow, consensusSnap.queries);
      expect(ecsRowQueries.ipv4).toBeDefined();
      expect(ecsRowQueries.ipv6).toBeDefined();

      const graphBuilt = buildChainGraph(consensusSnap, {
        showSoaAndNs: true,
        showStandbyKeys: true,
      });
      const firstRrsetNode = graphBuilt.nodes.find((n) => n.kind === 'rrset');
      if (firstRrsetNode) {
        expect(
          findGraphSelectionWireQuery(
            { kind: 'node', node: firstRrsetNode },
            consensusSnap.queries
          )
        ).toBeDefined();
      }
      if (consensusSnap.findings.length > 0) {
        const anyMatchedFinding = consensusSnap.findings.some((f) =>
          Boolean(findAuditFindingWireQuery(f, consensusSnap))
        );
        expect(anyMatchedFinding).toBe(true);
      }

      // Verify IP hover card cache seeding, live DoH lookup, and rendering
      seedIpAsnCacheFromSnapshot(rdnsSnap);
      const tok1111 = parseIpToken('1.1.1.1')!;
      expect(tok1111).toBeTruthy();
      expect(tok1111.canonicalIp).toBe('1.1.1.1');
      const seededInfo = getCachedOrInitialIpInfo(tok1111);
      expect(seededInfo.status).toBe('ready');
      expect(seededInfo.asns.some((a) => a.asn === 13335)).toBe(true);

      const spfCidrTok = parseIpToken('ip4:192.0.2.0/24')!;
      expect(spfCidrTok).toBeTruthy();
      expect(spfCidrTok.canonicalIp).toBe('192.0.2.0');
      expect(spfCidrTok.cidrSuffix).toBe('/24');
      expect(spfCidrTok.isPublic).toBe(false);

      const liveQuad9Tok = parseIpToken('9.9.9.9')!;
      const fetchedQuad9 = await ensureIpAsnInfoLoaded(liveQuad9Tok);
      expect(fetchedQuad9.status).toBe('ready');
      expect(fetchedQuad9.asns.some((a) => a.asn === 19281)).toBe(true);

      const hoverCardHtml = renderToStaticMarkup(
        <IpAsnHoverCardContent
          entries={[
            { token: tok1111, info: seededInfo },
            { token: spfCidrTok, info: getCachedOrInitialIpInfo(spfCidrTok) },
          ]}
          titleLabel="www.iana.org · A RRset"
        />
      );
      expect(hoverCardHtml).toContain('AS13335');
      expect(hoverCardHtml).toContain('1.1.1.0/24');
      expect(hoverCardHtml).toContain('RPKI VALID ✓');
      expect(hoverCardHtml).toContain('SPECIAL RANGE');

      const badgeHtml = renderToStaticMarkup(<IpHoverBadge ip="1.1.1.1" />);
      expect(badgeHtml).toContain('1.1.1.1');
      expect(badgeHtml).toContain('cursor-help');
    },
    45000
  );

  it('renders sticky wire-inspector-banner, auto-selects 8B compact hex grid on narrow mobile viewports, and toggles 8B/16B & byte pins cleanly', async () => {
    // 68-byte compressed DNS response for `www.example.org. IN A`
    const packetHex =
      '1a2b81a00001000200000000' +
      '03777777076578616d706c65036f72670000010001' +
      'c00c0005000100000e1000070465646765c010' +
      'c02d000100010000012c00045db8d822';
    const dissected = dissectDnsWirePacket(hexToBytes(packetHex));
    expect(dissected.wireSize).toBe(68);

    const prevWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
    resetWireGridWidthPreference();
    try {
      // 1. Wide viewport (matchMedia matches: false) -> defaults to 16B/row (5 rows for 68 bytes)
      Object.defineProperty(globalThis, 'window', {
        value: {
          matchMedia: () => ({ matches: false }),
        },
        configurable: true,
      });
      const wideHtml = renderToStaticMarkup(
        <WirePacketDissectorView dissected={dissected} packetLabel="Wide Wire" />
      );
      expect(wideHtml).toContain('data-bytes-per-row="16"');
      expect(wideHtml).toContain('68 OCTETS · 16B/ROW');
      expect(wideHtml).toContain('data-row-offset="0000"');
      expect(wideHtml).toContain('data-row-offset="0010"');
      expect(wideHtml).toContain('data-row-offset="0040"');
      expect(wideHtml).not.toContain('data-row-offset="0008"');
      expect((wideHtml.match(/data-row-offset="/g) ?? []).length).toBe(5);

      // 2. Narrow mobile viewport (< 640px, matchMedia matches: true) -> auto-selects 8B/row (9 rows for 68 bytes)
      Object.defineProperty(globalThis, 'window', {
        value: {
          matchMedia: (q: string) => ({ matches: q.includes('639px') }),
        },
        configurable: true,
      });
      const mobileHtml = renderToStaticMarkup(
        <WirePacketDissectorView dissected={dissected} packetLabel="Mobile Wire" />
      );
      expect(mobileHtml).toContain('data-bytes-per-row="8"');
      expect(mobileHtml).toContain('68 OCTETS · 8B/ROW');
      expect(mobileHtml).toContain('data-row-offset="0000"');
      expect(mobileHtml).toContain('data-row-offset="0008"');
      expect(mobileHtml).toContain('data-row-offset="0018"');
      expect(mobileHtml).toContain('data-row-offset="0040"');
      expect((mobileHtml.match(/data-row-offset="/g) ?? []).length).toBe(9);

      // Verify ruler only renders columns 00..07 in 8B mode
      const { JSDOM } = (await import('jsdom' as string)) as {
        JSDOM: new (markup?: string) => { window: Window & typeof globalThis };
      };
      const mobileDom = new JSDOM(mobileHtml);
      const mobileBanner = mobileDom.window.document.querySelector(
        '[data-testid="wire-inspector-banner"]'
      )!;
      expect(mobileBanner.className).toContain('sticky');
      expect(mobileBanner.className).toContain('top-0');
      expect(mobileBanner.className).toContain('z-20');
      expect(
        mobileBanner.querySelectorAll('[data-wire-sizer="candidate"]').length
      ).toBeGreaterThan(0);

      const rulerCols = Array.from(
        mobileDom.window.document.querySelectorAll('[data-testid="wire-grid-ruler"] div span')
      ).map((el) => el.textContent);
      expect(rulerCols).toEqual(['00', '01', '02', '03', '04', '05', '06', '07', 'ASCII']);

      // 3. Interactive JSDOM mount: toggle 16B <-> 8B and pin/step/clear individual hex bytes
      const liveDom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>');
      Object.defineProperty(globalThis, 'window', {
        value: liveDom.window,
        configurable: true,
      });
      Object.defineProperty(globalThis, 'document', {
        value: liveDom.window.document,
        configurable: true,
      });
      (liveDom.window as unknown as { matchMedia: (q: string) => { matches: boolean } }).matchMedia =
        () => ({ matches: false });
      (globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT =
        true;

      const { act } = await import('react');
      const { createRoot } = await import('react-dom/client');
      const container = liveDom.window.document.getElementById('root')!;
      const root = createRoot(container);

      await act(async () => {
        root.render(<WirePacketDissectorView dissected={dissected} packetLabel="Interactive Wire" />);
      });

      const gridEl = container.querySelector('[data-testid="wire-hex-grid"]')!;
      const btn8 = container.querySelector('[data-testid="wire-grid-width-8"]') as HTMLButtonElement;
      const btn16 = container.querySelector('[data-testid="wire-grid-width-16"]') as HTMLButtonElement;
      expect(gridEl.getAttribute('data-bytes-per-row')).toBe('16');
      expect(btn16.getAttribute('aria-pressed')).toBe('true');
      expect(container.querySelectorAll('[data-row-offset]').length).toBe(5);

      await act(async () => {
        btn8.click();
      });
      expect(gridEl.getAttribute('data-bytes-per-row')).toBe('8');
      expect(btn8.getAttribute('aria-pressed')).toBe('true');
      expect(container.querySelectorAll('[data-row-offset]').length).toBe(9);

      // Tap byte 0x000C (0x03 length prefix of "www"), then tap adjacent byte 0x000D ('w' = 0x77)
      const byte0c = container.querySelector(
        'button[title^="0x000C:"]'
      ) as HTMLButtonElement;
      const byte0d = container.querySelector(
        'button[title^="0x000D:"]'
      ) as HTMLButtonElement;
      expect(byte0c).toBeTruthy();
      expect(byte0d).toBeTruthy();

      await act(async () => {
        byte0c.click();
      });
      const liveBanner = container.querySelector('[data-testid="wire-inspector-banner"]')!;
      expect(liveBanner.textContent).toContain('Byte @0x000C = 0x03');
      expect(liveBanner.textContent).toContain('Pinned (clear)');

      await act(async () => {
        byte0d.click();
      });
      expect(liveBanner.textContent).toContain('Byte @0x000D = 0x77');
      expect(liveBanner.textContent).toContain('Pinned (clear)');

      // Tap same byte 0x000D again -> unpins cleanly
      await act(async () => {
        byte0d.click();
      });
      expect(liveBanner.textContent).not.toContain('Byte @0x000D = 0x77');
      expect(liveBanner.textContent).toContain('Tap or hover any hex byte');

      await act(async () => {
        btn16.click();
      });
      expect(gridEl.getAttribute('data-bytes-per-row')).toBe('16');

      await act(async () => {
        root.unmount();
      });
    } finally {
      resetWireGridWidthPreference();
      if (prevWindow) {
        Object.defineProperty(globalThis, 'window', prevWindow);
      } else {
        Reflect.deleteProperty(globalThis, 'window');
      }
      Reflect.deleteProperty(globalThis, 'document');
    }
  });

  it('supports mobile auto-collapse of healthy parent zones in ZonesPanel and tap-to-jump / accordion toggles in Mail, Web, and Zones views', async () => {
    const makeZone = (
      zoneName: string,
      parentZone: string | null,
      depth: number,
      overrides: Partial<ZoneAnalysis> = {}
    ): ZoneAnalysis => ({
      zoneName,
      parentZone,
      depth,
      status: 'secure',
      statusReason: 'Validated DNSSEC chain',
      nsecMode: 'NSEC',
      dnskeys: [],
      dsVerifications: [],
      trustAnchorMatches: [],
      rrsets: [],
      negativeNodes: [],
      nameservers: [
        {
          hostname: `a.ns.${zoneName === '.' ? 'iana.org.' : zoneName}`,
          ipv4: ['192.0.2.53'],
          ipv6: [],
          status: 'ok',
        },
      ],
      ...overrides,
    });

    const zonesFixture: AnalysisSnapshot = {
      id: 'snap-mobile-51',
      version: 1,
      mode: 'dnssec',
      targetName: 'www.example.org.',
      displayDomain: 'www.example.org',
      queryTypes: ['A'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      capturedAt: 1700000000000,
      validatedAt: 1700000000000,
      durationMs: 120,
      overallStatus: 'secure',
      overallSummary: 'Secure delegation chain',
      zones: [
        makeZone('.', null, 0),
        makeZone('org.', '.', 1),
        makeZone('example.org.', 'org.', 2),
        // CNAME branch where intermediate net. has a SOA timer warning -> must NOT auto-collapse!
        makeZone('net.', '.', 1, {
          soaAudit: {
            valid: false,
            issues: [
              {
                parameter: 'expire',
                value: 3600,
                severity: 'warning',
                message: 'SOA expire below RFC 1912 minimum',
                rfc: 'RFC 1912',
              },
            ],
            summary: 'SOA timer warning',
          },
        }),
        makeZone('cloudflare.net.', 'net.', 2),
      ],
      cnameEdges: [],
      findings: [],
      queries: [],
      trustAnchorsUsed: [],
      mailAnalysis: {
        mxStatus: 'valid',
        mxDnssecStatus: 'secure',
        mxHosts: [
          {
            preference: 10,
            exchange: 'mail.example.org.',
            displayExchange: 'mail.example.org',
            isNullMx: false,
            isIpLiteral: false,
            cnameChain: [],
            addresses: [{ ip: '192.0.2.25', family: 4, isPublic: false }],
            ipv4Status: 'secure',
            ipv6Status: 'insecure',
            addressRrsetIds: [],
            dane: {
              qname: '_25._tcp.mail.example.org.',
              resolvedOwner: '_25._tcp.mail.example.org.',
              cnameChain: [],
              status: 'no-tlsa-secure',
              dnssecStatus: 'secure',
              records: [],
              rolloverReady: false,
              summary: 'No _25._tcp TLSA published',
            },
          },
        ],
        daneStatus: 'not-deployed',
        daneSummary: 'No DANE TLSA; MTA-STS enforce active.',
        spf: {
          present: true,
          verdict: 'strict-fail',
          dnsLookupCount: 1,
          dnsLookupLimit: 10,
          voidLookupCount: 0,
          voidLookupLimit: 2,
          dnssecStatus: 'secure',
          rawRecord: 'v=spf1 mx -all',
          allSpfRecords: ['v=spf1 mx -all'],
          legacySpfRecords: [],
          effectiveAllQualifier: '-',
          rootNode: {
            domain: 'example.org.',
            displayDomain: 'example.org',
            via: 'root',
            depth: 0,
            spfRecords: ['v=spf1 mx -all'],
            dnssecStatus: 'secure',
            terms: [
              { raw: 'v=spf1', kind: 'version', countsTowardLookupLimit: false, syntaxValid: true },
              {
                raw: 'mx',
                kind: 'mechanism',
                qualifier: '+',
                mechanism: 'mx',
                countsTowardLookupLimit: true,
                syntaxValid: true,
              },
              {
                raw: '-all',
                kind: 'mechanism',
                qualifier: '-',
                mechanism: 'all',
                countsTowardLookupLimit: false,
                syntaxValid: true,
              },
            ],
          },
          summary: 'Strict -all SPF policy (1/10 lookups).',
        },
        dmarc: {
          present: true,
          verdict: 'reject',
          queriedOwner: '_dmarc.example.org.',
          effectiveOwner: '_dmarc.example.org.',
          cnameChain: [],
          usedOrgFallback: false,
          dnssecStatus: 'secure',
          rawRecord: 'v=DMARC1; p=reject;',
          allDmarcRecords: ['v=DMARC1; p=reject;'],
          policy: 'reject',
          adkim: 'r',
          aspf: 'r',
          pct: 100,
          rua: [],
          ruf: [],
          fo: '0',
          ri: 86400,
          tags: [
            { tag: 'v', value: 'DMARC1', known: true, valid: true },
            { tag: 'p', value: 'reject', known: true, valid: true },
          ],
          issues: [],
          summary: 'Strict p=reject DMARC policy.',
        },
        dkim: {
          status: 'verified',
          probedSelectors: ['selector1'],
          customSelectors: [],
          selectors: [
            {
              selector: 'selector1',
              source: 'auto',
              qname: 'selector1._domainkey.example.org.',
              resolvedOwner: 'selector1._domainkey.example.org.',
              cnameChain: [],
              present: true,
              status: 'valid',
              dnssecStatus: 'secure',
              rawRecord: 'v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=',
              allRecords: ['v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo='],
              version: 'DKIM1',
              keyType: 'ed25519',
              keyBits: 256,
              flags: [],
              isTestingMode: false,
              isStrictSubdomain: false,
              issues: [],
              summary: 'Valid Ed25519 DKIM key',
            },
          ],
          summary: '1 active DKIM selector verified.',
        },
        mtaSts: {
          present: true,
          status: 'enforce',
          qname: '_mta-sts.example.org.',
          resolvedOwner: '_mta-sts.example.org.',
          cnameChain: [],
          dnssecStatus: 'secure',
          rawRecord: 'v=STSv1; id=20261112;',
          allStsRecords: ['v=STSv1; id=20261112;'],
          version: 'STSv1',
          policyId: '20261112',
          extensions: [],
          policyUrl: 'https://mta-sts.example.org/.well-known/mta-sts.txt',
          policy: {
            version: 'STSv1',
            mode: 'enforce',
            maxAge: 604800,
            mxPatterns: ['mail.example.org'],
            matchedMxHosts: ['mail.example.org'],
            unmatchedMxHosts: [],
            valid: true,
            issues: [],
          },
          issues: [],
          summary: 'MTA-STS enforce mode active.',
        },
        tlsRpt: {
          present: true,
          status: 'valid',
          qname: '_smtp._tls.example.org.',
          resolvedOwner: '_smtp._tls.example.org.',
          cnameChain: [],
          dnssecStatus: 'secure',
          rawRecord: 'v=TLSRPTv1; rua=mailto:tlsrpt@example.org',
          allTlsRptRecords: ['v=TLSRPTv1; rua=mailto:tlsrpt@example.org'],
          version: 'TLSRPTv1',
          rua: [
            {
              raw: 'mailto:tlsrpt@example.org',
              uri: 'mailto:tlsrpt@example.org',
              scheme: 'mailto',
              syntaxValid: true,
            },
          ],
          extensions: [],
          issues: [],
          summary: 'TLS-RPT configured.',
        },
        bimi: {
          present: false,
          status: 'not-deployed',
          selector: 'default',
          qname: 'default._bimi.example.org.',
          resolvedOwner: 'default._bimi.example.org.',
          cnameChain: [],
          dnssecStatus: 'secure',
          allBimiRecords: [],
          dmarcEligible: true,
          dmarcEligibilityReason: 'DMARC p=reject (100%)',
          issues: [],
          summary: 'No BIMI record published.',
        },
        fcrdnsSummary: {
          checkedIpCount: 1,
          validCount: 1,
          noPtrCount: 0,
          mismatchCount: 0,
          status: 'all-valid',
          summary: '1/1 FCrDNS verified',
        },
        srvDiscovery: {
          probedCount: 1,
          activeCount: 1,
          disabledCount: 0,
          services: [
            {
              prefix: '_submissions._tcp',
              qname: '_submissions._tcp.example.org.',
              label: 'SMTPS Submission',
              category: 'mail-submission',
              rfc: 'RFC 8314',
              present: true,
              status: 'active',
              dnssecStatus: 'secure',
              records: [{ priority: 0, weight: 1, port: 465, target: 'mail.example.org.', isNullService: false }],
            },
          ],
          summary: '1 active SRV endpoint discovered.',
        },
      },
      webAnalysis: {
        targetDomain: 'www.example.org.',
        displayDomain: 'www.example.org',
        cnameChain: ['www.example.org.cdn.cloudflare.net.'],
        ipv4Addresses: ['192.0.2.80'],
        ipv6Addresses: [],
        addressDnssecStatus: 'secure',
        httpsStatus: 'ech-enabled',
        httpsDnssecStatus: 'secure',
        httpsRecords: [
          {
            ownerName: 'www.example.org.',
            rrtypeName: 'HTTPS',
            ttl: 300,
            priority: 1,
            isAliasMode: false,
            target: '.',
            params: [],
            alpns: ['h3', 'h2'],
            hasH3: true,
            hasH2: true,
            noDefaultAlpn: false,
            ipv4Hints: ['192.0.2.80'],
            ipv6Hints: [],
            ipv4HintsMatched: ['192.0.2.80'],
            ipv4HintsDrifted: [],
            ipv6HintsMatched: [],
            ipv6HintsDrifted: [],
            echConfigs: [],
            issues: [],
          },
        ],
        svcbRecords: [],
        supportsHttp3: true,
        supportsHttp2: true,
        echEnabled: true,
        echPublicNames: ['cloudflare-ech.com'],
        ipHintStatus: 'matched',
        httpsSummary: 'HTTPS Priority 1 with HTTP/3 and ECH.',
        caa: {
          status: 'enforced',
          effectiveOwner: 'example.org.',
          dnssecStatus: 'secure',
          hops: [
            {
              name: 'www.example.org.',
              displayName: 'www.example.org',
              depth: 0,
              dnssecStatus: 'secure',
              records: [],
              isEffectivePolicySource: false,
            },
            {
              name: 'example.org.',
              displayName: 'example.org',
              depth: 1,
              dnssecStatus: 'secure',
              records: [
                {
                  ownerName: 'example.org.',
                  flags: 0,
                  critical: false,
                  tag: 'issue',
                  rawValue: 'letsencrypt.org',
                  caDomain: 'letsencrypt.org',
                  parameters: [],
                  recognizedTag: true,
                  valid: true,
                  issues: [],
                },
              ],
              isEffectivePolicySource: true,
            },
          ],
          issueCas: ['letsencrypt.org'],
          issuewildCas: [],
          iodefUris: [],
          hasAcmeAccountBinding: false,
          hasCriticalUnknownTag: false,
          issues: [],
          summary: 'CAA policy inherited from example.org restricts issuance to letsencrypt.org.',
        },
        webDane: {
          qname: '_443._tcp.www.example.org.',
          resolvedOwner: '_443._tcp.www.example.org.',
          cnameChain: [],
          status: 'dane-valid',
          dnssecStatus: 'secure',
          records: [
            {
              ownerName: '_443._tcp.www.example.org.',
              ttl: 3600,
              usage: 3,
              usageMnemonic: 'DANE-EE',
              usageDescription: 'Domain-issued certificate',
              selector: 1,
              selectorMnemonic: 'SPKI',
              matchingType: 1,
              matchingTypeMnemonic: 'SHA2-256',
              certAssociationHex: 'a'.repeat(64),
              smtpRecommended: true,
              rdataValid: true,
              issues: [],
            },
          ],
          rolloverReady: false,
          summary: 'DANE-EE (3 1 1) TLSA active.',
        },
        sshfp: {
          present: true,
          status: 'secure',
          dnssecStatus: 'secure',
          records: [
            {
              ownerName: 'www.example.org.',
              ttl: 3600,
              algorithm: 4,
              algorithmName: 'Ed25519',
              fpType: 2,
              fpTypeName: 'SHA-256',
              fingerprintHex: 'b'.repeat(64),
              deprecated: false,
              valid: true,
              issues: [],
            },
          ],
          summary: '1 DNSSEC-validated SSHFP record.',
        },
        ctAnalysis: {
          status: 'caa-compliant',
          source: 'certspotter',
          queriedDomain: 'www.example.org',
          totalEntries: 1,
          activeCertCount: 1,
          expiredCertCount: 0,
          mismatchedActiveCertCount: 0,
          issuers: [
            {
              friendlyName: "Let's Encrypt",
              mappedCaaDomains: ['letsencrypt.org'],
              activeCertCount: 1,
              wildcardCertCount: 0,
              latestNotBefore: '2026-10-01T00:00:00Z',
              caaAuthorized: true,
              authorizedForIssue: true,
              authorizedForWildcard: false,
            },
          ],
          certificates: [],
          discoveredSubdomains: ['api.www.example.org'],
          tlsaMatchedCertCount: 1,
          summary: "1 active certificate issued by Let's Encrypt matches CAA policy.",
        },
      },
    };

    // Pure predicate verification:
    expect(isHealthyIntermediateParentZone(zonesFixture.zones[0], zonesFixture)).toBe(true); // .
    expect(isHealthyIntermediateParentZone(zonesFixture.zones[1], zonesFixture)).toBe(true); // org.
    expect(isHealthyIntermediateParentZone(zonesFixture.zones[2], zonesFixture)).toBe(false); // example.org. (leaf)
    expect(isHealthyIntermediateParentZone(zonesFixture.zones[3], zonesFixture)).toBe(false); // net. (SOA warning!)
    expect(isHealthyIntermediateParentZone(zonesFixture.zones[4], zonesFixture)).toBe(false); // cloudflare.net. (leaf)

    const prevWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
    try {
      const { JSDOM } = (await import('jsdom' as string)) as {
        JSDOM: new (markup?: string) => { window: Window & typeof globalThis };
      };
      const liveDom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>');
      Object.defineProperty(globalThis, 'window', {
        value: liveDom.window,
        configurable: true,
      });
      Object.defineProperty(globalThis, 'document', {
        value: liveDom.window.document,
        configurable: true,
      });
      // Simulate narrow mobile (< 640px) viewport
      (liveDom.window as unknown as { matchMedia: (q: string) => { matches: boolean } }).matchMedia =
        (q: string) => ({ matches: q.includes('639px') });
      (globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT =
        true;

      const scrolledIds: string[] = [];
      liveDom.window.HTMLElement.prototype.scrollIntoView = function (this: HTMLElement) {
        scrolledIds.push(this.id);
      };

      const { act } = await import('react');
      const { createRoot } = await import('react-dom/client');
      const container = liveDom.window.document.getElementById('root')!;
      const root = createRoot(container);

      // 1. ZonesPanel on narrow viewport: `.` and `org.` auto-collapsed; `example.org.`, `net.` (SOA warning), `cloudflare.net.` stay expanded!
      await act(async () => {
        root.render(<ZonesPanel snapshot={zonesFixture} />);
      });
      expect(
        container.querySelector('[data-testid="zone-card-root"]')?.getAttribute('data-collapsed')
      ).toBe('true');
      expect(
        container.querySelector('[data-testid="zone-card-org"]')?.getAttribute('data-collapsed')
      ).toBe('true');
      expect(
        container
          .querySelector('[data-testid="zone-card-example.org"]')
          ?.getAttribute('data-collapsed')
      ).toBe('false');
      expect(
        container.querySelector('[data-testid="zone-card-net"]')?.getAttribute('data-collapsed')
      ).toBe('false');
      expect(
        container
          .querySelector('[data-testid="zone-card-cloudflare.net"]')
          ?.getAttribute('data-collapsed')
      ).toBe('false');

      // Ensure no nested <button> inside <button> anywhere in ZonesPanel
      expect(container.querySelectorAll('button button').length).toBe(0);

      // Tap zone jump chip for Root -> auto-expands Root and scrolls #zone-card-root into view
      const rootChip = container.querySelector(
        '[data-testid="zone-jump-chip-root"]'
      ) as HTMLButtonElement;
      await act(async () => {
        rootChip.click();
        await new Promise((r) => setTimeout(r, 15));
      });
      expect(
        container.querySelector('[data-testid="zone-card-root"]')?.getAttribute('data-collapsed')
      ).toBe('false');
      expect(scrolledIds).toContain('zone-card-root');

      // Tap Expand All (since org. is still collapsed) -> expands every zone
      const zonesToggleAll = container.querySelector(
        '[data-testid="zones-toggle-all"]'
      ) as HTMLButtonElement;
      expect(zonesToggleAll.textContent).toContain('Expand All');
      await act(async () => {
        zonesToggleAll.click();
      });
      expect(
        container.querySelector('[data-testid="zone-card-org"]')?.getAttribute('data-collapsed')
      ).toBe('false');
      expect(zonesToggleAll.textContent).toContain('Collapse All');

      // 2. MailAnalysisView: Collapse All, then tap Scorecard SPF & Scorecard DANE (which routes to MTA-STS when DANE is not-deployed + MTA-STS present)
      scrolledIds.length = 0;
      await act(async () => {
        root.render(
          <MailAnalysisView
            snapshot={zonesFixture}
            onJumpToGraphTarget={() => {}}
            onOpenChainGraph={() => {}}
          />
        );
      });
      expect(container.querySelectorAll('button button').length).toBe(0);

      const mailToggleAll = container.querySelector(
        '[data-testid="mail-toggle-all-sections"]'
      ) as HTMLButtonElement;
      expect(mailToggleAll.textContent).toContain('Collapse All');
      await act(async () => {
        mailToggleAll.click();
      });
      expect(mailToggleAll.textContent).toContain('Expand All');
      expect(
        container
          .querySelector('[data-testid="mail-section-toggle-spf"]')
          ?.getAttribute('aria-expanded')
      ).toBe('false');
      expect(container.textContent).not.toContain('Interactive SPF Sender IP Evaluator');

      // Tap SPF scorecard card -> auto-expands SPF section and scrolls #mail-section-spf
      const spfScorecardBtn = container.querySelector(
        '[data-testid="mail-scorecard-jump-spf"]'
      ) as HTMLButtonElement;
      await act(async () => {
        spfScorecardBtn.click();
        await new Promise((r) => setTimeout(r, 15));
      });
      expect(
        container
          .querySelector('[data-testid="mail-section-toggle-spf"]')
          ?.getAttribute('aria-expanded')
      ).toBe('true');
      expect(container.textContent).toContain('Interactive SPF Sender IP Evaluator');
      expect(scrolledIds).toContain('mail-section-spf');

      // Tap DANE & MTA-STS scorecard card -> auto-expands #mail-section-mta-sts (since DANE is not-deployed and MTA-STS is active)
      const daneScorecardBtn = container.querySelector(
        '[data-testid="mail-scorecard-jump-dane"]'
      ) as HTMLButtonElement;
      await act(async () => {
        daneScorecardBtn.click();
        await new Promise((r) => setTimeout(r, 15));
      });
      expect(
        container
          .querySelector('[data-testid="mail-section-toggle-mta-sts"]')
          ?.getAttribute('aria-expanded')
      ).toBe('true');
      expect(scrolledIds).toContain('mail-section-mta-sts');

      // 3. WebAnalysisView: Collapse All, then tap CAA scorecard card & CT jump chip -> auto-expands & scrolls
      scrolledIds.length = 0;
      await act(async () => {
        root.render(
          <WebAnalysisView
            snapshot={zonesFixture}
            onJumpToGraphTarget={() => {}}
            onOpenChainGraph={() => {}}
          />
        );
      });
      expect(container.querySelectorAll('button button').length).toBe(0);

      const webToggleAll = container.querySelector(
        '[data-testid="web-toggle-all-sections"]'
      ) as HTMLButtonElement;
      expect(webToggleAll.textContent).toContain('Collapse All');
      await act(async () => {
        webToggleAll.click();
      });
      expect(webToggleAll.textContent).toContain('Expand All');
      expect(
        container
          .querySelector('[data-testid="web-section-toggle-caa"]')
          ?.getAttribute('aria-expanded')
      ).toBe('false');
      expect(container.textContent).not.toContain('RFC 8659 §3 Climb Order:');

      const caaScorecardBtn = container.querySelector(
        '[data-testid="web-scorecard-jump-caa"]'
      ) as HTMLButtonElement;
      await act(async () => {
        caaScorecardBtn.click();
        await new Promise((r) => setTimeout(r, 15));
      });
      expect(
        container
          .querySelector('[data-testid="web-section-toggle-caa"]')
          ?.getAttribute('aria-expanded')
      ).toBe('true');
      expect(container.textContent).toContain('RFC 8659 §3 Climb Order:');
      expect(scrolledIds).toContain('web-section-caa');

      const ctJumpChip = container.querySelector(
        '[data-testid="web-jump-chip-ct"]'
      ) as HTMLButtonElement;
      await act(async () => {
        ctJumpChip.click();
        await new Promise((r) => setTimeout(r, 15));
      });
      expect(
        container
          .querySelector('[data-testid="web-section-toggle-ct"]')
          ?.getAttribute('aria-expanded')
      ).toBe('true');
      expect(scrolledIds).toContain('web-section-ct');

      await act(async () => {
        root.unmount();
      });
    } finally {
      if (prevWindow) {
        Object.defineProperty(globalThis, 'window', prevWindow);
      } else {
        Reflect.deleteProperty(globalThis, 'window');
      }
      Reflect.deleteProperty(globalThis, 'document');
    }
  });

  it('renders concise mobile navigation tab labels (< sm) and tap-to-expand + 1-tap Copy cryptographic blobs (#53)', async () => {
    // 1. Unit-verify formatMiddleEllipsis
    expect(formatMiddleEllipsis('00', 12, 10)).toEqual({ truncated: false, preview: '00' });
    const sampleSha256 = '0123456789abcdef'.repeat(4); // 64 hex chars
    const ellipsized = formatMiddleEllipsis(sampleSha256, 12, 10);
    expect(ellipsized.truncated).toBe(true);
    expect(ellipsized.preview).toBe('0123456789ab…6789abcdef');

    // 2. Verify App navigation tabs render concise < sm short labels alongside full sm:+ titles across Mail, Web & Consensus snapshots
    const baseSnap: AnalysisSnapshot = {
      id: 'snap-tabs-mail',
      version: 1,
      mode: 'mail',
      targetName: 'example.org.',
      displayDomain: 'example.org',
      queryTypes: ['MX', 'TXT'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      capturedAt: 1700000000000,
      validatedAt: 1700000000000,
      durationMs: 95,
      overallStatus: 'secure',
      overallSummary: 'Validated chain',
      zones: [
        {
          zoneName: '.',
          parentZone: null,
          depth: 0,
          status: 'secure',
          statusReason: 'Root KSK verified',
          nsecMode: 'NSEC',
          dnskeys: [
            {
              id: 'dnskey-root-20326',
              zone: '.',
              keyTag: 20326,
              flags: 257,
              algorithm: 8,
              protocol: 3,
              keySizeInfo: '2048-bit',
              publicKeyBase64:
                'AwEAAagAIKlVZrpC6Ia7gEzahOR+9W29euxhJhVVLOyQbSEW0O8gcCjFFVQUTf6v58fLjwBd0YI0EzrAcQqBGCzh/RStIoO8g0NfnfL2MTJRkxoXbfDaUeVPQuYEhg37NZWAJQ9VnMVDxP/VHL496M/QZxkjf5/Efucp2gaDX6RS6CXpoY68LsvPVjR0ZSwzz1apAzvN9dlzEheX7ICJBBtuA6G3LQpzW5hOA2hzCTMjJPJ8LbqF6dsV6DoBQzgul0sGIcGOYl7OyQdXfZ57relSQageu+ipAdTTJ25AsRTAoub8ONGcLmqrAmRLKBP1dfwhYB4N7knNnulqQxA+Uk1ihz0=',
              isSep: true,
              isZoneKey: true,
              isRevoked: false,
              role: 'trust-anchor',
              signsTypes: ['DNSKEY'],
              matchedByParentDs: true,
              status: 'secure',
              statusReason: 'Matches IANA trust anchor',
            },
          ],
          dsVerifications: [
            {
              id: 'ds-org-26974',
              ds: {
                kind: 'DS',
                keyTag: 26974,
                algorithm: 8,
                digestType: 2,
                digestHex: sampleSha256,
              },
              dsTtl: 86400,
              matchedKeyTag: 26974,
              targetKeyFound: true,
              computedDigestHex: sampleSha256,
              digestValid: true,
              status: 'secure',
              reason: 'Matches child SEP DNSKEY',
            },
          ],
          trustAnchorMatches: [],
          rrsets: [],
          negativeNodes: [],
          nameservers: [],
          zonemd: {
            present: true,
            status: 'valid-sync',
            dnssecStatus: 'secure',
            soaSerial: 2026111200,
            records: [
              {
                serial: 2026111200,
                scheme: 1,
                schemeName: 'SIMPLE',
                hashAlgorithm: 1,
                hashAlgorithmName: 'SHA-384',
                digestHex: 'ab'.repeat(48),
                digestByteLength: 48,
                digestLengthValid: true,
                serialMatchesSoa: true,
              },
            ],
            summary: 'Root ZONEMD SHA-384 matches SOA serial',
          },
        },
      ],
      cnameEdges: [],
      findings: [],
      queries: [],
      trustAnchorsUsed: [],
    };

    const prevWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
    const prevClipboard = Object.getOwnPropertyDescriptor(globalThis.navigator, 'clipboard');
    try {
      mem.clear();
      saveSnapshot(baseSnap);
      Object.defineProperty(globalThis, 'window', {
        value: {
          location: { search: '', href: 'https://example.test/' },
          matchMedia: () => ({ matches: false }),
          addEventListener: () => {},
          removeEventListener: () => {},
        },
        configurable: true,
      });

      const mailAppHtml = renderToStaticMarkup(<App />);
      expect(mailAppHtml).toContain('data-testid="nav-tab-short-mail"');
      expect(mailAppHtml).toContain('>Mail</span>');
      expect(mailAppHtml).toContain('data-testid="nav-tab-full-mail"');
      expect(mailAppHtml).toContain('>Mail, DANE, SPF, DKIM &amp; DMARC</span>');
      expect(mailAppHtml).toContain('>Graph</span>');
      expect(mailAppHtml).toContain('>Audit</span>');
      expect(mailAppHtml).toContain('>Wire</span>');
      expect(mailAppHtml).toContain('>Zones</span>');
      expect(mailAppHtml).toContain('>History</span>');

      mem.clear();
      saveSnapshot({ ...baseSnap, id: 'snap-tabs-web', mode: 'web' });
      const webAppHtml = renderToStaticMarkup(<App />);
      expect(webAppHtml).toContain('data-testid="nav-tab-short-web"');
      expect(webAppHtml).toContain('>Web</span>');
      expect(webAppHtml).toContain('>Web, HTTPS/SVCB, ECH, CAA &amp; DANE</span>');

      mem.clear();
      saveSnapshot({ ...baseSnap, id: 'snap-tabs-consensus', mode: 'consensus' });
      const consensusAppHtml = renderToStaticMarkup(<App />);
      expect(consensusAppHtml).toContain('data-testid="nav-tab-short-consensus"');
      expect(consensusAppHtml).toContain('>Consensus</span>');
      expect(consensusAppHtml).toContain('>Multi-Resolver DoH Consensus &amp; EDE</span>');
      mem.clear();

      // 3. Interactive JSDOM test: tap-to-expand + 1-tap Copy on CryptoBlob & ZonesPanel / EmailDaneCard
      const { JSDOM } = (await import('jsdom' as string)) as {
        JSDOM: new (markup?: string) => { window: Window & typeof globalThis };
      };
      const liveDom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>');
      Object.defineProperty(globalThis, 'window', {
        value: liveDom.window,
        configurable: true,
      });
      Object.defineProperty(globalThis, 'document', {
        value: liveDom.window.document,
        configurable: true,
      });
      (liveDom.window as unknown as { matchMedia: (q: string) => { matches: boolean } }).matchMedia =
        () => ({ matches: false });
      (globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT =
        true;

      const copiedTexts: string[] = [];
      Object.defineProperty(globalThis.navigator, 'clipboard', {
        value: {
          writeText: async (txt: string) => {
            copiedTexts.push(txt);
          },
        },
        configurable: true,
      });

      const { act } = await import('react');
      const { createRoot } = await import('react-dom/client');
      const container = liveDom.window.document.getElementById('root')!;
      const root = createRoot(container);

      await act(async () => {
        root.render(
          <div>
            <ZonesPanel snapshot={baseSnap} />
            <CryptoBlob
              value={sampleSha256}
              headChars={12}
              tailChars={10}
              copyLabel="Copy Digest"
              testId="crypto-unit-blob"
            />
            <EmailDaneCard
              emailDane={{
                inputKind: 'email',
                email: 'alice@example.org',
                localPart: 'alice',
                domain: 'example.org.',
                exactHashHex: '2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e88',
                smimea: {
                  protocol: 'SMIMEA',
                  rfc: 'RFC 8162',
                  queriedOwner:
                    '2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e88._smimecert.example.org.',
                  resolvedOwner:
                    '2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e88._smimecert.example.org.',
                  usedLowercaseFallback: false,
                  cnameChain: [],
                  status: 'present',
                  dnssecStatus: 'secure',
                  daneUsable: true,
                  records: [
                    {
                      index: 0,
                      ttl: 3600,
                      usage: 3,
                      usageMnemonic: 'DANE-EE',
                      usageName: 'Domain-issued certificate',
                      selector: 1,
                      selectorMnemonic: 'SPKI',
                      selectorName: 'SubjectPublicKeyInfo',
                      matchingType: 1,
                      matchingMnemonic: 'SHA2-256',
                      matchingName: 'SHA-256 hash',
                      certAssociationHex: sampleSha256,
                      byteLength: 32,
                      digestLengthValid: true,
                    },
                  ],
                  cliVerifyCommand: 'dig +dnssec SMIMEA',
                },
                summary: 'DNSSEC-validated SMIMEA record.',
              }}
            />
          </div>
        );
      });

      // Ensure zero nested <button> inside <button>
      expect(container.querySelectorAll('button button').length).toBe(0);

      // Verify ZonesPanel DNSKEY public key blob starts collapsed even on desktop (`collapseOnDesktop`), expands on click, and copies full Base64 key
      const dnskeyBlob = container.querySelector('[data-testid="crypto-dnskey-root-20326"]')!;
      expect(dnskeyBlob.getAttribute('data-expanded')).toBe('false');
      expect(dnskeyBlob.textContent).toContain('AwEAAagAIK…Uk1ihz0=');

      const dnskeyToggle = container.querySelector(
        '[data-testid="crypto-dnskey-root-20326-toggle"]'
      ) as HTMLButtonElement;
      await act(async () => {
        dnskeyToggle.click();
      });
      expect(dnskeyBlob.getAttribute('data-expanded')).toBe('true');
      expect(
        container.querySelector('[data-testid="crypto-dnskey-root-20326-expanded-full"]')
          ?.textContent
      ).toBe(baseSnap.zones[0].dnskeys[0].publicKeyBase64);

      const dnskeyCopy = container.querySelector(
        '[data-testid="crypto-dnskey-root-20326-copy"]'
      ) as HTMLButtonElement;
      await act(async () => {
        dnskeyCopy.click();
      });
      expect(copiedTexts.at(-1)).toBe(baseSnap.zones[0].dnskeys[0].publicKeyBase64);
      expect(dnskeyCopy.textContent).toContain('Copied');

      // Verify responsive CryptoBlob (< sm middle-ellipsis toggle + 1-tap Copy) expands & collapses cleanly
      const unitBlob = container.querySelector('[data-testid="crypto-unit-blob"]')!;
      const unitToggle = container.querySelector(
        '[data-testid="crypto-unit-blob-toggle"]'
      ) as HTMLButtonElement;
      expect(unitBlob.getAttribute('data-expanded')).toBe('false');
      expect(unitToggle.getAttribute('aria-expanded')).toBe('false');
      expect(unitToggle.textContent).toContain('0123456789ab…6789abcdef');

      await act(async () => {
        unitToggle.click();
      });
      expect(unitBlob.getAttribute('data-expanded')).toBe('true');
      expect(
        container.querySelector('[data-testid="crypto-unit-blob-expanded-full"]')?.textContent
      ).toBe(sampleSha256);

      // Collapse back
      const unitCollapseBtn = container.querySelector(
        '[data-testid="crypto-unit-blob-toggle"]'
      ) as HTMLButtonElement;
      expect(unitCollapseBtn.getAttribute('aria-expanded')).toBe('true');
      await act(async () => {
        unitCollapseBtn.click();
      });
      expect(unitBlob.getAttribute('data-expanded')).toBe('false');

      // Verify EmailDaneCard SMIMEA digest association CryptoBlob copy
      const smimeaCopyBtn = container.querySelector(
        '[data-testid="crypto-smimea-assoc-0-copy"]'
      ) as HTMLButtonElement;
      await act(async () => {
        smimeaCopyBtn.click();
      });
      expect(copiedTexts.at(-1)).toBe(sampleSha256);

      await act(async () => {
        root.unmount();
      });
    } finally {
      mem.clear();
      if (prevClipboard) {
        Object.defineProperty(globalThis.navigator, 'clipboard', prevClipboard);
      } else {
        Reflect.deleteProperty(globalThis.navigator, 'clipboard');
      }
      if (prevWindow) {
        Object.defineProperty(globalThis, 'window', prevWindow);
      } else {
        Reflect.deleteProperty(globalThis, 'window');
      }
      Reflect.deleteProperty(globalThis, 'document');
    }
  });

  it('supports mobile master-detail view switching and sticky Prev/Next packet navigation in ResponsesPanel', async () => {
    const { JSDOM } = (await import('jsdom' as string)) as {
      JSDOM: new (markup?: string) => { window: Window & typeof globalThis };
    };
    const { createRoot } = await import('react-dom/client');
    const { act } = await import('react');

    const makeLog = (
      id: string,
      qname: string,
      qtype: number,
      qtypeName: string,
      purpose: string,
      latencyMs: number
    ): DohQueryLog => {
      const reqBytes = buildDnsQuery(qname, qtype, { id: 0x1234 });
      const respBytes = new Uint8Array(reqBytes);
      respBytes[2] = 0x81; // QR=1, RD=1
      respBytes[3] = 0xa0; // RA=1, AD=1, RCODE=0
      const packet = parseDnsPacket(respBytes);
      return {
        id,
        qname,
        qtype,
        qtypeName,
        cd: false,
        doBit: true,
        endpoint: 'https://cloudflare-dns.com/dns-query',
        startedAt: 1700000000000,
        latencyMs,
        httpStatus: 200,
        wireBase64: bytesToBase64(respBytes),
        requestWireBase64: bytesToBase64(reqBytes),
        packet,
        purpose,
      };
    };

    const queries: DohQueryLog[] = [
      makeLog('q-1', 'example.org.', 1, 'A', 'Target RRset query', 18),
      makeLog('q-2', 'example.org.', 48, 'DNSKEY', 'Zone DNSKEY query', 24),
      makeLog('q-3', 'example.org.', 43, 'DS', 'Parent DS delegation query', 21),
      makeLog('q-4', 'example.org.', 28, 'AAAA', 'Target IPv6 RRset query', 15),
    ];

    const snap: AnalysisSnapshot = {
      id: 'snap-wire-master-detail-test',
      version: 1,
      capturedAt: 1700000000000,
      validatedAt: 1700000000000,
      durationMs: 42,
      targetName: 'example.org.',
      displayDomain: 'example.org',
      mode: 'dnssec',
      queryTypes: ['A', 'AAAA'],
      dohEndpoint: 'https://cloudflare-dns.com/dns-query',
      overallStatus: 'secure',
      overallSummary: 'DNSSEC chain verified',
      zones: [],
      cnameEdges: [],
      findings: [],
      queries,
      trustAnchorsUsed: [],
    };

    // 1. SSR checks: default browse starts in mobile 'list' pane; focusedQuery starts in 'detail' pane
    const defaultSsr = renderToStaticMarkup(<ResponsesPanel snapshot={snap} />);
    expect(defaultSsr).toContain('data-mobile-pane="list"');
    expect(defaultSsr).toContain('data-testid="wire-mobile-nav-bar"');
    expect(defaultSsr).toContain('All Queries (1/4)');

    const focusedSsr = renderToStaticMarkup(
      <ResponsesPanel
        snapshot={snap}
        focusedQuery={{ queryId: 'q-3', mode: 'hex-resp', seq: 1 }}
      />
    );
    expect(focusedSsr).toContain('data-mobile-pane="detail"');
    expect(focusedSsr).toContain('All Queries (3/4)');

    const customWireSsr = renderToStaticMarkup(
      <ResponsesPanel
        snapshot={snap}
        externalCustomWire={{ payload: '1a2b81a000010000000000000000010001', seq: 1 }}
      />
    );
    expect(customWireSsr).toContain('data-mobile-pane="detail"');

    // 2. Interactive JSDOM flow: Waterfall list -> tap row -> Prev/Next steppers -> Back -> Filtered Prev/Next
    const prevWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
    try {
      const dom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>');
      (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT = true;
      Object.defineProperty(globalThis, 'window', { value: dom.window, configurable: true });
      Object.defineProperty(globalThis, 'document', {
        value: dom.window.document,
        configurable: true,
      });

      const container = dom.window.document.getElementById('root')!;
      const root = createRoot(container);

      await act(async () => {
        root.render(<ResponsesPanel snapshot={snap} resetToListSeq={0} />);
      });

      const getPanel = () => container.querySelector('[data-testid="wire-responses-panel"]')!;
      const getWaterfallPane = () =>
        container.querySelector('[data-testid="wire-waterfall-pane"]')!;
      const getDetailPane = () => container.querySelector('[data-testid="wire-detail-pane"]')!;
      const getBackBtn = () =>
        container.querySelector('[data-testid="wire-mobile-back"]') as HTMLButtonElement;
      const getPrevBtn = () =>
        container.querySelector('[data-testid="wire-mobile-prev"]') as HTMLButtonElement;
      const getNextBtn = () =>
        container.querySelector('[data-testid="wire-mobile-next"]') as HTMLButtonElement;
      const getSummary = () => container.querySelector('[data-testid="wire-mobile-active-summary"]');

      // Starts on mobile waterfall list
      expect(getPanel().getAttribute('data-mobile-pane')).toBe('list');
      expect(getWaterfallPane().classList.contains('flex')).toBe(true);
      expect(getWaterfallPane().classList.contains('hidden')).toBe(false);
      expect(getDetailPane().classList.contains('hidden')).toBe(true);
      expect(getDetailPane().classList.contains('lg:flex')).toBe(true);

      // Tap query row q-2 (DNSKEY) -> switches to mobile detail pane at (2/4)
      const row2 = container.querySelector('[data-query-id="q-2"]') as HTMLButtonElement;
      await act(async () => {
        row2.click();
      });
      expect(getPanel().getAttribute('data-mobile-pane')).toBe('detail');
      expect(getWaterfallPane().classList.contains('hidden')).toBe(true);
      expect(getWaterfallPane().classList.contains('lg:flex')).toBe(true);
      expect(getDetailPane().classList.contains('flex')).toBe(true);
      expect(getDetailPane().classList.contains('hidden')).toBe(false);
      expect(getBackBtn().textContent).toContain('All Queries (2/4)');
      expect(getSummary()?.textContent).toContain('DNSKEY');
      expect(getPrevBtn().disabled).toBe(false);
      expect(getNextBtn().disabled).toBe(false);

      // Step Next -> (3/4) DS -> (4/4) AAAA (Next becomes disabled)
      await act(async () => {
        getNextBtn().click();
      });
      expect(getBackBtn().textContent).toContain('All Queries (3/4)');
      expect(getSummary()?.textContent).toContain('DS');

      await act(async () => {
        getNextBtn().click();
      });
      expect(getBackBtn().textContent).toContain('All Queries (4/4)');
      expect(getSummary()?.textContent).toContain('AAAA');
      expect(getNextBtn().disabled).toBe(true);
      expect(getPrevBtn().disabled).toBe(false);

      // Step Prev back to (1/4) -> Prev becomes disabled
      for (let i = 0; i < 3; i += 1) {
        await act(async () => {
          getPrevBtn().click();
        });
      }
      expect(getBackBtn().textContent).toContain('All Queries (1/4)');
      expect(getPrevBtn().disabled).toBe(true);

      // Tap "All Queries (1/4)" back button -> returns to Waterfall list
      await act(async () => {
        getBackBtn().click();
      });
      expect(getPanel().getAttribute('data-mobile-pane')).toBe('list');

      // Filter waterfall to DNSSEC (q-2 DNSKEY & q-3 DS), tap q-2, and verify (1/2) -> (2/2) stepping
      const dnssecPill = container.querySelector(
        '[data-testid="wire-filter-pill-dnssec"]'
      ) as HTMLButtonElement;
      await act(async () => {
        dnssecPill.click();
      });
      const filteredRow2 = container.querySelector('[data-query-id="q-2"]') as HTMLButtonElement;
      await act(async () => {
        filteredRow2.click();
      });
      expect(getPanel().getAttribute('data-mobile-pane')).toBe('detail');
      expect(getBackBtn().textContent).toContain('All Queries (1/2)');
      expect(getPrevBtn().disabled).toBe(true);
      expect(getNextBtn().disabled).toBe(false);

      await act(async () => {
        getNextBtn().click();
      });
      expect(getBackBtn().textContent).toContain('All Queries (2/2)');
      expect(getSummary()?.textContent).toContain('DS');
      expect(getNextBtn().disabled).toBe(true);

      // Return to list, open offline decoder via mobile quick button, then reset via resetToListSeq
      await act(async () => {
        getBackBtn().click();
      });
      expect(getPanel().getAttribute('data-mobile-pane')).toBe('list');

      const openDecoderBtn = container.querySelector(
        '[data-testid="wire-mobile-open-decoder"]'
      ) as HTMLButtonElement;
      await act(async () => {
        openDecoderBtn.click();
      });
      expect(getPanel().getAttribute('data-mobile-pane')).toBe('detail');
      expect(container.textContent).toContain('Offline Raw DNS Wire Packet Decoder');

      await act(async () => {
        root.render(<ResponsesPanel snapshot={snap} resetToListSeq={1} />);
      });
      expect(getPanel().getAttribute('data-mobile-pane')).toBe('list');

      await act(async () => {
        root.unmount();
      });
    } finally {
      if (prevWindow) {
        Object.defineProperty(globalThis, 'window', prevWindow);
      } else {
        Reflect.deleteProperty(globalThis, 'window');
      }
      Reflect.deleteProperty(globalThis, 'document');
    }
  });

  it('distinguishes POLICY ERROR from DNSSEC BOGUS in StatusBadge, App title/banner, and legacy snapshot loading', async () => {
    const policyBadgeHtml = renderToStaticMarkup(<StatusBadge status="policy-error" size="md" />);
    expect(policyBadgeHtml).toContain('POLICY ERROR');
    expect(policyBadgeHtml).not.toContain('BOGUS');

    const bogusBadgeHtml = renderToStaticMarkup(<StatusBadge status="bogus" size="md" />);
    expect(bogusBadgeHtml).toContain('BOGUS');

    const unsignedZone: ZoneAnalysis = {
      zoneName: 'example.com.',
      parentZone: 'com.',
      depth: 2,
      status: 'insecure',
      statusReason: 'Provably unsigned delegation',
      nsecMode: 'UNSIGNED',
      dnskeys: [],
      dsVerifications: [],
      trustAnchorMatches: [],
      rrsets: [],
      negativeNodes: [],
      nameservers: [],
    };

    const legacySpfPermerrorSnap: AnalysisSnapshot = {
      id: 'snap-legacy-spf-permerror',
      version: 1,
      mode: 'mail',
      targetName: 'example.com.',
      displayDomain: 'example.com',
      queryTypes: ['MX', 'TXT'],
      dohEndpoint: 'https://cloudflare-dns.com/dns-query',
      capturedAt: 1700000001000,
      validatedAt: 1700000001000,
      durationMs: 65,
      // Simulate a pre-fix snapshot stored in localStorage with overallStatus: 'bogus' despite unsigned DNSSEC
      overallStatus: 'bogus',
      overallSummary: 'Mail policy/DNS check failed: SPF policy exceeds 10-DNS-lookup limit (11 / 10 lookups).',
      zones: [unsignedZone],
      cnameEdges: [],
      findings: [
        {
          id: 'spf-limit-exceeded',
          severity: 'error',
          code: 'SPF_DNS_LOOKUP_LIMIT_EXCEEDED',
          title: 'SPF policy exceeds 10-DNS-lookup limit (11 / 10 lookups)',
          detail: 'RFC 7208 §4.6.4 limits SPF to 10 DNS-interactive lookups.',
          rfc: 'RFC 7208 §4.6.4',
        },
      ],
      queries: [],
      trustAnchorsUsed: [],
    };

    const realDnssecBogusSnap: AnalysisSnapshot = {
      ...legacySpfPermerrorSnap,
      id: 'snap-real-dnssec-bogus',
      capturedAt: 1700000000500,
      zones: [{ ...unsignedZone, status: 'bogus', statusReason: 'RRSIG verification failed' }],
    };

    const { JSDOM } = (await import('jsdom' as string)) as {
      JSDOM: new (
        markup?: string,
        options?: { url?: string }
      ) => { window: Window & typeof globalThis };
    };
    const { createRoot } = await import('react-dom/client');
    const { act } = await import('react');

    const prevWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
    try {
      mem.clear();
      // Write raw pre-fix JSON directly into localStorage to verify loadSnapshots() migration
      globalThis.localStorage.setItem(
        'digdeep:history:v1',
        JSON.stringify([legacySpfPermerrorSnap, realDnssecBogusSnap])
      );
      const loaded = loadSnapshots();
      expect(loaded.find((s) => s.id === 'snap-legacy-spf-permerror')?.overallStatus).toBe(
        'policy-error'
      );
      expect(loaded.find((s) => s.id === 'snap-real-dnssec-bogus')?.overallStatus).toBe('bogus');

      const dom = new JSDOM(
        '<!doctype html><html><head><title></title></head><body><div id="root"></div></body></html>',
        { url: 'https://digdeep.fyi/' }
      );
      (dom.window as unknown as { matchMedia: (q: string) => { matches: boolean } }).matchMedia =
        () => ({ matches: false });
      (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT = true;
      Object.defineProperty(globalThis, 'window', { value: dom.window, configurable: true });
      Object.defineProperty(globalThis, 'document', {
        value: dom.window.document,
        configurable: true,
      });

      const container = dom.window.document.getElementById('root')!;
      const root = createRoot(container);

      await act(async () => {
        root.render(<App />);
      });

      expect(dom.window.document.title).toContain('example.com (POLICY ERROR)');
      expect(dom.window.document.title).not.toContain('example.com (BOGUS)');
      expect(container.textContent).toContain('POLICY ERROR');

      // Verify 1-Click Copy MD & CI / Report modal (#36)
      let copiedText = '';
      Object.defineProperty(globalThis.navigator, 'clipboard', {
        value: {
          writeText: async (txt: string) => {
            copiedText = txt;
          },
        },
        configurable: true,
      });

      const copyMdBtn = container.querySelector(
        '[data-testid="copy-markdown-report-btn"]'
      ) as HTMLButtonElement | null;
      expect(copyMdBtn).not.toBeNull();
      await act(async () => {
        copyMdBtn!.click();
      });
      expect(copiedText).toContain('# 🛑 DNS Diagnostic Report: `example.com` (POLICY ERROR)');
      expect(copiedText).toContain('SPF_DNS_LOOKUP_LIMIT_EXCEEDED');
      expect(container.textContent).toContain('Copied MD!');

      const openCiModalBtn = container.querySelector(
        '[data-testid="open-report-ci-modal-btn"]'
      ) as HTMLButtonElement | null;
      expect(openCiModalBtn).not.toBeNull();
      await act(async () => {
        openCiModalBtn!.click();
      });

      const modal = container.querySelector('[data-testid="report-export-modal"]');
      expect(modal).not.toBeNull();
      const preview = container.querySelector('[data-testid="report-modal-preview"]');
      expect(preview?.textContent).toContain('#!/usr/bin/env sh');

      // Switch to GitHub Actions (.yml) tab inside ReportExportModal
      const wfTab = container.querySelector(
        '[data-testid="report-modal-tab-workflow"]'
      ) as HTMLButtonElement | null;
      expect(wfTab).not.toBeNull();
      await act(async () => {
        wfTab!.click();
      });
      expect(preview?.textContent).toContain('name: "DNS Security Check (example.com)"');
      expect(preview?.textContent).toContain('workflow_dispatch:');

      // Switch to Incident Report (.md) tab and verify SSR rendering of ReportExportModal too
      const mdTab = container.querySelector(
        '[data-testid="report-modal-tab-markdown"]'
      ) as HTMLButtonElement | null;
      await act(async () => {
        mdTab!.click();
      });
      expect(preview?.textContent).toContain('## Audit Findings');

      const ssrModalHtml = renderToStaticMarkup(
        <ReportExportModal
          open={true}
          snapshot={realDnssecBogusSnap}
          initialTab="shell"
          onClose={() => {}}
        />
      );
      expect(ssrModalHtml).toContain('Incident Report &amp; CI Regression Check');
      expect(ssrModalHtml).toContain('RRSIG &gt;=');

      // Verify EmailHeaderVerifierCard SSR rendering with externalRawEmail expanded state
      const ssrVerifierHtml = renderToStaticMarkup(
        <EmailHeaderVerifierCard
          snapshot={realDnssecBogusSnap}
          externalRawEmail={{
            payload: 'From: test@example.com\nSubject: Hello',
            seq: 1,
          }}
        />
      );
      expect(ssrVerifierHtml).toContain('100% Local WebCrypto · Zero Upload');
      expect(ssrVerifierHtml).toContain('data-testid="email-verifier-textarea"');
      expect(ssrVerifierHtml).toContain('Verify DKIM / ARC / DMARC');
      expect(ssrVerifierHtml).toContain('text-base sm:text-xs');

      // Verify #44 mobile input zoom prevention & DNS keyboard attributes on App omnibox + PSL overlay
      const omniboxInput = container.querySelector(
        'input[aria-label="Search domain, URL, email, IP, CLI command, or DNS wire packet"]'
      ) as HTMLInputElement | null;
      expect(omniboxInput).not.toBeNull();
      expect(omniboxInput!.className).toContain('text-base sm:text-sm');
      expect(omniboxInput!.getAttribute('autocapitalize')).toBe('none');
      expect(omniboxInput!.getAttribute('autocorrect')).toBe('off');
      expect(omniboxInput!.getAttribute('spellcheck')).toBe('false');
      expect(omniboxInput!.getAttribute('enterkeyhint')).toBe('search');
      const pslOverlay = container.querySelector('[data-testid="search-psl-overlay"]');
      if (pslOverlay) {
        expect(pslOverlay.className).toContain('text-base sm:text-sm');
      }

      // Verify #50 native Web Share Sheet buttons when navigator.share is available
      const prevShare = Object.getOwnPropertyDescriptor(globalThis.navigator, 'share');
      let sharedPayload: { title?: string; text?: string; url?: string } | null = null;
      Object.defineProperty(globalThis.navigator, 'share', {
        value: async (data: { title?: string; text?: string; url?: string }) => {
          sharedPayload = data;
        },
        configurable: true,
      });
      try {
        const shareGraphHtml = renderToStaticMarkup(
          <ChainGraphView
            snapshot={realDnssecBogusSnap}
            theme="dark"
            filters={{ showSoaAndNs: false, showStandbyKeys: false }}
            onChangeFilters={() => {}}
          />
        );
        expect(shareGraphHtml).toContain('data-testid="share-png-diagram-btn"');

        // Re-render mounted App to expose share-deep-link-btn and invoke it
        await act(async () => {
          root.render(<App />);
        });
        const shareBtn = container.querySelector(
          '[data-testid="share-deep-link-btn"]'
        ) as HTMLButtonElement | null;
        expect(shareBtn).not.toBeNull();
        await act(async () => {
          shareBtn!.click();
        });
        expect(sharedPayload).not.toBeNull();
        expect(sharedPayload!.url).toContain('name=example.com');
      } finally {
        if (prevShare) {
          Object.defineProperty(globalThis.navigator, 'share', prevShare);
        } else {
          Reflect.deleteProperty(globalThis.navigator, 'share');
        }
      }

      // Verify #48 compact mobile action row, unclipped DohChooser popover, single-row RR Types, and tab scroll-fade hints
      const actionRow = container.querySelector('[data-testid="omnibox-action-row"]');
      expect(actionRow).not.toBeNull();
      const dohTrigger = actionRow!.querySelector('button[title^="Active DoH server:"]') as HTMLButtonElement | null;
      expect(dohTrigger).not.toBeNull();
      await act(async () => {
        dohTrigger!.click();
      });
      const dohPopover = container.querySelector('[data-testid="doh-chooser-popover"]');
      expect(dohPopover).not.toBeNull();
      expect(dohPopover!.className).toContain('left-0 sm:left-auto sm:right-0');
      await act(async () => {
        dohTrigger!.click();
      });

      const navScrollWrapper = container.querySelector('[data-testid="nav-tabs-scroll-wrapper"]');
      expect(navScrollWrapper).not.toBeNull();
      const navScrollInner = navScrollWrapper!.querySelector('.overflow-x-auto') as HTMLDivElement | null;
      expect(navScrollInner).not.toBeNull();
      Object.defineProperty(navScrollInner!, 'scrollWidth', {
        value: 780,
        writable: true,
        configurable: true,
      });
      Object.defineProperty(navScrollInner!, 'clientWidth', {
        value: 340,
        writable: true,
        configurable: true,
      });
      Object.defineProperty(navScrollInner!, 'scrollLeft', {
        value: 60,
        writable: true,
        configurable: true,
      });
      await act(async () => {
        navScrollInner!.dispatchEvent(new dom.window.Event('scroll', { bubbles: true }));
      });
      expect(container.querySelector('[data-testid="nav-tabs-fade-left"]')).not.toBeNull();
      expect(container.querySelector('[data-testid="nav-tabs-fade-right"]')).not.toBeNull();

      // Verify #54 bottom-sheet SettingsModal, dvh sizing, backdrop/Escape dismissal, and Back-gesture (popstate) dismissal
      const openSettingsBtn = container.querySelector(
        '[data-testid="open-settings-btn"]'
      ) as HTMLButtonElement | null;
      expect(openSettingsBtn).not.toBeNull();
      await act(async () => {
        openSettingsBtn!.click();
      });
      const settingsBackdrop = container.querySelector(
        '[data-testid="settings-modal"]'
      ) as HTMLDivElement | null;
      const settingsSheet = container.querySelector(
        '[data-testid="settings-modal-sheet"]'
      ) as HTMLDivElement | null;
      expect(settingsBackdrop).not.toBeNull();
      expect(settingsSheet).not.toBeNull();
      expect(settingsBackdrop!.className).toContain('items-end sm:items-center');
      expect(settingsSheet!.className).toContain('max-h-[92dvh]');
      expect(settingsSheet!.className).toContain('rounded-t-2xl sm:rounded-2xl');

      // Simulate mobile Back gesture (popstate): closes SettingsModal while keeping active snapshot intact
      await act(async () => {
        dom.window.dispatchEvent(new dom.window.PopStateEvent('popstate'));
      });
      expect(container.querySelector('[data-testid="settings-modal"]')).toBeNull();
      expect(container.textContent).toContain('example.com');

      // Re-open SettingsModal and dismiss via backdrop click
      await act(async () => {
        openSettingsBtn!.click();
      });
      const reopenedBackdrop = container.querySelector(
        '[data-testid="settings-modal"]'
      ) as HTMLDivElement | null;
      expect(reopenedBackdrop).not.toBeNull();
      await act(async () => {
        reopenedBackdrop!.click();
      });
      expect(container.querySelector('[data-testid="settings-modal"]')).toBeNull();

      // Verify #55 floating mobile quick-return / tab pill on deep scrolls (> 420px)
      expect(container.querySelector('[data-testid="mobile-floating-nav-pill"]')).toBeNull();
      let scrolledToTop = false;
      Object.defineProperty(dom.window, 'scrollY', { value: 600, configurable: true });
      Object.defineProperty(dom.window, 'scrollTo', {
        value: (opts?: ScrollToOptions | number) => {
          if (typeof opts === 'object' && opts?.top === 0) scrolledToTop = true;
        },
        configurable: true,
      });
      await act(async () => {
        dom.window.dispatchEvent(new dom.window.Event('scroll'));
      });
      const floatingPill = container.querySelector('[data-testid="mobile-floating-nav-pill"]');
      expect(floatingPill).not.toBeNull();
      const floatingTopBtn = floatingPill!.querySelector(
        '[data-testid="floating-scroll-top-btn"]'
      ) as HTMLButtonElement | null;
      expect(floatingTopBtn).not.toBeNull();
      await act(async () => {
        floatingTopBtn!.click();
      });
      expect(scrolledToTop).toBe(true);

      // Switch to History tab via floating pill and verify #55 full-card tap target + stopPropagation on action buttons
      const floatingHistoryBtn = floatingPill!.querySelector(
        '[data-testid="floating-tab-history"]'
      ) as HTMLButtonElement | null;
      expect(floatingHistoryBtn).not.toBeNull();
      await act(async () => {
        floatingHistoryBtn!.click();
      });
      const historyCard = container.querySelector(
        '[data-testid="history-snapshot-card"]'
      ) as HTMLDivElement | null;
      expect(historyCard).not.toBeNull();
      const pinBtn = historyCard!.querySelector(
        '[data-testid="history-pin-btn"]'
      ) as HTMLButtonElement | null;
      expect(pinBtn).not.toBeNull();
      expect(pinBtn!.className).toContain('min-w-[40px] min-h-[40px]');

      // Clicking Pin must NOT select/leave the History tab (stopPropagation)
      await act(async () => {
        pinBtn!.click();
      });
      expect(container.querySelector('[data-testid="history-snapshot-card"]')).not.toBeNull();

      // Clicking the snapshot card body itself selects the snapshot and navigates out of History tab
      await act(async () => {
        historyCard!.click();
      });
      expect(container.querySelector('[data-testid="history-snapshot-card"]')).toBeNull();

      await act(async () => {
        root.unmount();
      });
    } finally {
      mem.clear();
      if (prevWindow) {
        Object.defineProperty(globalThis, 'window', prevWindow);
      } else {
        Reflect.deleteProperty(globalThis, 'window');
      }
      Reflect.deleteProperty(globalThis, 'document');
    }
  });

  it('renders #6 RFC 2181 §10.3 CNAME alias, bogon IP, RFC 3901 dual-stack readiness, and intra-zone NS RRset skew in ZonesPanel and AuditPanel', () => {
    const nsAuditSnap: AnalysisSnapshot = {
      id: 'snap-ns-audit-6',
      version: 17,
      mode: 'dnssec',
      targetName: 'app.sub.example.com.',
      displayDomain: 'app.sub.example.com',
      queryTypes: ['A'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      capturedAt: 1700000000000,
      validatedAt: 1700000000000,
      durationMs: 95,
      overallStatus: 'secure',
      overallSummary: 'DNSSEC chain verified',
      zones: [
        {
          zoneName: '.',
          parentZone: null,
          depth: 0,
          status: 'secure',
          statusReason: 'Trusted root',
          nsecMode: 'NSEC',
          dnskeys: [],
          dsVerifications: [],
          trustAnchorMatches: [],
          rrsets: [],
          negativeNodes: [],
          nameservers: [{ hostname: 'a.root-servers.net.', ipv4: [], ipv6: [] }],
        },
        {
          // Intermediate zone with NS hygiene issues -> must NOT be considered a healthy auto-collapsible parent!
          zoneName: 'example.com.',
          parentZone: '.',
          depth: 2,
          status: 'secure',
          statusReason: 'Validated via DS',
          nsecMode: 'NSEC3',
          dnskeys: [],
          dsVerifications: [],
          trustAnchorMatches: [],
          rrsets: [],
          negativeNodes: [],
          nameservers: [
            {
              hostname: 'ns1.example.com.',
              ipv4: ['93.184.216.34'],
              ipv6: [],
              status: 'ok',
              addressStack: 'ipv4-only',
              cnameChain: ['alias-ns1.example.net.'],
            },
            {
              hostname: 'ns2.example.com.',
              ipv4: ['10.0.0.53'],
              ipv6: ['2606:2800:220:1:248:1893:25c8:1946'],
              status: 'ok',
              addressStack: 'ipv6-only',
              bogonIps: [{ ip: '10.0.0.53', family: 4, reason: 'Private-use IPv4 (RFC 1918)' }],
            },
          ],
          nsDiversity: {
            nameserverCount: 2,
            probedCount: 2,
            uniqueAsns: [],
            uniquePrefixes: [],
            hasIpv4: true,
            hasIpv6: true,
            ipv4NsCount: 1,
            ipv6NsCount: 1,
            dualStackNsCount: 0,
            dualStackReady: false,
            ipv4OnlyHosts: ['ns1.example.com.'],
            ipv6OnlyHosts: ['ns2.example.com.'],
            cnameHosts: ['ns1.example.com.'],
            bogonHosts: ['ns2.example.com.'],
            danglingHosts: [],
            singleAsn: false,
            singlePrefix: false,
            status: 'diverse',
            summary: '2 authoritative nameservers (1/2 IPv4, 1/2 IPv6).',
          },
          nsConsistency: {
            authoritativeNs: ['ns1.example.com.', 'ns2.example.com.'],
            checkedObservations: 2,
            consistent: false,
            divergentObservations: [
              {
                sourceQueryId: 'q-skew-1',
                qname: 'example.com.',
                qtypeName: 'SOA',
                section: 'authority',
                endpoint: 'https://1.1.1.1/dns-query',
                nsTargets: ['ns1.example.com.', 'ns3-stale.example.com.'],
                missingTargets: ['ns2.example.com.'],
                extraTargets: ['ns3-stale.example.com.'],
                matchesAuthoritative: false,
              },
            ],
            summary: 'NS RRset skew detected across 1 of 2 observations.',
          },
        },
        {
          zoneName: 'sub.example.com.',
          parentZone: 'example.com.',
          depth: 3,
          status: 'secure',
          statusReason: 'Validated via DS',
          nsecMode: 'NSEC3',
          dnskeys: [],
          dsVerifications: [],
          trustAnchorMatches: [],
          rrsets: [],
          negativeNodes: [],
          nameservers: [
            {
              hostname: 'ns1.sub.example.com.',
              ipv4: ['93.184.216.34'],
              ipv6: ['2606:2800:220:1:248:1893:25c8:1946'],
              status: 'ok',
              addressStack: 'dual-stack',
            },
            {
              hostname: 'ns2.sub.example.com.',
              ipv4: ['93.184.216.35'],
              ipv6: ['2606:2800:220:1:248:1893:25c8:1947'],
              status: 'ok',
              addressStack: 'dual-stack',
            },
          ],
          nsDiversity: {
            nameserverCount: 2,
            probedCount: 2,
            uniqueAsns: [],
            uniquePrefixes: [],
            hasIpv4: true,
            hasIpv6: true,
            ipv4NsCount: 2,
            ipv6NsCount: 2,
            dualStackNsCount: 2,
            dualStackReady: true,
            ipv4OnlyHosts: [],
            ipv6OnlyHosts: [],
            cnameHosts: [],
            bogonHosts: [],
            danglingHosts: [],
            singleAsn: false,
            singlePrefix: false,
            status: 'diverse',
            summary: '2 authoritative nameservers (2/2 IPv4, 2/2 IPv6, RFC 3901 dual-stack ready).',
          },
          nsConsistency: {
            authoritativeNs: ['ns1.sub.example.com.', 'ns2.sub.example.com.'],
            checkedObservations: 3,
            consistent: true,
            divergentObservations: [],
            summary: 'Authoritative NS RRset (2 servers) is consistent across 3 additional observations.',
          },
        },
      ],
      cnameEdges: [],
      findings: [
        {
          id: 'warn-ns-cname-example.com.-ns1.example.com.',
          severity: 'warning',
          code: 'NS_TARGET_IS_CNAME',
          title: 'Authoritative NS ns1.example.com in example.com. is a CNAME alias',
          detail: 'RFC 2181 §10.3 forbids NS records from pointing to an alias.',
          rfc: 'RFC 2181 §10.3',
          zone: 'example.com.',
        },
        {
          id: 'warn-ns-bogon-example.com.-ns2.example.com.',
          severity: 'warning',
          code: 'NS_BOGON_IP',
          title: 'Authoritative NS ns2.example.com in example.com. resolves to non-public bogon IP (10.0.0.53)',
          detail: 'Private-use IPv4 (RFC 1918)',
          rfc: 'RFC 1918 / RFC 6598 / RFC 4193',
          zone: 'example.com.',
        },
        {
          id: 'warn-ns-inconsistent-example.com.',
          severity: 'warning',
          code: 'NS_RRSET_INCONSISTENT',
          title: 'Inconsistent NS RRset observed for example.com. across 1 response',
          detail: 'NS RRset skew detected.',
          rfc: 'RFC 2181 §5 / RFC 1912 §2.8',
          zone: 'example.com.',
        },
      ],
      queries: [],
      trustAnchorsUsed: [],
    };

    expect(isHealthyIntermediateParentZone(nsAuditSnap.zones[0], nsAuditSnap)).toBe(true);
    expect(isHealthyIntermediateParentZone(nsAuditSnap.zones[1], nsAuditSnap)).toBe(false);

    const zonesHtml = renderToStaticMarkup(
      <ZonesPanel snapshot={nsAuditSnap} defaultMobileCollapse={true} />
    );
    expect(zonesHtml).toContain('Partial Dual-Stack (1v4 / 1v6)');
    expect(zonesHtml).toContain('Dual-Stack Ready (2v4 / 2v6 ✓)');
    expect(zonesHtml).toContain('NS Set Skew (1)');
    expect(zonesHtml).toContain('NS Set Consistent (3 obs ✓)');
    expect(zonesHtml).toContain('CNAME ALIAS');
    expect(zonesHtml).toContain('alias-ns1.example.net');
    expect(zonesHtml).toContain('BOGON IP');
    expect(zonesHtml).toContain('Private-use IPv4 (RFC 1918)');
    expect(zonesHtml).toContain('IPv4-only');
    expect(zonesHtml).toContain('IPv6-only');
    expect(zonesHtml).toContain('+ns3-stale.example.com');
    expect(zonesHtml).toContain('-ns2.example.com');

    const auditHtml = renderToStaticMarkup(
      <AuditPanel snapshot={nsAuditSnap} onJumpToGraphTarget={() => {}} />
    );
    expect(auditHtml).toContain('NS_TARGET_IS_CNAME');
    expect(auditHtml).toContain('NS_BOGON_IP');
    expect(auditHtml).toContain('NS_RRSET_INCONSISTENT');
  });

  it('renders PortfolioView matrix, ASN concentration filter pills, drill-down actions, CT subdomain batch button, and ?tab=portfolio route (#34)', async () => {
    expect(parseDeepLinkParams('?tab=portfolio').tab).toBe('portfolio');

    const prevWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
    const prevOnline = Object.getOwnPropertyDescriptor(globalThis.navigator, 'onLine');
    Object.defineProperty(globalThis, 'window', {
      value: {
        location: { search: '?tab=portfolio', href: 'https://example.test/?tab=portfolio' },
        matchMedia: () => ({ matches: false }),
        addEventListener: () => {},
        removeEventListener: () => {},
      },
      configurable: true,
    });
    Object.defineProperty(globalThis.navigator, 'onLine', {
      value: false,
      configurable: true,
    });

    try {
      const portfolioRouteHtml = renderToStaticMarkup(<App />);
      expect(portfolioRouteHtml).toContain('data-testid="open-portfolio-btn"');
      expect(portfolioRouteHtml).toContain('data-testid="portfolio-view"');
      expect(portfolioRouteHtml).toContain('data-testid="portfolio-domains-input"');
    } finally {
      if (prevOnline) Object.defineProperty(globalThis.navigator, 'onLine', prevOnline);
      if (prevWindow) Object.defineProperty(globalThis, 'window', prevWindow);
    }

    const mkSnap = (
      domain: string,
      status: AnalysisSnapshot['overallStatus'],
      asn: number,
      asName: string,
      ech: boolean,
      dmarc: 'reject' | 'missing',
      ctSubs: string[] = []
    ): AnalysisSnapshot => {
      const fqdn = `${domain}.`;
      const zoneStatus = status === 'policy-error' ? 'secure' : status;
      return {
        id: `snap-ui-${domain}`,
        version: 3,
        mode: ctSubs.length > 0 ? 'web' : 'dnssec',
        targetName: fqdn,
        displayDomain: domain,
        queryTypes: ['A', 'AAAA', 'MX', 'TXT', 'HTTPS', 'CAA'],
        dohEndpoint: 'https://cloudflare-dns.com/dns-query',
        capturedAt: 1_780_000_000_000,
        validatedAt: 1_780_000_000_000,
        durationMs: 180,
        overallStatus: status,
        overallSummary: `Summary ${domain}`,
        zones: [
          {
            zoneName: fqdn,
            parentZone: 'com.',
            depth: 2,
            status: zoneStatus,
            statusReason: 'OK',
            nsecMode: status === 'insecure' ? 'UNSIGNED' : 'NSEC',
            dnskeys:
              status === 'insecure'
                ? []
                : [
                    {
                      id: `dnskey-${fqdn}-9999`,
                      zone: fqdn,
                      keyTag: 9999,
                      flags: 257,
                      algorithm: 13,
                      protocol: 3,
                      keySizeInfo: '256-bit ECDSA',
                      publicKeyBase64: 'AA==',
                      isSep: true,
                      isZoneKey: true,
                      isRevoked: false,
                      role: 'ksk',
                      signsTypes: ['DNSKEY', 'A'],
                      matchedByParentDs: true,
                      status: 'secure',
                      statusReason: 'OK',
                    },
                  ],
            dsVerifications: [],
            trustAnchorMatches: [],
            rrsets: [],
            negativeNodes: [],
            nameservers: [
              { hostname: `ns1.${domain}.`, ipv4: ['198.51.100.1'], ipv6: ['2001:db8::1'] },
            ],
            nsDiversity: {
              nameserverCount: 1,
              probedCount: 1,
              uniqueAsns: [{ asn, asName }],
              uniquePrefixes: ['198.51.100.0/24'],
              hasIpv4: true,
              hasIpv6: true,
              ipv4NsCount: 1,
              ipv6NsCount: 1,
              dualStackNsCount: 1,
              dualStackReady: true,
              danglingHosts: [],
              singleAsn: true,
              singlePrefix: true,
              status: 'single-asn',
              summary: '1 ASN',
            },
          },
        ],
        cnameEdges: [],
        findings: [],
        queries: [],
        trustAnchorsUsed: [],
        mailAnalysis: {
          mxStatus: 'none',
          mxDnssecStatus: 'insecure',
          mxHosts: [],
          daneStatus: 'not-deployed',
          daneSummary: 'No DANE',
          spf: {
            present: true,
            verdict: 'strict-fail',
            dnsLookupCount: 2,
            dnsLookupLimit: 10,
            voidLookupCount: 0,
            voidLookupLimit: 2,
            dnssecStatus: 'secure',
            allSpfRecords: ['v=spf1 -all'],
            legacySpfRecords: [],
            effectiveAllQualifier: '-',
            rootNode: {
              domain: fqdn,
              displayDomain: domain,
              via: 'root',
              depth: 0,
              spfRecords: ['v=spf1 -all'],
              terms: [],
            },
            summary: 'SPF -all',
          },
          dmarc: {
            present: dmarc !== 'missing',
            verdict: dmarc === 'reject' ? 'reject' : 'none',
            queriedOwner: `_dmarc.${fqdn}`,
            effectiveOwner: `_dmarc.${fqdn}`,
            cnameChain: [],
            usedOrgFallback: false,
            dnssecStatus: 'secure',
            allDmarcRecords: [],
            policy: dmarc === 'missing' ? undefined : dmarc,
            adkim: 'r',
            aspf: 'r',
            pct: 100,
            rua: [],
            ruf: [],
            fo: '0',
            ri: 86400,
            tags: [],
            issues: [],
            summary: 'DMARC',
          },
          dkim: {
            status: 'not-found',
            probedSelectors: [],
            customSelectors: [],
            selectors: [],
            summary: '',
          },
          mtaSts: {
            present: false,
            status: 'not-deployed',
            qname: `_mta-sts.${fqdn}`,
            resolvedOwner: `_mta-sts.${fqdn}`,
            cnameChain: [],
            dnssecStatus: 'insecure',
            allStsRecords: [],
            extensions: [],
            policyUrl: `https://mta-sts.${domain}/.well-known/mta-sts.txt`,
            issues: [],
            summary: '',
          },
          tlsRpt: {
            present: false,
            status: 'not-deployed',
            qname: `_smtp._tls.${fqdn}`,
            resolvedOwner: `_smtp._tls.${fqdn}`,
            cnameChain: [],
            dnssecStatus: 'insecure',
            allTlsRptRecords: [],
            rua: [],
            extensions: [],
            issues: [],
            summary: '',
          },
          bimi: {
            present: false,
            status: 'not-deployed',
            selector: 'default',
            qname: `default._bimi.${fqdn}`,
            resolvedOwner: `default._bimi.${fqdn}`,
            cnameChain: [],
            dnssecStatus: 'insecure',
            allBimiRecords: [],
            dmarcEligible: false,
            dmarcEligibilityReason: '',
            issues: [],
            summary: '',
          },
          fcrdnsSummary: {
            checkedIpCount: 0,
            validCount: 0,
            noPtrCount: 0,
            mismatchCount: 0,
            status: 'unchecked',
            summary: '',
          },
        },
        webAnalysis: {
          targetDomain: fqdn,
          displayDomain: domain,
          cnameChain: [],
          ipv4Addresses: ['198.51.100.1'],
          ipv6Addresses: ['2001:db8::1'],
          addressDnssecStatus: 'secure',
          httpsStatus: ech ? 'ech-enabled' : 'not-deployed',
          httpsDnssecStatus: 'secure',
          httpsRecords: ech
            ? [
                {
                  ownerName: fqdn,
                  rrtypeName: 'HTTPS',
                  ttl: 300,
                  priority: 1,
                  isAliasMode: false,
                  target: '.',
                  params: [],
                  alpns: ['h3', 'h2'],
                  hasH3: true,
                  hasH2: true,
                  noDefaultAlpn: false,
                  ipv4Hints: [],
                  ipv6Hints: [],
                  ipv4HintsMatched: [],
                  ipv4HintsDrifted: [],
                  ipv6HintsMatched: [],
                  ipv6HintsDrifted: [],
                  echConfigs: [],
                  issues: [],
                },
              ]
            : [],
          svcbRecords: [],
          supportsHttp3: ech,
          supportsHttp2: ech,
          echEnabled: ech,
          echPublicNames: ech ? ['cloudflare-ech.com'] : [],
          ipHintStatus: 'not-used',
          httpsSummary: 'HTTPS',
          caa: {
            status: ech ? 'enforced' : 'unprotected',
            effectiveOwner: ech ? fqdn : undefined,
            dnssecStatus: 'secure',
            hops: [],
            issueCas: ech ? ['letsencrypt.org'] : [],
            issuewildCas: [],
            iodefUris: [],
            hasAcmeAccountBinding: false,
            hasCriticalUnknownTag: false,
            issues: [],
            summary: 'CAA',
          },
          webDane: {
            qname: `_443._tcp.${fqdn}`,
            resolvedOwner: `_443._tcp.${fqdn}`,
            cnameChain: [],
            status: 'no-tlsa-unsigned',
            dnssecStatus: 'insecure',
            records: [],
            rolloverReady: false,
            summary: '',
          },
          sshfp: {
            present: false,
            status: 'not-deployed',
            dnssecStatus: 'insecure',
            records: [],
            summary: '',
          },
          ...(ctSubs.length > 0
            ? {
                ctAnalysis: {
                  status: 'caa-compliant' as const,
                  source: 'crt.sh' as const,
                  queriedDomain: domain,
                  fetchedAt: 1_780_000_000_000,
                  totalEntries: 2,
                  activeCertCount: 2,
                  expiredCertCount: 0,
                  mismatchedActiveCertCount: 0,
                  issuers: [
                    {
                      friendlyName: "Let's Encrypt",
                      mappedCaaDomains: ['letsencrypt.org'],
                      activeCertCount: 2,
                      wildcardCertCount: 0,
                      latestNotBefore: '2026-01-01',
                      caaAuthorized: true,
                      authorizedForIssue: true,
                      authorizedForWildcard: false,
                    },
                  ],
                  certificates: [],
                  discoveredSubdomains: ctSubs,
                  tlsaMatchedCertCount: 0,
                  summary: '2 active certificates',
                },
              }
            : {}),
        },
      };
    };

    const snapOne = mkSnap('one.example', 'secure', 13335, 'CLOUDFLARENET', true, 'reject', [
      'api.one.example',
      'docs.one.example',
    ]);
    const snapTwo = mkSnap('two.example', 'insecure', 13335, 'CLOUDFLARENET', false, 'missing');
    const snapThree = mkSnap('three.example', 'secure', 16509, 'AMAZON-02', false, 'reject');

    // Verify 1-click CT Subdomain Batch Audit button in WebAnalysisView
    const { JSDOM } = (await import('jsdom' as string)) as {
      JSDOM: new (markup?: string) => { window: Window & typeof globalThis };
    };
    const liveDom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>');
    Object.defineProperty(globalThis, 'window', { value: liveDom.window, configurable: true });
    Object.defineProperty(globalThis, 'document', {
      value: liveDom.window.document,
      configurable: true,
    });
    (liveDom.window as unknown as { matchMedia: (q: string) => { matches: boolean } }).matchMedia =
      () => ({ matches: false });
    (globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT =
      true;

    const { act } = await import('react');
    const { createRoot } = await import('react-dom/client');
    const container = liveDom.window.document.getElementById('root')!;
    const root = createRoot(container);

    let batchAuditCall: { domains: string[]; label?: string } | null = null;
    await act(async () => {
      root.render(
        <WebAnalysisView
          snapshot={snapOne}
          onJumpToGraphTarget={() => {}}
          onOpenChainGraph={() => {}}
          onBatchAuditDomains={(domains, label) => {
            batchAuditCall = { domains, label };
          }}
        />
      );
    });

    const ctBatchBtn = container.querySelector(
      '[data-testid="ct-audit-subdomains-portfolio-btn"]'
    ) as HTMLButtonElement;
    expect(ctBatchBtn).toBeTruthy();
    expect(ctBatchBtn.textContent).toContain('Audit Discovered CT Subdomains (3)');

    await act(async () => {
      ctBatchBtn.click();
    });
    expect(batchAuditCall).toEqual({
      domains: ['one.example', 'api.one.example', 'docs.one.example'],
      label: 'CT SANs (one.example)',
    });

    // Interactive PortfolioView sorting, ASN pill filtering, and snapshot drill-down
    const rows: PortfolioDomainRow[] = [
      {
        index: 0,
        domain: 'one.example',
        status: 'done',
        completedQueries: 20,
        durationMs: 180,
        snapshot: snapOne,
        posture: extractPortfolioPosture(snapOne),
      },
      {
        index: 1,
        domain: 'two.example',
        status: 'done',
        completedQueries: 18,
        durationMs: 160,
        snapshot: snapTwo,
        posture: extractPortfolioPosture(snapTwo),
      },
      {
        index: 2,
        domain: 'three.example',
        status: 'done',
        completedQueries: 19,
        durationMs: 170,
        snapshot: snapThree,
        posture: extractPortfolioPosture(snapThree),
      },
      {
        index: 3,
        domain: 'pending.example',
        status: 'running',
        completedQueries: 7,
        phaseMessage: 'Probing NS BGP ASNs…',
      },
    ];

    const batchState: PortfolioBatchState = {
      id: 'portfolio-test-1',
      status: 'running',
      concurrency: 3,
      dohEndpoint: 'https://cloudflare-dns.com/dns-query',
      sourceLabel: 'CT SANs (one.example)',
      startedAt: 1_780_000_000_000,
      totalDomains: 4,
      completedDomains: 3,
      failedDomains: 0,
      runningDomains: 1,
      totalQueries: 64,
      rows,
      asnConcentration: computePortfolioAsnConcentration(rows),
    };

    let selectedSnapCall: { domain: string; tab?: PortfolioDrillDownTab } | null = null;
    await act(async () => {
      root.render(
        <PortfolioView
          domainsText={'one.example\ntwo.example\nthree.example\npending.example'}
          onChangeDomainsText={() => {}}
          concurrency={3}
          onChangeConcurrency={() => {}}
          dohEndpoint="https://cloudflare-dns.com/dns-query"
          batchState={batchState}
          recentHistoryDomains={['ietf.org']}
          onStartBatch={() => {}}
          onPauseBatch={() => {}}
          onResumeBatch={() => {}}
          onCancelBatch={() => {}}
          onSelectSnapshot={(snap, tab) => {
            selectedSnapCall = { domain: snap.displayDomain, tab };
          }}
        />
      );
    });

    expect(container.querySelector('[data-testid="portfolio-pause-btn"]')).toBeTruthy();
    expect(container.querySelector('[data-testid="portfolio-cancel-btn"]')).toBeTruthy();
    expect(container.querySelector('[data-testid="portfolio-export-csv-btn"]')).toBeTruthy();
    expect(container.querySelector('[data-testid="portfolio-export-md-btn"]')).toBeTruthy();
    expect(container.querySelector('[data-testid="portfolio-export-json-btn"]')).toBeTruthy();

    const asn16509Pill = container.querySelector(
      '[data-testid="portfolio-asn-pill-16509"]'
    ) as HTMLButtonElement;
    expect(asn16509Pill).toBeTruthy();

    // Filter matrix by AS16509 -> only three.example remains visible
    await act(async () => {
      asn16509Pill.click();
    });
    expect(container.querySelector('[data-testid="portfolio-row-three.example"]')).toBeTruthy();
    expect(container.querySelector('[data-testid="portfolio-row-one.example"]')).toBeNull();

    // Toggle AS16509 off -> all rows visible again
    await act(async () => {
      asn16509Pill.click();
    });
    expect(container.querySelector('[data-testid="portfolio-row-one.example"]')).toBeTruthy();

    // Click row to drill down into Chain Graph
    const rowOne = container.querySelector(
      '[data-testid="portfolio-row-one.example"]'
    ) as HTMLTableRowElement;
    await act(async () => {
      rowOne.click();
    });
    expect(selectedSnapCall).toEqual({ domain: 'one.example', tab: 'graph' });

    // Click explicit Mail drill-down button
    const mailBtn = container.querySelector(
      '[data-testid="portfolio-drill-mail-one.example"]'
    ) as HTMLButtonElement;
    await act(async () => {
      mailBtn.click();
    });
    expect(selectedSnapCall).toEqual({ domain: 'one.example', tab: 'mail' });

    await act(async () => {
      root.unmount();
    });
    if (prevWindow) Object.defineProperty(globalThis, 'window', prevWindow);
  });

  it('renders LiveWatchView TTL countdown bars, clamping/Serve-Stale badges, transition timeline inline diff, HistoryPanel handoff, and ?tab=watch deep links (#32)', async () => {
    // 1. Deep-link URL state round-trip for tab=watch
    const parsedWatch = parseDeepLinkParams('?name=cloudflare.com&tab=watch');
    expect(parsedWatch.name).toBe('cloudflare.com');
    expect(parsedWatch.tab).toBe('watch');
    const searchStr = buildDeepLinkSearch({
      name: 'cloudflare.com',
      tab: 'watch',
      types: ['A', 'AAAA'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      showSoaAndNs: false,
      showStandbyKeys: true,
    });
    expect(searchStr).toContain('tab=watch');

    const cfPreset = CONSENSUS_DOH_RESOLVERS.find((r) => r.url === 'https://1.1.1.1/dns-query')!;
    const q9Preset = CONSENSUS_DOH_RESOLVERS.find((r) => r.url === 'https://9.9.9.9/dns-query')!;
    const t0 = 1_790_000_000_000;
    const t1 = t0 + 20_000;

    const makeWatchQuery = (
      id: string,
      endpoint: string,
      ip: string,
      ttl: number,
      originalTtl: number,
      edeCode?: number
    ): DohQueryLog => ({
      id,
      qname: 'example.com.',
      qtype: RR_TYPES.A,
      qtypeName: 'A',
      cd: false,
      doBit: true,
      endpoint,
      startedAt: t0,
      latencyMs: 14,
      httpStatus: 200,
      wireBase64: 'AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE=',
      requestWireBase64: 'AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE=',
      purpose: 'Watch probe (A)',
      packet: {
        id: 1,
        flags: {
          qr: true,
          opcode: 0,
          aa: false,
          tc: false,
          rd: true,
          ra: true,
          z: 0,
          ad: true,
          cd: false,
          rcode: 0,
        },
        questions: [{ name: 'example.com.', type: RR_TYPES.A, typeName: 'A', qclass: 1 }],
        answers: [
          {
            name: 'example.com.',
            type: RR_TYPES.A,
            typeName: 'A',
            rrclass: 1,
            ttl,
            rdataBase64: 'AAECAw==',
            canonicalRdataBase64: 'AAECAw==',
            rdataText: ip,
            parsed: { kind: 'GENERIC' },
            section: 'answer',
          },
          {
            name: 'example.com.',
            type: RR_TYPES.RRSIG,
            typeName: 'RRSIG',
            rrclass: 1,
            ttl,
            rdataBase64: 'AA==',
            canonicalRdataBase64: 'AA==',
            rdataText: `A 13 2 ${originalTtl} 1810000000 1780000000 34505 example.com. sig==`,
            parsed: {
              kind: 'RRSIG',
              typeCovered: RR_TYPES.A,
              typeCoveredName: 'A',
              algorithm: 13,
              labels: 2,
              originalTtl,
              expiration: 1_810_000_000,
              inception: 1_780_000_000,
              keyTag: 34505,
              signerName: 'example.com.',
              signatureBase64: 'c2ln',
              signedHeaderBase64: 'aGRy',
            },
            section: 'answer',
          },
        ],
        authorities: [],
        additionals: [],
        edns: {
          udpPayloadSize: 1232,
          extendedRcode: 0,
          version: 0,
          doBit: true,
          flags: 0x8000,
          ede:
            edeCode === 3
              ? [{ infoCode: 3, name: 'Stale Answer', extraText: 'Upstream timeout' }]
              : [],
        },
        wireSize: 96,
      },
    });

    const sample1 = buildWatchTickSample({
      tickNumber: 1,
      capturedAtMs: t0,
      targetName: 'example.com.',
      qtype: RR_TYPES.A,
      soaZone: 'example.com.',
      presets: [cfPreset, q9Preset],
      queries: [
        makeWatchQuery('wq-cf-1', cfPreset.url, '198.51.100.10', 100, 200),
        // Quad9 clamping floor to 300s > RRSIG originalTTL 200s
        makeWatchQuery('wq-q9-1', q9Preset.url, '198.51.100.10', 300, 200),
      ],
    });

    const sample2 = buildWatchTickSample({
      tickNumber: 2,
      capturedAtMs: t1,
      targetName: 'example.com.',
      qtype: RR_TYPES.A,
      soaZone: 'example.com.',
      presets: [cfPreset, q9Preset],
      queries: [
        // Cloudflare rotates GSLB IP & serves EDE 3 Stale Answer
        makeWatchQuery('wq-cf-2', cfPreset.url, '198.51.100.77', 15, 200, 3),
        makeWatchQuery('wq-q9-2', q9Preset.url, '198.51.100.10', 280, 200),
      ],
      previousSample: sample1,
    });

    const detected = detectWatchTransitions(sample1, sample2)!;
    expect(detected).toBeTruthy();

    const makeMockSnap = (id: string, ip: string, capturedAt: number): AnalysisSnapshot => ({
      id,
      version: 3,
      mode: 'consensus',
      targetName: 'example.com.',
      displayDomain: 'example.com',
      queryTypes: ['A'],
      dohEndpoint: cfPreset.url,
      capturedAt,
      validatedAt: capturedAt,
      durationMs: 25,
      overallStatus: 'secure',
      overallSummary: 'Secure',
      zones: [
        {
          zoneName: 'example.com.',
          parentZone: 'com.',
          depth: 2,
          status: 'secure',
          statusReason: 'OK',
          nsecMode: 'NSEC',
          dnskeys: [],
          dsVerifications: [],
          trustAnchorMatches: [],
          rrsets: [
            {
              id: 'rr-a',
              zone: 'example.com.',
              name: 'example.com.',
              type: RR_TYPES.A,
              typeName: 'A',
              ttl: 100,
              section: 'answer',
              records: [
                {
                  name: 'example.com.',
                  type: RR_TYPES.A,
                  typeName: 'A',
                  rrclass: 1,
                  ttl: 100,
                  rdataBase64: 'AA==',
                  canonicalRdataBase64: 'AA==',
                  rdataText: ip,
                  parsed: { kind: 'GENERIC' },
                  section: 'answer',
                },
              ],
              rrsigs: [],
              isQueryTarget: true,
              status: 'secure',
              statusReason: 'OK',
            },
          ],
          negativeNodes: [],
          nameservers: [],
        },
      ],
      cnameEdges: [],
      findings: [],
      queries: [],
      trustAnchorsUsed: [],
    });

    const snap1 = makeMockSnap('watch-snap-a', '198.51.100.10', t0);
    const snap2 = makeMockSnap('watch-snap-b', '198.51.100.77', t1);

    const watchState: TtlWatchState = {
      targetName: 'example.com.',
      displayDomain: 'example.com',
      qtypeName: 'A',
      pollMode: 'expiry-once',
      maxIterations: 20,
      enabledResolverUrls: [cfPreset.url, q9Preset.url],
      status: 'paused-hidden',
      completedTicks: 2,
      nextPollAtMs: null,
      currentSample: sample2,
      latestSnapshot: snap2,
      transitions: [
        {
          id: 'tr-test-1',
          tickNumber: 2,
          detectedAtMs: t1,
          categories: detected.categories,
          headline: detected.headline,
          diffs: detected.diffs,
          previousSample: sample1,
          currentSample: sample2,
          previousSnapshot: snap1,
          currentSnapshot: snap2,
        },
      ],
    };

    // 2. SSR render check with deterministic nowMsOverride (5s after t1 -> 1.1.1.1 has 10s left)
    const ssrHtml = renderToStaticMarkup(
      <LiveWatchView
        watchState={watchState}
        primaryEndpoint={cfPreset.url}
        activeSnapshot={snap2}
        nowMsOverride={t1 + 5_000}
        onPulseOnce={() => {}}
        onStartWatch={() => {}}
        onPauseWatch={() => {}}
        onResumeWatch={() => {}}
        onStopWatch={() => {}}
        onContinueBeyondCap={() => {}}
        onUpdateConfig={() => {}}
      />
    );
    expect(ssrHtml).toContain('data-testid="live-watch-view"');
    expect(ssrHtml).toContain('data-testid="watch-hidden-paused-banner"');
    expect(ssrHtml).toContain('data-testid="watch-resolver-row"');
    expect(ssrHtml).toContain('data-testid="watch-ttl-bar"');
    expect(ssrHtml).toContain('SERVE-STALE (EDE 3/19)');
    expect(ssrHtml).toContain('MIN-TTL FLOOR CLAMPED');
    expect(ssrHtml).toContain('data-testid="watch-transition-timeline"');
    expect(ssrHtml).toContain('data-testid="watch-compare-transition-btn"');

    // Verify HistoryPanel externalDiffPair opens directly in Snapshot Diff view
    const diffHistoryHtml = renderToStaticMarkup(
      <HistoryPanel
        snapshots={[snap2, snap1]}
        activeSnapshotId={snap2.id}
        externalDiffPair={{ aId: snap1.id, bId: snap2.id, seq: 1 }}
        onSelectSnapshot={() => {}}
        onReprobe={() => {}}
        onTogglePin={() => {}}
        onDelete={() => {}}
        onClearUnpinned={() => {}}
        onImportJson={() => {}}
      />
    );
    expect(diffHistoryHtml).toContain('198.51.100.77');
    expect(diffHistoryHtml).toContain('198.51.100.10');

    // 3. Interactive JSDOM click on Compare Snapshot -> opens inline diff + History Diff handoff
    const { JSDOM } = (await import('jsdom' as string)) as {
      JSDOM: new (
        markup?: string,
        opts?: { url?: string }
      ) => { window: Window & typeof globalThis };
    };
    const dom = new JSDOM(
      '<!doctype html><html><body><div id="root"></div></body></html>',
      { url: 'https://digdeep.example/?name=example.com&tab=watch' }
    );
    const prevWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
    const prevDocument = Object.getOwnPropertyDescriptor(globalThis, 'document');
    Object.defineProperty(globalThis, 'window', { value: dom.window, configurable: true });
    Object.defineProperty(globalThis, 'document', {
      value: dom.window.document,
      configurable: true,
    });
    (dom.window as unknown as { matchMedia: () => { matches: boolean } }).matchMedia = () => ({
      matches: false,
    });
    (globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT =
      true;

    try {
      const { act } = await import('react');
      const { createRoot } = await import('react-dom/client');
      const container = dom.window.document.getElementById('root')!;
      const root = createRoot(container);

      let historyDiffCalledWith: [string, string] | null = null;
      await act(async () => {
        root.render(
          <LiveWatchView
            watchState={{ ...watchState, status: 'completed-cap', completedTicks: 20 }}
            primaryEndpoint={cfPreset.url}
            activeSnapshot={snap2}
            nowMsOverride={t1 + 5_000}
            onPulseOnce={() => {}}
            onStartWatch={() => {}}
            onPauseWatch={() => {}}
            onResumeWatch={() => {}}
            onStopWatch={() => {}}
            onContinueBeyondCap={() => {}}
            onUpdateConfig={() => {}}
            onOpenInHistoryDiff={(older, newer) => {
              historyDiffCalledWith = [older.id, newer.id];
            }}
          />
        );
      });

      expect(container.querySelector('[data-testid="watch-cap-reached-banner"]')).toBeTruthy();
      expect(container.querySelector('[data-testid="watch-inline-snapshot-diff"]')).toBeNull();

      const compareBtn = container.querySelector(
        '[data-testid="watch-compare-transition-btn"]'
      ) as HTMLButtonElement;
      await act(async () => {
        compareBtn.click();
      });

      const inlineDiff = container.querySelector('[data-testid="watch-inline-snapshot-diff"]');
      expect(inlineDiff).toBeTruthy();
      expect(inlineDiff!.textContent).toContain('198.51.100.10');
      expect(inlineDiff!.textContent).toContain('198.51.100.77');

      const openHistoryBtn = Array.from(
        inlineDiff!.querySelectorAll<HTMLButtonElement>('button')
      ).find((b) => b.textContent?.includes('Save & Open in History Diff'))!;
      await act(async () => {
        openHistoryBtn.click();
      });
      expect(historyDiffCalledWith).toEqual(['watch-snap-a', 'watch-snap-b']);

      await act(async () => {
        root.unmount();
      });

      // Verify App boots cleanly onto LiveWatchView when ?name=example.com&tab=watch matches saved snapshot
      mem.clear();
      saveSnapshot({ ...snap2, mode: 'dnssec', queryTypes: ['A', 'AAAA'] });
      const prevOnline = Object.getOwnPropertyDescriptor(globalThis.navigator, 'onLine');
      Object.defineProperty(globalThis.navigator, 'onLine', {
        value: false,
        configurable: true,
      });
      try {
        const appWatchHtml = renderToStaticMarkup(<App />);
        expect(appWatchHtml).toContain('data-testid="open-watch-btn"');
        expect(appWatchHtml).toContain('data-testid="nav-tab-watch"');
        expect(appWatchHtml).toContain('data-testid="live-watch-view"');
      } finally {
        if (prevOnline) {
          Object.defineProperty(globalThis.navigator, 'onLine', prevOnline);
        }
      }
    } finally {
      if (prevWindow) Object.defineProperty(globalThis, 'window', prevWindow);
      if (prevDocument) Object.defineProperty(globalThis, 'document', prevDocument);
    }
  });

  it(
    'hydrates #snap= frozen incident permalinks 100% offline with Frozen Incident Banner and handles corrupted #snap= cleanly (#62)',
    async () => {
      const liveSnap = await runDnsvizAnalysis('cloudflare.com', { queryTypes: ['A'] });
      const built = await buildFrozenPermalink('https://digdeep.example/', liveSnap, {
        name: liveSnap.displayDomain,
        mode: liveSnap.mode,
        types: liveSnap.queryTypes,
        dohEndpoint: liveSnap.dohEndpoint,
        tab: 'audit',
      });
      expect(built.fitsInUrl).toBe(true);
      expect(built.url).toBeDefined();

      const mem = new Map<string, string>();
      Object.defineProperty(globalThis, 'localStorage', {
        value: {
          getItem: (k: string) => mem.get(k) ?? null,
          setItem: (k: string, v: string) => void mem.set(k, v),
          removeItem: (k: string) => void mem.delete(k),
          clear: () => mem.clear(),
        },
        configurable: true,
      });

      const { JSDOM } = (await import('jsdom' as string)) as {
        JSDOM: new (
          markup?: string,
          opts?: { url?: string }
        ) => { window: Window & typeof globalThis };
      };
      const dom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>', {
        url: built.url,
      });

      const prevWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
      const prevDocument = Object.getOwnPropertyDescriptor(globalThis, 'document');
      const prevOnline = Object.getOwnPropertyDescriptor(globalThis.navigator, 'onLine');
      Object.defineProperty(globalThis, 'window', { value: dom.window, configurable: true });
      Object.defineProperty(globalThis, 'document', {
        value: dom.window.document,
        configurable: true,
      });
      Object.defineProperty(globalThis.navigator, 'onLine', {
        value: false,
        configurable: true,
      });
      (dom.window as unknown as { matchMedia: () => { matches: boolean } }).matchMedia = () => ({
        matches: false,
      });
      (globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT =
        true;

      const fetchSpy = vi
        .spyOn(globalThis, 'fetch')
        .mockRejectedValue(new Error('Network must not be called when hydrating #snap='));

      try {
        const { act } = await import('react');
        const { createRoot } = await import('react-dom/client');
        const container = dom.window.document.getElementById('root')!;
        const root = createRoot(container);

        await act(async () => {
          root.render(<App />);
        });
        // Flush async WebCrypto & DecompressionStream promises
        for (let i = 0; i < 6; i++) {
          await act(async () => {
            await new Promise((r) => setTimeout(r, 25));
          });
          if (container.querySelector('[data-testid="frozen-snapshot-banner"]')) break;
        }

        expect(fetchSpy).not.toHaveBeenCalled();
        const banner = container.querySelector('[data-testid="frozen-snapshot-banner"]');
        expect(banner).toBeTruthy();
        expect(banner!.textContent).toContain('Viewing Frozen Incident Snapshot');
        expect(banner!.textContent).toContain('zero live DoH queries');
        expect(container.querySelector('[data-testid="frozen-compare-live-btn"]')).toBeTruthy();
        expect(container.querySelector('[data-testid="download-frozen-gz-btn"]')).toBeTruthy();
        expect(container.querySelector('[data-testid="copy-frozen-link-btn"]')).toBeTruthy();
        expect(container.textContent).toContain('cloudflare.com');

        await act(async () => {
          root.unmount();
        });

        // Now boot App with a corrupted #snap= payload and verify graceful error banner with 0 network calls
        const badDom = new JSDOM(
          '<!doctype html><html><body><div id="root"></div></body></html>',
          {
            url: 'https://digdeep.example/?name=cloudflare.com#snap=corrupted_not_gzip',
          }
        );
        Object.defineProperty(globalThis, 'window', { value: badDom.window, configurable: true });
        Object.defineProperty(globalThis, 'document', {
          value: badDom.window.document,
          configurable: true,
        });
        (badDom.window as unknown as { matchMedia: () => { matches: boolean } }).matchMedia =
          () => ({ matches: false });

        const badContainer = badDom.window.document.getElementById('root')!;
        const badRoot = createRoot(badContainer);
        await act(async () => {
          badRoot.render(<App />);
        });
        for (let i = 0; i < 4; i++) {
          await act(async () => {
            await new Promise((r) => setTimeout(r, 20));
          });
          if (badContainer.querySelector('[data-testid="error-alert-banner"]')) break;
        }

        expect(fetchSpy).not.toHaveBeenCalled();
        const errBanner = badContainer.querySelector('[data-testid="error-alert-banner"]');
        expect(errBanner).toBeTruthy();
        expect(errBanner!.textContent).toContain('Failed to decode frozen #snap=');

        await act(async () => {
          badRoot.unmount();
        });
      } finally {
        fetchSpy.mockRestore();
        if (prevOnline) Object.defineProperty(globalThis.navigator, 'onLine', prevOnline);
        if (prevWindow) Object.defineProperty(globalThis, 'window', prevWindow);
        if (prevDocument) Object.defineProperty(globalThis, 'document', prevDocument);
      }
    },
    30_000
  );

  it(
    'opens Global Command Palette via Cmd+K / Ctrl+K (even from focused input), supports ArrowUp/ArrowDown/Enter/Esc & ARIA combobox semantics (#64)',
    async () => {
      const liveSnap = await runDnsvizAnalysis('cloudflare.com', { queryTypes: ['A'] });

      const mem = new Map<string, string>();
      Object.defineProperty(globalThis, 'localStorage', {
        value: {
          getItem: (k: string) => mem.get(k) ?? null,
          setItem: (k: string, v: string) => void mem.set(k, v),
          removeItem: (k: string) => void mem.delete(k),
          clear: () => mem.clear(),
        },
        configurable: true,
      });
      saveSnapshot(liveSnap);

      const { JSDOM } = (await import('jsdom' as string)) as {
        JSDOM: new (
          markup?: string,
          opts?: { url?: string }
        ) => { window: Window & typeof globalThis };
      };
      const dom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>', {
        url: 'https://digdeep.example/?name=cloudflare.com&tab=graph',
      });

      const prevWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
      const prevDocument = Object.getOwnPropertyDescriptor(globalThis, 'document');
      const prevOnline = Object.getOwnPropertyDescriptor(globalThis.navigator, 'onLine');
      Object.defineProperty(globalThis, 'window', { value: dom.window, configurable: true });
      Object.defineProperty(globalThis, 'document', {
        value: dom.window.document,
        configurable: true,
      });
      Object.defineProperty(globalThis.navigator, 'onLine', {
        value: false,
        configurable: true,
      });
      (dom.window as unknown as { matchMedia: () => { matches: boolean } }).matchMedia = () => ({
        matches: false,
      });
      (globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT =
        true;

      try {
        const { act } = await import('react');
        const { createRoot } = await import('react-dom/client');
        const container = dom.window.document.getElementById('root')!;
        const root = createRoot(container);

        await act(async () => {
          root.render(<App />);
        });

        expect(container.querySelector('[data-testid="open-command-palette-btn"]')).toBeTruthy();
        expect(container.querySelector('[data-testid="command-palette-modal"]')).toBeNull();

        // Focus the domain search input first, then dispatch Ctrl+K -> must still open palette
        const searchInput = container.querySelector('input[type="text"]') as HTMLInputElement;
        searchInput.focus();
        await act(async () => {
          dom.window.dispatchEvent(
            new dom.window.KeyboardEvent('keydown', {
              key: 'k',
              ctrlKey: true,
              bubbles: true,
              cancelable: true,
            })
          );
        });

        const modal = container.querySelector('[data-testid="command-palette-modal"]');
        expect(modal).toBeTruthy();
        expect(modal!.getAttribute('role')).toBe('dialog');
        expect(modal!.getAttribute('aria-modal')).toBe('true');

        const comboInput = container.querySelector(
          '[data-testid="command-palette-input"]'
        ) as HTMLInputElement;
        const listbox = container.querySelector('[data-testid="command-palette-listbox"]');
        expect(comboInput.getAttribute('role')).toBe('combobox');
        expect(comboInput.getAttribute('aria-controls')).toBe('digdeep-command-listbox');
        expect(listbox?.getAttribute('role')).toBe('listbox');

        // Navigate with ArrowDown / ArrowUp and verify aria-selected & aria-activedescendant update
        const optionsBefore = listbox!.querySelectorAll('[role="option"]');
        expect(optionsBefore.length).toBeGreaterThan(5);
        expect(optionsBefore[0]!.getAttribute('aria-selected')).toBe('true');

        await act(async () => {
          comboInput.dispatchEvent(
            new dom.window.KeyboardEvent('keydown', {
              key: 'ArrowDown',
              bubbles: true,
              cancelable: true,
            })
          );
        });
        expect(listbox!.querySelectorAll('[role="option"]')[1]!.getAttribute('aria-selected')).toBe(
          'true'
        );
        expect(comboInput.getAttribute('aria-activedescendant')).toBe(
          listbox!.querySelectorAll('[role="option"]')[1]!.id
        );

        await act(async () => {
          comboInput.dispatchEvent(
            new dom.window.KeyboardEvent('keydown', {
              key: 'ArrowUp',
              bubbles: true,
              cancelable: true,
            })
          );
        });
        expect(listbox!.querySelectorAll('[role="option"]')[0]!.getAttribute('aria-selected')).toBe(
          'true'
        );

        // Filter to "Go to Audit & RFC Checks" via input value setter and press Enter
        const nativeSetter = Object.getOwnPropertyDescriptor(
          dom.window.HTMLInputElement.prototype,
          'value'
        )?.set;
        await act(async () => {
          nativeSetter?.call(comboInput, 'Audit & RFC Checks');
          comboInput.dispatchEvent(new dom.window.Event('input', { bubbles: true }));
        });

        expect(
          container.querySelector('[data-testid="command-item-nav-tab-audit"]')
        ).toBeTruthy();

        await act(async () => {
          comboInput.dispatchEvent(
            new dom.window.KeyboardEvent('keydown', {
              key: 'Enter',
              bubbles: true,
              cancelable: true,
            })
          );
        });

        // Modal closes and active tab switched to 'audit'
        expect(container.querySelector('[data-testid="command-palette-modal"]')).toBeNull();
        expect(
          container
            .querySelector('[data-testid="nav-tab-audit"]')
            ?.getAttribute('data-active-tab')
        ).toBe('true');

        // Open via header button and close via Escape
        const headerBtn = container.querySelector(
          '[data-testid="open-command-palette-btn"]'
        ) as HTMLButtonElement;
        await act(async () => {
          headerBtn.click();
        });
        const reopenedInput = container.querySelector(
          '[data-testid="command-palette-input"]'
        ) as HTMLInputElement;
        expect(reopenedInput).toBeTruthy();

        await act(async () => {
          reopenedInput.dispatchEvent(
            new dom.window.KeyboardEvent('keydown', {
              key: 'Escape',
              bubbles: true,
              cancelable: true,
            })
          );
        });
        expect(container.querySelector('[data-testid="command-palette-modal"]')).toBeNull();

        await act(async () => {
          root.unmount();
        });
      } finally {
        if (prevOnline) Object.defineProperty(globalThis.navigator, 'onLine', prevOnline);
        if (prevWindow) Object.defineProperty(globalThis.window ? globalThis : globalThis, 'window', prevWindow);
        if (prevDocument) Object.defineProperty(globalThis, 'document', prevDocument);
      }
    },
    30_000
  );

  it('renders #58 End-to-End IPv6-Only Readiness Matrix in ZonesPanel and actionable remediation callouts in AuditPanel', () => {
    const ipv6Fixture: AnalysisSnapshot = {
      id: 'snap-ipv6-58',
      version: 18,
      targetName: 'legacy.example.com.',
      displayDomain: 'legacy.example.com',
      queryTypes: ['A', 'AAAA'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      capturedAt: 1700000000000,
      validatedAt: 1700000000000,
      durationMs: 95,
      overallStatus: 'secure',
      overallSummary: 'Chain of trust verified.',
      zones: [
        {
          zoneName: '.',
          parentZone: null,
          depth: 0,
          status: 'secure',
          statusReason: 'Anchored at root',
          nsecMode: 'NSEC',
          dnskeys: [],
          dsVerifications: [],
          trustAnchorMatches: [],
          rrsets: [],
          negativeNodes: [],
          nameservers: [
            {
              hostname: 'a.root-servers.net.',
              ipv4: ['198.41.0.4'],
              ipv6: ['2001:503:ba3e::2:30'],
              status: 'ok',
              addressStack: 'dual-stack',
            },
            {
              hostname: 'b.root-servers.net.',
              ipv4: ['170.247.170.2'],
              ipv6: ['2801:1b8:10::b'],
              status: 'ok',
              addressStack: 'dual-stack',
            },
          ],
        },
        {
          zoneName: 'com.',
          parentZone: '.',
          depth: 1,
          status: 'secure',
          statusReason: 'Signed TLD',
          nsecMode: 'NSEC3-OPTOUT',
          dnskeys: [],
          dsVerifications: [],
          trustAnchorMatches: [],
          rrsets: [],
          negativeNodes: [],
          nameservers: [
            {
              hostname: 'a.gtld-servers.net.',
              ipv4: ['192.5.6.30'],
              ipv6: [],
              status: 'ok',
              addressStack: 'ipv4-only',
            },
          ],
        },
        {
          zoneName: 'example.com.',
          parentZone: 'com.',
          depth: 2,
          status: 'secure',
          statusReason: 'Signed leaf',
          nsecMode: 'NSEC',
          dnskeys: [],
          dsVerifications: [],
          trustAnchorMatches: [],
          rrsets: [],
          negativeNodes: [],
          nameservers: [
            {
              hostname: 'ns1.example.com.',
              ipv4: ['93.184.215.10'],
              ipv6: ['64:ff9b::5db8:d70a'],
              status: 'ok',
              addressStack: 'ipv4-only',
            },
          ],
        },
      ],
      cnameEdges: [],
      findings: [
        {
          id: 'warn-ipv6-delegation-gap-in-chain-example.com.',
          severity: 'warning',
          code: 'IPV6_NS_DELEGATION_GAP',
          title: 'IPv6 delegation bottleneck at example.com: 0 of 1 authoritative nameservers have AAAA',
          detail: 'Pure IPv6-only iterative resolvers stall at this zone cut.',
          remediation:
            'Configure globally routable IPv6 (2000::/3) AAAA records on at least two authoritative nameservers for example.com and register AAAA glue at com.',
          rfc: 'RFC 3901 / BCP 91',
          zone: 'example.com.',
        },
      ],
      queries: [],
      trustAnchorsUsed: [],
    };

    const zonesHtml = renderToStaticMarkup(<ZonesPanel snapshot={ipv6Fixture} />);
    expect(zonesHtml).toContain('data-testid="ipv6-readiness-matrix"');
    expect(zonesHtml).toContain('data-testid="ipv6-readiness-verdict-badge"');
    expect(zonesHtml).toContain('IPv4-Only Bottleneck');
    expect(zonesHtml).toContain('Dual-Stack (2v4 / 2v6)');
    expect(zonesHtml).toContain('IPv4-Only Bottleneck (1v4 / 0v6)');
    expect(zonesHtml).toContain('data-testid="ipv6-dns64-badge"');
    expect(zonesHtml).toContain('DNS64 64:ff9b::/96: 64:ff9b::5db8:d70a → 93.184.215.10');

    const auditHtml = renderToStaticMarkup(
      <AuditPanel snapshot={ipv6Fixture} onJumpToGraphTarget={() => {}} />
    );
    expect(auditHtml).toContain('IPV6_NS_DELEGATION_GAP');
    expect(auditHtml).toContain('data-testid="audit-remediation-ipv6_ns_delegation_gap"');
    expect(auditHtml).toContain('Remediation:');
    expect(auditHtml).toContain('register AAAA glue at com');
  });

  it('supports #45 tap-interactive mobile IP/BGP/RPKI cards, keyboard Enter/Space/Escape, outside-tap dismissal, Copy IP, and Trace rDNS (PTR) in App', async () => {
    const ssrBadge = renderToStaticMarkup(<IpHoverBadge ip="192.0.2.1" />);
    expect(ssrBadge).toContain('role="button"');
    expect(ssrBadge).toContain('tabindex="0"');
    expect(ssrBadge).toContain('aria-expanded="false"');
    expect(ssrBadge).toContain('cursor-help');

    const mem = new Map<string, string>();
    Object.defineProperty(globalThis, 'localStorage', {
      value: {
        getItem: (k: string) => mem.get(k) ?? null,
        setItem: (k: string, v: string) => void mem.set(k, v),
        removeItem: (k: string) => void mem.delete(k),
        clear: () => mem.clear(),
      },
      configurable: true,
    });

    const { JSDOM } = (await import('jsdom' as string)) as {
      JSDOM: new (
        markup?: string,
        opts?: { url?: string }
      ) => { window: Window & typeof globalThis };
    };
    const dom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>', {
      url: 'https://digdeep.example/',
    });

    const prevWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
    const prevDocument = Object.getOwnPropertyDescriptor(globalThis, 'document');
    const prevOnline = Object.getOwnPropertyDescriptor(globalThis.navigator, 'onLine');
    const prevClipboard = Object.getOwnPropertyDescriptor(globalThis.navigator, 'clipboard');

    const clipboardWrites: string[] = [];
    Object.defineProperty(globalThis, 'window', { value: dom.window, configurable: true });
    Object.defineProperty(globalThis, 'document', {
      value: dom.window.document,
      configurable: true,
    });
    Object.defineProperty(globalThis.navigator, 'onLine', {
      value: false,
      configurable: true,
    });
    Object.defineProperty(globalThis.navigator, 'clipboard', {
      value: {
        writeText: vi.fn(async (txt: string) => {
          clipboardWrites.push(txt);
        }),
      },
      configurable: true,
    });
    Object.defineProperty(dom.window, 'innerWidth', {
      value: 375,
      configurable: true,
      writable: true,
    });
    (dom.window as unknown as { matchMedia: () => { matches: boolean } }).matchMedia = () => ({
      matches: true,
    });
    (globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT =
      true;

    try {
      const { act } = await import('react');
      const { createRoot } = await import('react-dom/client');
      const container = dom.window.document.getElementById('root')!;
      const root = createRoot(container);
      const tracedIps: string[] = [];

      await act(async () => {
        root.render(
          <div>
            <IpHoverBadge ip="ip4:198.51.100.0/24" onTraceIp={(ip) => tracedIps.push(ip)}>
              ip4:198.51.100.0/24
            </IpHoverBadge>
            <IpHoverBadge ip="192.0.2.1" onTraceIp={(ip) => tracedIps.push(ip)} />
            <div data-testid="outside-area">Outside</div>
          </div>
        );
      });

      const badges = container.querySelectorAll('[data-testid="ip-hover-badge"]');
      expect(badges.length).toBe(2);
      const badgeA = badges[0] as HTMLElement;
      const badgeB = badges[1] as HTMLElement;

      // 1. Tap badgeA on narrow 375px viewport -> opens mobile bottom-docked interactive card
      await act(async () => {
        badgeA.dispatchEvent(new dom.window.Event('touchstart', { bubbles: true }));
        badgeA.click();
      });

      let portals = dom.window.document.body.querySelectorAll(
        '[data-testid="ip-hover-card-portal"]'
      );
      expect(portals.length).toBe(1);
      expect(portals[0]!.getAttribute('data-mobile-sheet')).toBe('true');
      expect((portals[0] as HTMLElement).style.pointerEvents).toBe('auto');
      expect(portals[0]!.textContent).toContain('198.51.100.0/24');
      expect(badgeA.getAttribute('aria-expanded')).toBe('true');

      // 2. Tap badgeB -> automatically dismisses badgeA's pinned card and opens badgeB's card
      await act(async () => {
        badgeB.dispatchEvent(new dom.window.Event('touchstart', { bubbles: true }));
        badgeB.click();
      });

      portals = dom.window.document.body.querySelectorAll('[data-testid="ip-hover-card-portal"]');
      expect(portals.length).toBe(1);
      expect(portals[0]!.textContent).toContain('192.0.2.1');
      expect(badgeA.getAttribute('aria-expanded')).toBe('false');
      expect(badgeB.getAttribute('aria-expanded')).toBe('true');

      // 3. Click "Copy IP" inside the portal -> copies canonical IP & shows "Copied!" without closing card
      const copyBtn = portals[0]!.querySelector(
        '[data-testid="ip-card-copy-btn"]'
      ) as HTMLButtonElement;
      expect(copyBtn).toBeTruthy();
      await act(async () => {
        copyBtn.click();
      });
      expect(clipboardWrites).toEqual(['192.0.2.1']);
      expect(copyBtn.textContent).toContain('Copied!');
      expect(
        dom.window.document.body.querySelectorAll('[data-testid="ip-hover-card-portal"]').length
      ).toBe(1);

      // 4. Outside mousedown dismisses the open card
      const outsideEl = container.querySelector('[data-testid="outside-area"]') as HTMLElement;
      await act(async () => {
        outsideEl.dispatchEvent(new dom.window.MouseEvent('mousedown', { bubbles: true }));
      });
      expect(
        dom.window.document.body.querySelectorAll('[data-testid="ip-hover-card-portal"]').length
      ).toBe(0);

      // 5. Keyboard Enter opens and Escape dismisses
      await act(async () => {
        badgeA.dispatchEvent(
          new dom.window.KeyboardEvent('keydown', {
            key: 'Enter',
            bubbles: true,
            cancelable: true,
          })
        );
      });
      expect(
        dom.window.document.body.querySelectorAll('[data-testid="ip-hover-card-portal"]').length
      ).toBe(1);

      await act(async () => {
        dom.window.document.dispatchEvent(
          new dom.window.KeyboardEvent('keydown', {
            key: 'Escape',
            bubbles: true,
            cancelable: true,
          })
        );
      });
      expect(
        dom.window.document.body.querySelectorAll('[data-testid="ip-hover-card-portal"]').length
      ).toBe(0);

      // 6. Verify App-level global "Trace rDNS (PTR)" wiring switches omnibox to canonical IP Reverse DNS mode
      saveSnapshot({
        ...ipv6FixtureForMobileTest(),
      });
      await act(async () => {
        root.render(<App />);
      });

      // Switch to Zones tab where NS IP badges are rendered
      const zonesTabBtn = container.querySelector(
        '[data-testid="nav-tab-zones"]'
      ) as HTMLButtonElement;
      expect(zonesTabBtn).toBeTruthy();
      await act(async () => {
        zonesTabBtn.click();
      });

      const appIpBadge = container.querySelector(
        '[data-testid="ip-hover-badge"][data-ip="192.0.2.53"]'
      ) as HTMLElement;
      expect(appIpBadge).toBeTruthy();
      await act(async () => {
        appIpBadge.click();
      });

      const tracePtrBtn = dom.window.document.body.querySelector(
        '[data-testid="ip-card-trace-ptr-btn"][data-ip="192.0.2.53"]'
      ) as HTMLButtonElement;
      expect(tracePtrBtn).toBeTruthy();

      await act(async () => {
        tracePtrBtn.click();
      });

      // Card dismissed and App omnibox switched to 192.0.2.53 Reverse DNS (PTR)
      expect(
        dom.window.document.body.querySelectorAll('[data-testid="ip-hover-card-portal"]').length
      ).toBe(0);
      const searchInput = container.querySelector('input[type="text"]') as HTMLInputElement;
      expect(searchInput.value).toBe('192.0.2.53');
      expect(container.textContent).toContain('IPv4 Reverse DNS Detected:');
      expect(container.textContent).toContain('53.2.0.192.in-addr.arpa');

      await act(async () => {
        root.unmount();
      });
    } finally {
      if (prevClipboard) {
        Object.defineProperty(globalThis.navigator, 'clipboard', prevClipboard);
      }
      if (prevOnline) Object.defineProperty(globalThis.navigator, 'onLine', prevOnline);
      if (prevWindow) Object.defineProperty(globalThis, 'window', prevWindow);
      if (prevDocument) Object.defineProperty(globalThis, 'document', prevDocument);
    }
  });

  it('supports #41 HostnameBadge across Zones, Mail, Web, Consensus & dig views with 1-click history pivot, Cmd/Ctrl-Click new-tab deep links, and hover/tap Copy FQDN', async () => {
    // 1. Token parsing & smart default RR type inference
    expect(parseHostnameToken('NS1.Cloudflare.COM.')).toEqual({
      canonicalFqdn: 'ns1.cloudflare.com.',
      displayHostname: 'ns1.cloudflare.com',
    });
    expect(parseHostnameToken('include:_spf.google.com')).toEqual({
      canonicalFqdn: '_spf.google.com.',
      displayHostname: '_spf.google.com',
    });
    expect(parseHostnameToken('redirect=_spf.example.org')).toEqual({
      canonicalFqdn: '_spf.example.org.',
      displayHostname: '_spf.example.org',
    });
    expect(parseHostnameToken('+mx:mail.example.org/24')).toEqual({
      canonicalFqdn: 'mail.example.org.',
      displayHostname: 'mail.example.org',
    });
    expect(parseHostnameToken('.')).toBeNull();
    expect(parseHostnameToken('1.1.1.1')).toBeNull();
    expect(parseHostnameToken('*.example.org')).toBeNull();
    expect(parseHostnameToken('%{i}._spf.example.org')).toBeNull();

    expect(inferDefaultQueryTypesForHostname('ns1.example.org')).toEqual(['A', 'AAAA']);
    expect(inferDefaultQueryTypesForHostname('_spf.google.com')).toEqual(['TXT']);
    expect(inferDefaultQueryTypesForHostname('sel1._domainkey.example.org')).toEqual(['TXT']);
    expect(inferDefaultQueryTypesForHostname('_dmarc.example.org')).toEqual(['TXT']);
    expect(inferDefaultQueryTypesForHostname('_443._tcp.example.org')).toEqual(['TLSA']);

    // 2. Verify SSR deep link rendering in ZonesPanel (NS + SOA MNAME) and ResponsesPanel (dig NS/MX/SOA)
    const snapA: AnalysisSnapshot = {
      ...ipv6FixtureForMobileTest(),
      id: 'snap-host-pivot-a',
      zones: [
        {
          ...ipv6FixtureForMobileTest().zones[0]!,
          soa: {
            kind: 'SOA',
            mname: 'ns-master.example.org.',
            rname: 'hostmaster.example.org.',
            serial: 2026111301,
            refresh: 3600,
            retry: 600,
            expire: 604800,
            minimum: 300,
          },
        },
      ],
      queries: [
        {
          id: 'q-dig-41',
          qname: 'example.org.',
          qtype: 15,
          qtypeName: 'MX',
          cd: false,
          doBit: true,
          endpoint: 'https://1.1.1.1/dns-query',
          purpose: 'target',
          startedAt: 1700000000000,
          latencyMs: 12,
          httpStatus: 200,
          wireBase64: '',
          requestWireBase64: '',
          packet: {
            id: 1,
            flags: {
              qr: true,
              opcode: 0,
              aa: false,
              tc: false,
              rd: true,
              ra: true,
              z: 0,
              ad: true,
              cd: false,
              rcode: 0,
            },
            questions: [{ name: 'example.org.', type: 15, typeName: 'MX', qclass: 1 }],
            answers: [
              {
                name: 'example.org.',
                type: 15,
                typeName: 'MX',
                rrclass: 1,
                ttl: 300,
                rdataBase64: '',
                canonicalRdataBase64: '',
                rdataText: '10 mx1.example.org.',
                parsed: { kind: 'MX', preference: 10, exchange: 'mx1.example.org.' },
                section: 'answer',
              },
              {
                name: 'example.org.',
                type: 5,
                typeName: 'CNAME',
                rrclass: 1,
                ttl: 300,
                rdataBase64: '',
                canonicalRdataBase64: '',
                rdataText: 'cdn.example.net.',
                parsed: { kind: 'GENERIC', target: 'cdn.example.net.' },
                section: 'answer',
              },
            ],
            authorities: [
              {
                name: 'example.org.',
                type: 2,
                typeName: 'NS',
                rrclass: 1,
                ttl: 3600,
                rdataBase64: '',
                canonicalRdataBase64: '',
                rdataText: 'ns1.example.org.',
                parsed: { kind: 'GENERIC', target: 'ns1.example.org.' },
                section: 'authority',
              },
            ],
            additionals: [],
            wireSize: 96,
          },
        },
      ],
    };

    const zonesMarkup = renderToStaticMarkup(<ZonesPanel snapshot={snapA} />);
    expect(zonesMarkup).toContain('data-hostname="ns-master.example.org"');
    expect(zonesMarkup).toContain('data-hostname="ns1.example.org"');
    expect(zonesMarkup).toContain('href="?name=ns1.example.org&amp;types=A,AAAA"');

    const responsesMarkup = renderToStaticMarkup(<ResponsesPanel snapshot={snapA} />);
    expect(responsesMarkup).toContain('data-hostname="mx1.example.org"');
    expect(responsesMarkup).toContain('data-hostname="cdn.example.net"');
    expect(responsesMarkup).toContain('data-hostname="ns1.example.org"');

    // 3. Interactive JSDOM tests: hover Copy FQDN, Cmd/Ctrl-Click new-tab passthrough, 1-click pivot + Browser Back/Forward
    const snapNs1: AnalysisSnapshot = {
      ...ipv6FixtureForMobileTest(),
      id: 'snap-host-pivot-ns1',
      targetName: 'ns1.example.org.',
      displayDomain: 'ns1.example.org',
      queryTypes: ['A', 'AAAA'],
    };

    const mem = new Map<string, string>();
    Object.defineProperty(globalThis, 'localStorage', {
      value: {
        getItem: (k: string) => mem.get(k) ?? null,
        setItem: (k: string, v: string) => void mem.set(k, v),
        removeItem: (k: string) => void mem.delete(k),
        clear: () => mem.clear(),
      },
      configurable: true,
    });
    saveSnapshot(snapNs1);
    saveSnapshot(snapA);

    const { JSDOM } = (await import('jsdom' as string)) as {
      JSDOM: new (
        markup?: string,
        opts?: { url?: string }
      ) => { window: Window & typeof globalThis };
    };
    const dom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>', {
      url: 'https://digdeep.example/?name=example.org&types=A&tab=zones',
    });

    const prevWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
    const prevDocument = Object.getOwnPropertyDescriptor(globalThis, 'document');
    const prevOnline = Object.getOwnPropertyDescriptor(globalThis.navigator, 'onLine');
    const prevClipboard = Object.getOwnPropertyDescriptor(globalThis.navigator, 'clipboard');

    const clipboardWrites: string[] = [];
    Object.defineProperty(globalThis, 'window', { value: dom.window, configurable: true });
    Object.defineProperty(globalThis, 'document', {
      value: dom.window.document,
      configurable: true,
    });
    Object.defineProperty(globalThis.navigator, 'onLine', {
      value: false,
      configurable: true,
    });
    Object.defineProperty(globalThis.navigator, 'clipboard', {
      value: {
        writeText: vi.fn(async (txt: string) => {
          clipboardWrites.push(txt);
        }),
      },
      configurable: true,
    });
    (dom.window as unknown as { matchMedia: () => { matches: boolean } }).matchMedia = () => ({
      matches: false,
    });
    (globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT =
      true;

    try {
      const { act } = await import('react');
      const { createRoot } = await import('react-dom/client');
      const container = dom.window.document.getElementById('root')!;
      const root = createRoot(container);

      // Test standalone SPF HostnameBadge hover Copy FQDN + Ctrl-Click passthrough
      const pivots: Array<{ host: string; types: string[] }> = [];
      await act(async () => {
        root.render(
          <div>
            <HostnameBadge
              hostname="include:_spf.google.com"
              onPivot={(host, opts) => pivots.push({ host, types: opts.queryTypes })}
            >
              include:_spf.google.com
            </HostnameBadge>
          </div>
        );
      });

      const spfBadge = container.querySelector(
        '[data-testid="hostname-badge"][data-hostname="_spf.google.com"]'
      ) as HTMLAnchorElement;
      expect(spfBadge).toBeTruthy();
      expect(spfBadge.getAttribute('href')).toBe('?name=_spf.google.com&types=TXT');

      // Hover opens floating popover -> click Copy FQDN copies canonical "_spf.google.com"
      await act(async () => {
        spfBadge.dispatchEvent(new dom.window.MouseEvent('mouseover', { bubbles: true }));
      });
      const copyBtn = dom.window.document.body.querySelector(
        '[data-testid="hostname-badge-copy-btn"]'
      ) as HTMLButtonElement;
      expect(copyBtn).toBeTruthy();
      await act(async () => {
        copyBtn.click();
      });
      expect(clipboardWrites).toEqual(['_spf.google.com']);
      expect(copyBtn.textContent).toContain('Copied!');

      // Ctrl-Click does NOT preventDefault (native browser new-tab navigation) and does NOT trigger in-place pivot
      let ctrlClickPrevented = true;
      await act(async () => {
        const ctrlEv = new dom.window.MouseEvent('click', {
          ctrlKey: true,
          button: 0,
          bubbles: true,
          cancelable: true,
        });
        spfBadge.dispatchEvent(ctrlEv);
        ctrlClickPrevented = ctrlEv.defaultPrevented;
      });
      expect(ctrlClickPrevented).toBe(false);
      expect(pivots).toEqual([]);

      // Mount full <App /> at example.org (Zones tab) -> 1-click NS HostnameBadge -> pivots to ns1.example.org & pushes history
      await act(async () => {
        root.render(<App />);
      });

      const searchInput = container.querySelector('input[type="text"]') as HTMLInputElement;
      expect(searchInput.value).toBe('example.org');

      const nsBadge = container.querySelector(
        '[data-testid="hostname-badge"][data-hostname="ns1.example.org"]'
      ) as HTMLAnchorElement;
      expect(nsBadge).toBeTruthy();

      await act(async () => {
        nsBadge.click();
      });

      // Pivoted in-place to ns1.example.org and pushed URL history entry
      expect(searchInput.value).toBe('ns1.example.org');
      expect(dom.window.location.search).toContain('name=ns1.example.org');
      expect(dom.window.location.search).toContain('types=A,AAAA');

      // Browser Back (history.back + popstate) restores example.org snapshot
      await act(async () => {
        dom.window.history.back();
        await new Promise((r) => setTimeout(r, 30));
        dom.window.dispatchEvent(new dom.window.PopStateEvent('popstate'));
      });
      expect(searchInput.value).toBe('example.org');
      expect(dom.window.location.search).toContain('name=example.org');

      await act(async () => {
        root.unmount();
      });
    } finally {
      if (prevClipboard) {
        Object.defineProperty(globalThis.navigator, 'clipboard', prevClipboard);
      }
      if (prevOnline) Object.defineProperty(globalThis.navigator, 'onLine', prevOnline);
      if (prevWindow) Object.defineProperty(globalThis, 'window', prevWindow);
      if (prevDocument) Object.defineProperty(globalThis, 'document', prevDocument);
    }
  });

  it(
    'renders side-by-side desktop WireSideDrawer split-pane, ChainGraphView unified right-rail switcher, active source highlights, and responsive/opt-out fallbacks (#63)',
    async () => {
      expect(DEFAULT_USER_SETTINGS.dockWireDrawerDesktop).toBe(true);

      const bogusSnap = await runDnsvizAnalysis('dnssec-failed.org', { queryTypes: ['A'] });
      expect(bogusSnap.queries.length).toBeGreaterThan(1);

      const firstQuery = bogusSnap.queries[0]!;
      const findingWithWire = bogusSnap.findings.find((f) =>
        Boolean(findAuditFindingWireQuery(f, bogusSnap))
      )!;
      expect(findingWithWire).toBeTruthy();
      const findingWireQuery = findAuditFindingWireQuery(findingWithWire, bogusSnap)!;

      // 1. SSR checks: WireSideDrawer (dig + hex-resp + graphRailContext), GraphInspector dockedWireRail, ChainGraphView, AuditPanel, SettingsModal
      const drawerDigHtml = renderToStaticMarkup(
        <WireSideDrawer
          snapshot={bogusSnap}
          focusedQuery={{ queryId: firstQuery.id, mode: 'dig', seq: 1 }}
          onSelectQuery={() => {}}
          onOpenFullWireTab={() => {}}
          onClose={() => {}}
          graphRailContext={{
            selectionLabel: 'dnssec-failed.org.',
            onSwitchToGraphCrypto: () => {},
          }}
        />
      );
      expect(drawerDigHtml).toContain('data-testid="wire-side-drawer"');
      expect(drawerDigHtml).toContain(`data-query-id="${firstQuery.id}"`);
      expect(drawerDigHtml).toContain('data-wire-mode="dig"');
      expect(drawerDigHtml).toContain('data-testid="wire-drawer-graph-rail-switcher"');
      expect(drawerDigHtml).toContain('data-testid="rail-switch-node-crypto"');
      expect(drawerDigHtml).toContain('data-testid="rail-switch-wire-hex"');
      expect(drawerDigHtml).toContain('Node Crypto (dnssec-failed.org.)');
      expect(drawerDigHtml).toContain(`1 / ${bogusSnap.queries.length}`);
      expect(drawerDigHtml).toContain('data-testid="wire-drawer-open-full-tab"');
      expect(drawerDigHtml).toContain('data-testid="wire-drawer-close"');
      expect(drawerDigHtml).toContain('dig +dnssec +multi');
      expect(drawerDigHtml).toContain('HEADER');

      const drawerHexHtml = renderToStaticMarkup(
        <WireSideDrawer
          snapshot={bogusSnap}
          focusedQuery={{ queryId: firstQuery.id, mode: 'hex-resp', seq: 2 }}
          onSelectQuery={() => {}}
          onOpenFullWireTab={() => {}}
          onClose={() => {}}
        />
      );
      expect(drawerHexHtml).toContain('data-wire-mode="hex-resp"');
      expect(drawerHexHtml).toContain('16-Bit Header Flags Register');
      expect(drawerHexHtml).toContain('data-testid="wire-hex-grid"');

      const graphInspectorRailHtml = renderToStaticMarkup(
        <GraphInspector
          selection={{ kind: 'zone', zone: bogusSnap.zones[0]! }}
          dohEndpoint={bogusSnap.dohEndpoint}
          capturedAt={bogusSnap.capturedAt}
          validatedAt={bogusSnap.validatedAt}
          queries={bogusSnap.queries}
          onInspectWireQuery={() => {}}
          onClose={() => {}}
          dockedWireRail={{
            wireSize: firstQuery.packet.wireSize,
            onSwitchToWire: () => {},
          }}
        />
      );
      expect(graphInspectorRailHtml).toContain('data-testid="graph-inspector-rail-switcher"');
      expect(graphInspectorRailHtml).toContain('Node Crypto ●');
      expect(graphInspectorRailHtml).toContain(`Wire &amp; Hex (${firstQuery.packet.wireSize}B)`);

      const graphDockedHtml = renderToStaticMarkup(
        <ChainGraphView
          snapshot={bogusSnap}
          theme="dark"
          filters={{ showSoaAndNs: true, showStandbyKeys: true }}
          onChangeFilters={() => {}}
          dockedWireQuery={{ queryId: firstQuery.id, mode: 'dig', seq: 1 }}
        />
      );
      expect(graphDockedHtml).toContain('data-testid="wire-side-drawer"');

      const auditActiveHtml = renderToStaticMarkup(
        <AuditPanel
          snapshot={bogusSnap}
          onJumpToGraphTarget={() => {}}
          onInspectWireQuery={() => {}}
          activeWireQueryId={findingWireQuery.id}
        />
      );
      expect(auditActiveHtml).toContain('data-wire-active="true"');
      expect(auditActiveHtml).toContain('Inspect Wire ●');

      const settingsHtml = renderToStaticMarkup(
        <SettingsModal
          open={true}
          settings={DEFAULT_USER_SETTINGS}
          activeSnapshot={bogusSnap}
          onClose={() => {}}
          onSaveSettings={() => {}}
          onReverifyAtTime={() => {}}
        />
      );
      expect(settingsHtml).toContain('data-testid="settings-toggle-wire-drawer"');
      expect(settingsHtml).toContain('Desktop Workspace Layout');

      // 2. Interactive JSDOM <App /> verification: split-pane open/update/close, left-pane state preservation, Graph unified right rail, resize promotion & opt-out
      const mem = new Map<string, string>();
      Object.defineProperty(globalThis, 'localStorage', {
        value: {
          get length() {
            return mem.size;
          },
          getItem: (k: string) => mem.get(k) ?? null,
          key: (i: number) => Array.from(mem.keys())[i] ?? null,
          setItem: (k: string, v: string) => void mem.set(k, v),
          removeItem: (k: string) => void mem.delete(k),
          clear: () => mem.clear(),
        },
        configurable: true,
      });
      saveSnapshot(bogusSnap);

      const { JSDOM } = (await import('jsdom' as string)) as {
        JSDOM: new (
          markup?: string,
          opts?: { url?: string }
        ) => { window: Window & typeof globalThis };
      };
      const dom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>', {
        url: 'https://digdeep.example/?name=dnssec-failed.org&types=A&tab=audit',
      });

      const prevWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
      const prevDocument = Object.getOwnPropertyDescriptor(globalThis, 'document');
      const prevOnline = Object.getOwnPropertyDescriptor(globalThis.navigator, 'onLine');
      const prevClipboard = Object.getOwnPropertyDescriptor(globalThis.navigator, 'clipboard');

      let narrowViewport = false;
      Object.defineProperty(globalThis, 'window', { value: dom.window, configurable: true });
      Object.defineProperty(globalThis, 'document', {
        value: dom.window.document,
        configurable: true,
      });
      Object.defineProperty(globalThis.navigator, 'onLine', {
        value: false,
        configurable: true,
      });
      Object.defineProperty(globalThis.navigator, 'clipboard', {
        value: {
          writeText: vi.fn(async () => {}),
        },
        configurable: true,
      });
      dom.window.scrollTo = (() => {}) as typeof dom.window.scrollTo;
      (
        dom.window as unknown as {
          matchMedia: (q: string) => {
            matches: boolean;
            addEventListener: () => void;
            removeEventListener: () => void;
          };
        }
      ).matchMedia = (q: string) => ({
        matches: q.includes('1279px') ? narrowViewport : false,
        addEventListener: () => {},
        removeEventListener: () => {},
      });
      (globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT =
        true;

      try {
        const { act } = await import('react');
        const { createRoot } = await import('react-dom/client');
        const container = dom.window.document.getElementById('root')!;
        const root = createRoot(container);

        await act(async () => {
          root.render(<App />);
        });

        expect(isWideWireDrawerViewport()).toBe(true);
        const toggleSplitBtn = container.querySelector(
          '[data-testid="toggle-wire-split-btn"]'
        ) as HTMLButtonElement;
        expect(toggleSplitBtn).toBeTruthy();
        expect(toggleSplitBtn.textContent).toContain('Wire Split: ON');
        expect(container.querySelector('[data-testid="wire-side-drawer"]')).toBeNull();

        // Set a local filter in AuditPanel ("Errors (...)") BEFORE opening the drawer to verify left-pane state survives open & close
        const errorsFilterBtn = Array.from(container.querySelectorAll('button')).find((b) =>
          b.textContent?.startsWith('Errors (')
        ) as HTMLButtonElement;
        expect(errorsFilterBtn).toBeTruthy();
        await act(async () => {
          errorsFilterBtn.click();
        });
        expect(errorsFilterBtn.className).toContain('bg-cyan-500');

        // Click "Inspect Wire" inside AuditPanel -> opens docked WireSideDrawer WITHOUT leaving Audit tab or resetting filter
        const inspectWireBtn = Array.from(container.querySelectorAll('button')).find((b) =>
          b.textContent?.includes('Inspect Wire')
        ) as HTMLButtonElement;
        expect(inspectWireBtn).toBeTruthy();
        await act(async () => {
          inspectWireBtn.click();
        });

        const navAudit = container.querySelector('[data-testid="nav-tab-audit"]')!;
        const navWire = container.querySelector('[data-testid="nav-tab-responses"]')!;
        expect(navAudit.getAttribute('data-active-tab')).toBe('true');
        expect(navWire.getAttribute('data-wire-docked')).toBe('true');
        expect(navWire.textContent).toContain('• Docked');
        expect(container.querySelector('[data-testid="desktop-wire-split-layout"]')).toBeTruthy();
        expect(errorsFilterBtn.className).toContain('bg-cyan-500');
        expect(inspectWireBtn.getAttribute('data-wire-active')).toBe('true');

        const drawer = container.querySelector('[data-testid="wire-side-drawer"]') as HTMLElement;
        expect(drawer).toBeTruthy();
        const initialQueryId = drawer.getAttribute('data-query-id');
        expect(initialQueryId).toBeTruthy();

        // Switch mode inside docked drawer to Response Wire Hex Dissector
        const hexRespBtn = container.querySelector(
          '[data-testid="wire-drawer-mode-hex-resp"]'
        ) as HTMLButtonElement;
        await act(async () => {
          hexRespBtn.click();
        });
        expect(drawer.getAttribute('data-wire-mode')).toBe('hex-resp');
        expect(drawer.querySelector('[data-testid="wire-hex-grid"]')).toBeTruthy();

        // Step through packets in-place via Prev / Next stepper
        const nextBtn = container.querySelector(
          '[data-testid="wire-drawer-next"]'
        ) as HTMLButtonElement;
        const prevBtn = container.querySelector(
          '[data-testid="wire-drawer-prev"]'
        ) as HTMLButtonElement;
        const stepBtn = !nextBtn.disabled ? nextBtn : prevBtn;
        await act(async () => {
          stepBtn.click();
        });
        expect(drawer.getAttribute('data-query-id')).not.toBe(initialQueryId);

        // Press Escape -> dismisses WireSideDrawer while preserving Audit tab and local Errors filter
        await act(async () => {
          dom.window.dispatchEvent(
            new dom.window.KeyboardEvent('keydown', { key: 'Escape', bubbles: true })
          );
        });
        expect(container.querySelector('[data-testid="wire-side-drawer"]')).toBeNull();
        expect(navAudit.getAttribute('data-active-tab')).toBe('true');
        expect(errorsFilterBtn.className).toContain('bg-cyan-500');

        // Re-open drawer, then promote via "Full Wire Tab ↗"
        await act(async () => {
          inspectWireBtn.click();
        });
        const openFullTabBtn = container.querySelector(
          '[data-testid="wire-drawer-open-full-tab"]'
        ) as HTMLButtonElement;
        expect(openFullTabBtn).toBeTruthy();
        await act(async () => {
          openFullTabBtn.click();
        });
        expect(container.querySelector('[data-testid="wire-side-drawer"]')).toBeNull();
        expect(navWire.getAttribute('data-active-tab')).toBe('true');
        expect(container.querySelector('[data-testid="wire-query-search"]')).toBeTruthy();

        // Return to Audit -> click "Locate in Graph" -> test ChainGraphView Unified Right Rail Switcher
        await act(async () => {
          (navAudit as HTMLButtonElement).click();
        });
        const locateInGraphBtn = Array.from(container.querySelectorAll('button')).find((b) =>
          b.textContent?.includes('Locate in Graph')
        ) as HTMLButtonElement;
        expect(locateInGraphBtn).toBeTruthy();
        await act(async () => {
          locateInGraphBtn.click();
        });
        const navGraph = container.querySelector('[data-testid="nav-tab-graph"]')!;
        expect(navGraph.getAttribute('data-active-tab')).toBe('true');

        // GraphInspector is open on the focused target; click "Dissect Hex" inside GraphInspector
        const dissectHexInGraphBtn = Array.from(container.querySelectorAll('button')).find((b) =>
          b.textContent?.includes('Dissect Hex')
        ) as HTMLButtonElement;
        expect(dissectHexInGraphBtn).toBeTruthy();
        await act(async () => {
          dissectHexInGraphBtn.click();
        });

        // Graph stays active and right rail switches to WireSideDrawer with Unified Rail Switcher
        expect(navGraph.getAttribute('data-active-tab')).toBe('true');
        const graphDrawer = container.querySelector(
          '[data-testid="wire-side-drawer"]'
        ) as HTMLElement;
        expect(graphDrawer).toBeTruthy();
        expect(graphDrawer.getAttribute('data-wire-mode')).toBe('hex-resp');
        const switchToCryptoBtn = container.querySelector(
          '[data-testid="rail-switch-node-crypto"]'
        ) as HTMLButtonElement;
        expect(switchToCryptoBtn).toBeTruthy();

        // Toggle Unified Right Rail to Node Crypto -> GraphInspector renders with rail switcher
        await act(async () => {
          switchToCryptoBtn.click();
        });
        expect(container.querySelector('[data-testid="wire-side-drawer"]')).toBeNull();
        expect(
          container.querySelector('[data-testid="graph-inspector-rail-switcher"]')
        ).toBeTruthy();

        // Toggle back to Wire & Hex rail
        const switchToWireBtn = container.querySelector(
          '[data-testid="rail-switch-wire-hex"]'
        ) as HTMLButtonElement;
        await act(async () => {
          switchToWireBtn.click();
        });
        expect(container.querySelector('[data-testid="wire-side-drawer"]')).toBeTruthy();

        // Viewport resize below 1280px while drawer is open -> auto-promotes to full Wire tab
        narrowViewport = true;
        expect(isWideWireDrawerViewport()).toBe(false);
        await act(async () => {
          dom.window.dispatchEvent(new dom.window.Event('resize'));
        });
        expect(container.querySelector('[data-testid="wire-side-drawer"]')).toBeNull();
        expect(navWire.getAttribute('data-active-tab')).toBe('true');

        // Restore wide desktop viewport, opt out via header "Wire Split: OFF", verify Inspect Wire goes straight to full Wire tab
        narrowViewport = false;
        await act(async () => {
          dom.window.dispatchEvent(new dom.window.Event('resize'));
          (navAudit as HTMLButtonElement).click();
        });
        await act(async () => {
          toggleSplitBtn.click();
        });
        expect(toggleSplitBtn.textContent).toContain('Wire Split: OFF');

        const inspectWireOptOutBtn = Array.from(container.querySelectorAll('button')).find((b) =>
          b.textContent?.includes('Inspect Wire')
        ) as HTMLButtonElement;
        await act(async () => {
          inspectWireOptOutBtn.click();
        });
        expect(container.querySelector('[data-testid="wire-side-drawer"]')).toBeNull();
        expect(navWire.getAttribute('data-active-tab')).toBe('true');

        await act(async () => {
          root.unmount();
        });
      } finally {
        if (prevClipboard) {
          Object.defineProperty(globalThis.navigator, 'clipboard', prevClipboard);
        }
        if (prevOnline) Object.defineProperty(globalThis.navigator, 'onLine', prevOnline);
        if (prevWindow) Object.defineProperty(globalThis, 'window', prevWindow);
        if (prevDocument) Object.defineProperty(globalThis, 'document', prevDocument);
      }
    },
    30_000
  );

  it(
    'spotlights transitive DNSSEC + cross-zone CNAME trust lineage, frames zones via breadcrumbs, toggles Fullscreen (f / Esc), and handles 1-finger pan + 2-finger midpoint pinch-zoom (#40)',
    async () => {
      const snap = chainGraphSpotlightFixture();
      const filters = { showStandbyKeys: true, showSoaAndNs: true };
      const graph = buildChainGraph(snap, filters);

      // 1. Verify buildZoneBreadcrumbs marks primary delegation vs cross-zone CNAME branch
      const crumbs = buildZoneBreadcrumbs(graph, snap);
      expect(crumbs.map((c) => ({ zone: c.zoneName, cname: c.isCnameBranch }))).toEqual([
        { zone: '.', cname: false },
        { zone: 'org.', cname: false },
        { zone: 'iana.org.', cname: false },
        { zone: 'icann.org.', cname: true },
      ]);

      // 2. Verify computeTrustLineage on leaf cross-zone CNAME target (vip.icann.org A)
      const leafLineage = computeTrustLineage(graph, 'rr-icann-a');
      expect(leafLineage).not.toBeNull();
      expect(leafLineage!.trustAnchorLabels).toEqual(['Root KSK #20326']);
      expect(Array.from(leafLineage!.zoneNames).sort()).toEqual([
        '.',
        'iana.org.',
        'icann.org.',
        'org.',
      ]);
      // Active lineage includes both icann.org signing chain AND incoming www.iana.org CNAME chain up to Root KSK #20326
      expect(leafLineage!.nodeIds.has('rr-icann-a')).toBe(true);
      expect(leafLineage!.nodeIds.has('key-icann-40001')).toBe(true);
      expect(leafLineage!.nodeIds.has('rr-ds-icann')).toBe(true);
      expect(leafLineage!.nodeIds.has('rr-iana-cname')).toBe(true);
      expect(leafLineage!.nodeIds.has('key-iana-30001')).toBe(true);
      expect(leafLineage!.nodeIds.has('rr-ds-iana')).toBe(true);
      expect(leafLineage!.nodeIds.has('key-org-11111')).toBe(true);
      expect(leafLineage!.nodeIds.has('key-org-26974')).toBe(true);
      expect(leafLineage!.nodeIds.has('rr-ds-org')).toBe(true);
      expect(leafLineage!.nodeIds.has('key-root-61050')).toBe(true);
      expect(leafLineage!.nodeIds.has('key-root-20326')).toBe(true);
      // Standby keys and sibling SOA RRsets are excluded (no sibling leakage!)
      expect(leafLineage!.nodeIds.has('key-root-38696')).toBe(false);
      expect(leafLineage!.nodeIds.has('rr-org-soa')).toBe(false);
      expect(leafLineage!.nodeIds.has('rr-icann-soa')).toBe(false);

      // Focusing an intermediate key (iana.org CSK #30001) illuminates upstream to Root AND downstream through CNAME to vip.icann.org A
      const midLineage = computeTrustLineage(graph, 'key-iana-30001');
      expect(midLineage).not.toBeNull();
      expect(midLineage!.nodeIds.has('key-root-20326')).toBe(true);
      expect(midLineage!.nodeIds.has('rr-iana-cname')).toBe(true);
      expect(midLineage!.nodeIds.has('rr-icann-a')).toBe(true);
      expect(midLineage!.nodeIds.has('key-icann-40001')).toBe(false);

      // 3. Interactive JSDOM tests on ChainGraphView
      const { JSDOM } = (await import('jsdom' as string)) as {
        JSDOM: new (
          markup?: string,
          opts?: { url?: string }
        ) => { window: Window & typeof globalThis };
      };
      const dom = new JSDOM(
        '<!doctype html><html><body><input id="outside-input" type="text" /><div id="root"></div></body></html>',
        { url: 'https://digdeep.example/?name=www.iana.org&types=A' }
      );

      const prevWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
      const prevDocument = Object.getOwnPropertyDescriptor(globalThis, 'document');
      Object.defineProperty(globalThis, 'window', { value: dom.window, configurable: true });
      Object.defineProperty(globalThis, 'document', {
        value: dom.window.document,
        configurable: true,
      });
      (dom.window as unknown as { matchMedia: () => { matches: boolean } }).matchMedia = () => ({
        matches: false,
      });
      (globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT =
        true;

      const parseTransformAttr = (attr: string | null) => {
        const m = /translate\(([-\d.]+),\s*([-\d.]+)\)\s*scale\(([-\d.]+)\)/.exec(attr ?? '');
        if (!m) throw new Error(`Unexpected transform attr: ${attr}`);
        return { x: Number(m[1]), y: Number(m[2]), scale: Number(m[3]) };
      };

      try {
        const { act } = await import('react');
        const { createRoot } = await import('react-dom/client');
        const container = dom.window.document.getElementById('root')!;
        const root = createRoot(container);

        await act(async () => {
          root.render(
            <ChainGraphView
              snapshot={snap}
              theme="dark"
              filters={filters}
              onChangeFilters={() => {}}
            />
          );
        });

        const canvasEl = container.querySelector(
          '[data-testid="chain-graph-canvas"]'
        ) as HTMLDivElement;
        expect(canvasEl).toBeTruthy();
        canvasEl.getBoundingClientRect = () =>
          ({
            left: 0,
            top: 100,
            right: 1200,
            bottom: 740,
            width: 1200,
            height: 640,
            x: 0,
            y: 100,
            toJSON: () => ({}),
          }) as DOMRect;

        // Click leaf node -> spotlights lineage & dims standby + SOA nodes
        const leafNodeEl = container.querySelector(
          '[data-testid="graph-node"][data-node-id="rr-icann-a"]'
        ) as SVGGElement;
        const standbyNodeEl = container.querySelector(
          '[data-testid="graph-node"][data-node-id="key-root-38696"]'
        ) as SVGGElement;
        const rootAnchorEl = container.querySelector(
          '[data-testid="graph-node"][data-node-id="key-root-20326"]'
        ) as SVGGElement;
        expect(leafNodeEl).toBeTruthy();
        expect(standbyNodeEl).toBeTruthy();
        expect(rootAnchorEl).toBeTruthy();

        await act(async () => {
          leafNodeEl.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true }));
        });

        const spotlightBadge = container.querySelector(
          '[data-testid="trust-spotlight-badge"]'
        ) as HTMLElement;
        expect(spotlightBadge).toBeTruthy();
        expect(spotlightBadge.textContent).toContain('4 zones');
        expect(spotlightBadge.textContent).toContain('Root KSK #20326');
        expect(rootAnchorEl.getAttribute('data-in-lineage')).toBe('true');
        expect(rootAnchorEl.getAttribute('opacity')).toBe('1');
        expect(standbyNodeEl.getAttribute('data-in-lineage')).toBe('false');
        expect(standbyNodeEl.getAttribute('opacity')).toBe('0.22');

        // Clear spotlight button restores full graph opacity
        const clearSpotlightBtn = container.querySelector(
          '[data-testid="clear-spotlight-btn"]'
        ) as HTMLButtonElement;
        expect(clearSpotlightBtn).toBeTruthy();
        await act(async () => {
          clearSpotlightBtn.click();
        });
        expect(container.querySelector('[data-testid="trust-spotlight-badge"]')).toBeNull();
        expect(standbyNodeEl.getAttribute('opacity')).toBe('1');

        // Click Zone Breadcrumb pill for icann.org. -> frames zoneBox & opens Zone Inspector
        const icannCrumb = container.querySelector(
          '[data-testid="zone-breadcrumb-pill"][data-zone-name="icann.org."]'
        ) as HTMLButtonElement;
        expect(icannCrumb).toBeTruthy();
        expect(icannCrumb.textContent).toContain('CNAME');

        await act(async () => {
          icannCrumb.click();
        });

        const panZoomRoot = container.querySelector('[data-pan-zoom-root="true"]')!;
        const icannBox = graph.zones.find((z) => z.zone.zoneName === 'icann.org.')!;
        const expectedVisibleH = Math.min(
          640,
          Math.max(320, dom.window.innerHeight - 100 - 24)
        );
        const expectedZoneTransform = computeZoneFocusTransform(icannBox, 1200, expectedVisibleH);
        const afterJump = parseTransformAttr(panZoomRoot.getAttribute('transform'));
        expect(afterJump.x).toBe(expectedZoneTransform.x);
        expect(afterJump.y).toBe(expectedZoneTransform.y);
        expect(afterJump.scale).toBeCloseTo(expectedZoneTransform.scale, 4);
        expect(container.textContent).toContain('Zone: icann.org.');

        // Keyboard 'f' toggles Fullscreen / Theater mode; typing 'f' inside an input does NOT toggle; Escape exits while keeping selection
        const graphRoot = container.querySelector(
          '[data-testid="chain-graph-root"]'
        ) as HTMLDivElement;
        expect(graphRoot.getAttribute('data-fullscreen')).toBe('false');

        await act(async () => {
          dom.window.dispatchEvent(
            new dom.window.KeyboardEvent('keydown', { key: 'f', bubbles: true, cancelable: true })
          );
        });
        expect(graphRoot.getAttribute('data-fullscreen')).toBe('true');
        expect(dom.window.document.body.style.overflow).toBe('hidden');
        expect(container.querySelector('[data-testid="fullscreen-domain-header"]')).toBeTruthy();

        const outsideInput = dom.window.document.getElementById(
          'outside-input'
        ) as HTMLInputElement;
        outsideInput.focus();
        await act(async () => {
          outsideInput.dispatchEvent(
            new dom.window.KeyboardEvent('keydown', { key: 'f', bubbles: true, cancelable: true })
          );
        });
        expect(graphRoot.getAttribute('data-fullscreen')).toBe('true');
        outsideInput.blur();

        await act(async () => {
          dom.window.dispatchEvent(
            new dom.window.KeyboardEvent('keydown', {
              key: 'Escape',
              bubbles: true,
              cancelable: true,
            })
          );
        });
        expect(graphRoot.getAttribute('data-fullscreen')).toBe('false');
        expect(dom.window.document.body.style.overflow).toBe('');
        expect(container.textContent).toContain('Zone: icann.org.');

        // 1-Finger Touch Pan translates (x, y) smoothly
        const beforePan = parseTransformAttr(panZoomRoot.getAttribute('transform'));
        const makeTouchEvent = (
          type: string,
          touches: Array<{ identifier: number; clientX: number; clientY: number }>
        ) => {
          const ev = new dom.window.Event(type, { bubbles: true, cancelable: true });
          Object.defineProperty(ev, 'touches', { value: touches });
          return ev;
        };

        await act(async () => {
          canvasEl.dispatchEvent(
            makeTouchEvent('touchstart', [{ identifier: 1, clientX: 200, clientY: 300 }])
          );
          canvasEl.dispatchEvent(
            makeTouchEvent('touchmove', [{ identifier: 1, clientX: 265, clientY: 260 }])
          );
          canvasEl.dispatchEvent(makeTouchEvent('touchend', []));
        });

        const afterPan = parseTransformAttr(panZoomRoot.getAttribute('transform'));
        expect(afterPan.x).toBe(beforePan.x + 65);
        expect(afterPan.y).toBe(beforePan.y - 40);
        expect(afterPan.scale).toBeCloseTo(beforePan.scale, 5);

        // 2-Finger Pinch-Zoom centered on touch midpoint (clientX=300, clientY=350 -> canvas focal=(300, 250))
        const focalCanvasX = 300;
        const focalCanvasY = 250; // clientY 350 - rect.top 100
        const graphCoordAtMidBeforeX = (focalCanvasX - afterPan.x) / afterPan.scale;
        const graphCoordAtMidBeforeY = (focalCanvasY - afterPan.y) / afterPan.scale;

        await act(async () => {
          canvasEl.dispatchEvent(
            makeTouchEvent('touchstart', [
              { identifier: 1, clientX: 200, clientY: 350 },
              { identifier: 2, clientX: 400, clientY: 350 },
            ])
          );
          canvasEl.dispatchEvent(
            makeTouchEvent('touchmove', [
              { identifier: 1, clientX: 150, clientY: 350 },
              { identifier: 2, clientX: 450, clientY: 350 },
            ])
          );
          canvasEl.dispatchEvent(makeTouchEvent('touchend', []));
        });

        const afterPinch = parseTransformAttr(panZoomRoot.getAttribute('transform'));
        expect(afterPinch.scale).toBeCloseTo(afterPan.scale * 1.5, 4);
        const graphCoordAtMidAfterX = (focalCanvasX - afterPinch.x) / afterPinch.scale;
        const graphCoordAtMidAfterY = (focalCanvasY - afterPinch.y) / afterPinch.scale;
        expect(graphCoordAtMidAfterX).toBeCloseTo(graphCoordAtMidBeforeX, 3);
        expect(graphCoordAtMidAfterY).toBeCloseTo(graphCoordAtMidBeforeY, 3);

        await act(async () => {
          root.unmount();
        });
      } finally {
        if (prevWindow) Object.defineProperty(globalThis, 'window', prevWindow);
        if (prevDocument) Object.defineProperty(globalThis, 'document', prevDocument);
      }
    }
  );

  it(
    'surfaces RFC 5001 EDNS0 NSID Anycast PoP badges, RFC 8467 DoH Privacy Padding telemetry, Live Watch PoP switches, and EDNS0 hygiene checks (#70)',
    async () => {
      const makeEdnsLog = (params: {
        id: string;
        endpoint: string;
        purpose: string;
        cd: boolean;
        ttl: number;
        nsidAscii?: string;
        padLen?: number;
        padNonZero?: boolean;
        wireSize: number;
        cookieStatus?: 'valid-pair' | 'malformed-length';
      }): DohQueryLog => ({
        id: params.id,
        qname: 'example.org.',
        qtype: 1,
        qtypeName: 'A',
        cd: params.cd,
        doBit: true,
        endpoint: params.endpoint,
        startedAt: 1700000000000,
        latencyMs: 14,
        httpStatus: 200,
        wireBase64: '',
        requestWireBase64: '',
        purpose: params.purpose,
        packet: {
          id: 0,
          flags: {
            qr: true,
            opcode: 0,
            aa: false,
            tc: false,
            rd: true,
            ra: true,
            z: 0,
            ad: true,
            cd: params.cd,
            rcode: 0,
          },
          questions: [{ name: 'example.org.', type: 1, typeName: 'A', qclass: 1 }],
          answers: [
            {
              name: 'example.org.',
              type: 1,
              typeName: 'A',
              rrclass: 1,
              ttl: params.ttl,
              rdataBase64: '',
              canonicalRdataBase64: '',
              rdataText: '93.184.216.34',
              parsed: { kind: 'GENERIC', target: '93.184.216.34' },
              section: 'answer',
            },
          ],
          authorities: [],
          additionals: [],
          edns: {
            udpPayloadSize: 1232,
            extendedRcode: 0,
            version: 0,
            doBit: true,
            flags: 0x8000,
            ede: [],
            ...(params.nsidAscii
              ? {
                  nsid: {
                    rawHex: Array.from(new TextEncoder().encode(params.nsidAscii))
                      .map((b) => b.toString(16).padStart(2, '0'))
                      .join(''),
                    byteLength: params.nsidAscii.length,
                    ascii: params.nsidAscii,
                    display: params.nsidAscii,
                  },
                }
              : {}),
            ...(params.padLen !== undefined
              ? {
                  padding: {
                    byteLength: params.padLen,
                    allZeroBytes: !params.padNonZero,
                    packetWireSize: params.wireSize,
                    alignedTo468: params.wireSize % 468 === 0,
                    alignedTo128: params.wireSize % 128 === 0,
                  },
                }
              : {}),
            ...(params.cookieStatus
              ? {
                  cookie: {
                    clientCookieHex: '0102030405060708',
                    serverCookieHex: 'aabbccdd',
                    byteLength: params.cookieStatus === 'malformed-length' ? 12 : 16,
                    status: params.cookieStatus,
                  },
                }
              : {}),
          },
          wireSize: params.wireSize,
        },
      });

      // 1. Multi-Resolver Consensus NSID PoP + RFC 8467 468B Padding vs Unpadded telemetry
      const cfA = makeEdnsLog({
        id: 'q-cf-a',
        endpoint: 'https://1.1.1.1/dns-query',
        purpose: 'Consensus probe (1.1.1.1 A)',
        cd: false,
        ttl: 300,
        nsidAscii: 'hel02',
        padLen: 274,
        wireSize: 468,
      });
      const q9A = makeEdnsLog({
        id: 'q-q9-a',
        endpoint: 'https://9.9.9.9/dns-query',
        purpose: 'Consensus probe (9.9.9.9 A)',
        cd: false,
        ttl: 290,
        nsidAscii: 'res710.qhel1',
        wireSize: 201,
      });
      const q9Aaaa = makeEdnsLog({
        id: 'q-q9-aaaa',
        endpoint: 'https://9.9.9.9/dns-query',
        purpose: 'Consensus probe (9.9.9.9 AAAA)',
        cd: false,
        ttl: 288,
        nsidAscii: 'res711.qhel1',
        wireSize: 213,
      });
      const dnssbA = makeEdnsLog({
        id: 'q-dnssb-a',
        endpoint: 'https://doh.dns.sb/dns-query',
        purpose: 'Consensus probe (doh.dns.sb A)',
        cd: false,
        ttl: 295,
        padLen: 283,
        wireSize: 468,
      });

      const baseSnap = ipv6FixtureForMobileTest();
      const { consensusAnalysis } = evaluateConsensusFromSnapshotData({
        targetName: 'example.org.',
        primaryEndpoint: 'https://1.1.1.1/dns-query',
        queries: [cfA, q9A, q9Aaaa, dnssbA],
        zones: baseSnap.zones,
        targetDomainStatus: 'secure',
      });

      expect(consensusAnalysis.ednsTelemetry?.padded468Resolvers).toContain('1.1.1.1');
      expect(consensusAnalysis.ednsTelemetry?.padded468Resolvers).toContain('doh.dns.sb');
      expect(consensusAnalysis.ednsTelemetry?.unpaddedResolvers).toContain('9.9.9.9');
      expect(consensusAnalysis.ednsTelemetry?.nsidSuppressedResolvers).toContain('doh.dns.sb');
      const q9Row = consensusAnalysis.resolvers.find((r) => r.shortLabel === '9.9.9.9')!;
      expect(q9Row.distinctNsidPops).toEqual(['res710.qhel1', 'res711.qhel1']);

      const consensusSnap: AnalysisSnapshot = {
        ...baseSnap,
        mode: 'consensus',
        queries: [cfA, q9A, q9Aaaa, dnssbA],
        consensusAnalysis,
      };
      const consensusMarkup = renderToStaticMarkup(
        <ConsensusView
          snapshot={consensusSnap}
          onOpenChainGraph={() => {}}
          onOpenWireResponses={() => {}}
        />
      );
      expect(consensusMarkup).toContain('data-testid="consensus-edns-telemetry-card"');
      expect(consensusMarkup).toContain('data-testid="consensus-nsid-badge"');
      expect(consensusMarkup).toContain('PoP: hel02');
      expect(consensusMarkup).toContain('PoP: res710.qhel1');
      expect(consensusMarkup).toContain('(+1)');
      expect(consensusMarkup).toContain('PAD 468B ✓');
      expect(consensusMarkup).toContain('UNPADDED');

      // 2. ResponsesPanel & wireQueryFilter NSID / Padding badges & search
      expect(filterDohQueryLogs([cfA, q9A, dnssbA], 'all', 'hel02').map((q) => q.id)).toEqual([
        'q-cf-a',
      ]);
      expect(filterDohQueryLogs([cfA, q9A, dnssbA], 'all', '468b').map((q) => q.id)).toEqual([
        'q-cf-a',
        'q-dnssb-a',
      ]);
      const responsesMarkup = renderToStaticMarkup(<ResponsesPanel snapshot={consensusSnap} />);
      expect(responsesMarkup).toContain('data-testid="wire-row-nsid-badge"');
      expect(responsesMarkup).toContain('data-testid="wire-row-padding-badge"');
      expect(responsesMarkup).toContain('PoP hel02');

      // 3. LiveWatchView Anycast PoP switch tracking (res710.qhel1 -> res711.qhel1 does NOT false-trigger max-ttl-clamped!)
      const presets = CONSENSUS_DOH_RESOLVERS.filter((p) => p.shortLabel === '9.9.9.9');
      const tick1Log = makeEdnsLog({
        id: 'w-1',
        endpoint: 'https://9.9.9.9/dns-query',
        purpose: 'Watch probe (9.9.9.9 A)',
        cd: false,
        ttl: 40,
        nsidAscii: 'res710.qhel1',
        wireSize: 201,
      });
      const sample1 = buildWatchTickSample({
        tickNumber: 1,
        capturedAtMs: 1700000000000,
        targetName: 'example.org.',
        qtype: 1,
        soaZone: 'example.org.',
        presets,
        queries: [tick1Log],
      });
      // Inject authoritative ceiling of 300s on sample1's previousObs so a jump from 40s -> 200s on the SAME PoP would look max-clamped,
      // whereas switching PoP from res710.qhel1 -> res711.qhel1 is recognized as an Anycast PoP switch!
      sample1.resolvers[0]!.authoritativeOriginalTtl = 300;
      sample1.resolvers[0]!.ceilingTtl = 300;

      const tick2Log = makeEdnsLog({
        id: 'w-2',
        endpoint: 'https://9.9.9.9/dns-query',
        purpose: 'Watch probe (9.9.9.9 A)',
        cd: false,
        ttl: 200,
        nsidAscii: 'res711.qhel1',
        wireSize: 201,
      });
      const sample2 = buildWatchTickSample({
        tickNumber: 2,
        capturedAtMs: 1700000005000,
        targetName: 'example.org.',
        qtype: 1,
        soaZone: 'example.org.',
        presets,
        queries: [tick2Log],
        previousSample: sample1,
      });
      expect(sample2.resolvers[0]!.nsid).toBe('res711.qhel1');
      expect(sample2.resolvers[0]!.previousNsid).toBe('res710.qhel1');
      expect(sample2.resolvers[0]!.observedNsidPops).toEqual(['res710.qhel1', 'res711.qhel1']);
      expect(sample2.resolvers[0]!.ttlBehavior).toBe('normal');

      const watchState: TtlWatchState = {
        targetName: 'example.org.',
        displayDomain: 'example.org',
        qtypeName: 'A',
        pollMode: 'manual',
        maxIterations: 20,
        enabledResolverUrls: ['https://9.9.9.9/dns-query'],
        status: 'paused',
        completedTicks: 2,
        nextPollAtMs: null,
        currentSample: sample2,
        latestSnapshot: null,
        transitions: [],
      };
      const watchMarkup = renderToStaticMarkup(
        <LiveWatchView
          watchState={watchState}
          primaryEndpoint="https://1.1.1.1/dns-query"
          activeSnapshot={baseSnap}
          isOffline={false}
          onPulseOnce={() => {}}
          onStartWatch={() => {}}
          onPauseWatch={() => {}}
          onResumeWatch={() => {}}
          onStopWatch={() => {}}
          onContinueBeyondCap={() => {}}
          onUpdateConfig={() => {}}
          onLoadSnapshot={() => {}}
          onOpenInHistoryDiff={() => {}}
        />
      );
      expect(watchMarkup).toContain('data-testid="watch-nsid-badge"');
      expect(watchMarkup).toContain('data-testid="watch-pop-switch-badge"');
      expect(watchMarkup).toContain('↻ from res710.qhel1');

      // 4. Verify analyzer.ts subtracts DoH Option 12 padding before UDP 1232B check & flags non-zero padding / malformed cookies
      const largePaddedValid = makeEdnsLog({
        id: 'q-val-pad-1404',
        endpoint: 'https://1.1.1.1/dns-query',
        purpose: '1.1.1.1 validating check (example.org. A, CD=0)',
        cd: false,
        ttl: 300,
        nsidAscii: 'hel02',
        padLen: 500, // 1404 - (4 + 500) = 900B unpadded (< 1232B!)
        wireSize: 1404,
      });
      const badHygieneLog = makeEdnsLog({
        id: 'q-bad-edns',
        endpoint: 'https://1.1.1.1/dns-query',
        purpose: 'Target RRset (example.org. A)',
        cd: true,
        ttl: 300,
        padLen: 16,
        padNonZero: true,
        wireSize: 220,
        cookieStatus: 'malformed-length',
      });
      const evaluated = await evaluateSnapshotFromLogs({
        id: 'snap-edns-hygiene-70',
        targetName: 'example.org.',
        queryTypes: ['A'],
        dohEndpoint: 'https://1.1.1.1/dns-query',
        capturedAt: 1700000000000,
        validatedAt: 1700000000000,
        durationMs: 20,
        queries: [largePaddedValid, badHygieneLog],
        trustAnchors: [],
      });
      expect(evaluated.resolverVerdict?.nsid?.display).toBe('hel02');
      expect(evaluated.resolverVerdict?.padding?.alignedTo468).toBe(true);
      expect(evaluated.findings.some((f) => f.code === 'LARGE_DNS_RESPONSE')).toBe(false);
      expect(evaluated.findings.some((f) => f.code === 'EDNS_PADDING_NON_ZERO')).toBe(true);
      expect(evaluated.findings.some((f) => f.code === 'EDNS_COOKIE_MALFORMED')).toBe(true);
    }
  );

  it(
    'supports HistoryPanel incident tag filtering & inline tag/note editing, CommandPalette #tag search, and App global file drag-and-drop routing (#69)',
    async () => {
      const snapCutover: AnalysisSnapshot = {
        ...ipv6FixtureForMobileTest(),
        id: 'snap-tag-cutover-69',
        targetName: 'cutover.example.org.',
        displayDomain: 'cutover.example.org',
        capturedAt: 1700000090000,
        tags: ['cutover-nov', 'inc-482'],
        note: 'Pre-cutover baseline before KSK rollover',
      };
      const snapUntagged: AnalysisSnapshot = {
        ...ipv6FixtureForMobileTest(),
        id: 'snap-untagged-69',
        targetName: 'steady.example.org.',
        displayDomain: 'steady.example.org',
        capturedAt: 1700000080000,
      };

      // 1. Command Palette indexes tagged snapshots by #tag even beyond top 40 recent untagged entries
      const fillerSnapshots: AnalysisSnapshot[] = Array.from({ length: 45 }, (_, idx) => ({
        ...ipv6FixtureForMobileTest(),
        id: `snap-filler-${idx}`,
        targetName: `filler-${idx}.example.net.`,
        displayDomain: `filler-${idx}.example.net`,
        capturedAt: 1700001000000 - idx * 1000,
      }));
      const paletteItems = buildCommandPaletteItems({
        activeSnapshot: fillerSnapshots[0]!,
        snapshots: [...fillerSnapshots, snapCutover],
        activeTab: 'graph',
        analysisMode: 'dnssec',
        domainInput: 'filler-0.example.net',
        settings: DEFAULT_USER_SETTINGS,
        theme: 'dark',
        isOffline: false,
        isViewingFrozenSnapshot: false,
      });
      const tagMatches = filterCommandPaletteItems(paletteItems, '#inc-482');
      expect(tagMatches.some((item) => item.id === `history-snap-${snapCutover.id}`)).toBe(true);
      expect(
        tagMatches.find((item) => item.id === `history-snap-${snapCutover.id}`)?.subtitle
      ).toContain('#cutover-nov #inc-482');

      // 2. Interactive JSDOM verification for HistoryPanel tags/notes and App global dropzone router
      const { JSDOM } = (await import('jsdom' as string)) as {
        JSDOM: new (markup?: string, opts?: { url?: string }) => {
          window: Window & typeof globalThis;
        };
      };
      const dom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>', {
        url: 'https://digdeep.test/',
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
      (dom.window as unknown as { matchMedia: () => { matches: boolean; addEventListener: () => void; removeEventListener: () => void } }).matchMedia =
        () => ({
          matches: false,
          addEventListener: () => {},
          removeEventListener: () => {},
        });
      (globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT =
        true;

      mem.clear();
      saveSnapshot(snapUntagged);
      saveSnapshot(snapCutover);

      try {
        const { act } = await import('react');
        const { createRoot } = await import('react-dom/client');
        const container = dom.window.document.getElementById('root')!;
        const root = createRoot(container);

        const metaUpdates: Array<{
          id: string;
          patch: { pinned?: boolean; note?: string; tags?: string[] };
        }> = [];

        await act(async () => {
          root.render(
            <HistoryPanel
              snapshots={[snapCutover, snapUntagged]}
              activeSnapshotId={snapCutover.id}
              onSelectSnapshot={() => {}}
              onReprobe={() => {}}
              onTogglePin={() => {}}
              onUpdateMeta={(id, patch) => metaUpdates.push({ id, patch })}
              onDelete={() => {}}
              onClearUnpinned={() => {}}
              onImportJson={() => {}}
            />
          );
        });

        // Tag filter bar renders #cutover-nov and #inc-482 pills and filters snapshot cards on click
        expect(container.querySelector('[data-testid="history-tag-filter-bar"]')).not.toBeNull();
        expect(container.querySelectorAll('[data-testid="history-snapshot-card"]').length).toBe(2);
        expect(container.querySelector('[data-testid="history-card-note"]')?.textContent).toBe(
          'Pre-cutover baseline before KSK rollover'
        );

        const incPill = container.querySelector(
          '[data-testid="history-tag-filter-pill"][data-tag="inc-482"]'
        ) as HTMLButtonElement;
        expect(incPill).toBeTruthy();

        await act(async () => {
          incPill.click();
        });
        expect(container.querySelectorAll('[data-testid="history-snapshot-card"]').length).toBe(1);

        // Clear tag filter -> both cards visible again
        const clearTagBtn = container.querySelector(
          '[data-testid="history-tag-filter-clear"]'
        ) as HTMLButtonElement;
        await act(async () => {
          clearTagBtn.click();
        });
        expect(container.querySelectorAll('[data-testid="history-snapshot-card"]').length).toBe(2);

        // Open inline Tag & Note editor on the untagged snapshot card and save new tag + note
        const editButtons = container.querySelectorAll('[data-testid="history-edit-meta-btn"]');
        const secondEditBtn = editButtons[1] as HTMLButtonElement;
        await act(async () => {
          secondEditBtn.click();
        });

        const tagInput = container.querySelector(
          '[data-testid="history-tag-input"]'
        ) as HTMLInputElement;
        const noteInput = container.querySelector(
          '[data-testid="history-note-input"]'
        ) as HTMLInputElement;
        const saveMetaBtn = container.querySelector(
          '[data-testid="history-meta-save-btn"]'
        ) as HTMLButtonElement;
        expect(tagInput).toBeTruthy();
        expect(noteInput).toBeTruthy();

        const nativeInputValueSetter = Object.getOwnPropertyDescriptor(
          dom.window.HTMLInputElement.prototype,
          'value'
        )!.set!;
        await act(async () => {
          nativeInputValueSetter.call(tagInput, '#Rollover-2026, post-check');
          tagInput.dispatchEvent(new dom.window.Event('input', { bubbles: true }));
          nativeInputValueSetter.call(noteInput, 'Verified clean SOA serial convergence');
          noteInput.dispatchEvent(new dom.window.Event('input', { bubbles: true }));
        });
        await act(async () => {
          saveMetaBtn.click();
        });

        expect(metaUpdates).toEqual([
          {
            id: 'snap-untagged-69',
            patch: {
              tags: ['rollover-2026', 'post-check'],
              note: 'Verified clean SOA serial convergence',
            },
          },
        ]);

        // 3. Render full <App /> and test global window drag-and-drop overlay + routing
        await act(async () => {
          root.render(<App />);
        });

        expect(container.querySelector('[data-testid="global-file-drop-overlay"]')).toBeNull();

        // Dispatch window dragenter with Files -> shows full-window dropzone overlay
        const dragEnterEvt = new dom.window.Event('dragenter', {
          bubbles: true,
          cancelable: true,
        }) as unknown as DragEvent;
        Object.defineProperty(dragEnterEvt, 'dataTransfer', {
          value: { types: ['Files'], files: [] },
        });
        await act(async () => {
          dom.window.dispatchEvent(dragEnterEvt);
        });
        expect(
          container.querySelector('[data-testid="global-file-drop-overlay"]')
        ).not.toBeNull();

        // Dispatch window dragleave -> hides overlay
        const dragLeaveEvt = new dom.window.Event('dragleave', {
          bubbles: true,
          cancelable: true,
        }) as unknown as DragEvent;
        Object.defineProperty(dragLeaveEvt, 'relatedTarget', { value: null });
        await act(async () => {
          dom.window.dispatchEvent(dragLeaveEvt);
        });
        expect(container.querySelector('[data-testid="global-file-drop-overlay"]')).toBeNull();

        // Drop a .hex DNS wire packet anywhere on window -> routes to Responses / Offline Wire Dissector
        const wireBytes = buildDnsQuery('dropped-wire.example.com', RR_TYPES.TXT, { doBit: true });
        const wireHexFile = new File([bytesToHex(wireBytes)], 'capture.hex', {
          type: 'text/plain',
        });
        const dropWireEvt = new dom.window.Event('drop', {
          bubbles: true,
          cancelable: true,
        }) as unknown as DragEvent;
        Object.defineProperty(dropWireEvt, 'dataTransfer', {
          value: { types: ['Files'], files: [wireHexFile] },
        });
        await act(async () => {
          dom.window.dispatchEvent(dropWireEvt);
          await new Promise((r) => setTimeout(r, 25));
        });
        expect(container.textContent).toContain('dropped-wire.example.com');
        expect(container.textContent).toContain('capture.hex');

        // Drop a Portfolio .json export anywhere on window -> switches to Portfolio View & populates domains
        const portfolioPayload = JSON.stringify({
          matrix: [{ domain: 'alpha.example.com' }, { domain: 'beta.example.org' }],
          snapshots: [],
        });
        const portfolioFile = new File([portfolioPayload], 'fleet-portfolio.json', {
          type: 'application/json',
        });
        const dropPortfolioEvt = new dom.window.Event('drop', {
          bubbles: true,
          cancelable: true,
        }) as unknown as DragEvent;
        Object.defineProperty(dropPortfolioEvt, 'dataTransfer', {
          value: { types: ['Files'], files: [portfolioFile] },
        });
        await act(async () => {
          dom.window.dispatchEvent(dropPortfolioEvt);
          await new Promise((r) => setTimeout(r, 25));
        });
        expect(container.textContent).toContain('Loaded 2 portfolio domains from fleet-portfolio.json');
        expect(container.textContent).toContain('alpha.example.com');

        // Drop a frozen .digdeep.gz incident bundle anywhere on window -> decodes & opens snapshot
        const frozenSnap: AnalysisSnapshot = {
          ...ipv6FixtureForMobileTest(),
          id: 'snap-frozen-drop-69',
          targetName: 'frozen-drop.example.org.',
          displayDomain: 'frozen-drop.example.org',
        };
        const frozenGzBytes = await encodeFrozenSnapshotBytes(frozenSnap);
        const frozenGzFile = new File([frozenGzBytes as BlobPart], 'incident-bundle.digdeep.gz', {
          type: 'application/gzip',
        });
        const dropFrozenEvt = new dom.window.Event('drop', {
          bubbles: true,
          cancelable: true,
        }) as unknown as DragEvent;
        Object.defineProperty(dropFrozenEvt, 'dataTransfer', {
          value: { types: ['Files'], files: [frozenGzFile] },
        });
        await act(async () => {
          dom.window.dispatchEvent(dropFrozenEvt);
          await new Promise((r) => setTimeout(r, 40));
        });
        expect(container.textContent).toContain('frozen-drop.example.org');

        await act(async () => {
          root.unmount();
        });
      } finally {
        mem.clear();
        if (prevOnline) Object.defineProperty(globalThis.navigator, 'onLine', prevOnline);
        if (prevDocument) {
          Object.defineProperty(globalThis, 'document', prevDocument);
        } else {
          delete (globalThis as { document?: unknown }).document;
        }
        if (prevWindow) Object.defineProperty(globalThis, 'window', prevWindow);
      }
    },
    20000
  );

  it(
    'renders < md mobile stacked cards, Cards/Table toggles, and 1-tap Wire/Hex actions for Consensus Matrix, ECS Geo-Steering, and CT Log Certificates (#52)',
    async () => {
      const makeMiniLog = (
        id: string,
        endpoint: string,
        qname: string,
        qtype: number,
        qtypeName: string,
        purpose: string,
        ecsSubnet?: string
      ): DohQueryLog => ({
        id,
        qname,
        qtype,
        qtypeName,
        cd: false,
        doBit: true,
        endpoint,
        startedAt: 1700000000000,
        latencyMs: 19,
        httpStatus: 200,
        wireBase64: 'AA==',
        requestWireBase64: 'AA==',
        purpose,
        ...(ecsSubnet ? { ecsSubnet } : {}),
        packet: {
          id: 1,
          flags: {
            qr: true,
            opcode: 0,
            aa: false,
            tc: false,
            rd: true,
            ra: true,
            z: 0,
            ad: true,
            cd: false,
            rcode: 0,
          },
          questions: [{ name: qname, type: qtype, typeName: qtypeName, qclass: 1 }],
          answers: [],
          authorities: [],
          additionals: [],
          wireSize: 96,
        },
      });

      const qCf = makeMiniLog(
        'q-52-cf',
        'https://1.1.1.1/dns-query',
        'edge.example.org.',
        1,
        'A',
        'Consensus probe (1.1.1.1 A)'
      );
      const qProtective = makeMiniLog(
        'q-52-prot',
        'https://protective.joindns4.eu/dns-query',
        'edge.example.org.',
        1,
        'A',
        'Consensus probe (protective.joindns4.eu A)'
      );
      const qEcsV4 = makeMiniLog(
        'q-52-ecs-v4',
        'https://8.8.8.8/dns-query',
        'edge.example.org.',
        1,
        'A',
        'ECS regional probe (US-East A 71.252.0.0/24)',
        '71.252.0.0/24'
      );
      const qEcsV6 = makeMiniLog(
        'q-52-ecs-v6',
        'https://8.8.8.8/dns-query',
        'edge.example.org.',
        28,
        'AAAA',
        'ECS regional probe (US-East AAAA 2600:4040::/56)',
        '2600:4040::/56'
      );
      const qCaa = makeMiniLog(
        'q-52-caa',
        'https://1.1.1.1/dns-query',
        'edge.example.org.',
        257,
        'CAA',
        'CAA policy check (edge.example.org. CAA)'
      );
      const qTlsa = makeMiniLog(
        'q-52-tlsa',
        'https://1.1.1.1/dns-query',
        '_443._tcp.edge.example.org.',
        52,
        'TLSA',
        'Web DANE check (_443._tcp.edge.example.org. TLSA)'
      );

      const consensusSnap: AnalysisSnapshot = {
        ...ipv6FixtureForMobileTest(),
        id: 'snap-mobile-consensus-52',
        mode: 'consensus',
        targetName: 'edge.example.org.',
        displayDomain: 'edge.example.org',
        queries: [qCf, qProtective, qEcsV4, qEcsV6],
        consensusAnalysis: {
          targetDomain: 'edge.example.org.',
          displayDomain: 'edge.example.org',
          soaZone: 'example.org.',
          reachableCount: 2,
          unfilteredResolvedCount: 1,
          protectiveBlockedResolvers: ['protective.joindns4.eu'],
          dnssecBogusResolvers: [],
          upstreamErrorResolvers: [],
          adBitConsensus: 'mixed-ad',
          rcodeConsensus: 'protective-filtered',
          answerConsensus: 'protective-sinkhole',
          soaSerialConsensus: 'synchronized',
          uniqueSoaSerials: [{ serial: 2026122001, resolvers: ['1.1.1.1'] }],
          keyTagConsensus: 'synchronized',
          edeHighlights: [
            {
              resolverLabel: 'protective.joindns4.eu',
              infoCode: 15,
              name: 'Blocked',
              category: 'policy-blocked',
              extraText: 'Filtered by DNS4EU threat feed',
            },
          ],
          overallVerdict: 'protective-blocked',
          summary: '1 protective resolver filtered edge.example.org.',
          resolvers: [
            {
              endpoint: 'https://1.1.1.1/dns-query',
              shortLabel: '1.1.1.1',
              provider: 'Cloudflare',
              role: 'unfiltered',
              reachable: true,
              latencyMs: 14,
              rcode: 0,
              rcodeName: 'NOERROR',
              adBit: true,
              ipv4Answers: ['198.51.100.10'],
              ipv6Answers: ['2001:db8::10'],
              cnameChain: ['cdn.edge.example.org.'],
              soaSerial: 2026122001,
              soaZone: 'example.org.',
              dsKeyTags: [2371],
              dnskeyKeyTags: [2371, 34505],
              ede: [],
              nsid: { rawHex: '6672613031', byteLength: 5, ascii: 'fra01', display: 'fra01' },
              dohPaddingStatus: 'padded-468',
              padding: {
                byteLength: 200,
                allZeroBytes: true,
                packetWireSize: 468,
                alignedTo468: true,
                alignedTo128: false,
              },
              isSinkholed: false,
              classification: 'resolved-secure',
              summary: 'Resolved with AD=1',
            },
            {
              endpoint: 'https://protective.joindns4.eu/dns-query',
              shortLabel: 'protective.joindns4.eu',
              provider: 'DNS4EU Protective',
              role: 'protective',
              reachable: true,
              latencyMs: 22,
              rcode: 0,
              rcodeName: 'NOERROR',
              adBit: false,
              ipv4Answers: ['0.0.0.0'],
              ipv6Answers: [],
              cnameChain: [],
              soaSerial: undefined,
              dsKeyTags: [],
              dnskeyKeyTags: [],
              ede: [{ infoCode: 15, name: 'Blocked', extraText: 'Filtered by DNS4EU threat feed' }],
              isSinkholed: true,
              classification: 'policy-blocked',
              summary: 'Blocked by protective policy',
            },
          ],
          ecsGeo: {
            ecsEndpoint: 'https://8.8.8.8/dns-query',
            ecsEndpointLabel: 'Google 8.8.8.8',
            ecsSupportedByResolver: true,
            steeringModel: 'geodns-ip',
            uniqueIpv4PoolCount: 1,
            uniqueIpv6PoolCount: 1,
            uniqueCnameTargets: ['iad.cdn.example.org.'],
            ipv4ScopeRange: { min: 24, max: 24 },
            ipv6ScopeRange: { min: 56, max: 56 },
            optOutHonored: true,
            cacheBustingRegions: [],
            anomalyRegions: [],
            summary: 'GeoDNS regional steering active.',
            regions: [
              {
                regionId: 'us-east',
                regionLabel: 'US-East',
                locationHint: 'Ashburn, VA · Verizon',
                isPrivacyOptOut: false,
                asns: [{ asn: 13335, asName: 'CLOUDFLARENET', country: 'US' }],
                bgpPrefixes: ['198.51.100.0/24'],
                countries: ['US'],
                rpkiStatus: 'valid',
                ipv4: {
                  qtype: 'A',
                  querySubnet: '71.252.0.0/24',
                  sourcePrefixLength: 24,
                  reachable: true,
                  latencyMs: 18,
                  rcode: 0,
                  rcodeName: 'NOERROR',
                  adBit: true,
                  responseEcs: {
                    family: 1,
                    familyName: 'IPv4',
                    sourcePrefixLength: 24,
                    scopePrefixLength: 24,
                    address: '71.252.0.0',
                    rawAddressHex: '47fc00',
                    addressByteLength: 3,
                    presentation: '71.252.0.0/24/24',
                  },
                  cnameChain: ['iad.cdn.example.org.'],
                  terminalOwner: 'iad.cdn.example.org.',
                  answers: ['198.51.100.10'],
                  minTtl: 60,
                  ede: [],
                  isDanglingCname: false,
                  isCacheBustingScope: false,
                  hasWireAnomaly: false,
                  wireAnomalyNotes: [],
                },
                ipv6: {
                  qtype: 'AAAA',
                  querySubnet: '2600:4040::/56',
                  sourcePrefixLength: 56,
                  reachable: true,
                  latencyMs: 21,
                  rcode: 0,
                  rcodeName: 'NOERROR',
                  adBit: true,
                  responseEcs: {
                    family: 2,
                    familyName: 'IPv6',
                    sourcePrefixLength: 56,
                    scopePrefixLength: 56,
                    address: '2600:4040::',
                    rawAddressHex: '26004040000000',
                    addressByteLength: 7,
                    presentation: '2600:4040::/56/56',
                  },
                  cnameChain: ['iad.cdn.example.org.'],
                  terminalOwner: 'iad.cdn.example.org.',
                  answers: ['2001:db8::10'],
                  minTtl: 60,
                  ede: [],
                  isDanglingCname: false,
                  isCacheBustingScope: false,
                  hasWireAnomaly: false,
                  wireAnomalyNotes: [],
                },
              },
            ],
          },
        },
      };

      const webSnap: AnalysisSnapshot = {
        ...ipv6FixtureForMobileTest(),
        id: 'snap-mobile-web-ct-52',
        mode: 'web',
        targetName: 'edge.example.org.',
        displayDomain: 'edge.example.org',
        queries: [qCaa, qTlsa],
        webAnalysis: {
          targetDomain: 'edge.example.org.',
          displayDomain: 'edge.example.org',
          cnameChain: [],
          ipv4Addresses: ['198.51.100.10'],
          ipv6Addresses: ['2001:db8::10'],
          addressDnssecStatus: 'secure',
          httpsStatus: 'ech-enabled',
          httpsDnssecStatus: 'secure',
          httpsRecords: [],
          svcbRecords: [],
          supportsHttp3: true,
          supportsHttp2: true,
          echEnabled: true,
          echPublicNames: ['cloudflare-ech.com'],
          ipHintStatus: 'not-used',
          httpsSummary: 'HTTPS + ECH active.',
          caa: {
            status: 'enforced',
            effectiveOwner: 'edge.example.org.',
            dnssecStatus: 'secure',
            hops: [
              {
                name: 'edge.example.org.',
                displayName: 'edge.example.org',
                depth: 0,
                dnssecStatus: 'secure',
                records: [
                  {
                    ownerName: 'edge.example.org.',
                    flags: 0,
                    critical: false,
                    tag: 'issue',
                    rawValue: 'letsencrypt.org',
                    caDomain: 'letsencrypt.org',
                    parameters: [],
                    recognizedTag: true,
                    valid: true,
                    issues: [],
                  },
                ],
                isEffectivePolicySource: true,
              },
            ],
            issueCas: ['letsencrypt.org'],
            issuewildCas: [],
            iodefUris: [],
            hasAcmeAccountBinding: false,
            hasCriticalUnknownTag: false,
            issues: [],
            summary: 'CAA restricts issuance to letsencrypt.org.',
          },
          webDane: {
            qname: '_443._tcp.edge.example.org.',
            resolvedOwner: '_443._tcp.edge.example.org.',
            cnameChain: [],
            status: 'dane-valid',
            dnssecStatus: 'secure',
            records: [],
            rolloverReady: true,
            summary: 'DANE TLSA active.',
          },
          sshfp: {
            present: false,
            status: 'not-deployed',
            dnssecStatus: 'secure',
            records: [],
            summary: 'No SSHFP.',
          },
          ctAnalysis: {
            status: 'caa-compliant',
            source: 'crt.sh',
            queriedDomain: 'edge.example.org',
            totalEntries: 2,
            activeCertCount: 2,
            expiredCertCount: 0,
            mismatchedActiveCertCount: 0,
            tlsaMatchedCertCount: 1,
            discoveredSubdomains: ['api.edge.example.org'],
            summary: '2 active CT certificates match CAA policy.',
            issuers: [
              {
                friendlyName: "Let's Encrypt E5",
                mappedCaaDomains: ['letsencrypt.org'],
                activeCertCount: 2,
                wildcardCertCount: 0,
                latestNotBefore: '2026-11-01T00:00:00Z',
                caaAuthorized: true,
                authorizedForIssue: true,
                authorizedForWildcard: false,
              },
            ],
            certificates: [
              {
                id: 'ct-52-1',
                dnsNames: ['edge.example.org', 'api.edge.example.org'],
                hasWildcardForTarget: false,
                coversTargetDirectly: true,
                issuerFriendlyName: "Let's Encrypt E5",
                issuerDn: "C=US, O=Let's Encrypt, CN=E5",
                mappedCaaDomains: ['letsencrypt.org'],
                notBefore: '2026-11-01T00:00:00Z',
                notAfter: '2027-01-30T23:59:59Z',
                isExpired: false,
                revoked: false,
                caaAuthorized: 'authorized',
                caaNote: 'Authorized by issue "letsencrypt.org"',
                matchesTlsa: true,
                matchedTlsaSummary: 'Matches DANE-EE 3 1 1 SPKI SHA-256',
              },
              {
                id: 'ct-52-2',
                dnsNames: ['legacy-very-long-service-endpoint-hostname.edge.example.org'],
                hasWildcardForTarget: false,
                coversTargetDirectly: false,
                issuerFriendlyName: 'DigiCert TLS Hybrid ECC SHA384 2020 CA1',
                issuerDn: 'C=US, O=DigiCert Inc, CN=DigiCert TLS Hybrid ECC SHA384 2020 CA1',
                mappedCaaDomains: ['digicert.com'],
                notBefore: '2026-10-15T00:00:00Z',
                notAfter: '2027-10-15T23:59:59Z',
                isExpired: false,
                revoked: false,
                caaAuthorized: 'unauthorized-ca',
                caaNote: 'digicert.com is not listed in CAA issue tags',
                matchesTlsa: false,
              },
            ],
          },
        },
      };

      const { JSDOM } = (await import('jsdom' as string)) as {
        JSDOM: new (markup?: string, opts?: { url?: string }) => {
          window: Window & typeof globalThis;
        };
      };
      const dom = new JSDOM('<!doctype html><html><body><div id="root"></div></body></html>', {
        url: 'https://digdeep.test/',
      });
      const prevWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
      const prevDocument = Object.getOwnPropertyDescriptor(globalThis, 'document');
      Object.defineProperty(globalThis, 'window', { value: dom.window, configurable: true });
      Object.defineProperty(globalThis, 'document', {
        value: dom.window.document,
        configurable: true,
      });
      (globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT =
        true;

      try {
        const { act } = await import('react');
        const { createRoot } = await import('react-dom/client');
        const container = dom.window.document.getElementById('root')!;
        const root = createRoot(container);

        const wireCalls: Array<{ queryId: string; mode?: string }> = [];

        // 1. ConsensusView: Multi-Resolver DoH Matrix + 7-Region ECS Geo-Steering mobile cards & Cards/Table toggles
        await act(async () => {
          root.render(
            <ConsensusView
              snapshot={consensusSnap}
              onOpenChainGraph={() => {}}
              onOpenWireResponses={() => {}}
              onInspectWireQuery={(queryId, mode) => wireCalls.push({ queryId, mode })}
            />
          );
        });

        const resolverCardsWrap = container.querySelector(
          '[data-testid="consensus-matrix-mobile-cards"]'
        ) as HTMLDivElement;
        const resolverTableWrap = container.querySelector(
          '[data-testid="consensus-matrix-desktop-table"]'
        ) as HTMLDivElement;
        expect(resolverCardsWrap.className).toContain('md:hidden');
        expect(resolverTableWrap.className).toContain('hidden md:block');

        const resolverCards = container.querySelectorAll(
          '[data-testid="consensus-resolver-mobile-card"]'
        );
        expect(resolverCards.length).toBe(2);
        expect(resolverCards[0]!.textContent).toContain('1.1.1.1');
        expect(resolverCards[0]!.textContent).toContain('PoP: fra01');
        expect(resolverCards[0]!.textContent).toContain('PAD 468B ✓');
        expect(resolverCards[0]!.textContent).toContain('2026122001');
        expect(resolverCards[1]!.textContent).toContain('EDE 15: Blocked');
        expect(resolverCards[1]!.textContent).toContain('Filtered by DNS4EU threat feed');

        // Tap 1-tap Wire & Hex buttons inside mobile resolver card
        const mobileWireBtn = resolverCards[0]!.querySelector(
          '[data-testid="consensus-mobile-wire-btn"]'
        ) as HTMLButtonElement;
        const mobileHexBtn = resolverCards[0]!.querySelector(
          '[data-testid="consensus-mobile-hex-btn"]'
        ) as HTMLButtonElement;
        await act(async () => {
          mobileWireBtn.click();
          mobileHexBtn.click();
        });
        expect(wireCalls).toEqual([
          { queryId: 'q-52-cf', mode: 'dig' },
          { queryId: 'q-52-cf', mode: 'hex-resp' },
        ]);

        // Switch Multi-Resolver mobile toggle to Table -> table shown, cards hidden; switch back -> cards shown
        const resolverTableBtn = container.querySelector(
          '[data-testid="consensus-matrix-view-table"]'
        ) as HTMLButtonElement;
        const resolverCardsBtn = container.querySelector(
          '[data-testid="consensus-matrix-view-cards"]'
        ) as HTMLButtonElement;
        await act(async () => {
          resolverTableBtn.click();
        });
        expect(resolverCardsWrap.className).toBe('hidden');
        expect(resolverTableWrap.className).toContain('block overflow-x-auto');
        await act(async () => {
          resolverCardsBtn.click();
        });
        expect(resolverCardsWrap.className).toContain('md:hidden');

        // Verify ECS Geo-Steering mobile cards & 1-tap v4/v6/Hex wire buttons + Cards/Table toggle
        const ecsCardsWrap = container.querySelector(
          '[data-testid="ecs-matrix-mobile-cards"]'
        ) as HTMLDivElement;
        const ecsTableWrap = container.querySelector(
          '[data-testid="ecs-matrix-desktop-table"]'
        ) as HTMLDivElement;
        expect(ecsCardsWrap.className).toContain('md:hidden');
        expect(ecsTableWrap.className).toContain('hidden md:block');

        const ecsCard = container.querySelector(
          '[data-testid="ecs-region-mobile-card"]'
        ) as HTMLDivElement;
        expect(ecsCard.textContent).toContain('US-East');
        expect(ecsCard.textContent).toContain('AS13335');
        expect(ecsCard.textContent).toContain('ROA VALID');
        expect(ecsCard.textContent).toContain('SRC /24 → SCOPE /24');

        wireCalls.length = 0;
        await act(async () => {
          (ecsCard.querySelector('[data-testid="ecs-mobile-wire-v4-btn"]') as HTMLButtonElement).click();
          (ecsCard.querySelector('[data-testid="ecs-mobile-wire-v6-btn"]') as HTMLButtonElement).click();
          (ecsCard.querySelector('[data-testid="ecs-mobile-hex-btn"]') as HTMLButtonElement).click();
        });
        expect(wireCalls).toEqual([
          { queryId: 'q-52-ecs-v4', mode: 'dig' },
          { queryId: 'q-52-ecs-v6', mode: 'dig' },
          { queryId: 'q-52-ecs-v4', mode: 'hex-resp' },
        ]);

        await act(async () => {
          (container.querySelector('[data-testid="ecs-matrix-view-table"]') as HTMLButtonElement).click();
        });
        expect(ecsCardsWrap.className).toBe('hidden');
        expect(ecsTableWrap.className).toContain('block overflow-x-auto');

        // 2. WebAnalysisView: CT Log Certificates mobile stacked cards, 1-tap TLSA/CAA Wire & Hex, and Cards/Table toggle
        wireCalls.length = 0;
        await act(async () => {
          root.render(
            <WebAnalysisView
              snapshot={webSnap}
              onJumpToGraphTarget={() => {}}
              onOpenChainGraph={() => {}}
              onInspectWireQuery={(queryId, mode) => wireCalls.push({ queryId, mode })}
            />
          );
        });

        const ctCardsWrap = container.querySelector(
          '[data-testid="ct-certs-mobile-cards"]'
        ) as HTMLDivElement;
        const ctTableWrap = container.querySelector(
          '[data-testid="ct-certs-desktop-table"]'
        ) as HTMLDivElement;
        expect(ctCardsWrap.className).toContain('md:hidden');
        expect(ctTableWrap.className).toContain('hidden md:block');

        const ctCards = container.querySelectorAll('[data-testid="ct-cert-mobile-card"]');
        expect(ctCards.length).toBe(2);
        expect(ctCards[0]!.textContent).toContain("Let's Encrypt E5");
        expect(ctCards[0]!.textContent).toContain('Matches _443._tcp TLSA ✓');
        expect(ctCards[0]!.textContent).toContain('CAA AUTHORIZED ✓');
        expect(ctCards[0]!.textContent).toContain('TLSA Wire');
        expect(ctCards[1]!.textContent).toContain('UNAUTHORIZED CA');
        expect(ctCards[1]!.textContent).toContain('CAA Wire');

        await act(async () => {
          (ctCards[0]!.querySelector('[data-testid="ct-mobile-wire-btn"]') as HTMLButtonElement).click();
          (ctCards[1]!.querySelector('[data-testid="ct-mobile-hex-btn"]') as HTMLButtonElement).click();
        });
        expect(wireCalls).toEqual([
          { queryId: 'q-52-tlsa', mode: 'dig' },
          { queryId: 'q-52-caa', mode: 'hex-resp' },
        ]);

        await act(async () => {
          (container.querySelector('[data-testid="ct-certs-view-table"]') as HTMLButtonElement).click();
        });
        expect(ctCardsWrap.className).toBe('hidden');
        expect(ctTableWrap.className).toContain('block overflow-x-auto');

        await act(async () => {
          root.unmount();
        });
      } finally {
        if (prevDocument) {
          Object.defineProperty(globalThis, 'document', prevDocument);
        } else {
          delete (globalThis as { document?: unknown }).document;
        }
        if (prevWindow) Object.defineProperty(globalThis, 'window', prevWindow);
      }
    }
  );
});

function chainGraphSpotlightFixture(): AnalysisSnapshot {
  const makeRrsig = (
    id: string,
    signerName: string,
    keyTag: number,
    typeCovered: number,
    typeCoveredName: string
  ) => ({
    id,
    rrsig: {
      kind: 'RRSIG' as const,
      typeCovered,
      typeCoveredName,
      algorithm: 13,
      labels: signerName === '.' ? 0 : signerName.split('.').filter(Boolean).length,
      originalTtl: 3600,
      expiration: 1893456000,
      inception: 1700000000,
      keyTag,
      signerName,
      signatureBase64: 'AA==',
      signedHeaderBase64: 'AA==',
    },
    rrsigTtl: 3600,
    signerKeyTag: keyTag,
    signerFound: true,
    cryptoValid: true,
    timeValid: true,
    notYetValid: false,
    expired: false,
    remainingSeconds: 864000,
    wildcardSynthesized: false,
    ttlMismatch: false,
    status: 'secure' as const,
    reason: 'Verified',
  });

  const makeKey = (
    id: string,
    zone: string,
    keyTag: number,
    role: 'trust-anchor' | 'ksk' | 'zsk' | 'csk' | 'standby',
    isSep: boolean
  ) => ({
    id,
    zone,
    keyTag,
    flags: isSep ? 257 : 256,
    algorithm: 13,
    protocol: 3,
    keySizeInfo: 'ECDSA P-256',
    publicKeyBase64: 'AA==',
    isSep,
    isZoneKey: true,
    isRevoked: false,
    role,
    signsTypes: role === 'standby' ? [] : ['DNSKEY'],
    matchedByParentDs: isSep && role !== 'standby',
    status: 'secure' as const,
    statusReason: 'Valid key',
  });

  const makeRecord = (name: string, type: number, typeName: string, rdataText: string) => ({
    name,
    type,
    typeName,
    rrclass: 1,
    ttl: 300,
    rdataBase64: '',
    canonicalRdataBase64: '',
    rdataText,
    parsed: { kind: 'GENERIC' as const, target: rdataText },
    section: 'answer' as const,
  });

  return {
    id: 'snap-chain-spotlight-40',
    version: 18,
    targetName: 'www.iana.org.',
    displayDomain: 'www.iana.org',
    queryTypes: ['A'],
    dohEndpoint: 'https://1.1.1.1/dns-query',
    capturedAt: 1700000000000,
    validatedAt: 1700000000000,
    durationMs: 38,
    overallStatus: 'secure',
    overallSummary: 'Signed cross-zone CNAME chain verified.',
    zones: [
      {
        zoneName: '.',
        parentZone: null,
        depth: 0,
        status: 'secure',
        statusReason: 'Anchored at IANA Root KSK',
        nsecMode: 'NSEC',
        dnskeys: [
          makeKey('key-root-20326', '.', 20326, 'trust-anchor', true),
          makeKey('key-root-38696', '.', 38696, 'standby', true),
          makeKey('key-root-61050', '.', 61050, 'zsk', false),
        ],
        dsVerifications: [],
        trustAnchorMatches: [
          {
            anchorId: 'root-20326',
            label: 'IANA Root KSK-2017',
            keyTag: 20326,
            matched: true,
            expectedDigestHex: 'E06D',
          },
        ],
        rrsets: [
          {
            id: 'rr-root-dnskey',
            zone: '.',
            name: '.',
            type: 48,
            typeName: 'DNSKEY',
            ttl: 86400,
            section: 'answer',
            records: [makeRecord('.', 48, 'DNSKEY', '257 3 8 ...')],
            rrsigs: [makeRrsig('sig-root-dnskey', '.', 20326, 48, 'DNSKEY')],
            isQueryTarget: false,
            status: 'secure',
            statusReason: 'Signed by #20326',
          },
          {
            id: 'rr-ds-org',
            zone: '.',
            name: 'org.',
            type: 43,
            typeName: 'DS',
            ttl: 86400,
            section: 'authority',
            records: [makeRecord('org.', 43, 'DS', '26974 8 2 ABCD')],
            rrsigs: [makeRrsig('sig-ds-org', '.', 61050, 43, 'DS')],
            isQueryTarget: false,
            status: 'secure',
            statusReason: 'Signed by #61050',
          },
        ],
        negativeNodes: [],
        nameservers: [],
      },
      {
        zoneName: 'org.',
        parentZone: '.',
        depth: 1,
        status: 'secure',
        statusReason: 'Signed',
        nsecMode: 'NSEC3',
        parentDsRrsetId: 'rr-ds-org',
        dnskeys: [
          makeKey('key-org-26974', 'org.', 26974, 'ksk', true),
          makeKey('key-org-11111', 'org.', 11111, 'zsk', false),
        ],
        dsVerifications: [
          {
            id: 'ds-org.-26974',
            ds: { kind: 'DS', keyTag: 26974, algorithm: 13, digestType: 2, digestHex: 'ABCD' },
            dsTtl: 86400,
            matchedKeyTag: 26974,
            targetKeyFound: true,
            digestValid: true,
            status: 'secure',
            reason: 'Matches #26974',
          },
        ],
        trustAnchorMatches: [],
        rrsets: [
          {
            id: 'rr-org-dnskey',
            zone: 'org.',
            name: 'org.',
            type: 48,
            typeName: 'DNSKEY',
            ttl: 3600,
            section: 'answer',
            records: [makeRecord('org.', 48, 'DNSKEY', '257 3 13 ...')],
            rrsigs: [makeRrsig('sig-org-dnskey', 'org.', 26974, 48, 'DNSKEY')],
            isQueryTarget: false,
            status: 'secure',
            statusReason: 'Signed',
          },
          {
            id: 'rr-org-soa',
            zone: 'org.',
            name: 'org.',
            type: 6,
            typeName: 'SOA',
            ttl: 900,
            section: 'authority',
            records: [makeRecord('org.', 6, 'SOA', 'a0.org.afilias-nst.info. ...')],
            rrsigs: [makeRrsig('sig-org-soa', 'org.', 11111, 6, 'SOA')],
            isQueryTarget: false,
            status: 'secure',
            statusReason: 'Signed',
          },
          {
            id: 'rr-ds-iana',
            zone: 'org.',
            name: 'iana.org.',
            type: 43,
            typeName: 'DS',
            ttl: 3600,
            section: 'authority',
            records: [makeRecord('iana.org.', 43, 'DS', '30001 13 2 1111')],
            rrsigs: [makeRrsig('sig-ds-iana', 'org.', 11111, 43, 'DS')],
            isQueryTarget: false,
            status: 'secure',
            statusReason: 'Signed',
          },
          {
            id: 'rr-ds-icann',
            zone: 'org.',
            name: 'icann.org.',
            type: 43,
            typeName: 'DS',
            ttl: 3600,
            section: 'authority',
            records: [makeRecord('icann.org.', 43, 'DS', '40001 13 2 2222')],
            rrsigs: [makeRrsig('sig-ds-icann', 'org.', 11111, 43, 'DS')],
            isQueryTarget: false,
            status: 'secure',
            statusReason: 'Signed',
          },
        ],
        negativeNodes: [],
        nameservers: [],
      },
      {
        zoneName: 'iana.org.',
        parentZone: 'org.',
        depth: 2,
        status: 'secure',
        statusReason: 'Signed',
        nsecMode: 'NSEC',
        parentDsRrsetId: 'rr-ds-iana',
        dnskeys: [makeKey('key-iana-30001', 'iana.org.', 30001, 'csk', true)],
        dsVerifications: [
          {
            id: 'ds-iana.org.-30001',
            ds: { kind: 'DS', keyTag: 30001, algorithm: 13, digestType: 2, digestHex: '1111' },
            dsTtl: 3600,
            matchedKeyTag: 30001,
            targetKeyFound: true,
            digestValid: true,
            status: 'secure',
            reason: 'Matches #30001',
          },
        ],
        trustAnchorMatches: [],
        rrsets: [
          {
            id: 'rr-iana-dnskey',
            zone: 'iana.org.',
            name: 'iana.org.',
            type: 48,
            typeName: 'DNSKEY',
            ttl: 3600,
            section: 'answer',
            records: [makeRecord('iana.org.', 48, 'DNSKEY', '257 3 13 ...')],
            rrsigs: [makeRrsig('sig-iana-dnskey', 'iana.org.', 30001, 48, 'DNSKEY')],
            isQueryTarget: false,
            status: 'secure',
            statusReason: 'Signed',
          },
          {
            id: 'rr-iana-cname',
            zone: 'iana.org.',
            name: 'www.iana.org.',
            type: 5,
            typeName: 'CNAME',
            ttl: 300,
            section: 'answer',
            records: [makeRecord('www.iana.org.', 5, 'CNAME', 'vip.icann.org.')],
            rrsigs: [makeRrsig('sig-iana-cname', 'iana.org.', 30001, 5, 'CNAME')],
            isQueryTarget: true,
            status: 'secure',
            statusReason: 'Signed',
          },
        ],
        negativeNodes: [],
        nameservers: [],
      },
      {
        zoneName: 'icann.org.',
        parentZone: 'org.',
        depth: 2,
        status: 'secure',
        statusReason: 'Signed',
        nsecMode: 'NSEC',
        parentDsRrsetId: 'rr-ds-icann',
        dnskeys: [makeKey('key-icann-40001', 'icann.org.', 40001, 'csk', true)],
        dsVerifications: [
          {
            id: 'ds-icann.org.-40001',
            ds: { kind: 'DS', keyTag: 40001, algorithm: 13, digestType: 2, digestHex: '2222' },
            dsTtl: 3600,
            matchedKeyTag: 40001,
            targetKeyFound: true,
            digestValid: true,
            status: 'secure',
            reason: 'Matches #40001',
          },
        ],
        trustAnchorMatches: [],
        rrsets: [
          {
            id: 'rr-icann-dnskey',
            zone: 'icann.org.',
            name: 'icann.org.',
            type: 48,
            typeName: 'DNSKEY',
            ttl: 3600,
            section: 'answer',
            records: [makeRecord('icann.org.', 48, 'DNSKEY', '257 3 13 ...')],
            rrsigs: [makeRrsig('sig-icann-dnskey', 'icann.org.', 40001, 48, 'DNSKEY')],
            isQueryTarget: false,
            status: 'secure',
            statusReason: 'Signed',
          },
          {
            id: 'rr-icann-a',
            zone: 'icann.org.',
            name: 'vip.icann.org.',
            type: 1,
            typeName: 'A',
            ttl: 300,
            section: 'answer',
            records: [makeRecord('vip.icann.org.', 1, 'A', '192.0.43.8')],
            rrsigs: [makeRrsig('sig-icann-a', 'icann.org.', 40001, 1, 'A')],
            isQueryTarget: true,
            status: 'secure',
            statusReason: 'Signed',
          },
          {
            id: 'rr-icann-soa',
            zone: 'icann.org.',
            name: 'icann.org.',
            type: 6,
            typeName: 'SOA',
            ttl: 3600,
            section: 'authority',
            records: [makeRecord('icann.org.', 6, 'SOA', 'sns.dns.icann.org. ...')],
            rrsigs: [makeRrsig('sig-icann-soa', 'icann.org.', 40001, 6, 'SOA')],
            isQueryTarget: false,
            status: 'secure',
            statusReason: 'Signed',
          },
        ],
        negativeNodes: [],
        nameservers: [],
      },
    ],
    cnameEdges: [
      {
        id: 'cname-www-iana-to-vip-icann',
        fromRrsetId: 'rr-iana-cname',
        fromName: 'www.iana.org.',
        toName: 'vip.icann.org.',
        toRrsetId: 'rr-icann-a',
        qtypeName: 'A',
      },
    ],
    findings: [],
    queries: [],
    trustAnchorsUsed: [],
  };
}

function ipv6FixtureForMobileTest(): AnalysisSnapshot {
  return {
    id: 'snap-mobile-ip-45',
    version: 18,
    targetName: 'example.org.',
    displayDomain: 'example.org',
    queryTypes: ['A'],
    dohEndpoint: 'https://1.1.1.1/dns-query',
    capturedAt: 1700000000000,
    validatedAt: 1700000000000,
    durationMs: 42,
    overallStatus: 'secure',
    overallSummary: 'Chain of trust verified.',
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
        nameservers: [
          {
            hostname: 'ns1.example.org.',
            ipv4: ['192.0.2.53'],
            ipv6: [],
            status: 'ok',
            addressStack: 'ipv4-only',
          },
        ],
      },
    ],
    cnameEdges: [],
    findings: [],
    queries: [],
    trustAnchorsUsed: [],
  };
}
