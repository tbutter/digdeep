import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { AuditPanel } from '../../components/AuditPanel';
import { ChainGraphView } from '../../components/ChainGraphView';
import { parseHostnameToken } from '../../components/HostnameBadge';
import { ReverseDnsCard } from '../../components/ReverseDnsCard';
import { ZonesPanel } from '../../components/ZonesPanel';
import {
  buildChainGraph,
  buildZoneBreadcrumbs,
  computeTrustLineage,
} from '../../graph/layout';
import { evaluateSnapshotFromLogs } from '../analyzer';
import { RR_TYPES, type TrustAnchor } from '../constants';
import { computeDsDigest } from '../crypto';
import {
  computeDnameSubstitution,
  findBestMatchingDnameInRecords,
  isStrictSubdomainOf,
  measureDnsWireName,
} from '../dname';
import {
  bytesToBase64,
  compareBytes,
  computeKeyTag,
  concatBytes,
  countDnsLabels,
  hexToBytes,
  normalizeFqdn,
} from '../encoding';
import { parseReverseIpInput } from '../ipUtils';
import { parseOmniboxInput } from '../omniboxParse';
import { formatSnapshotMarkdownReport } from '../reportExport';
import type { DohQueryLog } from '../types';
import { buildDnsQuery, encodeDnsName, parseDnsPacket } from '../wire';
import { dissectDnsWirePacket } from '../wireDissector';

const FIXED_NOW_SEC = 1_800_000_000;
const FIXED_NOW_MS = FIXED_NOW_SEC * 1000;

interface TestSignedZone {
  zoneName: string;
  keyPair: CryptoKeyPair;
  dnskeyRdata: Uint8Array;
  keyTag: number;
  dsSha256Hex: string;
  dsRdata: Uint8Array;
}

function u16(n: number): Uint8Array {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, n, false);
  return b;
}

function u32(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, false);
  return b;
}

async function createSignedZoneKey(zoneName: string, flags = 257): Promise<TestSignedZone> {
  const normZone = normalizeFqdn(zoneName);
  const keyPair = (await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  )) as CryptoKeyPair;
  const rawPub = new Uint8Array(await crypto.subtle.exportKey('raw', keyPair.publicKey));
  // Strip leading 0x04 uncompressed EC point tag -> 64-byte X||Y per RFC 6605 §4
  const pub64 = rawPub.subarray(1);
  const dnskeyRdata = concatBytes(u16(flags), new Uint8Array([3, 13]), pub64);
  const keyTag = computeKeyTag(dnskeyRdata);
  const dsSha256Hex = (await computeDsDigest(normZone, dnskeyRdata, 2))!;
  const dsRdata = concatBytes(
    u16(keyTag),
    new Uint8Array([13, 2]),
    hexToBytes(dsSha256Hex)
  );
  return {
    zoneName: normZone,
    keyPair,
    dnskeyRdata,
    keyTag,
    dsSha256Hex,
    dsRdata,
  };
}

interface RawWireRr {
  name: string;
  type: number;
  ttl: number;
  rdata: Uint8Array;
  /** Canonical uncompressed lowercased RDATA when `rdata` uses RFC 1035 compression pointers */
  canonicalRdata?: Uint8Array;
}

async function signRrsetRdata(
  signer: TestSignedZone,
  ownerName: string,
  rrtype: number,
  ttl: number,
  canonicalRdatas: Uint8Array[]
): Promise<RawWireRr> {
  const normOwner = normalizeFqdn(ownerName);
  const labels = countDnsLabels(normOwner);
  const signerWire = encodeDnsName(signer.zoneName, true);
  const rrsigHeader = concatBytes(
    u16(rrtype),
    new Uint8Array([13, labels]),
    u32(ttl),
    u32(FIXED_NOW_SEC + 86_400 * 14), // expiration (+14d)
    u32(FIXED_NOW_SEC - 3600), // inception (-1h)
    u16(signer.keyTag),
    signerWire
  );

  const ownerWire = encodeDnsName(normOwner, true);
  const sortedRdatas = [...canonicalRdatas].sort(compareBytes);
  const rrChunks = sortedRdatas.map((rd) =>
    concatBytes(ownerWire, u16(rrtype), u16(1), u32(ttl), u16(rd.byteLength), rd)
  );
  const signedData = concatBytes(rrsigHeader, ...rrChunks);
  const sigBuf = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    signer.keyPair.privateKey,
    signedData as BufferSource
  );
  const rrsigRdata = concatBytes(rrsigHeader, new Uint8Array(sigBuf));
  return {
    name: normOwner,
    type: RR_TYPES.RRSIG,
    ttl,
    rdata: rrsigRdata,
  };
}

function encodeSoaRdata(zoneName: string, serial = 2026122001): Uint8Array {
  return concatBytes(
    encodeDnsName(`ns1.${normalizeFqdn(zoneName)}`, true),
    encodeDnsName(`hostmaster.${normalizeFqdn(zoneName)}`, true),
    u32(serial),
    u32(7200),
    u32(1800),
    u32(1209600),
    u32(300)
  );
}

function encodeNsecRdata(nextDomain: string, types: number[]): Uint8Array {
  const uniqueSorted = Array.from(new Set(types)).sort((a, b) => a - b);
  const windows = new Map<number, Uint8Array>();
  for (const t of uniqueSorted) {
    const win = (t >> 8) & 0xff;
    const low = t & 0xff;
    const byteIdx = low >> 3;
    const bitMask = 0x80 >> (low & 7);
    const cur = windows.get(win) ?? new Uint8Array(32);
    cur[byteIdx]! |= bitMask;
    windows.set(win, cur);
  }
  const bitmapChunks: Uint8Array[] = [];
  for (const [win, arr] of Array.from(windows.entries()).sort((a, b) => a[0] - b[0])) {
    let len = 32;
    while (len > 0 && arr[len - 1] === 0) len--;
    if (len > 0) {
      bitmapChunks.push(new Uint8Array([win, len]), arr.subarray(0, len));
    }
  }
  return concatBytes(encodeDnsName(nextDomain, false), ...bitmapChunks);
}

function buildDnsResponseWire(params: {
  qname: string;
  qtype: number;
  rcode?: number;
  ad?: boolean;
  cd?: boolean;
  answers?: RawWireRr[];
  authorities?: RawWireRr[];
}): Uint8Array {
  const {
    qname,
    qtype,
    rcode = 0,
    ad = false,
    cd = true,
    answers = [],
    authorities = [],
  } = params;
  const flagWord =
    0x8000 | // QR=1
    0x0100 | // RD=1
    0x0080 | // RA=1
    (ad ? 0x0020 : 0) |
    (cd ? 0x0010 : 0) |
    (rcode & 0x0f);

  const header = concatBytes(
    u16(0x4242),
    u16(flagWord),
    u16(1),
    u16(answers.length),
    u16(authorities.length),
    u16(0)
  );
  const question = concatBytes(encodeDnsName(qname, false), u16(qtype), u16(1));
  const encodeRr = (rr: RawWireRr) =>
    concatBytes(
      encodeDnsName(rr.name, false),
      u16(rr.type),
      u16(1),
      u32(rr.ttl),
      u16(rr.rdata.byteLength),
      rr.rdata
    );

  return concatBytes(
    header,
    question,
    ...answers.map(encodeRr),
    ...authorities.map(encodeRr)
  );
}

let logCounter = 0;
function makeWireLog(params: {
  qname: string;
  qtype: number;
  qtypeName: string;
  purpose: string;
  wireBytes: Uint8Array;
  cd?: boolean;
}): DohQueryLog {
  logCounter += 1;
  const normQname = normalizeFqdn(params.qname);
  const cd = params.cd ?? true;
  const reqBytes = buildDnsQuery(normQname, params.qtype, { cd, doBit: true });
  return {
    id: `q-dname-${logCounter}`,
    qname: normQname,
    qtype: params.qtype,
    qtypeName: params.qtypeName,
    cd,
    doBit: true,
    endpoint: 'https://1.1.1.1/dns-query',
    startedAt: FIXED_NOW_MS,
    latencyMs: 12,
    httpStatus: 200,
    wireBase64: bytesToBase64(params.wireBytes),
    requestWireBase64: bytesToBase64(reqBytes),
    packet: parseDnsPacket(params.wireBytes),
    purpose: params.purpose,
  };
}

async function buildBaseZoneLogs(
  zone: TestSignedZone,
  parent: TestSignedZone | null,
  delegatedChildren: TestSignedZone[]
): Promise<DohQueryLog[]> {
  const z = zone.zoneName;
  const soaRdata = encodeSoaRdata(z);
  const nsRdata = encodeDnsName(`ns1.${z}`, true);
  const [dnskeySig, soaSig, nsSig] = await Promise.all([
    signRrsetRdata(zone, z, RR_TYPES.DNSKEY, 3600, [zone.dnskeyRdata]),
    signRrsetRdata(zone, z, RR_TYPES.SOA, 3600, [soaRdata]),
    signRrsetRdata(zone, z, RR_TYPES.NS, 3600, [nsRdata]),
  ]);

  const logs: DohQueryLog[] = [
    makeWireLog({
      qname: z,
      qtype: RR_TYPES.DNSKEY,
      qtypeName: 'DNSKEY',
      purpose: `Zone DNSKEY (${z})`,
      wireBytes: buildDnsResponseWire({
        qname: z,
        qtype: RR_TYPES.DNSKEY,
        answers: [{ name: z, type: RR_TYPES.DNSKEY, ttl: 3600, rdata: zone.dnskeyRdata }, dnskeySig],
      }),
    }),
    makeWireLog({
      qname: z,
      qtype: RR_TYPES.SOA,
      qtypeName: 'SOA',
      purpose: `Zone SOA (${z})`,
      wireBytes: buildDnsResponseWire({
        qname: z,
        qtype: RR_TYPES.SOA,
        answers: [{ name: z, type: RR_TYPES.SOA, ttl: 3600, rdata: soaRdata }, soaSig],
      }),
    }),
    makeWireLog({
      qname: z,
      qtype: RR_TYPES.NS,
      qtypeName: 'NS',
      purpose: `Zone NS (${z})`,
      wireBytes: buildDnsResponseWire({
        qname: z,
        qtype: RR_TYPES.NS,
        answers: [{ name: z, type: RR_TYPES.NS, ttl: 3600, rdata: nsRdata }, nsSig],
      }),
    }),
  ];

  if (parent) {
    const dsSig = await signRrsetRdata(parent, z, RR_TYPES.DS, 3600, [zone.dsRdata]);
    logs.push(
      makeWireLog({
        qname: z,
        qtype: RR_TYPES.DS,
        qtypeName: 'DS',
        purpose: `Delegation DS (${z})`,
        wireBytes: buildDnsResponseWire({
          qname: z,
          qtype: RR_TYPES.DS,
          answers: [{ name: z, type: RR_TYPES.DS, ttl: 3600, rdata: zone.dsRdata }, dsSig],
        }),
      })
    );
  }

  void delegatedChildren;
  return logs;
}

function makeRootTrustAnchor(root: TestSignedZone): TrustAnchor {
  return {
    id: `test-root-${root.keyTag}`,
    zone: '.',
    label: `Test Root KSK (#${root.keyTag})`,
    keyTag: root.keyTag,
    algorithm: 13,
    digestType: 2,
    digest: root.dsSha256Hex,
    enabled: true,
    builtin: false,
  };
}

describe('RFC 6672 DNAME Subtree Redirection & RFC 2317 Classless Reverse DNS (#24)', () => {
  it('decodes compressed DNAME wire RDATA, traces compression pointers, and enforces RFC 6672 §2.2 substitution & 255-octet wire limits', () => {
    // 1. Build a raw DNS response where DNAME RDATA uses a 0xC00C compression pointer back to Question QNAME!
    // Header (12B) + Question: "alias.example.org." (offset 12: [5]alias [7]example [3]org [0] -> "example.org." starts at offset 18 = 0x12)
    const header = concatBytes(u16(0x1234), u16(0x8180), u16(1), u16(1), u16(0), u16(0));
    const qnameWire = encodeDnsName('alias.example.org.', false); // 19 bytes (offsets 12..30), "example.org." at offset 18 (0x12)
    const question = concatBytes(qnameWire, u16(RR_TYPES.DNAME), u16(1));
    // Answer owner: pointer 0xC00C ("alias.example.org."); DNAME RDATA: [6]target + pointer 0xC012 ("example.org.") -> "target.example.org."
    const ownerPtr = new Uint8Array([0xc0, 0x0c]);
    const compressedDnameRdata = concatBytes(
      new Uint8Array([6, ...new TextEncoder().encode('target')]),
      new Uint8Array([0xc0, 0x12])
    );
    const answerRr = concatBytes(
      ownerPtr,
      u16(RR_TYPES.DNAME),
      u16(1),
      u32(600),
      u16(compressedDnameRdata.byteLength),
      compressedDnameRdata
    );
    const packetBytes = concatBytes(header, question, answerRr);

    const parsed = parseDnsPacket(packetBytes);
    expect(parsed.answers).toHaveLength(1);
    const dnameRec = parsed.answers[0]!;
    expect(dnameRec.type).toBe(RR_TYPES.DNAME);
    expect(dnameRec.typeName).toBe('DNAME');
    expect(dnameRec.rdataText).toBe('target.example.org.');
    expect(dnameRec.parsed).toEqual({ kind: 'DNAME', target: 'target.example.org.' });
    // RFC 4034 §6.2 canonical RDATA MUST decompress and lowercase the target name
    expect(dnameRec.canonicalRdataBase64).toBe(
      bytesToBase64(encodeDnsName('target.example.org.', true))
    );

    const dissected = dissectDnsWirePacket(packetBytes);
    expect(dissected.parseWarning).toBeUndefined();
    expect(
      dissected.compressionJumps.some((j) => j.fieldLabel.includes('DNAME Target'))
    ).toBe(true);

    // 2. RFC 6672 §2.2 substitution invariants
    expect(isStrictSubdomainOf('sub.example.com.', 'sub.example.com.')).toBe(false);
    expect(isStrictSubdomainOf('a.sub.example.com.', 'sub.example.com.')).toBe(true);
    expect(computeDnameSubstitution('sub.example.com.', 'sub.example.com.', 'target.net.')).toBeNull();

    const multiSub = computeDnameSubstitution(
      'www.api.Sub.Example.COM.',
      'sub.example.com.',
      'Edge.Target.NET.'
    );
    expect(multiSub).not.toBeNull();
    expect(multiSub!.prefixLabels).toEqual(['www', 'api']);
    expect(multiSub!.synthesizedTarget).toBe('www.api.edge.target.net.');
    expect(multiSub!.overflowsWireLimit).toBe(false);

    // Redirecting to root `.`
    const rootSub = computeDnameSubstitution('host.sub.example.com.', 'sub.example.com.', '.');
    expect(rootSub?.synthesizedTarget).toBe('host.');
    expect(rootSub?.wireOctetLength).toBe(6); // [4]host[0] = 6 octets

    // Exact 255-octet wire boundary vs 256-octet YXDOMAIN overflow
    // Target: 3 labels of 63 chars = 3 * 64 = 192 octets; plus 0x00 = 193 octets.
    // Adding prefix of 61 chars -> 1 + 61 + 193 = 255 octets (exact max valid!).
    // Adding prefix of 62 chars -> 1 + 62 + 193 = 256 octets (YXDOMAIN overflow!).
    const label63 = 'a'.repeat(63);
    const longTarget = `${label63}.${label63}.${label63}.`;
    expect(measureDnsWireName(longTarget).wireOctetLength).toBe(193);

    const exact255 = computeDnameSubstitution(
      `${'b'.repeat(61)}.d.example.`,
      'd.example.',
      longTarget
    )!;
    expect(exact255.wireOctetLength).toBe(255);
    expect(exact255.overflowsWireLimit).toBe(false);

    const overflow256 = computeDnameSubstitution(
      `${'b'.repeat(62)}.d.example.`,
      'd.example.',
      longTarget
    )!;
    expect(overflow256.wireOctetLength).toBe(256);
    expect(overflow256.overflowsWireLimit).toBe(true);

    // Closest-ancestor selection when nested DNAMEs exist
    const outerDname = parseDnsPacket(
      buildDnsResponseWire({
        qname: 'x.inner.outer.example.',
        qtype: RR_TYPES.A,
        answers: [
          {
            name: 'outer.example.',
            type: RR_TYPES.DNAME,
            ttl: 300,
            rdata: encodeDnsName('outer-target.net.', false),
          },
          {
            name: 'inner.outer.example.',
            type: RR_TYPES.DNAME,
            ttl: 300,
            rdata: encodeDnsName('inner-target.net.', false),
          },
        ],
      })
    );
    const picked = findBestMatchingDnameInRecords(
      outerDname.answers,
      'x.inner.outer.example.'
    );
    expect(picked?.dnameOwner).toBe('inner.outer.example.');
    expect(picked?.substitution.synthesizedTarget).toBe('x.inner-target.net.');
  });

  it('authenticates unsigned RFC 6672 §5.3 server-synthesized CNAMEs (and implicit DNAME-only hops) via signed RRSIG(DNAME) and rejects forged CNAME targets', async () => {
    const root = await createSignedZoneKey('.');
    const com = await createSignedZoneKey('com.');
    const net = await createSignedZoneKey('net.');
    const exampleCom = await createSignedZoneKey('example.com.');
    const exampleNet = await createSignedZoneKey('example.net.');
    const trustAnchors = [makeRootTrustAnchor(root)];

    const baseLogs = [
      ...(await buildBaseZoneLogs(root, null, [com, net])),
      ...(await buildBaseZoneLogs(com, root, [exampleCom])),
      ...(await buildBaseZoneLogs(net, root, [exampleNet])),
      ...(await buildBaseZoneLogs(exampleCom, com, [])),
      ...(await buildBaseZoneLogs(exampleNet, net, [])),
    ];

    const dnameTargetRdata = encodeDnsName('target.example.net.', true);
    const dnameSig = await signRrsetRdata(
      exampleCom,
      'sub.example.com.',
      RR_TYPES.DNAME,
      600,
      [dnameTargetRdata]
    );

    const aRdata = new Uint8Array([192, 0, 2, 88]);
    const aSig = await signRrsetRdata(
      exampleNet,
      'app.target.example.net.',
      RR_TYPES.A,
      300,
      [aRdata]
    );

    const targetALog = makeWireLog({
      qname: 'app.target.example.net.',
      qtype: RR_TYPES.A,
      qtypeName: 'A',
      purpose: 'CNAME target (app.target.example.net. A)',
      wireBytes: buildDnsResponseWire({
        qname: 'app.target.example.net.',
        qtype: RR_TYPES.A,
        answers: [
          { name: 'app.target.example.net.', type: RR_TYPES.A, ttl: 300, rdata: aRdata },
          aSig,
        ],
      }),
    });

    // Case 1: Signed DNAME + UNSIGNED synthesized CNAME matching RFC 6672 §2.2 substitution -> SECURE!
    const validSynthQueryLog = makeWireLog({
      qname: 'app.sub.example.com.',
      qtype: RR_TYPES.A,
      qtypeName: 'A',
      purpose: 'Target RRset (app.sub.example.com. A)',
      wireBytes: buildDnsResponseWire({
        qname: 'app.sub.example.com.',
        qtype: RR_TYPES.A,
        answers: [
          {
            name: 'sub.example.com.',
            type: RR_TYPES.DNAME,
            ttl: 600,
            rdata: dnameTargetRdata,
          },
          dnameSig,
          // Unsigned server-synthesized CNAME (no RRSIG!)
          {
            name: 'app.sub.example.com.',
            type: RR_TYPES.CNAME,
            ttl: 600,
            rdata: encodeDnsName('app.target.example.net.', false),
          },
        ],
      }),
    });

    const secureSnap = await evaluateSnapshotFromLogs({
      id: 'snap-dname-secure-24',
      targetName: 'app.sub.example.com.',
      queryTypes: ['A'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      capturedAt: FIXED_NOW_MS,
      validatedAt: FIXED_NOW_MS,
      durationMs: 22,
      queries: [...baseLogs, validSynthQueryLog, targetALog],
      trustAnchors,
    });

    expect(secureSnap.overallStatus).toBe('secure');
    expect(secureSnap.findings.some((f) => f.code === 'RRSIG_MISSING')).toBe(false);
    expect(secureSnap.findings.some((f) => f.code === 'DNAME_SUBTREE_REDIRECTION')).toBe(true);
    expect(secureSnap.dnameEdges).toHaveLength(1);
    expect(secureSnap.dnameEdges![0]!.prefixLabels).toEqual(['app']);
    expect(secureSnap.dnameEdges![0]!.synthesizedTarget).toBe('app.target.example.net.');
    expect(secureSnap.dnameEdges![0]!.synthesizedCnameRrsetId).toBeDefined();

    const exComZone = secureSnap.zones.find((z) => z.zoneName === 'example.com.')!;
    const synthCnameRrset = exComZone.rrsets.find(
      (r) => r.name === 'app.sub.example.com.' && r.type === RR_TYPES.CNAME
    )!;
    expect(synthCnameRrset.status).toBe('secure');
    expect(synthCnameRrset.synthesizedFromDname?.dnameOwner).toBe('sub.example.com.');
    expect(synthCnameRrset.statusReason).toContain('RFC 6672 §5.3 server-synthesized CNAME');

    // Exported Markdown report includes RFC 6672 DNAME Subtree Redirection summary
    const mdReport = formatSnapshotMarkdownReport(secureSnap);
    expect(mdReport).toContain('RFC 6672 DNAME Subtree Redirection:');
    expect(mdReport).toContain('*.sub.example.com.');

    // Case 2: Implicit DNAME-only packet (authoritative server omits synthesized CNAME RR) -> still SECURE!
    const implicitDnameOnlyLog = makeWireLog({
      qname: 'app.sub.example.com.',
      qtype: RR_TYPES.A,
      qtypeName: 'A',
      purpose: 'Target RRset (app.sub.example.com. A)',
      wireBytes: buildDnsResponseWire({
        qname: 'app.sub.example.com.',
        qtype: RR_TYPES.A,
        answers: [
          {
            name: 'sub.example.com.',
            type: RR_TYPES.DNAME,
            ttl: 600,
            rdata: dnameTargetRdata,
          },
          dnameSig,
        ],
      }),
    });

    const implicitSnap = await evaluateSnapshotFromLogs({
      id: 'snap-dname-implicit-24',
      targetName: 'app.sub.example.com.',
      queryTypes: ['A'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      capturedAt: FIXED_NOW_MS,
      validatedAt: FIXED_NOW_MS,
      durationMs: 20,
      queries: [...baseLogs, implicitDnameOnlyLog, targetALog],
      trustAnchors,
    });
    expect(implicitSnap.overallStatus).toBe('secure');
    expect(implicitSnap.dnameEdges).toHaveLength(1);
    expect(implicitSnap.dnameEdges![0]!.toRrsetId).toContain('app.target.example.net.-A');

    // Case 3: Forged unsigned synthesized CNAME pointing to wrong target -> BOGUS + DNAME_SYNTHESIS_MISMATCH!
    const forgedSynthLog = makeWireLog({
      qname: 'app.sub.example.com.',
      qtype: RR_TYPES.A,
      qtypeName: 'A',
      purpose: 'Target RRset (app.sub.example.com. A)',
      wireBytes: buildDnsResponseWire({
        qname: 'app.sub.example.com.',
        qtype: RR_TYPES.A,
        answers: [
          {
            name: 'sub.example.com.',
            type: RR_TYPES.DNAME,
            ttl: 600,
            rdata: dnameTargetRdata,
          },
          dnameSig,
          {
            name: 'app.sub.example.com.',
            type: RR_TYPES.CNAME,
            ttl: 600,
            rdata: encodeDnsName('forged.attacker.example.net.', false),
          },
        ],
      }),
    });

    const forgedSnap = await evaluateSnapshotFromLogs({
      id: 'snap-dname-forged-24',
      targetName: 'app.sub.example.com.',
      queryTypes: ['A'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      capturedAt: FIXED_NOW_MS,
      validatedAt: FIXED_NOW_MS,
      durationMs: 18,
      queries: [...baseLogs, forgedSynthLog],
      trustAnchors,
    });
    expect(forgedSnap.overallStatus).toBe('bogus');
    expect(forgedSnap.findings.some((f) => f.code === 'DNAME_SYNTHESIS_MISMATCH')).toBe(true);

    // Case 4: Valid synthesized CNAME whose TTL (3600s) exceeds covering DNAME TTL (600s) -> WARNING + DNAME_SYNTHESIZED_CNAME_TTL
    const excessiveTtlLog = makeWireLog({
      qname: 'app.sub.example.com.',
      qtype: RR_TYPES.A,
      qtypeName: 'A',
      purpose: 'Target RRset (app.sub.example.com. A)',
      wireBytes: buildDnsResponseWire({
        qname: 'app.sub.example.com.',
        qtype: RR_TYPES.A,
        answers: [
          {
            name: 'sub.example.com.',
            type: RR_TYPES.DNAME,
            ttl: 600,
            rdata: dnameTargetRdata,
          },
          dnameSig,
          {
            name: 'app.sub.example.com.',
            type: RR_TYPES.CNAME,
            ttl: 3600,
            rdata: encodeDnsName('app.target.example.net.', false),
          },
        ],
      }),
    });
    const ttlWarnSnap = await evaluateSnapshotFromLogs({
      id: 'snap-dname-ttl-warn-24',
      targetName: 'app.sub.example.com.',
      queryTypes: ['A'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      capturedAt: FIXED_NOW_MS,
      validatedAt: FIXED_NOW_MS,
      durationMs: 18,
      queries: [...baseLogs, excessiveTtlLog, targetALog],
      trustAnchors,
    });
    expect(ttlWarnSnap.overallStatus).toBe('warning');
    expect(ttlWarnSnap.findings.some((f) => f.code === 'DNAME_SYNTHESIZED_CNAME_TTL')).toBe(true);
  });

  it('flags RCODE 6 (YXDOMAIN) > 255-octet DNAME overflows and illegal RFC 6672 §2.4 DNAME + CNAME coexistence', async () => {
    const root = await createSignedZoneKey('.');
    const com = await createSignedZoneKey('com.');
    const exampleCom = await createSignedZoneKey('example.com.');
    const trustAnchors = [makeRootTrustAnchor(root)];

    const baseLogs = [
      ...(await buildBaseZoneLogs(root, null, [com])),
      ...(await buildBaseZoneLogs(com, root, [exampleCom])),
      ...(await buildBaseZoneLogs(exampleCom, com, [])),
    ];

    // 1. Authenticated RCODE 6 (YXDOMAIN): DNAME target is 193 wire octets; queried prefix is 63+1 = 64 wire octets -> 257 > 255 octets!
    const l63 = 'x'.repeat(63);
    const hugeTarget = `${l63}.${l63}.${l63}.`;
    const hugeDnameRdata = encodeDnsName(hugeTarget, true);
    const hugeDnameSig = await signRrsetRdata(
      exampleCom,
      'sub.example.com.',
      RR_TYPES.DNAME,
      600,
      [hugeDnameRdata]
    );

    const yxQname = `${'p'.repeat(63)}.sub.example.com.`;
    const yxLog = makeWireLog({
      qname: yxQname,
      qtype: RR_TYPES.A,
      qtypeName: 'A',
      purpose: `Target RRset (${yxQname} A)`,
      wireBytes: buildDnsResponseWire({
        qname: yxQname,
        qtype: RR_TYPES.A,
        rcode: 6, // YXDOMAIN
        answers: [
          {
            name: 'sub.example.com.',
            type: RR_TYPES.DNAME,
            ttl: 600,
            rdata: hugeDnameRdata,
          },
          hugeDnameSig,
        ],
      }),
    });

    const yxSnap = await evaluateSnapshotFromLogs({
      id: 'snap-dname-yxdomain-24',
      targetName: yxQname,
      queryTypes: ['A'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      capturedAt: FIXED_NOW_MS,
      validatedAt: FIXED_NOW_MS,
      durationMs: 15,
      queries: [...baseLogs, yxLog],
      trustAnchors,
    });

    const yxFinding = yxSnap.findings.find((f) => f.code === 'DNAME_YXDOMAIN_OVERFLOW');
    expect(yxFinding).toBeDefined();
    expect(yxFinding!.severity).toBe('error');
    expect(yxFinding!.title).toContain('257 octets > 255B');
    expect(yxSnap.dnameEdges).toHaveLength(1);
    expect(yxSnap.dnameEdges![0]!.overflowsWireLimit).toBe(true);

    const yxGraph = buildChainGraph(yxSnap, { showSoaAndNs: false, showStandbyKeys: false });
    expect(yxGraph.nodes.some((n) => n.kind === 'negative' && n.badge === 'YXDOMAIN')).toBe(true);
    expect(
      yxGraph.edges.some((e) => e.kind === 'dname' && e.label.includes('YXDOMAIN (257B > 255B)'))
    ).toBe(true);

    // 2. Unauthenticated YXDOMAIN in signed zone (server returned RCODE 6 without signed DNAME proof) -> BOGUS!
    const bareYxLog = makeWireLog({
      qname: yxQname,
      qtype: RR_TYPES.A,
      qtypeName: 'A',
      purpose: `Target RRset (${yxQname} A)`,
      wireBytes: buildDnsResponseWire({
        qname: yxQname,
        qtype: RR_TYPES.A,
        rcode: 6,
        answers: [],
      }),
    });
    const bareYxSnap = await evaluateSnapshotFromLogs({
      id: 'snap-dname-bare-yx-24',
      targetName: yxQname,
      queryTypes: ['A'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      capturedAt: FIXED_NOW_MS,
      validatedAt: FIXED_NOW_MS,
      durationMs: 12,
      queries: [...baseLogs, bareYxLog],
      trustAnchors,
    });
    expect(bareYxSnap.overallStatus).toBe('bogus');
    expect(bareYxSnap.findings.some((f) => f.code === 'DNAME_YXDOMAIN_OVERFLOW')).toBe(true);

    // 3. Illegal RFC 6672 §2.4 DNAME + CNAME coexistence at exact same owner name (sub.example.com.)
    const dnameRdata = encodeDnsName('target.example.net.', true);
    const sameOwnerCnameRdata = encodeDnsName('alias.example.net.', true);
    const [coDnameSig, coCnameSig] = await Promise.all([
      signRrsetRdata(exampleCom, 'sub.example.com.', RR_TYPES.DNAME, 600, [dnameRdata]),
      signRrsetRdata(exampleCom, 'sub.example.com.', RR_TYPES.CNAME, 600, [sameOwnerCnameRdata]),
    ]);

    const coexistLog = makeWireLog({
      qname: 'sub.example.com.',
      qtype: RR_TYPES.DNAME,
      qtypeName: 'DNAME',
      purpose: 'Target RRset (sub.example.com. DNAME)',
      wireBytes: buildDnsResponseWire({
        qname: 'sub.example.com.',
        qtype: RR_TYPES.DNAME,
        answers: [
          { name: 'sub.example.com.', type: RR_TYPES.DNAME, ttl: 600, rdata: dnameRdata },
          coDnameSig,
          { name: 'sub.example.com.', type: RR_TYPES.CNAME, ttl: 600, rdata: sameOwnerCnameRdata },
          coCnameSig,
        ],
      }),
    });

    const coexistSnap = await evaluateSnapshotFromLogs({
      id: 'snap-dname-coexist-24',
      targetName: 'sub.example.com.',
      queryTypes: ['DNAME'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      capturedAt: FIXED_NOW_MS,
      validatedAt: FIXED_NOW_MS,
      durationMs: 14,
      queries: [...baseLogs, coexistLog],
      trustAnchors,
    });
    expect(coexistSnap.overallStatus).toBe('bogus');
    expect(coexistSnap.findings.some((f) => f.code === 'DNAME_CNAME_COEXISTENCE')).toBe(true);
  });

  it('validates RFC 2317 classless in-addr.arpa CNAME & RFC 6672 DNAME reverse delegations end-to-end across zones', async () => {
    // 1. Omnibox, ipUtils & HostnameBadge preserve `/` in RFC 2317 `42.0/26.2.0.192.in-addr.arpa`
    const omniboxRfc2317 = parseOmniboxInput('42.0/26.2.0.192.in-addr.arpa');
    expect(omniboxRfc2317.kind).toBe('domain');
    if (omniboxRfc2317.kind === 'domain') {
      expect(omniboxRfc2317.target).toBe('42.0/26.2.0.192.in-addr.arpa');
    }

    const parsedRfc2317Ip = parseReverseIpInput('42.0/26.2.0.192.in-addr.arpa');
    expect(parsedRfc2317Ip).not.toBeNull();
    expect(parsedRfc2317Ip!.ip).toBe('192.0.2.42');
    expect(parsedRfc2317Ip!.arpaFqdn).toBe('42.0/26.2.0.192.in-addr.arpa.');
    expect(parsedRfc2317Ip!.isRfc2317ArpaName).toBe(true);
    expect(parsedRfc2317Ip!.rfc2317SubnetLabel).toBe('0/26');

    expect(parseHostnameToken('42.0/26.2.0.192.in-addr.arpa.')?.displayHostname).toBe(
      '42.0/26.2.0.192.in-addr.arpa'
    );

    // 2. Full cross-zone signed RFC 2317 CNAME reverse DNS:
    //    `.` -> `arpa.` -> `in-addr.arpa.` -> `192.in-addr.arpa.` -> `0.192.in-addr.arpa.`
    //    -> `2.0.192.in-addr.arpa.` (has CNAME -> `42.0/26.2.0.192.in-addr.arpa.`)
    //    -> delegated signed child zone `0/26.2.0.192.in-addr.arpa.` (has PTR -> `gw42.customer.example.`)
    const root = await createSignedZoneKey('.');
    const arpa = await createSignedZoneKey('arpa.');
    const inAddr = await createSignedZoneKey('in-addr.arpa.');
    const z192 = await createSignedZoneKey('192.in-addr.arpa.');
    const z0 = await createSignedZoneKey('0.192.in-addr.arpa.');
    const z2 = await createSignedZoneKey('2.0.192.in-addr.arpa.');
    const zSlash26 = await createSignedZoneKey('0/26.2.0.192.in-addr.arpa.');
    const example = await createSignedZoneKey('example.');
    const custExample = await createSignedZoneKey('customer.example.');
    const trustAnchors = [makeRootTrustAnchor(root)];

    const arpaChainLogs = [
      ...(await buildBaseZoneLogs(root, null, [arpa, example])),
      ...(await buildBaseZoneLogs(arpa, root, [inAddr])),
      ...(await buildBaseZoneLogs(inAddr, arpa, [z192])),
      ...(await buildBaseZoneLogs(z192, inAddr, [z0])),
      ...(await buildBaseZoneLogs(z0, z192, [z2])),
      ...(await buildBaseZoneLogs(z2, z0, [zSlash26])),
      ...(await buildBaseZoneLogs(zSlash26, z2, [])),
      ...(await buildBaseZoneLogs(example, root, [custExample])),
      ...(await buildBaseZoneLogs(custExample, example, [])),
    ];

    const rfc2317CnameRdata = encodeDnsName('42.0/26.2.0.192.in-addr.arpa.', true);
    const rfc2317CnameSig = await signRrsetRdata(
      z2,
      '42.2.0.192.in-addr.arpa.',
      RR_TYPES.CNAME,
      3600,
      [rfc2317CnameRdata]
    );
    const ptrRdata = encodeDnsName('gw42.customer.example.', true);
    const ptrSig = await signRrsetRdata(
      zSlash26,
      '42.0/26.2.0.192.in-addr.arpa.',
      RR_TYPES.PTR,
      1800,
      [ptrRdata]
    );

    const initialPtrLog = makeWireLog({
      qname: '42.2.0.192.in-addr.arpa.',
      qtype: RR_TYPES.PTR,
      qtypeName: 'PTR',
      purpose: 'Target RRset (42.2.0.192.in-addr.arpa. PTR)',
      wireBytes: buildDnsResponseWire({
        qname: '42.2.0.192.in-addr.arpa.',
        qtype: RR_TYPES.PTR,
        answers: [
          {
            name: '42.2.0.192.in-addr.arpa.',
            type: RR_TYPES.CNAME,
            ttl: 3600,
            rdata: rfc2317CnameRdata,
          },
          rfc2317CnameSig,
        ],
      }),
    });

    const targetPtrLog = makeWireLog({
      qname: '42.0/26.2.0.192.in-addr.arpa.',
      qtype: RR_TYPES.PTR,
      qtypeName: 'PTR',
      purpose: 'CNAME target (42.0/26.2.0.192.in-addr.arpa. PTR)',
      wireBytes: buildDnsResponseWire({
        qname: '42.0/26.2.0.192.in-addr.arpa.',
        qtype: RR_TYPES.PTR,
        answers: [
          {
            name: '42.0/26.2.0.192.in-addr.arpa.',
            type: RR_TYPES.PTR,
            ttl: 1800,
            rdata: ptrRdata,
          },
          ptrSig,
        ],
      }),
    });

    const fcrdnsFwdLog = makeWireLog({
      qname: 'gw42.customer.example.',
      qtype: RR_TYPES.A,
      qtypeName: 'A',
      cd: false,
      purpose: 'Reverse FCrDNS lookup (gw42.customer.example. A)',
      wireBytes: buildDnsResponseWire({
        qname: 'gw42.customer.example.',
        qtype: RR_TYPES.A,
        ad: true,
        cd: false,
        answers: [
          {
            name: 'gw42.customer.example.',
            type: RR_TYPES.A,
            ttl: 300,
            rdata: new Uint8Array([192, 0, 2, 42]),
          },
        ],
      }),
    });

    const rfc2317CnameSnap = await evaluateSnapshotFromLogs({
      id: 'snap-rfc2317-cname-24',
      targetName: '42.2.0.192.in-addr.arpa.',
      queriedIp: '192.0.2.42',
      queryTypes: ['PTR'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      capturedAt: FIXED_NOW_MS,
      validatedAt: FIXED_NOW_MS,
      durationMs: 25,
      queries: [...arpaChainLogs, initialPtrLog, targetPtrLog, fcrdnsFwdLog],
      trustAnchors,
    });

    expect(rfc2317CnameSnap.overallStatus).toBe('secure');
    expect(rfc2317CnameSnap.reverseDns?.isRfc2317ClasslessDelegation).toBe(true);
    expect(rfc2317CnameSnap.reverseDns?.delegationMechanism).toBe('cname');
    expect(rfc2317CnameSnap.reverseDns?.cnameChain).toEqual(['42.0/26.2.0.192.in-addr.arpa.']);
    expect(rfc2317CnameSnap.reverseDns?.ptrDnssecStatus).toBe('secure');
    expect(rfc2317CnameSnap.reverseDns?.fcrdnsStatus).toBe('valid');
    expect(rfc2317CnameSnap.findings.some((f) => f.code === 'RFC2317_CLASSLESS_RDNS')).toBe(true);

    // 3. RFC 6672 DNAME reverse delegation (`2.0.192.in-addr.arpa. DNAME customer.example.`)
    const rdnsDnameRdata = encodeDnsName('customer.example.', true);
    const rdnsDnameSig = await signRrsetRdata(
      z2,
      '2.0.192.in-addr.arpa.',
      RR_TYPES.DNAME,
      3600,
      [rdnsDnameRdata]
    );
    const custPtrSig = await signRrsetRdata(
      custExample,
      '42.customer.example.',
      RR_TYPES.PTR,
      1800,
      [ptrRdata]
    );

    const dnameInitialPtrLog = makeWireLog({
      qname: '42.2.0.192.in-addr.arpa.',
      qtype: RR_TYPES.PTR,
      qtypeName: 'PTR',
      purpose: 'Target RRset (42.2.0.192.in-addr.arpa. PTR)',
      wireBytes: buildDnsResponseWire({
        qname: '42.2.0.192.in-addr.arpa.',
        qtype: RR_TYPES.PTR,
        answers: [
          {
            name: '2.0.192.in-addr.arpa.',
            type: RR_TYPES.DNAME,
            ttl: 3600,
            rdata: rdnsDnameRdata,
          },
          rdnsDnameSig,
          // Unsigned server-synthesized CNAME for 42.2.0.192.in-addr.arpa.
          {
            name: '42.2.0.192.in-addr.arpa.',
            type: RR_TYPES.CNAME,
            ttl: 3600,
            rdata: encodeDnsName('42.customer.example.', false),
          },
        ],
      }),
    });

    const dnameTargetPtrLog = makeWireLog({
      qname: '42.customer.example.',
      qtype: RR_TYPES.PTR,
      qtypeName: 'PTR',
      purpose: 'CNAME target (42.customer.example. PTR)',
      wireBytes: buildDnsResponseWire({
        qname: '42.customer.example.',
        qtype: RR_TYPES.PTR,
        answers: [
          {
            name: '42.customer.example.',
            type: RR_TYPES.PTR,
            ttl: 1800,
            rdata: ptrRdata,
          },
          custPtrSig,
        ],
      }),
    });

    const rfc2317DnameSnap = await evaluateSnapshotFromLogs({
      id: 'snap-rfc2317-dname-24',
      targetName: '42.2.0.192.in-addr.arpa.',
      queriedIp: '192.0.2.42',
      queryTypes: ['PTR'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      capturedAt: FIXED_NOW_MS,
      validatedAt: FIXED_NOW_MS,
      durationMs: 24,
      queries: [...arpaChainLogs, dnameInitialPtrLog, dnameTargetPtrLog, fcrdnsFwdLog],
      trustAnchors,
    });

    expect(rfc2317DnameSnap.overallStatus).toBe('secure');
    expect(rfc2317DnameSnap.reverseDns?.isRfc2317ClasslessDelegation).toBe(true);
    expect(rfc2317DnameSnap.reverseDns?.delegationMechanism).toBe('dname');
    expect(rfc2317DnameSnap.reverseDns?.dnameDelegation).toEqual({
      dnameOwner: '2.0.192.in-addr.arpa.',
      dnameTarget: 'customer.example.',
    });
    expect(rfc2317DnameSnap.reverseDns?.ptrDnssecStatus).toBe('secure');
    expect(rfc2317DnameSnap.reverseDns?.fcrdnsStatus).toBe('valid');

    // 4. Unsigned /24 parent CNAME delegating into signed customer.example. MUST downgrade overall & ptrDnssecStatus to 'insecure'!
    const nsecNoDsForZ2 = encodeNsecRdata('9.0.192.in-addr.arpa.', [
      RR_TYPES.NS,
      RR_TYPES.RRSIG,
      RR_TYPES.NSEC,
    ]);
    const nsecNoDsSig = await signRrsetRdata(
      z0,
      '2.0.192.in-addr.arpa.',
      RR_TYPES.NSEC,
      3600,
      [nsecNoDsForZ2]
    );
    const unsignedParentLogs = arpaChainLogs
      .filter(
        (l) =>
          !(l.qname === '2.0.192.in-addr.arpa.' && l.qtype === RR_TYPES.DS) &&
          !(l.qname === '2.0.192.in-addr.arpa.' && l.qtype === RR_TYPES.DNSKEY) &&
          !l.qname.endsWith('0/26.2.0.192.in-addr.arpa.')
      )
      .concat([
        makeWireLog({
          qname: '2.0.192.in-addr.arpa.',
          qtype: RR_TYPES.DS,
          qtypeName: 'DS',
          purpose: 'Delegation DS (2.0.192.in-addr.arpa.)',
          wireBytes: buildDnsResponseWire({
            qname: '2.0.192.in-addr.arpa.',
            qtype: RR_TYPES.DS,
            answers: [],
            authorities: [
              {
                name: '2.0.192.in-addr.arpa.',
                type: RR_TYPES.NSEC,
                ttl: 3600,
                rdata: nsecNoDsForZ2,
              },
              nsecNoDsSig,
            ],
          }),
        }),
        makeWireLog({
          qname: '2.0.192.in-addr.arpa.',
          qtype: RR_TYPES.DNSKEY,
          qtypeName: 'DNSKEY',
          purpose: 'Zone DNSKEY (2.0.192.in-addr.arpa.)',
          wireBytes: buildDnsResponseWire({
            qname: '2.0.192.in-addr.arpa.',
            qtype: RR_TYPES.DNSKEY,
            answers: [],
          }),
        }),
        makeWireLog({
          qname: '42.2.0.192.in-addr.arpa.',
          qtype: RR_TYPES.PTR,
          qtypeName: 'PTR',
          purpose: 'Target RRset (42.2.0.192.in-addr.arpa. PTR)',
          wireBytes: buildDnsResponseWire({
            qname: '42.2.0.192.in-addr.arpa.',
            qtype: RR_TYPES.PTR,
            answers: [
              {
                name: '42.2.0.192.in-addr.arpa.',
                type: RR_TYPES.CNAME,
                ttl: 3600,
                rdata: encodeDnsName('42.customer.example.', false),
              },
            ],
          }),
        }),
        dnameTargetPtrLog,
        fcrdnsFwdLog,
      ]);

    const downgradedSnap = await evaluateSnapshotFromLogs({
      id: 'snap-rfc2317-downgrade-24',
      targetName: '42.2.0.192.in-addr.arpa.',
      queriedIp: '192.0.2.42',
      queryTypes: ['PTR'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      capturedAt: FIXED_NOW_MS,
      validatedAt: FIXED_NOW_MS,
      durationMs: 21,
      queries: unsignedParentLogs,
      trustAnchors,
    });
    expect(downgradedSnap.overallStatus).toBe('insecure');
    expect(downgradedSnap.reverseDns?.ptrDnssecStatus).toBe('insecure');
  });

  it('renders DNAME subtree DAG edges, trust-path spotlight, GraphInspector synthesis cards, ZonesPanel DNAME section, and ReverseDnsCard RFC 2317 badges in JSDOM', async () => {
    const root = await createSignedZoneKey('.');
    const arpa = await createSignedZoneKey('arpa.');
    const inAddr = await createSignedZoneKey('in-addr.arpa.');
    const z192 = await createSignedZoneKey('192.in-addr.arpa.');
    const z0 = await createSignedZoneKey('0.192.in-addr.arpa.');
    const z2 = await createSignedZoneKey('2.0.192.in-addr.arpa.');
    const example = await createSignedZoneKey('example.');
    const custExample = await createSignedZoneKey('customer.example.');
    const trustAnchors = [makeRootTrustAnchor(root)];

    const baseLogs = [
      ...(await buildBaseZoneLogs(root, null, [arpa, example])),
      ...(await buildBaseZoneLogs(arpa, root, [inAddr])),
      ...(await buildBaseZoneLogs(inAddr, arpa, [z192])),
      ...(await buildBaseZoneLogs(z192, inAddr, [z0])),
      ...(await buildBaseZoneLogs(z0, z192, [z2])),
      ...(await buildBaseZoneLogs(z2, z0, [])),
      ...(await buildBaseZoneLogs(example, root, [custExample])),
      ...(await buildBaseZoneLogs(custExample, example, [])),
    ];

    const dnameRdata = encodeDnsName('customer.example.', true);
    const dnameSig = await signRrsetRdata(z2, '2.0.192.in-addr.arpa.', RR_TYPES.DNAME, 3600, [
      dnameRdata,
    ]);
    const ptrRdata = encodeDnsName('gw42.customer.example.', true);
    const ptrSig = await signRrsetRdata(
      custExample,
      '42.customer.example.',
      RR_TYPES.PTR,
      1800,
      [ptrRdata]
    );

    const snap = await evaluateSnapshotFromLogs({
      id: 'snap-dname-ui-24',
      targetName: '42.2.0.192.in-addr.arpa.',
      queriedIp: '192.0.2.42',
      queryTypes: ['PTR'],
      dohEndpoint: 'https://1.1.1.1/dns-query',
      capturedAt: FIXED_NOW_MS,
      validatedAt: FIXED_NOW_MS,
      durationMs: 20,
      queries: [
        ...baseLogs,
        makeWireLog({
          qname: '42.2.0.192.in-addr.arpa.',
          qtype: RR_TYPES.PTR,
          qtypeName: 'PTR',
          purpose: 'Target RRset (42.2.0.192.in-addr.arpa. PTR)',
          wireBytes: buildDnsResponseWire({
            qname: '42.2.0.192.in-addr.arpa.',
            qtype: RR_TYPES.PTR,
            answers: [
              {
                name: '2.0.192.in-addr.arpa.',
                type: RR_TYPES.DNAME,
                ttl: 3600,
                rdata: dnameRdata,
              },
              dnameSig,
              {
                name: '42.2.0.192.in-addr.arpa.',
                type: RR_TYPES.CNAME,
                ttl: 3600,
                rdata: encodeDnsName('42.customer.example.', false),
              },
            ],
          }),
        }),
        makeWireLog({
          qname: '42.customer.example.',
          qtype: RR_TYPES.PTR,
          qtypeName: 'PTR',
          purpose: 'CNAME target (42.customer.example. PTR)',
          wireBytes: buildDnsResponseWire({
            qname: '42.customer.example.',
            qtype: RR_TYPES.PTR,
            answers: [
              {
                name: '42.customer.example.',
                type: RR_TYPES.PTR,
                ttl: 1800,
                rdata: ptrRdata,
              },
              ptrSig,
            ],
          }),
        }),
      ],
      trustAnchors,
    });

    // 1. Graph layout places DNAME node strictly above CNAME·SYNTH node with zero pairwise overlap, and spotlights full multi-zone lineage
    const graph = buildChainGraph(snap, { showSoaAndNs: false, showStandbyKeys: false });
    const dnameNode = graph.nodes.find((n) => n.badge === 'DNAME')!;
    const synthNode = graph.nodes.find((n) => n.badge === 'CNAME·SYNTH')!;
    const ptrNode = graph.nodes.find((n) => n.badge === 'PTR')!;
    expect(dnameNode).toBeDefined();
    expect(synthNode).toBeDefined();
    expect(ptrNode).toBeDefined();
    expect(dnameNode.y + dnameNode.height).toBeLessThan(synthNode.y);

    for (let i = 0; i < graph.nodes.length; i++) {
      for (let j = i + 1; j < graph.nodes.length; j++) {
        const a = graph.nodes[i]!;
        const b = graph.nodes[j]!;
        const overlapX = a.x < b.x + b.width && a.x + a.width > b.x;
        const overlapY = a.y < b.y + b.height && a.y + a.height > b.y;
        expect(overlapX && overlapY).toBe(false);
      }
    }

    const dnameGraphEdge = graph.edges.find((e) => e.kind === 'dname')!;
    expect(dnameGraphEdge).toBeDefined();
    expect(dnameGraphEdge.label).toContain('DNAME synth');

    const lineage = computeTrustLineage(graph, ptrNode.id)!;
    expect(lineage.nodeIds.has(dnameNode.id)).toBe(true);
    expect(lineage.nodeIds.has(synthNode.id)).toBe(true);
    expect(lineage.edgeIds.has(dnameGraphEdge.id)).toBe(true);

    const crumbs = buildZoneBreadcrumbs(graph, snap);
    const custCrumb = crumbs.find((c) => c.zoneName === 'customer.example.')!;
    expect(custCrumb.isDnameBranch).toBe(true);

    // 2. Static markup verification for ZonesPanel, ReverseDnsCard, and AuditPanel
    const zonesMarkup = renderToStaticMarkup(<ZonesPanel snapshot={snap} />);
    expect(zonesMarkup).toContain('data-testid="zone-dname-section"');
    expect(zonesMarkup).toContain('data-testid="zone-dname-rule-row"');
    expect(zonesMarkup).toContain('data-testid="zone-dname-synth-row"');
    expect(zonesMarkup).toContain('DNAME Subtree Redirection (RFC 6672)');

    const rdnsMarkup = renderToStaticMarkup(<ReverseDnsCard reverseDns={snap.reverseDns!} />);
    expect(rdnsMarkup).toContain('data-testid="rdns-rfc2317-badge"');
    expect(rdnsMarkup).toContain('RFC 6672 / 2317 DNAME rDNS');

    const auditMarkup = renderToStaticMarkup(
      <AuditPanel snapshot={snap} onJumpToGraphTarget={() => {}} />
    );
    expect(auditMarkup).toContain('DNAME_SUBTREE_REDIRECTION');
    expect(auditMarkup).toContain('RFC2317_CLASSLESS_RDNS');

    // 3. Interactive JSDOM click on DNAME edge & CNAME·SYNTH node in ChainGraphView -> opens GraphInspector DNAME cards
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
        root.render(
          <ChainGraphView
            snapshot={snap}
            theme="dark"
            filters={{ showSoaAndNs: false, showStandbyKeys: false }}
            onChangeFilters={() => {}}
          />
        );
      });

      // Breadcrumb renders DNAME badge on customer.example.
      const custCrumbEl = container.querySelector(
        '[data-testid="zone-breadcrumb-pill"][data-zone-name="customer.example."]'
      )!;
      expect(custCrumbEl.textContent).toContain('DNAME');

      // Click DNAME edge -> opens GraphInspector with inspector-dname-edge-box
      const dnameEdgeEl = container.querySelector(
        `[data-testid="graph-edge"][data-edge-id="${dnameGraphEdge.id}"]`
      )!;
      await act(async () => {
        dnameEdgeEl.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true }));
      });
      const edgeBox = container.querySelector('[data-testid="inspector-dname-edge-box"]');
      expect(edgeBox).not.toBeNull();
      expect(edgeBox!.textContent).toContain('RFC 6672 DNAME Subtree Redirection');
      expect(edgeBox!.textContent).toContain('42.customer.example.');

      // Click CNAME·SYNTH node -> opens GraphInspector with inspector-dname-synthesis-box
      const synthNodeEl = container.querySelector(
        `[data-testid="graph-node"][data-node-id="${synthNode.id}"]`
      )!;
      await act(async () => {
        synthNodeEl.dispatchEvent(new dom.window.MouseEvent('click', { bubbles: true }));
      });
      const synthBox = container.querySelector('[data-testid="inspector-dname-synthesis-box"]');
      expect(synthBox).not.toBeNull();
      expect(synthBox!.textContent).toContain('RFC 6672 §5.3 Server-Synthesized CNAME');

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
  });
});
