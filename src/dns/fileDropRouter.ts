import { QUERYABLE_RR_TYPES, RR_TYPES } from './constants';
import { parseRawEmailMessage } from './emailHeaderVerifier';
import { bytesToHex, displayFqdn, normalizeFqdn } from './encoding';
import {
  parseOmniboxInput,
  type OmniboxDetectedWireFormat,
  type OmniboxParseResult,
} from './omniboxParse';
import type { AnalysisSnapshot } from './types';
import { decodeUserWireInput, dissectDnsWirePacket } from './wireDissector';

export type DroppedWirePacketResult = Extract<OmniboxParseResult, { kind: 'wire-packet' }>;

export type ClassifiedDroppedArtifact =
  | {
      kind: 'frozen-gzip';
      filename: string;
      bytes: Uint8Array;
      summaryLabel: string;
    }
  | {
      kind: 'portfolio-json';
      filename: string;
      domains: string[];
      embeddedSnapshotsJson: string | null;
      summaryLabel: string;
    }
  | {
      kind: 'snapshot-json';
      filename: string;
      jsonText: string;
      snapshotCount: number;
      summaryLabel: string;
    }
  | {
      kind: 'email-headers';
      filename: string;
      rawEmail: string;
      targetDomain: string;
      dkimSelectors: string[];
      dkimSignatureCount: number;
      arcSetCount: number;
      fromAddress?: string;
      summaryLabel: string;
    }
  | {
      kind: 'zonefile';
      filename: string;
      apexDomain: string;
      rrTypes: string[];
      recordCount: number;
      soaSerial?: number;
      summaryLabel: string;
    }
  | {
      kind: 'wire-packet';
      filename: string;
      wireParsed: DroppedWirePacketResult;
      summaryLabel: string;
    }
  | {
      kind: 'unsupported';
      filename: string;
      reason: string;
    };

const DNS_RECORD_CLASSES = new Set(['IN', 'CH', 'HS', 'CHAOS', 'HESIOD']);
const META_ONLY_ZONE_RR_TYPES = new Set([
  'RRSIG',
  'NSEC',
  'NSEC3',
  'NSEC3PARAM',
  'OPT',
  'TSIG',
  'SIG',
  'AXFR',
  'IXFR',
  'ANY',
]);
const QUERYABLE_RR_SET = new Set<string>(QUERYABLE_RR_TYPES);

function isSnapshotLike(val: unknown): val is AnalysisSnapshot {
  if (!val || typeof val !== 'object') return false;
  const rec = val as Record<string, unknown>;
  return (
    typeof rec.targetName === 'string' &&
    Array.isArray(rec.zones) &&
    Array.isArray(rec.queries)
  );
}

function isPlausibleTextBytes(bytes: Uint8Array): boolean {
  if (bytes.byteLength === 0) return false;
  const sampleLen = Math.min(bytes.byteLength, 4096);
  let controlCount = 0;
  for (let i = 0; i < sampleLen; i++) {
    const b = bytes[i]!;
    if (b === 0) return false;
    if (b < 32 && b !== 9 && b !== 10 && b !== 13) {
      controlCount++;
    }
  }
  return controlCount / sampleLen < 0.05;
}

function isTtlToken(tok: string): boolean {
  return /^\d+(?:[smhdwSMHDW]\d*)*$/.test(tok);
}

function cleanCandidateDomain(raw: string): string | null {
  const trimmed = raw.trim().replace(/^@+/, '');
  if (!trimmed) return null;
  if (trimmed === '.') return '.';
  const noTrailingDot = trimmed.replace(/\.+$/, '').toLowerCase();
  if (!noTrailingDot || noTrailingDot.length > 253) return null;
  // Require valid DNS label characters (allow underscore service labels too)
  if (!/^[a-z0-9_-]+(?:\.[a-z0-9_-]+)*$/i.test(noTrailingDot)) {
    return null;
  }
  return noTrailingDot;
}

function inferDomainFromZoneFilename(filename: string): string | null {
  const base = filename
    .trim()
    .replace(/^.*[/\\]/, '')
    .replace(/\.(?:zone|db|bind|dns|txt)$/i, '')
    .replace(/^(?:db|zone)\./i, '');
  const cleaned = cleanCandidateDomain(base);
  if (!cleaned || cleaned === '.' || !cleaned.includes('.')) return null;
  return cleaned;
}

/**
 * Strips `;` comments (outside double-quoted TXT strings) and flattens RFC 1035 multi-line
 * `(...)` parenthesized record continuations into logical master-file lines.
 */
function logicalizeMasterZoneLines(rawText: string): string[] {
  const logicalLines: string[] = [];
  let current = '';
  let parenDepth = 0;
  let inQuotes = false;

  const rawLines = rawText.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');

  for (const line of rawLines) {
    let stripped = '';
    for (let i = 0; i < line.length; i++) {
      const ch = line[i]!;
      if (ch === '\\' && i + 1 < line.length) {
        stripped += ch + line[i + 1]!;
        i++;
        continue;
      }
      if (ch === '"') {
        inQuotes = !inQuotes;
        stripped += ch;
        continue;
      }
      if (!inQuotes && ch === ';') {
        break;
      }
      if (!inQuotes) {
        if (ch === '(') {
          parenDepth++;
          stripped += ' ';
          continue;
        }
        if (ch === ')' && parenDepth > 0) {
          parenDepth--;
          stripped += ' ';
          continue;
        }
      }
      stripped += ch;
    }

    if (stripped.trim().length === 0) {
      if (parenDepth === 0 && current.trim().length > 0) {
        logicalLines.push(current);
        current = '';
      }
      continue;
    }

    if (current.length > 0) {
      current += ` ${stripped.trim()}`;
    } else {
      // Preserve leading whitespace on the first physical line of a record (RFC 1035 inherited owner)
      current = stripped.replace(/\s+$/, '');
    }

    if (parenDepth === 0) {
      logicalLines.push(current);
      current = '';
    }
  }

  if (current.trim().length > 0) {
    logicalLines.push(current);
  }

  return logicalLines;
}

function tokenizeZoneLine(line: string): string[] {
  const tokens: string[] = [];
  let cur = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (ch === '\\' && i + 1 < line.length) {
      cur += ch + line[i + 1]!;
      i++;
      continue;
    }
    if (ch === '"') {
      inQuotes = !inQuotes;
      cur += ch;
      continue;
    }
    if (!inQuotes && /\s/.test(ch)) {
      if (cur.length > 0) {
        tokens.push(cur);
        cur = '';
      }
    } else {
      cur += ch;
    }
  }
  if (cur.length > 0) tokens.push(cur);
  return tokens;
}

function resolveZoneOwner(rawOwner: string, currentOrigin: string | null): string | null {
  if (rawOwner === '@') {
    return currentOrigin;
  }
  if (rawOwner === '.') {
    return '.';
  }
  if (rawOwner.endsWith('.')) {
    return cleanCandidateDomain(rawOwner);
  }
  if (currentOrigin) {
    if (currentOrigin === '.') {
      return cleanCandidateDomain(rawOwner);
    }
    return cleanCandidateDomain(`${rawOwner}.${currentOrigin}`);
  }
  // If no $ORIGIN and owner already has a dot (e.g. AXFR or dig dump without trailing dot), accept if multi-label
  if (rawOwner.includes('.')) {
    return cleanCandidateDomain(rawOwner);
  }
  return null;
}

function tryParseBindZonefile(
  rawText: string,
  filename: string
): Extract<ClassifiedDroppedArtifact, { kind: 'zonefile' }> | null {
  const lowerName = filename.toLowerCase();
  const isZoneExtension =
    lowerName.endsWith('.zone') ||
    lowerName.endsWith('.db') ||
    lowerName.endsWith('.bind') ||
    /^db\.[a-z0-9.-]+$/i.test(lowerName.replace(/^.*[/\\]/, ''));

  const logicalLines = logicalizeMasterZoneLines(rawText);
  if (logicalLines.length === 0) return null;

  let currentOrigin: string | null = inferDomainFromZoneFilename(filename);
  let explicitOrigin: string | null = null;
  let hasOriginDirective = false;
  let hasTtlDirective = false;
  let lastOwner: string | null = currentOrigin;

  const parsedRecords: Array<{
    owner: string | null;
    rrType: string;
    rdataTokens: string[];
    hadExplicitClassOrTtl: boolean;
  }> = [];

  for (const line of logicalLines) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    if (trimmed.startsWith('$')) {
      const dirTokens = tokenizeZoneLine(trimmed);
      const directive = (dirTokens[0] ?? '').toUpperCase();
      if (directive === '$ORIGIN' && dirTokens[1]) {
        const parsedOrigin = cleanCandidateDomain(dirTokens[1]);
        if (parsedOrigin) {
          hasOriginDirective = true;
          currentOrigin = parsedOrigin;
          explicitOrigin ??= parsedOrigin;
          lastOwner = parsedOrigin;
        }
        continue;
      }
      if (directive === '$TTL' && dirTokens[1] && isTtlToken(dirTokens[1])) {
        hasTtlDirective = true;
        continue;
      }
      if (directive === '$INCLUDE' || directive === '$GENERATE') {
        continue;
      }
    }

    const startsWithWhitespace = /^\s/.test(line);
    const tokens = tokenizeZoneLine(line);
    if (tokens.length < 2) continue;

    let idx = 0;
    let owner: string | null = lastOwner;

    if (!startsWithWhitespace) {
      const firstUpper = tokens[0]!.toUpperCase();
      // Check if first token is an owner name (not a TTL or IN class when inherited)
      owner = resolveZoneOwner(tokens[0]!, currentOrigin);
      if (
        tokens[0] === '@' ||
        owner !== null ||
        (!isTtlToken(tokens[0]!) && !DNS_RECORD_CLASSES.has(firstUpper))
      ) {
        lastOwner = owner;
        idx = 1;
      }
    }

    let hadExplicitClassOrTtl = false;
    // Consume optional [TTL] and [CLASS] in either order
    for (let step = 0; step < 2 && idx < tokens.length; step++) {
      const tok = tokens[idx]!;
      const upper = tok.toUpperCase();
      if (DNS_RECORD_CLASSES.has(upper)) {
        hadExplicitClassOrTtl = true;
        idx++;
      } else if (isTtlToken(tok)) {
        hadExplicitClassOrTtl = true;
        idx++;
      } else {
        break;
      }
    }

    if (idx >= tokens.length) continue;
    const candidateType = tokens[idx]!.toUpperCase();
    const isKnownRrType =
      RR_TYPES[candidateType] !== undefined || /^TYPE\d{1,5}$/.test(candidateType);
    if (!isKnownRrType) continue;

    const rdataTokens = tokens.slice(idx + 1);
    if (rdataTokens.length === 0) continue;

    parsedRecords.push({
      owner,
      rrType: candidateType,
      rdataTokens,
      hadExplicitClassOrTtl,
    });
  }

  if (parsedRecords.length === 0) return null;

  const soaRecord = parsedRecords.find((r) => r.rrType === 'SOA');
  const explicitClassOrTtlRecords = parsedRecords.filter((r) => r.hadExplicitClassOrTtl).length;

  const isConfidentZonefile =
    hasOriginDirective ||
    Boolean(soaRecord) ||
    (hasTtlDirective && parsedRecords.length >= 1) ||
    (isZoneExtension && parsedRecords.length >= 1) ||
    (parsedRecords.length >= 3 && explicitClassOrTtlRecords >= 2);

  if (!isConfidentZonefile) return null;

  // Determine zone apex domain
  const validOwners = parsedRecords
    .map((r) => r.owner)
    .filter((o): o is string => Boolean(o && (o === '.' || o.includes('.'))));

  const shortestOwner =
    validOwners.length > 0
      ? [...validOwners].sort((a, b) => {
          const aLabels = a === '.' ? 0 : a.split('.').length;
          const bLabels = b === '.' ? 0 : b.split('.').length;
          return aLabels - bLabels || a.length - b.length;
        })[0]!
      : null;

  const apexDomain =
    (soaRecord?.owner && (soaRecord.owner === '.' || soaRecord.owner.includes('.'))
      ? soaRecord.owner
      : null) ??
    explicitOrigin ??
    shortestOwner ??
    inferDomainFromZoneFilename(filename);

  if (!apexDomain) return null;

  let soaSerial: number | undefined;
  if (soaRecord && soaRecord.rdataTokens.length >= 3) {
    const rawSerial = Number.parseInt(soaRecord.rdataTokens[2]!, 10);
    if (Number.isFinite(rawSerial) && rawSerial >= 0) {
      soaSerial = rawSerial;
    }
  }

  // Prefer queryable RR types declared at the apex (falling back to any queryable RR types in the zone)
  const apexTypes: string[] = [];
  const zoneTypes: string[] = [];
  for (const rec of parsedRecords) {
    if (META_ONLY_ZONE_RR_TYPES.has(rec.rrType) || !QUERYABLE_RR_SET.has(rec.rrType)) {
      continue;
    }
    if (!zoneTypes.includes(rec.rrType)) {
      zoneTypes.push(rec.rrType);
    }
    if (rec.owner === apexDomain && !apexTypes.includes(rec.rrType)) {
      apexTypes.push(rec.rrType);
    }
  }

  const chosenTypes = (apexTypes.length > 0 ? apexTypes : zoneTypes).slice(0, 6);
  const rrTypes = chosenTypes.length > 0 ? chosenTypes : ['A', 'AAAA', 'SOA', 'NS'];

  const serialLabel = soaSerial !== undefined ? ` · SOA serial ${soaSerial}` : '';
  return {
    kind: 'zonefile',
    filename,
    apexDomain,
    rrTypes,
    recordCount: parsedRecords.length,
    soaSerial,
    summaryLabel: `Parsed BIND zonefile ${filename} → ${apexDomain} (${parsedRecords.length} record${parsedRecords.length === 1 ? '' : 's'}${serialLabel} · probing [${rrTypes.join(', ')}])`,
  };
}

function buildWireParsedResult(
  wireInput: string,
  detectedFormat: OmniboxDetectedWireFormat,
  bytes: Uint8Array
): DroppedWirePacketResult | null {
  try {
    const dissected = dissectDnsWirePacket(bytes);
    if (
      !dissected.parsedPacket ||
      Boolean(dissected.parseWarning) ||
      dissected.counts.qdCount < 1 ||
      dissected.counts.qdCount > 16 ||
      dissected.parsedPacket.questions.length < 1
    ) {
      return null;
    }
    const firstQ = dissected.parsedPacket.questions[0]!;
    const normQname = normalizeFqdn(firstQ.name);
    if (normQname !== '.' && !/^[a-z0-9._-]+$/i.test(normQname)) {
      return null;
    }
    const qname = firstQ.name ? (firstQ.name === '.' ? '.' : displayFqdn(firstQ.name)) : '.';
    const qtypeName = firstQ.typeName ?? 'DNS';
    const qr = Boolean(dissected.parsedPacket.flags.qr ?? (dissected.flagWord & 0x8000) !== 0);
    return {
      kind: 'wire-packet',
      wireInput,
      detectedFormat,
      dissected,
      wireSize: dissected.wireSize,
      qname,
      qtypeName,
      qr,
      summaryLabel: `Decoded DNS wire packet (${dissected.wireSize}B · ${qname} ${qtypeName} ${qr ? 'response' : 'query'}) in Offline Wire Dissector`,
    };
  } catch {
    return null;
  }
}

/**
 * Classifies any file dropped anywhere onto the DigDeep window into its matching analyzer route:
 * - `.digdeep.gz` / gzipped frozen snapshots -> Frozen Incident Snapshot decoder
 * - `.json` Portfolio Matrix bundles -> Portfolio View
 * - `.json` single/multi `AnalysisSnapshot` archives -> Browser Archive + Snapshot View
 * - `.eml` / RFC 5322 email header dumps -> Mail Mode + Local DKIM/ARC/SPF/DMARC Verifier
 * - `.zone` / RFC 1035 BIND zonefiles -> Apex DNSSEC & RRset trace
 * - `.hex` / hex dump / base64url / `?dns=` / raw binary DNS packets -> Offline Wire Dissector
 */
export function classifyDroppedDnsArtifact(
  filename: string,
  bytes: Uint8Array
): ClassifiedDroppedArtifact {
  const safeName = filename.trim() || 'dropped-artifact';
  const lowerName = safeName.toLowerCase();

  if (bytes.byteLength === 0) {
    return {
      kind: 'unsupported',
      filename: safeName,
      reason: `${safeName} is empty (0 bytes).`,
    };
  }

  // 1. Gzipped Frozen Incident Snapshot (.digdeep.gz / .gz or gzip magic 0x1f 0x8b)
  const hasGzipMagic = bytes.byteLength >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b;
  if (hasGzipMagic || lowerName.endsWith('.gz')) {
    return {
      kind: 'frozen-gzip',
      filename: safeName,
      bytes,
      summaryLabel: `Importing frozen snapshot bundle ${safeName}…`,
    };
  }

  const likelyText = isPlausibleTextBytes(bytes);
  const text = likelyText ? new TextDecoder('utf-8').decode(bytes) : null;
  const trimmed = text?.trim() ?? '';

  // 2. JSON Bundles: Portfolio Matrix JSON or DigDeep Snapshot History JSON
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;

      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        const obj = parsed as Record<string, unknown>;
        if (!isSnapshotLike(obj) && (Array.isArray(obj.matrix) || Array.isArray(obj.domains))) {
          const rawDomains: string[] = [];
          if (Array.isArray(obj.matrix)) {
            for (const row of obj.matrix) {
              if (row && typeof row === 'object' && typeof (row as { domain?: unknown }).domain === 'string') {
                const d = (row as { domain: string }).domain.trim();
                if (d && !rawDomains.includes(d)) rawDomains.push(d);
              }
            }
          }
          if (Array.isArray(obj.domains)) {
            for (const item of obj.domains) {
              if (typeof item === 'string') {
                const d = item.trim();
                if (d && !rawDomains.includes(d)) rawDomains.push(d);
              }
            }
          }
          if (rawDomains.length > 0) {
            const embeddedSnaps = Array.isArray(obj.snapshots)
              ? obj.snapshots.filter(isSnapshotLike)
              : [];
            return {
              kind: 'portfolio-json',
              filename: safeName,
              domains: rawDomains,
              embeddedSnapshotsJson:
                embeddedSnaps.length > 0 ? JSON.stringify(embeddedSnaps) : null,
              summaryLabel: `Loaded ${rawDomains.length} portfolio domain${rawDomains.length === 1 ? '' : 's'} from ${safeName}${embeddedSnaps.length > 0 ? ` (+ ${embeddedSnaps.length} archived snapshot${embeddedSnaps.length === 1 ? '' : 's'})` : ''}`,
            };
          }
        }
      }

      const candidateSnapshots: unknown[] = Array.isArray(parsed)
        ? parsed
        : parsed &&
            typeof parsed === 'object' &&
            Array.isArray((parsed as { snapshots?: unknown }).snapshots)
          ? ((parsed as { snapshots: unknown[] }).snapshots)
          : [parsed];
      const validSnapshots = candidateSnapshots.filter(isSnapshotLike);
      if (validSnapshots.length > 0) {
        return {
          kind: 'snapshot-json',
          filename: safeName,
          jsonText: JSON.stringify(validSnapshots),
          snapshotCount: validSnapshots.length,
          summaryLabel: `Imported ${validSnapshots.length} snapshot${validSnapshots.length === 1 ? '' : 's'} from ${safeName}`,
        };
      }
    } catch {
      // Fall through if not valid JSON
    }
  }

  // 3. RFC 5322 Raw Email Headers & .eml Messages
  if (text && trimmed.length > 0) {
    const omniboxCheck = parseOmniboxInput(text);
    if (omniboxCheck.kind === 'email-headers') {
      return {
        kind: 'email-headers',
        filename: safeName,
        rawEmail: text,
        targetDomain: omniboxCheck.target,
        dkimSelectors: omniboxCheck.dkimSelectors,
        dkimSignatureCount: omniboxCheck.dkimSignatureCount,
        arcSetCount: omniboxCheck.arcSetCount,
        fromAddress: omniboxCheck.fromAddress,
        summaryLabel: `Loaded ${safeName} → ${omniboxCheck.summaryLabel}`,
      };
    }

    if (lowerName.endsWith('.eml')) {
      const emlParsed = parseRawEmailMessage(text);
      const fallbackDomain = (
        emlParsed.primaryFrom?.domain ||
        emlParsed.dkimSignatures[0]?.domain ||
        emlParsed.returnPathDomain ||
        emlParsed.arcMessageSignatures[0]?.domain ||
        emlParsed.arcSeals[0]?.domain ||
        ''
      )
        .trim()
        .toLowerCase()
        .replace(/\.+$/, '');

      if (fallbackDomain && fallbackDomain.includes('.')) {
        const selectors: string[] = [];
        for (const sig of [
          ...emlParsed.dkimSignatures,
          ...emlParsed.arcMessageSignatures,
          ...emlParsed.arcSeals,
        ]) {
          if (
            sig.selector &&
            (!sig.domain || sig.domain === fallbackDomain) &&
            !selectors.includes(sig.selector)
          ) {
            selectors.push(sig.selector);
          }
        }
        return {
          kind: 'email-headers',
          filename: safeName,
          rawEmail: text,
          targetDomain: fallbackDomain,
          dkimSelectors: selectors.slice(0, 12),
          dkimSignatureCount: emlParsed.dkimSignatures.length,
          arcSetCount: emlParsed.arcSeals.length,
          fromAddress: emlParsed.primaryFrom?.address,
          summaryLabel: `Loaded ${safeName} → switched to Mail mode for ${fallbackDomain} & opened local DKIM/ARC/DMARC verifier`,
        };
      }
    }

    // 4. Text-encoded DNS Wire Packets (.hex, xxd hex dump, raw hex, ?dns= URL, base64url)
    if (omniboxCheck.kind === 'wire-packet') {
      return {
        kind: 'wire-packet',
        filename: safeName,
        wireParsed: omniboxCheck,
        summaryLabel: `Loaded ${safeName} → ${omniboxCheck.summaryLabel}`,
      };
    }

    if (
      lowerName.endsWith('.hex') ||
      lowerName.endsWith('.wire') ||
      lowerName.endsWith('.dns') ||
      lowerName.endsWith('.pkt')
    ) {
      try {
        const decoded = decodeUserWireInput(trimmed);
        const wireParsed = buildWireParsedResult(
          trimmed,
          decoded.detectedFormat,
          decoded.bytes
        );
        if (wireParsed) {
          return {
            kind: 'wire-packet',
            filename: safeName,
            wireParsed,
            summaryLabel: `Loaded ${safeName} → ${wireParsed.summaryLabel}`,
          };
        }
      } catch {
        // Fall through
      }
    }

    // 5. BIND / RFC 1035 Master Zonefile (.zone, .db, $ORIGIN, $TTL, IN SOA)
    const zoneParsed = tryParseBindZonefile(text, safeName);
    if (zoneParsed) {
      return zoneParsed;
    }
  }

  // 6. Raw Binary RFC 1035 DNS Wire Message (.dns, .wire, .bin, .pkt, or raw application/dns-message capture)
  if (bytes.byteLength >= 12 && bytes.byteLength <= 65535) {
    const hexWire = bytesToHex(bytes);
    const binaryWireParsed = buildWireParsedResult(hexWire, 'hex', bytes);
    if (binaryWireParsed) {
      return {
        kind: 'wire-packet',
        filename: safeName,
        wireParsed: binaryWireParsed,
        summaryLabel: `Loaded binary DNS packet ${safeName} → ${binaryWireParsed.summaryLabel}`,
      };
    }
  }

  return {
    kind: 'unsupported',
    filename: safeName,
    reason: `Unrecognized DNS artifact "${safeName}". Supported drop formats: .digdeep.gz frozen snapshots, .json snapshot/portfolio exports, .eml email headers, .zone BIND zonefiles, and .hex / binary DNS wire packets.`,
  };
}
