import { RR_TYPES } from './constants';
import {
  normalizeFqdn,
  splitPresentationLabels,
  unescapePresentationLabel,
} from './encoding';
import type { DnsRecord } from './types';

/** RFC 1035 §2.3.4 / RFC 6672 §2.2 maximum uncompressed DNS wire name length in octets (including terminating 0x00). */
export const MAX_DNS_WIRE_NAME_OCTETS = 255;

/** RFC 1035 §2.3.4 maximum single DNS wire label length in octets. */
export const MAX_DNS_WIRE_LABEL_OCTETS = 63;

export interface DnameSubstitutionResult {
  /** Normalized queried owner name (strict descendant of `dnameOwner`). */
  qname: string;
  /** Normalized owner name of the `DNAME` record. */
  dnameOwner: string;
  /** Normalized target name from the `DNAME` RDATA. */
  dnameTarget: string;
  /** Leading relative labels of `qname` strictly below `dnameOwner` (at least 1 label). */
  prefixLabels: string[];
  /** Deterministic RFC 6672 §2.2 suffix-substituted target FQDN (`<prefixLabels>.<dnameTarget>`). */
  synthesizedTarget: string;
  /** Exact uncompressed RFC 1035 wire length of `synthesizedTarget` in octets (including root `0x00`). */
  wireOctetLength: number;
  /** True when any single label in `synthesizedTarget` exceeds 63 wire octets. */
  hasOversizedLabel: boolean;
  /** True when `wireOctetLength > 255` or `hasOversizedLabel`, requiring `RCODE 6 (YXDOMAIN)` per RFC 6672 §2.2. */
  overflowsWireLimit: boolean;
}

/**
 * Extracts the normalized target FQDN from a `DNAME` record (supporting both typed `DnameRdata` and legacy `GenericRdata`).
 */
export function extractDnameTarget(record: DnsRecord): string | null {
  if (record.type !== RR_TYPES.DNAME) return null;
  if (
    (record.parsed.kind === 'DNAME' || record.parsed.kind === 'GENERIC') &&
    record.parsed.target
  ) {
    return normalizeFqdn(record.parsed.target);
  }
  const raw = record.rdataText.trim();
  return raw ? normalizeFqdn(raw) : null;
}

/**
 * Extracts the normalized target FQDN from a `CNAME` record.
 */
export function extractCnameTarget(record: DnsRecord): string | null {
  if (record.type !== RR_TYPES.CNAME) return null;
  if (record.parsed.kind === 'GENERIC' && record.parsed.target) {
    return normalizeFqdn(record.parsed.target);
  }
  const raw = record.rdataText.trim();
  return raw ? normalizeFqdn(raw) : null;
}

/**
 * Computes the exact RFC 1035 uncompressed wire length (in octets, including length bytes and
 * trailing `0x00` root label) for any presentation-format FQDN, plus whether any label exceeds 63 octets.
 */
export function measureDnsWireName(fqdn: string): {
  wireOctetLength: number;
  hasOversizedLabel: boolean;
} {
  const labels = splitPresentationLabels(fqdn);
  if (labels.length === 0) {
    return { wireOctetLength: 1, hasOversizedLabel: false };
  }
  let total = 1; // terminating 0x00 root octet
  let hasOversizedLabel = false;
  for (const label of labels) {
    const labelBytes = unescapePresentationLabel(label, true);
    if (labelBytes.byteLength > MAX_DNS_WIRE_LABEL_OCTETS) {
      hasOversizedLabel = true;
    }
    total += 1 + labelBytes.byteLength;
  }
  return { wireOctetLength: total, hasOversizedLabel };
}

/**
 * Returns `true` iff `descendantFqdn` is a **strict** subdomain (at least 1 label deeper) of `ancestorFqdn`.
 * Per RFC 6672 §2.2, `DNAME` redirects only names strictly below its owner name — never the owner name itself.
 */
export function isStrictSubdomainOf(descendantFqdn: string, ancestorFqdn: string): boolean {
  const descNorm = normalizeFqdn(descendantFqdn);
  const ancNorm = normalizeFqdn(ancestorFqdn);
  if (descNorm === ancNorm) return false;
  if (ancNorm === '.') return descNorm !== '.';

  const descLabels = splitPresentationLabels(descNorm);
  const ancLabels = splitPresentationLabels(ancNorm);
  if (descLabels.length <= ancLabels.length) return false;

  const offset = descLabels.length - ancLabels.length;
  for (let i = 0; i < ancLabels.length; i++) {
    if (descLabels[offset + i]!.toLowerCase() !== ancLabels[i]!.toLowerCase()) {
      return false;
    }
  }
  return true;
}

/**
 * Applies the deterministic RFC 6672 §2.2 `DNAME` suffix substitution rule to `qname`.
 * Returns `null` when `qname` is equal to or outside `dnameOwner`.
 */
export function computeDnameSubstitution(
  qname: string,
  dnameOwner: string,
  dnameTarget: string
): DnameSubstitutionResult | null {
  const normQname = normalizeFqdn(qname);
  const normOwner = normalizeFqdn(dnameOwner);
  const normTarget = normalizeFqdn(dnameTarget);

  if (!isStrictSubdomainOf(normQname, normOwner)) {
    return null;
  }

  const qLabels = splitPresentationLabels(normQname);
  const ownerLabels = splitPresentationLabels(normOwner);
  const targetLabels = splitPresentationLabels(normTarget);

  const prefixCount = qLabels.length - ownerLabels.length;
  if (prefixCount <= 0) return null;

  const prefixLabels = qLabels.slice(0, prefixCount).map((l) => l.toLowerCase());
  const combinedLabels = [...prefixLabels, ...targetLabels.map((l) => l.toLowerCase())];
  const synthesizedTarget =
    combinedLabels.length === 0 ? '.' : `${combinedLabels.join('.')}.`;

  const { wireOctetLength, hasOversizedLabel } = measureDnsWireName(synthesizedTarget);
  const overflowsWireLimit = wireOctetLength > MAX_DNS_WIRE_NAME_OCTETS || hasOversizedLabel;

  return {
    qname: normQname,
    dnameOwner: normOwner,
    dnameTarget: normTarget,
    prefixLabels,
    synthesizedTarget,
    wireOctetLength,
    hasOversizedLabel,
    overflowsWireLimit,
  };
}

/**
 * Finds the deepest (closest-ancestor) `DNAME` record in `records` whose owner is a strict
 * ancestor of `qname`, and computes its RFC 6672 §2.2 substitution.
 */
export function findBestMatchingDnameInRecords(
  records: readonly DnsRecord[],
  qname: string
): {
  record: DnsRecord;
  dnameOwner: string;
  dnameTarget: string;
  substitution: DnameSubstitutionResult;
} | null {
  const normQname = normalizeFqdn(qname);
  let best: {
    record: DnsRecord;
    dnameOwner: string;
    dnameTarget: string;
    substitution: DnameSubstitutionResult;
    ownerDepth: number;
  } | null = null;

  for (const rec of records) {
    if (rec.type !== RR_TYPES.DNAME) continue;
    const target = extractDnameTarget(rec);
    if (!target) continue;
    const owner = normalizeFqdn(rec.name);
    const sub = computeDnameSubstitution(normQname, owner, target);
    if (!sub) continue;
    const depth = splitPresentationLabels(owner).length;
    if (!best || depth > best.ownerDepth) {
      best = {
        record: rec,
        dnameOwner: owner,
        dnameTarget: target,
        substitution: sub,
        ownerDepth: depth,
      };
    }
  }

  if (!best) return null;
  return {
    record: best.record,
    dnameOwner: best.dnameOwner,
    dnameTarget: best.dnameTarget,
    substitution: best.substitution,
  };
}
