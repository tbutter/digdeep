import type { DohResolverRole, TrustAnchor } from './constants';

export type ValidationStatus = 'secure' | 'insecure' | 'bogus' | 'warning' | 'indeterminate';

/**
 * Top-level snapshot verdict status:
 * - `'bogus'` is reserved strictly for RFC 4033 cryptographic DNSSEC chain-of-trust failures.
 * - `'policy-error'` denotes non-DNSSEC protocol, syntax, or policy errors (e.g. SPF >10-lookup
 *   `permerror` / `+all`, malformed DMARC/MTA-STS/BIMI/CAA syntax, broken MX, or invalid cert/key RDATA).
 */
export type SnapshotStatus = ValidationStatus | 'policy-error';

export type AnalysisMode = 'dnssec' | 'mail' | 'web' | 'consensus';

export interface DnsHeaderFlags {
  qr: boolean;
  opcode: number;
  aa: boolean;
  tc: boolean;
  rd: boolean;
  ra: boolean;
  z: number;
  ad: boolean;
  cd: boolean;
  rcode: number;
}

export interface DnsQuestion {
  name: string;
  type: number;
  typeName: string;
  qclass: number;
}

export interface EdeEntry {
  infoCode: number;
  name: string;
  extraText: string;
}

export interface ClientSubnetQueryOption {
  /** IANA Address Family: 1 = IPv4, 2 = IPv6 */
  family: 1 | 2;
  /** Canonical IPv4 or IPv6 network address */
  address: string;
  /** SOURCE PREFIX-LENGTH (0..32 for IPv4, 0..128 for IPv6) */
  sourcePrefixLength: number;
  /** SCOPE PREFIX-LENGTH (defaults to 0 in queries per RFC 7871 §6) */
  scopePrefixLength?: number;
}

export interface EdnsClientSubnet {
  /** IANA Address Family: 1 = IPv4, 2 = IPv6 */
  family: number;
  familyName: string;
  sourcePrefixLength: number;
  scopePrefixLength: number;
  /** Reconstructed IPv4 or IPv6 network address */
  address: string;
  /** Raw ADDRESS bytes hex on the wire */
  rawAddressHex: string;
  /** Number of ADDRESS octets carried in the option */
  addressByteLength: number;
  /** dig-style presentation string: "<address>/<source>/<scope>" */
  presentation: string;
  /** RFC 7871 §6 wire hygiene flags */
  hasNonZeroTailBits?: boolean;
  hasExcessAddressBytes?: boolean;
  invalidPrefixLength?: boolean;
}

export interface EdnsNsidInfo {
  /** Lowercase hex string of raw NSID octets (e.g. "68656c3032") */
  rawHex: string;
  /** Number of octets in the NSID option payload */
  byteLength: number;
  /** Printable ASCII representation when NSID bytes are printable ASCII (0x20..0x7E) */
  ascii?: string;
  /** Human-readable presentation string (`ascii` when printable, else `0x${rawHex}` or `(empty)`) */
  display: string;
}

export interface EdnsCookieInfo {
  /** 8-byte Client Cookie hex (16 hex chars), or partial hex if malformed (< 8B) */
  clientCookieHex: string;
  /** 8..32-byte Server Cookie hex when present */
  serverCookieHex?: string;
  /** Total byte length of Option 10 payload */
  byteLength: number;
  /** RFC 7873 §5.2.2 length compliance */
  status: 'client-only' | 'valid-pair' | 'malformed-length';
}

export interface EdnsPaddingInfo {
  /** Number of padding payload octets inside EDNS0 Option 12 */
  byteLength: number;
  /** RFC 7830 §3.1: true when all padding octets are 0x00 */
  allZeroBytes: boolean;
  /** Total DNS wire message length in bytes */
  packetWireSize: number;
  /** RFC 8467 §4.1: true when total message length is a multiple of 468 octets (recommended response block) */
  alignedTo468: boolean;
  /** RFC 8467 §4.1: true when total message length is a multiple of 128 octets (recommended query / fallback block) */
  alignedTo128: boolean;
}

export type DohPaddingStatus = 'padded-468' | 'padded-128' | 'padded-unaligned' | 'unpadded';

export interface EdnsInfo {
  udpPayloadSize: number;
  extendedRcode: number;
  version: number;
  doBit: boolean;
  flags: number;
  ede: EdeEntry[];
  ecs?: EdnsClientSubnet;
  /** RFC 5001 DNS Name Server Identifier (Option 3) */
  nsid?: EdnsNsidInfo;
  /** RFC 7873 DNS Cookie (Option 10) */
  cookie?: EdnsCookieInfo;
  /** RFC 7830 / RFC 8467 EDNS0 Padding (Option 12) */
  padding?: EdnsPaddingInfo;
}

export interface DnskeyRdata {
  kind: 'DNSKEY';
  flags: number;
  protocol: number;
  algorithm: number;
  publicKeyBase64: string;
  publicKeyHex: string;
  keyTag: number;
  isZoneKey: boolean;
  isSep: boolean;
  isRevoked: boolean;
  keySizeInfo: string;
}

export interface DsRdata {
  kind: 'DS';
  keyTag: number;
  algorithm: number;
  digestType: number;
  digestHex: string;
}

export interface RrsigRdata {
  kind: 'RRSIG';
  typeCovered: number;
  typeCoveredName: string;
  algorithm: number;
  labels: number;
  originalTtl: number;
  expiration: number; // unix epoch seconds
  inception: number; // unix epoch seconds
  keyTag: number;
  signerName: string;
  signatureBase64: string;
  /** Raw RRSIG RDATA prefix (18 bytes + canonical lowercased signer wire bytes) Base64 */
  signedHeaderBase64: string;
}

export interface NsecRdata {
  kind: 'NSEC';
  nextDomainName: string;
  types: number[];
  typeNames: string[];
}

export interface Nsec3Rdata {
  kind: 'NSEC3';
  hashAlgorithm: number;
  flags: number;
  optOut: boolean;
  iterations: number;
  saltHex: string;
  nextHashedOwnerBase32: string;
  types: number[];
  typeNames: string[];
}

export interface Nsec3ParamRdata {
  kind: 'NSEC3PARAM';
  hashAlgorithm: number;
  flags: number;
  iterations: number;
  saltHex: string;
}

export interface SoaRdata {
  kind: 'SOA';
  mname: string;
  rname: string;
  serial: number;
  refresh: number;
  retry: number;
  expire: number;
  minimum: number;
}

export interface MxRdata {
  kind: 'MX';
  preference: number;
  exchange: string;
}

export interface SrvRdata {
  kind: 'SRV';
  priority: number;
  weight: number;
  port: number;
  target: string;
}

export interface CaaRdata {
  kind: 'CAA';
  flags: number;
  tag: string;
  value: string;
}

export interface TxtRdata {
  kind: 'TXT';
  /** Individual <character-string> chunks inside this single TXT/SPF resource record */
  strings: string[];
  /** RFC 7208 §3.3 concatenated string without spaces (`strings.join('')`) */
  joinedText: string;
}

export interface TlsaRdata {
  kind: 'TLSA';
  usage: number;
  selector: number;
  matchingType: number;
  certAssociationHex: string;
}

export interface CsyncRdata {
  kind: 'CSYNC';
  soaSerial: number;
  flags: number;
  immediate: boolean;
  soaMinimum: boolean;
  types: number[];
  typeNames: string[];
}

export interface EchCipherSuite {
  kdfId: number;
  kdfName: string;
  aeadId: number;
  aeadName: string;
}

export interface EchConfigEntry {
  version: number;
  versionHex: string;
  configId: number;
  kemId: number;
  kemName: string;
  publicKeyLength: number;
  publicKeyHex: string;
  cipherSuites: EchCipherSuite[];
  maximumNameLength: number;
  publicName: string;
}

export interface SvcParamEntry {
  key: number;
  keyName: string;
  rawHex: string;
  valueText: string;
  mandatoryKeys?: string[];
  alpns?: string[];
  port?: number;
  ipv4Hints?: string[];
  ipv6Hints?: string[];
  echConfigListBase64?: string;
  echConfigs?: EchConfigEntry[];
  dohPath?: string;
}

export interface SvcbRdata {
  kind: 'SVCB';
  rrtypeName: 'SVCB' | 'HTTPS';
  priority: number;
  isAliasMode: boolean;
  target: string;
  params: SvcParamEntry[];
}

export interface SshfpRdata {
  kind: 'SSHFP';
  algorithm: number;
  algorithmName: string;
  fpType: number;
  fpTypeName: string;
  fingerprintHex: string;
}

export interface ZonemdRdata {
  kind: 'ZONEMD';
  serial: number;
  scheme: number;
  schemeName: string;
  hashAlgorithm: number;
  hashAlgorithmName: string;
  digestHex: string;
  digestByteLength: number;
  digestLengthValid: boolean;
}

export interface OpenpgpkeyRdata {
  kind: 'OPENPGPKEY';
  keyBase64: string;
  byteLength: number;
}

export interface DnameRdata {
  kind: 'DNAME';
  target: string;
}

export interface GenericRdata {
  kind: 'GENERIC';
  target?: string;
}

export type ParsedRdata =
  | DnskeyRdata
  | DsRdata
  | RrsigRdata
  | NsecRdata
  | Nsec3Rdata
  | Nsec3ParamRdata
  | SoaRdata
  | MxRdata
  | SrvRdata
  | CaaRdata
  | TxtRdata
  | TlsaRdata
  | CsyncRdata
  | SvcbRdata
  | SshfpRdata
  | ZonemdRdata
  | OpenpgpkeyRdata
  | DnameRdata
  | GenericRdata;

export interface DnsRecord {
  name: string; // normalized FQDN ("." or "example.com.")
  type: number;
  typeName: string;
  rrclass: number;
  ttl: number;
  rdataBase64: string;
  /** RFC 4034 §6.2 uncompressed & canonicalized RDATA for signature verification */
  canonicalRdataBase64: string;
  rdataText: string;
  parsed: ParsedRdata;
  section: 'answer' | 'authority' | 'additional';
}

export interface DnsPacket {
  id: number;
  flags: DnsHeaderFlags;
  questions: DnsQuestion[];
  answers: DnsRecord[];
  authorities: DnsRecord[];
  additionals: DnsRecord[];
  edns?: EdnsInfo;
  wireSize: number;
}

export interface DohQueryLog {
  id: string;
  qname: string;
  qtype: number;
  qtypeName: string;
  cd: boolean;
  doBit: boolean;
  endpoint: string;
  startedAt: number;
  latencyMs: number;
  httpStatus: number;
  wireBase64: string;
  requestWireBase64: string;
  packet: DnsPacket;
  purpose: string;
  /** RFC 7871 EDNS Client Subnet CIDR sent in the query (e.g. "71.252.0.0/24") */
  ecsSubnet?: string;
}

export interface RrsigVerification {
  id: string;
  rrsig: RrsigRdata;
  rrsigTtl: number;
  signerKeyTag: number;
  signerFound: boolean;
  cryptoValid: boolean;
  timeValid: boolean;
  notYetValid: boolean;
  expired: boolean;
  remainingSeconds: number;
  wildcardSynthesized: boolean;
  wildcardClosestEncloser?: string;
  ttlMismatch: boolean;
  algorithmWarning?: string;
  expirationWarning?: string;
  status: ValidationStatus;
  reason: string;
}

export interface DsVerification {
  id: string;
  ds: DsRdata;
  dsTtl: number;
  matchedKeyTag?: number;
  targetKeyFound: boolean;
  computedDigestHex?: string;
  digestValid: boolean;
  digestWarning?: string;
  algorithmWarning?: string;
  status: ValidationStatus;
  reason: string;
}

export interface NsecProofItem {
  kind: 'NSEC' | 'NSEC3';
  owner: string;
  next: string;
  types: string[];
  optOut?: boolean;
  iterations?: number;
  saltHex?: string;
  coversName?: string;
  coversHash?: string;
  matchesName?: string;
  matchesHash?: string;
  role: string;
}

export interface NegativeProofVerification {
  kind: 'NXDOMAIN' | 'NODATA' | 'YXDOMAIN' | 'INSECURE_DELEGATION' | 'WILDCARD';
  qname: string;
  qtype?: string;
  protocol: 'NSEC' | 'NSEC3' | 'NONE';
  valid: boolean;
  optOutUsed: boolean;
  computedHashes?: { label: string; name: string; hash: string }[];
  items: NsecProofItem[];
  status: ValidationStatus;
  summary: string;
}

export type DnskeyRole =
  | 'trust-anchor'
  | 'ksk'
  | 'zsk'
  | 'csk'
  | 'standby'
  | 'revoked'
  | 'missing';

export interface AnalyzedDnskey {
  id: string;
  zone: string;
  keyTag: number;
  flags: number;
  algorithm: number;
  protocol: number;
  keySizeInfo: string;
  publicKeyBase64: string;
  isSep: boolean;
  isZoneKey: boolean;
  isRevoked: boolean;
  role: DnskeyRole;
  trustAnchorLabel?: string;
  computedSha256?: string;
  computedSha384?: string;
  signsTypes: string[];
  matchedByParentDs: boolean;
  status: ValidationStatus;
  statusReason: string;
}

export interface AnalyzedRrset {
  id: string;
  zone: string;
  name: string;
  type: number;
  typeName: string;
  ttl: number;
  section: 'answer' | 'authority';
  records: DnsRecord[];
  rrsigs: RrsigVerification[];
  isQueryTarget: boolean;
  status: ValidationStatus;
  statusReason: string;
  /** Present when this CNAME RRset was server-synthesized from a covering RFC 6672 DNAME RRset */
  synthesizedFromDname?: {
    dnameRrsetId: string;
    dnameOwner: string;
    dnameTarget: string;
    prefixLabels: string[];
    wireOctetLength: number;
    ttlExceedsDname?: boolean;
  };
}

export interface NegativeNode {
  id: string;
  zone: string;
  qname: string;
  qtypeName: string;
  kind: 'NXDOMAIN' | 'NODATA' | 'YXDOMAIN';
  proof: NegativeProofVerification;
  coveringRrsetIds: string[];
  status: ValidationStatus;
}

export type RpkiValidationState =
  | 'valid'
  | 'invalid-asn'
  | 'invalid-length'
  | 'not-found'
  | 'error';

export interface RpkiRoaEntry {
  originAsn: number;
  prefix: string;
  maxLength: number;
  validity: string;
}

export interface RpkiRouteValidation {
  asn: number;
  prefix: string;
  status: RpkiValidationState;
  roas: RpkiRoaEntry[];
  validator?: string;
  summary: string;
}

export interface NameserverBogonIp {
  ip: string;
  family: 4 | 6;
  reason: string;
}

export interface NameserverEntry {
  hostname: string;
  ipv4: string[];
  ipv6: string[];
  status?: 'ok' | 'dangling' | 'nodata';
  addressStack?: 'dual-stack' | 'ipv4-only' | 'ipv6-only' | 'none';
  cnameChain?: string[];
  bogonIps?: NameserverBogonIp[];
  asns?: BgpAsnOrganization[];
  bgpPrefixes?: string[];
  country?: string;
  rir?: string;
  rpkiStatus?: RpkiValidationState;
  rpkiValidations?: RpkiRouteValidation[];
}

export interface CdsRecordDetail {
  keyTag: number;
  algorithm: number;
  digestType: number;
  digestHex: string;
  isDeleteSignal: boolean;
  matchesParentDs: boolean;
  matchesChildDnskey: boolean;
}

export interface CdnskeyRecordDetail {
  keyTag: number;
  flags: number;
  protocol: number;
  algorithm: number;
  publicKeyBase64: string;
  isDeleteSignal: boolean;
  matchesChildDnskey: boolean;
}

export interface CdsRolloverAnalysis {
  present: boolean;
  status: 'in-sync' | 'rollover-pending' | 'delete-signal' | 'unsigned-invalid' | 'not-published';
  cdsRecords: CdsRecordDetail[];
  cdnskeyRecords: CdnskeyRecordDetail[];
  cdsDnssecStatus?: ValidationStatus;
  cdnskeyDnssecStatus?: ValidationStatus;
  signedByKsk: boolean;
  parentDsKeyTags: number[];
  childCdsKeyTags: number[];
  summary: string;
}

export interface SoaTimerIssue {
  parameter: 'refresh' | 'retry' | 'expire' | 'minimum';
  value: number;
  severity: 'warning' | 'info';
  message: string;
  rfc: string;
}

export interface SoaAuditSummary {
  valid: boolean;
  issues: SoaTimerIssue[];
  summary: string;
}

export interface NsDiversityAnalysis {
  nameserverCount: number;
  probedCount?: number;
  uniqueAsns: BgpAsnOrganization[];
  uniquePrefixes: string[];
  hasIpv4: boolean;
  hasIpv6: boolean;
  ipv4NsCount?: number;
  ipv6NsCount?: number;
  dualStackNsCount?: number;
  dualStackReady?: boolean;
  ipv4OnlyHosts?: string[];
  ipv6OnlyHosts?: string[];
  cnameHosts?: string[];
  bogonHosts?: string[];
  danglingHosts: string[];
  singleAsn: boolean;
  singlePrefix: boolean;
  status: 'diverse' | 'single-asn' | 'single-prefix' | 'dangling' | 'insufficient';
  summary: string;
}

export interface NsObservationEntry {
  sourceQueryId: string;
  qname: string;
  qtypeName: string;
  section: 'answer' | 'authority';
  endpoint: string;
  nsTargets: string[];
  missingTargets: string[];
  extraTargets: string[];
  matchesAuthoritative: boolean;
}

export interface NsConsistencyAudit {
  authoritativeNs: string[];
  checkedObservations: number;
  consistent: boolean;
  divergentObservations: NsObservationEntry[];
  summary: string;
}

export interface ZonemdRecordDetail {
  serial: number;
  scheme: number;
  schemeName: string;
  hashAlgorithm: number;
  hashAlgorithmName: string;
  digestHex: string;
  digestByteLength: number;
  digestLengthValid: boolean;
  serialMatchesSoa: boolean;
}

export interface ZonemdAuditSummary {
  present: boolean;
  status: 'valid-sync' | 'serial-mismatch' | 'invalid-digest' | 'unsigned-warning' | 'not-published';
  dnssecStatus?: ValidationStatus;
  soaSerial?: number;
  records: ZonemdRecordDetail[];
  summary: string;
}

export interface DnsblProviderResult {
  id: string;
  label: string;
  zone: string;
  category: 'spam' | 'exploit' | 'reputation' | 'tor';
  qname: string;
  status: 'clean' | 'listed' | 'admin-blocked' | 'error';
  returnCodes: string[];
  reasons: string[];
}

export interface DnsblAuditSummary {
  ip: string;
  checkedCount: number;
  listedCount: number;
  status: 'all-clean' | 'listed' | 'not-applicable' | 'unchecked';
  providers: DnsblProviderResult[];
  summary: string;
}

export interface WildcardProbeTypeResult {
  qtype: 'A' | 'AAAA' | 'MX';
  qname: string;
  rcode: number;
  rcodeName: string;
  synthesized: boolean;
  cnameChain: string[];
  answerValues: string[];
  expansionMode: 'rfc4035-wildcard' | 'online-signed' | 'unsigned' | 'none';
  wildcardSourceName?: string;
  closestEncloser?: string;
  rrsigLabels?: number;
  qnameLabels?: number;
  rrsigStatus?: ValidationStatus;
  nsecNextCloserValid?: boolean;
  nsecProofProtocol?: 'NSEC' | 'NSEC3' | 'NONE';
  nsecProofSummary?: string;
  dnssecStatus: ValidationStatus;
}

export interface WildcardAuditSummary {
  probeQname: string;
  wildcardDetected: boolean;
  wildcardTypes: ('A' | 'AAAA' | 'MX')[];
  hasWildcardMx: boolean;
  status: 'no-wildcard' | 'wildcard-active' | 'wildcard-mx-risk' | 'wildcard-bogus';
  dnssecStatus: ValidationStatus;
  probes: WildcardProbeTypeResult[];
  summary: string;
}

export type TxtRecordCategory =
  | 'email-auth'
  | 'tls-security'
  | 'saas-verification'
  | 'ca-validation'
  | 'decentralized-id'
  | 'custom-other';

export interface TxtVerificationEntry {
  rawText: string;
  byteLength: number;
  category: TxtRecordCategory;
  provider: string;
  keyPrefix?: string;
  tokenValue?: string;
  status: 'valid' | 'duplicate' | 'misplaced-at-apex' | 'malformed';
  issue?: string;
}

export interface TxtHygieneAudit {
  recordCount: number;
  totalWireBytes: number;
  saasVerificationCount: number;
  duplicateCount: number;
  misplacedCount: number;
  malformedCount: number;
  bloatWarning: boolean;
  status: 'clean' | 'info-saas' | 'warning';
  entries: TxtVerificationEntry[];
  summary: string;
}

export interface ZoneAnalysis {
  zoneName: string; // "." or "com." or "cloudflare.com."
  parentZone: string | null;
  depth: number;
  status: ValidationStatus;
  statusReason: string;
  nsecMode: 'NSEC' | 'NSEC3' | 'NSEC3-OPTOUT' | 'UNSIGNED';
  dnskeys: AnalyzedDnskey[];
  /** DS records in the PARENT zone delegating to THIS zone */
  parentDsRrsetId?: string;
  dsVerifications: DsVerification[];
  /** Trust anchor match(es) if this zone is anchored directly (e.g. root ".") */
  trustAnchorMatches: {
    anchorId: string;
    label: string;
    keyTag: number;
    matched: boolean;
    computedDigestHex?: string;
    expectedDigestHex: string;
  }[];
  /** If parent zone has no DS, the NSEC/NSEC3 proof of insecure delegation from parent */
  insecureDelegationProof?: NegativeProofVerification;
  rrsets: AnalyzedRrset[];
  negativeNodes: NegativeNode[];
  nameservers: NameserverEntry[];
  soa?: SoaRdata;
  soaAudit?: SoaAuditSummary;
  cdsRollover?: CdsRolloverAnalysis;
  nsDiversity?: NsDiversityAnalysis;
  nsConsistency?: NsConsistencyAudit;
  zonemd?: ZonemdAuditSummary;
  wildcardAudit?: WildcardAuditSummary;
  txtHygiene?: TxtHygieneAudit;
}

export interface CnameEdge {
  id: string;
  fromRrsetId: string;
  fromName: string;
  toName: string;
  toRrsetId?: string;
  toNegativeNodeId?: string;
  qtypeName: string;
  /** Set when this CNAME hop was synthesized from an RFC 6672 DNAME RRset */
  synthesizedByDnameRrsetId?: string;
  /** True when the response carried only the DNAME RRset (no explicit synthesized CNAME RRset) */
  isDnameDirect?: boolean;
}

export interface DnameEdge {
  id: string;
  dnameRrsetId: string;
  dnameOwner: string;
  dnameTarget: string;
  queriedName: string;
  prefixLabels: string[];
  synthesizedTarget: string;
  wireOctetLength: number;
  overflowsWireLimit: boolean;
  synthesizedCnameRrsetId?: string;
  toRrsetId?: string;
  toNegativeNodeId?: string;
  qtypeName: string;
}

export interface AuditFinding {
  id: string;
  severity: 'error' | 'warning' | 'info';
  code: string;
  title: string;
  detail: string;
  remediation?: string;
  rfc?: string;
  zone?: string;
  targetId?: string;
}

export interface ResolverVerdict {
  qname: string;
  qtypeName: string;
  rcode: number;
  rcodeName: string;
  adBit: boolean;
  ede: EdeEntry[];
  latencyMs: number;
  nsid?: EdnsNsidInfo;
  padding?: EdnsPaddingInfo;
}

export type DaneHostStatus =
  | 'dane-valid'
  | 'dane-warning'
  | 'dane-unsigned-ignored'
  | 'dane-bogus'
  | 'no-tlsa-secure'
  | 'no-tlsa-unsigned';

export interface TlsaRecordDetail {
  ownerName: string;
  ttl: number;
  usage: number;
  usageMnemonic: string;
  usageDescription: string;
  selector: number;
  selectorMnemonic: string;
  matchingType: number;
  matchingTypeMnemonic: string;
  certAssociationHex: string;
  smtpRecommended: boolean;
  rdataValid: boolean;
  issues: string[];
}

export type FcrdnsStatus = 'valid' | 'ptr-mismatch' | 'no-ptr' | 'temperror' | 'unchecked';

export interface MxAddressEntry {
  ip: string;
  family: 4 | 6;
  isPublic: boolean;
  note?: string;
  ptrQname?: string;
  ptrTargets?: string[];
  ptrDnssecStatus?: ValidationStatus;
  ptrRrsetId?: string;
  ptrNegativeNodeId?: string;
  fcrdnsStatus?: FcrdnsStatus;
  fcrdnsMatchedNames?: string[];
  dnsbl?: DnsblAuditSummary;
}

export interface MxHostAnalysis {
  preference: number;
  exchange: string;
  displayExchange: string;
  isNullMx: boolean;
  isIpLiteral: boolean;
  cnameChain: string[];
  addresses: MxAddressEntry[];
  ipv4Status: ValidationStatus;
  ipv6Status: ValidationStatus;
  addressRrsetIds: string[];
  dane: {
    qname: string;
    resolvedOwner: string;
    cnameChain: string[];
    status: DaneHostStatus;
    dnssecStatus: ValidationStatus;
    rrsetId?: string;
    negativeNodeId?: string;
    records: TlsaRecordDetail[];
    rolloverReady: boolean;
    summary: string;
  };
}

export type SpfQualifier = '+' | '-' | '~' | '?';

export interface SpfTerm {
  raw: string;
  kind: 'version' | 'mechanism' | 'modifier' | 'unknown';
  qualifier?: SpfQualifier;
  mechanism?: 'all' | 'include' | 'a' | 'mx' | 'ptr' | 'ip4' | 'ip6' | 'exists';
  modifier?: string;
  value?: string;
  cidr4?: number;
  cidr6?: number;
  countsTowardLookupLimit: boolean;
  syntaxValid: boolean;
  error?: string;
  warning?: string;
  resolvedIps?: string[];
  isVoidLookup?: boolean;
  unreachableAfterAll?: boolean;
  macros?: string[];
  broadCidr?: boolean;
  childNode?: SpfDomainNode;
}

export interface SpfMacroTokenDetail {
  raw: string;
  letter?: string;
  keepRightParts?: number;
  reverse?: boolean;
  delimiters?: string;
  urlEncoded?: boolean;
  replacement: string;
  description: string;
}

export interface SpfMacroExpansionPreview {
  domain: string;
  displayDomain: string;
  termRaw: string;
  mechanismOrModifier: string;
  originalSpec: string;
  expandedSpec: string;
  tokens: SpfMacroTokenDetail[];
}

export type SpfSenderEvaluationDisposition =
  | 'pass'
  | 'fail'
  | 'softfail'
  | 'neutral'
  | 'permerror'
  | 'temperror'
  | 'none';

export interface SpfSenderEvaluationStep {
  domain: string;
  displayDomain: string;
  termRaw: string;
  mechanismOrModifier: string;
  outcome:
    | 'matched'
    | 'not-matched'
    | 'entered-include'
    | 'entered-redirect'
    | 'macro-runtime'
    | 'error';
  detail: string;
}

export interface SpfSenderEvaluationResult {
  validIp: boolean;
  candidateIp: string;
  normalizedIp?: string;
  family?: 4 | 6;
  sender: string;
  helo: string;
  disposition: SpfSenderEvaluationDisposition;
  qualifier?: SpfQualifier;
  matchedDomain?: string;
  matchedDisplayDomain?: string;
  matchedTermRaw?: string;
  matchedMechanism?: string;
  matchedNetworkOrHost?: string;
  tracePath: string[];
  steps: SpfSenderEvaluationStep[];
  macroExpansions: SpfMacroExpansionPreview[];
  summary: string;
  error?: string;
}

export interface SpfDomainNode {
  domain: string;
  displayDomain: string;
  via: 'root' | 'include' | 'redirect';
  depth: number;
  spfRecords: string[];
  legacySpfType99Records?: string[];
  dnssecStatus?: ValidationStatus;
  adBit?: boolean;
  rcodeName?: string;
  terms: SpfTerm[];
  error?: string;
  loopDetected?: boolean;
}

export type SpfPolicyVerdict =
  | 'strict-fail'
  | 'soft-fail'
  | 'neutral'
  | 'pass-all'
  | 'no-default'
  | 'permerror'
  | 'temperror'
  | 'none';

export type DmarcPolicyValue = 'none' | 'quarantine' | 'reject';

export type DmarcVerdict =
  | 'reject'
  | 'quarantine'
  | 'monitor-only'
  | 'invalid'
  | 'temperror'
  | 'none';

export interface DmarcUriDetail {
  raw: string;
  uri: string;
  scheme: string;
  addressOrHost?: string;
  reportDomain?: string;
  maxSizeSpec?: string;
  syntaxValid: boolean;
  isExternalDomain: boolean;
  externalAuthorized?: 'authorized' | 'unauthorized' | 'unchecked';
  externalVerifyQname?: string;
  error?: string;
}

export interface DmarcTagItem {
  tag: string;
  value: string;
  known: boolean;
  valid: boolean;
  note?: string;
}

export interface DmarcAnalysis {
  present: boolean;
  verdict: DmarcVerdict;
  queriedOwner: string;
  effectiveOwner: string;
  cnameChain: string[];
  usedOrgFallback: boolean;
  orgDomain?: string;
  dnssecStatus: ValidationStatus;
  txtRrsetId?: string;
  negativeNodeId?: string;
  rawRecord?: string;
  allDmarcRecords: string[];
  policy?: DmarcPolicyValue;
  subdomainPolicy?: DmarcPolicyValue;
  nonExistentSubdomainPolicy?: DmarcPolicyValue;
  adkim: 'r' | 's';
  aspf: 'r' | 's';
  pct: number;
  rua: DmarcUriDetail[];
  ruf: DmarcUriDetail[];
  fo: string;
  ri: number;
  tags: DmarcTagItem[];
  issues: string[];
  summary: string;
}

export type DkimKeyStatus = 'valid' | 'warning' | 'revoked' | 'weak' | 'invalid' | 'missing';

export interface DkimSelectorResult {
  selector: string;
  source: 'custom' | 'auto';
  qname: string;
  resolvedOwner: string;
  cnameChain: string[];
  present: boolean;
  status: DkimKeyStatus;
  dnssecStatus: ValidationStatus;
  txtRrsetId?: string;
  negativeNodeId?: string;
  rawRecord?: string;
  allRecords: string[];
  version?: string;
  keyType: string;
  keyBits?: number;
  rsaExponent?: number;
  publicKeyBase64?: string;
  hashAlgorithms?: string[];
  serviceTypes?: string[];
  flags: string[];
  notesTag?: string;
  isTestingMode: boolean;
  isStrictSubdomain: boolean;
  issues: string[];
  summary: string;
}

export interface DkimAnalysis {
  status: 'verified' | 'warning' | 'broken' | 'not-found';
  probedSelectors: string[];
  customSelectors: string[];
  selectors: DkimSelectorResult[];
  summary: string;
}

export interface MtaStsPolicyFetchResult {
  url: string;
  fetchedAt: number;
  ok: boolean;
  httpStatus?: number;
  contentType?: string;
  rawBody?: string;
  corsOrNetworkError?: string;
}

export type MtaStsMode = 'enforce' | 'testing' | 'none';

export interface MtaStsPolicyData {
  version?: string;
  mode?: MtaStsMode;
  maxAge?: number;
  mxPatterns: string[];
  matchedMxHosts: string[];
  unmatchedMxHosts: string[];
  valid: boolean;
  issues: string[];
}

export interface MtaStsAnalysis {
  present: boolean;
  status: 'enforce' | 'testing' | 'dns-only' | 'none-mode' | 'invalid' | 'not-deployed';
  qname: string;
  resolvedOwner: string;
  cnameChain: string[];
  dnssecStatus: ValidationStatus;
  txtRrsetId?: string;
  negativeNodeId?: string;
  rawRecord?: string;
  allStsRecords: string[];
  version?: string;
  policyId?: string;
  extensions: { key: string; value: string }[];
  policyUrl: string;
  policyFetch?: MtaStsPolicyFetchResult;
  policy?: MtaStsPolicyData;
  issues: string[];
  summary: string;
}

export interface TlsRptUriDetail {
  raw: string;
  uri: string;
  scheme: string;
  syntaxValid: boolean;
  error?: string;
}

export interface TlsRptAnalysis {
  present: boolean;
  status: 'valid' | 'warning' | 'invalid' | 'not-deployed';
  qname: string;
  resolvedOwner: string;
  cnameChain: string[];
  dnssecStatus: ValidationStatus;
  txtRrsetId?: string;
  negativeNodeId?: string;
  rawRecord?: string;
  allTlsRptRecords: string[];
  version?: string;
  rua: TlsRptUriDetail[];
  extensions: { key: string; value: string }[];
  issues: string[];
  summary: string;
}

export interface BimiAnalysis {
  present: boolean;
  status: 'valid' | 'declined' | 'dmarc-ineligible' | 'warning' | 'invalid' | 'not-deployed';
  selector: string;
  qname: string;
  resolvedOwner: string;
  cnameChain: string[];
  dnssecStatus: ValidationStatus;
  txtRrsetId?: string;
  negativeNodeId?: string;
  rawRecord?: string;
  allBimiRecords: string[];
  version?: string;
  logoUrl?: string;
  authorityUrl?: string;
  dmarcEligible: boolean;
  dmarcEligibilityReason: string;
  issues: string[];
  summary: string;
}

export interface SrvServiceRecordEntry {
  priority: number;
  weight: number;
  port: number;
  target: string;
  isNullService: boolean;
}

export interface SrvDiscoveredService {
  prefix: string;
  qname: string;
  label: string;
  category:
    | 'mail-groupware'
    | 'federation-chat'
    | 'mail-autodiscover'
    | 'mail-submission'
    | 'mail-access'
    | 'calendar-contacts'
    | 'messaging';
  rfc: string;
  present: boolean;
  status: 'active' | 'disabled-explicitly' | 'not-published';
  dnssecStatus: ValidationStatus;
  rrsetId?: string;
  records: SrvServiceRecordEntry[];
}

export interface SrvDiscoveryAnalysis {
  probedCount: number;
  activeCount: number;
  disabledCount: number;
  services: SrvDiscoveredService[];
  summary: string;
}

export interface MailAnalysisResult {
  mxStatus: 'valid' | 'null-mx' | 'implicit-a' | 'warning' | 'broken' | 'none';
  mxDnssecStatus: ValidationStatus;
  mxRrsetId?: string;
  mxAtCname?: string;
  mxHosts: MxHostAnalysis[];
  implicitFallbackAddresses?: MxAddressEntry[];
  daneStatus:
    | 'all-valid'
    | 'partial'
    | 'unsigned-ignored'
    | 'bogus'
    | 'not-deployed'
    | 'not-applicable';
  daneSummary: string;
  spf: {
    present: boolean;
    verdict: SpfPolicyVerdict;
    dnsLookupCount: number;
    dnsLookupLimit: number;
    voidLookupCount: number;
    voidLookupLimit: number;
    dnssecStatus: ValidationStatus;
    txtRrsetId?: string;
    rawRecord?: string;
    allSpfRecords: string[];
    legacySpfRecords: string[];
    effectiveAllQualifier?: SpfQualifier;
    rootNode: SpfDomainNode;
    summary: string;
  };
  dmarc: DmarcAnalysis;
  dkim: DkimAnalysis;
  mtaSts: MtaStsAnalysis;
  tlsRpt: TlsRptAnalysis;
  bimi: BimiAnalysis;
  fcrdnsSummary: {
    checkedIpCount: number;
    validCount: number;
    noPtrCount: number;
    mismatchCount: number;
    status: 'all-valid' | 'partial' | 'broken' | 'not-applicable' | 'unchecked';
    summary: string;
  };
  srvDiscovery?: SrvDiscoveryAnalysis;
}

export interface ReversePtrTargetEntry {
  hostname: string;
  displayHostname: string;
  forwardStatus: 'match' | 'mismatch' | 'nxdomain' | 'nodata' | 'temperror' | 'unchecked';
  forwardIpv4: string[];
  forwardIpv6: string[];
  forwardDnssecStatus: ValidationStatus;
}

export interface BgpAsnOrganization {
  asn: number;
  asName?: string;
  country?: string;
  rir?: string;
  allocatedDate?: string;
}

export interface ReverseIpBgpInfo {
  originQueryName: string;
  bgpPrefix?: string;
  country?: string;
  rir?: string;
  allocatedDate?: string;
  asns: BgpAsnOrganization[];
  rawOriginTxt?: string;
  rpki?: RpkiRouteValidation;
  rpkiValidations?: RpkiRouteValidation[];
}

export interface ReverseDnsAnalysis {
  ip: string;
  family: 4 | 6;
  arpaFqdn: string;
  displayArpa: string;
  isPublic: boolean;
  specialRangeNote?: string;
  ptrStatus: 'resolved' | 'nxdomain' | 'nodata' | 'servfail';
  ptrDnssecStatus: ValidationStatus;
  ptrRrsetId?: string;
  ptrNegativeNodeId?: string;
  cnameChain: string[];
  isRfc2317ClasslessDelegation: boolean;
  delegationMechanism?: 'cname' | 'dname' | 'direct-rfc2317';
  dnameDelegation?: {
    dnameOwner: string;
    dnameTarget: string;
  };
  targets: ReversePtrTargetEntry[];
  fcrdnsStatus: 'valid' | 'partial' | 'ptr-mismatch' | 'no-ptr' | 'temperror' | 'not-applicable';
  fcrdnsSummary: string;
  bgp?: ReverseIpBgpInfo;
  dnsbl?: DnsblAuditSummary;
}

export interface WebSvcbRecordDetail {
  ownerName: string;
  rrtypeName: 'HTTPS' | 'SVCB';
  ttl: number;
  priority: number;
  isAliasMode: boolean;
  target: string;
  params: SvcParamEntry[];
  alpns: string[];
  hasH3: boolean;
  hasH2: boolean;
  noDefaultAlpn: boolean;
  port?: number;
  ipv4Hints: string[];
  ipv6Hints: string[];
  ipv4HintsMatched: string[];
  ipv4HintsDrifted: string[];
  ipv6HintsMatched: string[];
  ipv6HintsDrifted: string[];
  echConfigs: EchConfigEntry[];
  issues: string[];
}

export interface CaaRecordEntry {
  ownerName: string;
  flags: number;
  critical: boolean;
  tag: string;
  rawValue: string;
  caDomain?: string;
  parameters: { key: string; value: string }[];
  recognizedTag: boolean;
  valid: boolean;
  issues: string[];
}

export interface CaaTreeHop {
  name: string;
  displayName: string;
  depth: number;
  dnssecStatus: ValidationStatus;
  rrsetId?: string;
  negativeNodeId?: string;
  records: CaaRecordEntry[];
  isEffectivePolicySource: boolean;
}

export interface WebCaaAnalysis {
  status: 'enforced' | 'inherited' | 'permissive' | 'unprotected' | 'invalid';
  effectiveOwner?: string;
  dnssecStatus: ValidationStatus;
  hops: CaaTreeHop[];
  issueCas: string[];
  issuewildCas: string[];
  iodefUris: string[];
  hasAcmeAccountBinding: boolean;
  hasCriticalUnknownTag: boolean;
  issues: string[];
  summary: string;
}

export interface SshfpRecordDetail {
  ownerName: string;
  ttl: number;
  algorithm: number;
  algorithmName: string;
  fpType: number;
  fpTypeName: string;
  fingerprintHex: string;
  deprecated: boolean;
  valid: boolean;
  issues: string[];
}

export interface RawCtIssuanceEntry {
  id: string;
  dnsNames: string[];
  issuerFriendlyName: string;
  issuerDn: string;
  notBefore: string;
  notAfter: string;
  revoked: boolean;
  certSha256?: string;
  pubkeySha256?: string;
  issuerPubkeySha256?: string;
}

export interface CtLogFetchResult {
  source: 'certspotter' | 'crt.sh' | 'unavailable';
  url: string;
  fetchedAt: number;
  ok: boolean;
  httpStatus?: number;
  includeSubdomains?: boolean;
  entries: RawCtIssuanceEntry[];
  error?: string;
}

export interface CtCertificateEntry {
  id: string;
  dnsNames: string[];
  hasWildcardForTarget: boolean;
  coversTargetDirectly: boolean;
  issuerFriendlyName: string;
  issuerDn: string;
  mappedCaaDomains: string[];
  notBefore: string;
  notAfter: string;
  isExpired: boolean;
  revoked: boolean;
  certSha256?: string;
  pubkeySha256?: string;
  issuerPubkeySha256?: string;
  caaAuthorized: 'authorized' | 'unauthorized-ca' | 'unauthorized-wildcard' | 'unrestricted';
  caaNote: string;
  effectiveCaaOwners?: string[];
  matchesTlsa?: boolean;
  matchedTlsaSummary?: string;
}

export interface CtSubdomainCaaPolicy {
  owner: string;
  displayOwner: string;
  issueCas: string[];
  issuewildCas: string[];
  records: CaaRecordEntry[];
}

export interface CtIssuerSummary {
  friendlyName: string;
  mappedCaaDomains: string[];
  activeCertCount: number;
  wildcardCertCount: number;
  latestNotBefore: string;
  caaAuthorized: boolean;
  authorizedForIssue: boolean;
  authorizedForWildcard: boolean;
}

export interface WebCtAnalysis {
  status:
    | 'caa-compliant'
    | 'caa-mismatch'
    | 'unrestricted'
    | 'no-active-certs'
    | 'unavailable';
  source: 'certspotter' | 'crt.sh' | 'unavailable';
  queriedDomain: string;
  fetchedAt?: number;
  error?: string;
  totalEntries: number;
  activeCertCount: number;
  expiredCertCount: number;
  mismatchedActiveCertCount: number;
  issuers: CtIssuerSummary[];
  certificates: CtCertificateEntry[];
  discoveredSubdomains: string[];
  subdomainCaaPolicies?: CtSubdomainCaaPolicy[];
  tlsaMatchedCertCount: number;
  summary: string;
}

export interface WebAnalysisResult {
  targetDomain: string;
  displayDomain: string;
  cnameChain: string[];
  ipv4Addresses: string[];
  ipv6Addresses: string[];
  addressDnssecStatus: ValidationStatus;
  httpsStatus: 'ech-enabled' | 'valid' | 'alias-mode' | 'warning' | 'not-deployed' | 'bogus';
  httpsDnssecStatus: ValidationStatus;
  httpsRrsetId?: string;
  httpsNegativeNodeId?: string;
  httpsRecords: WebSvcbRecordDetail[];
  svcbRecords: WebSvcbRecordDetail[];
  supportsHttp3: boolean;
  supportsHttp2: boolean;
  echEnabled: boolean;
  echPublicNames: string[];
  ipHintStatus: 'matched' | 'drift-detected' | 'not-used';
  httpsSummary: string;
  caa: WebCaaAnalysis;
  webDane: {
    qname: string;
    resolvedOwner: string;
    cnameChain: string[];
    status: DaneHostStatus;
    dnssecStatus: ValidationStatus;
    rrsetId?: string;
    negativeNodeId?: string;
    records: TlsaRecordDetail[];
    rolloverReady: boolean;
    summary: string;
  };
  sshfp: {
    present: boolean;
    status: 'secure' | 'insecure-ignored' | 'warning' | 'bogus' | 'not-deployed';
    dnssecStatus: ValidationStatus;
    rrsetId?: string;
    negativeNodeId?: string;
    records: SshfpRecordDetail[];
    summary: string;
  };
  ctAnalysis?: WebCtAnalysis;
}

export type ConsensusResolverClassification =
  | 'resolved-secure'
  | 'resolved-insecure'
  | 'nxdomain'
  | 'nodata'
  | 'dnssec-bogus'
  | 'policy-blocked'
  | 'upstream-error'
  | 'unreachable';

export interface ConsensusResolverRow {
  endpoint: string;
  shortLabel: string;
  provider: string;
  role: DohResolverRole;
  reachable: boolean;
  error?: string;
  latencyMs: number;
  rcode: number;
  rcodeName: string;
  adBit: boolean;
  ipv4Answers: string[];
  ipv6Answers: string[];
  cnameChain: string[];
  soaSerial?: number;
  soaZone?: string;
  dsKeyTags: number[];
  dnskeyKeyTags: number[];
  ede: EdeEntry[];
  nsid?: EdnsNsidInfo;
  distinctNsidPops?: string[];
  padding?: EdnsPaddingInfo;
  dohPaddingStatus?: DohPaddingStatus;
  cookie?: EdnsCookieInfo;
  isSinkholed: boolean;
  classification: ConsensusResolverClassification;
  summary: string;
}

export interface ConsensusEdnsTelemetrySummary {
  nsidResolvers: { shortLabel: string; provider: string; nsid: string; distinctPops: string[] }[];
  nsidSuppressedResolvers: string[];
  padded468Resolvers: string[];
  padded128Resolvers: string[];
  paddedUnalignedResolvers: string[];
  unpaddedResolvers: string[];
}

export interface ConsensusAnalysisResult {
  targetDomain: string;
  displayDomain: string;
  soaZone: string;
  resolvers: ConsensusResolverRow[];
  reachableCount: number;
  unfilteredResolvedCount: number;
  protectiveBlockedResolvers: string[];
  dnssecBogusResolvers: string[];
  upstreamErrorResolvers: string[];
  adBitConsensus: 'all-ad' | 'all-unsigned' | 'mixed-ad' | 'all-failed';
  rcodeConsensus: 'unanimous' | 'protective-filtered' | 'divergent';
  answerConsensus: 'identical' | 'geodns-anycast' | 'protective-sinkhole' | 'divergent' | 'no-answers';
  soaSerialConsensus: 'synchronized' | 'skew-detected' | 'unavailable';
  uniqueSoaSerials: { serial: number; resolvers: string[] }[];
  keyTagConsensus: 'synchronized' | 'rollover-skew' | 'unsigned';
  edeHighlights: {
    resolverLabel: string;
    infoCode: number;
    name: string;
    category: 'dnssec-bogus' | 'policy-blocked' | 'upstream-reachability' | 'other';
    extraText?: string;
  }[];
  ednsTelemetry?: ConsensusEdnsTelemetrySummary;
  overallVerdict:
    | 'unanimous-secure'
    | 'unanimous-unsigned'
    | 'geodns-consistent'
    | 'protective-blocked'
    | 'propagation-skew'
    | 'dnssec-bogus'
    | 'split-horizon-divergent';
  summary: string;
  ecsGeo?: EcsGeoAnalysisResult;
}

export interface EcsAddressProbeResult {
  qtype: 'A' | 'AAAA';
  querySubnet: string;
  sourcePrefixLength: number;
  reachable: boolean;
  latencyMs: number;
  rcode: number;
  rcodeName: string;
  adBit: boolean;
  responseEcs?: EdnsClientSubnet;
  cnameChain: string[];
  terminalOwner: string;
  answers: string[];
  minTtl?: number;
  ede: EdeEntry[];
  isDanglingCname: boolean;
  isCacheBustingScope: boolean;
  hasWireAnomaly: boolean;
  wireAnomalyNotes: string[];
}

export interface EcsRegionProbeRow {
  regionId: string;
  regionLabel: string;
  locationHint: string;
  isPrivacyOptOut: boolean;
  ipv4: EcsAddressProbeResult;
  ipv6: EcsAddressProbeResult;
  asns: BgpAsnOrganization[];
  bgpPrefixes: string[];
  countries: string[];
  rpkiStatus?: RpkiValidationState;
  rpkiValidations?: RpkiRouteValidation[];
}

export interface EcsGeoAnalysisResult {
  ecsEndpoint: string;
  ecsEndpointLabel: string;
  ecsSupportedByResolver: boolean;
  regions: EcsRegionProbeRow[];
  steeringModel: 'geodns-ip' | 'geodns-cname' | 'anycast-uniform' | 'partial-or-error';
  uniqueIpv4PoolCount: number;
  uniqueIpv6PoolCount: number;
  uniqueCnameTargets: string[];
  ipv4ScopeRange: { min: number; max: number } | null;
  ipv6ScopeRange: { min: number; max: number } | null;
  optOutHonored: boolean;
  cacheBustingRegions: string[];
  anomalyRegions: string[];
  summary: string;
}

export interface OpenPgpSubkeyInfo {
  version: number;
  algorithmId: number;
  algorithmName: string;
  curveOrBits: string;
  fingerprintHex: string;
  keyIdHex: string;
  createdAtSec: number;
  expiresAtSec?: number;
  isExpired: boolean;
  isRevoked: boolean;
  keyFlags: string[];
}

export interface DecodedOpenPgpTransferableKey {
  version: number;
  algorithmId: number;
  algorithmName: string;
  curveOrBits: string;
  fingerprintHex: string;
  keyIdHex: string;
  createdAtSec: number;
  expiresAtSec?: number;
  isExpired: boolean;
  isRevoked: boolean;
  keyFlags: string[];
  userIds: string[];
  userAttributeCount: number;
  subkeys: OpenPgpSubkeyInfo[];
  armoredPublicKey: string;
  byteLength: number;
  matchesQueriedEmail?: boolean;
  parseWarning?: string;
}

export interface DecodedX509Certificate {
  version: number;
  serialHex: string;
  signatureAlgorithm: string;
  subject: string;
  subjectEmailAddresses: string[];
  sanRfc822Names: string[];
  sanDnsNames: string[];
  issuer: string;
  isSelfIssued: boolean;
  notBeforeSec: number;
  notBeforeIso: string;
  notAfterSec: number;
  notAfterIso: string;
  isExpired: boolean;
  isNotYetValid: boolean;
  publicKeyAlgorithm: string;
  publicKeyBitsOrCurve?: string;
  hasEmailProtectionEku: boolean;
  isCa?: boolean;
  sha256FingerprintHex: string;
  spkiSha256Hex?: string;
  pem: string;
  matchesQueriedEmail?: boolean;
  parseWarning?: string;
}

export interface EmailDaneOpenPgpRecord {
  index: number;
  ttl: number;
  byteLength: number;
  keyBase64: string;
  decodedKey?: DecodedOpenPgpTransferableKey;
  parseError?: string;
}

export interface EmailDaneSmimeaRecord {
  index: number;
  ttl: number;
  usage: number;
  usageMnemonic: string;
  usageName: string;
  selector: number;
  selectorMnemonic: string;
  selectorName: string;
  matchingType: number;
  matchingMnemonic: string;
  matchingName: string;
  certAssociationHex: string;
  byteLength: number;
  digestLengthValid: boolean;
  decodedCert?: DecodedX509Certificate;
  decodedSpki?: {
    publicKeyAlgorithm: string;
    publicKeyBitsOrCurve?: string;
    spkiSha256Hex: string;
    pem: string;
  };
  parseError?: string;
}

export interface EmailDaneProtocolResult<TRecord> {
  protocol: 'OPENPGPKEY' | 'SMIMEA';
  rfc: 'RFC 7929' | 'RFC 8162';
  queriedOwner: string;
  resolvedOwner: string;
  usedLowercaseFallback: boolean;
  cnameChain: string[];
  status: 'present' | 'nxdomain' | 'nodata' | 'error';
  dnssecStatus: ValidationStatus;
  daneUsable: boolean;
  rrsetId?: string;
  negativeNodeId?: string;
  records: TRecord[];
  cliVerifyCommand: string;
}

export interface EmailDaneAnalysis {
  inputKind: 'email' | 'openpgpkey-owner' | 'smimea-owner';
  email?: string;
  localPart?: string;
  domain: string;
  exactHashHex: string;
  lowercaseHashHex?: string;
  openpgpkey?: EmailDaneProtocolResult<EmailDaneOpenPgpRecord>;
  smimea?: EmailDaneProtocolResult<EmailDaneSmimeaRecord>;
  summary: string;
}

export type Dns64PrefixKind = 'well-known-64:ff9b::/96' | 'local-use-64:ff9b:1::/48';

export type Dns64RecordContext = 'target-aaaa' | 'https-ipv6hint' | 'mx-aaaa' | 'ns-aaaa';

export interface Dns64Detection {
  ip: string;
  canonicalIp: string;
  prefixKind: Dns64PrefixKind;
  prefixCidr: '64:ff9b::/96' | '64:ff9b:1::/48';
  embeddedIpv4?: string;
  ownerName: string;
  recordContext: Dns64RecordContext;
}

export type Ipv6HopStatus =
  | 'dual-stack'
  | 'ipv6-single-ns'
  | 'ipv4-only-bottleneck'
  | 'ipv6-only'
  | 'dual-stack-partial-v4'
  | 'unprobed';

export interface Ipv6DelegationHopAudit {
  zoneName: string;
  parentZone: string | null;
  depth: number;
  role: 'in-chain' | 'cname-chain' | 'oob-ns-zone';
  referencedByZones?: string[];
  totalNsCount: number;
  probedNsCount: number;
  ipv4NsCount: number;
  ipv6NsCount: number;
  dualStackNsCount: number;
  inBailiwickNsCount: number;
  outOfBailiwickNsHosts: string[];
  ipv4OnlyHosts: string[];
  ipv6OnlyHosts: string[];
  dns64Ips: string[];
  ipv6Asns: BgpAsnOrganization[];
  overallAsns: BgpAsnOrganization[];
  singleIpv6Asn: boolean;
  status: Ipv6HopStatus;
  badgeLabel: string;
  summary: string;
}

export interface Ipv6LeafParityAudit {
  evaluated: boolean;
  effectiveOwner: string;
  aQueried: boolean;
  aaaaQueried: boolean;
  nativeIpv4Addresses: string[];
  nativeIpv6Addresses: string[];
  dns64TargetIps: Dns64Detection[];
  httpsEvaluated: boolean;
  httpsIpv4Hints: string[];
  httpsNativeIpv6Hints: string[];
  httpsDns64Hints: Dns64Detection[];
  mxEvaluated: boolean;
  mxTotalCount: number;
  mxProbedCount: number;
  mxIpv6ReadyCount: number;
  mxIpv4OnlyExchanges: string[];
  status:
    | 'dual-stack'
    | 'ipv6-only'
    | 'ipv4-only'
    | 'dns64-only'
    | 'partial'
    | 'no-address-records'
    | 'not-applicable';
  summary: string;
}

export interface Ipv6ReadinessAudit {
  overallStatus:
    | 'ipv6-ready'
    | 'degraded-redundancy'
    | 'broken-ipv6-path'
    | 'dns64-synthesized'
    | 'unprobed';
  resolvableViaIpv6Only: boolean;
  probedHopCount: number;
  bottleneckZones: string[] ;
  singleIpv6NsZones: string[];
  hops: Ipv6DelegationHopAudit[];
  oobNsZones: Ipv6DelegationHopAudit[];
  leaf: Ipv6LeafParityAudit;
  dns64Detections: Dns64Detection[];
  summary: string;
}

export interface AnalysisSnapshot {
  id: string;
  version: number;
  mode?: AnalysisMode;
  targetName: string; // normalized FQDN e.g. "cloudflare.com."
  displayDomain: string; // clean display e.g. "cloudflare.com" or "."
  queriedIp?: string; // canonical IP when reverse-DNS trace was initiated for an IPv4/IPv6 address
  queriedEmail?: string; // canonical email input (user@domain) when RFC 7929 / 8162 DANE trace was initiated
  queryTypes: string[];
  customDkimSelectors?: string[];
  mtaStsPolicyFetch?: MtaStsPolicyFetchResult;
  ctLogFetch?: CtLogFetchResult;
  dohEndpoint: string;
  capturedAt: number; // ms epoch
  validatedAt: number; // ms epoch used for RRSIG timestamp checks
  durationMs: number;
  overallStatus: SnapshotStatus;
  overallSummary: string;
  resolverVerdict?: ResolverVerdict;
  zones: ZoneAnalysis[];
  cnameEdges: CnameEdge[];
  /** RFC 6672 DNAME subtree redirection & synthesis edges */
  dnameEdges?: DnameEdge[];
  findings: AuditFinding[];
  queries: DohQueryLog[];
  trustAnchorsUsed: TrustAnchor[];
  ipv6Readiness?: Ipv6ReadinessAudit;
  mailAnalysis?: MailAnalysisResult;
  webAnalysis?: WebAnalysisResult;
  consensusAnalysis?: ConsensusAnalysisResult;
  reverseDns?: ReverseDnsAnalysis;
  emailDane?: EmailDaneAnalysis;
  pinned?: boolean;
  note?: string;
  /** Custom incident / investigation tags attached to this snapshot (e.g. ["cutover-nov", "inc-482"]) */
  tags?: string[];
}

export interface AnalysisProgress {
  phase:
    | 'zone-cuts'
    | 'targets'
    | 'security-records'
    | 'nameservers'
    | 'validating'
    | 'mail-mx'
    | 'mail-dane'
    | 'mail-spf'
    | 'mail-dmarc'
    | 'mail-dkim'
    | 'mail-transport'
    | 'web-https'
    | 'web-caa'
    | 'web-dane'
    | 'consensus-probes';
  message: string;
  completedQueries: number;
}
