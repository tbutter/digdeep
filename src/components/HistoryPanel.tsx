import {
  ArrowRight,
  Clock,
  Download,
  GitCompare,
  HardDrive,
  Pin,
  RefreshCw,
  Search,
  Tag,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { formatDohShortLabel } from '../dns/constants';
import type { AnalysisMode, AnalysisSnapshot } from '../dns/types';
import {
  diffSnapshots,
  getStorageStats,
  normalizeSnapshotTag,
  normalizeSnapshotTags,
} from '../storage/historyStore';
import { IpHoverBadge } from './IpHoverBadge';
import { STATUS_META, StatusBadge } from './StatusBadge';

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatDiffOptionLabel(s: AnalysisSnapshot): string {
  const target = s.queriedEmail ?? s.queriedIp ?? s.displayDomain;
  const tag =
    s.mode === 'mail'
      ? 'MAIL'
      : s.mode === 'web'
        ? 'WEB'
        : s.mode === 'consensus'
          ? 'CONSENSUS'
          : s.queryTypes.slice(0, 3).join(',');
  const d = new Date(s.capturedAt);
  const pad = (n: number) => String(n).padStart(2, '0');
  const shortStamp = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  return `${target} [${tag}] · ${shortStamp} (${STATUS_META[s.overallStatus].label})`;
}

export function HistoryPanel({
  snapshots,
  activeSnapshotId,
  externalDiffPair = null,
  onSelectSnapshot,
  onReprobe,
  onTogglePin,
  onUpdateMeta,
  onDelete,
  onClearUnpinned,
  onImportJson,
  onImportFrozenGzip,
}: {
  snapshots: AnalysisSnapshot[];
  activeSnapshotId?: string;
  externalDiffPair?: { aId: string; bId: string; seq: number } | null;
  onSelectSnapshot: (snap: AnalysisSnapshot) => void;
  onReprobe: (domain: string, types: string[], mode?: AnalysisMode) => void;
  onTogglePin: (id: string, pinned: boolean) => void;
  onUpdateMeta?: (
    id: string,
    patch: { pinned?: boolean; note?: string; tags?: string[] }
  ) => void;
  onDelete: (id: string) => void;
  onClearUnpinned: () => void;
  onImportJson: (text: string) => void;
  onImportFrozenGzip?: (bytes: Uint8Array, filename: string) => Promise<void> | void;
}) {
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<
    'all' | 'pinned' | 'secure' | 'bogus' | 'policy-error' | 'insecure'
  >('all');
  const [selectedTag, setSelectedTag] = useState<string | null>(null);
  const [editingSnapId, setEditingSnapId] = useState<string | null>(null);
  const [draftTags, setDraftTags] = useState<string[]>([]);
  const [draftTagInput, setDraftTagInput] = useState('');
  const [draftNote, setDraftNote] = useState('');
  const [diffAId, setDiffAId] = useState<string>(
    () => externalDiffPair?.aId ?? snapshots[1]?.id ?? snapshots[0]?.id ?? ''
  );
  const [diffBId, setDiffBId] = useState<string>(
    () => externalDiffPair?.bId ?? snapshots[0]?.id ?? ''
  );
  const [showDiff, setShowDiff] = useState<boolean>(() => Boolean(externalDiffPair));
  const [importError, setImportError] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!externalDiffPair) return;
    setDiffAId(externalDiffPair.aId);
    setDiffBId(externalDiffPair.bId);
    setShowDiff(true);
  }, [externalDiffPair?.seq, externalDiffPair?.aId, externalDiffPair?.bId]);

  const stats = useMemo(() => getStorageStats(), [snapshots]);
  const isIndexedDb = stats.backend === 'indexeddb';

  const tagCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const s of snapshots) {
      if (!s.tags) continue;
      for (const t of s.tags) {
        counts.set(t, (counts.get(t) ?? 0) + 1);
      }
    }
    return Array.from(counts.entries())
      .map(([tag, count]) => ({ tag, count }))
      .sort((a, b) => b.count - a.count || a.tag.localeCompare(b.tag));
  }, [snapshots]);

  useEffect(() => {
    if (selectedTag && !tagCounts.some((t) => t.tag === selectedTag)) {
      setSelectedTag(null);
    }
  }, [selectedTag, tagCounts]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const hashTagQuery = q.startsWith('#') && !q.includes(' ') ? q.slice(1) : null;
    return snapshots.filter((s) => {
      if (filter === 'pinned' && !s.pinned) return false;
      if (filter === 'secure' && s.overallStatus !== 'secure' && s.overallStatus !== 'warning') {
        return false;
      }
      if (filter === 'bogus' && s.overallStatus !== 'bogus') return false;
      if (filter === 'policy-error' && s.overallStatus !== 'policy-error') return false;
      if (filter === 'insecure' && s.overallStatus !== 'insecure') return false;
      if (selectedTag && !(s.tags ?? []).includes(selectedTag)) return false;
      if (!q) return true;
      const tags = s.tags ?? [];
      if (hashTagQuery !== null && hashTagQuery.length > 0) {
        if (tags.some((t) => t.toLowerCase().includes(hashTagQuery))) {
          return true;
        }
      }
      return (
        s.displayDomain.toLowerCase().includes(q) ||
        (s.queriedEmail ?? '').toLowerCase().includes(q) ||
        (s.queriedIp ?? '').toLowerCase().includes(q) ||
        (s.mode ?? 'dnssec').toLowerCase().includes(q) ||
        s.queryTypes.join(',').toLowerCase().includes(q) ||
        (s.note ?? '').toLowerCase().includes(q) ||
        tags.some((t) => t.toLowerCase().includes(q) || `#${t.toLowerCase()}`.includes(q))
      );
    });
  }, [snapshots, query, filter, selectedTag]);

  const toggleMetaEditor = (snap: AnalysisSnapshot) => {
    if (editingSnapId === snap.id) {
      setEditingSnapId(null);
      setDraftTagInput('');
      return;
    }
    setEditingSnapId(snap.id);
    setDraftTags(snap.tags ?? []);
    setDraftTagInput('');
    setDraftNote(snap.note ?? '');
  };

  const addDraftTagsFromInput = (raw: string) => {
    const pieces = raw
      .split(/[,\s]+/)
      .map((p) => normalizeSnapshotTag(p))
      .filter(Boolean);
    if (pieces.length === 0) return;
    setDraftTags((prev) => normalizeSnapshotTags([...prev, ...pieces]));
    setDraftTagInput('');
  };

  const saveMetaForSnapshot = (snapId: string) => {
    const pendingPieces = draftTagInput
      .split(/[,\s]+/)
      .map((p) => normalizeSnapshotTag(p))
      .filter(Boolean);
    const nextTags = normalizeSnapshotTags([...draftTags, ...pendingPieces]);
    onUpdateMeta?.(snapId, {
      tags: nextTags,
      note: draftNote.trim(),
    });
    setEditingSnapId(null);
    setDraftTagInput('');
  };

  const snapA = snapshots.find((s) => s.id === diffAId);
  const snapB = snapshots.find((s) => s.id === diffBId);
  const diffResult = useMemo(
    () => (showDiff && snapA && snapB && snapA.id !== snapB.id ? diffSnapshots(snapA, snapB) : null),
    [showDiff, snapA, snapB]
  );

  const exportJson = (data: unknown, filename: string) => {
    const blob = new Blob([JSON.stringify(data, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleImportFile = async (file: File) => {
    try {
      setImportError(null);
      const buf = await file.arrayBuffer();
      const bytes = new Uint8Array(buf);
      const isGzip =
        (bytes.byteLength >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b) ||
        file.name.toLowerCase().endsWith('.gz');
      if (isGzip) {
        if (!onImportFrozenGzip) {
          throw new Error('Frozen .digdeep.gz import handler is unavailable.');
        }
        await onImportFrozenGzip(bytes, file.name);
      } else {
        const text = new TextDecoder('utf-8').decode(bytes);
        onImportJson(text);
      }
    } catch (err) {
      setImportError(err instanceof Error ? err.message : 'Invalid snapshot file');
    }
  };

  return (
    <div
      className="space-y-5"
      onDragOver={(e) => {
        e.preventDefault();
      }}
      onDrop={(e) => {
        const file = e.dataTransfer?.files?.[0];
        if (!file) return;
        e.preventDefault();
        e.stopPropagation();
        void handleImportFile(file);
      }}
    >
      {/* Archive Status & Actions Header */}
      <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/70 p-4 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="space-y-1.5 flex-1">
          <div
            data-testid="history-storage-backend-label"
            className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-cyan-600 dark:text-cyan-400"
          >
            <HardDrive className="w-4 h-4" />
            Client-Side {isIndexedDb ? 'IndexedDB' : 'LocalStorage'} Archive ({snapshots.length}{' '}
            saved snapshots)
          </div>
          <div className="flex items-center gap-3 text-xs text-slate-500">
            {isIndexedDb ? (
              <span>
                Storage used: <strong className="font-mono">{formatBytes(stats.usedBytes)}</strong>{' '}
                · Async IndexedDB store (500+ snapshot capacity)
              </span>
            ) : (
              <span>
                Storage used: <strong className="font-mono">{formatBytes(stats.usedBytes)}</strong>{' '}
                / ~5.0 MB ({stats.percentUsed}%)
              </span>
            )}
            <div className="w-36 h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
              <div
                className="h-full rounded-full bg-cyan-500"
                style={{ width: `${Math.max(2, stats.percentUsed)}%` }}
              />
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {snapshots.length >= 2 && (
            <button
              type="button"
              onClick={() => setShowDiff((v) => !v)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border cursor-pointer transition-colors ${
                showDiff
                  ? 'bg-cyan-500 text-slate-950 border-cyan-500 font-semibold'
                  : 'border-slate-200 dark:border-slate-700 hover:border-cyan-500 text-slate-700 dark:text-slate-200'
              }`}
            >
              <GitCompare className="w-3.5 h-3.5" />
              Compare Snapshots
            </button>
          )}
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,application/json,.gz"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (!file) return;
              void handleImportFile(file);
              e.target.value = '';
            }}
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            title="Import DigDeep JSON history or frozen .digdeep.gz incident bundle"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 cursor-pointer"
          >
            <Upload className="w-3.5 h-3.5" />
            Import JSON / .gz
          </button>
          {snapshots.length > 0 && (
            <>
              <button
                type="button"
                onClick={() => exportJson(snapshots, 'digdeep-history.json')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                Export All
              </button>
              <button
                type="button"
                onClick={onClearUnpinned}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border border-rose-500/30 text-rose-600 dark:text-rose-400 hover:bg-rose-500/10 cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" />
                Clear Unpinned
              </button>
            </>
          )}
        </div>
      </div>

      {importError && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-600 dark:text-rose-300">
          Import failed: {importError}
        </div>
      )}

      {/* Interactive Snapshot Diff Comparison Panel */}
      {showDiff && snapshots.length >= 2 && (
        <div className="rounded-xl border border-cyan-500/40 bg-white dark:bg-slate-900/90 p-4 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center gap-3">
            <div className="flex-1 min-w-0">
              <label className="block text-[10px] font-semibold uppercase text-slate-500 mb-1">
                Snapshot A
              </label>
              <select
                value={diffAId}
                onChange={(e) => setDiffAId(e.target.value)}
                className="w-full min-w-0 truncate rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-base sm:text-xs font-mono"
              >
                {snapshots.map((s) => (
                  <option key={s.id} value={s.id}>
                    {formatDiffOptionLabel(s)}
                  </option>
                ))}
              </select>
            </div>
            <div className="flex-1 min-w-0">
              <label className="block text-[10px] font-semibold uppercase text-slate-500 mb-1">
                Snapshot B
              </label>
              <select
                value={diffBId}
                onChange={(e) => setDiffBId(e.target.value)}
                className="w-full min-w-0 truncate rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-1.5 text-base sm:text-xs font-mono"
              >
                {snapshots.map((s) => (
                  <option key={s.id} value={s.id}>
                    {formatDiffOptionLabel(s)}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {diffAId === diffBId ? (
            <div className="text-xs text-slate-500">
              Select two distinct snapshots above to inspect key rollovers, serial bumps, and
              record changes.
            </div>
          ) : (
            diffResult && (
              <div className="space-y-3 text-xs">
                <div className="flex flex-wrap items-center gap-2 font-mono">
                  <span className="text-slate-500">Comparing older → newer:</span>
                  <StatusBadge status={diffResult.older.overallStatus} size="xs" />
                  <ArrowRight className="w-3.5 h-3.5 text-slate-400" />
                  <StatusBadge status={diffResult.newer.overallStatus} size="xs" />
                </div>

                {/* Zone & Key Changes */}
                <div className="space-y-1.5">
                  <div className="font-semibold uppercase text-[11px] text-slate-500">
                    Zone, SOA Serial &amp; Key Rollover Diff
                  </div>
                  {diffResult.zoneChanges.every((z) => z.change === 'unchanged') ? (
                    <div className="text-slate-500">
                      No zone status, SOA serial, DNSKEY, or DS changes detected.
                    </div>
                  ) : (
                    diffResult.zoneChanges
                      .filter((z) => z.change !== 'unchanged')
                      .map((zc) => (
                        <div
                          key={zc.zoneName}
                          className="rounded-lg border border-slate-200 dark:border-slate-800 p-2.5 font-mono space-y-1"
                        >
                          <div className="font-semibold text-slate-800 dark:text-slate-100">
                            {zc.zoneName} ({zc.change.toUpperCase()})
                          </div>
                          {zc.oldSerial !== zc.newSerial && (
                            <div className="text-slate-500">
                              SOA Serial: {zc.oldSerial ?? '—'} → {zc.newSerial ?? '—'}
                            </div>
                          )}
                          {zc.addedKeys.length > 0 && (
                            <div className="text-emerald-600 dark:text-emerald-400">
                              + Added DNSKEY: {zc.addedKeys.map((k) => `#${k}`).join(', ')}
                            </div>
                          )}
                          {zc.removedKeys.length > 0 && (
                            <div className="text-rose-600 dark:text-rose-400">
                              − Removed DNSKEY: {zc.removedKeys.map((k) => `#${k}`).join(', ')}
                            </div>
                          )}
                          {zc.addedDs.length > 0 && (
                            <div className="text-emerald-600 dark:text-emerald-400">
                              + Added DS: {zc.addedDs.map((k) => `#${k}`).join(', ')}
                            </div>
                          )}
                          {zc.removedDs.length > 0 && (
                            <div className="text-rose-600 dark:text-rose-400">
                              − Removed DS: {zc.removedDs.map((k) => `#${k}`).join(', ')}
                            </div>
                          )}
                        </div>
                      ))
                  )}
                </div>

                {/* Record Changes */}
                {diffResult.recordChanges.length > 0 && (
                  <div className="space-y-1.5">
                    <div className="font-semibold uppercase text-[11px] text-slate-500">
                      RRset &amp; Signer Changes ({diffResult.recordChanges.length})
                    </div>
                    {diffResult.recordChanges.map((rc) => (
                      <div
                        key={`${rc.name}-${rc.typeName}`}
                        className="rounded-lg border border-slate-200 dark:border-slate-800 p-2.5 font-mono space-y-1"
                      >
                        <div className="font-semibold">
                          {rc.name} {rc.typeName}
                        </div>
                        {rc.addedRecords.map((r) => (
                          <div key={`+${r}`} className="text-emerald-600 dark:text-emerald-400 break-all">
                            +{' '}
                            {rc.typeName === 'A' || rc.typeName === 'AAAA' ? (
                              <IpHoverBadge ip={r} />
                            ) : (
                              r
                            )}
                          </div>
                        ))}
                        {rc.removedRecords.map((r) => (
                          <div key={`-${r}`} className="text-rose-600 dark:text-rose-400 break-all">
                            −{' '}
                            {rc.typeName === 'A' || rc.typeName === 'AAAA' ? (
                              <IpHoverBadge ip={r} />
                            ) : (
                              r
                            )}
                          </div>
                        ))}
                        {rc.oldSignerTags.join(',') !== rc.newSignerTags.join(',') && (
                          <div className="text-cyan-600 dark:text-cyan-400">
                            RRSIG Signers: #{rc.oldSignerTags.join(', #') || 'none'} → #
                            {rc.newSignerTags.join(', #') || 'none'}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )
          )}
        </div>
      )}

      {/* Search & Filter Row */}
      <div className="flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={query}
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            enterKeyHint="search"
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter snapshots by domain, RR type, #tag, or note…"
            className="w-full rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 pl-9 pr-3 py-2 text-base sm:text-xs text-slate-900 dark:text-slate-100 focus:outline-none focus:border-cyan-500"
          />
        </div>
        <div className="flex flex-wrap gap-1.5">
          {(['all', 'pinned', 'secure', 'bogus', 'policy-error', 'insecure'] as const).map((f) => (
            <button
              key={f}
              type="button"
              onClick={() => setFilter(f)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium capitalize cursor-pointer ${
                filter === f
                  ? 'bg-cyan-500 text-slate-950 font-semibold'
                  : 'bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300'
              }`}
            >
              {f === 'policy-error' ? 'Policy Error' : f}
            </button>
          ))}
        </div>
      </div>

      {/* Incident Tag Filter Bar */}
      {tagCounts.length > 0 && (
        <div
          data-testid="history-tag-filter-bar"
          className="flex flex-wrap items-center gap-1.5 rounded-xl border border-slate-200 dark:border-slate-800 bg-white/80 dark:bg-slate-900/50 px-3 py-2"
        >
          <span className="inline-flex items-center gap-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500 mr-1">
            <Tag className="w-3 h-3 text-cyan-500" />
            Tags
          </span>
          {tagCounts.map(({ tag, count }) => {
            const active = selectedTag === tag;
            return (
              <button
                key={tag}
                type="button"
                data-testid="history-tag-filter-pill"
                data-tag={tag}
                onClick={() => setSelectedTag((prev) => (prev === tag ? null : tag))}
                className={`inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 font-mono text-[11px] border transition-colors cursor-pointer ${
                  active
                    ? 'bg-cyan-500 text-slate-950 border-cyan-500 font-semibold'
                    : 'bg-cyan-500/10 text-cyan-700 dark:text-cyan-300 border-cyan-500/30 hover:border-cyan-500'
                }`}
              >
                <span>#{tag}</span>
                <span className={active ? 'text-slate-900/80' : 'text-slate-400'}>({count})</span>
              </button>
            );
          })}
          {selectedTag && (
            <button
              type="button"
              data-testid="history-tag-filter-clear"
              onClick={() => setSelectedTag(null)}
              className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 cursor-pointer"
            >
              <X className="w-3 h-3" />
              Clear tag
            </button>
          )}
        </div>
      )}

      {/* Snapshot List */}
      {filtered.length === 0 ? (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/50 p-10 text-center space-y-2">
          <Clock className="w-8 h-8 text-slate-400 mx-auto" />
          <div className="font-semibold text-sm text-slate-800 dark:text-slate-200">
            No matching snapshots in local archive
          </div>
          <p className="text-xs text-slate-500">
            Every domain analysis you run is automatically saved right in your browser for instant
            offline inspection, incident tagging, and comparison.
          </p>
        </div>
      ) : (
        <div className="space-y-2.5">
          {filtered.map((snap) => {
            const isCurrent = snap.id === activeSnapshotId;
            const isEditingMeta = editingSnapId === snap.id;
            return (
              <div
                key={snap.id}
                data-testid="history-snapshot-card"
                onClick={() => onSelectSnapshot(snap)}
                className={`group rounded-xl border p-4 transition-colors cursor-pointer space-y-3 ${
                  isCurrent
                    ? 'border-cyan-500 bg-cyan-500/5'
                    : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900/60 hover:border-cyan-500/50 dark:hover:border-cyan-500/50'
                }`}
              >
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onSelectSnapshot(snap);
                        }}
                        className="font-mono font-bold text-sm text-left text-slate-900 dark:text-slate-100 group-hover:text-cyan-500 hover:text-cyan-500 cursor-pointer break-all"
                      >
                        {snap.queriedEmail ?? snap.queriedIp ?? snap.displayDomain}
                      </button>
                      <StatusBadge status={snap.overallStatus} size="xs" />
                      {snap.mode === 'mail' && (
                        <span className="rounded bg-cyan-500/15 text-cyan-700 dark:text-cyan-300 border border-cyan-500/30 px-1.5 py-0.5 font-mono text-[10px] font-semibold">
                          MAIL · DANE · SPF · DKIM · DMARC
                        </span>
                      )}
                      {snap.mode === 'web' && (
                        <span className="rounded bg-cyan-500/15 text-cyan-700 dark:text-cyan-300 border border-cyan-500/30 px-1.5 py-0.5 font-mono text-[10px] font-semibold">
                          WEB · HTTPS/SVCB · ECH · CAA · DANE
                        </span>
                      )}
                      {snap.mode === 'consensus' && (
                        <span className="rounded bg-cyan-500/15 text-cyan-700 dark:text-cyan-300 border border-cyan-500/30 px-1.5 py-0.5 font-mono text-[10px] font-semibold">
                          MULTI-DOH CONSENSUS · EDE · FILTERING
                        </span>
                      )}
                      <div className="flex gap-1">
                        {snap.queryTypes.map((qt) => (
                          <span
                            key={qt}
                            className="rounded bg-slate-200/80 dark:bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-600 dark:text-slate-300"
                          >
                            {qt}
                          </span>
                        ))}
                      </div>
                      {snap.tags && snap.tags.length > 0 && (
                        <div className="flex flex-wrap gap-1">
                          {snap.tags.map((t) => (
                            <button
                              key={t}
                              type="button"
                              data-testid="history-card-tag"
                              data-tag={t}
                              onClick={(e) => {
                                e.stopPropagation();
                                setSelectedTag((prev) => (prev === t ? null : t));
                              }}
                              title={`Filter snapshots tagged #${t}`}
                              className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold border cursor-pointer ${
                                selectedTag === t
                                  ? 'bg-cyan-500 text-slate-950 border-cyan-500'
                                  : 'bg-cyan-500/10 text-cyan-700 dark:text-cyan-300 border-cyan-500/30 hover:border-cyan-500'
                              }`}
                            >
                              #{t}
                            </button>
                          ))}
                        </div>
                      )}
                      {isCurrent && (
                        <span className="rounded bg-cyan-500/15 text-cyan-600 dark:text-cyan-300 px-1.5 py-0.5 text-[10px] font-semibold">
                          Viewing
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-slate-500 truncate">{snap.overallSummary}</p>
                    {snap.note && (
                      <div
                        data-testid="history-card-note"
                        className="text-xs text-slate-700 dark:text-slate-300 bg-slate-100/80 dark:bg-slate-800/70 border border-slate-200/80 dark:border-slate-700/70 rounded-lg px-2.5 py-1 inline-block max-w-full break-words"
                      >
                        {snap.note}
                      </div>
                    )}
                    <div className="text-[11px] font-mono text-slate-400">
                      Captured {new Date(snap.capturedAt).toLocaleString()} via{' '}
                      {formatDohShortLabel(snap.dohEndpoint)} · {snap.zones.length} zones ·{' '}
                      {snap.queries.length} DoH queries · {snap.durationMs}ms
                    </div>
                  </div>

                  <div className="flex items-center gap-1.5 shrink-0">
                    <button
                      type="button"
                      data-testid="history-open-btn"
                      onClick={(e) => {
                        e.stopPropagation();
                        onSelectSnapshot(snap);
                      }}
                      className="min-h-[40px] sm:min-h-0 px-3 sm:px-2.5 py-2 sm:py-1.5 inline-flex items-center justify-center rounded-lg text-xs font-medium bg-cyan-500/15 text-cyan-700 dark:text-cyan-300 hover:bg-cyan-500/25 cursor-pointer"
                    >
                      Open
                    </button>
                    <button
                      type="button"
                      data-testid="history-reprobe-btn"
                      aria-label="Re-probe live via DoH"
                      onClick={(e) => {
                        e.stopPropagation();
                        onReprobe(
                          snap.queriedEmail ?? snap.queriedIp ?? snap.displayDomain,
                          snap.queryTypes,
                          snap.mode
                        );
                      }}
                      className="min-w-[40px] min-h-[40px] sm:min-w-0 sm:min-h-0 p-2.5 sm:p-1.5 inline-flex items-center justify-center rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-600 dark:text-slate-300 cursor-pointer"
                      title="Re-probe live via DoH"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      data-testid="history-edit-meta-btn"
                      aria-label="Tag or annotate snapshot"
                      onClick={(e) => {
                        e.stopPropagation();
                        toggleMetaEditor(snap);
                      }}
                      className={`min-w-[40px] min-h-[40px] sm:min-w-0 sm:min-h-0 p-2.5 sm:p-1.5 inline-flex items-center justify-center rounded-lg border cursor-pointer ${
                        isEditingMeta || (snap.tags && snap.tags.length > 0) || snap.note
                          ? 'border-cyan-500/40 bg-cyan-500/15 text-cyan-600 dark:text-cyan-300'
                          : 'border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-400'
                      }`}
                      title="Add incident tags or investigation note"
                    >
                      <Tag className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      data-testid="history-pin-btn"
                      aria-label={snap.pinned ? 'Unpin snapshot' : 'Pin snapshot to prevent eviction'}
                      onClick={(e) => {
                        e.stopPropagation();
                        onTogglePin(snap.id, !snap.pinned);
                      }}
                      className={`min-w-[40px] min-h-[40px] sm:min-w-0 sm:min-h-0 p-2.5 sm:p-1.5 inline-flex items-center justify-center rounded-lg border cursor-pointer ${
                        snap.pinned
                          ? 'border-amber-500/40 bg-amber-500/15 text-amber-500'
                          : 'border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-400'
                      }`}
                      title={snap.pinned ? 'Unpin snapshot' : 'Pin snapshot to prevent eviction'}
                    >
                      <Pin className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      data-testid="history-export-btn"
                      aria-label="Export snapshot JSON"
                      onClick={(e) => {
                        e.stopPropagation();
                        exportJson(
                          snap,
                          `digdeep-${snap.displayDomain.replace(/[^a-z0-9.-]/gi, '_')}-${snap.capturedAt}.json`
                        );
                      }}
                      className="min-w-[40px] min-h-[40px] sm:min-w-0 sm:min-h-0 p-2.5 sm:p-1.5 inline-flex items-center justify-center rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-600 dark:text-slate-300 cursor-pointer"
                      title="Export snapshot JSON"
                    >
                      <Download className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      data-testid="history-delete-btn"
                      aria-label="Delete snapshot from browser archive"
                      onClick={(e) => {
                        e.stopPropagation();
                        onDelete(snap.id);
                      }}
                      className="min-w-[40px] min-h-[40px] sm:min-w-0 sm:min-h-0 p-2.5 sm:p-1.5 inline-flex items-center justify-center rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-rose-500/10 hover:text-rose-500 text-slate-400 cursor-pointer"
                      title="Delete snapshot from browser archive"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>

                {isEditingMeta && (
                  <div
                    data-testid="history-meta-editor"
                    onClick={(e) => e.stopPropagation()}
                    className="rounded-xl border border-cyan-500/30 bg-slate-50 dark:bg-slate-950/80 p-3 space-y-2.5 cursor-default"
                  >
                    <div className="space-y-1.5">
                      <label className="block text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                        Incident &amp; Change-Window Tags
                      </label>
                      {draftTags.length > 0 && (
                        <div className="flex flex-wrap gap-1.5 pb-1">
                          {draftTags.map((t) => (
                            <span
                              key={t}
                              data-testid="history-draft-tag-chip"
                              className="inline-flex items-center gap-1 rounded-full bg-cyan-500/15 text-cyan-700 dark:text-cyan-300 border border-cyan-500/30 px-2 py-0.5 font-mono text-[11px]"
                            >
                              #{t}
                              <button
                                type="button"
                                data-testid="history-draft-tag-remove"
                                aria-label={`Remove tag ${t}`}
                                onClick={() =>
                                  setDraftTags((prev) => prev.filter((existing) => existing !== t))
                                }
                                className="hover:text-rose-500 cursor-pointer"
                              >
                                <X className="w-3 h-3" />
                              </button>
                            </span>
                          ))}
                        </div>
                      )}
                      <div className="flex gap-2">
                        <input
                          type="text"
                          data-testid="history-tag-input"
                          value={draftTagInput}
                          autoCapitalize="none"
                          autoCorrect="off"
                          spellCheck={false}
                          onChange={(e) => setDraftTagInput(e.target.value)}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter' || e.key === ',') {
                              e.preventDefault();
                              if (draftTagInput.trim()) {
                                addDraftTagsFromInput(draftTagInput);
                              } else if (e.key === 'Enter') {
                                saveMetaForSnapshot(snap.id);
                              }
                            }
                          }}
                          placeholder="Add tag (e.g. inc-482, cutover-nov) & press Enter…"
                          className="flex-1 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-base sm:text-xs font-mono text-slate-900 dark:text-slate-100 focus:outline-none focus:border-cyan-500"
                        />
                        <button
                          type="button"
                          data-testid="history-tag-add-btn"
                          onClick={() => addDraftTagsFromInput(draftTagInput)}
                          className="px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:border-cyan-500 text-xs font-medium text-slate-700 dark:text-slate-200 cursor-pointer"
                        >
                          Add Tag
                        </button>
                      </div>
                    </div>

                    <div className="space-y-1">
                      <label className="block text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                        Investigation Note
                      </label>
                      <input
                        type="text"
                        data-testid="history-note-input"
                        value={draftNote}
                        maxLength={280}
                        onChange={(e) => setDraftNote(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') {
                            e.preventDefault();
                            saveMetaForSnapshot(snap.id);
                          }
                        }}
                        placeholder="Short incident or change-window note (e.g. Pre-cutover baseline before KSK rollover)…"
                        className="w-full rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-base sm:text-xs text-slate-900 dark:text-slate-100 focus:outline-none focus:border-cyan-500"
                      />
                    </div>

                    <div className="flex justify-end gap-2 pt-0.5">
                      <button
                        type="button"
                        data-testid="history-meta-cancel-btn"
                        onClick={() => {
                          setEditingSnapId(null);
                          setDraftTagInput('');
                        }}
                        className="px-2.5 py-1 rounded-lg border border-slate-200 dark:border-slate-700 text-xs text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                      >
                        Cancel
                      </button>
                      <button
                        type="button"
                        data-testid="history-meta-save-btn"
                        onClick={() => saveMetaForSnapshot(snap.id)}
                        className="px-3 py-1 rounded-lg bg-cyan-500 text-slate-950 text-xs font-semibold hover:bg-cyan-400 cursor-pointer"
                      >
                        Save Tags &amp; Note
                      </button>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
