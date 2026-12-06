//! Append-only per-node op log. A device never rewrites another node's entries.
//!
//! # Pruning (0.8.7)
//!
//! [`OpLog::prune_superseded`] and [`OpLog::prune_tombstones`] shrink the log in place
//! without leaving holes: an entry that no longer matters becomes a *stub*, which keeps
//! `node_id`, `seq`, `hlc`, `typ` and `record_id` and drops `op` and `value`
//! ([`LogEntry::is_stub`]). Seqs stay contiguous, so [`OpLog::contiguous`] and cursors
//! are unchanged.
//!
//! Stubs never go on the wire. [`OpLog::page`] and [`OpLog::page_of_type`] walk past them
//! as they walk past seqs of other types, and `to_seq` covers them, so a puller of any
//! version (0.7.1 and up) advances its cursor over a stub without ever seeing one.
//! [`crate::SyncState::latest_entries`] skips stubs and [`crate::SyncState::read`] refuses
//! one. An application that walks [`OpLog::iter`] itself treats a stub as "no value here":
//! never apply it, never decode its empty `op`.
//!
//! Only prune types whose every entry replaces the whole record (last writer wins by HLC);
//! a type whose entries are deltas must not be listed in [`PrunePolicy`].
use crate::hlc::{Hlc, NodeId};
use crate::merge::can_gc_tombstone;
use crate::protocol::PAGE_BUDGET;
use crate::record::{Value, chunk_type, is_chunk_type};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// [`Value::v`] of a stub ([`LogEntry::is_stub`]). It is newer than any value format, so a
/// reader that somehow got a stub refuses it instead of reading an empty value.
pub const STUB_VERSION: u32 = u32::MAX;

/// One mutation in some node's log. `op` is the application's encoding; unknown `typ`
/// values are stored and skipped by the application so a newer device can talk to an older one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub node_id: NodeId,
    pub seq: u64,
    pub hlc: Hlc,
    pub typ: String,
    pub record_id: String,
    #[serde(with = "serde_bytes")]
    pub op: Vec<u8>,
    /// The full value when `op` is only a fallback (chunked or sealed; see
    /// [`crate::record`]). Absent before 0.4, and dropped by older peers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
}

impl LogEntry {
    /// Rough encoded size, for page budgeting.
    pub fn wire_size(&self) -> usize {
        64 + self.typ.len() + self.record_id.len() + self.op.len() + self.value.as_ref().map_or(0, Value::wire_size)
    }

    /// Whether this entry is a stub left by pruning: its `op` and value are gone and only
    /// its place in the log (node, seq, HLC, type, record id) is kept. Never apply one.
    pub fn is_stub(&self) -> bool {
        self.value.as_ref().is_some_and(|v| v.v == STUB_VERSION)
    }

    /// This entry as a stub: the same node, seq, HLC, type and record id, with an empty
    /// `op` and a [`STUB_VERSION`] value.
    pub fn to_stub(&self) -> LogEntry {
        LogEntry {
            node_id: self.node_id.clone(),
            seq: self.seq,
            hlc: self.hlc.clone(),
            typ: self.typ.clone(),
            record_id: self.record_id.clone(),
            op: Vec::new(),
            value: Some(Value { v: STUB_VERSION, seal: None, body: Vec::new(), blob: None }),
        }
    }
}

mod serde_bytes {
    pub use crate::bytes::{deserialize, serialize};
}

/// A slice of one node's log, as sent in a `Page`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page {
    pub node_id: NodeId,
    pub from_seq: u64,
    pub to_seq: u64,
    pub ops: Vec<LogEntry>,
}

/// In-memory log and peer cursors (the last seq applied from each peer, including ourselves).
#[derive(Debug, Default, Clone)]
pub struct OpLog {
    entries: BTreeMap<(String, u64), LogEntry>,
    /// Next seq this node will assign.
    next: HashMap<String, u64>,
    /// Last seq applied from each peer.
    cursors: HashMap<String, u64>,
    /// Per (node, type): every op of that type with `seq <=` this is applied.
    type_cursors: HashMap<(String, String), u64>,
    /// Chunk entries by (chunk type, hex hash).
    chunk_index: HashMap<(String, String), Vec<(String, u64)>>,
    /// Entries whose value is chunked, by type.
    blobs: HashMap<String, BTreeSet<(String, u64)>>,
    /// What pruning has done so far ([`OpLog::compaction`]).
    compaction: Compaction,
}

impl OpLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn next_seq(&self, node: &NodeId) -> u64 {
        self.next.get(&node.0).copied().unwrap_or(1)
    }

    pub fn cursor(&self, node: &NodeId) -> u64 {
        self.cursors.get(&node.0).copied().unwrap_or(0)
    }

    pub fn cursors(&self) -> HashMap<NodeId, u64> {
        self.cursors.iter().map(|(k, v)| (NodeId(k.clone()), *v)).collect()
    }

    pub fn set_cursor(&mut self, node: &NodeId, last_seq: u64) {
        self.cursors.insert(node.0.clone(), last_seq);
    }

    /// How far this log holds every op of `typ` from `node`: the explicit
    /// per-type cursor, or the contiguous prefix of `node`'s entries (all
    /// types), whichever is further. A pull of one type resumes from here.
    pub fn cursor_for(&self, node: &NodeId, typ: &str) -> u64 {
        let explicit = self.type_cursors.get(&(node.0.clone(), typ.to_string())).copied().unwrap_or(0);
        explicit.max(self.contiguous(node))
    }

    pub fn set_cursor_for(&mut self, node: &NodeId, typ: &str, last_seq: u64) {
        self.type_cursors.insert((node.0.clone(), typ.to_string()), last_seq);
    }

    /// Per-type cursors, for an application to persist next to [`OpLog::cursors`].
    pub fn type_cursors(&self) -> HashMap<(NodeId, String), u64> {
        self.type_cursors.iter().map(|((n, t), v)| ((NodeId(n.clone()), t.clone()), *v)).collect()
    }

    /// Highest `k` such that every seq `1..=k` of `node` is held.
    pub fn contiguous(&self, node: &NodeId) -> u64 {
        let mut k = 0;
        for e in self.iter_node(node) {
            if e.seq != k + 1 {
                break;
            }
            k = e.seq;
        }
        k
    }

    /// The newest HLC held from any node.
    pub fn newest_hlc(&self) -> Option<&Hlc> {
        self.entries.values().map(|e| &e.hlc).max_by(|a, b| a.cmp_total(b))
    }

    /// Ops of `typ` from `node` with `after_seq < seq <= known_to`, up to `limit` ops and
    /// [`PAGE_BUDGET`] bytes. Missing seqs in that range are other types and are skipped, so
    /// `known_to` must be [`OpLog::cursor_for`] (or less). `to_seq` is the last seq walked,
    /// which may be past the last op returned; a puller resumes after it. Stubs
    /// ([`LogEntry::is_stub`]) are walked past and never sent.
    pub fn page_of_type(&self, node: &NodeId, typ: &str, after_seq: u64, known_to: u64, limit: usize) -> Page {
        let mut ops = Vec::new();
        let mut bytes = 0usize;
        let mut to_seq = after_seq;
        if known_to > after_seq {
            let mut full = false;
            for (_, e) in self.entries.range((node.0.clone(), after_seq + 1)..=(node.0.clone(), known_to)) {
                if e.typ == typ && !e.is_stub() {
                    let add = e.wire_size();
                    if !ops.is_empty() && (ops.len() >= limit || bytes + add > PAGE_BUDGET) {
                        full = true;
                        break;
                    }
                    bytes += add;
                    ops.push(e.clone());
                }
                to_seq = e.seq;
            }
            if !full {
                to_seq = known_to;
            }
        }
        let from_seq = ops.first().map(|e| e.seq).unwrap_or(after_seq);
        Page { node_id: node.clone(), from_seq, to_seq, ops }
    }

    /// Append a local mutation. `seq` is assigned here.
    pub fn append(&mut self, node: NodeId, hlc: Hlc, typ: impl Into<String>, record_id: impl Into<String>, op: Vec<u8>) -> &LogEntry {
        let seq = self.next_seq(&node);
        let entry = LogEntry { node_id: node.clone(), seq, hlc, typ: typ.into(), record_id: record_id.into(), op, value: None };
        self.index(&entry);
        self.entries.insert((node.0.clone(), seq), entry);
        self.next.insert(node.0.clone(), seq + 1);
        self.cursors.insert(node.0.clone(), seq);
        self.entries.get(&(node.0, seq)).expect("just inserted")
    }

    /// Append a local entry with a [`Value`] (see [`crate::SyncState::write`]).
    pub fn append_value(
        &mut self,
        node: NodeId,
        hlc: Hlc,
        typ: impl Into<String>,
        record_id: impl Into<String>,
        op: Vec<u8>,
        value: Value,
    ) -> &LogEntry {
        let seq = self.next_seq(&node);
        let entry = LogEntry { node_id: node.clone(), seq, hlc, typ: typ.into(), record_id: record_id.into(), op, value: Some(value) };
        self.index(&entry);
        self.entries.insert((node.0.clone(), seq), entry);
        self.next.insert(node.0.clone(), seq + 1);
        self.cursors.insert(node.0.clone(), seq);
        self.entries.get(&(node.0, seq)).expect("just inserted")
    }

    fn index(&mut self, e: &LogEntry) {
        if e.is_stub() {
            return;
        }
        if is_chunk_type(&e.typ) {
            self.chunk_index.entry((e.typ.clone(), e.record_id.clone())).or_default().push((e.node_id.0.clone(), e.seq));
        }
        if e.value.as_ref().is_some_and(|v| v.blob.is_some()) {
            self.blobs.entry(e.typ.clone()).or_default().insert((e.node_id.0.clone(), e.seq));
        }
    }

    /// The bytes of chunk `hash` of chunk type `ctyp`, from any entry whose bytes hash to it.
    pub fn chunk(&self, ctyp: &str, hash: &[u8]) -> Option<&[u8]> {
        let at = self.chunk_index.get(&(ctyp.to_string(), hex::encode(hash)))?;
        at.iter()
            .filter_map(|(n, s)| self.entries.get(&(n.clone(), *s)))
            .map(|e| e.op.as_slice())
            .find(|b| blake3::hash(b).as_bytes()[..] == hash[..])
    }

    /// Whether `node` already wrote chunk `hash` of `ctyp` (local writes reuse it).
    pub fn has_own_chunk(&self, node: &NodeId, ctyp: &str, hash: &[u8]) -> bool {
        self.chunk_index.get(&(ctyp.to_string(), hex::encode(hash))).is_some_and(|at| {
            at.iter().any(|(n, s)| *n == node.0 && self.entries.get(&(n.clone(), *s)).is_some_and(|e| blake3::hash(&e.op).as_bytes()[..] == hash[..]))
        })
    }

    /// Entries of `typ` whose chunked value is not complete yet.
    pub fn pending_blobs(&self, typ: &str) -> Vec<&LogEntry> {
        let ctyp = crate::record::chunk_type(typ);
        let Some(set) = self.blobs.get(typ) else { return Vec::new() };
        set.iter()
            .filter_map(|(n, s)| self.entries.get(&(n.clone(), *s)))
            .filter(|e| e.value.as_ref().and_then(|v| v.blob.as_ref()).is_some_and(|b| b.chunk_hashes().any(|h| self.chunk(&ctyp, h).is_none())))
            .collect()
    }

    pub fn get(&self, node: &NodeId, seq: u64) -> Option<&LogEntry> {
        self.entries.get(&(node.0.clone(), seq))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Entries of `node` with `seq > after_seq`, up to `limit` and [`PAGE_BUDGET`] plaintext
    /// bytes, stopping at the first missing seq. Stubs are walked past and left out;
    /// `to_seq` is the last seq walked, so it may be past the last op returned.
    pub fn page(&self, node: &NodeId, after_seq: u64, limit: usize) -> Page {
        let mut ops = Vec::new();
        let mut bytes = 0usize;
        let mut walked = after_seq;
        for seq in (after_seq + 1).. {
            let Some(e) = self.entries.get(&(node.0.clone(), seq)) else { break };
            if e.is_stub() {
                walked = seq;
                continue;
            }
            let add = e.wire_size();
            if !ops.is_empty() && (ops.len() >= limit || bytes + add > PAGE_BUDGET) {
                break;
            }
            walked = seq;
            if add > PAGE_BUDGET && ops.is_empty() {
                // A single oversized op still goes out: the app must not write one this large,
                // but dropping it would stall the cursor.
                ops.push(e.clone());
                break;
            }
            bytes += add;
            ops.push(e.clone());
            if ops.len() >= limit {
                break;
            }
        }
        let from_seq = ops.first().map(|e| e.seq).unwrap_or(after_seq);
        Page { node_id: node.clone(), from_seq, to_seq: walked, ops }
    }

    /// Integrate a remote page. Existing entries of that node are left untouched; gaps are
    /// accepted and later pages fill them. Returns how many new entries were stored.
    pub fn integrate(&mut self, page: &Page) -> usize {
        let mut added = 0;
        for e in &page.ops {
            if e.node_id != page.node_id {
                continue;
            }
            let key = (e.node_id.0.clone(), e.seq);
            if self.entries.contains_key(&key) {
                continue;
            }
            self.index(e);
            self.entries.insert(key, e.clone());
            added += 1;
            let next = self.next.entry(e.node_id.0.clone()).or_insert(1);
            if e.seq + 1 > *next {
                *next = e.seq + 1;
            }
        }
        added
    }

    /// What pruning has done to this log so far. Persist it next to the log and restore it
    /// with [`OpLog::set_compaction`] after loading.
    pub fn compaction(&self) -> &Compaction {
        &self.compaction
    }

    /// Restore a watermark persisted from [`OpLog::compaction`].
    pub fn set_compaction(&mut self, compaction: Compaction) {
        self.compaction = compaction;
    }

    /// Turn every entry of `policy`'s types that a later entry of the same record
    /// supersedes into a stub (see the [module docs](self)). "Later" is by HLC
    /// ([`Hlc::cmp_total`]) across every node, and only an entry this log can serve
    /// supersedes another: its seq is within [`OpLog::cursor_for`] of its node and type. So
    /// a puller walking past a stub can always get what replaced it from here. With
    /// [`PrunePolicy::chunks`], chunks only the stubbed values referenced become stubs too.
    /// Run it on the live state, not on a snapshot that is later merged back.
    pub fn prune_superseded(&mut self, policy: &PrunePolicy) -> PruneReport {
        let latest = self.latest_known(policy);
        let victims: Vec<(String, u64)> = self
            .entries
            .iter()
            .filter(|(_, e)| !e.is_stub() && policy.covers(&e.typ))
            .filter(|(_, e)| {
                latest.get(&(e.typ.clone(), e.record_id.clone())).and_then(|k| self.entries.get(k)).is_some_and(|l| e.hlc.cmp_total(&l.hlc).is_lt())
            })
            .map(|(k, _)| k.clone())
            .collect();
        let mut report = PruneReport { entries: victims.len(), ..PruneReport::default() };
        self.stub_entries(victims, policy.chunks, &mut report);
        self.compaction.runs += 1;
        report
    }

    /// Drop deletes that every peer has applied: for each record of `policy`'s types whose
    /// latest servable entry `is_tombstone` and may go by [`can_gc_tombstone`] (at least
    /// [`crate::TOMBSTONE_GC_MS`] old at `now_ms`, and `every_peer_past` it), that entry and
    /// every earlier one of the record become stubs, and the record is gone from
    /// [`crate::SyncState::latest_entries`]. `every_peer_past` must be true only when every
    /// known peer has applied the delete; otherwise a peer still holding an older value
    /// would bring the record back. Chunks follow [`PrunePolicy::chunks`].
    pub fn prune_tombstones(
        &mut self,
        policy: &PrunePolicy,
        now_ms: u64,
        is_tombstone: impl Fn(&LogEntry) -> bool,
        every_peer_past: impl Fn(&LogEntry) -> bool,
    ) -> PruneReport {
        let mut gone: HashMap<(String, String), Hlc> = HashMap::new();
        for (rec, key) in self.latest_known(policy) {
            let Some(e) = self.entries.get(&key) else { continue };
            if is_tombstone(e) && can_gc_tombstone(&e.hlc, now_ms, every_peer_past(e)) {
                gone.insert(rec, e.hlc.clone());
            }
        }
        let victims: Vec<(String, u64)> = self
            .entries
            .iter()
            .filter(|(_, e)| !e.is_stub() && policy.covers(&e.typ))
            .filter(|(_, e)| gone.get(&(e.typ.clone(), e.record_id.clone())).is_some_and(|h| e.hlc.cmp_total(h).is_le()))
            .map(|(k, _)| k.clone())
            .collect();
        let mut report = PruneReport { entries: victims.len(), tombstones: gone.len(), ..PruneReport::default() };
        self.stub_entries(victims, policy.chunks, &mut report);
        self.compaction.runs += 1;
        report
    }

    /// Per record of `policy`'s types, the key of its latest (by HLC) entry that this log
    /// serves: not a stub, and within [`OpLog::cursor_for`] of its node and type.
    fn latest_known(&self, policy: &PrunePolicy) -> HashMap<(String, String), (String, u64)> {
        let mut contiguous: HashMap<String, u64> = HashMap::new();
        let mut latest: HashMap<(String, String), (String, u64)> = HashMap::new();
        for ((n, s), e) in &self.entries {
            if e.is_stub() || !policy.covers(&e.typ) {
                continue;
            }
            let c = *contiguous.entry(n.clone()).or_insert_with(|| self.contiguous(&e.node_id));
            let explicit = self.type_cursors.get(&(n.clone(), e.typ.clone())).copied().unwrap_or(0);
            if *s > c.max(explicit) {
                continue;
            }
            let slot = latest.entry((e.typ.clone(), e.record_id.clone())).or_insert_with(|| (n.clone(), *s));
            if self.entries.get(slot).is_some_and(|cur| e.hlc.cmp_total(&cur.hlc).is_gt()) {
                *slot = (n.clone(), *s);
            }
        }
        latest
    }

    /// Stub `victims`, then (with `chunks`) the chunks only they referenced.
    fn stub_entries(&mut self, victims: Vec<(String, u64)>, chunks: bool, report: &mut PruneReport) {
        let mut freed: HashMap<String, HashSet<Vec<u8>>> = HashMap::new();
        for key in victims {
            let Some(e) = self.entries.get(&key) else { continue };
            if e.is_stub() {
                continue;
            }
            if let Some(b) = e.value.as_ref().and_then(|v| v.blob.as_ref()) {
                let typ = e.typ.clone();
                freed.entry(typ.clone()).or_default().extend(b.chunk_hashes().map(<[u8]>::to_vec));
                if let Some(set) = self.blobs.get_mut(&typ) {
                    set.remove(&key);
                }
            }
            self.replace_with_stub(&key, report);
        }
        if chunks {
            for (typ, hashes) in freed {
                self.drop_unreferenced_chunks(&typ, hashes, report);
            }
        }
    }

    /// Stub every chunk of `typ` among `hashes` that no remaining value of `typ` references.
    fn drop_unreferenced_chunks(&mut self, typ: &str, hashes: HashSet<Vec<u8>>, report: &mut PruneReport) {
        let live: HashSet<Vec<u8>> = self
            .blobs
            .get(typ)
            .into_iter()
            .flatten()
            .filter_map(|k| self.entries.get(k))
            .filter_map(|e| e.value.as_ref()?.blob.as_ref())
            .flat_map(|b| b.chunk_hashes().map(<[u8]>::to_vec))
            .collect();
        let ctyp = chunk_type(typ);
        for h in hashes {
            if live.contains(&h) {
                continue;
            }
            let Some(at) = self.chunk_index.remove(&(ctyp.clone(), hex::encode(&h))) else { continue };
            for key in at {
                if self.entries.get(&key).is_some_and(|e| !e.is_stub()) {
                    self.replace_with_stub(&key, report);
                    report.chunks += 1;
                }
            }
        }
    }

    fn replace_with_stub(&mut self, key: &(String, u64), report: &mut PruneReport) {
        let Some(e) = self.entries.get_mut(key) else { return };
        let stub = e.to_stub();
        report.bytes += e.op.len() + e.value.as_ref().map_or(0, |v| v.body.len() + v.blob.as_ref().map_or(0, |b| b.chunks.len()));
        *e = stub;
        report.stubbed.push((NodeId(key.0.clone()), key.1));
        self.compaction.stubs += 1;
        match self.compaction.stubbed_to.iter_mut().find(|(n, _)| n.0 == key.0) {
            Some((_, s)) => *s = (*s).max(key.1),
            None => self.compaction.stubbed_to.push((NodeId(key.0.clone()), key.1)),
        }
    }

    /// Every entry held, by node then seq.
    pub fn iter(&self) -> impl Iterator<Item = &LogEntry> {
        self.entries.values()
    }

    pub fn iter_node(&self, node: &NodeId) -> impl Iterator<Item = &LogEntry> {
        let prefix = node.0.clone();
        self.entries.range((prefix.clone(), 0)..(prefix.clone(), u64::MAX)).filter(move |((n, _), _)| *n == prefix).map(|(_, e)| e)
    }
}

/// Which record types [`OpLog::prune_superseded`] and [`OpLog::prune_tombstones`] may
/// prune, and whether their chunks follow.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PrunePolicy {
    /// Record types to prune. Every entry of each must replace the whole record (last
    /// writer wins by HLC). Chunk companion types are never listed here; see `chunks`.
    pub types: BTreeSet<String>,
    /// Also stub chunks (entries of `<typ>#chunks`) that only stubbed values referenced:
    /// a chunk goes only when no remaining value of the type references it. A chunk no
    /// pruned value referenced (its value may not have arrived yet) is kept. On by default.
    pub chunks: bool,
}

impl PrunePolicy {
    /// Prune `types`, chunks included.
    pub fn new<I, S>(types: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self { types: types.into_iter().map(Into::into).collect(), chunks: true }
    }

    /// Leave every chunk in place.
    pub fn keep_chunks(mut self) -> Self {
        self.chunks = false;
        self
    }

    fn covers(&self, typ: &str) -> bool {
        !is_chunk_type(typ) && self.types.contains(typ)
    }
}

/// What one pruning run turned into stubs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PruneReport {
    /// Every entry stubbed, record entries first, so the application can rewrite what it
    /// persisted for them (or the segments holding them).
    pub stubbed: Vec<(NodeId, u64)>,
    /// Record entries stubbed (superseded ones, or a dropped tombstone and what it deleted).
    pub entries: usize,
    /// Chunk entries stubbed.
    pub chunks: usize,
    /// Records whose tombstone was dropped ([`OpLog::prune_tombstones`]).
    pub tombstones: usize,
    /// Payload bytes dropped: the stubbed entries' `op`s, inline values and chunk lists.
    pub bytes: usize,
}

impl PruneReport {
    pub fn is_empty(&self) -> bool {
        self.stubbed.is_empty()
    }
}

/// The compaction watermark ([`OpLog::compaction`]): serializable, for an application to
/// persist with its log and restore with [`OpLog::set_compaction`]. A persisted range of
/// a node's seqs entirely above [`Compaction::stubbed_to`] holds no stub, so it never
/// needs rewriting for pruning done so far.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Compaction {
    /// Per node, the highest seq turned into a stub.
    #[serde(default)]
    pub stubbed_to: Vec<(NodeId, u64)>,
    /// Stubs made, over every run.
    #[serde(default)]
    pub stubs: u64,
    /// Pruning runs.
    #[serde(default)]
    pub runs: u64,
}

impl Compaction {
    /// The highest seq of `node` turned into a stub (0: none).
    pub fn stubbed_to(&self, node: &NodeId) -> u64 {
        self.stubbed_to.iter().find(|(n, _)| n == node).map_or(0, |(_, s)| *s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> NodeId {
        NodeId::new(s)
    }

    fn h(ms: u64, node: &str) -> Hlc {
        Hlc::new(ms, 0, n(node))
    }

    #[test]
    fn append_assigns_seq_and_never_rewrites_a_peer() {
        let mut log = OpLog::new();
        let a1 = log.append(n("a"), h(1, "a"), "bookmarks", "r1", b"add".to_vec()).clone();
        let a2 = log.append(n("a"), h(2, "a"), "bookmarks", "r1", b"edit".to_vec()).clone();
        assert_eq!(a1.seq, 1);
        assert_eq!(a2.seq, 2);
        let remote = Page {
            node_id: n("b"),
            from_seq: 1,
            to_seq: 1,
            ops: vec![LogEntry {
                node_id: n("b"),
                seq: 1,
                hlc: h(3, "b"),
                typ: "bookmarks".into(),
                record_id: "r2".into(),
                op: b"x".to_vec(),
                value: None,
            }],
        };
        assert_eq!(log.integrate(&remote), 1);
        assert_eq!(log.integrate(&remote), 0);
        assert_eq!(log.get(&n("a"), 1).unwrap().op, b"add");
        assert_eq!(log.len(), 3);
    }

    #[test]
    fn typed_pages_skip_other_types_and_resume_past_them() {
        let mut log = OpLog::new();
        log.append(n("a"), h(1, "a"), "bookmarks", "b1", vec![1]);
        log.append(n("a"), h(2, "a"), "history", "v1", vec![2]);
        log.append(n("a"), h(3, "a"), "bookmarks", "b2", vec![3]);
        log.append(n("a"), h(4, "a"), "history", "v2", vec![4]);
        log.append(n("a"), h(5, "a"), "bookmarks", "b3", vec![5]);
        let known = log.cursor_for(&n("a"), "history");
        assert_eq!(known, 5, "an authored stream is contiguous");
        let p = log.page_of_type(&n("a"), "history", 0, known, 1);
        assert_eq!(p.ops.iter().map(|e| e.seq).collect::<Vec<_>>(), [2]);
        assert_eq!(p.to_seq, 3, "stops before the next op of the type that did not fit");
        let p = log.page_of_type(&n("a"), "history", p.to_seq, known, 10);
        assert_eq!(p.ops.iter().map(|e| e.seq).collect::<Vec<_>>(), [4]);
        assert_eq!(p.to_seq, 5, "walks past trailing ops of other types");
        let p = log.page_of_type(&n("a"), "history", 5, known, 10);
        assert!(p.ops.is_empty());
        assert_eq!(p.to_seq, 5);
    }

    #[test]
    fn a_relayed_stream_is_served_only_as_far_as_it_is_known() {
        let mut log = OpLog::new();
        // We hold a's bookmarks 1 and 3 but not history 2 (never pulled).
        let e = |seq, typ: &str| LogEntry {
            node_id: n("a"),
            seq,
            hlc: h(seq, "a"),
            typ: typ.into(),
            record_id: format!("r{seq}"),
            op: vec![],
            value: None,
        };
        log.integrate(&Page { node_id: n("a"), from_seq: 1, to_seq: 3, ops: vec![e(1, "bookmarks"), e(3, "bookmarks")] });
        assert_eq!(log.contiguous(&n("a")), 1);
        assert_eq!(log.cursor_for(&n("a"), "history"), 1, "history 2 is unknown, not absent");
        log.set_cursor_for(&n("a"), "bookmarks", 3);
        assert_eq!(log.cursor_for(&n("a"), "bookmarks"), 3);
        let p = log.page_of_type(&n("a"), "bookmarks", 0, 3, 10);
        assert_eq!(p.ops.len(), 2);
        assert_eq!(p.to_seq, 3);
        assert!(log.page_of_type(&n("a"), "history", 0, log.cursor_for(&n("a"), "history"), 10).ops.is_empty());
        assert_eq!(log.type_cursors().len(), 1);
        assert_eq!(log.newest_hlc().unwrap().physical_ms, 3);
    }

    #[test]
    fn page_starts_after_the_cursor_and_respects_limit() {
        let mut log = OpLog::new();
        for i in 0..5 {
            log.append(n("a"), h(i, "a"), "bookmarks", format!("r{i}"), vec![i as u8]);
        }
        let p = log.page(&n("a"), 2, 2);
        assert_eq!(p.from_seq, 3);
        assert_eq!(p.to_seq, 4);
        assert_eq!(p.ops.len(), 2);
        let empty = log.page(&n("a"), 5, 10);
        assert!(empty.ops.is_empty());
        assert_eq!(empty.to_seq, 5);
    }

    fn notes() -> PrunePolicy {
        PrunePolicy::new(["notes"])
    }

    fn remote(node: &str, seq: u64, ms: u64, typ: &str, rid: &str, op: &[u8]) -> LogEntry {
        LogEntry { node_id: n(node), seq, hlc: h(ms, node), typ: typ.into(), record_id: rid.into(), op: op.to_vec(), value: None }
    }

    /// A chunked value of `notes` made of `parts`: the manifest, then its chunk entries.
    fn chunked(log: &mut OpLog, node: &str, ms: u64, rid: &str, parts: &[&[u8]]) -> u64 {
        let whole: Vec<u8> = parts.concat();
        let (blob, chunks) = crate::record::split(&whole, parts[0].len());
        for (hash, bytes) in chunks {
            if !log.has_own_chunk(&n(node), &chunk_type("notes"), &hash) {
                log.append(n(node), h(ms, node), chunk_type("notes"), hex::encode(hash), bytes.to_vec());
            }
        }
        let v = Value { v: crate::record::VALUE_VERSION, seal: None, body: Vec::new(), blob: Some(blob) };
        log.append_value(n(node), h(ms, node), "notes", rid, Vec::new(), v).seq
    }

    #[test]
    fn superseded_entries_become_stubs_and_seqs_stay_contiguous() {
        let mut log = OpLog::new();
        log.append(n("a"), h(1, "a"), "notes", "r1", b"v1".to_vec());
        log.append(n("a"), h(2, "a"), "notes", "r2", b"only".to_vec());
        log.append(n("a"), h(3, "a"), "notes", "r1", b"v2".to_vec());
        log.append(n("a"), h(4, "a"), "other", "r1", b"untouched".to_vec());
        log.append(n("a"), h(5, "a"), "other", "r1", b"untouched too".to_vec());
        // b's later write of r1 supersedes a's v2 once b's stream is known here.
        log.integrate(&Page { node_id: n("b"), from_seq: 1, to_seq: 1, ops: vec![remote("b", 1, 9, "notes", "r1", b"v3")] });
        log.set_cursor_for(&n("b"), "notes", 1);
        let r = log.prune_superseded(&notes());
        assert_eq!(r.stubbed, vec![(n("a"), 1), (n("a"), 3)]);
        assert_eq!((r.entries, r.chunks, r.tombstones), (2, 0, 0));
        assert_eq!(r.bytes, 4, "v1 and v2");
        assert!(log.get(&n("a"), 1).unwrap().is_stub());
        assert!(log.get(&n("a"), 1).unwrap().op.is_empty());
        assert_eq!(log.get(&n("a"), 2).unwrap().op, b"only");
        assert_eq!(log.get(&n("b"), 1).unwrap().op, b"v3");
        assert!(!log.get(&n("a"), 4).unwrap().is_stub(), "types outside the policy stay");
        assert_eq!(log.contiguous(&n("a")), 5);
        assert_eq!(log.len(), 6);
        assert_eq!(log.compaction().stubbed_to(&n("a")), 3);
        assert_eq!((log.compaction().stubs, log.compaction().runs), (2, 1));
        // A second run finds nothing more.
        assert!(log.prune_superseded(&notes()).is_empty());
    }

    #[test]
    fn only_a_servable_entry_supersedes() {
        let mut log = OpLog::new();
        log.append(n("a"), h(1, "a"), "notes", "r1", b"v1".to_vec());
        // b's seq 2 is held, but b's seq 1 is not and no cursor covers it.
        log.integrate(&Page { node_id: n("b"), from_seq: 2, to_seq: 2, ops: vec![remote("b", 2, 9, "notes", "r1", b"v2")] });
        assert!(log.prune_superseded(&notes()).is_empty());
        log.set_cursor_for(&n("b"), "notes", 2);
        assert_eq!(log.prune_superseded(&notes()).stubbed, vec![(n("a"), 1)]);
    }

    #[test]
    fn pages_walk_past_stubs_without_sending_them() {
        let mut log = OpLog::new();
        log.append(n("a"), h(1, "a"), "notes", "r1", b"v1".to_vec());
        log.append(n("a"), h(2, "a"), "notes", "r2", b"x".to_vec());
        log.append(n("a"), h(3, "a"), "notes", "r1", b"v2".to_vec());
        log.append(n("a"), h(4, "a"), "notes", "r2", b"y".to_vec());
        log.prune_superseded(&notes());
        let known = log.cursor_for(&n("a"), "notes");
        let p = log.page_of_type(&n("a"), "notes", 0, known, 10);
        assert_eq!(p.ops.iter().map(|e| e.seq).collect::<Vec<_>>(), [3, 4]);
        assert_eq!((p.from_seq, p.to_seq), (3, 4));
        let p = log.page(&n("a"), 0, 1);
        assert_eq!(p.ops.iter().map(|e| e.seq).collect::<Vec<_>>(), [3]);
        assert_eq!(p.to_seq, 3);
        // Only stubs left after the cursor: nothing sent, the cursor still moves.
        log.append(n("a"), h(5, "a"), "notes", "r2", b"z".to_vec());
        log.prune_superseded(&notes());
        let p = log.page(&n("a"), 3, 10);
        assert_eq!(p.ops.iter().map(|e| e.seq).collect::<Vec<_>>(), [5]);
        let p = log.page(&n("a"), 0, 10);
        assert!(p.ops.iter().all(|e| !e.is_stub()));
        assert_eq!(p.to_seq, 5);
        let mut log2 = OpLog::new();
        log2.append(n("a"), h(1, "a"), "notes", "r1", b"v1".to_vec());
        log2.append(n("a"), h(2, "a"), "notes", "r1", b"v2".to_vec());
        log2.append(n("a"), h(3, "a"), "notes", "r1", b"v3".to_vec());
        log2.prune_superseded(&notes());
        let p = log2.page_of_type(&n("a"), "notes", 0, 2, 10);
        assert!(p.ops.is_empty());
        assert_eq!(p.to_seq, 2, "a puller moves past stubs it is never sent");
        let p = log2.page(&n("a"), 0, 10);
        assert_eq!((p.from_seq, p.to_seq, p.ops.len()), (3, 3, 1));
    }

    #[test]
    fn chunks_go_only_when_no_remaining_value_references_them() {
        let mut log = OpLog::new();
        let (c1, c2, c3): (&[u8], &[u8], &[u8]) = (b"aaaa", b"bbbb", b"cccc");
        chunked(&mut log, "a", 1, "r1", &[c1, c2]);
        chunked(&mut log, "a", 2, "r1", &[c2, c3]);
        // A chunk whose value has not arrived (no manifest references it) is kept.
        log.append(n("a"), h(3, "a"), chunk_type("notes"), hex::encode(blake3::hash(b"dddd").as_bytes()), b"dddd".to_vec());
        let r = log.prune_superseded(&notes());
        assert_eq!((r.entries, r.chunks), (1, 1));
        let ctyp = chunk_type("notes");
        assert!(log.chunk(&ctyp, blake3::hash(c1).as_bytes()).is_none());
        assert!(log.chunk(&ctyp, blake3::hash(c2).as_bytes()).is_some());
        assert!(log.chunk(&ctyp, blake3::hash(c3).as_bytes()).is_some());
        assert!(log.chunk(&ctyp, blake3::hash(b"dddd").as_bytes()).is_some());
        assert!(!log.has_own_chunk(&n("a"), &ctyp, blake3::hash(c1).as_bytes()), "a rewrite writes a stubbed chunk again");
        let live = log.iter().find(|e| e.typ == "notes" && !e.is_stub()).unwrap();
        let blob = live.value.as_ref().unwrap().blob.clone().unwrap();
        assert_eq!(crate::record::assemble(&log, "notes", &blob).unwrap().ready().unwrap().as_slice(), b"bbbbcccc");
        assert!(log.pending_blobs("notes").is_empty());
        // With chunks kept, the superseded value's chunk stays.
        let mut keep = OpLog::new();
        chunked(&mut keep, "a", 1, "r1", &[c1, c2]);
        chunked(&mut keep, "a", 2, "r1", &[c2, c3]);
        let r = keep.prune_superseded(&notes().keep_chunks());
        assert_eq!((r.entries, r.chunks), (1, 0));
        assert!(keep.chunk(&ctyp, blake3::hash(c1).as_bytes()).is_some());
    }

    #[test]
    fn a_chunk_another_live_value_references_stays() {
        let mut log = OpLog::new();
        let (c1, c2): (&[u8], &[u8]) = (b"aaaa", b"bbbb");
        chunked(&mut log, "a", 1, "r1", &[c1, c2]);
        chunked(&mut log, "a", 2, "r2", &[c1, c1]);
        log.append(n("a"), h(3, "a"), "notes", "r1", b"small now".to_vec());
        let r = log.prune_superseded(&notes());
        assert_eq!((r.entries, r.chunks), (1, 1), "c2 goes, c1 is still r2's");
        let ctyp = chunk_type("notes");
        assert!(log.chunk(&ctyp, blake3::hash(c1).as_bytes()).is_some());
        assert!(log.chunk(&ctyp, blake3::hash(c2).as_bytes()).is_none());
    }

    #[test]
    fn tombstones_go_after_ninety_days_once_every_peer_is_past() {
        let day = 24 * 60 * 60 * 1000;
        let mk = || {
            let mut log = OpLog::new();
            log.append(n("a"), h(1, "a"), "notes", "r1", b"v1".to_vec());
            log.append(n("a"), h(2, "a"), "notes", "r1", b"del".to_vec());
            log.append(n("a"), h(3, "a"), "notes", "r2", b"kept".to_vec());
            log
        };
        let tomb = |e: &LogEntry| e.op == b"del";
        let mut log = mk();
        assert!(log.prune_tombstones(&notes(), 2 + 89 * day, tomb, |_| true).is_empty(), "too young");
        assert!(log.prune_tombstones(&notes(), 2 + 90 * day, tomb, |_| false).is_empty(), "a peer is behind");
        let r = log.prune_tombstones(&notes(), 2 + 90 * day, tomb, |_| true);
        assert_eq!((r.entries, r.tombstones), (2, 1));
        assert_eq!(r.stubbed, vec![(n("a"), 1), (n("a"), 2)]);
        assert!(!log.get(&n("a"), 3).unwrap().is_stub());
        assert_eq!(log.contiguous(&n("a")), 3);
    }

    #[test]
    fn stubs_and_the_watermark_round_trip_through_persistence() {
        let mut log = OpLog::new();
        log.append(n("a"), h(1, "a"), "notes", "r1", b"v1".to_vec());
        log.append(n("a"), h(2, "a"), "notes", "r1", b"v2".to_vec());
        log.prune_superseded(&notes());
        let entries: Vec<LogEntry> = log.iter().cloned().collect();
        let json = serde_json::to_vec(&entries).unwrap();
        let cbor = crate::protocol::encode(&entries).unwrap();
        let mark = serde_json::to_vec(log.compaction()).unwrap();
        for back in [serde_json::from_slice::<Vec<LogEntry>>(&json).unwrap(), crate::protocol::decode::<Vec<LogEntry>>(&cbor).unwrap()] {
            let mut restored = OpLog::new();
            restored.integrate(&Page { node_id: n("a"), from_seq: 1, to_seq: 2, ops: back });
            restored.set_compaction(serde_json::from_slice(&mark).unwrap());
            assert!(restored.get(&n("a"), 1).unwrap().is_stub());
            assert!(!restored.get(&n("a"), 2).unwrap().is_stub());
            assert_eq!(restored.contiguous(&n("a")), 2);
            assert_eq!(restored.compaction(), log.compaction());
            assert!(restored.prune_superseded(&notes()).is_empty());
        }
        assert!(serde_json::from_slice::<Compaction>(b"{}").unwrap() == Compaction::default());
    }
}
