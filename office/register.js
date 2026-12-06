import { allowed, disposition, notice } from '../contract/notice.js';
import { ContractError, digest, identifier, int, parse, requireThat, serialize } from '../contract/value.js';
import { unsealNotice } from '../transport/seal.js';

const MAX_NOTICE_ROW = 4096;

function previousNotice(q, route, reference, revision = null) {
  if (revision === null) {
    return q.get('SELECT * FROM notices WHERE route=? AND reference=? ORDER BY revision DESC LIMIT 1', route, reference);
  }
  return q.get('SELECT * FROM notices WHERE route=? AND reference=? AND revision=?', route, reference, revision);
}

function checkedNotice(row) {
  const entry = notice(parse(row.entry, 'saved notice', MAX_NOTICE_ROW));
  requireThat(digest(entry) === row.checksum && entry.reference === row.reference && entry.revision === row.revision &&
    entry.kind === row.kind && entry.classification === row.classification && entry.round === row.round &&
    entry.observedAt === row.observed_at, 'notice-integrity', 'Stored notice differs from its recorded digest');
  return entry;
}

// The decision window [lo, hi] is the time range the current evidence supports.
// A delivery is only decidable when the window settles the expiry completely:
// entirely before it (regular disposition) or entirely at/after it (expired).
// A window straddling the expiry defers the position; it is never treated as
// still valid by widening any tolerance.
export function readyNotice(context, item, window) {
  if (window.lo >= item.header.expiresAt) return { outcome: 'expired' };
  if (window.hi >= item.header.expiresAt) return { deferred: true };
  let entry;
  try {
    entry = unsealNotice(context, item);
  } catch (error) {
    if (!(error instanceof ContractError)) throw error;
    return { outcome: 'unreadable' };
  }
  if (!allowed(item.route, entry)) return { outcome: 'route-scope' };
  if (entry.observedAt > item.header.issuedAt) return { outcome: 'observation-time' };
  return { entry };
}

export function register(q, context, item, window) {
  const inspected = readyNotice(context, item, window);
  if (inspected.deferred) return { deferred: true };
  if (!inspected.entry) return { outcome: inspected.outcome };
  const { entry } = inspected;
  const previous = previousNotice(q, item.route.name, entry.reference);
  if (previous) checkedNotice(previous);
  const resolved = disposition(previous && {
    ...previous, observedAt: previous.observed_at,
  }, entry);
  if (resolved.code === 'applied') {
    q.run('INSERT INTO notices VALUES (?,?,?,?,?,?,?,?,?,?)', item.route.name, entry.reference, entry.revision,
      entry.kind, entry.classification, entry.round, entry.observedAt, resolved.checksum, serialize(entry), item.header.sequence);
  }
  return { outcome: resolved.code };
}

export function inspectNotice(q, route, rawReference, rawRevision = null) {
  const reference = identifier(rawReference, 'notice reference');
  const revision = rawRevision === null ? null : int(rawRevision, 'notice revision', 1);
  const row = previousNotice(q, route.name, reference, revision);
  if (!row) return null;
  const inbound = q.get('SELECT digest,outcome,receipt_digest FROM inbound WHERE route=? AND seq=?', route.name, row.seq);
  requireThat(inbound?.outcome === 'applied' && inbound.receipt_digest,
    'notice-integrity', 'Stored notice has no corresponding accepted delivery');
  return { route: route.name, entry: checkedNotice(row), evidence: { sequence: row.seq, envelope: inbound.digest, receipt: inbound.receipt_digest } };
}
