import { routeFor } from '../contract/directory.js';
import { int, parse, requireThat, serialize } from '../contract/value.js';
import { record } from '../storage/audit.js';
import { routeState, stepRoute } from '../storage/database.js';
import { bundle, MAX_ITEMS, readBundle } from '../transport/bundle.js';
import { authenticateConfirmation, makeConfirmation } from '../transport/confirm.js';
import { authenticateEnvelope, enforceArrival } from '../transport/seal.js';
import { authenticateTimeProof } from '../transport/timeproof.js';
import { register } from './register.js';
import { currentWindow } from './timekeep.js';

function savedIncoming(context, row) {
  const item = authenticateEnvelope(context, parse(row.envelope, 'stored envelope', 10_000));
  requireThat(item.header.route === row.route && item.header.sequence === row.seq && item.fingerprint === row.digest &&
    item.header.previous === row.previous, 'inbox-integrity', 'Stored envelope does not match its authenticated history');
  return item;
}

function savedConfirmation(context, row) {
  const receipt = authenticateConfirmation(context, parse(row.receipt, 'stored receipt', 4096), 'receiver');
  requireThat(receipt.body.route === row.route && receipt.body.sequence === row.seq && receipt.body.envelope === row.digest &&
    receipt.fingerprint === row.receipt_digest && receipt.body.outcome === row.outcome &&
    receipt.body.receivedAt === row.arrived_at && receipt.body.receivedHi === row.arrived_hi &&
    receipt.body.decidedAt === row.decided_at && receipt.body.decidedHi === row.decided_hi,
    'inbox-integrity', 'Stored receipt does not match the processed envelope');
  return receipt.document;
}

function acceptPosition(q, item, window) {
  const { header, route, fingerprint } = item;
  const old = q.get('SELECT * FROM inbound WHERE route=? AND seq=?', route.name, header.sequence);
  if (old) {
    requireThat(old.digest === fingerprint, 'sequence-conflict', 'Sequence already identifies a different envelope');
    return old;
  }
  enforceArrival(item, window.hi);
  const state = routeState(q, route);
  requireThat(header.sequence > state.head_seq, 'inbox-integrity', 'Processed sequence is missing from the inbox');
  requireThat(header.sequence - state.head_seq <= route.maxGap + 1, 'receive-window',
    'Envelope is further ahead than the authorized receive window');
  q.run('INSERT INTO inbound(route,seq,digest,previous,envelope,arrived_at,arrived_hi) VALUES (?,?,?,?,?,?,?)', route.name,
    header.sequence, fingerprint, header.previous, serialize(item.packet), window.lo, window.hi);
  record(q, window.lo, route, 'received', header.sequence, fingerprint);
  return null;
}

function settle(q, context, route, window) {
  let frontier = routeState(q, route);
  const receipts = [];
  const discarded = [];
  const deferred = [];
  while (true) {
    const row = q.get('SELECT * FROM inbound WHERE route=? AND seq=?', route.name, frontier.head_seq + 1);
    if (!row) break;
    requireThat(row.outcome === null, 'inbox-integrity', 'Processed position is ahead of the frontier');
    const packet = savedIncoming(context, row);
    if (row.previous !== frontier.head_digest) {
      q.run('DELETE FROM inbound WHERE route=? AND seq=? AND outcome IS NULL', route.name, row.seq);
      record(q, window.lo, route, 'chain-mismatch', row.seq, row.digest);
      discarded.push({ route: route.name, sequence: row.seq, digest: row.digest, reason: 'chain-mismatch' });
      break;
    }
    const result = register(q, context, packet, window);
    if (result.deferred) {
      deferred.push({ route: route.name, sequence: row.seq, digest: row.digest, reason: 'awaiting-time-evidence' });
      break;
    }
    const proof = makeConfirmation(context, packet,
      { lo: row.arrived_at, hi: row.arrived_hi }, { lo: window.lo, hi: window.hi }, result.outcome);
    const written = q.run(`UPDATE inbound SET outcome=?,receipt=?,receipt_digest=?,decided_at=?,decided_hi=?
      WHERE route=? AND seq=? AND outcome IS NULL`, result.outcome, serialize(proof.document), proof.fingerprint,
      window.lo, window.hi, route.name, row.seq);
    requireThat(written.changes === 1, 'inbox-integrity', 'Envelope was not in a pending state');
    frontier = stepRoute(q, route, frontier, { sequence: row.seq, digest: row.digest });
    record(q, window.lo, route, 'decided', row.seq, row.digest, { evidence: proof.fingerprint, outcome: result.outcome });
    receipts.push(proof.document);
  }
  return { receipts, discarded, deferred, through: frontier.head_seq };
}

function settleRoutes(q, context, window, routes) {
  const proofs = new Map();
  const discarded = [];
  const deferred = new Map();
  for (const route of routes) {
    const resolved = settle(q, context, route, window);
    for (const receipt of resolved.receipts) proofs.set(`${receipt.body.route}/${receipt.body.sequence}`, receipt);
    discarded.push(...resolved.discarded);
    for (const item of resolved.deferred) deferred.set(`${item.route}/${item.sequence}`, item);
  }
  return { proofs, discarded, deferred };
}

function confirmationPage(context, proofs) {
  const receipts = [...proofs.values()];
  return { moreConfirmations: receipts.length > MAX_ITEMS,
    confirmations: bundle(context.trusted.document.network, 'confirmations', receipts.slice(0, MAX_ITEMS)) };
}

export function importIncoming(db, context, raw, now, untrusted = false) {
  const items = readBundle(context, raw, 'envelopes', authenticateEnvelope, item => item.header);
  return db.write(untrusted ? q => currentWindow(q).lo : now, (q, at) => {
    const window = untrusted ? currentWindow(q) : { lo: at, hi: at };
    const proofs = new Map();
    const discarded = [];
    const deferred = new Map();
    for (const item of items) {
      const previous = acceptPosition(q, item, window);
      if (previous?.receipt) {
        const receipt = savedConfirmation(context, previous);
        proofs.set(`${previous.route}/${previous.seq}`, receipt);
      } else {
        const resolved = settle(q, context, item.route, window);
        for (const receipt of resolved.receipts) proofs.set(`${receipt.body.route}/${receipt.body.sequence}`, receipt);
        discarded.push(...resolved.discarded);
        for (const entry of resolved.deferred) deferred.set(`${entry.route}/${entry.sequence}`, entry);
      }
    }
    // A single input can close a gap and release previously buffered items. If the
    // direct response is full, all remaining receipts are available by sequence.
    const buffered = items.filter(item => q.get('SELECT 1 FROM inbound WHERE route=? AND seq=? AND outcome IS NULL',
      item.route.name, item.header.sequence) && !deferred.has(`${item.route.name}/${item.header.sequence}`))
      .map(item => ({ route: item.route.name, sequence: item.header.sequence }));
    return { buffered, discarded, deferred: [...deferred.values()], ...confirmationPage(context, proofs) };
  });
}

// Registers an authorized time proof for this terminal. The proof becomes the
// station's current time window, tightens the recorded arrival upper bounds of
// everything still pending, and releases whatever the new evidence can settle.
export function attestTime(db, context, raw) {
  const proof = authenticateTimeProof(context, raw);
  requireThat(proof.body.station === context.local.name, 'time-proof-station', 'Time proof does not name this terminal');
  return db.write(q => {
    if (q.get('SELECT position FROM time_proofs WHERE digest=?', proof.fingerprint)) return currentWindow(q).lo;
    const window = currentWindow(q);
    requireThat(proof.body.notAfter >= window.lo, 'time-proof-regressed',
      'Time proof conflicts with the established time floor');
    return Math.max(window.lo, proof.body.notBefore);
  }, (q, at) => {
    const duplicate = q.get('SELECT position FROM time_proofs WHERE digest=?', proof.fingerprint) !== undefined;
    if (!duplicate) {
      const position = (q.get('SELECT max(position) AS top FROM time_proofs').top ?? 0) + 1;
      q.run('INSERT INTO time_proofs(position,authority,station,not_before,not_after,document,digest) VALUES (?,?,?,?,?,?,?)',
        position, proof.body.authority, proof.body.station, proof.body.notBefore, proof.body.notAfter,
        serialize(proof.document), proof.fingerprint);
      q.run('UPDATE inbound SET arrived_hi=? WHERE outcome IS NULL AND arrived_hi>?', proof.body.notAfter, proof.body.notAfter);
      record(q, at, null, 'time-proof', null, proof.fingerprint, { evidence: proof.body.authority });
    }
    const window = currentWindow(q);
    const routes = [...context.trusted.routes.values()].filter(route => route.receiver === context.local.name);
    const { proofs, discarded, deferred } = settleRoutes(q, context, window, routes);
    return {
      duplicate,
      proof: {
        authority: proof.body.authority, station: proof.body.station,
        notBefore: proof.body.notBefore, notAfter: proof.body.notAfter, digest: proof.fingerprint,
      },
      window,
      discarded,
      deferred: [...deferred.values()],
      ...confirmationPage(context, proofs),
    };
  });
}

export function exportConfirmations(db, context, name, after, limit) {
  const route = routeFor(context, name, 'receiver');
  int(after, 'starting sequence');
  int(limit, 'confirmation limit', 1, MAX_ITEMS);
  return db.read(q => {
    const filter = 'FROM inbound WHERE route=? AND seq>? AND receipt IS NOT NULL ORDER BY seq';
    const rows = q.all(`SELECT * ${filter} LIMIT ?`, route.name, after, limit + 1);
    const hasMore = rows.length > limit;
    if (hasMore) rows.pop();
    const proofs = rows.map(row => savedConfirmation(context, row));
    return { confirmations: bundle(context.trusted.document.network, 'confirmations', proofs),
      next: rows.at(-1)?.seq ?? after, hasMore };
  });
}

export function intakeStatus(q, context, route, rawSequence) {
  const seq = int(rawSequence, 'sequence', 1);
  const row = q.get('SELECT * FROM inbound WHERE route=? AND seq=?', route.name, seq);
  if (!row) return null;
  savedIncoming(context, row);
  const confirmation = row.receipt ? savedConfirmation(context, row) : null;
  let outcome;
  if (confirmation) {
    outcome = confirmation.body.outcome;
  } else {
    const state = routeState(q, route);
    requireThat(seq > state.head_seq, 'inbox-integrity', 'Pending position is behind the receive frontier');
    outcome = seq === state.head_seq + 1 ? 'awaiting-time-evidence' : 'waiting-for-predecessor';
  }
  return { route: route.name, sequence: seq, digest: row.digest,
    arrivedAt: row.arrived_at, arrivedHi: row.arrived_hi, outcome,
    decidedAt: confirmation?.body.decidedAt ?? null, decidedHi: confirmation?.body.decidedHi ?? null };
}
