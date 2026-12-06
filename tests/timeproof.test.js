import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { UNBOUNDED_TIME } from '../contract/value.js';
import { makeConfirmation } from '../transport/confirm.js';
import { authenticateEnvelope } from '../transport/seal.js';
import { makeTimeProof } from '../transport/timeproof.js';
import { entry, issue, NOW, ROUTE, SECOND, scenario } from './scenario.js';

const GARBAGE_CLOCK = () => 0;

function proof(data, notBefore, notAfter, station = 'office') {
  return makeTimeProof(data.context('review'), station, notBefore, notAfter).document;
}

test('untrusted intake waits through missing, crossing and sufficient time evidence', t => {
  const data = scenario(t, { maxGap: 4 }, { timeAuthorities: ['review'] });
  const { sender, receiver, pack } = data;

  // Trusted handover before the incident: a final version 1 receipt.
  issue(sender, 'alpha', entry('alpha-record'));
  const handover = receiver.receive(sender.outgoing(ROUTE));
  assert.equal(handover.confirmations.items[0].body.version, 1);
  assert.equal(handover.confirmations.items[0].body.outcome, 'applied');
  sender.confirm(handover.confirmations);

  data.advance(100);
  issue(sender, 'pred', entry('pred-record'));
  const urgent = issue(sender, 'urgent', entry('urgent-record'), { lifetime: 30_000 });
  issue(sender, 'stale', entry('stale-record'), { lifetime: 16_900 });
  issue(sender, 'pending', entry('pending-record'), { lifetime: 24_900 });
  const [pred, short, stale, pending] = sender.outgoing(ROUTE).items;

  // The battery swap leaves the station clock unreadable; the short-lived
  // sealed item arrives before its predecessors.
  data.close('office');
  data.advance(9_900);
  const office = data.open('office', { untrustedClock: true, clock: GARBAGE_CLOCK });

  // Missing proof: the arrival is recorded as an unbounded range, nothing is
  // decidable, independent routes and earlier receipts keep working.
  const early = office.receive(pack('envelopes', [short]));
  assert.deepEqual(early.buffered, [{ route: ROUTE, sequence: 3 }]);
  assert.equal(early.confirmations.items.length, 0);
  const held = office.position(ROUTE, 3);
  assert.equal(held.outcome, 'waiting-for-predecessor');
  assert.equal(held.arrivedAt, NOW);
  assert.equal(held.arrivedHi, UNBOUNDED_TIME);
  issue(sender, 'independent', entry('independent-record'), { route: SECOND });
  assert.equal(data.other.receive(sender.outgoing(SECOND)).confirmations.items[0].body.outcome, 'applied');
  assert.equal(office.position(ROUTE, 1).outcome, 'applied');
  assert.equal(office.notice(ROUTE, 'alpha-record').entry.reference, 'alpha-record');

  // A proof that only brackets the expiry: predecessors continue, the
  // short-lived item stays pending instead of being treated as still valid.
  data.advance(10_000);
  const registered = office.attest(proof(data, NOW + 15_000, NOW + 35_000));
  assert.equal(registered.duplicate, false);
  assert.deepEqual(registered.window, { lo: NOW + 15_000, hi: NOW + 35_000 });
  assert.equal(registered.confirmations.items.length, 0);
  const second = office.receive(pack('envelopes', [pred, stale, pending]));
  assert.deepEqual(second.confirmations.items.map(item => [item.body.sequence, item.body.outcome]), [[2, 'applied']]);
  assert.deepEqual(second.deferred, [{ route: ROUTE, sequence: 3, digest: urgent.digest, reason: 'awaiting-time-evidence' }]);
  assert.deepEqual(second.buffered.map(item => item.sequence), [4, 5]);
  assert.equal(office.position(ROUTE, 3).outcome, 'awaiting-time-evidence');
  assert.equal(office.position(ROUTE, 3).arrivedHi, NOW + 35_000);
  const predReceipt = second.confirmations.items[0];
  assert.equal(predReceipt.body.version, 2);
  assert.equal(predReceipt.body.receivedAt, NOW + 15_000);
  assert.equal(predReceipt.body.receivedHi, NOW + 35_000);
  assert.equal(sender.confirm(second.confirmations).receipts[0].outcome, 'applied');
  assert.equal(sender.position(ROUTE, 2).confirmed.decidedHi, NOW + 35_000);

  // Sufficient evidence: the pending item is shown valid, the stale one is
  // shown expired, and the last one still crosses and keeps waiting.
  data.advance(5_000);
  const resolved = office.attest(proof(data, NOW + 18_000, NOW + 28_000));
  assert.deepEqual(resolved.window, { lo: NOW + 18_000, hi: NOW + 28_000 });
  assert.deepEqual(resolved.confirmations.items.map(item => [item.body.sequence, item.body.outcome]),
    [[3, 'applied'], [4, 'expired']]);
  assert.deepEqual(resolved.deferred.map(item => item.sequence), [5]);
  const urgentReceipt = resolved.confirmations.items[0];
  assert.equal(urgentReceipt.body.receivedAt, NOW);
  assert.equal(urgentReceipt.body.receivedHi, NOW + 28_000);
  assert.equal(urgentReceipt.body.decidedHi, NOW + 28_000);
  sender.confirm(resolved.confirmations);
  assert.equal(sender.position(ROUTE, 3).confirmed.outcome, 'applied');
  assert.equal(sender.position(ROUTE, 4).confirmed.outcome, 'expired');
  assert.equal(sender.route(ROUTE).confirmedThrough, 4);

  // The receiver explains the three categories: the earlier independent
  // handover, what the proofs continued, and what must still wait.
  assert.equal(office.position(ROUTE, 5).outcome, 'awaiting-time-evidence');
  const view = office.route(ROUTE);
  assert.equal(view.processedThrough, 4);
  assert.deepEqual(view.waiting.map(item => [item.sequence, item.awaitingTimeEvidence]), [[5, true]]);
  assert.equal(sender.queue(ROUTE).positions.at(-1).status, 'expired-unconfirmed');
  assert.equal(sender.queue(ROUTE).positions.at(-1).retransmit, true);

  // The earlier final receipt is still exported byte-for-byte on its original basis.
  const legacy = office.confirmations(ROUTE, 0, 1);
  assert.deepEqual(legacy.confirmations.items[0], handover.confirmations.items[0]);
  assert.equal(office.audit().events.filter(event => event.event === 'time-proof').length, 2);
  const checked = office.verify();
  assert.equal(checked.timeEvidence.proofs, 2);
  assert.equal(checked.timeEvidence.provenFloor, NOW + 18_000);
  assert.equal(sender.verify().totals[0].confirmed, 4);
});

test('time proof registration validates terminal, authority, window and freshness', t => {
  const data = scenario(t, {}, { timeAuthorities: ['review'] });
  const authority = data.context('review');

  assert.throws(() => data.receiver.attest(proof(data, NOW, NOW + 1)), { code: 'clock-trusted' });
  assert.throws(() => makeTimeProof(data.context('village'), 'office', NOW, NOW + 1), { code: 'time-authority' });
  assert.throws(() => makeTimeProof(authority, 'office', NOW + 1, NOW), { code: 'time-proof-window' });

  data.close('office');
  const office = data.open('office', { untrustedClock: true, clock: GARBAGE_CLOCK });
  assert.throws(() => office.attest(proof(data, NOW, NOW + 1, 'village')), { code: 'time-proof-station' });
  const tampered = proof(data, NOW + 10_000, NOW + 20_000);
  tampered.body = { ...tampered.body, notAfter: tampered.body.notAfter + 1 };
  assert.throws(() => office.attest(tampered), { code: 'invalid-time-proof' });

  const first = office.attest(proof(data, NOW + 10_000, NOW + 20_000));
  assert.equal(first.duplicate, false);
  assert.throws(() => office.attest(proof(data, NOW + 5_000, NOW + 9_000)), { code: 'time-proof-regressed' });
  const repeated = office.attest(proof(data, NOW + 10_000, NOW + 20_000));
  assert.equal(repeated.duplicate, true);
  assert.equal(office.audit().events.filter(event => event.event === 'time-proof').length, 1);
  assert.equal(office.verify().timeEvidence.proofs, 1);

  const plain = scenario(t);
  assert.throws(() => makeTimeProof(plain.context('review'), 'office', NOW, NOW + 1), { code: 'time-authority' });
});

test('a crossing window is never treated as still valid, with or without proof', t => {
  const data = scenario(t, {}, { timeAuthorities: ['review'] });
  const { sender, pack } = data;
  issue(sender, 'boundary', entry('boundary-record'), { lifetime: 5_000 });
  const [boundary] = sender.outgoing(ROUTE).items;

  data.close('office');
  const office = data.open('office', { untrustedClock: true, clock: GARBAGE_CLOCK });
  const missing = office.receive(pack('envelopes', [boundary]));
  assert.deepEqual(missing.deferred.map(item => item.sequence), [1]);
  assert.equal(missing.confirmations.items.length, 0);
  assert.equal(office.position(ROUTE, 1).outcome, 'awaiting-time-evidence');

  // A window ending exactly at the expiry still crosses: no receipt is issued.
  data.advance(4_000);
  const touching = office.attest(proof(data, NOW + 3_000, NOW + 5_000));
  assert.equal(touching.confirmations.items.length, 0);
  assert.equal(office.position(ROUTE, 1).outcome, 'awaiting-time-evidence');
  const settled = office.attest(proof(data, NOW + 3_000, NOW + 4_999));
  assert.equal(settled.confirmations.items[0].body.outcome, 'applied');
  sender.confirm(settled.confirmations);
  assert.equal(sender.position(ROUTE, 1).confirmed.outcome, 'applied');

  // Forged ranged receipts cannot straddle the expiry or misstate it.
  issue(sender, 'forged', entry('forged-record'), { lifetime: 5_000 });
  const target = authenticateEnvelope(data.context('office'), sender.outgoing(ROUTE).items[0]);
  const officeKeys = data.context('office');
  data.advance(5_000);
  const straddling = makeConfirmation(officeKeys, target,
    { lo: NOW + 4_000, hi: NOW + 10_000 }, { lo: NOW + 8_000, hi: NOW + 10_000 }, 'applied');
  assert.throws(() => sender.confirm(pack('confirmations', [straddling.document])), { code: 'confirmation-expiry' });
  const premature = makeConfirmation(officeKeys, target,
    { lo: NOW + 4_000, hi: NOW + 5_000 }, { lo: NOW + 5_000, hi: NOW + 6_000 }, 'expired');
  assert.throws(() => sender.confirm(pack('confirmations', [premature.document])), { code: 'confirmation-expiry' });
  const real = office.confirmations(ROUTE, 0, 1).confirmations.items[0];
  const edited = { ...real, body: { ...real.body, outcome: 'already-applied' } };
  assert.throws(() => sender.confirm(pack('confirmations', [edited])), { code: 'invalid-confirmation' });
  assert.equal(sender.position(ROUTE, 2).confirmed, null);
});

test('definitive expiry is the only terminal outcome available without evidence', t => {
  const data = scenario(t, {}, { timeAuthorities: ['review'] });
  const { sender, receiver, pack } = data;
  issue(sender, 'long', entry('long-record'));
  issue(sender, 'short', entry('short-record'), { lifetime: 1_000 });
  const [, short] = sender.outgoing(ROUTE).items;
  data.advance(2_000);
  assert.equal(receiver.receive(pack('envelopes', [sender.outgoing(ROUTE).items[0]])).confirmations.items[0].body.outcome, 'applied');

  data.close('office');
  const office = data.open('office', { untrustedClock: true, clock: GARBAGE_CLOCK });
  const result = office.receive(pack('envelopes', [short]));
  const receipt = result.confirmations.items[0];
  assert.equal(receipt.body.outcome, 'expired');
  assert.equal(receipt.body.version, 2);
  assert.equal(receipt.body.decidedAt, NOW + 2_000);
  assert.equal(receipt.body.decidedHi, UNBOUNDED_TIME);
  assert.equal(sender.confirm(result.confirmations).receipts[0].outcome, 'expired');
  assert.equal(office.verify().totals[0].committedPositions, 2);
});

test('ledgers from before time evidence migrate and keep final receipts queryable', t => {
  const data = scenario(t, {}, { timeAuthorities: ['review'] });
  const { sender, receiver, pack } = data;
  issue(sender, 'legacy', entry('legacy-record'));
  issue(sender, 'next', entry('next-record'));
  issue(sender, 'queued', entry('queued-record'));
  const [first, second, third] = sender.outgoing(ROUTE).items;
  const delivered = receiver.receive(pack('envelopes', [first]));
  sender.confirm(delivered.confirmations);
  receiver.receive(pack('envelopes', [third]));
  const before = receiver.verify();
  data.close('office');

  // Simulate a version 1 ledger: no range columns and no time proof table.
  const db = new DatabaseSync(data.paths.office);
  db.exec('PRAGMA user_version = 1');
  db.exec('ALTER TABLE inbound DROP COLUMN arrived_hi');
  db.exec('ALTER TABLE inbound DROP COLUMN decided_hi');
  db.exec('DROP TABLE time_proofs');
  db.close();

  const migrated = data.open('office');
  assert.deepEqual(migrated.verify(), before);
  assert.equal(migrated.position(ROUTE, 1).outcome, 'applied');
  assert.equal(migrated.position(ROUTE, 3).outcome, 'waiting-for-predecessor');
  const reexported = migrated.confirmations(ROUTE);
  assert.deepEqual(reexported.confirmations.items[0], delivered.confirmations.items[0]);
  const rest = migrated.receive(pack('envelopes', [second]));
  assert.deepEqual(rest.confirmations.items.map(item => item.body.outcome), ['applied', 'applied']);
  assert.equal(rest.confirmations.items[0].body.version, 1);
  sender.confirm(rest.confirmations);
  assert.equal(sender.route(ROUTE).confirmedThrough, 3);

  // Untrusted operation and proofs work on the migrated ledger as well.
  data.close('office');
  const office = data.open('office', { untrustedClock: true, clock: GARBAGE_CLOCK });
  const registered = office.attest(proof(data, NOW + 10_000, NOW + 20_000));
  assert.equal(registered.duplicate, false);
  assert.equal(office.verify().timeEvidence.proofs, 1);
});
