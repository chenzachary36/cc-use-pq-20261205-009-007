import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { directory, stationSecrets } from '../contract/directory.js';
import { createStation, station } from '../office/station.js';
import { bundle } from '../transport/bundle.js';
import { makeTimeProof } from '../transport/timeproof.js';

const names = ['meadow', 'service-desk', 'review-desk'];
const main = 'meadow-to-service';
const secondary = 'meadow-to-review';
const keyPair = () => generateKeyPairSync('ed25519');

function syntheticStations(root, extras = {}) {
  const actors = names.map(name => ({ name, ...keyPair() }));
  const routes = [[main, 'service-desk'], [secondary, 'review-desk']].map(([name, receiver]) => ({
    name, sender: 'meadow', receiver, kinds: ['service-request'], classes: ['field'],
    lifetimeMs: 90_000, futureSkewMs: 1000, maxGap: 2, maxOpen: 3, ...extras.route,
  }));
  const document = {
    version: 1, network: 'sample-county',
    stations: actors.map(({ name, publicKey }) => ({ name, publicKey: publicKey.export({ format: 'der', type: 'spki' }).toString('base64url') })),
    routes,
    ...(extras.timeAuthorities ? { timeAuthorities: extras.timeAuthorities } : {}),
  };
  const keys = routes.map(({ name }) => ({ route: name, key: randomBytes(32).toString('base64url') }));
  let time = 1_800_000_000_000;
  const clock = () => time;
  const credentials = new Map(actors.map(({ name, privateKey }) => [name, {
    station: name, privateKey: privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64url'),
    routeKeys: keys.filter(entry => routes.some(route => route.name === entry.route &&
      [route.sender, route.receiver].includes(name))),
  }]));
  function path(name) {
    return join(root, `${name}.db`);
  }
  for (const name of names) createStation(path(name), document, credentials.get(name), clock);
  return {
    open: (name, options = {}) => station(path(name), document, credentials.get(name), options.clock ?? clock, options),
    advance: delta => { time += delta; },
    now: () => time,
    context(name) {
      const trusted = directory(document);
      return { trusted, local: stationSecrets(credentials.get(name), trusted) };
    },
    entry(reference, revision, summary) {
      return { reference, revision, kind: 'service-request', classification: 'field',
        round: revision === 1 ? 'initial' : 'follow-up', summary, observedAt: time };
    },
    pack: (kind, items) => bundle(document.network, kind, items),
  };
}

function exercise(environment) {
  const { open, entry, pack, advance } = environment;
  const sender = open('meadow');
  let receiver = open('service-desk');
  const other = open('review-desk');
  const request = { route: main, operation: 'first-transfer', entry: entry('lane-lights', 1, 'Synthetic lighting incident') };
  try {
    sender.issue(request);
    advance(100);
    sender.issue({ route: main, operation: 'progress', entry: entry('lane-lights', 2, 'Synthetic contractor visit') });
    sender.issue({ route: main, operation: 'short-lived', lifetime: 50, entry: entry('other-lane', 1, 'Synthetic closed request') });
    sender.issue({ route: secondary, operation: 'review-copy', entry: entry('demo-review', 1, 'Synthetic review request') });
    const firstBatch = sender.outgoing(main);
    const [first, second, third] = firstBatch.items;
    assert.ok(!JSON.stringify(firstBatch).includes(request.entry.summary));
    const wrongTarget = () => other.receive(firstBatch);
    assert.throws(wrongTarget, { code: 'route-endpoint' });
    assert.equal(other.route(secondary).processedThrough, 0);
    assert.equal(other.receive(sender.outgoing(secondary)).confirmations.items[0].body.outcome, 'applied');

    const parked = receiver.receive(pack('envelopes', [second, third]));
    assert.deepEqual(parked.buffered.map(item => item.sequence), [2, 3]);
    assert.equal(receiver.notice(main, 'lane-lights'), null);
    assert.equal(parked.confirmations.items.length, 0);
    receiver.close();
    receiver = open('service-desk');
    advance(75);
    const resolved = receiver.receive(pack('envelopes', [first]));
    const proofs = resolved.confirmations.items;
    assert.deepEqual(proofs.map(item => item.body.outcome), ['applied', 'applied', 'expired']);
    assert.equal(receiver.notice(main, 'lane-lights').entry.revision, 2);
    assert.equal(receiver.notice(main, 'lane-lights', 1).entry.summary, request.entry.summary);
    assert.equal(receiver.notice(main, 'other-lane'), null);

    // The confirmation for the second transfer makes it back before the first.
    const late = sender.confirm(pack('confirmations', proofs.slice(1)));
    assert.deepEqual(late.confirmed, [{ route: main, through: 0 }]);
    assert.equal(sender.outgoing(main).items.length, 1);
    assert.throws(() => sender.issue({ ...request, operation: 'would-exceed-window' }), { code: 'send-window' });
    const replay = receiver.receive(sender.outgoing(main));
    assert.deepEqual(replay.confirmations.items, [proofs[0]]);
    assert.equal(sender.confirm(replay.confirmations).confirmed[0].through, 3);
    assert.equal(sender.outgoing(main).items.length, 0);
    assert.equal(sender.issue(request).duplicate, true);
    assert.equal(sender.route(main).sendCapacity, 3);
    const origin = sender.verify();
    const target = receiver.verify();
    assert.deepEqual(receiver.verify(target.audit.head), target);
    return {
      sent: sender.route(main).sentThrough,
      confirmed: sender.route(main).confirmedThrough,
      appliedRevision: receiver.notice(main, 'lane-lights').entry.revision,
      discardedExpired: receiver.position(main, 3).outcome,
      independentlyDelivered: other.route(secondary).processedThrough,
      audits: [origin.audit.events, target.audit.events],
    };
  } finally {
    sender.close();
    receiver.close();
    other.close();
  }
}

// A receiving station whose clock became untrusted after a battery swap keeps
// operating on time evidence: arrivals are recorded as ranges, a short-lived
// sealed item whose range crosses its expiry waits for proof instead of being
// booked by the boot clock, and only the outcomes the evidence settles become
// final receipts.
function exerciseTimeProofs(environment) {
  const { open, entry, pack, advance, now, context } = environment;
  const sender = open('meadow');
  let receiver = open('service-desk');
  const other = open('review-desk');
  const start = now();
  const attest = (notBefore, notAfter) => makeTimeProof(context('review-desk'), 'service-desk', notBefore, notAfter).document;
  try {
    // The earlier independent handover completes under the trusted clock.
    sender.issue({ route: main, operation: 'baseline', entry: entry('baseline-visit', 1, 'Synthetic baseline handover') });
    const baseline = receiver.receive(sender.outgoing(main));
    sender.confirm(baseline.confirmations);
    advance(100);
    sender.issue({ route: main, operation: 'predecessor', entry: entry('predecessor-visit', 1, 'Synthetic predecessor') });
    sender.issue({ route: main, operation: 'urgent', lifetime: 30_000, entry: entry('urgent-visit', 1, 'Synthetic urgent notice') });
    sender.issue({ route: main, operation: 'stale', lifetime: 16_900, entry: entry('stale-visit', 1, 'Synthetic stale notice') });
    sender.issue({ route: main, operation: 'pending', lifetime: 24_900, entry: entry('pending-visit', 1, 'Synthetic pending notice') });
    sender.issue({ route: secondary, operation: 'review-independent', entry: entry('review-independent', 1, 'Synthetic independent route') });
    const [predecessor, urgent, stale, pending] = sender.outgoing(main).items;

    // The clock is unreadable after the battery swap; the short-lived sealed
    // item shows up before its predecessors and can only be buffered.
    receiver.close();
    advance(9_900);
    receiver = open('service-desk', { untrustedClock: true, clock: () => 0 });
    const early = receiver.receive(pack('envelopes', [urgent]));
    assert.deepEqual(early.buffered, [{ route: main, sequence: 3 }]);
    assert.equal(early.confirmations.items.length, 0);
    const arrivalWithoutProof = receiver.position(main, 3);
    const independent = other.receive(sender.outgoing(secondary));
    assert.equal(independent.confirmations.items[0].body.outcome, 'applied');
    assert.equal(receiver.position(main, 1).outcome, 'applied');

    // The first proof only brackets the expiry of the urgent item: the
    // predecessor continues, the urgent item waits.
    advance(10_000);
    receiver.attest(attest(start + 15_000, start + 35_000));
    const continued = receiver.receive(pack('envelopes', [predecessor, stale, pending]));
    assert.deepEqual(continued.confirmations.items.map(item => [item.body.sequence, item.body.outcome]), [[2, 'applied']]);
    assert.deepEqual(continued.deferred.map(item => item.sequence), [3]);
    assert.equal(receiver.position(main, 3).outcome, 'awaiting-time-evidence');
    const arrivalBracketed = receiver.position(main, 3);
    sender.confirm(continued.confirmations);

    // Tighter evidence settles the urgent item as valid and the stale one as
    // expired; the last one still crosses and keeps waiting.
    advance(5_000);
    const resolved = receiver.attest(attest(start + 18_000, start + 28_000));
    assert.deepEqual(resolved.confirmations.items.map(item => [item.body.sequence, item.body.outcome]),
      [[3, 'applied'], [4, 'expired']]);
    assert.deepEqual(resolved.deferred.map(item => item.sequence), [5]);
    sender.confirm(resolved.confirmations);
    const legacy = receiver.confirmations(main, 0, 1);
    assert.deepEqual(legacy.confirmations.items[0], baseline.confirmations.items[0]);
    const checked = receiver.verify();
    assert.equal(checked.timeEvidence.proofs, 2);
    sender.verify();
    return {
      missingProof: {
        buffered: early.buffered.map(item => item.sequence),
        arrivalWindow: [arrivalWithoutProof.arrivedAt, 'unbounded'],
      },
      crossingProof: {
        continued: continued.confirmations.items.map(item => [item.body.sequence, item.body.outcome]),
        deferred: continued.deferred.map(item => item.sequence),
        urgentArrivalBracketed: [arrivalBracketed.arrivedAt, arrivalBracketed.arrivedHi],
      },
      sufficientProof: {
        resolved: resolved.confirmations.items.map(item => [item.body.sequence, item.body.outcome]),
        stillWaiting: receiver.position(main, 5).outcome,
      },
      independentRoute: independent.confirmations.items[0].body.outcome,
      legacyReceiptVersion: legacy.confirmations.items[0].body.version,
      senderConfirmedThrough: sender.route(main).confirmedThrough,
      receiverProcessedThrough: receiver.route(main).processedThrough,
    };
  } finally {
    sender.close();
    receiver.close();
    other.close();
  }
}

const root = mkdtempSync(join(tmpdir(), 'visit-exchange-'));
try {
  const result = exercise(syntheticStations(root));
  const timed = join(root, 'timed');
  mkdirSync(timed);
  const timeProofs = exerciseTimeProofs(syntheticStations(timed, {
    timeAuthorities: ['review-desk'],
    route: { maxGap: 4, maxOpen: 5 },
  }));
  process.stdout.write(`${JSON.stringify({ handover: result, timeProofs }, null, 2)}\n`);
} finally {
  rmSync(root, { recursive: true, force: true });
}
