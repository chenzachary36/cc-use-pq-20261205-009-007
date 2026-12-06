import { sign, verify } from 'node:crypto';
import { routeFor } from '../contract/directory.js';
import { binary, boundedTime, choose, digest, digestId, int, requireThat, serialize, shape } from '../contract/value.js';

const DOMAIN = 'visit-exchange.confirmation.v1';
const FIELDS = ['version', 'directory', 'route', 'sender', 'receiver', 'sequence', 'envelope', 'receivedAt', 'decidedAt', 'outcome'];
const FIELDS_RANGED = ['version', 'directory', 'route', 'sender', 'receiver', 'sequence', 'envelope',
  'receivedAt', 'receivedHi', 'decidedAt', 'decidedHi', 'outcome'];

export const OUTCOMES = [
  'applied', 'already-applied', 'expired', 'unreadable', 'route-scope', 'observation-time',
  'older-revision', 'revision-conflict', 'revision-gap', 'identity-change', 'observation-regressed',
];

function signedBytes(body) {
  return Buffer.from(serialize([DOMAIN, body]));
}

// Version 1 carries point times from a trusted clock. Version 2 carries the
// time ranges [receivedAt, receivedHi] and [decidedAt, decidedHi] supported by
// the time evidence of an untrusted-clock receiver. The normalized body always
// exposes receivedHi/decidedHi (equal to the point times for version 1).
function confirmationBody(context, route, raw) {
  shape(raw, raw?.version === 2 ? FIELDS_RANGED : FIELDS, 'confirmation body');
  choose(raw.version, [1, 2], 'confirmation version');
  requireThat(raw.directory === context.trusted.checksum, 'directory-binding', 'Confirmation uses a different directory');
  requireThat(raw.sender === route.sender && raw.receiver === route.receiver,
    'confirmation-endpoint', 'Confirmation endpoints do not match the route');
  int(raw.sequence, 'confirmation sequence', 1);
  digestId(raw.envelope, 'confirmed envelope');
  choose(raw.outcome, OUTCOMES, 'confirmation outcome');
  boundedTime(raw.receivedAt, 'received at');
  boundedTime(raw.decidedAt, 'decided at');
  const receivedHi = raw.version === 1 ? raw.receivedAt : boundedTime(raw.receivedHi, 'received upper bound');
  const decidedHi = raw.version === 1 ? raw.decidedAt : boundedTime(raw.decidedHi, 'decided upper bound');
  requireThat(raw.decidedAt >= raw.receivedAt, 'confirmation-time', 'Confirmation precedes receipt');
  requireThat(receivedHi >= raw.receivedAt && decidedHi >= raw.decidedAt && decidedHi >= receivedHi,
    'confirmation-time', 'Confirmation time ranges are inconsistent');
  return { ...raw, receivedHi, decidedHi };
}

function asWindow(value) {
  return typeof value === 'number' ? { lo: value, hi: value } : value;
}

export function makeConfirmation(context, item, received, decided, outcome) {
  const { header, route, fingerprint } = item;
  const arrival = asWindow(received);
  const decision = asWindow(decided);
  const point = arrival.lo === arrival.hi && decision.lo === decision.hi;
  const shared = {
    directory: header.directory, route: route.name, sender: route.sender, receiver: route.receiver,
    sequence: header.sequence, envelope: fingerprint, receivedAt: arrival.lo, decidedAt: decision.lo, outcome,
  };
  const raw = point
    ? { version: 1, ...shared }
    : { version: 2, ...shared, receivedHi: arrival.hi, decidedHi: decision.hi };
  confirmationBody(context, route, raw);
  const signature = sign(null, signedBytes(raw), context.local.key).toString('base64url');
  const document = { body: raw, signature };
  return { document, fingerprint: digest(document) };
}

export function authenticateConfirmation(context, raw, side = 'sender') {
  shape(raw, ['body', 'signature'], 'confirmation');
  shape(raw.body, raw.body?.version === 2 ? FIELDS_RANGED : FIELDS, 'confirmation body');
  const route = routeFor(context, raw.body.route, side);
  const body = confirmationBody(context, route, raw.body);
  const checked = binary(raw.signature, 64, 'confirmation signature');
  requireThat(verify(null, signedBytes(raw.body), context.trusted.peers.get(route.receiver).key, checked),
    'invalid-confirmation', 'Confirmation signature does not belong to the authorized receiver');
  return { body, document: raw, route, fingerprint: digest(raw) };
}

export function bindConfirmation(item, header, digest, now) {
  const { body, route } = item;
  requireThat(body.envelope === digest && body.sequence === header.sequence && body.route === header.route,
    'confirmation-binding', 'Confirmation does not match the queued envelope');
  requireThat(body.receivedHi >= header.issuedAt - route.futureSkewMs && body.decidedAt <= now + route.futureSkewMs,
    'confirmation-time', 'Confirmation falls outside the accepted clock range');
  // The decision window must settle the expiry completely on one side. A window
  // straddling the expiry can never produce a terminal receipt.
  const expiredByEvidence = body.decidedAt >= header.expiresAt;
  const validByEvidence = body.decidedHi < header.expiresAt;
  requireThat(expiredByEvidence !== validByEvidence,
    'confirmation-expiry', 'Confirmation time evidence does not settle the envelope expiry');
  requireThat((body.outcome === 'expired') === expiredByEvidence,
    'confirmation-expiry', 'Confirmation outcome disagrees with the envelope expiry');
}
