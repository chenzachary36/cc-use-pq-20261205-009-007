import { sign, verify } from 'node:crypto';
import { binary, boundedTime, choose, digest, identifier, requireThat, serialize, shape } from '../contract/value.js';

const DOMAIN = 'visit-exchange.timeproof.v1';
const FIELDS = ['version', 'directory', 'authority', 'station', 'notBefore', 'notAfter'];

function signingBytes(body) {
  return Buffer.from(serialize([DOMAIN, body]));
}

function proofBody(context, raw) {
  shape(raw, FIELDS, 'time proof body');
  choose(raw.version, [1], 'time proof version');
  requireThat(raw.directory === context.trusted.checksum, 'directory-binding', 'Time proof uses a different directory');
  const authority = identifier(raw.authority, 'time authority');
  identifier(raw.station, 'time proof station');
  boundedTime(raw.notBefore, 'time proof lower bound');
  boundedTime(raw.notAfter, 'time proof upper bound');
  requireThat(raw.notBefore <= raw.notAfter, 'time-proof-window', 'Time proof bounds are inverted');
  requireThat(context.trusted.timeAuthorities.has(authority), 'time-authority',
    'Time proof issuer is not an authorized time authority');
  return raw;
}

// A time proof states the true-time window at its registration on the named
// terminal. The receiving station treats its latest proof as the current time
// window until a newer proof is registered.
export function makeTimeProof(context, station, notBefore, notAfter) {
  const body = proofBody(context, {
    version: 1, directory: context.trusted.checksum, authority: context.local.name,
    station, notBefore, notAfter,
  });
  const signature = sign(null, signingBytes(body), context.local.key).toString('base64url');
  const document = { body, signature };
  return { document, fingerprint: digest(document) };
}

export function authenticateTimeProof(context, raw) {
  shape(raw, ['body', 'signature'], 'time proof');
  const body = proofBody(context, raw.body);
  const checked = binary(raw.signature, 64, 'time proof signature');
  requireThat(verify(null, signingBytes(body), context.trusted.peers.get(body.authority).key, checked),
    'invalid-time-proof', 'Time proof signature does not belong to the named authority');
  return { body, document: raw, fingerprint: digest(raw) };
}
