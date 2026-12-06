import { UNBOUNDED_TIME } from '../contract/value.js';

// The proven time floor: the last recorded trusted write time, raised by the
// strongest lower bound among the registered time proofs.
export function provenFloor(q) {
  const clock = q.get('SELECT write_clock FROM identity WHERE singleton=1').write_clock;
  const proof = q.get('SELECT not_before AS notBefore FROM time_proofs ORDER BY position DESC LIMIT 1');
  return Math.max(clock, proof?.notBefore ?? 0);
}

// The current trusted time window of an untrusted-clock station. The latest
// registered proof states the window the station operates in; without any
// proof the upper bound is the end of representable time.
export function currentWindow(q) {
  const proof = q.get('SELECT not_before AS notBefore, not_after AS notAfter FROM time_proofs ORDER BY position DESC LIMIT 1');
  return { lo: provenFloor(q), hi: proof?.notAfter ?? UNBOUNDED_TIME };
}
