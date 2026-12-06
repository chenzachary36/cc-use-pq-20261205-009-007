import { directory, routeFor, stationSecrets } from '../contract/directory.js';
import { requireThat, shape } from '../contract/value.js';
import { initializeDatabase, openDatabase } from '../storage/database.js';
import { exportOutgoing, importConfirmations, issue } from './dispatch.js';
import { attestTime, exportConfirmations, importIncoming } from './intake.js';
import { inspectDispatchQueue } from './queue-report.js';
import { inspectNotice } from './register.js';
import { currentWindow } from './timekeep.js';
import { inspectPosition, inspectRoute, localAudit, verifyLedger } from './views.js';

function establish(publicDirectory, privateCredentials) {
  const trusted = directory(publicDirectory);
  const local = stationSecrets(privateCredentials, trusted);
  return { trusted, local };
}

export function createStation(path, publicDirectory, privateCredentials, clock = Date.now) {
  const context = establish(publicDirectory, privateCredentials);
  initializeDatabase(path, context, clock());
  return { station: context.local.name, directory: context.trusted.checksum };
}

// With `untrustedClock: true` the local clock reading is never recorded as a
// fact. Writes derive their time floor from the ledger evidence, arrivals and
// decisions carry the time ranges supported by the registered time proofs, and
// anything the evidence cannot settle stays pending.
export function station(path, publicDirectory, privateCredentials, clock = Date.now, options = {}) {
  const untrusted = options?.untrustedClock === true;
  const context = establish(publicDirectory, privateCredentials);
  const db = openDatabase(path, context);
  const writeTime = () => (untrusted ? q => currentWindow(q).lo : clock());
  return Object.freeze({
    info: { station: context.local.name, directory: context.trusted.checksum },
    issue(request) {
      const fields = ['route', 'operation', 'entry'];
      if (request && Object.hasOwn(request, 'lifetime')) fields.push('lifetime');
      shape(request, fields, 'dispatch request');
      return issue(db, context, request, writeTime());
    },
    outgoing: (name, limit = 32, after = 0) => exportOutgoing(db, context, name, limit, after),
    queue: (name, after = 0, limit = 32) => inspectDispatchQueue(db, context, name, after, limit, clock(), untrusted),
    receive: raw => importIncoming(db, context, raw, clock(), untrusted),
    confirmations: (name, after = 0, limit = 32) => exportConfirmations(db, context, name, after, limit),
    confirm: raw => importConfirmations(db, context, raw, writeTime()),
    attest(raw) {
      requireThat(untrusted, 'clock-trusted', 'Time proofs are registered only while the station clock is untrusted');
      return attestTime(db, context, raw);
    },
    route: name => inspectRoute(db, context, name),
    position: (name, sequence) => inspectPosition(db, context, name, sequence),
    notice(name, reference, revision = null) {
      const route = routeFor(context, name, 'receiver');
      return db.read(q => inspectNotice(q, route, reference, revision));
    },
    audit: (name = null, after = 0, limit = 32) => localAudit(db, context, name, after, limit),
    verify: (expectedHead = null) => verifyLedger(db, context, expectedHead),
    close: () => db.close(),
  });
}
