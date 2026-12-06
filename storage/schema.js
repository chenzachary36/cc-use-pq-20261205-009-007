export const APPLICATION = 0x56455831;
export const VERSION = 2;

const TIME_PROOFS = `
CREATE TABLE time_proofs (
  position INTEGER PRIMARY KEY CHECK(position > 0),
  authority TEXT NOT NULL,
  station TEXT NOT NULL,
  not_before INTEGER NOT NULL,
  not_after INTEGER NOT NULL,
  document TEXT NOT NULL,
  digest TEXT NOT NULL UNIQUE,
  CHECK (not_after >= not_before)
) STRICT;
`;

export const SCHEMA = `
CREATE TABLE identity (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  station TEXT NOT NULL,
  directory TEXT NOT NULL,
  key_binding TEXT NOT NULL,
  write_clock INTEGER NOT NULL
) STRICT;
CREATE TABLE routes (
  name TEXT PRIMARY KEY,
  side TEXT NOT NULL CHECK (side IN ('sender','receiver')),
  head_seq INTEGER NOT NULL DEFAULT 0 CHECK (head_seq >= 0),
  head_digest TEXT NOT NULL,
  confirmed_seq INTEGER NOT NULL DEFAULT 0 CHECK (confirmed_seq >= 0 AND confirmed_seq <= head_seq),
  CHECK (side = 'sender' OR confirmed_seq = 0)
) STRICT;
CREATE TABLE outgoing (
  route TEXT NOT NULL REFERENCES routes(name),
  seq INTEGER NOT NULL CHECK(seq > 0),
  digest TEXT NOT NULL UNIQUE,
  entry_digest TEXT NOT NULL,
  envelope TEXT NOT NULL,
  sent_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  operation TEXT NOT NULL,
  PRIMARY KEY (route, seq),
  UNIQUE(route, operation)
) STRICT;
CREATE TABLE confirmations (
  route TEXT NOT NULL,
  seq INTEGER NOT NULL,
  digest TEXT NOT NULL UNIQUE,
  document TEXT NOT NULL,
  learned_at INTEGER NOT NULL,
  outcome TEXT NOT NULL,
  PRIMARY KEY (route, seq),
  FOREIGN KEY (route, seq) REFERENCES outgoing(route, seq)
) STRICT;
CREATE TABLE inbound (
  route TEXT NOT NULL REFERENCES routes(name),
  seq INTEGER NOT NULL CHECK(seq > 0),
  digest TEXT NOT NULL UNIQUE,
  previous TEXT NOT NULL,
  envelope TEXT NOT NULL,
  arrived_at INTEGER NOT NULL,
  arrived_hi INTEGER NOT NULL,
  outcome TEXT,
  receipt TEXT,
  receipt_digest TEXT UNIQUE,
  decided_at INTEGER,
  decided_hi INTEGER,
  PRIMARY KEY (route, seq),
  CHECK ((outcome IS NULL AND receipt IS NULL AND receipt_digest IS NULL AND decided_at IS NULL)
      OR (outcome IS NOT NULL AND receipt IS NOT NULL AND receipt_digest IS NOT NULL AND decided_at >= arrived_at))
) STRICT;
CREATE TABLE notices (
  route TEXT NOT NULL,
  reference TEXT NOT NULL,
  revision INTEGER NOT NULL CHECK(revision > 0),
  kind TEXT NOT NULL,
  classification TEXT NOT NULL,
  round TEXT NOT NULL,
  observed_at INTEGER NOT NULL,
  checksum TEXT NOT NULL,
  entry TEXT NOT NULL,
  seq INTEGER NOT NULL,
  PRIMARY KEY(route, reference, revision),
  UNIQUE(route, seq),
  FOREIGN KEY(route, seq) REFERENCES inbound(route, seq)
) STRICT;
${TIME_PROOFS}
CREATE TABLE audit (
  number INTEGER PRIMARY KEY CHECK(number > 0),
  at INTEGER NOT NULL,
  route TEXT REFERENCES routes(name),
  event TEXT NOT NULL,
  seq INTEGER,
  envelope TEXT,
  evidence TEXT,
  outcome TEXT,
  previous TEXT NOT NULL,
  digest TEXT NOT NULL UNIQUE
) STRICT;
CREATE INDEX route_audit ON audit(route, number);
CREATE INDEX audit_position ON audit(route, seq, envelope, event);
CREATE INDEX outstanding_receipts ON inbound(route, seq) WHERE receipt IS NOT NULL;
CREATE INDEX pending_inbound ON inbound(route, seq) WHERE outcome IS NULL;
`;

// Version 1 ledgers predate time evidence: their arrival and decision times are
// trusted points, so the new range columns backfill to those points.
export const MIGRATIONS = new Map([[1, `
ALTER TABLE inbound ADD COLUMN arrived_hi INTEGER NOT NULL DEFAULT 0;
ALTER TABLE inbound ADD COLUMN decided_hi INTEGER;
UPDATE inbound SET arrived_hi = arrived_at;
UPDATE inbound SET decided_hi = decided_at WHERE decided_at IS NOT NULL;
${TIME_PROOFS}
`]]);
