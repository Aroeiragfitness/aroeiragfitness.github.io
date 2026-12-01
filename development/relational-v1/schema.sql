CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  checksum_sha256 TEXT NOT NULL,
  applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS admins (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_salt TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  password_algorithm TEXT NOT NULL CHECK (password_algorithm = 'PBKDF2-SHA256'),
  password_iterations INTEGER NOT NULL CHECK (password_iterations >= 200000),
  role TEXT NOT NULL CHECK (role IN ('owner','manager')),
  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS admin_bootstrap_state (
  id INTEGER PRIMARY KEY CHECK (id=1),
  admin_id TEXT NOT NULL UNIQUE REFERENCES admins(id) ON DELETE RESTRICT,
  initialized_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_challenges (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL COLLATE NOCASE,
  nonce TEXT NOT NULL,
  ip_hash TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_challenges_expiry ON auth_challenges(expires_at);
CREATE TABLE IF NOT EXISTS auth_rate_limits (
  ip_hash TEXT PRIMARY KEY,
  attempts INTEGER NOT NULL,
  reset_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_sessions (
  id TEXT PRIMARY KEY,
  admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE RESTRICT,
  token_hash TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  last_seen_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_expiry ON admin_sessions(expires_at) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS students (
  id TEXT PRIMARY KEY,
  legacy_id TEXT UNIQUE,
  lifecycle_status TEXT NOT NULL DEFAULT 'active' CHECK (lifecycle_status IN ('active','inactive','archived')),
  private_data_ciphertext TEXT NOT NULL,
  private_data_iv TEXT NOT NULL,
  encryption_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_version >= 1),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  row_version INTEGER NOT NULL DEFAULT 1 CHECK (row_version >= 1)
);
CREATE INDEX IF NOT EXISTS idx_students_lifecycle ON students(lifecycle_status, updated_at);

CREATE TABLE IF NOT EXISTS plans (
  id TEXT PRIMARY KEY,
  legacy_name_key TEXT UNIQUE,
  name TEXT NOT NULL,
  description_ciphertext TEXT,
  amount_cents INTEGER NOT NULL CHECK (amount_cents >= 0 AND typeof(amount_cents)='integer'),
  billing_period TEXT NOT NULL CHECK (billing_period IN ('day','week','month','year','custom')),
  period_count INTEGER NOT NULL DEFAULT 1 CHECK (period_count > 0),
  valid_from TEXT CHECK (valid_from IS NULL OR (length(valid_from)=10 AND date(valid_from)=valid_from)),
  valid_until TEXT CHECK (valid_until IS NULL OR (length(valid_until)=10 AND date(valid_until)=valid_until)),
  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0,1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  row_version INTEGER NOT NULL DEFAULT 1 CHECK (row_version >= 1)
);
CREATE INDEX IF NOT EXISTS idx_plans_active_name ON plans(active, name);

CREATE TABLE IF NOT EXISTS memberships (
  id TEXT PRIMARY KEY,
  student_id TEXT NOT NULL REFERENCES students(id) ON DELETE RESTRICT,
  plan_id TEXT REFERENCES plans(id) ON DELETE RESTRICT,
  plan_name_snapshot TEXT NOT NULL,
  price_cents_snapshot INTEGER NOT NULL CHECK (price_cents_snapshot >= 0 AND typeof(price_cents_snapshot)='integer'),
  billing_period_snapshot TEXT NOT NULL,
  period_count_snapshot INTEGER NOT NULL DEFAULT 1 CHECK (period_count_snapshot > 0),
  starts_on TEXT,
  ends_on TEXT,
  next_due_on TEXT,
  status TEXT NOT NULL CHECK (status IN ('active','paused','ended')),
  legacy_id TEXT UNIQUE,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  row_version INTEGER NOT NULL DEFAULT 1 CHECK (row_version >= 1),
  CHECK (ends_on IS NULL OR starts_on IS NULL OR ends_on >= starts_on)
);
CREATE INDEX IF NOT EXISTS idx_memberships_student_status ON memberships(student_id, status);
CREATE INDEX IF NOT EXISTS idx_memberships_due ON memberships(status, next_due_on);

CREATE TABLE IF NOT EXISTS monthly_charges (
  id TEXT PRIMARY KEY,
  membership_id TEXT NOT NULL REFERENCES memberships(id) ON DELETE RESTRICT,
  period_key TEXT NOT NULL,
  due_on TEXT NOT NULL,
  amount_cents INTEGER NOT NULL CHECK (amount_cents >= 0 AND typeof(amount_cents)='integer'),
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','partial','paid','void')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (membership_id, period_key)
);
CREATE INDEX IF NOT EXISTS idx_monthly_charges_due ON monthly_charges(status, due_on);

CREATE TABLE IF NOT EXISTS payments (
  id TEXT PRIMARY KEY,
  student_id TEXT NOT NULL REFERENCES students(id) ON DELETE RESTRICT,
  membership_id TEXT REFERENCES memberships(id) ON DELETE RESTRICT,
  amount_cents INTEGER NOT NULL CHECK (amount_cents > 0 AND typeof(amount_cents)='integer'),
  currency TEXT NOT NULL DEFAULT 'BRL' CHECK (currency = 'BRL'),
  received_at TEXT NOT NULL,
  method TEXT NOT NULL CHECK (method IN ('pix','cash','card','transfer','other','legacy_unknown')),
  status TEXT NOT NULL DEFAULT 'received' CHECK (status IN ('received','partially_refunded','refunded','void')),
  idempotency_key TEXT NOT NULL UNIQUE,
  external_reference TEXT,
  notes_ciphertext TEXT,
  recorded_by TEXT NOT NULL REFERENCES admins(id) ON DELETE RESTRICT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  legacy_id TEXT UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_payments_student_date ON payments(student_id, received_at);
CREATE INDEX IF NOT EXISTS idx_payments_status_date ON payments(status, received_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_payments_external_reference ON payments(external_reference) WHERE external_reference IS NOT NULL;

CREATE TABLE IF NOT EXISTS payment_allocations (
  id TEXT PRIMARY KEY,
  payment_id TEXT NOT NULL REFERENCES payments(id) ON DELETE RESTRICT,
  charge_id TEXT NOT NULL REFERENCES monthly_charges(id) ON DELETE RESTRICT,
  amount_cents INTEGER NOT NULL CHECK (amount_cents > 0 AND typeof(amount_cents)='integer'),
  idempotency_key TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  UNIQUE(payment_id, charge_id)
);
CREATE INDEX IF NOT EXISTS idx_payment_allocations_charge ON payment_allocations(charge_id);

CREATE TABLE IF NOT EXISTS payment_reversals (
  id TEXT PRIMARY KEY,
  payment_id TEXT NOT NULL REFERENCES payments(id) ON DELETE RESTRICT,
  amount_cents INTEGER NOT NULL CHECK (amount_cents > 0 AND typeof(amount_cents)='integer'),
  reversed_at TEXT NOT NULL,
  reason_ciphertext TEXT NOT NULL,
  request_digest TEXT NOT NULL,
  idempotency_key TEXT NOT NULL UNIQUE,
  recorded_by TEXT NOT NULL REFERENCES admins(id) ON DELETE RESTRICT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reversals_payment ON payment_reversals(payment_id, reversed_at);

CREATE TABLE IF NOT EXISTS payment_allocation_reversals (
  id TEXT PRIMARY KEY,
  reversal_id TEXT NOT NULL REFERENCES payment_reversals(id) ON DELETE RESTRICT,
  allocation_id TEXT NOT NULL REFERENCES payment_allocations(id) ON DELETE RESTRICT,
  amount_cents INTEGER NOT NULL CHECK (amount_cents > 0 AND typeof(amount_cents)='integer'),
  idempotency_key TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  UNIQUE(reversal_id, allocation_id)
);
CREATE INDEX IF NOT EXISTS idx_allocation_reversals_allocation ON payment_allocation_reversals(allocation_id);

CREATE TABLE IF NOT EXISTS physical_assessments (
  id TEXT PRIMARY KEY,
  student_id TEXT NOT NULL REFERENCES students(id) ON DELETE RESTRICT,
  assessed_on TEXT NOT NULL,
  measurements_ciphertext TEXT NOT NULL,
  measurements_iv TEXT NOT NULL,
  encryption_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_version >= 1),
  notes_ciphertext TEXT,
  recorded_by TEXT NOT NULL REFERENCES admins(id) ON DELETE RESTRICT,
  created_at TEXT NOT NULL,
  legacy_id TEXT UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_assessments_student_date ON physical_assessments(student_id, assessed_on DESC);

CREATE TABLE IF NOT EXISTS settings (
  setting_key TEXT PRIMARY KEY,
  value_ciphertext TEXT NOT NULL,
  value_iv TEXT NOT NULL,
  encryption_version INTEGER NOT NULL DEFAULT 1 CHECK (encryption_version >= 1),
  updated_by TEXT NOT NULL REFERENCES admins(id) ON DELETE RESTRICT,
  updated_at TEXT NOT NULL,
  row_version INTEGER NOT NULL DEFAULT 1 CHECK (row_version >= 1)
);

CREATE TABLE IF NOT EXISTS audit_log (
  id TEXT PRIMARY KEY,
  admin_id TEXT REFERENCES admins(id) ON DELETE RESTRICT,
  entity_type TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  action TEXT NOT NULL,
  occurred_at TEXT NOT NULL,
  request_id TEXT NOT NULL,
  before_digest TEXT,
  after_digest TEXT,
  details_ciphertext TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_entity_time ON audit_log(entity_type, entity_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_admin_time ON audit_log(admin_id, occurred_at DESC);

CREATE TABLE IF NOT EXISTS migration_runs (
  id TEXT PRIMARY KEY,
  source_format TEXT NOT NULL,
  source_revision TEXT,
  source_digest TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('staged','validated','committed','aborted')),
  started_at TEXT NOT NULL,
  finished_at TEXT,
  report_json TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_migration_source_digest ON migration_runs(source_digest) WHERE status IN ('staged','validated','committed');

CREATE TABLE IF NOT EXISTS legacy_records (
  id TEXT PRIMARY KEY,
  migration_run_id TEXT NOT NULL REFERENCES migration_runs(id) ON DELETE RESTRICT,
  entity_type TEXT NOT NULL,
  legacy_entity_id TEXT,
  source_path TEXT NOT NULL,
  payload_ciphertext TEXT NOT NULL,
  payload_iv TEXT NOT NULL,
  encryption_version INTEGER NOT NULL DEFAULT 1,
  payload_digest TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(migration_run_id, source_path)
);
CREATE INDEX IF NOT EXISTS idx_legacy_records_entity ON legacy_records(entity_type, legacy_entity_id);

CREATE TABLE IF NOT EXISTS migration_findings (
  id TEXT PRIMARY KEY,
  migration_run_id TEXT NOT NULL REFERENCES migration_runs(id) ON DELETE RESTRICT,
  severity TEXT NOT NULL CHECK (severity IN ('info','review','blocking')),
  finding_code TEXT NOT NULL,
  source_path TEXT NOT NULL,
  details_ciphertext TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_migration_findings_run ON migration_findings(migration_run_id, severity);

CREATE TABLE IF NOT EXISTS migration_verification (
  migration_run_id TEXT NOT NULL REFERENCES migration_runs(id) ON DELETE RESTRICT,
  entity_type TEXT NOT NULL CHECK(entity_type IN ('students','plans','memberships','payments','physical_assessments','legacy_records','migration_findings')),
  expected_ids_json TEXT NOT NULL CHECK(json_valid(expected_ids_json)),
  expected_count INTEGER NOT NULL CHECK(expected_count>=0),
  expected_cents INTEGER NOT NULL DEFAULT 0 CHECK(expected_cents>=0),
  PRIMARY KEY(migration_run_id,entity_type)
);
CREATE TRIGGER IF NOT EXISTS migration_commit_integrity
BEFORE UPDATE OF status ON migration_runs
WHEN NEW.status='committed' AND OLD.status!='committed'
BEGIN
  SELECT CASE WHEN (SELECT COUNT(*) FROM migration_verification WHERE migration_run_id=NEW.id)!=7 THEN RAISE(ABORT,'migration_manifest_incomplete') END;
  SELECT CASE WHEN (SELECT expected_count FROM migration_verification WHERE migration_run_id=NEW.id AND entity_type='students') != (SELECT COUNT(*) FROM json_each((SELECT expected_ids_json FROM migration_verification WHERE migration_run_id=NEW.id AND entity_type='students')) j JOIN students t ON t.id=j.value) THEN RAISE(ABORT,'migration_students_mismatch') END;
  SELECT CASE WHEN (SELECT expected_count FROM migration_verification WHERE migration_run_id=NEW.id AND entity_type='plans') != (SELECT COUNT(*) FROM json_each((SELECT expected_ids_json FROM migration_verification WHERE migration_run_id=NEW.id AND entity_type='plans')) j JOIN plans t ON t.id=j.value) THEN RAISE(ABORT,'migration_plans_mismatch') END;
  SELECT CASE WHEN (SELECT expected_count FROM migration_verification WHERE migration_run_id=NEW.id AND entity_type='memberships') != (SELECT COUNT(*) FROM json_each((SELECT expected_ids_json FROM migration_verification WHERE migration_run_id=NEW.id AND entity_type='memberships')) j JOIN memberships t ON t.id=j.value) THEN RAISE(ABORT,'migration_memberships_mismatch') END;
  SELECT CASE WHEN (SELECT expected_count FROM migration_verification WHERE migration_run_id=NEW.id AND entity_type='payments') != (SELECT COUNT(*) FROM json_each((SELECT expected_ids_json FROM migration_verification WHERE migration_run_id=NEW.id AND entity_type='payments')) j JOIN payments t ON t.id=j.value) THEN RAISE(ABORT,'migration_payments_mismatch') END;
  SELECT CASE WHEN (SELECT expected_cents FROM migration_verification WHERE migration_run_id=NEW.id AND entity_type='payments') != COALESCE((SELECT SUM(t.amount_cents) FROM json_each((SELECT expected_ids_json FROM migration_verification WHERE migration_run_id=NEW.id AND entity_type='payments')) j JOIN payments t ON t.id=j.value),0) THEN RAISE(ABORT,'migration_payment_total_mismatch') END;
  SELECT CASE WHEN (SELECT expected_count FROM migration_verification WHERE migration_run_id=NEW.id AND entity_type='physical_assessments') != (SELECT COUNT(*) FROM json_each((SELECT expected_ids_json FROM migration_verification WHERE migration_run_id=NEW.id AND entity_type='physical_assessments')) j JOIN physical_assessments t ON t.id=j.value) THEN RAISE(ABORT,'migration_assessments_mismatch') END;
  SELECT CASE WHEN (SELECT expected_count FROM migration_verification WHERE migration_run_id=NEW.id AND entity_type='legacy_records') != (SELECT COUNT(*) FROM legacy_records WHERE migration_run_id=NEW.id) THEN RAISE(ABORT,'migration_legacy_records_mismatch') END;
  SELECT CASE WHEN (SELECT expected_count FROM migration_verification WHERE migration_run_id=NEW.id AND entity_type='migration_findings') != (SELECT COUNT(*) FROM migration_findings WHERE migration_run_id=NEW.id) THEN RAISE(ABORT,'migration_findings_mismatch') END;
  SELECT CASE WHEN EXISTS(SELECT 1 FROM memberships m JOIN json_each((SELECT expected_ids_json FROM migration_verification WHERE migration_run_id=NEW.id AND entity_type='memberships')) j ON m.id=j.value LEFT JOIN students s ON s.id=m.student_id LEFT JOIN plans p ON p.id=m.plan_id WHERE s.id IS NULL OR p.id IS NULL) THEN RAISE(ABORT,'migration_relationship_mismatch') END;
  SELECT CASE WHEN EXISTS(SELECT 1 FROM payments p JOIN json_each((SELECT expected_ids_json FROM migration_verification WHERE migration_run_id=NEW.id AND entity_type='payments')) j ON p.id=j.value LEFT JOIN students s ON s.id=p.student_id LEFT JOIN memberships m ON m.id=p.membership_id WHERE s.id IS NULL OR (p.membership_id IS NOT NULL AND m.id IS NULL)) THEN RAISE(ABORT,'migration_payment_relationship_mismatch') END;
END;

CREATE TRIGGER IF NOT EXISTS payment_allocation_idempotency_guard
BEFORE INSERT ON payment_allocations
WHEN EXISTS(SELECT 1 FROM payment_allocations WHERE idempotency_key=NEW.idempotency_key)
BEGIN
  SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM payment_allocations WHERE idempotency_key=NEW.idempotency_key AND payment_id=NEW.payment_id AND charge_id=NEW.charge_id AND amount_cents=NEW.amount_cents)
    THEN RAISE(ABORT, 'idempotency_key_reused') END;
END;

CREATE TRIGGER IF NOT EXISTS payment_reversal_idempotency_guard
BEFORE INSERT ON payment_reversals
WHEN EXISTS(SELECT 1 FROM payment_reversals WHERE idempotency_key=NEW.idempotency_key)
BEGIN
  SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM payment_reversals WHERE idempotency_key=NEW.idempotency_key AND payment_id=NEW.payment_id AND amount_cents=NEW.amount_cents)
    THEN RAISE(ABORT, 'idempotency_key_reused') END;
END;

CREATE TRIGGER IF NOT EXISTS payment_allocation_guard
BEFORE INSERT ON payment_allocations
WHEN NOT EXISTS(SELECT 1 FROM payment_allocations WHERE idempotency_key=NEW.idempotency_key)
BEGIN
  SELECT CASE WHEN COALESCE((SELECT student_id FROM payments WHERE id = NEW.payment_id),'') != COALESCE((SELECT m.student_id FROM monthly_charges c JOIN memberships m ON m.id=c.membership_id WHERE c.id=NEW.charge_id),'')
    THEN RAISE(ABORT, 'allocation_student_mismatch') END;
  SELECT CASE WHEN COALESCE((SELECT SUM(amount_cents) FROM payment_allocations WHERE payment_id=NEW.payment_id),0)
      - COALESCE((SELECT SUM(ar.amount_cents) FROM payment_allocation_reversals ar JOIN payment_allocations a ON a.id=ar.allocation_id WHERE a.payment_id=NEW.payment_id),0)
      + NEW.amount_cents > COALESCE((SELECT amount_cents FROM payments WHERE id=NEW.payment_id),0)
        - COALESCE((SELECT SUM(amount_cents) FROM payment_reversals WHERE payment_id=NEW.payment_id),0)
    THEN RAISE(ABORT, 'payment_overallocated') END;
  SELECT CASE WHEN COALESCE((SELECT SUM(amount_cents) FROM payment_allocations WHERE charge_id=NEW.charge_id),0)
      - COALESCE((SELECT SUM(ar.amount_cents) FROM payment_allocation_reversals ar JOIN payment_allocations a ON a.id=ar.allocation_id WHERE a.charge_id=NEW.charge_id),0)
      + NEW.amount_cents > COALESCE((SELECT amount_cents FROM monthly_charges WHERE id=NEW.charge_id),0)
    THEN RAISE(ABORT, 'charge_overallocated') END;
END;

CREATE TRIGGER IF NOT EXISTS payment_allocation_reversal_guard
BEFORE INSERT ON payment_allocation_reversals
BEGIN
  SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM payment_reversals r JOIN payment_allocations a ON a.payment_id=r.payment_id WHERE r.id=NEW.reversal_id AND a.id=NEW.allocation_id)
    THEN RAISE(ABORT, 'allocation_reversal_payment_mismatch') END;
  SELECT CASE WHEN COALESCE((SELECT SUM(amount_cents) FROM payment_allocation_reversals WHERE allocation_id=NEW.allocation_id),0)+NEW.amount_cents>
    COALESCE((SELECT amount_cents FROM payment_allocations WHERE id=NEW.allocation_id),0)
    THEN RAISE(ABORT, 'allocation_over_reversed') END;
  SELECT CASE WHEN COALESCE((SELECT SUM(amount_cents) FROM payment_allocation_reversals WHERE reversal_id=NEW.reversal_id),0)+NEW.amount_cents>
    COALESCE((SELECT amount_cents FROM payment_reversals WHERE id=NEW.reversal_id),0)
    THEN RAISE(ABORT, 'reversal_allocation_over_amount') END;
END;
CREATE TRIGGER IF NOT EXISTS allocation_reversals_no_update
BEFORE UPDATE ON payment_allocation_reversals BEGIN SELECT RAISE(ABORT, 'allocation_reversals_are_immutable'); END;
CREATE TRIGGER IF NOT EXISTS allocation_reversals_no_delete
BEFORE DELETE ON payment_allocation_reversals BEGIN SELECT RAISE(ABORT, 'allocation_reversals_are_immutable'); END;

CREATE TRIGGER IF NOT EXISTS payment_reversal_guard
BEFORE INSERT ON payment_reversals
WHEN NOT EXISTS(SELECT 1 FROM payment_reversals WHERE idempotency_key=NEW.idempotency_key)
BEGIN
  SELECT CASE WHEN COALESCE((SELECT SUM(amount_cents) FROM payment_reversals WHERE payment_id=NEW.payment_id),0) + NEW.amount_cents > COALESCE((SELECT amount_cents FROM payments WHERE id=NEW.payment_id),0)
    THEN RAISE(ABORT, 'payment_overreversed') END;
END;
CREATE TRIGGER IF NOT EXISTS payment_reversal_immutable
BEFORE UPDATE ON payment_reversals
WHEN NOT (NEW.id IS OLD.id AND NEW.payment_id IS OLD.payment_id AND NEW.amount_cents IS OLD.amount_cents AND NEW.reversed_at IS OLD.reversed_at AND NEW.reason_ciphertext IS NOT OLD.reason_ciphertext AND NEW.request_digest IS OLD.request_digest AND NEW.idempotency_key IS OLD.idempotency_key AND NEW.recorded_by IS OLD.recorded_by AND NEW.created_at IS OLD.created_at)
BEGIN SELECT RAISE(ABORT, 'reversals_are_immutable_except_ciphertext_rotation'); END;
CREATE TRIGGER IF NOT EXISTS payment_reversal_no_delete
BEFORE DELETE ON payment_reversals BEGIN SELECT RAISE(ABORT, 'reversals_are_immutable'); END;
CREATE TRIGGER IF NOT EXISTS payments_no_delete
BEFORE DELETE ON payments BEGIN SELECT RAISE(ABORT, 'payments_are_immutable'); END;
CREATE TRIGGER IF NOT EXISTS payments_no_update
BEFORE UPDATE ON payments
WHEN NOT (NEW.id IS OLD.id AND NEW.student_id IS OLD.student_id AND NEW.membership_id IS OLD.membership_id AND NEW.amount_cents IS OLD.amount_cents AND NEW.currency IS OLD.currency AND NEW.received_at IS OLD.received_at AND NEW.method IS OLD.method AND NEW.status IS OLD.status AND NEW.idempotency_key IS OLD.idempotency_key AND NEW.external_reference IS OLD.external_reference AND NEW.notes_ciphertext IS NOT OLD.notes_ciphertext AND NEW.recorded_by IS OLD.recorded_by AND NEW.created_at IS OLD.created_at AND NEW.updated_at IS OLD.updated_at AND NEW.legacy_id IS OLD.legacy_id)
BEGIN SELECT RAISE(ABORT, 'payments_are_immutable_except_ciphertext_rotation'); END;
CREATE TRIGGER IF NOT EXISTS allocations_no_update
BEFORE UPDATE ON payment_allocations BEGIN SELECT RAISE(ABORT, 'allocations_are_immutable'); END;
CREATE TRIGGER IF NOT EXISTS allocations_no_delete
BEFORE DELETE ON payment_allocations BEGIN SELECT RAISE(ABORT, 'allocations_are_immutable'); END;
CREATE TRIGGER IF NOT EXISTS assessments_no_delete
BEFORE DELETE ON physical_assessments BEGIN SELECT RAISE(ABORT, 'assessments_require_audited_retention'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_update
BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log_is_immutable'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete
BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log_is_immutable'); END;

CREATE VIEW IF NOT EXISTS v_payment_net_received AS
SELECT p.id, p.student_id, p.membership_id, p.amount_cents AS gross_cents,
  COALESCE(SUM(r.amount_cents),0) AS reversed_cents,
  p.amount_cents - COALESCE(SUM(r.amount_cents),0) AS net_received_cents,
  p.received_at, p.method,
  CASE WHEN p.amount_cents-COALESCE(SUM(r.amount_cents),0)=0 THEN 'refunded'
       WHEN COALESCE(SUM(r.amount_cents),0)>0 THEN 'partially_refunded'
       ELSE 'received' END AS calculated_status
FROM payments p LEFT JOIN payment_reversals r ON r.payment_id=p.id GROUP BY p.id;

CREATE VIEW IF NOT EXISTS v_monthly_charge_balance AS
SELECT c.id, c.membership_id, c.period_key, c.due_on, c.amount_cents,
  COALESCE((SELECT SUM(a.amount_cents) FROM payment_allocations a WHERE a.charge_id=c.id),0)
   - COALESCE((SELECT SUM(ar.amount_cents) FROM payment_allocation_reversals ar JOIN payment_allocations a ON a.id=ar.allocation_id WHERE a.charge_id=c.id),0) AS allocated_cents,
  c.amount_cents - (COALESCE((SELECT SUM(a.amount_cents) FROM payment_allocations a WHERE a.charge_id=c.id),0)
   - COALESCE((SELECT SUM(ar.amount_cents) FROM payment_allocation_reversals ar JOIN payment_allocations a ON a.id=ar.allocation_id WHERE a.charge_id=c.id),0)) AS balance_cents,
  CASE WHEN c.status='void' THEN 'void'
       WHEN COALESCE((SELECT SUM(a.amount_cents) FROM payment_allocations a WHERE a.charge_id=c.id),0)
          - COALESCE((SELECT SUM(ar.amount_cents) FROM payment_allocation_reversals ar JOIN payment_allocations a ON a.id=ar.allocation_id WHERE a.charge_id=c.id),0)>=c.amount_cents THEN 'paid'
       WHEN COALESCE((SELECT SUM(a.amount_cents) FROM payment_allocations a WHERE a.charge_id=c.id),0)
          - COALESCE((SELECT SUM(ar.amount_cents) FROM payment_allocation_reversals ar JOIN payment_allocations a ON a.id=ar.allocation_id WHERE a.charge_id=c.id),0)>0 THEN 'partial' ELSE 'open' END AS calculated_status
FROM monthly_charges c;
