CREATE TABLE IF NOT EXISTS enrollment_commercial_config (
  id INTEGER PRIMARY KEY CHECK(id=1),
  config_json TEXT NOT NULL CHECK(json_valid(config_json)),
  updated_at TEXT NOT NULL,
  updated_by TEXT REFERENCES admins(id) ON DELETE RESTRICT
);
CREATE TABLE IF NOT EXISTS enrollment_requests (
  id TEXT PRIMARY KEY,
  protocol TEXT NOT NULL UNIQUE,
  request_type TEXT NOT NULL CHECK(request_type IN ('new_student','existing_upgrade')),
  status TEXT NOT NULL DEFAULT 'new' CHECK(status IN ('new','awaiting_contact','in_progress','awaiting_student','approved','enrolled','cancelled','rejected')),
  plan_key TEXT NOT NULL,
  plan_name_snapshot TEXT NOT NULL DEFAULT '',
  plan_allocation_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(plan_allocation_json)),
  selected_muscle INTEGER NOT NULL CHECK(selected_muscle IN (0,1)),
  selected_functional INTEGER NOT NULL CHECK(selected_functional IN (0,1)),
  selected_aerobics INTEGER NOT NULL CHECK(selected_aerobics IN (0,1)),
  selected_kids INTEGER NOT NULL CHECK(selected_kids IN (0,1)),
  standalone_cents INTEGER NOT NULL CHECK(standalone_cents>=0),
  savings_cents INTEGER NOT NULL CHECK(savings_cents>=0),
  monthly_cents INTEGER NOT NULL CHECK(monthly_cents>0),
  current_monthly_cents INTEGER CHECK(current_monthly_cents IS NULL OR current_monthly_cents>=0),
  monthly_delta_cents INTEGER,
  participant_count INTEGER NOT NULL DEFAULT 1 CHECK(participant_count>=1 AND participant_count<=20),
  payload_ciphertext TEXT NOT NULL,
  payload_iv TEXT NOT NULL,
  encryption_version INTEGER NOT NULL DEFAULT 1,
  consent_version TEXT NOT NULL,
  submitted_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  assigned_admin_id TEXT REFERENCES admins(id) ON DELETE RESTRICT,
  linked_student_id TEXT REFERENCES students(id) ON DELETE RESTRICT,
  preferred_muscle TEXT CHECK(preferred_muscle IS NULL OR preferred_muscle IN ('morning','afternoon','evening','flexible')),
  preferred_functional TEXT CHECK(preferred_functional IS NULL OR preferred_functional IN ('morning','afternoon','evening','flexible')),
  preferred_aerobics TEXT CHECK(preferred_aerobics IS NULL OR preferred_aerobics IN ('morning','afternoon','evening','flexible')),
  preferred_kids TEXT CHECK(preferred_kids IS NULL OR preferred_kids IN ('morning','afternoon','evening','flexible')),
  idempotency_key TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_enrollment_requests_status_date ON enrollment_requests(status,submitted_at DESC);
CREATE INDEX IF NOT EXISTS idx_enrollment_requests_plan_date ON enrollment_requests(plan_key,submitted_at DESC);
CREATE TABLE IF NOT EXISTS enrollment_request_events (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL REFERENCES enrollment_requests(id) ON DELETE RESTRICT,
  actor_admin_id TEXT REFERENCES admins(id) ON DELETE RESTRICT,
  event_type TEXT NOT NULL,
  old_status TEXT,
  new_status TEXT,
  details_ciphertext TEXT,
  details_iv TEXT,
  encryption_version INTEGER,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_enrollment_events_request ON enrollment_request_events(request_id,created_at);
CREATE TABLE IF NOT EXISTS enrollment_rate_limits (
  ip_hash TEXT PRIMARY KEY,
  attempts INTEGER NOT NULL,
  reset_at TEXT NOT NULL
);
INSERT OR IGNORE INTO enrollment_commercial_config(id,config_json,updated_at,updated_by) VALUES(1, '{"version":1,"functional_aerobics_single_group":true,"activities":{"musculacao_cents":7000,"functional_aerobics_cents":6000,"kids_cents":5000},"plans":[{"key":"muscle","name":"Somente Musculação","amount_cents":7000,"allocation":{"musculacao_cents":7000,"functional_aerobics_cents":0,"kids_cents":0}},{"key":"kids","name":"Somente Funcional Kids","amount_cents":5000,"allocation":{"musculacao_cents":0,"functional_aerobics_cents":0,"kids_cents":5000}},{"key":"adult","name":"Funcional Adulto / Aeróbica","amount_cents":6000,"allocation":{"musculacao_cents":0,"functional_aerobics_cents":6000,"kids_cents":0}},{"key":"muscle_adult","name":"Musculação + Funcional Adulto / Aeróbica","amount_cents":10000,"allocation":{"musculacao_cents":7000,"functional_aerobics_cents":3000,"kids_cents":0}},{"key":"all","name":"Musculação + Funcional Adulto / Aeróbica + Funcional Kids","amount_cents":13000,"allocation":{"musculacao_cents":7000,"functional_aerobics_cents":3000,"kids_cents":3000}},{"key":"adult_kids","name":"Funcional Adulto / Aeróbica + Funcional Kids","amount_cents":8000,"allocation":{"musculacao_cents":0,"functional_aerobics_cents":5000,"kids_cents":3000}},{"key":"muscle_kids","name":"Musculação + Funcional Kids","amount_cents":10000,"allocation":{"musculacao_cents":7000,"functional_aerobics_cents":0,"kids_cents":3000}}],"whatsapp":"5516997902168"}', strftime('%Y-%m-%dT%H:%M:%fZ','now'), NULL);
CREATE TABLE IF NOT EXISTS enrollment_effectuations (
 request_id TEXT PRIMARY KEY REFERENCES enrollment_requests(id) ON DELETE RESTRICT,
 student_ids_json TEXT NOT NULL CHECK(json_valid(student_ids_json)),
 membership_ids_json TEXT NOT NULL CHECK(json_valid(membership_ids_json)),
 performed_by TEXT NOT NULL REFERENCES admins(id) ON DELETE RESTRICT,
 created_at TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS enrollment_effectuation_integrity
BEFORE INSERT ON enrollment_effectuations
WHEN (SELECT COUNT(*) FROM memberships m WHERE m.id IN (SELECT value FROM json_each(NEW.membership_ids_json))) != json_array_length(NEW.membership_ids_json)
  OR (SELECT COUNT(*) FROM students s WHERE s.id IN (SELECT value FROM json_each(NEW.student_ids_json))) != json_array_length(NEW.student_ids_json)
  OR EXISTS(SELECT 1 FROM memberships m JOIN json_each(NEW.membership_ids_json) j ON j.value=m.id WHERE m.student_id NOT IN (SELECT value FROM json_each(NEW.student_ids_json)))
BEGIN
  SELECT RAISE(ABORT,'enrollment_effectuation_incomplete');
END;
