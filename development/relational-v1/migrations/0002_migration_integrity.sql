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

