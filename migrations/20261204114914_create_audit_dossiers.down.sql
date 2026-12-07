-- migrations/20261204114914_create_audit_dossiers.down.sql

DROP TRIGGER IF EXISTS trg_audit_dossiers_immutable ON audit_dossiers;
DROP INDEX IF EXISTS idx_audit_dossiers_verdict_time;
DROP INDEX IF EXISTS idx_audit_dossiers_recent;
DROP INDEX IF EXISTS idx_audit_dossiers_domain_time;
DROP TABLE IF EXISTS audit_dossiers;
DROP FUNCTION IF EXISTS prevent_ledger_update();
