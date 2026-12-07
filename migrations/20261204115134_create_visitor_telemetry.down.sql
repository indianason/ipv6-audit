-- migrations/20261204115134_create_visitor_telemetry.down.sql

DROP TRIGGER IF EXISTS trg_visitor_telemetry_immutable ON visitor_telemetry;
DROP INDEX IF EXISTS idx_visitor_telemetry_audited_domain;
DROP INDEX IF EXISTS idx_visitor_telemetry_asn_family;
DROP INDEX IF EXISTS idx_visitor_telemetry_observed_at;
DROP TABLE IF EXISTS visitor_telemetry;
