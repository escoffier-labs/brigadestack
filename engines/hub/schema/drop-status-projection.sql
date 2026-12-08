-- Offline rollback to the Hub v51 schema before the latest-status projection.
BEGIN IMMEDIATE;
DROP TRIGGER IF EXISTS fleet_latest_status_insert;
DROP TRIGGER IF EXISTS fleet_latest_status_update;
DROP TRIGGER IF EXISTS fleet_latest_status_delete;
DROP TABLE IF EXISTS fleet_latest_status;
DROP INDEX IF EXISTS events_status_winner;
DROP INDEX IF EXISTS events_node_received;
COMMIT;
