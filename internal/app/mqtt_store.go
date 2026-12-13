package app

import (
	"database/sql"
	_ "embed"
	"errors"
)

//go:embed mqtt_store.sql
var mqttSchema string

func configureMQTTStore(db *sql.DB, destination string) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if destination != "" {
		// Rows from development versions without routing metadata cannot safely be replayed.
		if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS mqtt_outbox(
			seq INTEGER PRIMARY KEY AUTOINCREMENT,event_id TEXT NOT NULL DEFAULT(lower(hex(randomblob(16)))),
			observed_at TEXT NOT NULL DEFAULT(strftime('%Y-%m-%dT%H:%M:%fZ','now')),topic TEXT NOT NULL,data TEXT NOT NULL,
			destination TEXT NOT NULL DEFAULT '')`); err != nil {
			return err
		}
		if err := ensureColumn(tx, "mqtt_outbox", "destination", "TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
		var version string
		err := tx.QueryRow(`SELECT value FROM settings WHERE key='mqtt_schema_version'`).Scan(&version)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			// Replace unversioned event producers without touching queued payloads or retained ownership.
			if _, err := tx.Exec(`
				DROP TRIGGER IF EXISTS mqtt_route_event;
				DROP TRIGGER IF EXISTS mqtt_bound;
				DROP TRIGGER IF EXISTS mqtt_incident_open;
				DROP TRIGGER IF EXISTS mqtt_incident_update;
				DROP TRIGGER IF EXISTS mqtt_device;
				DROP TRIGGER IF EXISTS mqtt_switch_start;
				DROP TRIGGER IF EXISTS mqtt_switch_finish;
				DROP TRIGGER IF EXISTS mqtt_recovery_start;
				DROP TRIGGER IF EXISTS mqtt_recovery_update;
				DROP TRIGGER IF EXISTS mqtt_failover_config;
				DROP TRIGGER IF EXISTS mqtt_failover_update;
				DROP TRIGGER IF EXISTS mqtt_failover_remove;
				DROP VIEW IF EXISTS mqtt_failover_policy;` + mqttSchema); err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO settings(key,value) VALUES('mqtt_schema_version','1')`); err != nil {
				return err
			}
		case err != nil:
			return err
		case version != "1" && version != "2":
			return errors.New("unsupported MQTT database schema version")
		}
		if version != "2" {
			if err := ensureColumn(tx, "mqtt_delivery", "rejected", "INTEGER NOT NULL DEFAULT 0"); err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE settings SET value='2' WHERE key='mqtt_schema_version'`); err != nil {
				return err
			}
		}
	} else {
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='mqtt_delivery')`).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return nil
		}
	}
	if _, err := tx.Exec(`INSERT INTO settings(key,value) VALUES('mqtt_destination',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, destination); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE mqtt_delivery SET enabled=?`, destination != ""); err != nil {
		return err
	}
	return tx.Commit()
}
