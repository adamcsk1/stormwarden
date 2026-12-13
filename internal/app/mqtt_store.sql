CREATE TABLE IF NOT EXISTS mqtt_delivery(id INTEGER PRIMARY KEY CHECK(id=1),enabled INTEGER NOT NULL,dropped INTEGER NOT NULL);
INSERT OR IGNORE INTO mqtt_delivery(id,enabled,dropped) VALUES(1,1,0);
CREATE TABLE IF NOT EXISTS mqtt_retained(destination TEXT,topic TEXT,PRIMARY KEY(destination,topic));
CREATE INDEX IF NOT EXISTS mqtt_probe_target_time ON samples(probe_type,target,created_at,id);
CREATE INDEX IF NOT EXISTS mqtt_probe_kind_time ON samples(probe_type,created_at,id);
CREATE INDEX IF NOT EXISTS mqtt_device_diag ON teltonika_diagnostics(COALESCE(json_extract(record,'$.source'),'teltonika'),created_at,id);
CREATE INDEX IF NOT EXISTS mqtt_device_events ON plugin_records(source,observed_at) WHERE json_extract(record,'$.type')='device_event';
CREATE INDEX IF NOT EXISTS mqtt_outbox_destination ON mqtt_outbox(destination,seq);
CREATE TRIGGER IF NOT EXISTS mqtt_route_event AFTER INSERT ON mqtt_outbox BEGIN
  UPDATE mqtt_outbox SET destination=(SELECT value FROM settings WHERE key='mqtt_destination') WHERE seq=NEW.seq;
END;
CREATE TRIGGER IF NOT EXISTS mqtt_bound AFTER INSERT ON mqtt_outbox BEGIN
  DELETE FROM mqtt_outbox WHERE seq<=(SELECT seq FROM mqtt_outbox ORDER BY seq DESC LIMIT 1 OFFSET 4096);
  UPDATE mqtt_delivery SET dropped=dropped+changes();
END;
CREATE TRIGGER IF NOT EXISTS mqtt_incident_open AFTER INSERT ON incidents WHEN (SELECT enabled FROM mqtt_delivery) AND NEW.category<>'annotation' BEGIN
  INSERT INTO mqtt_outbox(topic,data) VALUES('events/incidents',json_object('transition','opened','incident_id',NEW.id,'severity',NEW.severity,'category',NEW.category));
END;
CREATE TRIGGER IF NOT EXISTS mqtt_incident_update AFTER UPDATE ON incidents WHEN (SELECT enabled FROM mqtt_delivery) AND (OLD.ended_at IS NOT NEW.ended_at OR OLD.severity<>NEW.severity) AND NEW.category<>'annotation' BEGIN
  INSERT INTO mqtt_outbox(topic,data) VALUES('events/incidents',json_object('transition',CASE WHEN NEW.ended_at IS NOT NULL THEN 'closed' ELSE 'severity_changed' END,'incident_id',NEW.id,'severity',NEW.severity,'category',NEW.category));
END;
CREATE TRIGGER IF NOT EXISTS mqtt_device AFTER INSERT ON plugin_records WHEN (SELECT enabled FROM mqtt_delivery) AND json_extract(NEW.record,'$.type')='device_event' BEGIN
  INSERT INTO mqtt_outbox(observed_at,topic,data) VALUES(NEW.observed_at,'events/plugins/'||NEW.source||'/device',json_object('event',json_extract(NEW.record,'$.event')));
END;
CREATE TRIGGER IF NOT EXISTS mqtt_switch_start AFTER INSERT ON sim_switches WHEN (SELECT enabled FROM mqtt_delivery) BEGIN
  INSERT INTO mqtt_outbox(topic,data) VALUES('events/plugins/'||NEW.source||'/sim',json_object('transition','started','switch_id',NEW.id,'previous',NEW.previous,'target',NEW.target,'kind',NEW.kind));
END;
CREATE TRIGGER IF NOT EXISTS mqtt_switch_finish AFTER UPDATE OF finished ON sim_switches WHEN (SELECT enabled FROM mqtt_delivery) AND OLD.finished<>NEW.finished BEGIN
  INSERT INTO mqtt_outbox(topic,data) VALUES('events/plugins/'||NEW.source||'/sim',json_object('transition','finished','switch_id',NEW.id,'target',NEW.target,'kind',NEW.kind,'outcome',NEW.outcome_code));
END;
CREATE TRIGGER IF NOT EXISTS mqtt_recovery_start AFTER INSERT ON modem_recovery_attempts WHEN (SELECT enabled FROM mqtt_delivery) BEGIN
  INSERT INTO mqtt_outbox(topic,data) VALUES('events/plugins/'||NEW.source||'/recovery',json_object('transition','started','attempt_id',NEW.id,'reason',NEW.reason));
END;
CREATE VIEW IF NOT EXISTS mqtt_failover_policy AS
  SELECT source,json_object('main_slot',main,'enabled',json(iif(enabled,'true','false')),
    'paused',json(iif(paused,'true','false')),'quality',json(iif(quality,'true','false')),
    'switch_back',json(iif(switch_back,'true','false')),'next_try_unix_s',next_try,
    'outage_minutes',outage_min,'cooldown_minutes',cooldown_min) AS policy FROM sim_failover;
CREATE TRIGGER IF NOT EXISTS mqtt_failover_config AFTER INSERT ON sim_failover WHEN (SELECT enabled FROM mqtt_delivery) BEGIN
  INSERT INTO mqtt_outbox(topic,data) SELECT 'events/plugins/'||source||'/failover',json_set(policy,'$.transition','configured') FROM mqtt_failover_policy WHERE source=NEW.source;
END;
CREATE TRIGGER IF NOT EXISTS mqtt_failover_update AFTER UPDATE ON sim_failover WHEN (SELECT enabled FROM mqtt_delivery) AND (OLD.enabled<>NEW.enabled OR OLD.paused<>NEW.paused OR OLD.next_try<>NEW.next_try OR OLD.changed<>NEW.changed OR OLD.main<>NEW.main OR OLD.quality<>NEW.quality OR OLD.switch_back<>NEW.switch_back OR OLD.cooldown_min<>NEW.cooldown_min OR OLD.outage_min<>NEW.outage_min) BEGIN
  INSERT INTO mqtt_outbox(topic,data) SELECT 'events/plugins/'||source||'/failover',json_set(policy,'$.transition','updated') FROM mqtt_failover_policy WHERE source=NEW.source;
END;
CREATE TRIGGER IF NOT EXISTS mqtt_failover_remove AFTER DELETE ON sim_failover WHEN (SELECT enabled FROM mqtt_delivery) BEGIN
  INSERT INTO mqtt_outbox(topic,data) VALUES('events/plugins/'||OLD.source||'/failover',json_object('transition','removed'));
END;
CREATE TRIGGER IF NOT EXISTS mqtt_recovery_update AFTER UPDATE ON modem_recovery_attempts WHEN (SELECT enabled FROM mqtt_delivery) AND (OLD.command_result<>NEW.command_result OR OLD.outcome<>NEW.outcome) BEGIN
  INSERT INTO mqtt_outbox(topic,data) VALUES('events/plugins/'||NEW.source||'/recovery',json_object('transition','updated','attempt_id',NEW.id,'command_result',NEW.command_result,'outcome',NEW.outcome));
END;
