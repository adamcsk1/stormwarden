package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
	"github.com/eclipse/paho.mqtt.golang/packets"
)

type telemetryFields map[string]any

type mqttTransportError struct{ error }

func topicID(name string) string {
	sum := sha256.Sum256([]byte(name))
	return fmt.Sprintf("%x", sum[:10])
}

func publishMQTT(ctx context.Context, client mqtt.Client, topic string, retained bool, data []byte) error {
	token := client.Publish(topic, 1, retained, data)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-token.Done():
		if err := token.Error(); err != nil {
			return mqttTransportError{err}
		}
		return nil
	case <-time.After(5 * time.Second):
		return mqttTransportError{errors.New("MQTT publish acknowledgement timed out")}
	}
}

func mqttConnectionMessage(err error) string {
	var certificateError *tls.CertificateVerificationError
	switch {
	case err == nil:
		return ""
	case errors.Is(err, packets.ErrorRefusedBadUsernameOrPassword), errors.Is(err, packets.ErrorRefusedNotAuthorised):
		return "Broker rejected authentication. Check MQTT credentials and permissions."
	case errors.Is(err, packets.ErrorRefusedIDRejected):
		return "Broker rejected the client ID."
	case errors.Is(err, packets.ErrorRefusedBadProtocolVersion):
		return "Broker rejected MQTT protocol version 3.1.1."
	case errors.Is(err, packets.ErrorRefusedServerUnavailable):
		return "Broker reported that it is unavailable."
	case errors.As(err, &certificateError):
		return "Broker TLS certificate verification failed."
	default:
		return "Could not establish a broker connection. Check the broker address, port and TLS settings."
	}
}

func (a *App) recordMQTTConnectResult(client mqtt.Client, err error) {
	a.mqttHealthMu.Lock()
	defer a.mqttHealthMu.Unlock()
	a.mqttConnectionAt = time.Now()
	a.mqttConnectError = mqttConnectionMessage(err)
	if err != nil {
		client = nil
	}
	a.mqttClient = client
}

func (a *App) runMQTT(ctx context.Context) {
	c := a.cfg.MQTT
	destination := c.destination()
	const offline = `{"version":1,"state":"offline"}`
	options := mqtt.NewClientOptions().AddBroker(c.broker).SetClientID("sw-"+topicID(c.prefix)).
		SetUsername(c.user).SetPassword(c.password).SetTLSConfig(c.tls).SetAutoReconnect(false).SetProtocolVersion(4).
		SetConnectTimeout(4*time.Second).SetWriteTimeout(3*time.Second).
		SetWill(c.prefix+"/availability", offline, 1, true)
	backoff := time.Second
	for ctx.Err() == nil {
		var socket net.Conn
		options.SetCustomOpenConnectionFn(func(broker *url.URL, opts mqtt.ClientOptions) (net.Conn, error) {
			dialCtx, cancel := context.WithTimeout(ctx, opts.ConnectTimeout)
			defer cancel()
			var err error
			if opts.TLSConfig != nil {
				socket, err = (&tls.Dialer{Config: opts.TLSConfig}).DialContext(dialCtx, "tcp", broker.Host)
			} else {
				socket, err = (&net.Dialer{}).DialContext(dialCtx, "tcp", broker.Host)
			}
			return socket, err
		})
		client := mqtt.NewClient(options)
		token := client.Connect()
		token.Wait()
		a.recordMQTTConnectResult(client, token.Error())
		if token.Error() == nil {
			known := map[string][]byte{}
			var window mqttWindow
			var nextSnapshot time.Time
			for ctx.Err() == nil && client.IsConnectionOpen() {
				var transport mqttTransportError
				if !time.Now().Before(nextSnapshot) {
					err := a.syncMQTT(ctx, client, destination, known, &window)
					if errors.As(err, &transport) || ctx.Err() != nil {
						break
					}
					if err != nil {
						a.logger.Warn("MQTT retained state storage unavailable")
					}
					nextSnapshot = time.Now().Add(6 * time.Second)
				}
				err := a.drainMQTT(ctx, client, destination)
				if errors.As(err, &transport) || ctx.Err() != nil {
					break
				}
				if err != nil {
					a.logger.Warn("MQTT event outbox unavailable")
				}
				backoff = time.Second
				select {
				case <-ctx.Done():
				case <-time.After(2 * time.Second):
				}
			}
			a.mqttHealthMu.Lock()
			a.mqttClient = nil
			a.mqttConnectError = "Publisher connection interrupted."
			a.mqttConnectionAt = time.Now()
			a.mqttHealthMu.Unlock()
			if client.IsConnectionOpen() {
				if err := publishMQTT(context.Background(), client, c.prefix+"/availability", true, []byte(offline)); err != nil {
					// DISCONNECT would suppress the Will without a confirmed offline publication.
					socket.Close()
				}
			}
			client.Disconnect(0)
		}
		if ctx.Err() != nil {
			return
		}
		a.logger.Warn("MQTT delivery interrupted; retrying", "backoff", backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
}

func (a *App) syncMQTT(ctx context.Context, client mqtt.Client, destination string, known map[string][]byte, window *mqttWindow) error {
	states, err := a.collectMQTT(ctx, window)
	if err != nil {
		return err
	}
	var topics []string
	for topic := range states {
		topics = append(topics, topic)
	}
	sort.Strings(topics)
	events := []string{"events/incidents"}
	for _, p := range a.cfg.Plugins {
		base := "events/plugins/" + p.ID + "/"
		if p.Scripts["read_events"] != "" || p.PushTokenEnv != "" {
			events = append(events, base+"device")
		}
		if p.Scripts["correlate_dns_query"] != "" {
			events = append(events, base+"dns/correlation")
		}
		stateBase := "state/plugins/" + p.ID + "/"
		if _, ok := states[stateBase+"sim"]; ok && (p.Scripts["set_default_sim"] != "" || p.Scripts["activate_sim"] != "") {
			events = append(events, base+"sim")
		}
		for _, kind := range []string{"failover", "recovery"} {
			if _, ok := states[stateBase+kind]; ok {
				events = append(events, base+kind)
			}
		}
	}
	sort.Strings(events)
	states["inventory"] = telemetryFields{"version": 1, "state_topics": topics, "event_topics": events, "plugins": a.mqttPlugins()}
	// Validate the full inventory before removing any previously retained topics.
	if raw, err := json.Marshal(states["inventory"]); err != nil || len(raw) > 256<<10 || len(topics)+len(events) > 512 {
		return errors.New("MQTT inventory exceeds v1 companion limits")
	}
	states["availability"] = telemetryFields{"version": 1, "state": "online"}
	rows, err := a.db.QueryContext(ctx, `SELECT topic FROM mqtt_retained WHERE destination=?`, destination)
	if err != nil {
		return err
	}
	var obsolete []string
	for rows.Next() {
		var topic string
		if err := rows.Scan(&topic); err != nil {
			rows.Close()
			return err
		}
		if _, ok := states[topic]; !ok {
			obsolete = append(obsolete, topic)
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	prefix := a.cfg.MQTT.prefix + "/"
	for _, topic := range obsolete {
		if err := publishMQTT(ctx, client, prefix+topic, true, nil); err != nil {
			return err
		}
		delete(known, topic)
		if _, err := a.db.ExecContext(ctx, `DELETE FROM mqtt_retained WHERE destination=? AND topic=?`, destination, topic); err != nil {
			return err
		}
	}
	for _, topic := range append(topics, "inventory", "availability") {
		payload, err := json.Marshal(states[topic])
		if err != nil || len(payload) > 256<<10 {
			payload, err = json.Marshal(a.unavailable(topic))
			if err != nil {
				return err
			}
		}
		if bytes.Equal(payload, known[topic]) {
			continue
		}
		if _, ok := known[topic]; !ok {
			// Journal before publishing: a crash after PUBACK must not orphan a retained topic.
			if _, err := a.db.ExecContext(ctx, `INSERT OR IGNORE INTO mqtt_retained VALUES(?,?)`, destination, topic); err != nil {
				return err
			}
		}
		if err := publishMQTT(ctx, client, prefix+topic, true, payload); err != nil {
			return err
		}
		known[topic] = payload
	}
	return nil
}

func (a *App) drainMQTT(ctx context.Context, client mqtt.Client, destination string) error {
	prefix := a.cfg.MQTT.prefix + "/"
	until := time.Now().Add(2 * time.Second)
	for range 128 {
		var seq int64
		var id, topic, at string
		var raw string
		err := a.db.QueryRowContext(ctx, `SELECT seq,event_id,topic,observed_at,data FROM mqtt_outbox WHERE destination=? ORDER BY seq LIMIT 1`, destination).Scan(&seq, &id, &topic, &at, &raw)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		payload, err := mqttEventPayload(id, topic, at, raw)
		if err != nil {
			if err := a.rejectMQTTEvent(ctx, seq); err != nil {
				return err
			}
			a.logger.Warn("MQTT rejected invalid queued event", "event_id", id)
		} else {
			if err := publishMQTT(ctx, client, prefix+topic, false, payload); err != nil {
				return err
			}
			if _, err := a.db.ExecContext(ctx, `DELETE FROM mqtt_outbox WHERE seq=?`, seq); err != nil {
				return err
			}
		}
		if time.Now().After(until) {
			break
		}
	}
	return nil
}

func mqttEventPayload(id, topic, at, raw string) ([]byte, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &fields); err != nil {
		return nil, err
	}
	if fields == nil {
		return nil, errors.New("missing MQTT event data")
	}
	if topic == "events/incidents" {
		var category string
		if err := json.Unmarshal(fields["category"], &category); err != nil || category == "" {
			return nil, errors.New("missing MQTT incident category")
		}
		fields["category"], _ = json.Marshal(mqttCategory(category))
	}
	return json.Marshal(telemetryFields{"version": 1, "event_id": id, "observed_at": at, "data": fields})
}

func (a *App) rejectMQTTEvent(ctx context.Context, seq int64) error {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM mqtt_outbox WHERE seq=?`, seq); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE mqtt_delivery SET rejected=rejected+changes()`); err != nil {
		return err
	}
	return tx.Commit()
}
