package app

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
)

// Opt in because this test starts a disposable loopback-only Mosquitto container.
func TestMQTTBroker(t *testing.T) {
	if os.Getenv("STORMWARDEN_TEST_MQTT_DOCKER") != "1" {
		t.Skip("set STORMWARDEN_TEST_MQTT_DOCKER=1 to run broker integration")
	}
	dir := t.TempDir()
	server := httptest.NewTLSServer(nil)
	cert := server.TLS.Certificates[0]
	server.Close()
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"cert.pem":    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}),
		"key.pem":     pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}),
		"broker.conf": []byte("listener 8883\nallow_anonymous false\npassword_file /tmp/users\ncertfile /tmp/cert.pem\nkeyfile /tmp/key.pem\n"),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	docker := func(args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		b, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("docker %s: %v: %s", args[0], err, b)
		}
		return strings.TrimSpace(string(b))
	}
	container := fmt.Sprintf("stormwarden-mqtt-test-%d", time.Now().UnixNano())
	docker("run", "-d", "--name", container, "-p", address+":8883", "-v", dir+":/fixture:ro", "--entrypoint", "sh", "eclipse-mosquitto:2", "-ec", `
		cp /fixture/cert.pem /fixture/key.pem /fixture/broker.conf /tmp/
		if [ ! -f /tmp/users ]; then mosquitto_passwd -b -c /tmp/users reader test-only; fi
		chown mosquitto:mosquitto /tmp/users /tmp/cert.pem /tmp/key.pem /tmp/broker.conf
		exec mosquitto -c /tmp/broker.conf`)
	t.Cleanup(func() { docker("rm", "-f", container) })
	t.Setenv("MQTT_BROKER", "ssl://"+address)
	t.Setenv("MQTT_USER", "reader")
	t.Setenv("MQTT_PASSWORD", "test-only")
	t.Setenv("MQTT_CA_FILE", filepath.Join(dir, "cert.pem"))
	t.Setenv("MQTT_TOPIC_PREFIX", "test-site")
	c, err := loadMQTTConfig()
	if err != nil {
		t.Fatal(err)
	}
	connect := func(password string, config *tls.Config) (mqtt.Client, error) {
		client := mqtt.NewClient(mqtt.NewClientOptions().AddBroker(c.broker).SetTLSConfig(config).SetClientID(fmt.Sprintf("test-%d", time.Now().UnixNano())).SetUsername("reader").SetPassword(password).SetAutoReconnect(false).SetConnectTimeout(2 * time.Second))
		token := client.Connect()
		token.Wait()
		return client, token.Error()
	}
	reader := func() mqtt.Client {
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
			if client, err := connect(c.password, c.tls); err == nil {
				return client
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatal("test broker did not accept TLS credentials: " + docker("logs", container))
		return nil
	}
	subscriber := reader()
	if client, err := connect("wrong", c.tls); err == nil {
		client.Disconnect(0)
		t.Fatal("broker accepted wrong password")
	}
	if client, err := connect(c.password, &tls.Config{MinVersion: tls.VersionTLS12}); err == nil {
		client.Disconnect(0)
		t.Fatal("untrusted CA accepted")
	}
	a := newTestApp(t)
	router := &devicePlugin{ID: "router", Managed: true, Scripts: map[string]string{"read_modem_state": "unused", "restart_connection": "unused"}}
	a.cfg.Plugins = []*devicePlugin{router}
	a.device = router
	a.cfg.MQTT = c
	a.cfg.Diagnostics.MQTT = true
	a.cfg.Diagnostics.WANSource = router.ID
	a.cfg.Diagnostics.PublicTCP = true
	if err := configureMQTTStore(a.db, c.destination()); err != nil {
		t.Fatal(err)
	}
	subscribe := func(client mqtt.Client, filter string) chan mqtt.Message {
		ch := make(chan mqtt.Message, 256)
		token := client.Subscribe(c.prefix+"/"+filter, 1, func(_ mqtt.Client, m mqtt.Message) { ch <- m })
		token.Wait()
		if token.Error() != nil {
			t.Fatal(token.Error())
		}
		return ch
	}
	await := func(ch chan mqtt.Message, topic, contains string) mqtt.Message {
		t.Helper()
		timer := time.NewTimer(15 * time.Second)
		defer timer.Stop()
		for {
			select {
			case m := <-ch:
				if m.Topic() == c.prefix+"/"+topic && strings.Contains(string(m.Payload()), contains) {
					return m
				}
			case <-timer.C:
				t.Fatalf("missing %s %s", topic, contains)
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); a.runMQTT(ctx) }()
	defer func() { cancel(); <-done }()
	ch := subscribe(subscriber, "#")
	await(ch, "availability", "online")
	availability := subscribe(subscriber, "availability")
	await(availability, "availability", "online")
	for _, topic := range []string{"state/diagnostics/tcp", "state/plugins/router/wan", "state/probes/dns/public-tcp"} {
		if m := await(subscribe(subscriber, topic), topic, "not_checked"); !m.Retained() || m.Qos() != 1 {
			t.Fatalf("missing retained v1 diagnostic %s", topic)
		}
	}
	cookie := login(t, a)
	session, _ := a.sessions.get(cookie.Value)
	checkPublish := func() {
		t.Helper()
		result := sessionRequest(a.Handler(), "POST", "/ui/mqtt-health", "csrf="+session.CSRF, cookie)
		if result.Code != 200 || !strings.Contains(result.Body.String(), "Broker acknowledged test publish.") {
			t.Fatalf("test publish: %d %s", result.Code, result.Body.String())
		}
	}
	checkPublish()
	if msg := await(ch, "diagnostics/test", `"test":true`); msg.Qos() != 1 {
		t.Fatal("expected QoS 1")
	}
	late := reader()
	testMessages := subscribe(late, "diagnostics/test")
	checkPublish()
	if await(testMessages, "diagnostics/test", `"test":true`).Retained() {
		t.Fatal("late subscriber received retained diagnostic")
	}
	late.Disconnect(0)
	if err := setSetting(ctx, a.db, a.recoveryPolicyKey(), "invalid"); err != nil {
		t.Fatal(err)
	}
	if err := insertSample(ctx, a.db, Sample{CreatedAt: time.Now(), ProbeType: "dns", Target: "pihole", DurationMS: 71, Success: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec(`INSERT INTO mqtt_outbox(topic,data) VALUES('events/incidents','{}'),('events/invalid','broken')`); err != nil {
		t.Fatal(err)
	}
	if err := openIncident(ctx, a.db, Sample{CreatedAt: time.Now(), Target: "isolation", Severity: Warning}); err != nil {
		t.Fatal(err)
	}
	isolation := subscribe(subscriber, "state/plugins/router/recovery")
	await(isolation, "state/plugins/router/recovery", "unavailable")
	dns := subscribe(subscriber, "state/probes/dns/local-tcp")
	await(dns, "state/probes/dns/local-tcp", `"duration_ms":71`)
	await(ch, "events/incidents", "opened")
	delivery := subscribe(subscriber, "state/delivery")
	await(delivery, "state/delivery", `"rejected_total":2`)
	select {
	case m := <-availability:
		t.Fatalf("availability flapped: %s", m.Payload())
	default:
	}
	if _, err := a.db.Exec(`UPDATE incidents SET ended_at=started_at WHERE ended_at IS NULL`); err != nil {
		t.Fatal(err)
	}
	await(ch, "events/incidents", "closed")
	retained := subscribe(subscriber, "inventory")
	if !await(retained, "inventory", "state/probes/dns/local-udp").Retained() {
		t.Fatal("inventory not retained")
	}
	subscriber.Disconnect(0)
	docker("stop", "-t", "1", container)
	if err := configureMQTTStore(a.db, "other-site"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec(`INSERT INTO mqtt_outbox(topic,data) VALUES('events/other_site','{}')`); err != nil {
		t.Fatal(err)
	}
	if err := configureMQTTStore(a.db, c.destination()); err != nil {
		t.Fatal(err)
	}
	if err := openIncident(ctx, a.db, Sample{CreatedAt: time.Now(), Severity: Warning, Target: "local_dns"}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.db.Exec(`UPDATE incidents SET severity='error' WHERE ended_at IS NULL; UPDATE incidents SET ended_at=started_at WHERE ended_at IS NULL`); err != nil {
		t.Fatal(err)
	}
	// Restart the publisher while offline. No PUBACK, so all three transitions survive.
	cancel()
	<-done
	docker("start", container)
	subscriber = reader()
	defer subscriber.Disconnect(0)
	ch = subscribe(subscriber, "#")
	ctx2, stop := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() { defer close(ended); a.runMQTT(ctx2) }()
	defer func() { stop(); <-ended }()
	seen := map[string]bool{}
	for _, kind := range []string{"opened", "severity_changed", "closed"} {
		m := await(ch, "events/incidents", kind)
		var event struct {
			ID string `json:"event_id"`
		}
		if m.Retained() || json.Unmarshal(m.Payload(), &event) != nil || event.ID == "" || seen[event.ID] {
			t.Fatal("bad transition", string(m.Payload()))
		}
		seen[event.ID] = true
	}
	var held int
	if err := a.db.QueryRow(`SELECT COUNT(*) FROM mqtt_outbox WHERE destination='other-site'`).Scan(&held); err != nil || held != 1 {
		t.Fatalf("foreign destination consumed: count=%d, error=%v", held, err)
	}
	const temporaryAsset = "Temporary|https://example.invalid/private"
	if err := setSetting(ctx2, a.db, "asset_targets", temporaryAsset); err != nil {
		t.Fatal(err)
	}
	asset := "state/probes/assets/" + topicID("Temporary")
	original := string(await(ch, asset, "not_checked").Payload())
	if _, err := a.db.Exec(`CREATE TRIGGER mqtt_test_retained_delete BEFORE DELETE ON mqtt_retained
		BEGIN SELECT RAISE(FAIL,'interrupted'); END`); err != nil {
		t.Fatal(err)
	}
	if err := setSetting(ctx2, a.db, "asset_targets", ""); err != nil {
		t.Fatal(err)
	}
	if len(await(ch, asset, "").Payload()) != 0 {
		t.Fatal("removed asset was not cleared")
	}
	if err := setSetting(ctx2, a.db, "asset_targets", temporaryAsset); err != nil {
		t.Fatal(err)
	}
	await(ch, asset, original)
	fresh := reader()
	defer fresh.Disconnect(0)
	if !await(subscribe(fresh, asset), asset, original).Retained() {
		t.Fatal("restored asset was not retained")
	}
	if _, err := a.db.Exec(`DROP TRIGGER mqtt_test_retained_delete`); err != nil {
		t.Fatal(err)
	}
	// A duplicate client ID makes the broker terminate the publisher's socket without DISCONNECT.
	takeover := mqtt.NewClient(mqtt.NewClientOptions().AddBroker(c.broker).SetTLSConfig(c.tls).SetClientID("sw-" + topicID(c.prefix)).SetUsername(c.user).SetPassword(c.password).SetAutoReconnect(false))
	token := takeover.Connect()
	token.Wait()
	if token.Error() != nil {
		t.Fatal(token.Error())
	}
	await(ch, "availability", "offline")
	takeover.Disconnect(0)
	await(ch, "availability", "online")
	// Simulate failure after PUBACK but before the local acknowledgement commits.
	if _, err := a.db.Exec(`CREATE TRIGGER mqtt_test_ack BEFORE DELETE ON mqtt_outbox BEGIN SELECT RAISE(FAIL,'interrupted'); END;
		INSERT INTO mqtt_outbox(topic,data) VALUES('events/replay_test','{"marker":true}')`); err != nil {
		t.Fatal(err)
	}
	first := await(ch, "events/replay_test", "marker")
	second := await(ch, "events/replay_test", "marker")
	if _, err := a.db.Exec(`DROP TRIGGER mqtt_test_ack`); err != nil {
		t.Fatal(err)
	}
	if string(first.Payload()) != string(second.Payload()) {
		t.Fatal("event identity changed on retry")
	}
	stop()
	<-ended
	await(ch, "availability", "offline")
	// Reconcile the same destination after disabling optional telemetry.
	a.cfg.Diagnostics.MQTT, a.cfg.Diagnostics.PublicTCP = false, false
	publisher := reader()
	defer publisher.Disconnect(0)
	removed := make(map[string]bool)
	for _, topic := range []string{"state/diagnostics/tcp", "state/plugins/router/wan", "state/probes/dns/public-tcp"} {
		removed[c.prefix+"/"+topic] = true
	}
	if err := a.syncMQTT(t.Context(), publisher, c.destination(), map[string][]byte{}, &mqttWindow{}); err != nil {
		t.Fatal(err)
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for len(removed) != 0 {
		select {
		case m := <-ch:
			if len(m.Payload()) == 0 && m.Qos() == 1 {
				delete(removed, m.Topic())
			}
		case <-timer.C:
			t.Fatalf("missing retained tombstones: %v", removed)
		}
	}
	inventory := await(subscribe(fresh, "inventory"), "inventory", "state/network")
	for _, topic := range []string{"state/diagnostics/tcp", "state/plugins/router/wan", "state/probes/dns/public-tcp"} {
		if strings.Contains(string(inventory.Payload()), topic) {
			t.Fatalf("removed topic still advertised: %s", topic)
		}
	}
}
