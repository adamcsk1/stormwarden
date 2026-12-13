package app

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
)

type mqttConfig struct {
	broker, user, password, prefix string
	tls                            *tls.Config
}

func (c mqttConfig) destination() string {
	if c.broker == "" {
		return ""
	}
	return topicID(c.broker + "\x00" + c.prefix)
}

func loadMQTTConfig() (mqttConfig, error) {
	c := mqttConfig{broker: os.Getenv("MQTT_BROKER"), user: os.Getenv("MQTT_USER"), password: os.Getenv("MQTT_PASSWORD"), prefix: os.Getenv("MQTT_TOPIC_PREFIX")}
	ca := os.Getenv("MQTT_CA_FILE")
	if c.broker == "" {
		if c.user != "" || c.password != "" || c.prefix != "" || ca != "" {
			return c, errors.New("MQTT settings require MQTT_BROKER")
		}
		return c, nil
	}
	u, err := url.Parse(c.broker)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.ContainsAny(c.broker, "?#") || u.Path != "" || (u.Scheme != "ssl" && u.Scheme != "tcp") {
		return c, errors.New("MQTT_BROKER must be tcp://host:port or ssl://host:port")
	}
	_, portText, err := net.SplitHostPort(u.Host)
	if err != nil {
		return c, errors.New("MQTT_BROKER requires host:port (bracket IPv6 addresses)")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return c, errors.New("MQTT_BROKER requires a valid explicit port")
	}
	if c.password != "" && c.user == "" {
		return c, errors.New("MQTT_PASSWORD requires MQTT_USER")
	}
	if len(c.user) > 65535 || !utf8.ValidString(c.user) || strings.ContainsRune(c.user, 0) || len(c.password) > 65535 {
		return c, errors.New("invalid MQTT credentials")
	}
	if c.prefix == "" {
		c.prefix = "stormwarden"
	}
	if !utf8.ValidString(c.prefix) || len(c.prefix) > 1024 || strings.ContainsAny(c.prefix, "#+\x00") || strings.Contains("/"+c.prefix+"/", "//") || strings.HasPrefix(c.prefix, "$") {
		return c, errors.New("invalid MQTT_TOPIC_PREFIX")
	}
	if u.Scheme == "ssl" {
		c.tls = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	if ca != "" {
		if c.tls == nil {
			return c, errors.New("MQTT_CA_FILE requires ssl transport")
		}
		pem, err := os.ReadFile(ca)
		if err != nil {
			return c, err
		}
		c.tls.RootCAs = x509.NewCertPool()
		if !c.tls.RootCAs.AppendCertsFromPEM(pem) {
			return c, errors.New("invalid MQTT_CA_FILE")
		}
	}
	return c, nil
}
