package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
)

type teltonikaSIMCard struct {
	ID          string `json:"id"`
	Modem       string `json:"modem"`
	Position    string `json:"position"`
	Primary     string `json:"primary"`
	ESIMProfile string `json:"esim_profile"`
}

// Match both physical slots on one modem; never guess with eSIMs or duplicate profiles.
func parseSIMCards(raw []byte, modem string) ([2]teltonikaSIMCard, error) {
	var envelope struct {
		Success bool               `json:"success"`
		Data    []teltonikaSIMCard `json:"data"`
	}
	var cards [2]teltonikaSIMCard
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return cards, errors.New("invalid SIM configuration")
	}
	if !envelope.Success {
		return cards, errors.New("SIM configuration rejected")
	}
	for _, card := range envelope.Data {
		if card.Modem != modem {
			continue
		}
		if (card.Position != "1" && card.Position != "2") || card.ESIMProfile != "" || !validRecoveryModemID(card.ID) || (card.Primary != "0" && card.Primary != "1") {
			return cards, errors.New("unsupported SIM configuration")
		}
		i := int(card.Position[0] - '1')
		if cards[i].ID != "" {
			return cards, errors.New("ambiguous SIM configuration")
		}
		cards[i] = card
	}
	if cards[0].ID == "" || cards[1].ID == "" || cards[0].ID == cards[1].ID || cards[0].Primary == cards[1].Primary {
		return cards, errors.New("expected two physical SIM slots and one default")
	}
	return cards, nil
}

func (c *teltonikaClient) simCards(ctx context.Context, modem string) ([2]teltonikaSIMCard, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ensureSession(ctx); err != nil {
		return [2]teltonikaSIMCard{}, err
	}
	raw, err := c.do(ctx, http.MethodGet, "/api/sim_cards/config", nil, true)
	if isTeltonikaAuthErr(err) {
		c.session = ""
		if err = c.ensureSession(ctx); err == nil {
			raw, err = c.do(ctx, http.MethodGet, "/api/sim_cards/config", nil, true)
		}
	}
	if err != nil {
		return [2]teltonikaSIMCard{}, err
	}
	return parseSIMCards(raw, modem)
}

// Activation cycles the two physical slots; setting the default is a separate write.
func (c *teltonikaClient) selectSIM(ctx context.Context, card teltonikaSIMCard, activate bool) error {
	if !validRecoveryModemID(card.ID) || !validRecoveryModemID(card.Modem) || (card.Position != "1" && card.Position != "2") {
		return errors.New("invalid SIM target")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ensureSession(ctx); err != nil {
		return err
	}
	method, path, body := http.MethodPut, "/api/sim_cards/config/"+url.PathEscape(card.ID), []byte(`{"data":{"primary":"1"}}`)
	if activate {
		method, path, body = http.MethodPost, "/api/modems/"+url.PathEscape(card.Modem)+"/actions/switch_sim", nil
	}
	// Never replay a write, including after authentication or transport errors.
	raw, err := c.do(ctx, method, path, body, true)
	if err != nil {
		return err
	}
	var result struct {
		Success bool `json:"success"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return errors.New("invalid SIM switch response")
	}
	if !result.Success {
		return errors.New("SIM switch rejected")
	}
	return nil
}
