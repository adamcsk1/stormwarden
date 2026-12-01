package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCarrierNetworkAndRecoveryAgree(t *testing.T) {
	for _, tc := range []struct {
		name, fields, network string
	}{
		{"reported NSA without carriers", `"conntype":"5G (NSA)"`, "Unknown"},
		{"reported LTE without carriers", `"conntype":"4G (LTE)"`, "Unknown"},
		{"reported SA without carriers", `"conntype":"5G (SA)"`, "Unknown"},
		{"reported 3G without carriers", `"conntype":"3G (UMTS)"`, "Unknown"},
		{"NSA with LTE B3 only", `"conntype":"5G (NSA)","band":"LTE B3"`, "LTE"},
		{"LTE channel under NSA", `"conntype":"5G (NSA)","cell_info":[{"earfcn":1850,"nr-arfcn":"N/A"}]`, "LTE"},
		{"NSA with NR channel", `"conntype":"5G (NSA)","band":"LTE B3","cell_info":[{"earfcn":1850},{"nr-arfcn":427010}]`, "5G NR"},
		{"NR overrides reported LTE", `"conntype":"4G (LTE)","band":"LTE B3","cell_info":[{"nr_arfcn":"427010"}]`, "5G NR"},
		{"NR band", `"band":"n78"`, "5G NR"},
		{"NR band with label", `"band":"5G NR n28"`, "5G NR"},
		{"NR band with 5G label", `"band":"5G n78"`, "5G NR"},
		{"case and whitespace", `"band":"  lte  b3  ","ca_bands":"  nR   n78  "`, "5G NR"},
		{"separate NR band", `"band":"LTE B3","nr_band":"n78"`, "5G NR"},
		{"NR band alongside CA list", `"band":"LTE B3","ca_bands":"B7","nr_band":"n78"`, "5G NR"},
		{"NR secondary carrier", `"band":"LTE B3","ca_signal":[{"band":"NR N78"}]`, "5G NR"},
		{"cell band without channel", `"band":"LTE B3","cell_info":[{"band":"n78"}]`, "5G NR"},
		{"mixed aggregation", `"band":"B3","ca_bands":"B7,n78"`, "5G NR"},
		{"LTE secondary carrier", `"carriers":[{"band":"B7"}]`, "LTE"},
		{"secondary carrier separate NR band", `"carriers":[{"band":"LTE B3","nr_band":"n78"}]`, "5G NR"},
		{"top-level NR channel", `"nr_arfcn":627264`, "5G NR"},
		{"top-level LTE channel", `"earfcn":1850`, "LTE"},
		{"LTE channel zero", `"cell_info":[{"earfcn":0}]`, "LTE"},
		{"NR channel upper boundary", `"cell_info":[{"nr-arfcn":3279165}]`, "5G NR"},
		{"invalid channel before active NR", `"band":"LTE B3","cell_info":[{"nr-arfcn":0},{"nr-arfcn":"unknown"},{"nr-arfcn":427010}]`, "5G NR"},
		{"invalid channel before active LTE", `"cell_info":[{"earfcn":-1},{"earfcn":1850}]`, "LTE"},
		{"empty fields", `"band":"N/A","cell_info":[{"earfcn":"","nr-arfcn":"N/A"}]`, "Unknown"},
		{"invalid NR is not 5G", `"band":"B3","cell_info":[{"nr-arfcn":"unknown"}]`, "LTE"},
		{"NR zero", `"cell_info":[{"nr-arfcn":0}]`, "Unknown"},
		{"negative channel", `"cell_info":[{"earfcn":-1,"nr-arfcn":-1}]`, "Unknown"},
		{"out-of-range channels", `"cell_info":[{"earfcn":262144,"nr-arfcn":3279166}]`, "Unknown"},
		{"fractional channels", `"cell_info":[{"earfcn":1850.5,"nr-arfcn":427010.5}]`, "Unknown"},
		{"invalid bands", `"band":"banana","ca_bands":"N/A+N0+B0+N99999"`, "Unknown"},
		{"PCI is not carrier evidence", `"conntype":"5G (NSA)","pci":218,"cell_info":[{"pcid":315}]`, "Unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{"id":"1-1.4","active_sim":1,"data_conn_state":"Connected",` + tc.fields + `}`
			var modem any
			if err := json.Unmarshal([]byte(raw), &modem); err != nil {
				t.Fatal(err)
			}
			sample := parseModemStats(modem)
			if got := sample.CarrierNetwork(); got != tc.network {
				t.Fatalf("carrier network=%q want=%q sample=%+v", got, tc.network, sample)
			}
			status, err := parseRecoveryModemStatus([]byte(`{"success":true,"data":[` + raw + `]}`))
			if err != nil || !status.Safe || status.FiveG != (tc.network == "5G NR") || status.Fallback != (tc.network == "LTE") {
				t.Fatalf("recovery disagrees with carriers: %+v error=%v", status, err)
			}
		})
	}
}

func TestCarrierNetworkFragmentsPreserveReportedMode(t *testing.T) {
	a, _ := recoveryTestApp(t)
	var modem any
	_ = json.Unmarshal([]byte(`{"conntype":"5G (NSA)","band":"LTE B3","rsrp":-85}`), &modem)
	sample := parseModemStats(modem)
	sample.CreatedAt = time.Now()
	if err := insertModemSample(context.Background(), a.db, sample); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/ui/modem", "/ui/modem?compact=1"} {
		w := httptest.NewRecorder()
		a.modemFragment(w, httptest.NewRequest(http.MethodGet, path, nil))
		for _, want := range []string{"Observed carriers: LTE", "Router-reported mode: 5G (NSA)"} {
			if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), want) {
				t.Fatalf("%s missing %q: %d %s", path, want, w.Code, w.Body.String())
			}
		}
	}
	stored, err := latestModemSample(context.Background(), a.db)
	if err != nil || stored.NetworkType != "5G (NSA)" {
		t.Fatalf("lost router-reported mode: %+v %v", stored, err)
	}
}

func TestUnavailableBandsDoNotInflateCarrierCount(t *testing.T) {
	for _, tc := range []struct {
		name, raw, bands string
		count            int
	}{
		{"primary LTE only", `{"band":"LTE B3"}`, "LTE B3", 1},
		{"unavailable NR", `{"band":"LTE B3","nr_band":"N/A"}`, "LTE B3", 1},
		{"unavailable LTE", `{"band":"n78","lte_band":" n/a "}`, "n78", 1},
		{"primary unavailable", `{"band":"N/A","ca_bands":" B7 "}`, "B7", 1},
		{"list placeholders", `{"band":"B3","ca_bands":" N/A , B7 , n/a , "}`, "B3+B7", 2},
		{"nested placeholders", `{"band":"B3","carriers":[{"band":"N/A"},{"lte_band":" n/a "},{"band":"B7"}]}`, "B3+B7", 2},
		{"cell placeholders", `{"band":"B3","cell_info":[{"band":"N/A"}]}`, "B3", 1},
		{"all unavailable", `{"band":"N/A","lte_band":"N/A","nr_band":"N/A","ca_bands":"N/A, n/a"}`, "", 0},
		{"empty bands", `{"band":" ","nr_band":"","ca_bands":" , "}`, "", 0},
		{"explicit router count", `{"band":"B3","nr_band":"N/A","ca_count":3}`, "B3", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var modem any
			if err := json.Unmarshal([]byte(tc.raw), &modem); err != nil {
				t.Fatal(err)
			}
			sample := parseModemStats(modem)
			if sample.CABands != tc.bands || sample.CACount != tc.count || strings.EqualFold(sample.Band, "N/A") {
				t.Fatalf("bands=%q count=%d primary=%q; want bands=%q count=%d", sample.CABands, sample.CACount, sample.Band, tc.bands, tc.count)
			}
		})
	}
}
