package platform

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCounterJSONPrecision(t *testing.T) {
	raw, e := json.Marshal(AdminSessionDTO{RXBytes: ^uint64(0), TXBytes: 1<<53 + 1})
	if e != nil {
		t.Fatal(e)
	}
	for _, want := range []string{`"rx_bytes":"18446744073709551615"`, `"tx_bytes":"9007199254740993"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatal("counter JSON loses precision")
		}
	}
}
