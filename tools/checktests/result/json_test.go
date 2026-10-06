package result

import "testing"

func TestEvidenceJSONDuplicatesAndTruncation(t *testing.T) {
	for _, raw := range []string{`{"phase":"P04","phase":"P03"}`, `{"phase":"P04","Phase":"P04"}`, `{"cases":{"pkg":["root"],"pkg":[]}}`, `{"a":1}{"b":2}`, `{"a":`, `{"a":[1,2}`} {
		if CheckJSON([]byte(raw)) == nil {
			t.Fatal("invalid JSON accepted")
		}
	}
	if CheckJSON([]byte(`{"phase":"P04","cases":{"pkg":["root"]}}`)) != nil {
		t.Fatal("valid JSON")
	}
}
