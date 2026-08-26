package relay

import (
	"io"
	"testing"

	"github.com/ZaneL1u/share-your-terminal/internal/config"
)

func TestHealthClosedAndClosedSchema(t *testing.T) {
	d := config.Defaults()
	s, server := testService(t, d)
	for _, path := range []string{"/health?private=1", "/health/", "/health%2f"} {
		response, e := server.Client().Get(server.URL + path)
		if e != nil {
			t.Fatal(e)
		}
		response.Body.Close()
		if response.StatusCode == 200 {
			t.Fatal("health alias accepted")
		}
	}
	s.Close()
	response, e := server.Client().Get(server.URL + "/health")
	if e != nil {
		t.Fatal(e)
	}
	b, e := io.ReadAll(response.Body)
	response.Body.Close()
	if e != nil || response.StatusCode != 503 || len(b) != 0 {
		t.Fatal("closed health leaks state")
	}
}
