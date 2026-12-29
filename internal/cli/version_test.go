package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestP08LinkedVersion(t *testing.T) {
	for _, tc := range []struct {
		linked, want string
		ok           bool
	}{
		{"", "dev", true},
		{"1.2.3", "1.2.3", true},
		{"0.1.0-private.6", "0.1.0-private.6", true},
		{"1.0.0-rc.1", "1.0.0-rc.1", true},
		{"dev", "", false},
		{"v1.2.3", "", false},
		{"1.2", "", false},
		{"1.2.3-Private", "", false},
		{"1.2.3-a..b", "", false},
		{"1.2.3 extra", "", false},
		{"1.2.3\n", "", false},
		{"1.2.3-" + strings.Repeat("a", 128), "", false},
	} {
		got, ok := linkedVersion(tc.linked)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("linkedVersion(%q) = %q, %t", tc.linked, got, ok)
		}
	}
}

func TestP08ExecuteVersion(t *testing.T) {
	saved := buildVersion
	t.Cleanup(func() { buildVersion = saved })
	for _, tc := range []struct {
		linked string
		want   map[Program]string
	}{
		{"", map[Program]string{Client: "share-your-terminal dev\n", Server: "share-your-terminal-server dev\n"}},
		{"0.1.0-private.6", map[Program]string{Client: "share-your-terminal 0.1.0-private.6\n", Server: "share-your-terminal-server 0.1.0-private.6\n"}},
	} {
		buildVersion = tc.linked
		for program, want := range tc.want {
			var out bytes.Buffer
			if err := Execute(program, Options{Command: Version}, &out); err != nil || out.String() != want {
				t.Fatalf("%s %q: %q, %v", program, tc.linked, out.String(), err)
			}
		}
	}
	buildVersion = "not a version"
	var out bytes.Buffer
	if err := Execute(Client, Options{Command: Version}, &out); !errors.Is(err, ErrInternal) || out.Len() != 0 {
		t.Fatal("malformed linked version printed")
	}
}
