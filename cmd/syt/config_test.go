package main

import (
	"bytes"
	"testing"
)

func TestP01ConfigurationValidation(t *testing.T) {
	for _, args := range [][]string{{"host", "--lang", "invalid"}, {"host", "--download-mode", "unsafe"}} {
		var out, err bytes.Buffer
		if code := run(args, &out, &err); code != 2 || out.Len() != 0 || err.String() != "share-your-terminal: INVALID_CONFIG: invalid configuration\n" {
			t.Fatal("invalid config accepted")
		}
	}
	t.Setenv("SYT_LANG", "")
	var out, err bytes.Buffer
	if code := run([]string{"host"}, &out, &err); code != 2 {
		t.Fatal("empty environment ignored")
	}
}
