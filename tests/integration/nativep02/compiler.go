package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
)

// raceEnvironment preserves the host's already configured compiler without
// admitting ambient workspace/overlay/build flags into candidate verification.
// Compiler paths stay transient and never enter reports or command records.
func raceEnvironment(ctx context.Context, root, bin string) ([]string, error) {
	queryEnv := environment("GOENV=" + os.Getenv("GOENV"))
	raw, err := command(ctx, root, queryEnv, "go", "env", "-json", "CC", "CXX")
	if err != nil {
		return nil, nativeCommandError("native race compiler discovery failed", raw, err)
	}
	return raceEnvironmentFromJSON(raw, bin)
}

func raceEnvironmentFromJSON(raw []byte, bin string) ([]string, error) {
	var compiler struct{ CC, CXX string }
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&compiler) != nil {
		return nil, errors.New("native race compiler configuration invalid")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, errors.New("native race compiler configuration invalid")
	}
	for _, value := range []string{compiler.CC, compiler.CXX} {
		if value == "" || len(value) > 4096 || strings.ContainsAny(value, "\x00\r\n") {
			return nil, errors.New("native race compiler configuration invalid")
		}
	}
	return environment("CGO_ENABLED=1", "CC="+compiler.CC, "CXX="+compiler.CXX, "SYT_NATIVE_BIN_DIR="+bin), nil
}
