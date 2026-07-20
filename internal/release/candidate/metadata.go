package candidate

import (
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"strings"

	model "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

// DecodeBuildRecord bounds the larger owned build inventory separately from the
// accepted 128KiB P08Handoff transport. Every owned/nested field remains required.
func DecodeBuildRecord(raw []byte, out *BuildRecord) error { return decodeMetadata(raw, out, 2<<20) }

// DecodeSigningProof supports bounded raw native tool bytes/DER in this owned
// wrapper; the nested shared P08 sidecar has its unchanged closed schema.
func DecodeSigningProof(raw []byte, out *SigningProof) error { return decodeMetadata(raw, out, 16<<20) }
func decodeMetadata(raw []byte, out any, max int) error {
	if len(raw) == 0 || len(raw) > max || model.CheckJSON(raw) != nil || !metadataShape(raw, reflect.TypeOf(out).Elem()) {
		return rejected
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil || d.Decode(new(any)) != io.EOF {
		return rejected
	}
	return nil
}

// metadataShape is a developer-tool schema check, not a runtime serialization
// framework. Native raw []byte fields use JSON base64 and may be null when the
// platform does not produce that proof kind; their semantic validators decide.
func metadataShape(raw []byte, typ reflect.Type) bool {
	if typ.Kind() == reflect.Slice && typ.Elem().Kind() == reflect.Uint8 {
		var b []byte
		return json.Unmarshal(raw, &b) == nil
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return false
	}
	switch typ.Kind() {
	case reflect.Struct:
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil || len(fields) != typ.NumField() {
			return false
		}
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "" {
				name = f.Name
			}
			value, ok := fields[name]
			if !ok || !metadataShape(value, f.Type) {
				return false
			}
		}
	case reflect.Map:
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil {
			return false
		}
		for _, v := range fields {
			if !metadataShape(v, typ.Elem()) {
				return false
			}
		}
	case reflect.Slice:
		var values []json.RawMessage
		if json.Unmarshal(raw, &values) != nil {
			return false
		}
		for _, v := range values {
			if !metadataShape(v, typ.Elem()) {
				return false
			}
		}
	}
	return true
}
