package result

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// CheckJSON rejects duplicate/case-aliased object keys, excessive nesting and
// trailing material before the caller's typed unknown-field decode. It is shared
// by canonical envelopes and native source-bound reports.
func CheckJSON(raw []byte) error {
	bad := errors.New("invalid evidence JSON")
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value func(int) error
	value = func(depth int) error {
		if depth > 32 {
			return bad
		}
		token, e := decoder.Token()
		if e != nil {
			return bad
		}
		delimiter, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delimiter {
		case '{':
			seen := map[string]bool{}
			for decoder.More() {
				token, e := decoder.Token()
				key, ok := token.(string)
				if e != nil || !ok {
					return bad
				}
				key = strings.ToLower(key)
				if seen[key] {
					return bad
				}
				seen[key] = true
				if value(depth+1) != nil {
					return bad
				}
			}
			token, e = decoder.Token()
			if e != nil || token != json.Delim('}') {
				return bad
			}
		case '[':
			for decoder.More() {
				if value(depth+1) != nil {
					return bad
				}
			}
			token, e = decoder.Token()
			if e != nil || token != json.Delim(']') {
				return bad
			}
		default:
			return bad
		}
		return nil
	}
	if value(0) != nil {
		return bad
	}
	if _, e := decoder.Token(); e != io.EOF {
		return bad
	}
	return nil
}
