package candidate

import (
	"bytes"
	"encoding/json"
	model "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
	"io"
)

func jsonToolDecode(raw []byte, out any) error {
	if model.CheckJSON(raw) != nil {
		return rejected
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if e := d.Decode(out); e != nil {
		return e
	}
	if d.Decode(new(any)) != io.EOF {
		return rejected
	}
	return nil
}
