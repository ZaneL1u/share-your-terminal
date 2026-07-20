package candidate

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	model "github.com/ZaneL1u/share-your-terminal/tools/checktests/result"
)

type slotOwner struct {
	Schema      int    `json:"schema_version"`
	OwnerSHA256 string `json:"owner_sha256"`
	SlotSHA256  string `json:"slot_sha256"`
}

func lockSlot(c PreparationContext) (func(), error) {
	if len(c.OwnerToken) < 32 || len(c.OwnerToken) > 128 || (c.ExpectedPriorSlotSHA256 != "absent" && len(c.ExpectedPriorSlotSHA256) != 64) {
		return nil, rejected
	}
	lock := c.HandoffPath + ".lock"
	if e := controller.PrivateDirectory(lock); e != nil {
		return nil, errors.New("candidate handoff context locked or foreign")
	}
	unlock := func() { os.Remove(lock) }
	ownerPath := c.HandoffPath + ".owner.json"
	slot, e := os.Lstat(c.HandoffPath)
	exists := e == nil
	if e != nil && !os.IsNotExist(e) {
		unlock()
		return nil, e
	}
	if exists {
		if !slot.Mode().IsRegular() || slot.Mode()&os.ModeSymlink != 0 {
			unlock()
			return nil, rejected
		}
		f, e := controller.OpenPrivateInput(c.HandoffPath)
		if e != nil {
			unlock()
			return nil, e
		}
		f.Close()
	}
	raw, e := ReadFile(ownerPath, 4096)
	if e == nil {
		f, e := controller.OpenPrivateInput(ownerPath)
		if e != nil {
			unlock()
			return nil, e
		}
		f.Close()
		var owner slotOwner
		if model.DecodeP08Evidence(raw, &owner) != nil || owner.Schema != 1 || owner.OwnerSHA256 != Digest([]byte(c.OwnerToken)) || !exists {
			unlock()
			return nil, rejected
		}
		current, e := ReadFile(c.HandoffPath, 128<<10)
		if e != nil || Digest(current) != owner.SlotSHA256 {
			unlock()
			return nil, rejected
		}
	} else {
		if _, e := os.Lstat(ownerPath); !os.IsNotExist(e) {
			unlock()
			return nil, rejected
		}
		if c.ExpectedPriorSlotSHA256 == "absent" {
			if exists {
				unlock()
				return nil, errors.New("foreign handoff slot exists")
			}
		} else {
			if !exists {
				unlock()
				return nil, rejected
			}
			current, e := ReadFile(c.HandoffPath, 128<<10)
			if e != nil || Digest(current) != c.ExpectedPriorSlotSHA256 {
				unlock()
				return nil, rejected
			}
		}
	}
	return unlock, nil
}
func replaceSlot(c PreparationContext, raw []byte) error {
	if len(raw) > 128<<10 {
		return rejected
	}
	temp := filepath.Join(filepath.Dir(c.HandoffPath), ".handoff-"+randomID())
	if e := writeNew(temp, raw); e != nil {
		return e
	}
	if e := os.Rename(temp, c.HandoffPath); e != nil {
		return e
	}
	owner := slotOwner{1, Digest([]byte(c.OwnerToken)), Digest(raw)}
	bytes, e := json.Marshal(owner)
	if e != nil {
		return e
	}
	temp = filepath.Join(filepath.Dir(c.HandoffPath), ".owner-"+randomID())
	if e = writeNew(temp, bytes); e != nil {
		return e
	}
	return os.Rename(temp, c.HandoffPath+".owner.json")
}
func selectedMatches(c PreparationContext, dir, mode string) bool {
	return c.Mode == mode && (mode == "isolated-fixture" || strings.TrimSuffix(c.CandidateDirectory, "/") == strings.TrimSuffix(dir, "/"))
}
