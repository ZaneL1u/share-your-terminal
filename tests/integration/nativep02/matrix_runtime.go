package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func containerID(root, leaf string) (string, error) {
	path := filepath.Join(root, leaf)
	before, e := os.Lstat(path)
	if e != nil {
		return "", e
	}
	if !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || !noReparse(path) || before.Size() < 64 || before.Size() > 65 {
		return "", errEvidence
	}
	file, e := os.Open(path)
	if e != nil {
		return "", errEvidence
	}
	defer file.Close()
	opened, e := file.Stat()
	if e != nil || !os.SameFile(before, opened) {
		return "", errEvidence
	}
	raw, e := io.ReadAll(io.LimitReader(file, 66))
	if e != nil {
		return "", errEvidence
	}
	after, e := file.Stat()
	current, pathErr := os.Lstat(path)
	id := strings.TrimSuffix(string(raw), "\n")
	if e != nil || pathErr != nil || !os.SameFile(opened, current) || after.Size() != opened.Size() || !hexValue(id, 64) || strings.ToLower(id) != id {
		return "", errEvidence
	}
	return id, nil
}

func containerAbsent(raw []byte, e error, id string) bool {
	var exit *exec.ExitError
	return errors.As(e, &exit) && exit.ExitCode() == 1 && interruptedExit(e) == nil && strings.TrimSpace(string(raw)) == "Error response from daemon: No such container: "+id
}

func inspectContainer(ctx context.Context, id string) (bool, error) {
	raw, e := command(ctx, "", environment(), "docker", "container", "inspect", "--format", "{{.Id}}", id)
	if e == nil {
		if strings.TrimSpace(string(raw)) != id {
			return false, errEvidence
		}
		return true, nil
	}
	if containerAbsent(raw, e, id) {
		return false, nil
	}
	return false, nativeCommandError("owned container absence could not be verified", raw, e)
}

// Register before each attempted creation. CID files are written by the owned
// Docker client inside the original private runtime, never inferred from names.
// A name is queried only when creation supplied no CID; it is never deleted.
func ownedContainerCleanup(root, leaf, name string) func() error {
	dir, openErr := os.Open(root)
	var original os.FileInfo
	if openErr == nil {
		original, openErr = dir.Stat()
		openErr = errors.Join(openErr, dir.Close())
	}
	return func() error {
		current, e := os.Lstat(root)
		if openErr != nil || e != nil || !os.SameFile(original, current) || !noReparse(root) {
			return errors.New("owned container runtime identity changed")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		id, e := containerID(root, leaf)
		if os.IsNotExist(e) {
			raw, queryErr := command(ctx, "", environment(), "docker", "container", "inspect", "--format", "{{.Id}}", name)
			if containerAbsent(raw, queryErr, name) {
				return nil
			}
			return nativeCommandError("owned container creation identity unavailable; preserved", raw, queryErr)
		}
		if e != nil {
			return errors.New("owned container creation identity invalid; preserved")
		}
		exists, e := inspectContainer(ctx, id)
		if e != nil || !exists {
			return e
		}
		removed, removeErr := command(ctx, "", environment(), "docker", "rm", "-f", id)
		if removeErr != nil {
			// --rm may win between inspection and removal. Only the exact
			// absence error plus an independent absence check is successful.
			if containerAbsent(removed, removeErr, id) {
				present, checkErr := inspectContainer(ctx, id)
				if checkErr == nil && !present {
					return nil
				}
			}
			return nativeCommandError("owned container removal failed", removed, removeErr)
		}
		exists, e = inspectContainer(ctx, id)
		if e != nil {
			return e
		}
		if exists {
			return errors.New("owned container cleanup incomplete")
		}
		return nil
	}
}
