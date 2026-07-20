package main

import (
	"errors"
	"os/exec"
)

func startCoordinated(_ *exec.Cmd) (func() error, func() error, error) {
	return nil, nil, errors.New("two-host coordinator requires the authorized macOS host")
}
