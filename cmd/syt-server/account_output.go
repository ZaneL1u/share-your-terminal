package main

import (
	"github.com/ZaneL1u/share-your-terminal/internal/cli"
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"os"
	"path/filepath"
)

func checkOutput(path string) error {
	if controller.CheckDirectory(filepath.Dir(path)) != nil {
		return cli.ErrInternal
	}
	if _, e := os.Lstat(path); !os.IsNotExist(e) {
		return cli.ErrInternal
	}
	return nil
}
