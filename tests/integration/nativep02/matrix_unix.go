//go:build !windows

package main

import (
	"github.com/ZaneL1u/share-your-terminal/internal/controller"
	"os"
	"strconv"
)

func numericUser() string                          { return strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid()) }
func controllerPrivateDirectory(path string) error { return controller.PrivateDirectory(path) }
func privilegeDescription() string {
	return "effective_uid=" + strconv.Itoa(os.Geteuid()) + ";effective_gid=" + strconv.Itoa(os.Getegid())
}
