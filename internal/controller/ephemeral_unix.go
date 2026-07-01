//go:build !windows

package controller

import "os"

func pinEphemeral(root *os.Root, _ string) (*os.File, error) { return root.Open("command") }
