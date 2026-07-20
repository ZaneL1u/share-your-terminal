//go:build !windows

package main

func noReparse(_ string) bool { return true }
