package main

import "golang.org/x/sys/windows"

func noReparse(path string) bool {
	p, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return false
	}
	attrs, e := windows.GetFileAttributes(p)
	return e == nil && attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0
}
