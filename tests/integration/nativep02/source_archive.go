package main

import (
	"archive/zip"
	"io"
	"os"
)

func ensureSourceArchive(root, path string, m manifest) error {
	if _, e := os.Lstat(path); os.IsNotExist(e) {
		return sourceZip(root, path, m)
	}
	return verifySourceArchive(path, m)
}
func verifySourceArchive(path string, m manifest) error {
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Size() > 64<<20 || !noReparse(path) {
		return errEvidence
	}
	archive, e := zip.OpenReader(path)
	if e != nil {
		return errEvidence
	}
	defer archive.Close()
	if len(archive.File) != len(m.Files) {
		return errEvidence
	}
	for j, file := range archive.File {
		expected := m.Files[j]
		if file.Name != expected.Path || !safeRelative(file.Name) || file.UncompressedSize64 > 16<<20 {
			return errEvidence
		}
		reader, e := file.Open()
		if e != nil {
			return errEvidence
		}
		raw, e := io.ReadAll(io.LimitReader(reader, 16<<20+1))
		closeErr := reader.Close()
		if e != nil || closeErr != nil || len(raw) > 16<<20 || digest(raw) != expected.SHA256 {
			return errEvidence
		}
	}
	return nil
}

func sourceArchivePath(output string, m manifest) string {
	return output + ".sources-" + digest(manifestBytes(m)) + ".zip"
}
