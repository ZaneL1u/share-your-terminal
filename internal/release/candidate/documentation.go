package candidate

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

const vitepressNoticePath = "docs/release/licenses/vitepress-2.0.0-alpha.20-notices.txt"
const vitepressNoticeSHA256 = "4171943ecd0a57260ad1db426375d2cd395df0c3799c413d006658c9cc7b330c"

// DocumentationDependency records the conservative locked development closure.
// Installed tools are not thereby claimed to be present in a product runtime.
type DocumentationDependency struct {
	Path          string            `json:"lock_path"`
	Name          string            `json:"name"`
	Version       string            `json:"version"`
	Integrity     string            `json:"integrity"`
	License       string            `json:"declared_license"`
	Status        string            `json:"installed_status"`
	Notices       map[string]string `json:"notice_sha256"`
	NoticeSources map[string]string `json:"notice_sources"`
}
type DocumentationInventory struct {
	Schema              int                       `json:"schema_version"`
	Scope               string                    `json:"scope"`
	LockSHA256          string                    `json:"lock_sha256"`
	Dependencies        []DocumentationDependency `json:"dependencies"`
	NoticeTexts         map[string]string         `json:"notice_texts"`
	BundledNoticeSource string                    `json:"bundled_notice_source"`
	BundledNoticeSHA256 string                    `json:"bundled_notice_sha256"`
}
type npmLocked struct {
	Version   string `json:"version"`
	Integrity string `json:"integrity"`
	License   string `json:"license"`
	Optional  bool   `json:"optional"`
}

// InspectDocumentation inventories installed lock-matched package versions and
// actual notices, including nested bundled notices. The exact pinned VitePress
// upstream aggregate covers subsetted Inter fonts and mechanically bundled JS.
// The caller chooses a trusted installation explicitly; there is no discovery.
func InspectDocumentation(source, modules string) (DocumentationInventory, error) {
	r := DocumentationInventory{Schema: 1, Scope: "locked development closure; conservative notices for documentation bundle, not Go runtime dependencies", Dependencies: []DocumentationDependency{}, NoticeTexts: map[string]string{}, BundledNoticeSource: "https://github.com/vuejs/vitepress/blob/v2.0.0-alpha.20/THIRD-PARTY-NOTICES.md", BundledNoticeSHA256: vitepressNoticeSHA256}
	raw, e := ReadFile(filepath.Join(source, "package-lock.json"), 2<<20)
	if e != nil {
		marker, e := ReadFile(filepath.Join(source, "SYNTHETIC-RELEASE-FIXTURE"), 4096)
		if e != nil || string(marker) != "isolated synthetic release fixture; never production\n" {
			return r, errors.New("documentation dependency lock and installation required")
		}
		r.Scope = "isolated synthetic HTML; no npm documentation payload"
		r.LockSHA256 = Digest([]byte(r.Scope))
		r.BundledNoticeSource = "not-applicable-synthetic"
		r.BundledNoticeSHA256 = Digest([]byte(r.Scope))
		return r, nil
	}
	r.LockSHA256 = Digest(raw)
	var lock struct {
		LockfileVersion int                  `json:"lockfileVersion"`
		Packages        map[string]npmLocked `json:"packages"`
	}
	if jsonToolDecode(raw, &lock) != nil || lock.LockfileVersion != 3 || len(lock.Packages) < 2 || len(lock.Packages) > 2048 || !filepath.IsAbs(modules) {
		return r, rejected
	}
	bundled, e := ReadFile(filepath.Join(source, vitepressNoticePath), 1<<20)
	if e != nil || Digest(bundled) != vitepressNoticeSHA256 {
		return r, errors.New("exact pinned bundled font/code legal notice required")
	}
	r.NoticeTexts["vitepress@2.0.0-alpha.20/bundled-third-party-notices"] = string(bundled)
	total := int64(len(bundled))
	seenVitepress := false
	for _, path := range keys(lock.Packages) {
		if path == "" {
			continue
		}
		if !safeRelative(path) || !strings.HasPrefix(path, "node_modules/") {
			return r, rejected
		}
		p := lock.Packages[path]
		if p.Version == "" {
			return r, rejected
		}
		name := path[strings.LastIndex(path, "node_modules/")+len("node_modules/"):]
		relative := strings.TrimPrefix(path, "node_modules/")
		directory := filepath.Join(modules, filepath.FromSlash(relative))
		c := DocumentationDependency{Path: path, Name: name, Version: p.Version, Integrity: p.Integrity, License: p.License, Status: "installed", Notices: map[string]string{}, NoticeSources: map[string]string{}}
		manifest, e := ReadFile(filepath.Join(directory, "package.json"), 1<<20)
		if e != nil {
			if p.Optional {
				c.Status = "not-installed-platform-optional"
				r.Dependencies = append(r.Dependencies, c)
				continue
			}
			return r, errors.New("locked documentation dependency missing; run pinned npm ci")
		}
		var installed struct{ Name, Version string }
		if jsonToolDecode(manifest, &installed) != nil || installed.Name != name || installed.Version != p.Version {
			return r, errors.New("installed documentation dependency differs from lock")
		}
		if name == "vitepress" {
			if p.Version != "2.0.0-alpha.20" {
				return r, errors.New("bundled notices require exact reviewed VitePress version")
			}
			seenVitepress = true
		}
		visited := 0
		e = filepath.WalkDir(directory, func(filename string, d os.DirEntry, e error) error {
			if e != nil {
				return e
			}
			rel, e := filepath.Rel(directory, filename)
			if e != nil {
				return e
			}
			if d.IsDir() {
				if rel != "." && (d.Name() == "node_modules" || d.Name() == ".git") {
					return filepath.SkipDir
				}
				return nil
			}
			visited++
			if visited > 30000 {
				return rejected
			}
			if !legalNoticeName(d.Name()) {
				return nil
			}
			notice, e := ReadFile(filename, 1<<20)
			if e != nil {
				return e
			}
			total += int64(len(notice))
			if total > 12<<20 || len(r.NoticeTexts) > 4096 {
				return rejected
			}
			key := name + "@" + p.Version + "/" + filepath.ToSlash(rel)
			c.Notices[key] = Digest(notice)
			r.NoticeTexts[key] = string(notice)
			return nil
		})
		if e != nil {
			return r, e
		}
		if len(c.Notices) == 0 {
			if e := addPinnedNotices(source, name, p, &c, &r, &total); e != nil {
				return r, e
			}
		}
		r.Dependencies = append(r.Dependencies, c)
	}
	if !seenVitepress {
		return r, errors.New("locked VitePress documentation component missing")
	}
	return r, nil
}
func legalNoticeName(name string) bool {
	low := strings.ToLower(name)
	for _, stem := range []string{"license", "licence", "notice", "third-party-notices", "third_party_notices", "copyright"} {
		if low == stem || strings.HasPrefix(low, stem+".") || strings.HasPrefix(low, stem+"-") {
			if strings.HasSuffix(low, ".js") || strings.HasSuffix(low, ".ts") || strings.HasSuffix(low, ".map") {
				return false
			}
			return true
		}
	}
	return false
}

// These fallbacks cover exact reviewed npm archives which omit legal files.
// Package version, npm integrity, declared license and upstream bytes all bind
// the exception; no branch-head download or generic MIT substitution occurs.
type pinnedNotice struct{ File, Source, SHA256 string }
type pinnedPackageNotice struct {
	Integrity, License string
	Notices            []pinnedNotice
}

var pinnedDocumentationNotices = map[string]pinnedPackageNotice{
	"@docsearch/css@4.7.1":                  {"sha512-AsMPnbNmVLDNjhtgfq4ZRskNvWR8vuK6riEegHp3kjBFtxbmTWPzZ5s1FJ04SGr2D0ZXglueUNISsV2sDgV6Jw==", "MIT", []pinnedNotice{{"docsearch-4.7.1-LICENSE.txt", "https://github.com/algolia/docsearch/blob/v4.7.1/LICENSE", "1e605499213e06118cc81abc00b32bbb33ead185d9b0e190f2662588e8806f02"}}},
	"@docsearch/js@4.7.1":                   {"sha512-3FWRs18TuemPlLP5NeQG3+aYarmp3gTGnYLnZTLVlTnbFLWAgHafxUdFDWqtsqyvsbCMAeHyzwrX6MG6BuZfZA==", "MIT", []pinnedNotice{{"docsearch-4.7.1-LICENSE.txt", "https://github.com/algolia/docsearch/blob/v4.7.1/LICENSE", "1e605499213e06118cc81abc00b32bbb33ead185d9b0e190f2662588e8806f02"}}},
	"@docsearch/sidepanel-js@4.7.1":         {"sha512-uyOKbC6rjHCZBVbLCSZVb1NDWzjbD27WqxTuRYnkTW717laEj2dX+W8Ho1fNHSyG4dqssIlPWlXdg+McGxxxxg==", "MIT", []pinnedNotice{{"docsearch-4.7.1-LICENSE.txt", "https://github.com/algolia/docsearch/blob/v4.7.1/LICENSE", "1e605499213e06118cc81abc00b32bbb33ead185d9b0e190f2662588e8806f02"}}},
	"@iconify-json/simple-icons@1.2.100":    {"sha512-536pN2RCEQyy5bYwzayrs4e9egr8cmtVcbdSHLaQl/ULUsihzn1eZ0+Hhn50zgz9cbEotiynKsKQSEjFJ7qKmw==", "CC0-1.0", []pinnedNotice{{"simple-icons-16.35.0-LICENSE.txt", "https://github.com/simple-icons/simple-icons/blob/16.35.0/LICENSE.md", "9046848b63a5c92bff14e4accca80bd987e0623b74adf9226ce5198d312b79d5"}}},
	"@rolldown/binding-darwin-arm64@1.2.14": {"sha512-lTQOzHuBIooh3jIr5XINQkjPGEuGy+Dsy0meXDr6Sjty0b99kYgGh4uBC/8mJX1T0kC8d6S0aPP1Y+bHkh6aBw==", "MIT", []pinnedNotice{{"rolldown-1.2.14-LICENSE.txt", "https://github.com/rolldown/rolldown/blob/v1.2.14/LICENSE", "23ecfff35a5a2e80d92142f75228912c3b1abc4b5a8337a821ff4397e2f9f734"}, {"rolldown-1.2.14-THIRD-PARTY-LICENSE.txt", "https://github.com/rolldown/rolldown/blob/v1.2.14/THIRD-PARTY-LICENSE", "a877291d800ed43692f3f9ae09d8e01cc6f7293ad39d43896059c188ffbb8b7c"}}},
}

func addPinnedNotices(source, name string, locked npmLocked, component *DocumentationDependency, inventory *DocumentationInventory, total *int64) error {
	mapping, ok := pinnedDocumentationNotices[name+"@"+locked.Version]
	if !ok || mapping.Integrity != locked.Integrity || mapping.License != locked.License {
		return errors.New("installed documentation package has no redistributable notice or exact pinned mapping")
	}
	for _, notice := range mapping.Notices {
		raw, err := ReadFile(filepath.Join(source, "docs/release/licenses", notice.File), 1<<20)
		if err != nil || Digest(raw) != notice.SHA256 {
			return errors.New("pinned upstream legal notice missing or changed")
		}
		*total += int64(len(raw))
		if *total > 12<<20 || len(inventory.NoticeTexts) > 4096 {
			return rejected
		}
		key := name + "@" + locked.Version + "/upstream/" + notice.File
		component.Notices[key] = notice.SHA256
		component.NoticeSources[key] = notice.Source
		inventory.NoticeTexts[key] = string(raw)
	}
	return nil
}
