package process

import (
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestLaunchEnvironmentExplicitPolicy(t *testing.T) {
	inherited := []string{"PSModulePath=inherited", "PATH=unrelated", "TARGET_VALUE=keep"}
	for _, tc := range []struct {
		name, shell string
		base, want  []string
	}{
		{"explicit-environment", "", []string{"PSModulePath=caller", "OTHER=value"}, []string{"PSModulePath=caller", "OTHER=value"}},
		{"explicit-empty-environment", "", []string{}, []string{}},
		{"explicit-shell", "caller-shell", nil, inherited},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := append([]string(nil), inherited...)
			got := launchEnvironment(tc.base, inherited, tc.shell)
			if !reflect.DeepEqual(got, tc.want) || got == nil {
				t.Fatal("explicit environment/shell changed", got)
			}
			if !reflect.DeepEqual(inherited, before) {
				t.Fatal("parent environment mutated")
			}
			if len(got) > 0 {
				got[0] = "child-mutated"
				if !reflect.DeepEqual(inherited, before) {
					t.Fatal("child aliases parent")
				}
				if tc.base != nil && tc.base[0] == "child-mutated" {
					t.Fatal("child aliases explicit caller")
				}
			}
		})
	}
}
func TestLaunchEnvironmentDefaultAndRequest(t *testing.T) {
	inherited := []string{"PSModulePath=inherited", "PATH=original", "VALUE=parent"}
	before := append([]string(nil), inherited...)
	got := launchEnvironment(nil, inherited, "")
	want := inherited
	if runtime.GOOS == "windows" {
		want = inherited[1:]
	}
	if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(inherited, before) {
		t.Fatal("default launch copy policy", got)
	}
	merged := processEnvironment(got, []string{"PSModulePath=request", "VALUE=request"})
	values := map[string]string{}
	for _, entry := range merged {
		k, v, _ := strings.Cut(entry, "=")
		if runtime.GOOS == "windows" {
			k = strings.ToUpper(k)
		}
		values[k] = v
	}
	module, value := values["PSModulePath"], values["VALUE"]
	if runtime.GOOS == "windows" {
		module = values["PSMODULEPATH"]
	}
	if module != "request" || value != "request" || values["PATH"] != "original" {
		t.Fatal("request precedence lost")
	}
}
func TestLaunchEnvironmentUnixUnchanged(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	}
	inherited := []string{"PSModulePath=custom", "psmodulepath=lower", "FOO=upper", "foo=lower"}
	got := launchEnvironment(nil, inherited, "")
	if !reflect.DeepEqual(got, inherited) {
		t.Fatal("Unix launch changed")
	}
	got = processEnvironment(got, []string{"FOO=request"})
	want := []string{"FOO=request", "PSModulePath=custom", "foo=lower", "psmodulepath=lower"}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("Unix case-sensitive precedence changed", got)
	}
}

func TestNewSnapshotsExplicitEmptyEnvironment(t *testing.T) {
	o := testOptions(t, nil)
	o.Environment = []string{}
	r, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	if r.options.Environment == nil || len(r.options.Environment) != 0 {
		t.Fatal("explicit empty environment became inheritance")
	}
	o.Environment = []string{"PSModulePath=caller", "OTHER=value"}
	r, e = New(o)
	if e != nil {
		t.Fatal(e)
	}
	o.Environment[0] = "mutated"
	if !reflect.DeepEqual(r.options.Environment, []string{"PSModulePath=caller", "OTHER=value"}) {
		t.Fatal("constructor changed or aliases explicit caller environment")
	}
}
