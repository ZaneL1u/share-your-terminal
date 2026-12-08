package hostedci

import "testing"

func TestWithoutSkipsOnlyDeclaredCapabilities(t *testing.T) {
	t.Setenv(Env, "")
	ran := false
	t.Run("undeclared", func(t *testing.T) { Without(t, LinuxDocker); ran = true })
	if !ran {
		t.Fatal("an undeclared capability must not skip")
	}
	t.Setenv(Env, " clean-path , linux-docker")
	ran = false
	skipped := t.Run("declared", func(t *testing.T) { Without(t, LinuxDocker); ran = true })
	if ran || !skipped {
		t.Fatal("a declared capability must skip before the test body")
	}
	t.Setenv(Env, "linux-docker-extra")
	ran = false
	t.Run("exact-name", func(t *testing.T) { Without(t, LinuxDocker); ran = true })
	if !ran {
		t.Fatal("only exact names may match")
	}
}
