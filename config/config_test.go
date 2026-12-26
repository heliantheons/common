package config

import (
	"bytes"
	"strings"
	"sync"
	"testing"

	"github.com/spf13/viper"
)

func newTestCfg(t *testing.T, name, tomlContent string) *Cfg {
	t.Helper()
	v := viper.New()
	v.SetConfigType("toml")
	v.SetEnvPrefix(strings.ToUpper(name))
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_", "-", "_"))
	v.AutomaticEnv()
	if err := v.ReadConfig(bytes.NewBufferString(tomlContent)); err != nil {
		t.Fatalf("read initial toml: %v", err)
	}
	return &Cfg{
		Viper:    v,
		name:     name,
		snapshot: v.AllSettings(),
	}
}

func TestApplyOverlayPreservesEnvPrecedenceAndNotifies(t *testing.T) {
	t.Setenv("CHAOS_DB_URL", "postgres://secret-env")

	cfg := newTestCfg(t, "chaos", `
[log]
level = "info"

[db]
url = "postgres://local"
`)

	var (
		mu       sync.Mutex
		notified []Change
	)
	cfg.OnChange(func(changes []Change) {
		mu.Lock()
		notified = append(notified, changes...)
		mu.Unlock()
	})

	changes, err := cfg.ApplyOverlay("toml", []byte(`
[log]
level = "debug"

[db]
url = "postgres://nacos-override"
`))
	if err != nil {
		t.Fatalf("ApplyOverlay() error = %v", err)
	}
	if len(changes) == 0 {
		t.Fatalf("expected non-empty changes")
	}
	if got := cfg.GetString("log.level"); got != "debug" {
		t.Fatalf("log.level = %q, want debug", got)
	}
	if got := cfg.GetString("db.url"); got != "postgres://secret-env" {
		t.Fatalf("db.url = %q, want env precedence value", got)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(notified) == 0 {
		t.Fatalf("expected OnChange listener to be invoked")
	}
}

func TestApplyOverlayRejectsBrokenPayloadAtomically(t *testing.T) {
	t.Parallel()

	cfg := newTestCfg(t, "chaos", `
[log]
level = "info"
`)

	if _, err := cfg.ApplyOverlay("toml", []byte("[log\nlevel = ")); err == nil {
		t.Fatalf("expected syntax error for malformed TOML")
	}
	if got := cfg.GetString("log.level"); got != "info" {
		t.Fatalf("log.level = %q, want info unchanged", got)
	}
}

func TestApplyOverlayConcurrentReadsAndWrites(t *testing.T) {
	t.Parallel()

	cfg := newTestCfg(t, "chaos", `
[log]
level = "info"
`)

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				_ = cfg.GetString("log.level")
			}
		}()
	}

	for i := range 50 {
		lvl := "info"
		if i%2 == 1 {
			lvl = "debug"
		}
		if _, err := cfg.ApplyOverlay("toml", []byte("[log]\nlevel = \""+lvl+"\"\n")); err != nil {
			t.Fatalf("ApplyOverlay() error = %v", err)
		}
	}
	wg.Wait()
}
