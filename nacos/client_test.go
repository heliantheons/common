package nacos

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nacos-group/nacos-sdk-go/v2/model"
	"github.com/nacos-group/nacos-sdk-go/v2/vo"
)

type fakeSDKClient struct {
	mu           sync.Mutex
	configs      map[string]string
	getErr       error
	listenErr    error
	listeners    map[string]func(namespace, group, dataId, data string)
	cancelCalled []string
	closed       bool
}

func newFakeSDKClient() *fakeSDKClient {
	return &fakeSDKClient{
		configs:   make(map[string]string),
		listeners: make(map[string]func(namespace, group, dataId, data string)),
	}
}

func (f *fakeSDKClient) GetConfig(param vo.ConfigParam) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.getErr != nil {
		return "", f.getErr
	}
	return f.configs[param.Group+"/"+param.DataId], nil
}

func (f *fakeSDKClient) PublishConfig(_ vo.ConfigParam) (bool, error) { return true, nil }
func (f *fakeSDKClient) DeleteConfig(_ vo.ConfigParam) (bool, error)  { return true, nil }

func (f *fakeSDKClient) ListenConfig(params vo.ConfigParam) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listenErr != nil {
		return f.listenErr
	}
	f.listeners[params.Group+"/"+params.DataId] = params.OnChange
	return nil
}

func (f *fakeSDKClient) CancelListenConfig(params vo.ConfigParam) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := params.Group + "/" + params.DataId
	delete(f.listeners, key)
	f.cancelCalled = append(f.cancelCalled, key)
	return nil
}

func (f *fakeSDKClient) SearchConfig(_ vo.SearchConfigParam) (*model.ConfigPage, error) {
	return &model.ConfigPage{}, nil
}

func (f *fakeSDKClient) CloseClient() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
}

func (f *fakeSDKClient) push(namespace, group, dataID, data string) {
	f.mu.Lock()
	cb := f.listeners[group+"/"+dataID]
	f.mu.Unlock()
	if cb != nil {
		cb(namespace, group, dataID, data)
	}
}

func TestBuildSDKParams(t *testing.T) {
	t.Parallel()

	normalized, servers, clientCfg, err := buildSDKParams(Config{
		ServerAddr:  "http://rnacos.rnacos.svc.cluster.local:8848, 10.0.0.2:18848",
		NamespaceID: "public",
		DataID:      "chaos.yaml",
		Username:    "chaos-reader",
		Password:    "secret",
	})
	if err != nil {
		t.Fatalf("buildSDKParams() error = %v", err)
	}
	if normalized.NamespaceID != "" {
		t.Fatalf("NamespaceID = %q, want empty", normalized.NamespaceID)
	}
	if normalized.Group != DefaultGroup {
		t.Fatalf("Group = %q, want %q", normalized.Group, DefaultGroup)
	}
	if normalized.Format != "yaml" {
		t.Fatalf("Format = %q, want yaml", normalized.Format)
	}
	if len(servers) != 2 {
		t.Fatalf("len(servers) = %d, want 2", len(servers))
	}
	if servers[0].IpAddr != "rnacos.rnacos.svc.cluster.local" || servers[0].Port != 8848 || servers[0].GrpcPort != 9848 {
		t.Fatalf("unexpected server[0]: %#v", servers[0])
	}
	if servers[1].IpAddr != "10.0.0.2" || servers[1].Port != 18848 || servers[1].GrpcPort != 19848 {
		t.Fatalf("unexpected server[1]: %#v", servers[1])
	}
	if !clientCfg.NotLoadCacheAtStart {
		t.Fatalf("expected NotLoadCacheAtStart to default to true")
	}
	if !strings.Contains(clientCfg.CacheDir, "helios-nacos") || !strings.Contains(clientCfg.LogDir, "helios-nacos") {
		t.Fatalf("expected temp dir defaults, got cache=%q log=%q", clientCfg.CacheDir, clientCfg.LogDir)
	}
	if clientCfg.Username != "chaos-reader" || clientCfg.Password != "secret" {
		t.Fatalf("credentials not propagated to SDK ClientConfig")
	}
}

func TestBuildSDKParamsValidation(t *testing.T) {
	t.Parallel()

	for _, addr := range []string{"", "ftp://rnacos:8848", "rnacos:notaport"} {
		if _, _, _, err := buildSDKParams(Config{ServerAddr: addr}); err == nil {
			t.Fatalf("expected error for invalid ServerAddr %q", addr)
		}
	}
}

func TestClientBindAndLivePush(t *testing.T) {
	t.Parallel()

	fake := newFakeSDKClient()
	fake.configs["DEFAULT_GROUP/chaos.toml"] = "[log]\nlevel = \"info\"\n"

	normalized, _, _, err := buildSDKParams(Config{
		ServerAddr: "rnacos.rnacos.svc.cluster.local:8848",
		DataID:     "chaos.toml",
	})
	if err != nil {
		t.Fatalf("buildSDKParams() error = %v", err)
	}
	client := newWithSDKClient(normalized, fake, nil)

	var (
		mu      sync.Mutex
		applied []string
	)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	err = client.Bind(ctx, func(format string, content []byte) error {
		if format != "toml" {
			t.Fatalf("unexpected format %q", format)
		}
		mu.Lock()
		applied = append(applied, string(content))
		mu.Unlock()
		return nil
	})
	if err != nil {
		t.Fatalf("Bind() error = %v", err)
	}

	fake.push("", "DEFAULT_GROUP", "chaos.toml", "[log]\nlevel = \"debug\"\n")

	mu.Lock()
	if len(applied) != 2 || applied[1] != "[log]\nlevel = \"debug\"\n" {
		mu.Unlock()
		t.Fatalf("unexpected applied configs: %#v", applied)
	}
	mu.Unlock()

	if err := client.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	// Closing twice is a safe no-op.
	if err := client.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if !fake.closed {
		t.Fatalf("expected SDK CloseClient to be called")
	}
	if len(fake.cancelCalled) != 1 || fake.cancelCalled[0] != "DEFAULT_GROUP/chaos.toml" {
		t.Fatalf("unexpected canceled listeners: %#v", fake.cancelCalled)
	}
}

func TestClientBindContinuesWatchingOnInitialFetchError(t *testing.T) {
	t.Parallel()

	fake := newFakeSDKClient()
	fake.getErr = errors.New("temporary network error")

	normalized, _, _, err := buildSDKParams(Config{
		ServerAddr: "rnacos:8848",
		DataID:     "aegis.toml",
	})
	if err != nil {
		t.Fatal(err)
	}
	client := newWithSDKClient(normalized, fake, nil)
	defer client.Close()

	pushed := make(chan string, 1)
	err = client.Bind(t.Context(), func(_ string, content []byte) error {
		pushed <- string(content)
		return nil
	})
	if err == nil {
		t.Fatalf("expected initial fetch error to be returned")
	}

	fake.push("", "DEFAULT_GROUP", "aegis.toml", "[log]\nlevel = \"warn\"\n")
	select {
	case got := <-pushed:
		if got != "[log]\nlevel = \"warn\"\n" {
			t.Fatalf("unexpected pushed payload: %q", got)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for pushed config after degraded startup")
	}
}
