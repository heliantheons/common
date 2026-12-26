package config

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/spf13/viper"
)

const (
	// 配置文件名。每个模块根目录使用 config.toml。
	ConfigFile = "config"

	// 配置名称
	AmbrosiaConfigName = "ambrosia"
	HermesConfigName   = "hermes"
	AegisConfigName    = "aegis"
	ChaosConfigName    = "chaos"
)

// Cfg 配置实例包装器
type Cfg struct {
	*viper.Viper
	mu        sync.RWMutex
	name      string
	snapshot  map[string]any
	listeners []func([]Change)
}

// 配置单例
var (
	cfg         *Cfg // 当前服务配置
	ambrosiaCfg *Cfg
	hermesCfg   *Cfg
	aegisCfg    *Cfg
	chaosCfg    *Cfg
)

// LoadAmbrosia 加载 Ambrosia 配置
func LoadAmbrosia() {
	if ambrosiaCfg != nil {
		cfg = ambrosiaCfg
		return
	}
	ambrosiaCfg = newCfg(AmbrosiaConfigName, "./ambrosia")
	cfg = ambrosiaCfg
}

// LoadHermes 加载 Hermes 配置
func LoadHermes() {
	if hermesCfg != nil {
		cfg = hermesCfg
		return
	}
	hermesCfg = newCfg(HermesConfigName, "./hermes")
	cfg = hermesCfg
}

// LoadAegis 加载 Aegis 配置
func LoadAegis() {
	if aegisCfg != nil {
		cfg = aegisCfg
		return
	}
	aegisCfg = newCfg(AegisConfigName, "./aegis")
	cfg = aegisCfg
}

// LoadChaos 加载 Chaos 配置
func LoadChaos() {
	if chaosCfg != nil {
		cfg = chaosCfg
		return
	}
	chaosCfg = newCfg(ChaosConfigName, "./chaos")
	cfg = chaosCfg
}

// Ambrosia 返回 Ambrosia 配置单例
func Ambrosia() *Cfg {
	if ambrosiaCfg == nil {
		LoadAmbrosia()
	}
	return ambrosiaCfg
}

// Hermes 返回 Hermes 配置单例
func Hermes() *Cfg {
	if hermesCfg == nil {
		LoadHermes()
	}
	return hermesCfg
}

// Aegis 返回 Aegis 配置单例
func Aegis() *Cfg {
	if aegisCfg == nil {
		LoadAegis()
	}
	return aegisCfg
}

// Chaos 返回 Chaos 配置单例
func Chaos() *Cfg {
	if chaosCfg == nil {
		LoadChaos()
	}
	return chaosCfg
}

// Config 返回当前服务配置。
// 每个进程必须先调用对应的 LoadAegis/LoadHermes/LoadAmbrosia/LoadChaos。
func Config() *Cfg {
	if cfg == nil {
		panic("服务配置未加载")
	}
	return cfg
}

// ==================== 通用配置访问函数 ====================

// GetAppName 获取应用名称
func GetAppName() string {
	return Config().GetString("app.name")
}

// GetAppVersion 获取应用版本
func GetAppVersion() string {
	return Config().GetString("app.version")
}

// IsDebug 是否调试模式
func IsDebug() bool {
	return Config().GetBool("app.debug")
}

// GetServerHost 获取服务监听地址
func GetServerHost() string {
	host := Config().GetString("server.host")
	if host == "" {
		return "0.0.0.0"
	}
	return host
}

// GetServerPort 获取服务监听端口
func GetServerPort() int {
	port := Config().GetInt("server.port")
	if port == 0 {
		return 18000
	}
	return port
}

// GetLogLevel 获取日志级别
func GetLogLevel() string {
	level := Config().GetString("log.level")
	if level == "" {
		return "info"
	}
	return level
}

// GetLogFormat 获取日志格式
func GetLogFormat() string {
	format := Config().GetString("log.format")
	if format == "" {
		return "console"
	}
	return format
}

// newCfg 创建新的配置实例，extraPaths 为额外搜索目录
func newCfg(name string, extraPaths ...string) *Cfg {
	v := viper.New()

	v.SetConfigName(ConfigFile)
	v.SetConfigType("toml")
	for _, p := range extraPaths {
		v.AddConfigPath(p)
	}
	v.AddConfigPath(".")
	v.AddConfigPath("./config")
	v.AddConfigPath("./" + ConfigFile)

	// 设置环境变量前缀和自动绑定
	prefix := strings.ToUpper(name)
	v.SetEnvPrefix(prefix)
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_", "-", "_"))
	v.AutomaticEnv()

	// 读取配置文件
	if err := v.ReadInConfig(); err != nil {
		var configFileNotFoundErr viper.ConfigFileNotFoundError
		if !errors.As(err, &configFileNotFoundErr) {
			panic(fmt.Sprintf("[%s] 读取配置文件失败: %s", name, err.Error()))
		}
		panic(fmt.Sprintf("[%s] 配置文件 %s.toml 不存在", name, ConfigFile))
	}

	cfg := &Cfg{
		Viper:    v,
		name:     name,
		snapshot: v.AllSettings(),
	}

	// 启用热更新
	v.WatchConfig()
	v.OnConfigChange(func(e fsnotify.Event) {
		cfg.mu.Lock()
		newSettings := v.AllSettings()
		changes := detectChanges("", cfg.snapshot, newSettings)
		cfg.snapshot = newSettings
		listeners := slices.Clone(cfg.listeners)
		cfg.mu.Unlock()

		if len(changes) > 0 {
			fmt.Printf("[%s] 配置热更新: %s\n", name, e.Name)
			for _, change := range changes {
				fmt.Printf("[%s]   %s (已更新)\n", name, change.Key)
			}
			for _, fn := range listeners {
				fn(changes)
			}
		}
	})

	fmt.Printf("[%s] 配置加载成功: %s\n", name, v.ConfigFileUsed())
	return cfg
}

// Change 配置变更
type Change struct {
	Key      string
	OldValue any
	NewValue any
}

// detectChanges 检测配置变更
func detectChanges(prefix string, old, new map[string]any) []Change {
	var changes []Change

	for k, newVal := range new {
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}

		oldVal, exists := old[k]
		if !exists {
			changes = append(changes, Change{Key: key, OldValue: nil, NewValue: newVal})
			continue
		}

		if newMap, ok := newVal.(map[string]any); ok {
			if oldMap, ok := oldVal.(map[string]any); ok {
				changes = append(changes, detectChanges(key, oldMap, newMap)...)
				continue
			}
		}

		if !reflect.DeepEqual(oldVal, newVal) {
			changes = append(changes, Change{Key: key, OldValue: oldVal, NewValue: newVal})
		}
	}

	for k, oldVal := range old {
		key := k
		if prefix != "" {
			key = prefix + "." + k
		}

		if _, exists := new[k]; !exists {
			changes = append(changes, Change{Key: key, OldValue: oldVal, NewValue: nil})
		}
	}

	return changes
}

// Name 返回配置名称
func (c *Cfg) Name() string {
	return c.name
}

// OnChange 注册配置热更新回调（本地文件变更或远端配置中心推送均会触发）。
func (c *Cfg) OnChange(fn func(changes []Change)) {
	if fn == nil {
		return
	}
	c.mu.Lock()
	c.listeners = append(c.listeners, fn)
	c.mu.Unlock()
}

// ApplyOverlay 将远端配置（如 r-nacos 推送的 TOML/YAML/JSON）原子校验并合并进当前配置。
// 环境变量仍保持最高优先级（不会覆盖已注入的 Secret 环境变量）。
func (c *Cfg) ApplyOverlay(format string, content []byte) ([]Change, error) {
	if len(bytes.TrimSpace(content)) == 0 {
		return nil, nil
	}

	normalized := strings.ToLower(strings.TrimSpace(format))
	switch normalized {
	case "", "toml":
		normalized = "toml"
	case "yml", "yaml":
		normalized = "yaml"
	case "json":
		normalized = "json"
	default:
		return nil, fmt.Errorf("config: unsupported overlay format %q", format)
	}

	parsed := viper.New()
	parsed.SetConfigType(normalized)
	if err := parsed.ReadConfig(bytes.NewReader(content)); err != nil {
		return nil, fmt.Errorf("config: parse %s overlay: %w", normalized, err)
	}
	overlay := parsed.AllSettings()

	c.mu.Lock()
	if err := c.MergeConfigMap(overlay); err != nil {
		c.mu.Unlock()
		return nil, fmt.Errorf("config: merge %s overlay: %w", normalized, err)
	}
	newSettings := c.Viper.AllSettings()
	changes := detectChanges("", c.snapshot, newSettings)
	c.snapshot = newSettings
	listeners := slices.Clone(c.listeners)
	c.mu.Unlock()

	if len(changes) > 0 {
		for _, fn := range listeners {
			fn(changes)
		}
	}
	return changes, nil
}

// Get 并发安全地读取任意配置值。
func (c *Cfg) Get(key string) any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Viper.Get(key)
}

// GetString 并发安全地读取字符串配置。
func (c *Cfg) GetString(key string) string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Viper.GetString(key)
}

// GetBool 并发安全地读取布尔配置。
func (c *Cfg) GetBool(key string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Viper.GetBool(key)
}

// GetInt 并发安全地读取整数配置。
func (c *Cfg) GetInt(key string) int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Viper.GetInt(key)
}

// GetInt64 并发安全地读取 64 位整数配置。
func (c *Cfg) GetInt64(key string) int64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Viper.GetInt64(key)
}

// GetFloat64 并发安全地读取浮点配置。
func (c *Cfg) GetFloat64(key string) float64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Viper.GetFloat64(key)
}

// GetDuration 获取 Duration 类型配置（并发安全并支持热更新）。
func (c *Cfg) GetDuration(key string) time.Duration {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Viper.GetDuration(key)
}

// GetStringSlice 并发安全地读取字符串切片配置。
func (c *Cfg) GetStringSlice(key string) []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Viper.GetStringSlice(key)
}

// GetStringMap 并发安全地读取字符串映射配置。
func (c *Cfg) GetStringMap(key string) map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Viper.GetStringMap(key)
}

// GetStringMapString 并发安全地读取字符串键值配置。
func (c *Cfg) GetStringMapString(key string) map[string]string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Viper.GetStringMapString(key)
}

// IsSet 并发安全地判断配置键是否已设置。
func (c *Cfg) IsSet(key string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Viper.IsSet(key)
}

// AllSettings 并发安全地返回当前全部配置副本。
func (c *Cfg) AllSettings() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Viper.AllSettings()
}

// UnmarshalKey 并发安全地将子配置反序列化到结构体。
func (c *Cfg) UnmarshalKey(key string, rawVal any, opts ...viper.DecoderConfigOption) error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Viper.UnmarshalKey(key, rawVal, opts...)
}
