package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/constant"
	cp "github.com/metacubex/mihomo/constant/provider"
	"go.yaml.in/yaml/v3"
)

const baseProfile = `x-defaults: &socks {type: socks5, server: 127.0.0.1, port: 1080}
mixed-port: 7000
dns:
  enable: true
  nameserver: [223.5.5.5]
proxies:
  - {<<: *socks, name: a}
  - name: b
    type: vless
    server: 127.0.0.1
    port: 443
    uuid: 2a70e3a9-b4ce-4f20-908d-e99950a0a611
    network: tcp
    tls: true
    reality-opts: {public-key: SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc, short-id: 0123}
proxy-groups:
  - {name: g, type: select, proxies: [a, b]}
sub-rules:
  sub: ["MATCH,g"]
rules:
  - DOMAIN-SUFFIX,example.com,g
  - match,DIRECT
  - MATCH,g
`

func writeBaseProfile(t *testing.T, profile string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "profile.yaml")
	if err := os.WriteFile(path, []byte(profile), 0o600); err != nil {
		t.Fatalf("write profile: %v", err)
	}
	return path
}

// The overlay is the host's patch of what getProfileBase returned.
func overlayOf(t *testing.T, base *ProfileBase, rules []string, patch map[string]any) string {
	t.Helper()
	data, err := json.Marshal(base.Config)
	if err != nil {
		t.Fatalf("marshal base: %v", err)
	}
	var overlay map[string]any
	if err := json.Unmarshal(data, &overlay); err != nil {
		t.Fatalf("unmarshal base: %v", err)
	}
	delete(overlay, "rule")
	overlay["rules"] = rules
	for key, value := range patch {
		overlay[key] = value
	}
	data, err = json.Marshal(overlay)
	if err != nil {
		t.Fatalf("marshal overlay: %v", err)
	}
	return string(data)
}

func ruleStrings(cfg *config.Config) []string {
	rules := make([]string, 0, len(cfg.Rules))
	for _, rule := range cfg.Rules {
		rules = append(rules, rule.RuleType().String()+","+rule.Payload()+","+rule.Adapter())
	}
	return rules
}

func TestHandleGetProfileBaseLeavesTheBulkSectionsInTheCore(t *testing.T) {
	path := writeBaseProfile(t, baseProfile)

	base, err := handleGetProfileBase(PathParams{Path: path})

	if err != nil {
		t.Fatalf("handleGetProfileBase = %v", err)
	}
	raw := base.Config
	if raw.Proxy != nil || raw.ProxyGroup != nil || raw.Rule != nil || raw.SubRules != nil {
		t.Errorf("config kept a bulk section: %+v", raw)
	}
	if raw.MixedPort != 7000 || !raw.DNS.Enable {
		t.Errorf("config dropped a section the host patches: mixed-port %d, dns %t", raw.MixedPort, raw.DNS.Enable)
	}
	if base.Proxies != 2 || base.ProxyGroups != 1 || base.Rules != 3 {
		t.Errorf("counts = %d/%d/%d, want 2/1/3", base.Proxies, base.ProxyGroups, base.Rules)
	}
	if want := []string{"match,DIRECT", "MATCH,g"}; !reflect.DeepEqual(base.MatchRules, want) {
		t.Errorf("match rules = %v, want %v", base.MatchRules, want)
	}
	digest := sha256.Sum256([]byte(baseProfile))
	if base.Digest != hex.EncodeToString(digest[:]) {
		t.Errorf("digest = %s, want the sha256 of the file", base.Digest)
	}
}

func TestHandleGetProfileOutboundsListsOnlyNamesAndTypes(t *testing.T) {
	path := writeBaseProfile(t, baseProfile)

	outbounds, err := handleGetProfileOutbounds(PathParams{Path: path})

	if err != nil {
		t.Fatalf("handleGetProfileOutbounds = %v", err)
	}
	want := &ProfileOutbounds{
		Proxies:     []ProfileOutbound{{Name: "a", Type: "socks5"}, {Name: "b", Type: "vless"}},
		ProxyGroups: []ProfileOutbound{{Name: "g", Type: "select"}},
	}
	if !reflect.DeepEqual(outbounds, want) {
		t.Errorf("outbounds = %+v, want %+v", outbounds, want)
	}
}

func TestHandleBuildProfileWritesTheMergedConfigWhereTheHostReadsSpills(t *testing.T) {
	withSpillHome(t, responseSpillThreshold)
	path := writeBaseProfile(t, baseProfile)
	base, err := handleGetProfileBase(PathParams{Path: path})
	if err != nil {
		t.Fatalf("handleGetProfileBase = %v", err)
	}
	overlay := overlayOf(t, base, []string{"DOMAIN,added.test,DIRECT"}, nil)

	built, err := handleBuildProfile(&SetupBase{Path: path, Overlay: overlay})

	if err != nil {
		t.Fatalf("handleBuildProfile = %v", err)
	}
	if filepath.Dir(built) != spilledResponseDir() {
		t.Errorf("built %s, want it in %s", built, spilledResponseDir())
	}
	cfg, err := loadConfig(built)
	if err != nil {
		t.Fatalf("loadConfig(built) = %v", err)
	}
	if got := ruleStrings(cfg); len(got) != 4 || got[0] != "Domain,added.test,DIRECT" {
		t.Errorf("rules = %v, want the added rule before the profile's three", got)
	}
}

func TestLoadConfigWithBasePutsTheAddedRulesFirstAndTheOverlayOverTheRest(t *testing.T) {
	path := writeBaseProfile(t, baseProfile)
	base, err := handleGetProfileBase(PathParams{Path: path})
	if err != nil {
		t.Fatalf("handleGetProfileBase = %v", err)
	}
	overlay := overlayOf(t, base, []string{"DOMAIN,added.test,DIRECT"}, map[string]any{
		"mixed-port": 7890,
		"dns":        map[string]any{"enable": true, "nameserver": []string{"1.1.1.1"}},
	})
	configPath := filepath.Join(t.TempDir(), "config.yaml")

	cfg, err := loadConfigWithBase(&SetupBase{Path: path, Overlay: overlay}, configPath)

	if err != nil {
		t.Fatalf("loadConfigWithBase = %v", err)
	}
	want := []string{
		"Domain,added.test,DIRECT",
		"DomainSuffix,example.com,g",
		"Match,,DIRECT",
		"Match,,g",
	}
	if got := ruleStrings(cfg); !reflect.DeepEqual(got, want) {
		t.Errorf("rules = %v, want %v", got, want)
	}
	if cfg.General.MixedPort != 7890 {
		t.Errorf("mixed-port = %d, want the overlay's", cfg.General.MixedPort)
	}
	if len(cfg.DNS.NameServer) != 1 || !strings.Contains(cfg.DNS.NameServer[0].Addr, "1.1.1.1") {
		t.Errorf("nameservers = %+v, want only the overlay's", cfg.DNS.NameServer)
	}
	for _, name := range []string{"a", "b", "g"} {
		if cfg.Proxies[name] == nil {
			t.Errorf("proxy %s is missing", name)
		}
	}
	if len(cfg.SubRules["sub"]) != 1 {
		t.Errorf("sub-rules = %v, want the profile's", cfg.SubRules)
	}
}

// The Android service and mihomo's controller reload config.yaml without the
// profile, and the anchor it was written with sits in a section the overlay drops.
func TestLoadConfigWithBaseWritesAConfigThatLoadsAlone(t *testing.T) {
	path := writeBaseProfile(t, baseProfile)
	base, err := handleGetProfileBase(PathParams{Path: path})
	if err != nil {
		t.Fatalf("handleGetProfileBase = %v", err)
	}
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	cfg, err := loadConfigWithBase(
		&SetupBase{Path: path, Overlay: overlayOf(t, base, []string{"DOMAIN,added.test,DIRECT"}, nil)},
		configPath,
	)
	if err != nil {
		t.Fatalf("loadConfigWithBase = %v", err)
	}

	reloaded, err := loadConfig(configPath)

	if err != nil {
		t.Fatalf("loadConfig(config.yaml) = %v", err)
	}
	if got, want := ruleStrings(reloaded), ruleStrings(cfg); !reflect.DeepEqual(got, want) {
		t.Errorf("reloaded rules = %v, want %v", got, want)
	}
	if len(reloaded.Proxies) != len(cfg.Proxies) {
		t.Errorf("reloaded %d proxies, want %d", len(reloaded.Proxies), len(cfg.Proxies))
	}
	raw, err := readRawConfig(configPath)
	if err != nil {
		t.Fatalf("readRawConfig(config.yaml) = %v", err)
	}
	for _, proxy := range raw.Proxy {
		if proxy["name"] != "b" {
			continue
		}
		if got := proxy["reality-opts"].(map[string]any)["short-id"]; got != "0123" {
			t.Errorf("short-id = %#v, want the literal 0123", got)
		}
	}
}

func TestLoadConfigWithBaseKeepsAnEmptyProfileOnTheDefaults(t *testing.T) {
	path := writeBaseProfile(t, "")

	cfg, err := loadConfigWithBase(
		&SetupBase{Path: path, Overlay: `{"rules": ["MATCH,DIRECT"]}`},
		filepath.Join(t.TempDir(), "config.yaml"),
	)

	if err != nil {
		t.Fatalf("loadConfigWithBase = %v", err)
	}
	if got := ruleStrings(cfg); !reflect.DeepEqual(got, []string{"Match,,DIRECT"}) {
		t.Errorf("rules = %v, want the added rule alone", got)
	}
}

func TestLoadConfigWithBaseRejectsAProfileThatIsNotAMapping(t *testing.T) {
	path := writeBaseProfile(t, "- a\n- b\n")
	configPath := filepath.Join(t.TempDir(), "config.yaml")

	if _, err := loadConfigWithBase(&SetupBase{Path: path, Overlay: "{}"}, configPath); err == nil {
		t.Fatal("loadConfigWithBase accepted a list as a config")
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Errorf("stat config.yaml = %v, want the failed apply to leave it alone", err)
	}
}

func TestLoadSetupConfigReadsConfigYamlWithoutABase(t *testing.T) {
	home := t.TempDir()
	previous := constant.Path.HomeDir()
	constant.SetHomeDir(home)
	t.Cleanup(func() { constant.SetHomeDir(previous) })
	profile := "rules:\n  - MATCH,REJECT\n"
	if err := os.WriteFile(filepath.Join(home, "config.yaml"), []byte(profile), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := loadSetupConfig(&SetupParams{})

	if err != nil {
		t.Fatalf("loadSetupConfig = %v", err)
	}
	if got := ruleStrings(cfg); !reflect.DeepEqual(got, []string{"Match,,REJECT"}) {
		t.Errorf("rules = %v, want config.yaml's", got)
	}
}

func TestHandleGetProxyDefinitionReadsTheRunningConfig(t *testing.T) {
	home := t.TempDir()
	previous := constant.Path.HomeDir()
	constant.SetHomeDir(home)
	t.Cleanup(func() { constant.SetHomeDir(previous) })
	if err := os.WriteFile(filepath.Join(home, "config.yaml"), []byte(baseProfile), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	merged, err := handleGetProxyDefinition(NameParams{Name: "a"})
	if err != nil {
		t.Fatalf("handleGetProxyDefinition(a) = %v", err)
	}
	reality, err := handleGetProxyDefinition(NameParams{Name: "b"})
	if err != nil {
		t.Fatalf("handleGetProxyDefinition(b) = %v", err)
	}
	group, err := handleGetProxyDefinition(NameParams{Name: "g"})
	if err != nil {
		t.Fatalf("handleGetProxyDefinition(g) = %v", err)
	}

	want := map[string]any{"name": "a", "type": "socks5", "server": "127.0.0.1", "port": 1080}
	if !reflect.DeepEqual(merged, want) {
		t.Errorf("definition of a = %v, want %v", merged, want)
	}
	if opts, _ := reality["reality-opts"].(map[string]any); opts["short-id"] != "0123" {
		t.Errorf("reality-opts of b = %v, want short-id kept as the string 0123", reality["reality-opts"])
	}
	if group != nil {
		t.Errorf("definition of group g = %v, want none", group)
	}
}

func TestHandleGetProxyDefinitionReadsAProviderProxyAsItsProviderBuildsIt(t *testing.T) {
	home := t.TempDir()
	previous := constant.Path.HomeDir()
	constant.SetHomeDir(home)
	t.Cleanup(func() { constant.SetHomeDir(previous) })
	const subscription = `proxies:
  - {name: a, type: socks5, server: 127.0.0.1, port: 1080}
  - {name: b, type: socks5, server: 127.0.0.2, port: 1080}
`
	const running = `proxy-providers:
  sub:
    type: file
    path: ./sub.yaml
    exclude-filter: ^a$
    override: {additional-prefix: "S-", udp: false}
  inline:
    type: inline
    payload:
      - {name: c, type: socks5, server: 127.0.0.3, port: 1080}
`
	for path, content := range map[string]string{"sub.yaml": subscription, "config.yaml": running} {
		if err := os.WriteFile(filepath.Join(home, path), []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	raw, err := readRawConfig(runningConfigPath())
	if err != nil {
		t.Fatalf("read running config: %v", err)
	}
	providers := map[string]cp.ProxyProvider{}
	for name, mapping := range raw.ProxyProvider {
		pd, err := provider.ParseProxyProvider(name, mapping, nil)
		if err != nil {
			t.Fatalf("parse provider %s: %v", name, err)
		}
		if err := pd.Initial(); err != nil {
			t.Fatalf("load provider %s: %v", name, err)
		}
		t.Cleanup(func() { _ = pd.(interface{ Close() error }).Close() })
		providers[name] = pd
	}
	withTunnelProviders(t, providers, nil)

	for name, want := range map[string]map[string]any{
		"S-b": {"name": "S-b", "type": "socks5", "server": "127.0.0.2", "port": 1080, "udp": false},
		"c":   {"name": "c", "type": "socks5", "server": "127.0.0.3", "port": 1080},
		"a":   nil,
	} {
		got, err := handleGetProxyDefinition(NameParams{Name: name})
		if err != nil {
			t.Fatalf("handleGetProxyDefinition(%s) = %v", name, err)
		}
		if want == nil && got != nil || want != nil && !reflect.DeepEqual(got, want) {
			t.Errorf("definition of %s = %v, want %v", name, got, want)
		}
	}
}

func TestEncodeConfigMappingKeepsEveryKeyAfterAnOpenEndedScalar(t *testing.T) {
	rules := make([]string, encodeSliceLength*2+1)
	for i := range rules {
		rules[i] = fmt.Sprintf("DOMAIN,%d.test,DIRECT", i)
	}
	var mapping yaml.Node
	if err := mapping.Encode(map[string]any{"rules": rules}); err != nil {
		t.Fatalf("encode rules: %v", err)
	}
	note := []*yaml.Node{
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: "a-note"},
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: "kept\n\n", Style: yaml.LiteralStyle},
	}
	mapping.Content = append(note, mapping.Content...)
	var out bytes.Buffer

	if err := encodeConfigMapping(&out, &mapping); err != nil {
		t.Fatalf("encodeConfigMapping = %v", err)
	}

	var decoded struct {
		Note  string   `yaml:"a-note"`
		Rules []string `yaml:"rules"`
	}
	if err := yaml.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("decode = %v", err)
	}
	if decoded.Note != "kept\n\n" {
		t.Errorf("note = %q, want its trailing lines kept", decoded.Note)
	}
	if !reflect.DeepEqual(decoded.Rules, rules) {
		t.Errorf("decoded %d rules, want all %d in order", len(decoded.Rules), len(rules))
	}
}

func TestShareLinkTop500WhitelistTemplateParsesAndRoutesCleanly(t *testing.T) {
	home := t.TempDir()
	previous := constant.Path.HomeDir()
	constant.SetHomeDir(home)
	t.Cleanup(func() { constant.SetHomeDir(previous) })

	assetsDir, err := filepath.Abs(filepath.Join("..", "assets", "data"))
	if err != nil {
		t.Fatalf("resolve assets/data: %v", err)
	}
	entries, err := os.ReadDir(assetsDir)
	if err != nil {
		t.Fatalf("read assets/data: %v", err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if err := os.Symlink(filepath.Join(assetsDir, entry.Name()), filepath.Join(home, entry.Name())); err != nil {
			t.Fatalf("symlink %s: %v", entry.Name(), err)
		}
	}

	dartSrc, err := os.ReadFile(filepath.Join("..", "lib", "common", "share_link_profile.dart"))
	if err != nil {
		t.Fatalf("read share_link_profile.dart: %v", err)
	}
	const marker = "const List<String> _shareLinkTop500WhitelistRules = ["
	idx := strings.Index(string(dartSrc), marker)
	if idx < 0 {
		t.Fatalf("missing %s in share_link_profile.dart", marker)
	}
	rulePattern := regexp.MustCompile(`(?m)^\s*'([^']+)',\s*$`)
	matches := rulePattern.FindAllStringSubmatch(string(dartSrc)[idx+len(marker):], -1)
	if len(matches) != 785 {
		t.Fatalf("parsed %d rules from share_link_profile.dart, want 785", len(matches))
	}
	rules := make([]string, 0, len(matches))
	for _, m := range matches {
		rules = append(rules, strings.ReplaceAll(m[1], `\x2d`, "-"))
	}

	doc := map[string]any{
		"dns": map[string]any{
			"enable":        true,
			"ipv6":          false,
			"respect-rules": true,
			"enhanced-mode": "fake-ip",
			"fake-ip-range": "198.18.0.1/16",
			"default-nameserver": []string{
				"223.5.5.5",
				"119.29.29.29",
			},
			"proxy-server-nameserver": []string{
				"https://doh.pub/dns-query",
				"https://dns.alidns.com/dns-query",
			},
			"direct-nameserver": []string{
				"https://doh.pub/dns-query",
				"https://dns.alidns.com/dns-query",
			},
			"nameserver-policy": map[string]any{
				"geosite:gfw,geolocation-!cn": []string{
					"https://1.1.1.1/dns-query",
					"https://8.8.8.8/dns-query",
				},
			},
			"nameserver": []string{
				"https://doh.pub/dns-query",
				"https://dns.alidns.com/dns-query",
			},
			"fallback": []string{
				"https://1.1.1.1/dns-query",
				"https://8.8.8.8/dns-query",
			},
			"fallback-lazy-query": true,
		},
		"proxies": []map[string]any{
			{
				"name":    "Node-Primary",
				"type":    "vless",
				"server":  "node.example.test",
				"port":    443,
				"uuid":    "00000000-0000-4000-8000-000000000001",
				"network": "tcp",
				"tls":     true,
				"reality-opts": map[string]any{
					"public-key": "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc",
					"short-id":   "0123",
				},
			},
			{
				"name":   "🚀 节点选择-01",
				"type":   "socks5",
				"server": "127.0.0.1",
				"port":   1080,
			},
		},
		"proxy-groups": []map[string]any{
			{
				"name":    "🚀 节点选择",
				"type":    "select",
				"proxies": []string{"Node-Primary", "🚀 节点选择-01", "DIRECT"},
			},
			{
				"name":    "🎯 全球直连",
				"type":    "select",
				"proxies": []string{"DIRECT", "🚀 节点选择"},
			},
		},
		"rules": rules,
	}
	encoded, err := yaml.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal profile: %v", err)
	}
	profilePath := filepath.Join(home, "profiles", "share.yaml")
	if err := os.MkdirAll(filepath.Dir(profilePath), 0o755); err != nil {
		t.Fatalf("mkdir profiles: %v", err)
	}
	if err := os.WriteFile(profilePath, encoded, 0o600); err != nil {
		t.Fatalf("write profile: %v", err)
	}

	base, err := handleGetProfileBase(PathParams{Path: profilePath})
	if err != nil {
		t.Fatalf("handleGetProfileBase: %v", err)
	}
	overlay := overlayOf(t, base, []string{"DOMAIN,added-first.test,DIRECT"}, nil)
	cfg, err := loadConfigWithBase(&SetupBase{Path: profilePath, Overlay: overlay}, runningConfigPath())
	if err != nil {
		t.Fatalf("loadConfigWithBase: %v", err)
	}
	if len(cfg.Rules) != 786 {
		t.Fatalf("merged rules = %d, want 786", len(cfg.Rules))
	}
	if got := cfg.Proxies["🚀 节点选择"].Adapter().(interface{ Now() string }).Now(); got != "Node-Primary" {
		t.Errorf("🚀 节点选择 default = %q, want Node-Primary", got)
	}
	if got := cfg.Proxies["🎯 全球直连"].Adapter().(interface{ Now() string }).Now(); got != "DIRECT" {
		t.Errorf("🎯 全球直连 default = %q, want DIRECT", got)
	}

	matchTarget := func(host string, dstIP string, resolvedIP string) string {
		md := &constant.Metadata{Host: host, DstPort: 443}
		if dstIP != "" {
			md.DstIP = netip.MustParseAddr(dstIP)
		}
		helper := constant.RuleMatchHelper{}
		if resolvedIP != "" {
			helper.ResolveIP = func() {
				if md.DstIP.IsValid() {
					return
				}
				md.DstIP = netip.MustParseAddr(resolvedIP)
			}
		}
		for _, rule := range cfg.Rules {
			if matched, adapter := rule.Match(md, helper); matched {
				return adapter
			}
		}
		return "DIRECT"
	}
	routingCases := []struct {
		host       string
		ip         string
		resolvedIP string
		want       string
	}{
		{host: "added-first.test", want: "DIRECT"},
		{host: "www.baidu.com", want: "🎯 全球直连"},
		{host: "www.bilibili.com", want: "🎯 全球直连"},
		{host: "www.12306.cn", resolvedIP: "220.181.105.1", want: "🎯 全球直连"},
		{host: "ip111.cn", resolvedIP: "122.114.192.226", want: "🎯 全球直连"},
		{host: "us.ip111.cn", resolvedIP: "162.222.90.70", want: "🚀 节点选择"},
		{host: "sspanel.net", resolvedIP: "31.13.82.33", want: "🚀 节点选择"},
		{host: "www.apple.com", want: "🎯 全球直连"},
		{host: "music.163.com", resolvedIP: "59.111.160.195", want: "🎯 全球直连"},
		{host: "www.xiaohongshu.com", resolvedIP: "59.111.160.195", want: "🎯 全球直连"},
		{host: "cf-ns.com", resolvedIP: "1.0.0.1", want: "🚀 节点选择"},
		{host: "api-ipv4.ip.sb", resolvedIP: "59.111.160.195", want: "🚀 节点选择"},
		{host: "openai.com", resolvedIP: "59.111.160.195", want: "🚀 节点选择"},
		{host: "discord.com", resolvedIP: "59.111.160.195", want: "🚀 节点选择"},
		{host: "reddit.com", resolvedIP: "59.111.160.195", want: "🚀 节点选择"},
		{host: "news-client-search.apple.com", want: "🚀 节点选择"},
		{host: "www.google.com", resolvedIP: "59.111.160.195", want: "🚀 节点选择"},
		{host: "www.youtube.com", resolvedIP: "59.111.160.195", want: "🚀 节点选择"},
		{host: "github.com", resolvedIP: "59.111.160.195", want: "🚀 节点选择"},
		{host: "chatgpt.com", resolvedIP: "59.111.160.195", want: "🚀 节点选择"},
		{host: "claude.ai", resolvedIP: "59.111.160.195", want: "🚀 节点选择"},
		{host: "unlisted-foreign.example", resolvedIP: "1.1.1.1", want: "🚀 节点选择"},
		{host: "rr2---sn-j5o76n7l.xn--ngstr-lra8j.com", resolvedIP: "58.63.233.69", want: "🎯 全球直连"},
		{host: "rr2---sn-j5o76n7l.xn--ngstr-lra8j.com", resolvedIP: "142.250.72.206", want: "🚀 节点选择"},
		{host: "rr3---sn-j5o76n7e.gvt1-cn.com", resolvedIP: "113.108.239.132", want: "🎯 全球直连"},
		{ip: "192.168.1.1", want: "DIRECT"},
	}
	for _, tc := range routingCases {
		if got := matchTarget(tc.host, tc.ip, tc.resolvedIP); got != tc.want {
			t.Errorf("match(%q, ip=%q, resolved=%q) = %q, want %q", tc.host, tc.ip, tc.resolvedIP, got, tc.want)
		}
	}

	pd, err := provider.ParseProxyProvider("share-sub", map[string]any{
		"type": "file",
		"path": profilePath,
	}, nil)
	if err != nil {
		t.Fatalf("ParseProxyProvider: %v", err)
	}
	if err := pd.Initial(); err != nil {
		t.Fatalf("provider.Initial: %v", err)
	}
	t.Cleanup(func() { _ = pd.(interface{ Close() error }).Close() })
	if got := len(pd.Proxies()); got != 2 {
		t.Errorf("provider proxies = %d, want 2", got)
	}
}

func TestNodePoolMasterConfigParsesSideLoadsAndRoutesCleanly(t *testing.T) {
	home := t.TempDir()
	previous := constant.Path.HomeDir()
	constant.SetHomeDir(home)
	t.Cleanup(func() { constant.SetHomeDir(previous) })

	assetsDir, err := filepath.Abs(filepath.Join("..", "assets", "data"))
	if err != nil {
		t.Fatalf("resolve assets/data: %v", err)
	}
	for _, asset := range []string{"GEOIP.metadb", "GEOSITE.dat"} {
		if err := os.Symlink(filepath.Join(assetsDir, asset), filepath.Join(home, asset)); err != nil {
			t.Fatalf("symlink %s: %v", asset, err)
		}
	}

	dartSrc, err := os.ReadFile(filepath.Join("..", "lib", "common", "share_link_profile.dart"))
	if err != nil {
		t.Fatalf("read share_link_profile.dart: %v", err)
	}
	const marker = "_shareLinkTop500WhitelistRules = ["
	idx := strings.Index(string(dartSrc), marker)
	if idx < 0 {
		t.Fatalf("missing %s in share_link_profile.dart", marker)
	}
	rulePattern := regexp.MustCompile(`(?m)^\s*'([^']+)',\s*$`)
	matches := rulePattern.FindAllStringSubmatch(string(dartSrc)[idx+len(marker):], -1)
	rules := make([]string, 0, len(matches))
	for _, m := range matches {
		rules = append(rules, strings.ReplaceAll(m[1], `\x2d`, "-"))
	}

	poolDir := filepath.Join(home, "node_pool")
	if err := os.MkdirAll(poolDir, 0o755); err != nil {
		t.Fatalf("mkdir node_pool: %v", err)
	}
	allPath := filepath.Join(poolDir, "pool_all.yaml")
	fastPath := filepath.Join(poolDir, "pool_fast.yaml")
	initialNodes := map[string]any{
		"proxies": []map[string]any{
			{
				"name":    "HK-VLESS",
				"type":    "vless",
				"server":  "hk.example.test",
				"port":    443,
				"uuid":    "00000000-0000-4000-8000-000000000001",
				"network": "tcp",
				"tls":     true,
				"udp":     true,
			},
			{
				"name":     "SG-HY2",
				"type":     "hysteria2",
				"server":   "sg.example.test",
				"port":     8443,
				"password": "secret",
			},
		},
	}
	initialBytes, err := yaml.Marshal(initialNodes)
	if err != nil {
		t.Fatalf("marshal initial pool: %v", err)
	}
	for _, p := range []string{allPath, fastPath} {
		if err := os.WriteFile(p, initialBytes, 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	doc := map[string]any{
		"mode": "rule",
		"dns": map[string]any{
			"enable":             true,
			"ipv6":               false,
			"respect-rules":      true,
			"enhanced-mode":      "fake-ip",
			"fake-ip-range":      "198.18.0.1/16",
			"default-nameserver": []string{"223.5.5.5", "119.29.29.29"},
			"proxy-server-nameserver": []string{
				"https://doh.pub/dns-query",
				"https://dns.alidns.com/dns-query",
			},
			"direct-nameserver": []string{
				"https://doh.pub/dns-query",
				"https://dns.alidns.com/dns-query",
			},
			"nameserver-policy": map[string]any{
				"geosite:gfw,geolocation-!cn": []string{
					"https://1.1.1.1/dns-query",
					"https://8.8.8.8/dns-query",
				},
			},
			"nameserver": []string{
				"https://doh.pub/dns-query",
				"https://dns.alidns.com/dns-query",
			},
			"fallback": []string{
				"https://1.1.1.1/dns-query",
				"https://8.8.8.8/dns-query",
			},
			"fallback-lazy-query": true,
		},
		"proxy-providers": map[string]any{
			"xclash-pool-all": map[string]any{
				"type": "file",
				"path": allPath,
				"health-check": map[string]any{
					"enable":   true,
					"url":      "https://www.gstatic.com/generate_204",
					"interval": 180,
					"timeout":  5000,
					"lazy":     true,
				},
			},
			"xclash-pool-fast": map[string]any{
				"type": "file",
				"path": fastPath,
				"health-check": map[string]any{
					"enable":   true,
					"url":      "https://www.gstatic.com/generate_204",
					"interval": 180,
					"timeout":  3000,
					"lazy":     true,
				},
			},
		},
		"proxy-groups": []map[string]any{
			{
				"name":    "🚀 节点选择",
				"type":    "select",
				"proxies": []string{"⚡ 智能最优", "🌐 均衡并发", "⚡ 极速并发", "🛡️ 故障切换", "DIRECT"},
				"use":     []string{"xclash-pool-all"},
			},
			{
				"name":             "⚡ 智能最优",
				"type":             "url-test",
				"use":              []string{"xclash-pool-all"},
				"url":              "https://www.gstatic.com/generate_204",
				"interval":         180,
				"timeout":          5000,
				"tolerance":        50,
				"max-failed-times": 3,
				"empty-fallback":   "REJECT",
			},
			{
				"name":           "🌐 均衡并发",
				"type":           "load-balance",
				"strategy":       "consistent-hashing",
				"use":            []string{"xclash-pool-fast"},
				"url":            "https://www.gstatic.com/generate_204",
				"interval":       180,
				"timeout":        3000,
				"lazy":           true,
				"empty-fallback": "REJECT",
			},
			{
				"name":           "⚡ 极速并发",
				"type":           "load-balance",
				"strategy":       "round-robin",
				"use":            []string{"xclash-pool-fast"},
				"url":            "https://www.gstatic.com/generate_204",
				"interval":       180,
				"timeout":        3000,
				"lazy":           true,
				"empty-fallback": "REJECT",
			},
			{
				"name":             "🛡️ 故障切换",
				"type":             "fallback",
				"use":              []string{"xclash-pool-all"},
				"url":              "https://www.gstatic.com/generate_204",
				"interval":         180,
				"timeout":          5000,
				"max-failed-times": 2,
				"empty-fallback":   "REJECT",
			},
			{
				"name":    "🎯 全球直连",
				"type":    "select",
				"proxies": []string{"DIRECT", "🚀 节点选择"},
			},
		},
		"rules": rules,
	}
	encoded, err := yaml.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal master pool config: %v", err)
	}
	if err := os.WriteFile(runningConfigPath(), encoded, 0o600); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}

	cfg, err := loadConfig(runningConfigPath())
	if err != nil {
		t.Fatalf("loadConfig failed: %v", err)
	}
	for _, name := range []string{"🚀 节点选择", "⚡ 智能最优", "🌐 均衡并发", "⚡ 极速并发", "🛡️ 故障切换", "🎯 全球直连"} {
		if cfg.Proxies[name] == nil {
			t.Fatalf("missing proxy group %q in parsed config", name)
		}
	}
	if got := cfg.Proxies["🚀 节点选择"].Adapter().(interface{ Now() string }).Now(); got != "⚡ 智能最优" {
		t.Errorf("🚀 节点选择 default = %q, want ⚡ 智能最优", got)
	}
	if err := cfg.Providers["xclash-pool-all"].Initial(); err != nil {
		t.Fatalf("initial xclash-pool-all: %v", err)
	}
	t.Cleanup(func() {
		if closer, ok := cfg.Providers["xclash-pool-all"].(interface{ Close() error }); ok {
			_ = closer.Close()
		}
	})
	if err := cfg.Providers["xclash-pool-fast"].Initial(); err != nil {
		t.Fatalf("initial xclash-pool-fast: %v", err)
	}
	t.Cleanup(func() {
		if closer, ok := cfg.Providers["xclash-pool-fast"].(interface{ Close() error }); ok {
			_ = closer.Close()
		}
	})

	if got := len(cfg.Providers["xclash-pool-all"].Proxies()); got != 2 {
		t.Fatalf("xclash-pool-all count = %d, want 2", got)
	}
	for _, tc := range []struct {
		host       string
		resolvedIP string
		want       string
	}{
		{host: "www.baidu.com", resolvedIP: "110.242.68.66", want: "🎯 全球直连"},
		{host: "openai.com", resolvedIP: "59.111.160.195", want: "🚀 节点选择"},
		{host: "www.google.com", resolvedIP: "59.111.160.195", want: "🚀 节点选择"},
	} {
		md := &constant.Metadata{Host: tc.host, DstPort: 443}
		helper := constant.RuleMatchHelper{
			ResolveIP: func() {
				if !md.DstIP.IsValid() {
					md.DstIP = netip.MustParseAddr(tc.resolvedIP)
				}
			},
		}
		got := "DIRECT"
		for _, rule := range cfg.Rules {
			if matched, adapter := rule.Match(md, helper); matched {
				got = adapter
				break
			}
		}
		if got != tc.want {
			t.Errorf("match(%q) = %q, want %q", tc.host, got, tc.want)
		}
	}
	updatedNodes := map[string]any{
		"proxies": append(initialNodes["proxies"].([]map[string]any), map[string]any{
			"name":     "JP-TROJAN",
			"type":     "trojan",
			"server":   "jp.example.test",
			"port":     443,
			"password": "pw",
		}),
	}
	updatedBytes, err := yaml.Marshal(updatedNodes)
	if err != nil {
		t.Fatalf("marshal updated pool: %v", err)
	}
	if err := sideUpdateExternalProvider(cfg.Providers["xclash-pool-all"], updatedBytes); err != nil {
		t.Fatalf("sideUpdate xclash-pool-all: %v", err)
	}
	if got := len(cfg.Providers["xclash-pool-all"].Proxies()); got != 3 {
		t.Fatalf("xclash-pool-all after sideUpdate = %d, want 3", got)
	}
}
