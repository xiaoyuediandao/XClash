package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/geodata"
	"github.com/metacubex/mihomo/component/geodata/router"
	"github.com/metacubex/mihomo/component/resolver"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/tunnel"
	D "github.com/miekg/dns"
	"go.yaml.in/yaml/v3"
)

// withTemplateAssets points a temporary home at the geodata the template needs.
func withTemplateAssets(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	previous := C.Path.HomeDir()
	C.SetHomeDir(home)
	t.Cleanup(func() { C.SetHomeDir(previous) })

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
	return home
}

func shareLinkTemplateSource(t *testing.T) string {
	t.Helper()
	source, err := os.ReadFile(filepath.Join("..", "lib", "common", "share_link_profile.dart"))
	if err != nil {
		t.Fatalf("read share_link_profile.dart: %v", err)
	}
	return string(source)
}

func shareLinkTemplateRules(t *testing.T) []string {
	t.Helper()
	source := shareLinkTemplateSource(t)
	const marker = "const List<String> _shareLinkTop500WhitelistRules = ["
	idx := strings.Index(source, marker)
	if idx < 0 {
		t.Fatalf("missing %s in share_link_profile.dart", marker)
	}
	rulePattern := regexp.MustCompile(`(?m)^\s*'([^']+)',\s*$`)
	matches := rulePattern.FindAllStringSubmatch(source[idx+len(marker):], -1)
	rules := make([]string, 0, len(matches))
	for _, m := range matches {
		rules = append(rules, strings.ReplaceAll(m[1], `\x2d`, "-"))
	}
	return rules
}

// shareLinkDnsOf reads the DNS block of the share-link template as YAML, in the
// order the template writes it.
func shareLinkDnsOf(t *testing.T) *yaml.Node {
	t.Helper()
	const marker = "const Map<String, Object?> shareLinkDnsConfig = "
	source := shareLinkTemplateSource(t)
	start := strings.Index(source, marker)
	if start < 0 {
		t.Fatalf("missing %s in share_link_profile.dart", marker)
	}
	value, rest, err := scanDartValue(source[start+len(marker):])
	if err != nil {
		t.Fatalf("read the DNS block: %v", err)
	}
	if rest, err = trimDartSpace(rest); err != nil || !strings.HasPrefix(rest, ";") {
		t.Fatalf("the DNS block does not end where its declaration does")
	}
	return value
}

// templateProfile marshals the rules of the template around an optional DNS block.
func templateProfile(t *testing.T, dns *yaml.Node) []byte {
	t.Helper()
	doc := map[string]any{
		"proxy-groups": []map[string]any{
			{"name": "🚀 节点选择", "type": "select", "proxies": []string{"DIRECT"}},
			{"name": "🎯 全球直连", "type": "select", "proxies": []string{"DIRECT", "🚀 节点选择"}},
		},
		"rules": shareLinkTemplateRules(t),
	}
	if dns != nil {
		doc["dns"] = dns
	}
	encoded, err := yaml.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal profile: %v", err)
	}
	return encoded
}

func isDirectTarget(adapter string) bool {
	return adapter == "🎯 全球直连" || adapter == "DIRECT"
}

func TestShareLinkTemplateResolvesDirectDialsOfBlockedNamesAbroad(t *testing.T) {
	withTemplateAssets(t)
	keepTunnel(t)
	level := log.Level()
	t.Cleanup(func() {
		defaults, err := executor.ParseWithBytes([]byte("{}"))
		if err != nil {
			t.Errorf("parse the default config: %v", err)
			return
		}
		hub.ApplyConfig(defaults)
		log.SetLevel(level)
	})

	const (
		abroad       = "203.0.113.1"
		china        = "198.51.100.1"
		cacheAddress = "127.0.0.1"
		playCache    = "rr1---sn-j5o76n7e.googlevideo.com"
		dialName     = "rr2---sn-j5o76n7e.googlevideo.com"
		youtubeEdge  = "rr9---sn-j5o76n7e.googlevideo.com"
		gvt1Cache    = "rr3---sn-j5o76n7e.gvt1-cn.com"
		whitelisted  = "www.cbsnews.com"
	)
	// Stands in for the cache node that dialName resolves to abroad.
	cache, err := net.Listen("tcp", net.JoinHostPort(cacheAddress, "0"))
	if err != nil {
		t.Fatalf("listen for the cache node: %v", err)
	}
	t.Cleanup(func() { _ = cache.Close() })
	// A cache node has the same address at every resolver.
	inChina := map[string]string{playCache + ".": "223.5.5.5", gvt1Cache + ".": "223.5.5.5"}
	abroadAnswers := map[string]string{dialName + ".": cacheAddress}
	for name, address := range inChina {
		abroadAnswers[name] = address
	}
	abroadDNS := startAnsweringDNS(t, abroadAnswers, abroad)
	chinaDNS := startAnsweringDNS(t, inChina, china)

	apply := func(dns *yaml.Node) {
		t.Helper()
		pointServersAt(t, dns, chinaDNS, abroadDNS)
		cfg, err := executor.ParseWithBytes(templateProfile(t, dns))
		if err != nil {
			t.Fatalf("parse profile: %v", err)
		}
		hub.ApplyConfig(cfg)
	}
	apply(shareLinkDnsOf(t))

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	lookup := func(r resolver.Resolver, host string) string {
		t.Helper()
		ips, err := r.LookupIPv4(ctx, host)
		if err != nil || len(ips) == 0 {
			t.Fatalf("lookup %s: %v (%d addresses)", host, err, len(ips))
		}
		return ips[0].String()
	}
	directDial := []struct {
		host string
		want string
	}{
		{host: dialName, want: cacheAddress},
		{host: "rr2---sn-j5o76n7l.xn--ngstr-lra8j.com", want: abroad},
		{host: gvt1Cache, want: "223.5.5.5"},
		{host: "www.apple.com", want: china},
		{host: whitelisted, want: china},
		{host: "www.baidu.com", want: china},
	}
	for _, tc := range directDial {
		if got := lookup(resolver.DirectHostResolver, tc.host); got != tc.want {
			t.Errorf("a direct dial resolves %s to %s, want %s", tc.host, got, tc.want)
		}
	}

	// A proxy sends the address it resolved itself, so a rule lookup keeps its own view.
	ruleLookup := []struct {
		host string
		want string
	}{
		{host: playCache, want: "223.5.5.5"},
		{host: dialName, want: cacheAddress},
		{host: youtubeEdge, want: abroad},
		{host: "www.youtube.com", want: abroad},
		{host: "pypi.org", want: abroad},
		{host: whitelisted, want: china},
		{host: "www.baidu.com", want: china},
	}
	for _, tc := range ruleLookup {
		if got := lookup(resolver.DefaultResolver, tc.host); got != tc.want {
			t.Errorf("a rule lookup resolves %s to %s, want %s", tc.host, got, tc.want)
		}
	}

	routedTo := func(host string) string {
		md := &C.Metadata{NetWork: C.TCP, Type: C.INNER, Host: host, DstPort: 443}
		helper := C.RuleMatchHelper{ResolveIP: func() {
			if md.Resolved() {
				return
			}
			if ip, err := resolver.ResolveIP(ctx, md.Host); err == nil {
				md.DstIP = ip
			}
		}}
		for _, rule := range tunnel.Rules() {
			if matched, adapter := rule.Match(md, helper); matched {
				return adapter
			}
		}
		return ""
	}
	routing := []struct {
		host string
		want string
	}{
		{host: playCache, want: "🎯 全球直连"},
		{host: gvt1Cache, want: "🎯 全球直连"},
		{host: youtubeEdge, want: "🚀 节点选择"},
		{host: "www.youtube.com", want: "🚀 节点选择"},
	}
	for _, tc := range routing {
		if got := routedTo(tc.host); got != tc.want {
			t.Errorf("%s routes to %q, want %q", tc.host, got, tc.want)
		}
	}

	direct := outbound.NewDirect()
	md := &C.Metadata{
		NetWork: C.TCP,
		Type:    C.INNER,
		Host:    dialName,
		DstPort: uint16(cache.Addr().(*net.TCPAddr).Port),
	}
	conn, err := direct.DialContext(ctx, md)
	if err != nil {
		t.Fatalf("DIRECT dial of %s: %v", dialName, err)
	}
	remote := conn.RemoteAddr().String()
	_ = conn.Close()
	if want := cache.Addr().String(); remote != want {
		t.Errorf("DIRECT dialled %s, want the address answered abroad %s", remote, want)
	}
	udp := &C.Metadata{NetWork: C.UDP, Type: C.INNER, Host: dialName, DstPort: 443}
	if err := direct.ResolveUDP(ctx, udp); err != nil {
		t.Fatalf("DIRECT resolve of %s for UDP: %v", dialName, err)
	}
	if got := udp.DstIP.String(); got != cacheAddress {
		t.Errorf("DIRECT resolves %s for UDP to %s, want the address answered abroad %s", dialName, got, cacheAddress)
	}

	control := shareLinkDnsOf(t)
	dnsValue(t, control, "direct-nameserver-follow-policy").Value = "false"
	apply(control)
	if got := lookup(resolver.DirectHostResolver, dialName); got != china {
		t.Errorf("without the switch a direct dial resolves %s to %s, want the China answer %s", dialName, got, china)
	}
}

// A direct dial follows nameserver-policy, so a name that gfw lists and the
// template sends out directly needs the China DNS there ahead of gfw.
func TestShareLinkTemplateKeepsWhitelistedBlockedNamesOnChinaDNS(t *testing.T) {
	withTemplateAssets(t)
	cfg, err := executor.ParseWithBytes(templateProfile(t, nil))
	if err != nil {
		t.Fatalf("parse the template rules: %v", err)
	}
	gfw, err := geodata.LoadGeoSiteMatcher("gfw")
	if err != nil {
		t.Fatalf("load gfw: %v", err)
	}
	loader, err := geodata.GetGeoDataLoader(geodata.LoaderName())
	if err != nil {
		t.Fatalf("get the geodata loader: %v", err)
	}
	entries, err := loader.LoadGeoSite("gfw")
	if err != nil {
		t.Fatalf("read gfw: %v", err)
	}

	// The suffix of the first rule that sends host direct, or empty.
	directSuffix := func(host string) string {
		md := &C.Metadata{NetWork: C.TCP, Type: C.INNER, Host: host, DstPort: 443}
		for _, rule := range cfg.Rules {
			if matched, _ := rule.Match(md, C.RuleMatchHelper{}); matched {
				if rule.RuleType() == C.DomainSuffix && isDirectTarget(rule.Adapter()) {
					return rule.Payload()
				}
				return ""
			}
		}
		return ""
	}
	var candidates []string
	for _, rule := range cfg.Rules {
		if rule.RuleType() == C.DomainSuffix && isDirectTarget(rule.Adapter()) {
			candidates = append(candidates, rule.Payload())
		}
	}
	for _, entry := range entries {
		switch entry.Type {
		case router.Domain_Domain, router.Domain_Full:
			// A name on gfw is met under the name the list carries as well.
			candidates = append(candidates, entry.Value, "sub."+entry.Value)
		}
	}
	routedDirect := map[string]bool{}
	for _, host := range candidates {
		if gfw.ApplyDomain(host) {
			if suffix := directSuffix(host); suffix != "" {
				routedDirect[suffix] = true
			}
		}
	}

	policy := dnsValue(t, shareLinkDnsOf(t), "nameserver-policy")
	if last := len(policy.Content) - 2; last < 0 || policy.Content[last].Value != "geosite:gfw" {
		t.Fatalf("nameserver-policy must end with geosite:gfw, got %d entries", len(policy.Content)/2)
	}
	var whitelisted []string
	for i := 0; i < len(policy.Content)-2; i += 2 {
		for _, name := range strings.Split(policy.Content[i].Value, ",") {
			whitelisted = append(whitelisted, strings.TrimPrefix(name, "+."))
		}
	}
	for suffix := range routedDirect {
		if !slices.Contains(whitelisted, suffix) {
			t.Errorf("%s sends names on gfw direct, so +.%s belongs before geosite:gfw in nameserver-policy", suffix, suffix)
		}
	}
	for _, suffix := range whitelisted {
		if !routedDirect[suffix] {
			t.Errorf("+.%s is in nameserver-policy, but no rule sends a name on gfw to it direct", suffix)
		}
	}
}

// scanDartValue reads the literal that starts source as YAML.
func scanDartValue(source string) (node *yaml.Node, rest string, err error) {
	if source, err = trimDartSpace(source); err != nil {
		return nil, source, err
	}
	if source == "" {
		return nil, source, errors.New("expected a value")
	}
	switch source[0] {
	case '\'':
		var value string
		value, rest, err = scanDartString(source)
		if err != nil {
			return nil, rest, err
		}
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}, rest, nil
	case '{', '[':
		kind, closing := yaml.MappingNode, byte('}')
		if source[0] == '[' {
			kind, closing = yaml.SequenceNode, ']'
		}
		node = &yaml.Node{Kind: kind}
		rest = source[1:]
		for {
			if rest, err = trimDartSpace(rest); err != nil {
				return nil, rest, err
			}
			if rest == "" {
				return nil, rest, errors.New("unterminated collection")
			}
			if rest[0] == closing {
				return node, rest[1:], nil
			}
			var item *yaml.Node
			if item, rest, err = scanDartValue(rest); err != nil {
				return nil, rest, err
			}
			node.Content = append(node.Content, item)
			if kind == yaml.MappingNode {
				if rest, err = trimDartSpace(rest); err != nil || !strings.HasPrefix(rest, ":") {
					if err == nil {
						err = errors.New("expected ':' after a map key")
					}
					return nil, rest, err
				}
				if item, rest, err = scanDartValue(rest[1:]); err != nil {
					return nil, rest, err
				}
				node.Content = append(node.Content, item)
			}
			if rest, err = trimDartSpace(rest); err != nil {
				return nil, rest, err
			}
			rest = strings.TrimPrefix(rest, ",")
		}
	default:
		end := strings.IndexAny(source, " \t\r\n,}]:")
		if end < 0 {
			end = len(source)
		}
		switch word := source[:end]; word {
		case "true", "false":
			return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: word}, source[end:], nil
		case "null":
			return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null"}, source[end:], nil
		default:
			return nil, source, fmt.Errorf("unsupported literal %q", word)
		}
	}
}

// trimDartSpace skips whitespace and line comments.
func trimDartSpace(source string) (string, error) {
	for {
		source = strings.TrimLeftFunc(source, unicode.IsSpace)
		if !strings.HasPrefix(source, "//") {
			return source, nil
		}
		end := strings.IndexByte(source, '\n')
		if end < 0 {
			return "", errors.New("unterminated comment")
		}
		source = source[end:]
	}
}

// scanDartString reads the single-quoted string that starts source.
func scanDartString(source string) (value, rest string, err error) {
	var out strings.Builder
	for i := 1; i < len(source); i++ {
		c := source[i]
		if c == '\'' {
			return out.String(), source[i+1:], nil
		}
		if c == '\\' {
			i++
			if i == len(source) {
				break
			}
			switch source[i] {
			case 'n':
				c = '\n'
			case 't':
				c = '\t'
			case '\'', '\\':
				c = source[i]
			default:
				return "", "", fmt.Errorf("unsupported escape \\%c", source[i])
			}
		}
		out.WriteByte(c)
	}
	return "", "", errors.New("unterminated string")
}

func dnsValue(t *testing.T, mapping *yaml.Node, key string) *yaml.Node {
	t.Helper()
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	t.Fatalf("the template DNS block has no %q", key)
	return nil
}

// pointServersAt sends the China DNS servers of the block to china and the
// overseas ones to abroad, told apart by the template list they share.
func pointServersAt(t *testing.T, dns *yaml.Node, china, abroad string) {
	t.Helper()
	chinaList := dnsValue(t, dns, "nameserver")
	abroadList := dnsValue(t, dns, "fallback")
	policy := dnsValue(t, dns, "nameserver-policy")
	for i := 1; i < len(policy.Content); i += 2 {
		if sameScalars(policy.Content[i], abroadList) {
			policy.Content[i] = abroadList
		} else {
			policy.Content[i] = chinaList
		}
	}
	for _, key := range []string{"nameserver", "direct-nameserver", "proxy-server-nameserver"} {
		setScalars(dnsValue(t, dns, key), china)
	}
	setScalars(abroadList, abroad)
}

func setScalars(sequence *yaml.Node, values ...string) {
	sequence.Content = nil
	for _, value := range values {
		sequence.Content = append(sequence.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value})
	}
}

func sameScalars(a, b *yaml.Node) bool {
	if len(a.Content) != len(b.Content) {
		return false
	}
	for i := range a.Content {
		if a.Content[i].Value != b.Content[i].Value {
			return false
		}
	}
	return true
}

func startAnsweringDNS(t *testing.T, answers map[string]string, otherwise string) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for a fake resolver: %v", err)
	}
	mux := D.NewServeMux()
	mux.HandleFunc(".", func(w D.ResponseWriter, request *D.Msg) {
		reply := new(D.Msg)
		reply.SetReply(request)
		if len(request.Question) == 1 && request.Question[0].Qtype == D.TypeA {
			answer := answers[request.Question[0].Name]
			if answer == "" {
				answer = otherwise
			}
			reply.Answer = []D.RR{&D.A{
				Hdr: D.RR_Header{Name: request.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 60},
				A:   net.ParseIP(answer),
			}}
		}
		_ = w.WriteMsg(reply)
	})
	server := &D.Server{PacketConn: conn, Handler: mux}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return conn.LocalAddr().String()
}
