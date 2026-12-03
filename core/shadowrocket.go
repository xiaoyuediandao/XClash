package core

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/metacubex/mihomo/common/convert"
	tlsC "github.com/metacubex/mihomo/component/tls"
)

func decodeShareLinkLine(line string) []map[string]any {
	trimmed := strings.TrimSpace(strings.TrimRight(line, "\r"))
	if trimmed == "" {
		return []map[string]any{}
	}
	if !strings.Contains(trimmed, "://") {
		if hasWireGuardSectionHeaders(trimmed) {
			if proxies, err := parseWireGuardConf(trimmed, ""); err == nil && len(proxies) > 0 {
				return proxies
			}
		}
		return []map[string]any{}
	}
	proxies, err := convertSingleShareLink(trimmed)
	if err != nil || len(proxies) == 0 {
		return []map[string]any{}
	}
	for _, proxy := range proxies {
		normalizeProxyCertFingerprint(proxy)
		stripConflictingUtlsFingerprint(proxy)
	}
	return proxies
}

func normalizeProxyCertFingerprint(proxy map[string]any) {
	if proxy == nil {
		return
	}
	raw, ok := proxy["fingerprint"].(string)
	if !ok {
		return
	}
	normalized := normalizeCertFingerprint(raw)
	if normalized == "" {
		delete(proxy, "fingerprint")
		return
	}
	proxy["fingerprint"] = normalized
}

func normalizeCertFingerprint(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	for _, prefix := range []string{"sha256:", "sha256/", "sha-256:", "sha-256/"} {
		if strings.HasPrefix(lower, prefix) {
			s = strings.TrimSpace(s[len(prefix):])
			break
		}
	}
	compactHex := strings.NewReplacer(":", "", "-", "", " ", "").Replace(s)
	if len(compactHex) == 64 {
		if _, err := hex.DecodeString(compactHex); err == nil {
			return strings.ToLower(compactHex)
		}
	}
	if decoded, ok := decodeBase64Bytes(s); ok && len(decoded) == 32 {
		return hex.EncodeToString(decoded)
	}
	return s
}

func stripConflictingUtlsFingerprint(proxy map[string]any) {
	if proxy == nil {
		return
	}
	fp, _ := proxy["client-fingerprint"].(string)
	if strings.TrimSpace(fp) == "" {
		return
	}
	proxyType := strings.ToLower(strings.TrimSpace(fmt.Sprint(proxy["type"])))
	switch proxyType {
	case "trojan", "vless", "vmess", "anytls", "http":
	default:
		return
	}
	if reality, ok := proxy["reality-opts"].(map[string]any); ok && len(reality) > 0 {
		return
	}
	network := strings.ToLower(strings.TrimSpace(proxyFields(proxy).str("network")))
	if network != "" && network != "tcp" {
		return
	}
	alpn := proxyFields(proxy).list("alpn")
	if len(alpn) == 0 {
		return
	}
	firstAlpn := strings.ToLower(strings.TrimSpace(alpn[0]))
	if firstAlpn == "" || firstAlpn == "h2" {
		return
	}
	delete(proxy, "client-fingerprint")
}

func convertShareLinkSubscription(buf []byte) ([]map[string]any, error) {
	data := decodeSubscriptionPayload(buf)
	if hasWireGuardSectionHeaders(string(data)) {
		if wgProxies, err := parseWireGuardConf(string(data), ""); err == nil && len(wgProxies) > 0 {
			return wgProxies, nil
		}
	}
	rawLines := bytes.Split(data, []byte("\n"))
	proxies := make([]map[string]any, 0, len(rawLines))
	names := make(map[string]int, len(rawLines))

	for _, raw := range rawLines {
		converted := decodeShareLinkLine(string(raw))
		for _, proxy := range converted {
			name, _ := proxy["name"].(string)
			if name == "" {
				server, _ := proxy["server"].(string)
				port := fmt.Sprint(proxy["port"])
				if server != "" && port != "" && port != "<nil>" {
					name = net.JoinHostPort(server, port)
				}
			}
			proxy["name"] = nextUniqueProxyName(names, name)
			proxies = append(proxies, proxy)
		}
	}

	if len(proxies) == 0 {
		return nil, fmt.Errorf("convert v2ray subscribe error: format invalid")
	}
	return proxies, nil
}

func decodeSubscriptionPayload(buf []byte) []byte {
	if bytes.Contains(buf, []byte("://")) || hasWireGuardSectionHeaders(string(buf)) {
		return buf
	}
	compact := make([]byte, 0, len(buf))
	for _, b := range buf {
		switch b {
		case ' ', '\t', '\r', '\n':
		default:
			compact = append(compact, b)
		}
	}
	if decoded, ok := decodeBase64Bytes(string(compact)); ok &&
		(bytes.Contains(decoded, []byte("://")) || hasWireGuardSectionHeaders(string(decoded))) {
		return decoded
	}
	return convert.DecodeBase64(buf)
}

func nextUniqueProxyName(names map[string]int, name string) string {
	if index, ok := names[name]; ok {
		index++
		names[name] = index
		return fmt.Sprintf("%s-%02d", name, index)
	}
	names[name] = 0
	return name
}

type rawShareURI struct {
	scheme   string
	auth     string
	query    url.Values
	hasQuery bool
	fragment string
}

func splitRawShareURI(line string) (rawShareURI, bool) {
	scheme, rest, ok := strings.Cut(line, "://")
	if !ok {
		return rawShareURI{}, false
	}
	beforeFrag, rawFrag, _ := strings.Cut(rest, "#")
	rawAuth, rawQuery, hasQuery := strings.Cut(beforeFrag, "?")
	fragment := rawFrag
	if unescaped, err := url.PathUnescape(rawFrag); err == nil {
		fragment = unescaped
	}
	return rawShareURI{
		scheme:   strings.ToLower(strings.TrimSpace(scheme)),
		auth:     rawAuth,
		query:    parseLooseQuery(rawQuery),
		hasQuery: hasQuery,
		fragment: fragment,
	}, true
}

func parseLooseQuery(rawQuery string) url.Values {
	values := make(url.Values)
	for rawQuery != "" {
		var pair string
		pair, rawQuery, _ = strings.Cut(rawQuery, "&")
		if pair == "" {
			continue
		}
		rawKey, rawVal, _ := strings.Cut(pair, "=")
		key, err := url.QueryUnescape(rawKey)
		if err != nil {
			key = rawKey
		}
		val, err := url.QueryUnescape(rawVal)
		if err != nil {
			val = rawVal
		}
		values.Add(key, val)
	}
	return values
}

func decodeBase64Bytes(s string) ([]byte, bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return nil, false
	}
	normalized := strings.NewReplacer("-", "+", "_", "/").Replace(trimmed)
	normalized = strings.TrimRight(normalized, "=")
	decoded, err := base64.RawStdEncoding.DecodeString(normalized)
	if err != nil {
		return nil, false
	}
	return decoded, true
}

func decodeBase64String(s string) (string, bool) {
	decoded, ok := decodeBase64Bytes(s)
	if !ok || !utf8.Valid(decoded) {
		return "", false
	}
	return string(decoded), true
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func isTruthyParam(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func hasAnyParam(query url.Values, keys ...string) (string, bool) {
	for _, key := range keys {
		if values, ok := query[key]; ok && len(values) > 0 {
			return values[0], true
		}
	}
	return "", false
}

func splitValidHostPort(addr string) (string, string, bool) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || port == "" {
		return "", "", false
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return "", "", false
	}
	return host, port, true
}

func unescapePart(s string) string {
	if unescaped, err := url.PathUnescape(s); err == nil {
		return unescaped
	}
	return s
}

func normalizeClientFingerprint(fp string) string {
	trimmed := strings.TrimSpace(fp)
	if trimmed == "" || strings.EqualFold(trimmed, "none") {
		return ""
	}
	lower := strings.ToLower(trimmed)
	if _, ok := tlsC.GetFingerprint(lower); ok {
		return lower
	}
	switch {
	case lower == "safari16_0":
		return "safari16"
	case strings.HasPrefix(lower, "chrome"):
		return "chrome"
	case strings.HasPrefix(lower, "firefox"):
		return "firefox"
	case strings.HasPrefix(lower, "safari"):
		return "safari"
	case strings.HasPrefix(lower, "edge"):
		return "edge"
	case strings.HasPrefix(lower, "ios"):
		return "ios"
	case strings.HasPrefix(lower, "android"):
		return "android"
	case strings.HasPrefix(lower, "360"):
		return "360"
	case strings.HasPrefix(lower, "qq"):
		return "qq"
	default:
		return trimmed
	}
}

func normalizeVMessCipher(cipher string) string {
	switch strings.ToLower(strings.TrimSpace(cipher)) {
	case "", "auto":
		return "auto"
	case "chacha20-poly1305", "chacha20-ietf-poly1305":
		return "chacha20-poly1305"
	case "aes-128-gcm":
		return "aes-128-gcm"
	case "none", "zero":
		return "none"
	default:
		return strings.ToLower(strings.TrimSpace(cipher))
	}
}

func extractEarlyDataFromPath(rawPath string) (cleanPath, ed, eh string) {
	cleanPath = rawPath
	if !strings.Contains(rawPath, "?") {
		return cleanPath, "", ""
	}
	parsed, err := url.Parse(rawPath)
	if err != nil {
		return cleanPath, "", ""
	}
	pq := parsed.Query()
	ed = pq.Get("ed")
	eh = pq.Get("eh")
	if ed == "" && eh == "" {
		return cleanPath, "", ""
	}
	pq.Del("ed")
	pq.Del("eh")
	parsed.RawQuery = pq.Encode()
	return parsed.String(), ed, eh
}

func parseObfsParam(raw string) (string, map[string]string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if !strings.HasPrefix(trimmed, "{") {
		return trimmed, nil
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return trimmed, nil
	}
	var host string
	headers := map[string]string{}
	for k, v := range parsed {
		var val string
		switch typed := v.(type) {
		case string:
			val = strings.TrimSpace(typed)
		case []any:
			for _, item := range typed {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					val = strings.TrimSpace(s)
					break
				}
			}
		}
		if val == "" {
			continue
		}
		if strings.EqualFold(k, "host") {
			if host == "" {
				host = val
			}
			continue
		}
		headers[k] = val
	}
	if len(headers) == 0 {
		headers = nil
	}
	return host, headers
}

func mergeTransportHeaders(proxy map[string]any, headers map[string]string) {
	if len(headers) == 0 {
		return
	}
	if wsOpts, ok := proxy["ws-opts"].(map[string]any); ok {
		dst, _ := wsOpts["headers"].(map[string]any)
		if dst == nil {
			dst = make(map[string]any)
			wsOpts["headers"] = dst
		}
		for k, v := range headers {
			dst[k] = v
		}
		return
	}
	if httpOpts, ok := proxy["http-opts"].(map[string]any); ok {
		dst, _ := httpOpts["headers"].(map[string]any)
		if dst == nil {
			dst = make(map[string]any)
			httpOpts["headers"] = dst
		}
		for k, v := range headers {
			dst[k] = []string{v}
		}
		return
	}
	if xhttpOpts, ok := proxy["xhttp-opts"].(map[string]any); ok {
		dst, _ := xhttpOpts["headers"].(map[string]any)
		if dst == nil {
			dst = make(map[string]any)
			xhttpOpts["headers"] = dst
		}
		for k, v := range headers {
			dst[k] = v
		}
	}
}

func splitIPv6Hysteria2Ports(auth string) (string, string) {
	userinfo := ""
	hostPort := auth
	if at := strings.LastIndex(auth, "@"); at >= 0 {
		userinfo = auth[:at+1]
		hostPort = auth[at+1:]
	}
	if !strings.HasPrefix(hostPort, "[") {
		return auth, ""
	}
	closeIdx := strings.Index(hostPort, "]")
	if closeIdx < 0 || closeIdx+2 > len(hostPort) || hostPort[closeIdx+1] != ':' {
		return auth, ""
	}
	host := hostPort[:closeIdx+1]
	ports := hostPort[closeIdx+2:]
	if !strings.ContainsAny(ports, ",-") {
		return auth, ""
	}
	first := ports
	if k := strings.IndexAny(ports, ",-"); k >= 0 {
		first = ports[:k]
	}
	if first == "" {
		return auth, ""
	}
	return userinfo + host + ":" + first, ports
}

func resolveFragment(uri rawShareURI) string {
	if uri.fragment != "" {
		return uri.fragment
	}
	return firstNonEmpty(uri.query.Get("remarks"), uri.query.Get("remark"), uri.query.Get("title"))
}

func applyCommonPostPatches(proxy map[string]any, query url.Values) {
	if val, ok := hasAnyParam(query, "udp"); ok && val != "" {
		proxy["udp"] = isTruthyParam(val)
	}
	if val, ok := hasAnyParam(query, "tfo", "fast-open", "fastopen"); ok && isTruthyParam(val) {
		proxy["tfo"] = true
	}
}

func convertSingleShareLink(line string) ([]map[string]any, error) {
	uri, ok := splitRawShareURI(line)
	if !ok {
		return nil, fmt.Errorf("invalid share link")
	}
	switch uri.scheme {
	case "vless", "vmess":
		return convertVShareURI(line, uri)
	case "ss":
		return convertShadowsocksURI(line, uri)
	case "ssr":
		return convertShadowsocksRURI(line, uri)
	case "trojan", "trojan-go":
		return convertTrojanURI(line, uri)
	case "hysteria2", "hy2", "hysteria2+realm", "hy2+realm":
		return convertHysteria2URI(line, uri)
	case "hysteria":
		return convertHysteriaURI(line, uri)
	case "tuic":
		return convertTuicURI(line, uri)
	case "anytls":
		return convertAnyTLSURI(line, uri)
	case "socks", "socks5", "socks5h", "http", "https":
		return convertSocksOrHTTPURI(line, uri)
	case "wg", "wireguard":
		return convertWireGuardURI(uri)
	case "snell":
		return convertSnellURI(uri)
	case "ssh":
		return convertSSHURI(uri)
	case "mieru", "mierus":
		return convertMieruURI(line, uri)
	case "sudoku":
		return convertSudokuURI(uri)
	case "relay", "gost", "gost-relay":
		return convertGostRelayURI(uri)
	case "trusttunnel", "tt":
		return convertTrustTunnelURI(uri)
	case "masque":
		return convertMasqueURI(uri)
	case "shadowquic", "sq":
		return convertShadowQuicURI(uri)
	default:
		return convert.ConvertsV2Ray([]byte(line))
	}
}

func decodeAuthorityIfEncoded(rawAuth string, requireAt bool) string {
	candidate := strings.TrimSuffix(rawAuth, "/")
	if strings.Contains(candidate, ":") || (requireAt && strings.Contains(candidate, "@")) {
		return candidate
	}
	decoded, ok := decodeBase64String(candidate)
	if !ok {
		return candidate
	}
	if requireAt && !strings.Contains(decoded, "@") {
		return candidate
	}
	hostPort := decoded
	if idx := strings.LastIndex(decoded, "@"); idx >= 0 {
		hostPort = decoded[idx+1:]
	}
	checkHostPort := hostPort
	if comma := strings.IndexAny(hostPort, ",-"); comma > 0 {
		if colon := strings.LastIndex(hostPort[:comma], ":"); colon > 0 {
			checkHostPort = hostPort[:comma]
		}
	}
	if _, _, valid := splitValidHostPort(checkHostPort); !valid {
		return candidate
	}
	return decoded
}

func convertVShareURI(line string, uri rawShareURI) ([]map[string]any, error) {
	if uri.scheme == "vmess" && !uri.hasQuery {
		if decoded, ok := decodeBase64String(strings.TrimSuffix(uri.auth, "/")); ok && strings.HasPrefix(strings.TrimSpace(decoded), "{") {
			reencoded := "vmess://" + base64.StdEncoding.EncodeToString([]byte(decoded))
			proxies, err := convert.ConvertsV2Ray([]byte(reencoded))
			if err == nil && len(proxies) > 0 && uri.fragment != "" {
				if name, _ := proxies[0]["name"].(string); name == "" {
					proxies[0]["name"] = uri.fragment
				}
			}
			return proxies, err
		}
	}

	auth := decodeAuthorityIfEncoded(uri.auth, true)
	atIdx := strings.LastIndex(auth, "@")
	if atIdx <= 0 {
		return convert.ConvertsV2Ray([]byte(line))
	}
	userPart := auth[:atIdx]
	hostPort := auth[atIdx+1:]
	host, port, validHost := splitValidHostPort(hostPort)
	if !validHost {
		return convert.ConvertsV2Ray([]byte(line))
	}

	query := uri.query
	uuid := unescapePart(userPart)
	if method, restUUID, hasColon := strings.Cut(userPart, ":"); hasColon && restUUID != "" {
		uuid = unescapePart(restUUID)
		method = unescapePart(method)
		if uri.scheme == "vless" {
			if query.Get("encryption") == "" && strings.HasPrefix(method, "mlkem768x25519plus.") {
				query.Set("encryption", method)
			}
		} else if query.Get("encryption") == "" {
			query.Set("encryption", normalizeVMessCipher(method))
		}
	} else if uri.scheme == "vmess" && query.Get("encryption") != "" {
		query.Set("encryption", normalizeVMessCipher(query.Get("encryption")))
	}

	if query.Get("security") == "" {
		switch {
		case query.Get("pbk") != "" || isTruthyParam(query.Get("reality")):
			query.Set("security", "reality")
		case isTruthyParam(query.Get("tls")) || query.Get("xtls") == "1" || query.Get("xtls") == "2":
			query.Set("security", "tls")
		}
	}

	if uri.scheme == "vless" && query.Get("flow") == "" {
		switch query.Get("xtls") {
		case "2":
			query.Set("flow", "xtls-rprx-vision")
		case "1":
			query.Set("flow", "xtls-rprx-direct")
		}
	}

	if sni := firstNonEmpty(query.Get("sni"), query.Get("peer"), query.Get("tlsServerName")); sni != "" {
		query.Set("sni", sni)
	}
	if query.Get("sid") == "" && query.Get("shortId") != "" {
		query.Set("sid", query.Get("shortId"))
	}
	rawFP := firstNonEmpty(query.Get("fp"), query.Get("fingerprint"))
	fpExplicitNone := strings.EqualFold(strings.TrimSpace(rawFP), "none")
	if fp := normalizeClientFingerprint(rawFP); fp != "" {
		query.Set("fp", fp)
	} else {
		query.Del("fp")
	}
	if pcs := firstNonEmpty(query.Get("pcs"), query.Get("hpkp"), query.Get("pinSHA256")); pcs != "" {
		query.Set("pcs", pcs)
	}

	obfs := strings.ToLower(query.Get("obfs"))
	isMKCP := false
	if query.Get("type") == "" && obfs != "" {
		switch obfs {
		case "websocket", "ws":
			query.Set("type", "ws")
		case "http":
			query.Set("type", "tcp")
			if query.Get("headerType") == "" {
				query.Set("headerType", "http")
			}
		case "h2", "http2":
			query.Set("type", "http")
		case "grpc":
			query.Set("type", "grpc")
			if query.Get("serviceName") == "" && query.Get("path") != "" {
				query.Set("serviceName", query.Get("path"))
			}
		case "httpupgrade":
			query.Set("type", "httpupgrade")
		case "xhttp", "splithttp":
			query.Set("type", "xhttp")
		case "kcp", "mkcp":
			isMKCP = true
			query.Set("type", "tcp")
		default:
			query.Set("type", "tcp")
		}
	}

	var extraHeaders map[string]string
	if !isMKCP {
		rawHost := query.Get("host")
		if rawHost != "" {
			parsedHost, parsedHeaders := parseObfsParam(rawHost)
			query.Set("host", parsedHost)
			extraHeaders = parsedHeaders
		} else if rawObfsParam := query.Get("obfsParam"); rawObfsParam != "" {
			parsedHost, parsedHeaders := parseObfsParam(rawObfsParam)
			if parsedHost != "" {
				query.Set("host", parsedHost)
			}
			extraHeaders = parsedHeaders
		}
	}
	if query.Get("sni") == "" && query.Get("host") != "" &&
		(strings.HasSuffix(strings.ToLower(query.Get("security")), "tls") ||
			strings.EqualFold(query.Get("security"), "reality")) {
		query.Set("sni", query.Get("host"))
	}

	netType := strings.ToLower(query.Get("type"))
	if netType == "ws" || netType == "httpupgrade" {
		rawPath := query.Get("path")
		if rawPath == "" && obfs != "" {
			rawPath = "/"
		}
		cleanPath, ed, eh := extractEarlyDataFromPath(rawPath)
		if rawPath != "" {
			query.Set("path", cleanPath)
		}
		if ed != "" && query.Get("ed") == "" {
			query.Set("ed", ed)
		}
		if eh != "" && query.Get("eh") == "" {
			query.Set("eh", eh)
		}
	}

	normalized := shareURL(uri.scheme, url.User(uuid), net.JoinHostPort(host, port), query, resolveFragment(uri))
	proxies, err := convert.ConvertsV2Ray([]byte(normalized))
	if err != nil || len(proxies) == 0 {
		return proxies, err
	}

	proxy := proxies[0]
	if fpExplicitNone {
		delete(proxy, "client-fingerprint")
	}
	mergeTransportHeaders(proxy, extraHeaders)
	if val, hasInsecure := hasAnyParam(query, "allowInsecure", "insecure", "allow_insecure", "skip-cert-verify"); hasInsecure && val != "" {
		proxy["skip-cert-verify"] = isTruthyParam(val)
	}
	if uri.scheme == "vmess" {
		if aidStr := query.Get("alterId"); aidStr != "" {
			if aid, convErr := strconv.Atoi(aidStr); convErr == nil {
				proxy["alterId"] = aid
			}
		}
		if isMKCP {
			proxy["network"] = "mkcp"
			mkcpOpts := map[string]any{}
			if rawParam := query.Get("obfsParam"); rawParam != "" {
				var parsed map[string]any
				if json.Unmarshal([]byte(rawParam), &parsed) == nil {
					if header, ok := parsed["header"].(string); ok && header != "" {
						mkcpOpts["header"] = header
					}
					if seed, ok := parsed["seed"].(string); ok && seed != "" {
						mkcpOpts["seed"] = seed
					}
				} else {
					mkcpOpts["header"] = rawParam
				}
			}
			if len(mkcpOpts) > 0 {
				proxy["mkcp-opts"] = mkcpOpts
			}
		}
	}
	applyCommonPostPatches(proxy, query)
	return proxies, nil
}

func parsePluginKeyValues(plugin string) map[string]string {
	result := make(map[string]string)
	parts := strings.Split(plugin, ";")
	for i, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if i == 0 && !strings.Contains(part, "=") {
			result["pluginName"] = part
			continue
		}
		k, v, hasEq := strings.Cut(part, "=")
		if !hasEq {
			result[k] = "1"
			continue
		}
		result[k] = v
	}
	return result
}

func convertShadowsocksURI(line string, uri rawShareURI) ([]map[string]any, error) {
	auth := decodeAuthorityIfEncoded(uri.auth, true)
	atIdx := strings.LastIndex(auth, "@")
	if atIdx <= 0 {
		return convert.ConvertsV2Ray([]byte(line))
	}
	userPart := auth[:atIdx]
	hostPort := auth[atIdx+1:]
	host, port, validHost := splitValidHostPort(hostPort)
	if !validHost {
		return convert.ConvertsV2Ray([]byte(line))
	}

	var cipher, password string
	if c, p, hasColon := strings.Cut(userPart, ":"); hasColon {
		cipher = unescapePart(c)
		password = unescapePart(p)
	} else if decodedUser, ok := decodeBase64String(unescapePart(userPart)); ok {
		var hasColon bool
		cipher, password, hasColon = strings.Cut(decodedUser, ":")
		if !hasColon {
			return convert.ConvertsV2Ray([]byte(line))
		}
	} else {
		return convert.ConvertsV2Ray([]byte(line))
	}

	query := uri.query
	if query.Get("plugin") == "" && query.Get("obfs") != "" {
		obfs := strings.ToLower(query.Get("obfs"))
		obfsParamHost, _ := parseObfsParam(query.Get("obfsParam"))
		obfsHost := firstNonEmpty(obfsParamHost, query.Get("obfs-host"), query.Get("host"), query.Get("peer"), query.Get("sni"))
		switch obfs {
		case "http", "simple_obfs_http":
			query.Set("plugin", "obfs-local;obfs=http;obfs-host="+obfsHost)
		case "tls", "simple_obfs_tls":
			query.Set("plugin", "obfs-local;obfs=tls;obfs-host="+obfsHost)
		case "websocket", "ws", "wss":
			wsPath := firstNonEmpty(query.Get("path"), "/")
			plugin := "v2ray-plugin;mode=websocket;host=" + obfsHost + ";path=" + wsPath
			if obfs == "wss" || isTruthyParam(query.Get("tls")) {
				plugin += ";tls"
			}
			query.Set("plugin", plugin)
		}
	}

	normalized := shareURL("ss", url.UserPassword(cipher, password), net.JoinHostPort(host, port), query, resolveFragment(uri))
	proxies, err := convert.ConvertsV2Ray([]byte(normalized))
	if err != nil || len(proxies) == 0 {
		return proxies, err
	}

	proxy := proxies[0]
	if fp := normalizeClientFingerprint(firstNonEmpty(query.Get("fp"), query.Get("fingerprint"))); fp != "" {
		proxy["client-fingerprint"] = fp
	}
	applyShadowTLSIfPresent(proxy, query)
	if proxy["plugin"] == "v2ray-plugin" {
		if opts, ok := proxy["plugin-opts"].(map[string]any); ok {
			if rawPath, _ := opts["path"].(string); rawPath != "" {
				cleanPath, ed, _ := extractEarlyDataFromPath(rawPath)
				opts["path"] = cleanPath
				if ed == "0" {
					opts["v2ray-http-upgrade-fast-open"] = true
				}
			}
			if val, hasInsecure := hasAnyParam(query, "allowInsecure", "insecure", "allow_insecure", "skip-cert-verify"); hasInsecure && val != "" {
				opts["skip-cert-verify"] = isTruthyParam(val)
			}
			if val, hasMux := hasAnyParam(query, "mux"); hasMux && val != "" {
				opts["mux"] = isTruthyParam(val)
			}
		}
	}
	applyCommonPostPatches(proxy, query)
	return proxies, nil
}

func convertShadowsocksRURI(line string, uri rawShareURI) ([]map[string]any, error) {
	decoded, ok := decodeBase64String(strings.TrimSuffix(uri.auth, "/"))
	if !ok {
		return convert.ConvertsV2Ray([]byte(line))
	}
	reencoded := "ssr://" + base64.RawURLEncoding.EncodeToString([]byte(decoded))
	proxies, err := convert.ConvertsV2Ray([]byte(reencoded))
	if err == nil && len(proxies) > 0 && uri.fragment != "" {
		if name, _ := proxies[0]["name"].(string); name == "" {
			proxies[0]["name"] = uri.fragment
		}
	}
	return proxies, err
}

func convertTrojanURI(line string, uri rawShareURI) ([]map[string]any, error) {
	auth := decodeAuthorityIfEncoded(uri.auth, true)
	atIdx := strings.LastIndex(auth, "@")
	if atIdx <= 0 {
		return convert.ConvertsV2Ray([]byte(line))
	}
	password := unescapePart(auth[:atIdx])
	hostPort := strings.TrimSuffix(auth[atIdx+1:], "/")
	host, port, validHost := splitValidHostPort(hostPort)
	if !validHost {
		trimmedHost := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(hostPort), "]"), "[")
		if trimmedHost == "" || strings.ContainsAny(trimmedHost, " /\\") {
			return convert.ConvertsV2Ray([]byte(line))
		}
		host = trimmedHost
		port = "443"
	}

	query := uri.query
	if val, hasInsecure := hasAnyParam(query, "allowInsecure", "insecure", "allow_insecure", "skip-cert-verify"); hasInsecure && val != "" {
		if isTruthyParam(val) {
			query.Set("allowInsecure", "1")
		} else {
			query.Set("allowInsecure", "0")
		}
	}
	rawFP := firstNonEmpty(query.Get("fp"), query.Get("fingerprint"))
	fpExplicitNone := strings.EqualFold(strings.TrimSpace(rawFP), "none")
	if fp := normalizeClientFingerprint(rawFP); fp != "" {
		query.Set("fp", fp)
	} else {
		query.Del("fp")
	}
	if pcs := firstNonEmpty(query.Get("pcs"), query.Get("hpkp"), query.Get("pinSHA256")); pcs != "" {
		query.Set("pcs", pcs)
	}

	obfsParamHost, obfsHeaders := parseObfsParam(query.Get("obfsParam"))
	rawHost, rawHostHeaders := parseObfsParam(query.Get("host"))
	if len(rawHostHeaders) > 0 {
		if obfsHeaders == nil {
			obfsHeaders = rawHostHeaders
		} else {
			for k, v := range rawHostHeaders {
				obfsHeaders[k] = v
			}
		}
	}

	var wsHost string
	if plugin := query.Get("plugin"); plugin != "" && query.Get("type") == "" {
		kv := parsePluginKeyValues(plugin)
		mode := strings.ToLower(firstNonEmpty(kv["obfs"], kv["mode"]))
		if mode == "websocket" || mode == "ws" {
			query.Set("type", "ws")
			wsHost = firstNonEmpty(kv["obfs-host"], kv["host"], obfsParamHost, rawHost)
			wsPath := firstNonEmpty(kv["obfs-uri"], kv["path"], query.Get("path"), "/")
			query.Set("path", wsPath)
		}
	}

	obfs := strings.ToLower(query.Get("obfs"))
	if query.Get("type") == "" && obfs != "" {
		switch obfs {
		case "websocket", "ws":
			query.Set("type", "ws")
		case "httpupgrade":
			query.Set("type", "httpupgrade")
		case "grpc":
			query.Set("type", "grpc")
			if query.Get("serviceName") == "" && query.Get("path") != "" {
				query.Set("serviceName", query.Get("path"))
			}
		}
	}
	if wsHost == "" {
		wsHost = firstNonEmpty(rawHost, obfsParamHost)
	}
	if sni := firstNonEmpty(query.Get("sni"), query.Get("peer"), query.Get("tlsServerName"), wsHost); sni != "" {
		query.Set("sni", sni)
	}

	netType := strings.ToLower(query.Get("type"))
	if netType == "original" || netType == "tcp" {
		query.Del("type")
		netType = ""
	}
	var ed, eh string
	if netType == "ws" || netType == "httpupgrade" {
		rawPath := query.Get("path")
		if rawPath == "" && (obfs != "" || query.Get("plugin") != "") {
			rawPath = "/"
		}
		var cleanPath string
		cleanPath, ed, eh = extractEarlyDataFromPath(rawPath)
		if rawPath != "" {
			query.Set("path", cleanPath)
		}
		if ed == "" {
			ed = query.Get("ed")
		}
		if eh == "" {
			eh = query.Get("eh")
		}
	}

	normalized := shareURL("trojan", url.User(password), net.JoinHostPort(host, port), query, resolveFragment(uri))
	proxies, err := convert.ConvertsV2Ray([]byte(normalized))
	if err != nil || len(proxies) == 0 {
		return proxies, err
	}

	proxy := proxies[0]
	if fpExplicitNone {
		delete(proxy, "client-fingerprint")
	}
	if wsOpts, ok := proxy["ws-opts"].(map[string]any); ok {
		headers, _ := wsOpts["headers"].(map[string]any)
		if headers == nil {
			headers = make(map[string]any)
			wsOpts["headers"] = headers
		}
		if wsHost != "" {
			headers["Host"] = wsHost
		}
		for k, v := range obfsHeaders {
			headers[k] = v
		}
		if ed != "" {
			if med, convErr := strconv.Atoi(ed); convErr == nil {
				if netType == "httpupgrade" {
					wsOpts["v2ray-http-upgrade-fast-open"] = true
				} else if med > 0 {
					wsOpts["max-early-data"] = med
					wsOpts["early-data-header-name"] = firstNonEmpty(eh, "Sec-WebSocket-Protocol")
				}
			}
		}
		if eh != "" && netType != "httpupgrade" {
			wsOpts["early-data-header-name"] = eh
		}
	}
	if pbk := query.Get("pbk"); pbk != "" {
		proxy["reality-opts"] = map[string]any{
			"public-key": pbk,
			"short-id":   firstNonEmpty(query.Get("sid"), query.Get("shortId")),
		}
	}
	if enc := query.Get("encryption"); strings.HasPrefix(strings.ToLower(enc), "ss;") {
		if method, ssPass, ok := strings.Cut(enc[3:], ":"); ok && ssPass != "" {
			proxy["ss-opts"] = map[string]any{
				"enabled":  true,
				"method":   strings.ToUpper(strings.TrimSpace(method)),
				"password": ssPass,
			}
		}
	}
	applyCommonPostPatches(proxy, query)
	return proxies, nil
}

func rebuildRawAuthorityURI(scheme, auth string, query url.Values, fragment string) string {
	rebuilt := scheme + "://" + auth
	if encodedQuery := query.Encode(); encodedQuery != "" {
		rebuilt += "?" + encodedQuery
	}
	if fragment != "" {
		rebuilt += "#" + url.PathEscape(fragment)
	}
	return rebuilt
}

func convertHysteria2URI(line string, uri rawShareURI) ([]map[string]any, error) {
	query := uri.query
	if sni := firstNonEmpty(query.Get("sni"), query.Get("peer")); sni != "" {
		query.Set("sni", sni)
	}
	if obfs := query.Get("obfs"); strings.EqualFold(obfs, "none") {
		query.Del("obfs")
	}
	if obfsPassword := firstNonEmpty(
		query.Get("obfs-password"),
		query.Get("obfsPassword"),
		query.Get("obfs_password"),
		query.Get("obfsParam"),
	); obfsPassword != "" {
		query.Set("obfs-password", obfsPassword)
	}
	if val, hasInsecure := hasAnyParam(query, "insecure", "allowInsecure", "allow_insecure", "skip-cert-verify"); hasInsecure && val != "" {
		if isTruthyParam(val) {
			query.Set("insecure", "1")
		} else {
			query.Set("insecure", "0")
		}
	}
	if pin := firstNonEmpty(query.Get("pinSHA256"), query.Get("hpkp"), query.Get("pcs")); pin != "" {
		query.Set("pinSHA256", pin)
	}
	if up := firstNonEmpty(query.Get("up"), query.Get("upmbps")); up != "" {
		query.Set("up", up)
	}
	if down := firstNonEmpty(query.Get("down"), query.Get("downmbps")); down != "" {
		query.Set("down", down)
	}

	decodedAuth := decodeAuthorityIfEncoded(uri.auth, true)
	auth, ipv6Ports := splitIPv6Hysteria2Ports(decodedAuth)
	rebuilt := rebuildRawAuthorityURI(uri.scheme, auth, query, resolveFragment(uri))
	proxies, err := convert.ConvertsV2Ray([]byte(rebuilt))
	if err != nil || len(proxies) == 0 {
		return proxies, err
	}

	proxy := proxies[0]
	if ports := firstNonEmpty(ipv6Ports, query.Get("mport"), query.Get("ports")); ports != "" && proxy["ports"] == nil {
		proxy["ports"] = ports
	}
	if hopInterval := firstNonEmpty(query.Get("hop-interval"), query.Get("hop_interval")); hopInterval != "" {
		proxy["hop-interval"] = hopInterval
	}
	for _, key := range []string{"obfs", "obfs-password", "sni", "fingerprint", "up", "down"} {
		if val, ok := proxy[key].(string); ok && strings.TrimSpace(val) == "" {
			delete(proxy, key)
		}
	}
	applyCommonPostPatches(proxy, query)
	return proxies, nil
}

func convertHysteriaURI(line string, uri rawShareURI) ([]map[string]any, error) {
	query := uri.query
	if peer := firstNonEmpty(query.Get("peer"), query.Get("sni")); peer != "" {
		query.Set("peer", peer)
	}
	if strings.EqualFold(query.Get("obfs"), "none") {
		query.Del("obfs")
	} else if query.Get("obfsParam") != "" && (query.Get("obfs") == "" || strings.EqualFold(query.Get("obfs"), "xplus")) {
		query.Set("obfs", query.Get("obfsParam"))
	}
	if val, hasInsecure := hasAnyParam(query, "insecure", "allowInsecure", "allow_insecure"); hasInsecure && val != "" {
		if isTruthyParam(val) {
			query.Set("insecure", "1")
		} else {
			query.Set("insecure", "0")
		}
	}

	decodedAuth := decodeAuthorityIfEncoded(uri.auth, false)
	rebuilt := rebuildRawAuthorityURI("hysteria", decodedAuth, query, resolveFragment(uri))
	proxies, err := convert.ConvertsV2Ray([]byte(rebuilt))
	if err != nil || len(proxies) == 0 {
		return proxies, err
	}
	applyCommonPostPatches(proxies[0], query)
	return proxies, nil
}

func convertTuicURI(line string, uri rawShareURI) ([]map[string]any, error) {
	auth := decodeAuthorityIfEncoded(uri.auth, true)
	atIdx := strings.LastIndex(auth, "@")
	if atIdx <= 0 {
		return convert.ConvertsV2Ray([]byte(line))
	}
	userPart := auth[:atIdx]
	host, port, validHost := splitValidHostPort(auth[atIdx+1:])
	if !validHost {
		return convert.ConvertsV2Ray([]byte(line))
	}

	var user *url.Userinfo
	if u, p, hasColon := strings.Cut(userPart, ":"); hasColon {
		user = url.UserPassword(unescapePart(u), unescapePart(p))
	} else {
		user = url.User(unescapePart(userPart))
	}

	query := uri.query
	if sni := firstNonEmpty(query.Get("sni"), query.Get("peer")); sni != "" {
		query.Set("sni", sni)
	}
	if cc := firstNonEmpty(query.Get("congestion_control"), query.Get("cc")); cc != "" {
		query.Set("congestion_control", cc)
	}
	if relayMode := firstNonEmpty(query.Get("udp_relay_mode"), query.Get("udpRelayMode")); relayMode != "" {
		query.Set("udp_relay_mode", relayMode)
	}

	normalized := shareURL("tuic", user, net.JoinHostPort(host, port), query, resolveFragment(uri))
	proxies, err := convert.ConvertsV2Ray([]byte(normalized))
	if err != nil || len(proxies) == 0 {
		return proxies, err
	}

	proxy := proxies[0]
	if tok := query.Get("token"); tok != "" && proxy["uuid"] == nil {
		proxy["token"] = tok
	}
	if val, hasInsecure := hasAnyParam(query, "allow_insecure", "allowInsecure", "insecure"); hasInsecure && val != "" {
		proxy["skip-cert-verify"] = isTruthyParam(val)
	}
	if val, hasFastOpen := hasAnyParam(query, "fast-open", "fastopen", "tfo"); hasFastOpen && isTruthyParam(val) {
		proxy["fast-open"] = true
	}
	if val, hasReduce := hasAnyParam(query, "reduce-rtt", "reduce_rtt"); hasReduce && isTruthyParam(val) {
		proxy["reduce-rtt"] = true
	}
	if val, hasUOS := hasAnyParam(query, "udp-over-stream", "udp_over_stream"); hasUOS && isTruthyParam(val) {
		proxy["udp-over-stream"] = true
	}
	if pin := firstNonEmpty(query.Get("pcs"), query.Get("hpkp"), query.Get("pinSHA256")); pin != "" {
		proxy["fingerprint"] = pin
	}
	if val, ok := hasAnyParam(query, "udp"); ok && val != "" {
		proxy["udp"] = isTruthyParam(val)
	}
	return proxies, nil
}

func convertAnyTLSURI(line string, uri rawShareURI) ([]map[string]any, error) {
	auth := decodeAuthorityIfEncoded(uri.auth, true)
	atIdx := strings.LastIndex(auth, "@")
	if atIdx <= 0 {
		return convert.ConvertsV2Ray([]byte(line))
	}
	userPart := auth[:atIdx]
	host, port, validHost := splitValidHostPort(auth[atIdx+1:])
	if !validHost {
		return convert.ConvertsV2Ray([]byte(line))
	}

	var user *url.Userinfo
	if u, p, hasColon := strings.Cut(userPart, ":"); hasColon {
		user = url.UserPassword(unescapePart(u), unescapePart(p))
	} else {
		user = url.User(unescapePart(userPart))
	}

	query := uri.query
	if sni := firstNonEmpty(query.Get("sni"), query.Get("peer"), query.Get("tlsServerName")); sni != "" {
		query.Set("sni", sni)
	}
	if val, hasInsecure := hasAnyParam(query, "insecure", "allowInsecure", "allow_insecure"); hasInsecure && val != "" {
		if isTruthyParam(val) {
			query.Set("insecure", "1")
		} else {
			query.Set("insecure", "0")
		}
	}
	if hpkp := firstNonEmpty(query.Get("hpkp"), query.Get("pcs"), query.Get("pinSHA256")); hpkp != "" {
		query.Set("hpkp", hpkp)
	}

	normalized := shareURL("anytls", user, net.JoinHostPort(host, port), query, resolveFragment(uri))
	proxies, err := convert.ConvertsV2Ray([]byte(normalized))
	if err != nil || len(proxies) == 0 {
		return proxies, err
	}

	proxy := proxies[0]
	if alpn := query.Get("alpn"); alpn != "" {
		proxy["alpn"] = strings.Split(alpn, ",")
	}
	if fp := normalizeClientFingerprint(firstNonEmpty(query.Get("fp"), query.Get("fingerprint"))); fp != "" {
		proxy["client-fingerprint"] = fp
	}
	applyCommonPostPatches(proxy, query)
	return proxies, nil
}

func convertSocksOrHTTPURI(line string, uri rawShareURI) ([]map[string]any, error) {
	auth := decodeAuthorityIfEncoded(uri.auth, false)
	hostPort := auth
	userPart := ""
	if atIdx := strings.LastIndex(auth, "@"); atIdx >= 0 {
		userPart = auth[:atIdx]
		hostPort = auth[atIdx+1:]
	}
	host, port, validHost := splitValidHostPort(hostPort)
	if !validHost {
		return convert.ConvertsV2Ray([]byte(line))
	}

	var user *url.Userinfo
	if userPart != "" {
		if u, p, hasColon := strings.Cut(userPart, ":"); hasColon {
			user = url.UserPassword(unescapePart(u), unescapePart(p))
		} else if decodedUser, ok := decodeBase64String(unescapePart(userPart)); ok {
			if du, dp, decodedColon := strings.Cut(decodedUser, ":"); decodedColon {
				user = url.UserPassword(du, dp)
			} else {
				user = url.User(decodedUser)
			}
		} else {
			user = url.User(unescapePart(userPart))
		}
	}

	query := uri.query
	normalized := shareURL(uri.scheme, user, net.JoinHostPort(host, port), url.Values{}, resolveFragment(uri))
	proxies, err := convert.ConvertsV2Ray([]byte(normalized))
	if err != nil || len(proxies) == 0 {
		return proxies, err
	}

	proxy := proxies[0]
	if isTruthyParam(query.Get("tls")) || isTruthyParam(query.Get("over-tls")) {
		proxy["tls"] = true
	}
	if sni := firstNonEmpty(query.Get("sni"), query.Get("peer")); sni != "" {
		proxy["sni"] = sni
	}
	if pin := firstNonEmpty(query.Get("pcs"), query.Get("hpkp"), query.Get("pinSHA256")); pin != "" {
		proxy["fingerprint"] = pin
	}
	if val, hasInsecure := hasAnyParam(query, "allowInsecure", "insecure", "allow_insecure"); hasInsecure && val != "" {
		proxy["skip-cert-verify"] = isTruthyParam(val)
	}
	applyCommonPostPatches(proxy, query)
	return proxies, nil
}

func applyShadowTLSIfPresent(proxy map[string]any, query url.Values) {
	if rawSTLS := query.Get("shadow-tls"); rawSTLS != "" {
		payload := rawSTLS
		if decoded, ok := decodeBase64String(rawSTLS); ok {
			payload = decoded
		}
		var parsed map[string]any
		if json.Unmarshal([]byte(payload), &parsed) == nil {
			opts := make(map[string]any)
			if host := fmt.Sprint(parsed["host"]); host != "" && host != "<nil>" {
				opts["host"] = host
			}
			if pw := fmt.Sprint(parsed["password"]); pw != "" && pw != "<nil>" {
				opts["password"] = pw
			}
			if verStr := fmt.Sprint(parsed["version"]); verStr != "" && verStr != "<nil>" {
				if v, err := strconv.Atoi(verStr); err == nil && v > 0 {
					opts["version"] = v
				}
			}
			if len(opts) > 0 {
				proxy["plugin"] = "shadow-tls"
				proxy["plugin-opts"] = opts
				return
			}
		}
	}
	pluginRaw := query.Get("plugin")
	if !strings.Contains(strings.ToLower(pluginRaw), "shadow-tls") {
		return
	}
	kv := parsePluginKeyValues(pluginRaw)
	host := firstNonEmpty(kv["host"], kv["sni"], query.Get("sni"), query.Get("peer"))
	if host == "" {
		return
	}
	opts := map[string]any{"host": host}
	if pw := kv["password"]; pw != "" {
		opts["password"] = pw
	}
	if v, err := strconv.Atoi(firstNonEmpty(kv["version"], "3")); err == nil && v > 0 {
		opts["version"] = v
	}
	if alpn := firstNonEmpty(kv["alpn"], query.Get("alpn")); alpn != "" {
		opts["alpn"] = strings.Split(alpn, ",")
	}
	if val, hasInsecure := hasAnyParam(query, "allowInsecure", "insecure", "allow_insecure"); hasInsecure && val != "" {
		opts["skip-cert-verify"] = isTruthyParam(val)
	}
	proxy["plugin"] = "shadow-tls"
	proxy["plugin-opts"] = opts
}

func parseAuthorityEndpoint(rawAuth string, defaultPort int) (user, pass string, hasPass bool, host string, portNum int, ok bool) {
	auth := decodeAuthorityIfEncoded(rawAuth, false)
	auth = strings.TrimSuffix(auth, "/")
	hostPart := auth
	userPart := ""
	if atIdx := strings.LastIndex(auth, "@"); atIdx >= 0 {
		userPart = auth[:atIdx]
		hostPart = auth[atIdx+1:]
	}
	if userPart != "" {
		if u, p, colon := strings.Cut(userPart, ":"); colon {
			user = unescapePart(u)
			pass = unescapePart(p)
			hasPass = true
		} else if decoded, decOK := decodeBase64String(unescapePart(userPart)); decOK && strings.Contains(decoded, ":") {
			du, dp, _ := strings.Cut(decoded, ":")
			user = du
			pass = dp
			hasPass = true
		} else {
			user = unescapePart(userPart)
		}
	}
	if h, p, valid := splitValidHostPort(hostPart); valid {
		pNum, _ := strconv.Atoi(p)
		return user, pass, hasPass, h, pNum, true
	}
	if defaultPort > 0 {
		trimmedHost := strings.Trim(hostPart, "[]")
		if trimmedHost != "" && !strings.Contains(trimmedHost, "/") {
			return user, pass, hasPass, trimmedHost, defaultPort, true
		}
	}
	return "", "", false, "", 0, false
}

func normalizeStdBase64Key(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if decoded, ok := decodeBase64Bytes(trimmed); ok && len(decoded) > 0 {
		return base64.StdEncoding.EncodeToString(decoded)
	}
	return trimmed
}

func splitCommaList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, item := range parts {
		trimmed := strings.TrimSpace(item)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func splitLocalAddresses(raw string) (ipv4, ipv6 string) {
	for _, item := range splitCommaList(raw) {
		if strings.Contains(item, ":") {
			if ipv6 == "" {
				ipv6 = item
			}
		} else if ipv4 == "" {
			ipv4 = item
		}
	}
	return ipv4, ipv6
}

func parseWireGuardReserved(raw string) []int {
	trimmed := strings.TrimSpace(strings.Trim(raw, "[]"))
	if trimmed == "" {
		return nil
	}
	parts := strings.Split(trimmed, ",")
	if len(parts) == 3 {
		nums := make([]int, 0, 3)
		for _, p := range parts {
			n, err := strconv.Atoi(strings.TrimSpace(p))
			if err != nil || n < 0 || n > 255 {
				nums = nil
				break
			}
			nums = append(nums, n)
		}
		if len(nums) == 3 {
			return nums
		}
	}
	if decoded, ok := decodeBase64Bytes(trimmed); ok && len(decoded) == 3 {
		return []int{int(decoded[0]), int(decoded[1]), int(decoded[2])}
	}
	return nil
}

func extractAmneziaWGOptions(lookup func(string) string) map[string]any {
	amnezia := make(map[string]any)
	intKeys := []string{"version", "jc", "jmin", "jmax", "s1", "s2", "s3", "s4"}
	for _, k := range intKeys {
		if v := strings.TrimSpace(lookup(k)); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				amnezia[k] = n
			}
		}
	}
	strKeys := []string{"h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5", "j1", "j2", "j3"}
	for _, k := range strKeys {
		if v := strings.TrimSpace(lookup(k)); v != "" {
			amnezia[k] = v
		}
	}
	if len(amnezia) == 0 {
		return nil
	}
	return amnezia
}

func finalizeNamedProxy(proxy map[string]any, uri rawShareURI, host string, portNum int) {
	name := resolveFragment(uri)
	if name == "" && host != "" && portNum > 0 {
		name = net.JoinHostPort(host, strconv.Itoa(portNum))
	}
	proxy["name"] = name
}

func convertWireGuardURI(uri rawShareURI) ([]map[string]any, error) {
	user, _, _, host, portNum, ok := parseAuthorityEndpoint(uri.auth, 51820)
	if !ok {
		return nil, fmt.Errorf("invalid wireguard endpoint")
	}
	query := uri.query
	privKey := normalizeStdBase64Key(firstNonEmpty(
		user,
		query.Get("privatekey"),
		query.Get("privateKey"),
		query.Get("private-key"),
		query.Get("secretKey"),
		query.Get("secret-key"),
	))
	pubKey := normalizeStdBase64Key(firstNonEmpty(
		query.Get("publickey"),
		query.Get("publicKey"),
		query.Get("public-key"),
		query.Get("peer-public-key"),
	))
	if privKey == "" || pubKey == "" {
		return nil, fmt.Errorf("wireguard requires private-key and public-key")
	}

	proxy := map[string]any{
		"type":        "wireguard",
		"server":      host,
		"port":        portNum,
		"private-key": privKey,
		"public-key":  pubKey,
		"udp":         true,
	}
	finalizeNamedProxy(proxy, uri, host, portNum)

	v4, v6 := splitLocalAddresses(firstNonEmpty(query.Get("address"), query.Get("ip"), query.Get("local-address")))
	if v6Explicit := strings.TrimSpace(query.Get("ipv6")); v6Explicit != "" {
		v6 = v6Explicit
	}
	if v4 == "" && v6 == "" {
		v4 = "10.0.0.2/32"
	}
	if v4 != "" {
		proxy["ip"] = v4
	}
	if v6 != "" {
		proxy["ipv6"] = v6
	}
	if psk := normalizeStdBase64Key(firstNonEmpty(
		query.Get("presharedkey"),
		query.Get("preSharedKey"),
		query.Get("pre-shared-key"),
		query.Get("psk"),
	)); psk != "" {
		proxy["pre-shared-key"] = psk
	}
	if mtuStr := query.Get("mtu"); mtuStr != "" {
		if mtu, err := strconv.Atoi(mtuStr); err == nil && mtu > 0 {
			proxy["mtu"] = mtu
		}
	}
	if kaStr := firstNonEmpty(query.Get("keepalive"), query.Get("persistent-keepalive"), query.Get("persistentKeepalive")); kaStr != "" {
		if ka, err := strconv.Atoi(kaStr); err == nil && ka > 0 {
			proxy["persistent-keepalive"] = ka
		}
	}
	if reserved := parseWireGuardReserved(query.Get("reserved")); len(reserved) == 3 {
		proxy["reserved"] = reserved
	}
	if allowed := splitCommaList(firstNonEmpty(query.Get("allowed-ips"), query.Get("allowedips"))); len(allowed) > 0 {
		proxy["allowed-ips"] = allowed
	}
	if dnsList := splitCommaList(query.Get("dns")); len(dnsList) > 0 {
		proxy["dns"] = dnsList
		proxy["remote-dns-resolve"] = true
	}
	if val, hasRemoteDNS := hasAnyParam(query, "remote-dns-resolve", "remoteDnsResolve"); hasRemoteDNS && val != "" {
		proxy["remote-dns-resolve"] = isTruthyParam(val)
	}
	if amnezia := extractAmneziaWGOptions(func(k string) string {
		return firstNonEmpty(query.Get(k), query.Get(strings.ToUpper(k)))
	}); amnezia != nil {
		proxy["amnezia-wg-option"] = amnezia
	}
	applyCommonPostPatches(proxy, query)
	return []map[string]any{proxy}, nil
}

func hasWireGuardSectionHeaders(text string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(lower, "[interface]") && strings.Contains(lower, "[peer]")
}

func parseWireGuardConf(confText, fallbackName string) ([]map[string]any, error) {
	iface := make(map[string]string)
	var peers []map[string]string
	section := ""
	commentName := fallbackName

	for _, rawLine := range strings.Split(confText, "\n") {
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			if commentName == "" {
				trimmedComment := strings.TrimSpace(strings.TrimLeft(line, "#;"))
				if k, v, hasEq := strings.Cut(trimmedComment, "="); hasEq &&
					(strings.EqualFold(strings.TrimSpace(k), "name") || strings.EqualFold(strings.TrimSpace(k), "profile")) {
					commentName = strings.TrimSpace(v)
				}
			}
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			section = sec
			if sec == "peer" {
				peers = append(peers, make(map[string]string))
			}
			continue
		}
		key, val, hasEq := strings.Cut(line, "=")
		if !hasEq {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(key))
		v := strings.TrimSpace(val)
		switch section {
		case "interface":
			if prev := iface[k]; prev != "" && (k == "address" || k == "dns") {
				iface[k] = prev + "," + v
			} else {
				iface[k] = v
			}
		case "peer":
			if len(peers) > 0 {
				cur := peers[len(peers)-1]
				if prev := cur[k]; prev != "" && k == "allowedips" {
					cur[k] = prev + "," + v
				} else {
					cur[k] = v
				}
			}
		}
	}

	privKey := normalizeStdBase64Key(iface["privatekey"])
	if privKey == "" || len(peers) == 0 {
		return nil, fmt.Errorf("invalid wireguard config")
	}

	firstPeer := peers[0]
	host, portStr, validEndpoint := splitValidHostPort(firstPeer["endpoint"])
	pubKey := normalizeStdBase64Key(firstPeer["publickey"])
	if !validEndpoint || pubKey == "" {
		return nil, fmt.Errorf("invalid wireguard peer endpoint")
	}
	portNum, _ := strconv.Atoi(portStr)
	name := commentName
	if name == "" {
		name = net.JoinHostPort(host, portStr)
	}

	proxy := map[string]any{
		"name":        name,
		"type":        "wireguard",
		"server":      host,
		"port":        portNum,
		"private-key": privKey,
		"public-key":  pubKey,
		"udp":         true,
	}
	v4, v6 := splitLocalAddresses(iface["address"])
	if v4 == "" && v6 == "" {
		v4 = "10.0.0.2/32"
	}
	if v4 != "" {
		proxy["ip"] = v4
	}
	if v6 != "" {
		proxy["ipv6"] = v6
	}
	if psk := normalizeStdBase64Key(firstNonEmpty(firstPeer["presharedkey"], firstPeer["pre-shared-key"])); psk != "" {
		proxy["pre-shared-key"] = psk
	}
	if mtu, err := strconv.Atoi(iface["mtu"]); err == nil && mtu > 0 {
		proxy["mtu"] = mtu
	}
	if ka, err := strconv.Atoi(firstPeer["persistentkeepalive"]); err == nil && ka > 0 {
		proxy["persistent-keepalive"] = ka
	}
	if reserved := parseWireGuardReserved(firstNonEmpty(firstPeer["reserved"], iface["reserved"])); len(reserved) == 3 {
		proxy["reserved"] = reserved
	}
	if allowed := splitCommaList(firstPeer["allowedips"]); len(allowed) > 0 {
		proxy["allowed-ips"] = allowed
	}
	if dnsList := splitCommaList(iface["dns"]); len(dnsList) > 0 {
		proxy["dns"] = dnsList
		proxy["remote-dns-resolve"] = true
	}
	if amnezia := extractAmneziaWGOptions(func(k string) string {
		if k == "version" {
			return iface["amnezia-version"]
		}
		return iface[k]
	}); amnezia != nil {
		proxy["amnezia-wg-option"] = amnezia
	}

	if len(peers) > 1 {
		peerMaps := make([]map[string]any, 0, len(peers))
		for _, peer := range peers {
			ph, pp, ok := splitValidHostPort(peer["endpoint"])
			pk := normalizeStdBase64Key(peer["publickey"])
			if !ok || pk == "" {
				continue
			}
			ppNum, _ := strconv.Atoi(pp)
			pm := map[string]any{
				"server":     ph,
				"port":       ppNum,
				"public-key": pk,
			}
			if psk := normalizeStdBase64Key(peer["presharedkey"]); psk != "" {
				pm["pre-shared-key"] = psk
			}
			if allowed := splitCommaList(peer["allowedips"]); len(allowed) > 0 {
				pm["allowed-ips"] = allowed
			}
			if res := parseWireGuardReserved(peer["reserved"]); len(res) == 3 {
				pm["reserved"] = res
			}
			peerMaps = append(peerMaps, pm)
		}
		if len(peerMaps) > 1 {
			proxy["peers"] = peerMaps
		}
	}

	return []map[string]any{proxy}, nil
}

func convertSnellURI(uri rawShareURI) ([]map[string]any, error) {
	user, pass, hasPass, host, portNum, ok := parseAuthorityEndpoint(uri.auth, 0)
	if !ok {
		return nil, fmt.Errorf("invalid snell endpoint")
	}
	query := uri.query
	psk := user
	if hasPass {
		psk = pass
	}
	psk = firstNonEmpty(psk, query.Get("psk"), query.Get("password"))
	if psk == "" {
		return nil, fmt.Errorf("snell requires psk")
	}

	version := 4
	if verStr := firstNonEmpty(query.Get("version"), query.Get("v")); verStr != "" {
		if v, err := strconv.Atoi(verStr); err == nil && v >= 1 && v <= 6 {
			version = v
		}
	}

	proxy := map[string]any{
		"type":    "snell",
		"server":  host,
		"port":    portNum,
		"psk":     psk,
		"version": version,
		"udp":     version >= 3,
	}
	finalizeNamedProxy(proxy, uri, host, portNum)

	if isTruthyParam(query.Get("reuse")) {
		proxy["reuse"] = true
	}
	if mode := query.Get("mode"); mode != "" {
		proxy["mode"] = mode
	}
	if fp := normalizeClientFingerprint(firstNonEmpty(query.Get("fp"), query.Get("fingerprint"))); fp != "" {
		proxy["client-fingerprint"] = fp
	}

	obfsMode := strings.ToLower(firstNonEmpty(query.Get("obfs"), query.Get("obfs-mode")))
	snellObfsHost, _ := parseObfsParam(query.Get("obfsParam"))
	obfsHost := firstNonEmpty(query.Get("obfs-host"), snellObfsHost, query.Get("host"), query.Get("peer"), query.Get("sni"))
	if obfsMode == "" && query.Get("plugin") != "" {
		kv := parsePluginKeyValues(query.Get("plugin"))
		obfsMode = strings.ToLower(firstNonEmpty(kv["obfs"], kv["mode"]))
		if obfsHost == "" {
			obfsHost = firstNonEmpty(kv["obfs-host"], kv["host"])
		}
	}
	switch obfsMode {
	case "tls", "simple_obfs_tls":
		opts := map[string]any{"mode": "tls"}
		if obfsHost != "" {
			opts["host"] = obfsHost
		}
		proxy["obfs-opts"] = opts
	case "http", "simple_obfs_http":
		opts := map[string]any{"mode": "http"}
		if obfsHost != "" {
			opts["host"] = obfsHost
		}
		proxy["obfs-opts"] = opts
	}

	applyCommonPostPatches(proxy, query)
	return []map[string]any{proxy}, nil
}

func convertSSHURI(uri rawShareURI) ([]map[string]any, error) {
	user, pass, _, host, portNum, ok := parseAuthorityEndpoint(uri.auth, 22)
	if !ok {
		return nil, fmt.Errorf("invalid ssh endpoint")
	}
	query := uri.query
	username := firstNonEmpty(user, query.Get("username"), query.Get("user"))
	if username == "" {
		return nil, fmt.Errorf("ssh requires username")
	}
	password := firstNonEmpty(pass, query.Get("password"))

	proxy := map[string]any{
		"type":     "ssh",
		"server":   host,
		"port":     portNum,
		"username": username,
	}
	finalizeNamedProxy(proxy, uri, host, portNum)

	if password != "" {
		proxy["password"] = password
	}
	if privKey := firstNonEmpty(query.Get("private-key"), query.Get("privateKey"), query.Get("key")); privKey != "" {
		if decoded, decOK := decodeBase64String(privKey); decOK && strings.Contains(decoded, "PRIVATE KEY") {
			proxy["private-key"] = decoded
		} else {
			proxy["private-key"] = privKey
		}
	}
	if passphrase := firstNonEmpty(query.Get("private-key-passphrase"), query.Get("passphrase")); passphrase != "" {
		proxy["private-key-passphrase"] = passphrase
	}
	if hostKeys := splitCommaList(firstNonEmpty(query.Get("host-key"), query.Get("hostKey"))); len(hostKeys) > 0 {
		proxy["host-key"] = hostKeys
	}
	if algs := splitCommaList(firstNonEmpty(query.Get("host-key-algorithms"), query.Get("hostKeyAlgorithms"))); len(algs) > 0 {
		proxy["host-key-algorithms"] = algs
	}
	applyCommonPostPatches(proxy, query)
	return []map[string]any{proxy}, nil
}

func convertMieruURI(line string, uri rawShareURI) ([]map[string]any, error) {
	query := uri.query
	if uri.scheme == "mierus" || (len(query["port"]) > 0 && len(query["protocol"]) > 0) {
		rebuilt := line
		if uri.scheme == "mieru" {
			rebuilt = "mierus://" + strings.TrimPrefix(line, "mieru://")
		}
		return convert.ConvertsV2Ray([]byte(rebuilt))
	}

	user, pass, _, host, portNum, ok := parseAuthorityEndpoint(uri.auth, 0)
	portRange := firstNonEmpty(query.Get("port-range"), query.Get("portRange"), query.Get("ports"))
	if !ok && portRange != "" {
		user, pass, _, host, _, ok = parseAuthorityEndpoint(uri.auth, 443)
		portNum = 0
	}
	if !ok {
		return nil, fmt.Errorf("invalid mieru endpoint")
	}

	username := firstNonEmpty(user, query.Get("username"), query.Get("user"))
	password := firstNonEmpty(pass, query.Get("password"))
	if username == "" || password == "" {
		return nil, fmt.Errorf("mieru requires username and password")
	}
	transport := strings.ToUpper(firstNonEmpty(query.Get("transport"), query.Get("protocol"), query.Get("network"), "TCP"))

	proxy := map[string]any{
		"type":      "mieru",
		"server":    host,
		"transport": transport,
		"username":  username,
		"password":  password,
		"udp":       true,
	}
	if portRange != "" {
		proxy["port-range"] = portRange
	} else {
		proxy["port"] = portNum
	}
	name := resolveFragment(uri)
	if name == "" {
		name = firstNonEmpty(query.Get("profile"), net.JoinHostPort(host, fmt.Sprint(firstNonEmpty(portRange, strconv.Itoa(portNum)))))
	}
	proxy["name"] = name

	if mux := query.Get("multiplexing"); mux != "" {
		proxy["multiplexing"] = mux
	}
	if hm := firstNonEmpty(query.Get("handshake-mode"), query.Get("handshakeMode")); hm != "" {
		proxy["handshake-mode"] = hm
	}
	if tp := firstNonEmpty(query.Get("traffic-pattern"), query.Get("trafficPattern")); tp != "" {
		proxy["traffic-pattern"] = tp
	}
	applyCommonPostPatches(proxy, query)
	return []map[string]any{proxy}, nil
}

func convertSudokuURI(uri rawShareURI) ([]map[string]any, error) {
	user, pass, hasPass, host, portNum, ok := parseAuthorityEndpoint(uri.auth, 0)
	if !ok {
		return nil, fmt.Errorf("invalid sudoku endpoint")
	}
	query := uri.query
	key := user
	if hasPass {
		key = pass
	}
	key = firstNonEmpty(key, query.Get("key"), query.Get("password"), query.Get("psk"))
	if key == "" {
		return nil, fmt.Errorf("sudoku requires key")
	}

	proxy := map[string]any{
		"type":   "sudoku",
		"server": host,
		"port":   portNum,
		"key":    key,
	}
	finalizeNamedProxy(proxy, uri, host, portNum)

	if aead := firstNonEmpty(query.Get("aead-method"), query.Get("aead"), query.Get("cipher")); aead != "" {
		proxy["aead-method"] = aead
	}
	if tableType := firstNonEmpty(query.Get("table-type"), query.Get("table")); tableType != "" {
		proxy["table-type"] = tableType
	}
	if pMin := query.Get("padding-min"); pMin != "" {
		if v, err := strconv.Atoi(pMin); err == nil {
			proxy["padding-min"] = v
		}
	}
	if pMax := query.Get("padding-max"); pMax != "" {
		if v, err := strconv.Atoi(pMax); err == nil {
			proxy["padding-max"] = v
		}
	}
	if val, hasPure := hasAnyParam(query, "enable-pure-downlink", "pure-downlink"); hasPure && val != "" {
		proxy["enable-pure-downlink"] = isTruthyParam(val)
	}
	if val, hasMask := hasAnyParam(query, "http-mask", "httpmask"); hasMask && val != "" {
		proxy["http-mask"] = isTruthyParam(val)
	}
	if maskMode := firstNonEmpty(query.Get("http-mask-mode"), query.Get("mask-mode")); maskMode != "" {
		proxy["http-mask-mode"] = maskMode
	}
	if val, hasMaskTLS := hasAnyParam(query, "http-mask-tls", "tls"); hasMaskTLS && val != "" {
		proxy["http-mask-tls"] = isTruthyParam(val)
	}
	if maskHost := firstNonEmpty(query.Get("http-mask-host"), query.Get("host"), query.Get("sni"), query.Get("peer")); maskHost != "" {
		proxy["http-mask-host"] = maskHost
	}
	if pathRoot := firstNonEmpty(query.Get("path-root"), query.Get("path")); pathRoot != "" {
		proxy["path-root"] = pathRoot
	}
	if mux := firstNonEmpty(query.Get("multiplex"), query.Get("mux")); mux != "" {
		proxy["multiplex"] = mux
	}
	if ct := query.Get("custom-table"); ct != "" {
		proxy["custom-table"] = ct
	}
	applyCommonPostPatches(proxy, query)
	return []map[string]any{proxy}, nil
}

func convertGostRelayURI(uri rawShareURI) ([]map[string]any, error) {
	user, pass, _, host, portNum, ok := parseAuthorityEndpoint(uri.auth, 0)
	if !ok {
		return nil, fmt.Errorf("invalid gost-relay endpoint")
	}
	query := uri.query

	proxy := map[string]any{
		"type":   "gost-relay",
		"server": host,
		"port":   portNum,
		"udp":    true,
	}
	finalizeNamedProxy(proxy, uri, host, portNum)

	if u := firstNonEmpty(user, query.Get("username"), query.Get("user")); u != "" {
		proxy["username"] = u
	}
	if p := firstNonEmpty(pass, query.Get("password")); p != "" {
		proxy["password"] = p
	}
	if isTruthyParam(query.Get("tls")) {
		proxy["tls"] = true
	}
	if isTruthyParam(query.Get("mux")) {
		proxy["mux"] = true
	}
	if isTruthyParam(query.Get("forward")) {
		proxy["forward"] = true
	}
	if sni := firstNonEmpty(query.Get("sni"), query.Get("peer"), query.Get("host")); sni != "" {
		proxy["sni"] = sni
	}
	if val, hasInsecure := hasAnyParam(query, "allowInsecure", "insecure", "allow_insecure", "skip-cert-verify"); hasInsecure && val != "" {
		proxy["skip-cert-verify"] = isTruthyParam(val)
	}
	if pin := firstNonEmpty(query.Get("pcs"), query.Get("hpkp"), query.Get("pinSHA256")); pin != "" {
		proxy["fingerprint"] = pin
	}
	if fp := normalizeClientFingerprint(firstNonEmpty(query.Get("fp"), query.Get("fingerprint"))); fp != "" {
		proxy["client-fingerprint"] = fp
	}
	applyCommonPostPatches(proxy, query)
	return []map[string]any{proxy}, nil
}

func convertTrustTunnelURI(uri rawShareURI) ([]map[string]any, error) {
	user, pass, hasPass, host, portNum, ok := parseAuthorityEndpoint(uri.auth, 443)
	if !ok {
		return nil, fmt.Errorf("invalid trusttunnel endpoint")
	}
	query := uri.query
	username := firstNonEmpty(user, query.Get("username"), query.Get("user"))
	password := pass
	if !hasPass && password == "" {
		password = query.Get("password")
	}

	proxy := map[string]any{
		"type":   "trusttunnel",
		"server": host,
		"port":   portNum,
		"udp":    true,
	}
	finalizeNamedProxy(proxy, uri, host, portNum)

	if username != "" {
		proxy["username"] = username
	}
	if password != "" {
		proxy["password"] = password
	}
	if sni := firstNonEmpty(query.Get("sni"), query.Get("peer")); sni != "" {
		proxy["sni"] = sni
	}
	if alpn := splitCommaList(query.Get("alpn")); len(alpn) > 0 {
		proxy["alpn"] = alpn
	}
	if isTruthyParam(query.Get("quic")) {
		proxy["quic"] = true
	}
	if isTruthyParam(firstNonEmpty(query.Get("health-check"), query.Get("healthCheck"))) {
		proxy["health-check"] = true
	}
	if val, hasInsecure := hasAnyParam(query, "allowInsecure", "insecure", "allow_insecure", "skip-cert-verify"); hasInsecure && val != "" {
		proxy["skip-cert-verify"] = isTruthyParam(val)
	}
	if cc := firstNonEmpty(query.Get("congestion-controller"), query.Get("cc")); cc != "" {
		proxy["congestion-controller"] = cc
	}
	if pin := firstNonEmpty(query.Get("pcs"), query.Get("hpkp"), query.Get("pinSHA256")); pin != "" {
		proxy["fingerprint"] = pin
	}
	if fp := normalizeClientFingerprint(firstNonEmpty(query.Get("fp"), query.Get("fingerprint"))); fp != "" {
		proxy["client-fingerprint"] = fp
	}
	applyCommonPostPatches(proxy, query)
	return []map[string]any{proxy}, nil
}

func convertMasqueURI(uri rawShareURI) ([]map[string]any, error) {
	user, _, _, host, portNum, ok := parseAuthorityEndpoint(uri.auth, 443)
	if !ok {
		return nil, fmt.Errorf("invalid masque endpoint")
	}
	query := uri.query
	privKey := normalizeStdBase64Key(firstNonEmpty(
		user,
		query.Get("private-key"),
		query.Get("privateKey"),
		query.Get("privatekey"),
		query.Get("key"),
	))
	pubKey := normalizeStdBase64Key(firstNonEmpty(
		query.Get("public-key"),
		query.Get("publicKey"),
		query.Get("publickey"),
		query.Get("peer-public-key"),
	))
	if privKey == "" || pubKey == "" {
		return nil, fmt.Errorf("masque requires private-key and public-key")
	}

	proxy := map[string]any{
		"type":        "masque",
		"server":      host,
		"port":        portNum,
		"private-key": privKey,
		"public-key":  pubKey,
		"udp":         true,
	}
	finalizeNamedProxy(proxy, uri, host, portNum)

	v4, v6 := splitLocalAddresses(firstNonEmpty(query.Get("address"), query.Get("ip")))
	if v6Explicit := strings.TrimSpace(query.Get("ipv6")); v6Explicit != "" {
		v6 = v6Explicit
	}
	if v4 == "" && v6 == "" {
		v4 = "172.16.0.2/32"
	}
	if v4 != "" {
		proxy["ip"] = v4
	}
	if v6 != "" {
		proxy["ipv6"] = v6
	}
	if endpointURI := query.Get("uri"); endpointURI != "" {
		proxy["uri"] = endpointURI
	}
	if sni := firstNonEmpty(query.Get("sni"), query.Get("peer")); sni != "" {
		proxy["sni"] = sni
	}
	if network := query.Get("network"); network != "" {
		proxy["network"] = network
	}
	if mtuStr := query.Get("mtu"); mtuStr != "" {
		if mtu, err := strconv.Atoi(mtuStr); err == nil && mtu > 0 {
			proxy["mtu"] = mtu
		}
	}
	if cc := firstNonEmpty(query.Get("congestion-controller"), query.Get("cc")); cc != "" {
		proxy["congestion-controller"] = cc
	}
	if val, hasInsecure := hasAnyParam(query, "allowInsecure", "insecure", "allow_insecure", "skip-cert-verify"); hasInsecure && val != "" {
		proxy["skip-cert-verify"] = isTruthyParam(val)
	}
	if dnsList := splitCommaList(query.Get("dns")); len(dnsList) > 0 {
		proxy["dns"] = dnsList
		proxy["remote-dns-resolve"] = true
	}
	applyCommonPostPatches(proxy, query)
	return []map[string]any{proxy}, nil
}

func convertShadowQuicURI(uri rawShareURI) ([]map[string]any, error) {
	user, pass, hasPass, host, portNum, ok := parseAuthorityEndpoint(uri.auth, 443)
	if !ok {
		return nil, fmt.Errorf("invalid shadowquic endpoint")
	}
	query := uri.query
	username := query.Get("username")
	password := query.Get("password")
	if hasPass {
		username = firstNonEmpty(user, username)
		password = firstNonEmpty(pass, password)
	} else if user != "" && password == "" {
		password = user
	}

	proxy := map[string]any{
		"type":   "shadowquic",
		"server": host,
		"port":   portNum,
	}
	finalizeNamedProxy(proxy, uri, host, portNum)

	if username != "" {
		proxy["username"] = username
	}
	if password != "" {
		proxy["password"] = password
	}
	if sni := firstNonEmpty(query.Get("sni"), query.Get("peer")); sni != "" {
		proxy["sni"] = sni
	}
	if alpn := splitCommaList(query.Get("alpn")); len(alpn) > 0 {
		proxy["alpn"] = alpn
	}
	if isTruthyParam(firstNonEmpty(query.Get("zero-rtt"), query.Get("zero_rtt"))) {
		proxy["zero-rtt"] = true
	}
	if isTruthyParam(firstNonEmpty(query.Get("udp-over-stream"), query.Get("udp_over_stream"))) {
		proxy["udp-over-stream"] = true
	}
	if kaStr := firstNonEmpty(query.Get("keep-alive-interval"), query.Get("keepalive")); kaStr != "" {
		if ka, err := strconv.Atoi(kaStr); err == nil && ka > 0 {
			proxy["keep-alive-interval"] = ka
		}
	}
	if cc := firstNonEmpty(query.Get("congestion-controller"), query.Get("cc")); cc != "" {
		proxy["congestion-controller"] = cc
	}
	if up := firstNonEmpty(query.Get("up"), query.Get("upmbps")); up != "" {
		proxy["up"] = up
	}
	if down := firstNonEmpty(query.Get("down"), query.Get("downmbps")); down != "" {
		proxy["down"] = down
	}
	applyCommonPostPatches(proxy, query)
	return []map[string]any{proxy}, nil
}
