package core

import (
	"bytes"
	"encoding/base64"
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
	if trimmed == "" || !strings.Contains(trimmed, "://") {
		return []map[string]any{}
	}
	proxies, err := convertSingleShareLink(trimmed)
	if err != nil || len(proxies) == 0 {
		return []map[string]any{}
	}
	return proxies
}

func convertShareLinkSubscription(buf []byte) ([]map[string]any, error) {
	data := decodeSubscriptionPayload(buf)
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
	if bytes.Contains(buf, []byte("://")) {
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
	if decoded, ok := decodeBase64Bytes(string(compact)); ok && bytes.Contains(decoded, []byte("://")) {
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
	case "trojan":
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
	if _, _, valid := splitValidHostPort(hostPort); !valid {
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
	if fp := normalizeClientFingerprint(firstNonEmpty(query.Get("fp"), query.Get("fingerprint"))); fp != "" {
		query.Set("fp", fp)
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

	if query.Get("host") == "" && query.Get("obfsParam") != "" && !isMKCP {
		query.Set("host", query.Get("obfsParam"))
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
	if val, hasInsecure := hasAnyParam(query, "allowInsecure", "insecure", "allow_insecure"); hasInsecure && val != "" {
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
		obfsHost := firstNonEmpty(query.Get("obfsParam"), query.Get("host"), query.Get("peer"), query.Get("sni"))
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
	if proxy["plugin"] == "v2ray-plugin" {
		if opts, ok := proxy["plugin-opts"].(map[string]any); ok {
			if rawPath, _ := opts["path"].(string); rawPath != "" {
				cleanPath, ed, _ := extractEarlyDataFromPath(rawPath)
				opts["path"] = cleanPath
				if ed == "0" {
					opts["v2ray-http-upgrade-fast-open"] = true
				}
			}
			if val, hasInsecure := hasAnyParam(query, "allowInsecure", "insecure", "allow_insecure"); hasInsecure && val != "" {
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
	host, port, validHost := splitValidHostPort(auth[atIdx+1:])
	if !validHost {
		return convert.ConvertsV2Ray([]byte(line))
	}

	query := uri.query
	if sni := firstNonEmpty(query.Get("sni"), query.Get("peer"), query.Get("tlsServerName")); sni != "" {
		query.Set("sni", sni)
	}
	if val, hasInsecure := hasAnyParam(query, "allowInsecure", "insecure", "allow_insecure"); hasInsecure && val != "" {
		if isTruthyParam(val) {
			query.Set("allowInsecure", "1")
		} else {
			query.Set("allowInsecure", "0")
		}
	}
	if fp := normalizeClientFingerprint(firstNonEmpty(query.Get("fp"), query.Get("fingerprint"))); fp != "" {
		query.Set("fp", fp)
	}
	if pcs := firstNonEmpty(query.Get("pcs"), query.Get("hpkp"), query.Get("pinSHA256")); pcs != "" {
		query.Set("pcs", pcs)
	}

	var wsHost string
	if plugin := query.Get("plugin"); plugin != "" && query.Get("type") == "" {
		kv := parsePluginKeyValues(plugin)
		mode := strings.ToLower(firstNonEmpty(kv["obfs"], kv["mode"]))
		if mode == "websocket" || mode == "ws" {
			query.Set("type", "ws")
			wsHost = firstNonEmpty(kv["obfs-host"], kv["host"], query.Get("obfsParam"), query.Get("host"))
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
		wsHost = firstNonEmpty(query.Get("host"), query.Get("obfsParam"))
	}

	netType := strings.ToLower(query.Get("type"))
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
	if wsOpts, ok := proxy["ws-opts"].(map[string]any); ok {
		headers, _ := wsOpts["headers"].(map[string]any)
		if headers == nil {
			headers = make(map[string]any)
			wsOpts["headers"] = headers
		}
		if wsHost != "" {
			headers["Host"] = wsHost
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
	if obfsPassword := firstNonEmpty(query.Get("obfs-password"), query.Get("obfsParam")); obfsPassword != "" {
		query.Set("obfs-password", obfsPassword)
	}
	if val, hasInsecure := hasAnyParam(query, "insecure", "allowInsecure", "allow_insecure"); hasInsecure && val != "" {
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

	rebuilt := rebuildRawAuthorityURI(uri.scheme, uri.auth, query, resolveFragment(uri))
	proxies, err := convert.ConvertsV2Ray([]byte(rebuilt))
	if err != nil || len(proxies) == 0 {
		return proxies, err
	}

	proxy := proxies[0]
	if ports := firstNonEmpty(query.Get("mport"), query.Get("ports")); ports != "" && proxy["ports"] == nil {
		proxy["ports"] = ports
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

	rebuilt := rebuildRawAuthorityURI("hysteria", uri.auth, query, resolveFragment(uri))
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
	if val, hasInsecure := hasAnyParam(query, "allow_insecure", "allowInsecure", "insecure"); hasInsecure && val != "" {
		proxy["skip-cert-verify"] = isTruthyParam(val)
	}
	if val, hasFastOpen := hasAnyParam(query, "fast-open", "fastopen", "tfo"); hasFastOpen && isTruthyParam(val) {
		proxy["fast-open"] = true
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
	if val, hasInsecure := hasAnyParam(query, "allowInsecure", "insecure", "allow_insecure"); hasInsecure && val != "" {
		proxy["skip-cert-verify"] = isTruthyParam(val)
	}
	applyCommonPostPatches(proxy, query)
	return proxies, nil
}
