package core

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func srBase64(raw string) string {
	return base64.RawStdEncoding.EncodeToString([]byte(raw))
}

func TestShadowrocketShareLinksDecodeAndValidate(t *testing.T) {
	const testUUID = "11111111-2222-3333-4444-555555555555"
	const realityPubKey = "ppQ9FwLrLIa0AOrp1WvcyiaQ37vg2WSy_CD4bIdiTUw"

	cases := []struct {
		name string
		link string
		want map[string]string
	}{
		{
			name: "vless websocket tls early data chrome120",
			link: "vless://" + srBase64("none:"+testUUID+"@edge.example.com:443") +
				"?path=/ws-stream%3Fed%3D2048&remarks=sgp-cdn-ws&obfsParam=edge.example.com" +
				"&obfs=websocket&tls=1&peer=edge.example.com&alpn=http/1.1&udp=1&fingerprint=chrome120",
			want: map[string]string{
				"name":                           "sgp-cdn-ws",
				"type":                           "vless",
				"server":                         "edge.example.com",
				"port":                           "443",
				"uuid":                           testUUID,
				"tls":                            "true",
				"servername":                     "edge.example.com",
				"client-fingerprint":             "chrome120",
				"alpn":                           "[http/1.1]",
				"udp":                            "true",
				"xudp":                           "true",
				"network":                        "ws",
				"ws-opts.path":                   "/ws-stream",
				"ws-opts.max-early-data":         "2048",
				"ws-opts.early-data-header-name": "Sec-WebSocket-Protocol",
				"ws-opts.headers.Host":           "edge.example.com",
			},
		},
		{
			name: "vless base64 with slash and reality xtls vision",
			link: "vless://" + srBase64("auto:3f3f3f3f-2222-3333-4444-555555555555@a.example:8443") +
				"?tls=1&xtls=2&pbk=" + realityPubKey + "&shortId=6ba85179f3a2b4c5" +
				"&peer=www.example.com&fingerprint=safari16_0&tfo=1&remarks=Reality+Vision",
			want: map[string]string{
				"name":                    "Reality Vision",
				"type":                    "vless",
				"server":                  "a.example",
				"port":                    "8443",
				"flow":                    "xtls-rprx-vision",
				"tls":                     "true",
				"servername":              "www.example.com",
				"client-fingerprint":      "safari16",
				"reality-opts.public-key": realityPubKey,
				"reality-opts.short-id":   "6ba85179f3a2b4c5",
				"tfo":                     "true",
			},
		},
		{
			name: "vless xhttp and fallback browser fingerprint",
			link: "vless://" + srBase64("none:"+testUUID+"@xhttp.example.com:443") +
				"?obfs=xhttp&mode=packet-up&path=/split&obfsParam=cdn.example.com" +
				"&tls=1&peer=cdn.example.com&fingerprint=chrome140&udp=0#XHTTP-Node",
			want: map[string]string{
				"name":               "XHTTP-Node",
				"network":            "xhttp",
				"xhttp-opts.path":    "/split",
				"xhttp-opts.host":    "cdn.example.com",
				"xhttp-opts.mode":    "packet-up",
				"client-fingerprint": "chrome",
				"udp":                "false",
			},
		},
		{
			name: "vmess chacha20-ietf-poly1305 websocket and allowInsecure",
			link: "vmess://" + srBase64("chacha20-ietf-poly1305:"+testUUID+"@vm.example.com:443") +
				"?obfs=websocket&obfsParam=ws.example.com&path=/vm%3Fed%3D1024" +
				"&tls=1&peer=ws.example.com&allowInsecure=1&alterId=0&remarks=VMess-WS",
			want: map[string]string{
				"name":                   "VMess-WS",
				"type":                   "vmess",
				"cipher":                 "chacha20-poly1305",
				"alterId":                "0",
				"tls":                    "true",
				"skip-cert-verify":       "true",
				"servername":             "ws.example.com",
				"network":                "ws",
				"ws-opts.path":           "/vm",
				"ws-opts.max-early-data": "1024",
				"ws-opts.headers.Host":   "ws.example.com",
			},
		},
		{
			name: "vmess http and h2 and grpc and mkcp",
			link: "vmess://" + srBase64("aes-128-gcm:"+testUUID+"@h.example.com:8080") +
				"?obfs=http&obfsParam=video.example.com&path=/v1&remarks=VMess-HTTP",
			want: map[string]string{
				"name":                   "VMess-HTTP",
				"cipher":                 "aes-128-gcm",
				"network":                "http",
				"http-opts.path":         "[/v1]",
				"http-opts.headers.Host": "[video.example.com]",
			},
		},
		{
			name: "vmess h2",
			link: "vmess://" + srBase64("auto:"+testUUID+"@h2.example.com:443") +
				"?obfs=h2&obfsParam=h2.example.com&path=/h2path&tls=1&peer=h2.example.com&remarks=VMess-H2",
			want: map[string]string{
				"network":      "h2",
				"h2-opts.path": "/h2path",
				"h2-opts.host": "[h2.example.com]",
			},
		},
		{
			name: "vmess grpc",
			link: "vmess://" + srBase64("auto:"+testUUID+"@grpc.example.com:443") +
				"?obfs=grpc&path=GunTun&tls=1&peer=grpc.example.com&remarks=VMess-gRPC",
			want: map[string]string{
				"network":                     "grpc",
				"grpc-opts.grpc-service-name": "GunTun",
			},
		},
		{
			name: "ss full base64 authority preserves query and v2ray-plugin",
			link: "ss://" + srBase64("aes-256-gcm:p@ss:word@ss.example.com:8388") +
				"?obfs=websocket&obfsParam=cdn.example.com&path=/ss-ws&tls=1&uot=1&mux=1&allowInsecure=1&remarks=SS-V2Ray",
			want: map[string]string{
				"name":                         "SS-V2Ray",
				"type":                         "ss",
				"server":                       "ss.example.com",
				"port":                         "8388",
				"cipher":                       "aes-256-gcm",
				"password":                     "p@ss:word",
				"udp-over-tcp":                 "true",
				"plugin":                       "v2ray-plugin",
				"plugin-opts.mode":             "websocket",
				"plugin-opts.host":             "cdn.example.com",
				"plugin-opts.path":             "/ss-ws",
				"plugin-opts.tls":              "true",
				"plugin-opts.mux":              "true",
				"plugin-opts.skip-cert-verify": "true",
			},
		},
		{
			name: "trojan shadowrocket plugin websocket with host and early data",
			link: "trojan://tr-secret@tr.example.com:443?peer=cdn.example.com&allowInsecure=1" +
				"&plugin=obfs-local;obfs=websocket;obfs-host=cdn.example.com;obfs-uri=/tr-ws%3Fed%3D2048" +
				"&fingerprint=firefox117&tfo=1#Trojan-SR",
			want: map[string]string{
				"name":                   "Trojan-SR",
				"type":                   "trojan",
				"server":                 "tr.example.com",
				"port":                   "443",
				"password":               "tr-secret",
				"sni":                    "cdn.example.com",
				"skip-cert-verify":       "true",
				"client-fingerprint":     "firefox",
				"network":                "ws",
				"ws-opts.path":           "/tr-ws",
				"ws-opts.headers.Host":   "cdn.example.com",
				"ws-opts.max-early-data": "2048",
				"tfo":                    "true",
			},
		},
		{
			name: "hysteria2 shadowrocket query keys",
			link: "hysteria2://hy2-pass@hy2.example.com:443?peer=sni.example.com&allowInsecure=1" +
				"&obfs=salamander&obfsParam=salamander-secret&upmbps=50&downmbps=300" +
				"&mport=20000-30000&alpn=h3&tfo=1&remarks=Hy2-SR",
			want: map[string]string{
				"name":             "Hy2-SR",
				"type":             "hysteria2",
				"password":         "hy2-pass",
				"sni":              "sni.example.com",
				"skip-cert-verify": "true",
				"obfs":             "salamander",
				"obfs-password":    "salamander-secret",
				"up":               "50",
				"down":             "300",
				"ports":            "20000-30000",
				"alpn":             "[h3]",
				"tfo":              "true",
			},
		},
		{
			name: "tuic shadowrocket allow_insecure and peer",
			link: "tuic://" + testUUID + ":tuic-pass@tuic.example.com:443?peer=tuic.example.com" +
				"&allow_insecure=1&alpn=h3&cc=bbr&fastopen=1&remarks=TUIC-SR",
			want: map[string]string{
				"name":                  "TUIC-SR",
				"type":                  "tuic",
				"uuid":                  testUUID,
				"password":              "tuic-pass",
				"sni":                   "tuic.example.com",
				"skip-cert-verify":      "true",
				"congestion-controller": "bbr",
				"fast-open":             "true",
			},
		},
		{
			name: "anytls shadowrocket peer alpn and fingerprint",
			link: "anytls://any-pass@any.example.com:443?peer=any.example.com&allowInsecure=1" +
				"&alpn=h2,http/1.1&fingerprint=chrome120&tfo=1&remarks=AnyTLS-SR",
			want: map[string]string{
				"name":               "AnyTLS-SR",
				"type":               "anytls",
				"password":           "any-pass",
				"sni":                "any.example.com",
				"skip-cert-verify":   "true",
				"alpn":               "[h2 http/1.1]",
				"client-fingerprint": "chrome120",
				"tfo":                "true",
			},
		},
		{
			name: "socks shadowrocket base64 authority",
			link: "socks://" + srBase64("alice:s3cr3t@socks.example.com:1080") +
				"?remarks=Socks-SR&tls=1&udp=1&allowInsecure=0",
			want: map[string]string{
				"name":             "Socks-SR",
				"type":             "socks5",
				"server":           "socks.example.com",
				"port":             "1080",
				"username":         "alice",
				"password":         "s3cr3t",
				"tls":              "true",
				"udp":              "true",
				"skip-cert-verify": "false",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			decoded := handleDecodeShareLinks(LinesParams{Lines: []string{tc.link}})
			if len(decoded) != 1 || len(decoded[0]) != 1 {
				t.Fatalf("handleDecodeShareLinks(%q) = %v", tc.link, decoded)
			}
			proxy := decoded[0][0]
			for path, want := range tc.want {
				if got := fmt.Sprint(lookupField(proxy, path)); got != want {
					t.Errorf("%s = %q, want %q (proxy=%v)", path, got, want, proxy)
				}
			}
			if issues := handleValidateProxies(ProxiesParams{Proxies: []map[string]any{proxy}}); len(issues) != 0 {
				t.Fatalf("handleValidateProxies reported issues: %v", issues)
			}
		})
	}
}

func TestShadowrocketBase64SubscriptionFileConvertsAndValidates(t *testing.T) {
	const testUUID = "11111111-2222-3333-4444-555555555555"
	lines := []string{
		"vless://" + srBase64("none:"+testUUID+"@n1.example.com:443") + "?obfs=websocket&path=/ws%3Fed%3D2048&obfsParam=n1.example.com&tls=1&peer=n1.example.com&fingerprint=chrome120&remarks=DupName",
		"trojan://pw@n2.example.com:443?peer=n2.example.com&remarks=DupName",
		"vless://" + srBase64("none:"+testUUID+"@n3.example.com:443") + "?tls=1&peer=n3.example.com",
	}
	payload := base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\r\n") + "\r\n"))

	dir := t.TempDir()
	subPath := filepath.Join(dir, "sub.txt")
	if err := os.WriteFile(subPath, []byte(payload+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	proxies, err := handleConvertProxies(PathParams{Path: subPath})
	if err != nil {
		t.Fatalf("handleConvertProxies error: %v", err)
	}
	if len(proxies) != 3 {
		t.Fatalf("len(proxies) = %d, want 3", len(proxies))
	}
	if proxies[0]["name"] != "DupName" || proxies[1]["name"] != "DupName-01" || proxies[2]["name"] != "n3.example.com:443" {
		t.Errorf("names = %q, %q, %q", proxies[0]["name"], proxies[1]["name"], proxies[2]["name"])
	}
	if issues := handleValidateProxies(ProxiesParams{Proxies: proxies}); len(issues) != 0 {
		t.Fatalf("handleValidateProxies issues: %v", issues)
	}
}
