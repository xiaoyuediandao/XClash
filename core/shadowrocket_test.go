package core

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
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
		{
			name: "vless shadowrocket base64 colon-prefixed uuid with json obfsParam",
			link: "vless://" + srBase64(":"+testUUID+"@cfnew.example.com:443") +
				"?path=/&remarks=CF-WS-JSON&obfsParam=%7B%22Host%22:%22cfnew.example.com%22,%22X-Custom%22:%22ok%22%7D" +
				"&obfs=websocket&tls=1&peer=cfnew.example.com&allowInsecure=1&udp=1&fingerprint=Chrome",
			want: map[string]string{
				"name":                     "CF-WS-JSON",
				"type":                     "vless",
				"server":                   "cfnew.example.com",
				"port":                     "443",
				"uuid":                     testUUID,
				"network":                  "ws",
				"tls":                      "true",
				"servername":               "cfnew.example.com",
				"skip-cert-verify":         "true",
				"udp":                      "true",
				"client-fingerprint":       "chrome",
				"ws-opts.path":             "/",
				"ws-opts.headers.Host":     "cfnew.example.com",
				"ws-opts.headers.X-Custom": "ok",
			},
		},
		{
			name: "trojan-go json obfsParam host-to-sni fallback skip-cert-verify and ss-opts",
			link: "trojan-go://tr-pass@1.2.3.4?obfs=websocket&path=/tr&obfsParam=%7B%22Host%22:%22tr-cdn.example.com%22%7D" +
				"&skip-cert-verify=1&fp=none&encryption=ss%3Baes-256-gcm:ss-pass#TrojanGo-CDN",
			want: map[string]string{
				"name":                 "TrojanGo-CDN",
				"type":                 "trojan",
				"server":               "1.2.3.4",
				"port":                 "443",
				"password":             "tr-pass",
				"sni":                  "tr-cdn.example.com",
				"skip-cert-verify":     "true",
				"network":              "ws",
				"ws-opts.path":         "/tr",
				"ws-opts.headers.Host": "tr-cdn.example.com",
				"ss-opts.enabled":      "true",
				"ss-opts.method":       "AES-256-GCM",
				"ss-opts.password":     "ss-pass",
				"client-fingerprint":   "<nil>",
			},
		},
		{
			name: "hysteria2 ipv6 port hopping hop-interval and clean empty fields",
			link: "hy2://hy2-secret@[2001:db8::1]:443,20000-20010?sni=hy2.example.com&skip-cert-verify=1&hop-interval=20#Hy2-V6",
			want: map[string]string{
				"name":             "Hy2-V6",
				"type":             "hysteria2",
				"server":           "2001:db8::1",
				"port":             "443",
				"ports":            "443,20000-20010",
				"hop-interval":     "20",
				"password":         "hy2-secret",
				"sni":              "hy2.example.com",
				"skip-cert-verify": "true",
				"obfs":             "<nil>",
				"up":               "<nil>",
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

func TestExtendedMultiProtocolDecodersAndWireGuardConf(t *testing.T) {
	wgPriv := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 32))
	wgPub := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 32))

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPrivDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	ecPubDER, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	masquePrivURLSafe := base64.RawURLEncoding.EncodeToString(ecPrivDER)
	masquePubURLSafe := base64.RawURLEncoding.EncodeToString(ecPubDER)

	cases := []struct {
		name string
		link string
		want map[string]string
	}{
		{
			name: "wireguard uri with amnezia options and reserved",
			link: "wireguard://" + urlQueryEscape(wgPriv) + "@wg.example.com:51820?publickey=" + urlQueryEscape(wgPub) +
				"&address=10.0.0.2/32,fd00::2/128&mtu=1420&reserved=1,2,3&keepalive=25&jc=4&jmin=40&jmax=70#WG-Node",
			want: map[string]string{
				"name":                   "WG-Node",
				"type":                   "wireguard",
				"server":                 "wg.example.com",
				"port":                   "51820",
				"ip":                     "10.0.0.2/32",
				"ipv6":                   "fd00::2/128",
				"mtu":                    "1420",
				"persistent-keepalive":   "25",
				"reserved":               "[1 2 3]",
				"amnezia-wg-option.jc":   "4",
				"amnezia-wg-option.jmin": "40",
				"amnezia-wg-option.jmax": "70",
			},
		},
		{
			name: "shadowrocket wg scheme with query privateKey",
			link: "wg://wg2.example.com:51820?privateKey=" + urlQueryEscape(wgPriv) +
				"&publicKey=" + urlQueryEscape(wgPub) + "&ip=10.8.0.2&dns=1.1.1.1&remarks=SR-WG",
			want: map[string]string{
				"name":               "SR-WG",
				"type":               "wireguard",
				"ip":                 "10.8.0.2",
				"dns":                "[1.1.1.1]",
				"remote-dns-resolve": "true",
			},
		},
		{
			name: "snell v4 tls obfs",
			link: "snell://snell-secret-psk@snell.example.com:6160?version=4&obfs=tls&obfs-host=bing.com&reuse=1#Snell-4",
			want: map[string]string{
				"name":           "Snell-4",
				"type":           "snell",
				"server":         "snell.example.com",
				"port":           "6160",
				"psk":            "snell-secret-psk",
				"version":        "4",
				"reuse":          "true",
				"obfs-opts.mode": "tls",
				"obfs-opts.host": "bing.com",
			},
		},
		{
			name: "ssh password auth",
			link: "ssh://root:ssh-pass@ssh.example.com:2222#SSH-Box",
			want: map[string]string{
				"name":     "SSH-Box",
				"type":     "ssh",
				"server":   "ssh.example.com",
				"port":     "2222",
				"username": "root",
				"password": "ssh-pass",
			},
		},
		{
			name: "mieru single endpoint uri",
			link: "mieru://muser:mpass@mieru.example.com:2999?transport=tcp&multiplexing=MULTIPLEXING_HIGH#Mieru-TCP",
			want: map[string]string{
				"name":         "Mieru-TCP",
				"type":         "mieru",
				"server":       "mieru.example.com",
				"port":         "2999",
				"transport":    "TCP",
				"username":     "muser",
				"password":     "mpass",
				"multiplexing": "MULTIPLEXING_HIGH",
			},
		},
		{
			name: "sudoku http-mask ws",
			link: "sudoku://sudoku-master-key@sudoku.example.com:8443?aead=chacha20-poly1305&table-type=prefer_ascii&http-mask=1&http-mask-mode=ws&http-mask-tls=1&host=cdn.example.com&multiplex=on#Sudoku-WS",
			want: map[string]string{
				"name":           "Sudoku-WS",
				"type":           "sudoku",
				"server":         "sudoku.example.com",
				"port":           "8443",
				"key":            "sudoku-master-key",
				"aead-method":    "chacha20-poly1305",
				"table-type":     "prefer_ascii",
				"http-mask":      "true",
				"http-mask-mode": "ws",
				"http-mask-tls":  "true",
				"http-mask-host": "cdn.example.com",
				"multiplex":      "on",
			},
		},
		{
			name: "gost-relay tls mux",
			link: "relay://guser:gpass@relay.example.com:8443?tls=1&mux=1&sni=relay.example.com&insecure=1#Gost-Relay",
			want: map[string]string{
				"name":             "Gost-Relay",
				"type":             "gost-relay",
				"server":           "relay.example.com",
				"port":             "8443",
				"username":         "guser",
				"password":         "gpass",
				"tls":              "true",
				"mux":              "true",
				"sni":              "relay.example.com",
				"skip-cert-verify": "true",
			},
		},
		{
			name: "trusttunnel quic bbr",
			link: "trusttunnel://ttuser:ttpass@tt.example.com:443?sni=tt.example.com&quic=1&alpn=h3&cc=bbr#TrustTunnel-Node",
			want: map[string]string{
				"name":                  "TrustTunnel-Node",
				"type":                  "trusttunnel",
				"server":                "tt.example.com",
				"port":                  "443",
				"username":              "ttuser",
				"password":              "ttpass",
				"quic":                  "true",
				"congestion-controller": "bbr",
			},
		},
		{
			name: "masque urlsafe base64 keys normalized",
			link: "masque://" + masquePrivURLSafe + "@162.159.198.1:443?public-key=" + masquePubURLSafe +
				"&ip=172.16.0.2/32&sni=engage.cloudflareclient.com&mtu=1280#WARP-MASQUE",
			want: map[string]string{
				"name":   "WARP-MASQUE",
				"type":   "masque",
				"server": "162.159.198.1",
				"port":   "443",
				"ip":     "172.16.0.2/32",
				"mtu":    "1280",
			},
		},
		{
			name: "shadowquic zero-rtt",
			link: "shadowquic://squser:sqpass@sq.example.com:443?sni=sq.example.com&zero-rtt=1&udp-over-stream=1&cc=bbr#ShadowQUIC-Node",
			want: map[string]string{
				"name":                  "ShadowQUIC-Node",
				"type":                  "shadowquic",
				"server":                "sq.example.com",
				"port":                  "443",
				"username":              "squser",
				"password":              "sqpass",
				"zero-rtt":              "true",
				"udp-over-stream":       "true",
				"congestion-controller": "bbr",
			},
		},
		{
			name: "hysteria2 base64 authority with camelCase obfsPassword and colon pinSHA256",
			link: "hysteria2://" + srBase64("hy2-pass@hy2-b64.example.com:443") +
				"?sni=hy2-b64.example.com&obfs=salamander&obfsPassword=obfs-sec" +
				"&pinSHA256=AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99#HY2-B64",
			want: map[string]string{
				"name":          "HY2-B64",
				"type":          "hysteria2",
				"server":        "hy2-b64.example.com",
				"port":          "443",
				"password":      "hy2-pass",
				"obfs":          "salamander",
				"obfs-password": "obfs-sec",
				"fingerprint":   "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
			},
		},
		{
			name: "hysteria2 base64 pinSHA256 normalized to 64-char hex",
			link: "hy2://hy2-pass@hy2-pin.example.com:443?sni=hy2-pin.example.com&pinSHA256=sha256/" +
				urlQueryEscape(base64.StdEncoding.EncodeToString([]byte{
					0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
					0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
					0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
					0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
				})) + "#HY2-PinB64",
			want: map[string]string{
				"name":        "HY2-PinB64",
				"type":        "hysteria2",
				"server":      "hy2-pin.example.com",
				"fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			},
		},
		{
			name: "hysteria v1 base64 authority decoded",
			link: "hysteria://" + srBase64("hy1-b64.example.com:8443") + "?auth=hy1-pass&upmbps=20&downmbps=100&peer=hy1-b64.example.com#HY1-B64",
			want: map[string]string{
				"name":     "HY1-B64",
				"type":     "hysteria",
				"server":   "hy1-b64.example.com",
				"port":     "8443",
				"auth_str": "hy1-pass",
			},
		},
		{
			name: "ss query obfs-host preserved",
			link: "ss://" + srBase64("aes-128-gcm:ss-pass@ss-obfs.example.com:8388") + "?obfs=http&obfs-host=cdn.example.com#SS-ObfsHost",
			want: map[string]string{
				"name":             "SS-ObfsHost",
				"type":             "ss",
				"server":           "ss-obfs.example.com",
				"plugin":           "obfs",
				"plugin-opts.mode": "http",
				"plugin-opts.host": "cdn.example.com",
			},
		},
		{
			name: "trojan tcp explicit http1.1 alpn drops conflicting utls fingerprint",
			link: "trojan://00000000-0000-0000-0000-000000000009@tr-alpn.example.com:443?peer=tr-alpn.example.com&alpn=http/1.1&fingerprint=chrome#Trojan-ALPN",
			want: map[string]string{
				"name":               "Trojan-ALPN",
				"type":               "trojan",
				"server":             "tr-alpn.example.com",
				"port":               "443",
				"sni":                "tr-alpn.example.com",
				"alpn":               "[http/1.1]",
				"client-fingerprint": "<nil>",
			},
		},
		{
			name: "trojan tcp h2-first alpn keeps utls fingerprint",
			link: "trojan://00000000-0000-0000-0000-000000000010@tr-h2.example.com:443?peer=tr-h2.example.com&alpn=h2,http/1.1&fingerprint=chrome#Trojan-H2",
			want: map[string]string{
				"name":               "Trojan-H2",
				"type":               "trojan",
				"alpn":               "[h2 http/1.1]",
				"client-fingerprint": "chrome",
			},
		},
		{
			name: "ss with shadowrocket shadow-tls json",
			link: "ss://" + srBase64("2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA==@ss.example.com:443") +
				"?shadow-tls=" + srBase64(`{"version":"3","password":"stls-pw","host":"cloud.example.com"}`) + "#SS-ShadowTLS",
			want: map[string]string{
				"name":                 "SS-ShadowTLS",
				"type":                 "ss",
				"plugin":               "shadow-tls",
				"plugin-opts.host":     "cloud.example.com",
				"plugin-opts.password": "stls-pw",
				"plugin-opts.version":  "3",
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
				t.Fatalf("handleValidateProxies reported issues: %v (proxy=%v)", issues, proxy)
			}
		})
	}

	wgConf := strings.Join([]string{
		"# Name = WG-Conf-Tunnel",
		"[Interface]",
		"PrivateKey = " + wgPriv,
		"Address = 10.66.66.2/32, fd42:42:42::2/128",
		"DNS = 1.1.1.1, 8.8.8.8",
		"MTU = 1400",
		"Jc = 3",
		"[Peer]",
		"PublicKey = " + wgPub,
		"Endpoint = wg-conf.example.com:51820",
		"AllowedIPs = 0.0.0.0/0, ::/0",
		"PersistentKeepalive = 25",
	}, "\n")

	confDecoded := handleDecodeShareLinks(LinesParams{Lines: []string{wgConf}})
	if len(confDecoded) != 1 || len(confDecoded[0]) != 1 {
		t.Fatalf("wgConf decode = %v", confDecoded)
	}
	confProxy := confDecoded[0][0]
	if confProxy["name"] != "WG-Conf-Tunnel" || confProxy["type"] != "wireguard" || confProxy["mtu"] != 1400 {
		t.Fatalf("unexpected wgConf proxy: %v", confProxy)
	}
	if issues := handleValidateProxies(ProxiesParams{Proxies: []map[string]any{confProxy}}); len(issues) != 0 {
		t.Fatalf("wgConf handleValidateProxies issues: %v", issues)
	}
}

func urlQueryEscape(s string) string {
	return strings.NewReplacer("+", "%2B", "/", "%2F", "=", "%3D").Replace(s)
}
