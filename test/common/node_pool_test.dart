import 'dart:convert';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/models/models.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:yaml/yaml.dart';

void main() {
  group('proxyEndpointKey & mergeIntoNodePool', () {
    test(
      'deduplicates identical endpoints, updates changed payloads, and keeps unique names',
      () {
        const existingNode = CustomProxy(
          id: 10,
          definition: {
            'name': 'HK-01',
            'type': 'vless',
            'server': 'hk.example.com',
            'port': 443,
            'uuid': '00000000-0000-0000-0000-000000000001',
            'tls': true,
          },
        );

        final exactDup = mergeIntoNodePool(
          existing: const [existingNode],
          incoming: const [
            {
              'name': 'Renamed-Same-Endpoint',
              'type': 'vless',
              'server': 'hk.example.com',
              'port': 443,
              'uuid': '00000000-0000-0000-0000-000000000001',
              'tls': true,
            },
          ],
        );
        expect(exactDup.added, 0);
        expect(exactDup.updated, 0);
        expect(exactDup.skipped, 1);
        expect(exactDup.next.single.name, 'HK-01');

        final updated = mergeIntoNodePool(
          existing: const [existingNode],
          incoming: const [
            {
              'name': 'HK-01',
              'type': 'vless',
              'server': 'hk.example.com',
              'port': 443,
              'uuid': '00000000-0000-0000-0000-000000000099',
              'tls': true,
              'client-fingerprint': 'chrome',
            },
            {
              'name': 'HK-01',
              'type': 'vless',
              'server': 'hk.example.com',
              'port': 443,
              'uuid': '00000000-0000-0000-0000-000000000001',
              'tls': true,
              'servername': 'jp-cdn.example.com',
            },
          ],
        );
        expect(updated.added, 1);
        expect(updated.updated, 1);
        expect(updated.skipped, 0);
        expect(updated.next, hasLength(2));
        expect(updated.next.first.definition['client-fingerprint'], 'chrome');
        expect(updated.next.last.name, 'HK-01-01');
      },
    );

    test(
      'reconcileSource drops vanished subscription nodes while keeping manual nodes',
      () {
        const manual = CustomProxy(
          id: 1,
          definition: {
            'name': 'Manual-WG',
            'type': 'wireguard',
            'server': 'wg.example.com',
            'port': 51820,
            'private-key': 'priv-a',
            'public-key': 'pub-a',
          },
        );
        const oldSubNode = CustomProxy(
          id: 2,
          source: 'https://example.com/sub',
          definition: {
            'name': 'Old-Sub',
            'type': 'trojan',
            'server': 'old.example.com',
            'port': 443,
            'password': 'p1',
          },
        );

        final synced = mergeIntoNodePool(
          existing: const [manual, oldSubNode],
          incoming: const [
            {
              'name': 'Fresh-Sub',
              'type': 'anytls',
              'server': 'fresh.example.com',
              'port': 443,
              'password': 'p2',
            },
          ],
          source: 'https://example.com/sub',
          reconcileSource: true,
        );
        expect(synced.added, 1);
        expect(synced.removed, 1);
        expect(synced.next.map((e) => e.name), ['Manual-WG', 'Fresh-Sub']);
      },
    );
  });

  group('classifyNodePoolInput & parseSingleProxyYaml', () {
    test(
      'classifies WireGuard .conf, Clash YAML, Base64 bundles, and mixed links',
      () {
        const wgConf = '''
[Interface]
PrivateKey = cHJpdmF0ZWtleQ==
Address = 10.0.0.2/32

[Peer]
PublicKey = cHVibGlja2V5
Endpoint = wg.example.com:51820
''';
        final wgClassified = classifyNodePoolInput(wgConf);
        expect(wgClassified.decodeLines, hasLength(1));
        expect(wgClassified.subscriptionUrls, isEmpty);

        const yamlDoc = '''
proxies:
  - name: SG-TUIC
    type: tuic
    server: sg.example.com
    port: 443
    uuid: 00000000-0000-0000-0000-000000000002
    password: pass
''';
        final yamlClassified = classifyNodePoolInput(yamlDoc);
        expect(yamlClassified.yamlProxies, hasLength(1));
        expect(yamlClassified.yamlProxies.single['type'], 'tuic');

        final b64Bundle = base64Encode(
          utf8.encode(
            'hy2://pass@hy2.example.com:443#HY2\n'
            'https://example.com/sub-feed\n',
          ),
        );
        final b64Classified = classifyNodePoolInput(b64Bundle);
        expect(b64Classified.decodeLines, [
          'hy2://pass@hy2.example.com:443#HY2',
        ]);
        expect(b64Classified.subscriptionUrls, [
          'https://example.com/sub-feed',
        ]);

        final single = parseSingleProxyYaml(
          '- name: Mieru-1\n  type: mieru\n  server: m.example.com\n  port: 8443\n',
        );
        expect(single?['name'], 'Mieru-1');
        expect(single?['type'], 'mieru');
      },
    );
  });

  group('Fast-Tier curation, YAML providers, strategies, and two-stage quarantine', () {
    const pFast1 = CustomProxy(
      id: 1,
      lastDelay: 45,
      definition: {
        'name': 'N1',
        'type': 'vless',
        'server': 'a.example.com',
        'port': 443,
      },
    );
    const pFast2 = CustomProxy(
      id: 2,
      lastDelay: 70,
      definition: {
        'name': 'N2',
        'type': 'hysteria2',
        'server': 'b.example.com',
        'port': 443,
      },
    );
    const pSlow = CustomProxy(
      id: 3,
      lastDelay: 620,
      definition: {
        'name': 'N3',
        'type': 'trojan',
        'server': 'c.example.com',
        'port': 443,
      },
    );
    const pQuarantined = CustomProxy(
      id: 4,
      enabled: false,
      lastDelay: 30,
      definition: {
        'name': 'N4',
        'type': 'ss',
        'server': 'd.example.com',
        'port': 443,
      },
    );

    test(
      'selectFastTierProxies curates low-latency enabled nodes and falls back when unmeasured',
      () {
        final fast = selectFastTierProxies(const [
          pFast1,
          pFast2,
          pSlow,
          pQuarantined,
        ]);
        expect(fast.map((e) => e.name), ['N1', 'N2']);

        const unmeasured = CustomProxy(
          id: 9,
          definition: {
            'name': 'Fresh',
            'type': 'anytls',
            'server': 'e.example.com',
            'port': 443,
          },
        );
        expect(selectFastTierProxies(const [unmeasured]).single.name, 'Fresh');

        // High-latency outbound (e.g. 470-580 ms): must not collapse to a single node.
        final highLatencyFast = selectFastTierProxies(const [
          CustomProxy(
            id: 21,
            lastDelay: 472,
            definition: {
              'name': 'VLESS-472',
              'type': 'vless',
              'server': 'a.example.com',
              'port': 443,
            },
          ),
          CustomProxy(
            id: 22,
            lastDelay: 554,
            definition: {
              'name': 'Trojan-554',
              'type': 'trojan',
              'server': 'b.example.com',
              'port': 443,
            },
          ),
          CustomProxy(
            id: 23,
            lastDelay: 566,
            definition: {
              'name': 'Trojan-566',
              'type': 'trojan',
              'server': 'c.example.com',
              'port': 443,
            },
          ),
          CustomProxy(
            id: 24,
            lastDelay: 573,
            definition: {
              'name': 'VLESS-573',
              'type': 'vless',
              'server': 'd.example.com',
              'port': 443,
            },
          ),
          CustomProxy(
            id: 25,
            lastDelay: 1054,
            definition: {
              'name': 'VLESS-1054',
              'type': 'vless',
              'server': 'e.example.com',
              'port': 443,
            },
          ),
        ]);
        expect(highLatencyFast.map((e) => e.name), [
          'VLESS-472',
          'Trojan-554',
          'Trojan-566',
          'VLESS-573',
        ]);

        // Pure UDP-heavy fast tier pulls in TCP/TLS redundancy against ISP UDP QoS.
        final crossProtoFast = selectFastTierProxies(const [
          CustomProxy(
            id: 31,
            lastDelay: 380,
            definition: {
              'name': 'HY2-380',
              'type': 'hysteria2',
              'server': 'h1.example.com',
              'port': 443,
            },
          ),
          CustomProxy(
            id: 32,
            lastDelay: 395,
            definition: {
              'name': 'TUIC-395',
              'type': 'tuic',
              'server': 'h2.example.com',
              'port': 443,
            },
          ),
          CustomProxy(
            id: 33,
            lastDelay: 570,
            definition: {
              'name': 'Trojan-570',
              'type': 'trojan',
              'server': 't1.example.com',
              'port': 443,
            },
          ),
        ]);
        expect(crossProtoFast.map((e) => e.name), [
          'HY2-380',
          'TUIC-395',
          'Trojan-570',
        ]);
      },
    );

    test(
      'buildNodePoolProviderYaml emits fallback stub when empty and proxies when populated',
      () {
        final emptyDoc =
            loadYaml(buildNodePoolProviderYaml(const [])) as YamlMap;
        final emptyStub = (emptyDoc['proxies'] as YamlList).single as YamlMap;
        expect(emptyStub['name'], nodePoolFallbackProxyName);
        expect(emptyStub['type'], 'reject');

        final populatedDoc =
            loadYaml(buildNodePoolProviderYaml(const [pFast1, pQuarantined]))
                as YamlMap;
        expect((populatedDoc['proxies'] as YamlList).single['name'], 'N1');
      },
    );

    test(
      'buildNodePoolProxyGroups, rules, and overrides wire concurrent strategies and DNS',
      () {
        var seq = 100;
        final groups = buildNodePoolProxyGroups(nextId: () => seq++);
        expect(groups, hasLength(6));
        final byName = {for (final g in groups) g.name: g};
        expect(byName[nodePoolSelectGroup]?.type, GroupType.Selector);
        expect(byName[nodePoolSelectGroup]?.proxies, [
          nodePoolBestGroup,
          nodePoolBalancedGroup,
          nodePoolStripeGroup,
          nodePoolFailoverGroup,
          'DIRECT',
        ]);
        expect(byName[nodePoolSelectGroup]?.use, [kNodePoolAllProvider]);
        expect(byName[nodePoolBestGroup]?.type, GroupType.URLTest);
        expect(byName[nodePoolBalancedGroup]?.type, GroupType.LoadBalance);
        expect(
          byName[nodePoolBalancedGroup]?.strategy,
          LoadBalanceStrategy.consistentHashing,
        );
        expect(byName[nodePoolBalancedGroup]?.use, [kNodePoolFastProvider]);
        expect(byName[nodePoolStripeGroup]?.type, GroupType.LoadBalance);
        expect(
          byName[nodePoolStripeGroup]?.strategy,
          LoadBalanceStrategy.roundRobin,
        );
        expect(byName[nodePoolStripeGroup]?.use, [kNodePoolFastProvider]);
        expect(byName[nodePoolFailoverGroup]?.type, GroupType.Fallback);
        expect(byName[nodePoolBestGroup]?.emptyFallback, 'REJECT');
        expect(byName[nodePoolBalancedGroup]?.emptyFallback, 'REJECT');
        expect(byName[nodePoolStripeGroup]?.emptyFallback, 'REJECT');
        expect(byName[nodePoolFailoverGroup]?.emptyFallback, 'REJECT');
        expect(byName[nodePoolBestGroup]?.timeout, defaultDelayTestTimeout);
        expect(byName[nodePoolBestGroup]?.tolerance, kNodePoolBestToleranceMs);
        expect(byName[nodePoolFailoverGroup]?.timeout, defaultDelayTestTimeout);
        expect(byName[nodePoolBalancedGroup]?.timeout, defaultDelayTestTimeout);
        expect(byName[nodePoolBalancedGroup]?.maxFailedTimes, 2);
        expect(byName[nodePoolStripeGroup]?.timeout, defaultDelayTestTimeout);
        expect(byName[nodePoolStripeGroup]?.maxFailedTimes, 2);
        expect(isHealthyNodePoolGroups(groups), isTrue);

        final legacyTimeoutGroups = [
          for (final g in groups)
            if (g.name == nodePoolBalancedGroup)
              g.copyWith(timeout: 5000)
            else
              g,
        ];
        expect(isHealthyNodePoolGroups(legacyTimeoutGroups), isFalse);

        final sanitizedTrojan = sanitizeStoredProxyDefinition(const {
          'name': 'Trojan-ALPN',
          'type': 'trojan',
          'server': 'tr.example.com',
          'port': 443,
          'password': 'pw',
          'alpn': ['http/1.1'],
          'client-fingerprint': 'chrome',
        });
        expect(sanitizedTrojan.changed, isTrue);
        expect(
          sanitizedTrojan.definition.containsKey('client-fingerprint'),
          isFalse,
        );
        expect(sanitizedTrojan.definition['alpn'], ['http/1.1']);

        final keptWs = sanitizeStoredProxyDefinition(const {
          'name': 'VLESS-WS',
          'type': 'vless',
          'server': 'ws.example.com',
          'port': 443,
          'network': 'ws',
          'alpn': ['http/1.1'],
          'client-fingerprint': 'chrome',
        });
        expect(keptWs.changed, isFalse);
        expect(keptWs.definition['client-fingerprint'], 'chrome');

        final keptReality = sanitizeStoredProxyDefinition(const {
          'name': 'VLESS-Reality',
          'type': 'vless',
          'server': 'r.example.com',
          'port': 443,
          'alpn': ['http/1.1'],
          'client-fingerprint': 'chrome',
          'reality-opts': {'public-key': 'abc'},
        });
        expect(keptReality.changed, isFalse);
        expect(keptReality.definition['client-fingerprint'], 'chrome');
        expect(
          isHealthyNodePoolGroups([
            const ProxyGroup(
              id: 1,
              name: nodePoolSelectGroup,
              type: GroupType.Selector,
              proxies: ['DIRECT'],
            ),
            const ProxyGroup(
              id: 2,
              name: nodePoolDirectGroup,
              type: GroupType.Selector,
              proxies: ['DIRECT', nodePoolSelectGroup],
            ),
          ]),
          isFalse,
        );
        expect(isNodePoolMasterLabel('聚合节点池(4)'), isTrue);
        expect(isNodePoolMasterLabel('Unified Node Pool (2)'), isTrue);
        expect(isNodePoolMasterLabel('My Custom Profile'), isFalse);

        final rules = buildNodePoolRules(nextId: () => seq++);
        expect(rules.last.ruleAction, RuleAction.MATCH);
        expect(rules.last.ruleTarget, nodePoolSelectGroup);

        final overrides = buildNodePoolProfileOverrides();
        expect(overrides.dns.enable, isTrue);
        expect(overrides.dns.respectRules, isTrue);
        expect(overrides.dns.ipv6, isFalse);
        expect(overrides.dns.directNameserverFollowPolicy, isTrue);
        expect(overrides.dns.nameserverPolicy.keys.last, 'geosite:gfw');
        expect(overrides.dns.nameserverPolicy.keys.first, startsWith('+.'));
        expect(overrides.dns.fallbackFilter.geosite, ['geolocation-!cn']);
      },
    );

    test(
      'applyBatchProbeResults quarantines after 3 failures only when network is healthy',
      () {
        const flaky = CustomProxy(
          id: 1,
          failCount: 2,
          definition: {
            'name': 'Dead',
            'type': 'vless',
            'server': 'dead.example.com',
            'port': 443,
          },
        );
        const healthy = CustomProxy(
          id: 2,
          definition: {
            'name': 'Good',
            'type': 'vless',
            'server': 'good.example.com',
            'port': 443,
          },
        );

        final offlineRun = applyBatchProbeResults(
          proxies: const [flaky, healthy],
          resultsById: const {1: -1, 2: -1},
        );
        expect(offlineRun.networkHealthy, isFalse);
        expect(offlineRun.autoQuarantinedCount, 0);
        expect(offlineRun.next.first.enabled, isTrue);
        expect(offlineRun.next.first.failCount, 2);

        final healthyRun = applyBatchProbeResults(
          proxies: const [flaky, healthy],
          resultsById: const {1: -1, 2: 52},
        );
        expect(healthyRun.networkHealthy, isTrue);
        expect(healthyRun.autoQuarantinedCount, 1);
        expect(healthyRun.next.first.enabled, isFalse);
        expect(healthyRun.next.first.failCount, 3);
        expect(healthyRun.next.last.lastDelay, 52);
      },
    );
  });
}
