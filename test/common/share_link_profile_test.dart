import 'dart:convert';
import 'dart:typed_data';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/providers/state.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:yaml/yaml.dart';

void main() {
  group('buildShareLinkProfileConfig', () {
    test('builds Fake-IP DNS, acyclic groups, and Top500 whitelist rules', () {
      final config = buildShareLinkProfileConfig([
        {
          'name': 'Node-A',
          'type': 'vless',
          'server': 'node.example.com',
          'port': 443,
        },
      ]);

      expect(config.containsKey('unified-delay'), isFalse);
      expect(config['tcp-concurrent'], isTrue);

      final dns = config['dns']! as Map<String, Object?>;
      expect(dns['enable'], isTrue);
      expect(dns['ipv6'], isFalse);
      expect(dns['respect-rules'], isTrue);
      expect(dns['enhanced-mode'], 'fake-ip');
      expect(dns['default-nameserver'], isNotEmpty);
      expect(dns['nameserver'], isNotEmpty);
      expect(dns['fallback'], [
        'https://1.1.1.1/dns-query',
        'https://8.8.8.8/dns-query',
      ]);
      expect(dns['fallback-lazy-query'], isTrue);
      final fallbackFilter = dns['fallback-filter']! as Map<String, Object?>;
      expect(fallbackFilter['geoip'], isFalse);
      expect(fallbackFilter['ipcidr'], isNotEmpty);
      expect(fallbackFilter['geosite'], ['geolocation-!cn']);
      final rules = config['rules']! as List<String>;
      final policy = dns['nameserver-policy']! as Map<String, Object?>;
      final policyKeys = policy.keys.toList();
      expect(policyKeys.last, 'geosite:gfw');
      for (final key in policyKeys.take(policyKeys.length - 1)) {
        for (final name in key.split(',')) {
          expect(name, startsWith('+.'));
          expect(
            rules,
            contains(
              'DOMAIN-SUFFIX,${name.substring(2)},$shareLinkDirectGroup',
            ),
          );
        }
        expect(policy[key], dns['direct-nameserver']);
      }
      expect(policy['geosite:gfw'], dns['fallback']);
      expect(dns['direct-nameserver-follow-policy'], isTrue);

      final proxies = config['proxies']! as List<Map<String, dynamic>>;
      expect(proxies, [
        {
          'name': 'Node-A',
          'type': 'vless',
          'server': 'node.example.com',
          'port': 443,
        },
      ]);

      final groups = config['proxy-groups']! as List<Map<String, Object?>>;
      expect(groups, [
        {
          'name': shareLinkSelectGroup,
          'type': 'select',
          'proxies': ['Node-A', 'DIRECT'],
        },
        {
          'name': shareLinkDirectGroup,
          'type': 'select',
          'proxies': ['DIRECT', shareLinkSelectGroup],
        },
      ]);

      expect(rules, hasLength(786));
      expect(rules.last, 'MATCH,$shareLinkSelectGroup');
      expect(rules, isNot(contains('GEOSITE,cn,$shareLinkDirectGroup')));
      expect(rules, isNot(contains('DOMAIN-SUFFIX,cn,$shareLinkDirectGroup')));
      expect(rules, contains('GEOSITE,gfw,$shareLinkSelectGroup'));
      expect(rules, contains('GEOSITE,geolocation-!cn,$shareLinkSelectGroup'));
      expect(
        rules.indexOf('GEOSITE,geolocation-!cn,$shareLinkSelectGroup'),
        lessThan(rules.indexOf('GEOIP,CN,$shareLinkDirectGroup')),
      );
      expect(rules, contains('GEOIP,private,DIRECT,no-resolve'));
      expect(rules, contains('GEOIP,CN,$shareLinkDirectGroup'));
      expect(
        rules.indexOf(
          'DOMAIN,news-client-search.apple.com,$shareLinkSelectGroup',
        ),
        lessThan(
          rules.indexOf('DOMAIN-SUFFIX,apple.com,$shareLinkDirectGroup'),
        ),
      );
      expect(
        rules.where(
          (rule) =>
              rule.contains(',REJECT') ||
              rule.contains(',REJECT-DROP') ||
              rule.startsWith('RULE-SET,'),
        ),
        isEmpty,
      );
    });

    test(
      'sends Google Play cache nodes direct only when they resolve in China',
      () {
        final rules =
            buildShareLinkProfileConfig(const [])['rules']! as List<String>;
        const directRules = [
          'AND,((DOMAIN-SUFFIX,xn--ngstr-lra8j.com),(GEOIP,CN)),$shareLinkDirectGroup',
          'AND,((DOMAIN-SUFFIX,gvt1-cn.com),(GEOIP,CN)),$shareLinkDirectGroup',
          'AND,((DOMAIN-SUFFIX,googlevideo.com),(GEOIP,CN)),$shareLinkDirectGroup',
        ];
        final gfwIndex = rules.indexOf('GEOSITE,gfw,$shareLinkSelectGroup');

        for (final rule in directRules) {
          expect(rules, contains(rule));
          expect(rules.indexOf(rule), lessThan(gfwIndex));
          expect(Rule.parse(rule).rawValue, rule);
        }
        for (final suffix in [
          'xn--ngstr-lra8j.com',
          'gvt1-cn.com',
          'googlevideo.com',
        ]) {
          expect(
            rules,
            isNot(contains('DOMAIN-SUFFIX,$suffix,$shareLinkDirectGroup')),
          );
        }
      },
    );

    test(
      'moves proxies off reserved, template-group, empty, and duplicate names',
      () {
        expect(
          reservedShareLinkProxyNames,
          containsAll([
            'DIRECT',
            'GLOBAL',
            shareLinkSelectGroup,
            shareLinkDirectGroup,
          ]),
        );

        final config = buildShareLinkProfileConfig([
          {'name': 'DIRECT', 'type': 'trojan', 'server': 'a.example.com'},
          {'name': 'GLOBAL', 'type': 'trojan', 'server': 'b.example.com'},
          {
            'name': shareLinkSelectGroup,
            'type': 'vless',
            'server': 'c.example.com',
          },
          {
            'name': shareLinkDirectGroup,
            'type': 'vless',
            'server': 'd.example.com',
          },
          {'name': '', 'type': 'ss', 'server': 'e.example.com'},
          {'name': '-01', 'type': 'ss', 'server': 'e.example.com'},
        ]);

        final proxies = config['proxies']! as List<Map<String, dynamic>>;
        final names = [for (final proxy in proxies) proxy['name'] as String];
        expect(names, [
          'DIRECT-01',
          'GLOBAL-01',
          '$shareLinkSelectGroup-01',
          '$shareLinkDirectGroup-01',
          'e.example.com',
          'e.example.com-01',
        ]);

        final groups = config['proxy-groups']! as List<Map<String, Object?>>;
        expect(groups.first['proxies'], [...names, 'DIRECT']);
      },
    );

    test(
      'preserves numeric short-id strings and imports cleanly as custom profile',
      () async {
        final config = buildShareLinkProfileConfig([
          {
            'name': 'Reality',
            'type': 'vless',
            'server': 'r.example.com',
            'port': 443,
            'uuid': '00000000-0000-4000-8000-000000000001',
            'tls': true,
            'reality-opts': {
              'public-key': 'SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc',
              'short-id': '0123',
            },
          },
        ]);

        final encoded = await encodeYamlTask(config);
        final parsed = loadYaml(encoded) as YamlMap;
        final proxy = (parsed['proxies'] as YamlList).single as YamlMap;
        expect((proxy['reality-opts'] as YamlMap)['short-id'], '0123');

        final imported = readCustomProfileImport((
          bytes: Uint8List.fromList(utf8.encode(encoded)),
          app: (
            profileLabels: const {},
            profileSources: const {},
            ruleProviderLabels: const {},
            ruleProviderSources: const {},
            proxies: const [],
            groupNames: const {},
          ),
        ));
        expect(imported.proxies, hasLength(1));
        expect(imported.proxyGroups, hasLength(2));
        expect(imported.rules, hasLength(786));
        expect(imported.rules.last.ruleAction, RuleAction.MATCH);

        final groups = [
          for (final (index, group) in imported.proxyGroups.indexed)
            group.copyWith(id: index + 1),
        ];
        final data = CustomProfileData(
          proxyProviders: const {},
          ruleProviders: const {},
          proxyGroups: groups,
          ruleTargets: {
            ...RuleTarget.baseTargets,
            ...groups.map((item) => item.name),
          },
          proxies: {
            for (final item in imported.proxies) item['name'] as String,
          },
          dialers: const {},
        );
        for (final group in data.proxyGroups) {
          expect(proxyGroupIssues(group, data), isEmpty);
        }
        for (final (index, rule) in imported.rules.indexed) {
          expect(customRuleIssues(rule.copyWith(id: index + 1), data), isEmpty);
        }
      },
    );
  });
}
