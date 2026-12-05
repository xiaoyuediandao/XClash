import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:drift/drift.dart' show driftRuntimeOptions;
import 'package:drift/native.dart';
import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/core/controller.dart';
import 'package:fl_clash/core/interface.dart';
import 'package:fl_clash/database/database.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/providers/providers.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mocktail/mocktail.dart';
import 'package:riverpod/riverpod.dart';

import '../helpers/app_paths.dart';

class _MockCore extends Mock implements CoreHandlerInterface {}

class _NoopProviders extends Providers {
  int synced = 0;

  @override
  Future<void> syncProviders() async {
    synced++;
  }
}

class _NoopProxiesAction extends ProxiesAction {
  int updated = 0;

  @override
  Future<void> updateGroups() async {
    updated++;
  }
}

class _RecordingSetupAction extends SetupAction {
  int applyCount = 0;

  @override
  Future<bool> applyProfile({
    bool silence = false,
    bool force = false,
    Future<void> Function()? preloadInvoke,
  }) async {
    applyCount++;
    return true;
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUpAll(() {
    driftRuntimeOptions.dontWarnAboutMultipleDatabases = true;
    registerFallbackValue(
      const TestDelayParams(
        proxyName: 'x',
        testUrl: 'https://example.com',
        timeout: 5000,
      ),
    );
  });

  Future<
    ({
      ProviderContainer container,
      _MockCore core,
      Database db,
      List<(String, String)> writtenFiles,
      _NoopProviders providersNotifier,
      _NoopProxiesAction proxiesAction,
      _RecordingSetupAction setupAction,
    })
  >
  buildRealDatabaseHarness({
    List<CustomProxy> initialProxies = const [],
  }) async {
    final tempDir = await Directory.systemTemp.createTemp('node_pool_db_');
    await useAppPaths(tempDir);
    final previousDb = database;
    final db = Database(NativeDatabase.memory());
    database = db;
    addTearDown(() async {
      database = previousDb;
      await db.close();
      if (tempDir.existsSync()) {
        await tempDir.delete(recursive: true);
      }
    });

    if (initialProxies.isNotEmpty) {
      await db.batch(
        (b) => db.customProxiesDao.putAllWithBatch(b, initialProxies),
      );
    }

    final core = _MockCore();
    final writtenFiles = <(String, String)>[];
    final providersNotifier = _NoopProviders();
    final proxiesAction = _NoopProxiesAction();
    final setupAction = _RecordingSetupAction();

    when(() => core.validateProxies(any())).thenAnswer((_) async => const {});
    when(() => core.clearEffect(any())).thenAnswer((_) async {});
    when(
      () => core.sideLoadExternalProvider(
        providerName: any(named: 'providerName'),
        data: any(named: 'data'),
      ),
    ).thenAnswer((_) async => '');

    final container = ProviderContainer(
      overrides: [
        coreHandlerProvider.overrideWithValue(CoreController.scoped(core)),
        providersProvider.overrideWith(() => providersNotifier),
        proxiesActionProvider.overrideWith(() => proxiesAction),
        setupActionProvider.overrideWith(() => setupAction),
      ],
    );
    addTearDown(container.dispose);

    container
        .read(nodePoolActionProvider.notifier)
        .debugPoolWriter = (allYaml, fastYaml) async {
      writtenFiles.add((allYaml, fastYaml));
    };

    return (
      container: container,
      core: core,
      db: db,
      writtenFiles: writtenFiles,
      providersNotifier: providersNotifier,
      proxiesAction: proxiesAction,
      setupAction: setupAction,
    );
  }

  test(
    'appendInput persists profile, groups, and rules atomically with foreign keys on and without pre-watched autoDispose providers',
    () async {
      final (
        :container,
        :core,
        :db,
        :writtenFiles,
        :providersNotifier,
        :proxiesAction,
        setupAction: _,
      ) = await buildRealDatabaseHarness();
      container.read(coreStatusProvider.notifier).value = CoreStatus.connected;

      when(() => core.decodeShareLinks(any())).thenAnswer(
        (_) async => [
          [
            {
              'name': 'SG-VLESS',
              'type': 'vless',
              'server': 'sg.example.com',
              'port': 443,
              'uuid': '00000000-0000-0000-0000-000000000001',
            },
          ],
          [
            {
              'name': 'JP-HY2',
              'type': 'hysteria2',
              'server': 'jp.example.com',
              'port': 8443,
              'password': 'pw',
            },
          ],
        ],
      );

      final action = container.read(nodePoolActionProvider.notifier);
      final res = await action.appendInput(
        'vless://a@sg.example.com:443#SG\nhy2://pw@jp.example.com:8443#JP',
      );

      expect(res.added, 2);
      expect(container.read(profilesProvider), hasLength(1));
      final poolProfile = container.read(profilesProvider).single;
      expect(container.read(currentProfileIdProvider), poolProfile.id);

      final storedGroups = await db.proxyGroupsDao.query(poolProfile.id).get();
      final storedRules = await db.rulesDao
          .queryProfileRules(poolProfile.id)
          .get();
      final storedProxies = await db.customProxiesDao.query().get();
      expect(storedGroups, hasLength(6));
      expect(storedRules, hasLength(shareLinkTop500WhitelistRules.length));
      expect(storedProxies, hasLength(2));
      expect(writtenFiles.single.$1, contains('SG-VLESS'));

      final second = await action.appendBytes(
        Uint8List.fromList(
          utf8.encode(
            'proxies:\n'
            '  - name: US-WG\n'
            '    type: wireguard\n'
            '    server: wg.example.com\n'
            '    port: 51820\n'
            '    private-key: priv\n'
            '    public-key: pub\n',
          ),
        ),
        fileName: 'wg.yaml',
      );
      expect(second.added, 1);
      expect(container.read(profilesProvider), hasLength(1));
      expect(await db.customProxiesDao.query().get(), hasLength(3));
      expect(providersNotifier.synced, 1);
      expect(proxiesAction.updated, 1);
    },
  );

  test(
    'repairCorruptedMasterPoolProfiles merges empty shell duplicates and restores groups and rules',
    () async {
      final (
        :container,
        core: _,
        :db,
        :writtenFiles,
        providersNotifier: _,
        proxiesAction: _,
        :setupAction,
      ) = await buildRealDatabaseHarness(
        initialProxies: const [
          CustomProxy(
            id: 501,
            definition: {
              'name': 'HK-VLESS',
              'type': 'vless',
              'server': 'hk.example.com',
              'port': 443,
              'uuid': '00000000-0000-0000-0000-000000000001',
            },
          ),
        ],
      );

      final shell0 = Profile.custom(label: '聚合节点池');
      final shell1 = Profile.custom(label: '聚合节点池(1)');
      final shell4 = Profile.custom(label: '聚合节点池(4)');
      final unrelatedCustom = Profile.custom(label: 'My Own Empty');
      for (final p in [shell0, shell1, shell4, unrelatedCustom]) {
        await db.profiles.put(p.toCompanion());
      }
      container.read(profilesProvider.notifier).reorder([
        shell0,
        shell1,
        shell4,
        unrelatedCustom,
      ]);
      container.read(currentProfileIdProvider.notifier).value = shell4.id;
      container.read(initProvider.notifier).value = true;
      container.read(coreStatusProvider.notifier).value = CoreStatus.connected;

      final action = container.read(nodePoolActionProvider.notifier);
      final repairedId = await action.repairCorruptedMasterPoolProfiles();

      expect(repairedId, shell4.id);
      final remaining = container.read(profilesProvider);
      expect(
        remaining.map((p) => p.id),
        unorderedEquals([shell4.id, unrelatedCustom.id]),
      );
      expect(
        remaining.firstWhere((p) => p.id == shell4.id).label,
        currentAppLocalizations.nodePoolMasterProfileLabel,
      );
      expect(await db.proxyGroupsDao.query(shell4.id).get(), hasLength(6));
      expect(
        await db.rulesDao.queryProfileRules(shell4.id).get(),
        hasLength(shareLinkTop500WhitelistRules.length),
      );
      expect(writtenFiles.single.$1, contains('HK-VLESS'));
      expect(setupAction.applyCount, 1);
    },
  );

  test(
    'repairCorruptedMasterPoolProfiles repairs partial 2-group master pool and legacy 8-group layout',
    () async {
      final (
        :container,
        core: _,
        :db,
        :writtenFiles,
        providersNotifier: _,
        proxiesAction: _,
        :setupAction,
      ) = await buildRealDatabaseHarness(
        initialProxies: const [
          CustomProxy(
            id: 601,
            definition: {
              'name': 'SG-VLESS',
              'type': 'vless',
              'server': 'sg.example.com',
              'port': 443,
              'uuid': '00000000-0000-0000-0000-000000000002',
            },
          ),
        ],
      );

      final brokenShell = Profile.custom(
        label: '聚合节点池(4)',
      ).copyWith(selectedMap: const {nodePoolSelectGroup: 'DIRECT'});
      final legacyEightGroup = Profile.custom(label: '聚合节点池');
      await db.profiles.put(brokenShell.toCompanion());
      await db.profiles.put(legacyEightGroup.toCompanion());
      await db.batch((b) {
        db.proxyGroupsDao.setProfileGroupsWithBatch(brokenShell.id, b, [
          ProxyGroup(
            id: snowflake.id,
            profileId: brokenShell.id,
            name: nodePoolSelectGroup,
            type: GroupType.Selector,
            proxies: const ['DIRECT'],
          ),
          ProxyGroup(
            id: snowflake.id,
            profileId: brokenShell.id,
            name: nodePoolDirectGroup,
            type: GroupType.Selector,
            proxies: const ['DIRECT', nodePoolSelectGroup],
          ),
        ]);
        db.rulesDao.setProfileRulesWithBatch(
          brokenShell.id,
          b,
          buildNodePoolRules(nextId: () => snowflake.id),
        );
        db.proxyGroupsDao.setProfileGroupsWithBatch(legacyEightGroup.id, b, [
          ...buildNodePoolProxyGroups(nextId: () => snowflake.id),
          ProxyGroup(
            id: snowflake.id,
            profileId: legacyEightGroup.id,
            name: '_🌐 快池哈希',
            type: GroupType.LoadBalance,
            use: const [kNodePoolFastProvider],
            hidden: true,
          ),
        ]);
      });
      container.read(profilesProvider.notifier).reorder([
        legacyEightGroup,
        brokenShell,
      ]);
      container.read(currentProfileIdProvider.notifier).value = brokenShell.id;
      container.read(initProvider.notifier).value = true;
      container.read(coreStatusProvider.notifier).value = CoreStatus.connected;

      final repairedId = await container
          .read(nodePoolActionProvider.notifier)
          .repairCorruptedMasterPoolProfiles();

      expect(repairedId, brokenShell.id);
      final remaining = container.read(profilesProvider);
      expect(remaining, hasLength(1));
      expect(
        remaining.single.label,
        currentAppLocalizations.nodePoolMasterProfileLabel,
      );
      expect(
        remaining.single.selectedMap[nodePoolSelectGroup],
        nodePoolBestGroup,
      );
      final repairedGroups = await db.proxyGroupsDao
          .query(brokenShell.id)
          .get();
      expect(isHealthyNodePoolGroups(repairedGroups), isTrue);
      expect(writtenFiles.single.$1, contains('SG-VLESS'));
      expect(setupAction.applyCount, 1);
    },
  );

  test(
    'repairCorruptedMasterPoolProfiles upgrades legacy DOMAIN-SUFFIX,cn rule on healthy pool',
    () async {
      final (
        :container,
        core: _,
        :db,
        writtenFiles: _,
        providersNotifier: _,
        proxiesAction: _,
        :setupAction,
      ) = await buildRealDatabaseHarness(
        initialProxies: const [
          CustomProxy(
            id: 602,
            definition: {
              'name': 'SG-VLESS',
              'type': 'vless',
              'server': 'sg.example.com',
              'port': 443,
              'uuid': '00000000-0000-0000-0000-000000000002',
            },
          ),
        ],
      );

      final master = Profile.custom(
        label: currentAppLocalizations.nodePoolMasterProfileLabel,
      ).copyWith(selectedMap: const {nodePoolSelectGroup: nodePoolBestGroup});
      await db.profiles.put(master.toCompanion());
      await db.batch((b) {
        db.proxyGroupsDao.setProfileGroupsWithBatch(
          master.id,
          b,
          buildNodePoolProxyGroups(nextId: () => snowflake.id),
        );
        db.rulesDao.setProfileRulesWithBatch(master.id, b, [
          ...buildNodePoolRules(nextId: () => snowflake.id),
          Rule.parse('DOMAIN-SUFFIX,cn,$nodePoolDirectGroup', id: snowflake.id),
        ]);
      });
      container.read(profilesProvider.notifier).reorder([master]);
      container.read(currentProfileIdProvider.notifier).value = master.id;
      container.read(initProvider.notifier).value = true;
      container.read(coreStatusProvider.notifier).value = CoreStatus.connected;

      final repairedId = await container
          .read(nodePoolActionProvider.notifier)
          .repairCorruptedMasterPoolProfiles();

      expect(repairedId, master.id);
      final upgradedRules = await db.rulesDao
          .queryProfileRules(master.id)
          .get();
      expect(isCurrentNodePoolRules(upgradedRules), isTrue);
      expect(
        upgradedRules.any(
          (rule) => rule.rawValue == 'DOMAIN-SUFFIX,cn,$nodePoolDirectGroup',
        ),
        isFalse,
      );
      expect(setupAction.applyCount, 1);
    },
  );

  test(
    'repairCorruptedMasterPoolProfiles gives a pool on the previous template the Google download rules',
    () async {
      final (
        :container,
        core: _,
        :db,
        writtenFiles: _,
        providersNotifier: _,
        proxiesAction: _,
        :setupAction,
      ) = await buildRealDatabaseHarness(
        initialProxies: const [
          CustomProxy(
            id: 603,
            definition: {
              'name': 'SG-VLESS',
              'type': 'vless',
              'server': 'sg.example.com',
              'port': 443,
              'uuid': '00000000-0000-0000-0000-000000000002',
            },
          ),
        ],
      );

      const downloadRules = [
        'AND,((DOMAIN-SUFFIX,xn--ngstr-lra8j.com),(GEOIP,CN)),$nodePoolDirectGroup',
        'AND,((DOMAIN-SUFFIX,gvt1-cn.com),(GEOIP,CN)),$nodePoolDirectGroup',
        'AND,((DOMAIN-SUFFIX,googlevideo.com),(GEOIP,CN)),$nodePoolDirectGroup',
      ];
      final legacyRules = [
        for (final rule in buildNodePoolRules(nextId: () => snowflake.id))
          if (!downloadRules.contains(rule.rawValue)) rule,
      ];
      expect(legacyRules, hasLength(shareLinkTop500WhitelistRules.length - 3));

      final master =
          Profile.custom(
            label: currentAppLocalizations.nodePoolMasterProfileLabel,
          ).copyWith(
            overrides: buildNodePoolProfileOverrides(),
            selectedMap: const {nodePoolSelectGroup: nodePoolBestGroup},
          );
      await db.profiles.put(master.toCompanion());
      await db.batch((b) {
        db.proxyGroupsDao.setProfileGroupsWithBatch(
          master.id,
          b,
          buildNodePoolProxyGroups(nextId: () => snowflake.id),
        );
        db.rulesDao.setProfileRulesWithBatch(master.id, b, legacyRules);
      });
      container.read(profilesProvider.notifier).reorder([master]);
      container.read(currentProfileIdProvider.notifier).value = master.id;
      container.read(initProvider.notifier).value = true;
      container.read(coreStatusProvider.notifier).value = CoreStatus.connected;

      final repairedId = await container
          .read(nodePoolActionProvider.notifier)
          .repairCorruptedMasterPoolProfiles();

      expect(repairedId, master.id);
      final upgradedRules = await db.rulesDao
          .queryProfileRules(master.id)
          .get();
      expect(isCurrentNodePoolRules(upgradedRules), isTrue);
      final rawRules = [for (final rule in upgradedRules) rule.rawValue];
      for (final rule in downloadRules) {
        expect(rawRules, contains(rule));
        expect(
          rawRules.indexOf(rule),
          lessThan(rawRules.indexOf('GEOSITE,gfw,$nodePoolSelectGroup')),
        );
      }
      expect(setupAction.applyCount, 1);
    },
  );

  test(
    'syncPoolProviders falls back to full applyProfile when sideLoad fails',
    () async {
      final (
        :container,
        :core,
        db: _,
        writtenFiles: _,
        :providersNotifier,
        :proxiesAction,
        :setupAction,
      ) = await buildRealDatabaseHarness(
        initialProxies: const [
          CustomProxy(
            id: 601,
            definition: {
              'name': 'JP-1',
              'type': 'trojan',
              'server': 'jp.example.com',
              'port': 443,
              'password': 'pw',
            },
          ),
        ],
      );
      final action = container.read(nodePoolActionProvider.notifier);
      await action.ensureMasterPoolProfile();

      container.read(coreStatusProvider.notifier).value = CoreStatus.connected;
      when(
        () => core.sideLoadExternalProvider(
          providerName: any(named: 'providerName'),
          data: any(named: 'data'),
        ),
      ).thenThrow(Exception('provider_not_found'));

      await action.syncPoolProviders();

      expect(setupAction.applyCount, 1);
      expect(providersNotifier.synced, 0);
      expect(proxiesAction.updated, 0);
    },
  );

  test(
    'saveYamlNode, setNodeEnabled, setNodesEnabled, removeSubscriptionSource, and deleteNodes persist without pre-watching customProxiesProvider',
    () async {
      final (
        :container,
        core: _,
        :db,
        :writtenFiles,
        providersNotifier: _,
        proxiesAction: _,
        setupAction: _,
      ) = await buildRealDatabaseHarness();
      final action = container.read(nodePoolActionProvider.notifier);
      await action.ensureMasterPoolProfile();

      await action.saveYamlNode(
        'name: Raw-Snell\n'
        'type: snell\n'
        'server: snell.example.com\n'
        'port: 9000\n'
        'psk: secret\n'
        'version: 5\n',
      );
      final created = (await db.customProxiesDao.query().get()).single;
      expect(created.name, 'Raw-Snell');
      expect(created.type, 'snell');

      await action.setNodeEnabled(created.id, false);
      expect((await db.customProxiesDao.query().get()).single.enabled, isFalse);

      await action.setNodesEnabled([created.id], true);
      expect((await db.customProxiesDao.query().get()).single.enabled, isTrue);

      await action.saveYamlNode(
        'name: Raw-Snell-v4\n'
        'type: snell\n'
        'server: snell.example.com\n'
        'port: 9000\n'
        'psk: secret2\n'
        'version: 4\n',
        previous: created,
      );
      expect(
        (await db.customProxiesDao.query().get()).single.name,
        'Raw-Snell-v4',
      );

      await expectLater(
        action.saveYamlNode('not_a_proxy: [1, 2]'),
        throwsA(isA<Exception>()),
      );

      await action.deleteNodes([created.id]);
      expect(await db.customProxiesDao.query().get(), isEmpty);
      expect(writtenFiles, isNotEmpty);

      const subNode = CustomProxy(
        id: 77,
        source: 'https://sub.example.com/list',
        definition: {
          'name': 'Sub-1',
          'type': 'ss',
          'server': 'ss.example.com',
          'port': 8388,
          'cipher': 'aes-256-gcm',
          'password': 'pw',
        },
      );
      await container.read(customProxiesProvider.notifier).setAllAsync([
        subNode,
      ]);
      await action.removeSubscriptionSource('https://sub.example.com/list');
      expect(await db.customProxiesDao.query().get(), isEmpty);
    },
  );

  test(
    'testPoolNodes probes with ad-hoc definition and auto-quarantines 3x failures',
    () async {
      const deadCandidate = CustomProxy(
        id: 11,
        failCount: 2,
        definition: {
          'name': 'Dead-1',
          'type': 'trojan',
          'server': 'dead.example.com',
          'port': 443,
          'password': 'pw',
        },
      );
      const fastCandidate = CustomProxy(
        id: 12,
        definition: {
          'name': 'Fast-1',
          'type': 'anytls',
          'server': 'fast.example.com',
          'port': 443,
          'password': 'pw',
        },
      );

      final (
        :container,
        :core,
        :db,
        writtenFiles: _,
        providersNotifier: _,
        proxiesAction: _,
        setupAction: _,
      ) = await buildRealDatabaseHarness(
        initialProxies: const [deadCandidate, fastCandidate],
      );
      final action = container.read(nodePoolActionProvider.notifier);
      await action.ensureMasterPoolProfile();

      when(() => core.testDelay(any())).thenAnswer((invocation) async {
        final params = invocation.positionalArguments.first as TestDelayParams;
        expect(params.proxy, isNotNull);
        if (params.proxyName == 'Dead-1') {
          return const Delay(
            name: 'Dead-1',
            url: 'https://example.com',
            value: -1,
          );
        }
        return const Delay(
          name: 'Fast-1',
          url: 'https://example.com',
          value: 38,
        );
      });

      final summary = await action.testPoolNodes();
      expect(summary.aliveCount, 1);
      expect(summary.failedCount, 1);
      expect(summary.autoQuarantinedCount, 1);

      final updated = await db.customProxiesDao.query().get();
      expect(updated.firstWhere((p) => p.id == 11).enabled, isFalse);
      expect(updated.firstWhere((p) => p.id == 12).lastDelay, 38);
      expect(container.read(nodePoolTestingProvider), isEmpty);
    },
  );

  test(
    'repairCorruptedMasterPoolProfiles sanitizes legacy JSON ws-opts Host header in place',
    () async {
      final (
        :container,
        core: _,
        :db,
        :writtenFiles,
        providersNotifier: _,
        proxiesAction: _,
        setupAction: _,
      ) = await buildRealDatabaseHarness(
        initialProxies: const [
          CustomProxy(
            id: 605,
            definition: {
              'name': 'CF-WS-Legacy',
              'type': 'vless',
              'server': 'cfnew.example.com',
              'port': 443,
              'uuid': '00000000-0000-0000-0000-000000000005',
              'network': 'ws',
              'tls': true,
              'ws-opts': {
                'path': '/',
                'headers': {
                  'Host': '{"Host":"cfnew.example.com","X-Test":"ok"}',
                },
              },
            },
          ),
        ],
      );

      final master =
          Profile.custom(
            label: currentAppLocalizations.nodePoolMasterProfileLabel,
          ).copyWith(
            overrides: buildNodePoolProfileOverrides(),
            selectedMap: const {nodePoolSelectGroup: nodePoolBestGroup},
          );
      await db.profiles.put(master.toCompanion());
      await db.batch((b) {
        db.proxyGroupsDao.setProfileGroupsWithBatch(
          master.id,
          b,
          buildNodePoolProxyGroups(nextId: () => snowflake.id),
        );
        db.rulesDao.setProfileRulesWithBatch(
          master.id,
          b,
          buildNodePoolRules(nextId: () => snowflake.id),
        );
      });
      container.read(profilesProvider.notifier).reorder([master]);
      container.read(currentProfileIdProvider.notifier).value = master.id;

      await container
          .read(nodePoolActionProvider.notifier)
          .repairCorruptedMasterPoolProfiles();

      final stored = await db.customProxiesDao.query().get();
      final wsOpts = stored.single.definition['ws-opts'] as Map;
      final headers = wsOpts['headers'] as Map;
      expect(headers['Host'], 'cfnew.example.com');
      expect(headers['X-Test'], 'ok');
      expect(writtenFiles.last.$1, isNot(contains('{"Host"')));
      expect(writtenFiles.last.$1, contains('Host: "cfnew.example.com"'));
    },
  );

  test(
    'repairCorruptedMasterPoolProfiles clears conflicting Trojan uTLS fingerprint and restores auto-quarantined node',
    () async {
      final (
        :container,
        core: _,
        :db,
        :writtenFiles,
        providersNotifier: _,
        proxiesAction: _,
        setupAction: _,
      ) = await buildRealDatabaseHarness(
        initialProxies: const [
          CustomProxy(
            id: 606,
            enabled: false,
            failCount: kNodePoolQuarantineFailures,
            lastDelay: -2,
            definition: {
              'name': 'Trojan-Legacy-ALPN',
              'type': 'trojan',
              'server': 'tr.example.com',
              'port': 443,
              'password': 'pw',
              'sni': 'tr.example.com',
              'alpn': ['http/1.1'],
              'client-fingerprint': 'chrome',
            },
          ),
        ],
      );

      final master =
          Profile.custom(
            label: currentAppLocalizations.nodePoolMasterProfileLabel,
          ).copyWith(
            overrides: buildNodePoolProfileOverrides(),
            selectedMap: const {nodePoolSelectGroup: nodePoolBestGroup},
          );
      await db.profiles.put(master.toCompanion());
      await db.batch((b) {
        db.proxyGroupsDao.setProfileGroupsWithBatch(
          master.id,
          b,
          buildNodePoolProxyGroups(nextId: () => snowflake.id),
        );
        db.rulesDao.setProfileRulesWithBatch(
          master.id,
          b,
          buildNodePoolRules(nextId: () => snowflake.id),
        );
      });
      container.read(profilesProvider.notifier).reorder([master]);
      container.read(currentProfileIdProvider.notifier).value = master.id;

      await container
          .read(nodePoolActionProvider.notifier)
          .repairCorruptedMasterPoolProfiles();

      final stored = await db.customProxiesDao.query().get();
      final repaired = stored.single;
      expect(repaired.enabled, isTrue);
      expect(repaired.failCount, 0);
      expect(repaired.lastDelay, isNull);
      expect(repaired.definition.containsKey('client-fingerprint'), isFalse);
      expect(repaired.definition['alpn'], ['http/1.1']);
      expect(writtenFiles.last.$1, contains('Trojan-Legacy-ALPN'));
      expect(writtenFiles.last.$1, isNot(contains('client-fingerprint')));
    },
  );

  test(
    'syncMeasuredDelays persists delays, orders all-pool by latency, and refreshes fast-tier',
    () async {
      final (
        :container,
        core: _,
        :db,
        :writtenFiles,
        providersNotifier: _,
        proxiesAction: _,
        setupAction: _,
      ) = await buildRealDatabaseHarness(
        initialProxies: const [
          CustomProxy(
            id: 701,
            definition: {
              'name': 'Slow-Node',
              'type': 'vless',
              'server': 'slow.example.com',
              'port': 443,
              'uuid': '00000000-0000-0000-0000-000000000701',
            },
          ),
          CustomProxy(
            id: 702,
            definition: {
              'name': 'Dead-Node',
              'type': 'trojan',
              'server': 'dead.example.com',
              'port': 443,
              'password': 'pw',
            },
          ),
          CustomProxy(
            id: 703,
            definition: {
              'name': 'Fast-Node',
              'type': 'hysteria2',
              'server': 'fast.example.com',
              'port': 443,
              'password': 'pw',
            },
          ),
        ],
      );

      final action = container.read(nodePoolActionProvider.notifier);
      await action.ensureMasterPoolProfile();
      writtenFiles.clear();

      await action.syncMeasuredDelays({
        'Slow-Node': 900,
        'Dead-Node': -1,
        'Fast-Node': 85,
      });

      final stored = await db.customProxiesDao.query().get();
      final byName = {for (final item in stored) item.name: item};
      expect(byName['Fast-Node']?.lastDelay, 85);
      expect(byName['Slow-Node']?.lastDelay, 900);
      expect(byName['Dead-Node']?.failCount, 1);

      final allYaml = writtenFiles.last.$1;
      final fastYaml = writtenFiles.last.$2;
      expect(
        allYaml.indexOf('Fast-Node'),
        lessThan(allYaml.indexOf('Slow-Node')),
      );
      expect(
        allYaml.indexOf('Slow-Node'),
        lessThan(allYaml.indexOf('Dead-Node')),
      );
      expect(fastYaml, contains('Fast-Node'));
      expect(fastYaml, isNot(contains('Dead-Node')));
      expect(fastYaml, isNot(contains('Slow-Node')));

      // Repeated proxy-page delay tests must not silently auto-quarantine nodes.
      for (var i = 0; i < kNodePoolQuarantineFailures; i++) {
        await action.syncMeasuredDelays({'Fast-Node': 85, 'Dead-Node': -1});
      }
      final afterRepeated = await db.customProxiesDao.query().get();
      final deadAfter = afterRepeated.firstWhere((p) => p.name == 'Dead-Node');
      expect(deadAfter.enabled, isTrue);
      expect(
        deadAfter.failCount,
        greaterThanOrEqualTo(kNodePoolQuarantineFailures),
      );
    },
  );

  test(
    'appendInput reports partial rejected count when some candidates fail validation',
    () async {
      final (
        :container,
        :core,
        db: _,
        writtenFiles: _,
        providersNotifier: _,
        proxiesAction: _,
        setupAction: _,
      ) = await buildRealDatabaseHarness();

      when(() => core.decodeShareLinks(any())).thenAnswer(
        (_) async => [
          [
            {
              'name': 'Valid-Node',
              'type': 'vless',
              'server': 'ok.example.com',
              'port': 443,
              'uuid': '00000000-0000-0000-0000-000000000101',
            },
          ],
          [
            {
              'name': 'Broken-Node',
              'type': 'hysteria2',
              'server': 'bad host',
              'port': 443,
            },
          ],
        ],
      );
      when(
        () => core.validateProxies(any()),
      ).thenAnswer((_) async => {1: 'invalid proxy server: "bad host"'});

      final result = await container
          .read(nodePoolActionProvider.notifier)
          .appendInput(
            'vless://a@ok.example.com:443#Valid-Node\nhy2://x@bad#Broken-Node',
          );

      expect(result.added, 1);
      expect(result.rejected, 1);
      expect(result.firstRejectedReason, contains('invalid proxy server'));
    },
  );
}
