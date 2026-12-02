import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:fl_clash/core/controller.dart';
import 'package:fl_clash/core/interface.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/providers/providers.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mocktail/mocktail.dart';
import 'package:riverpod/riverpod.dart';

import '../helpers/test_profiles.dart';

class _MockCore extends Mock implements CoreHandlerInterface {}

class _MemoryCustomProxies extends CustomProxies {
  final List<CustomProxy> initial;

  _MemoryCustomProxies([this.initial = const []]);

  @override
  Stream<List<CustomProxy>> build() => Stream.value(initial);

  @override
  void optimistic(List<CustomProxy> next, FutureOr<void> Function() action) {
    value = next;
  }
}

class _MemoryProxyGroups extends ProxyGroups {
  static final Map<int, List<ProxyGroup>> store = {};

  @override
  Stream<List<ProxyGroup>> build(int profileId) =>
      Stream.value(store[profileId] ?? const []);

  @override
  void optimistic(List<ProxyGroup> next, FutureOr<void> Function() action) {
    expect(ref.read(profilesProvider).getProfile(profileId), isNotNull);
    store[profileId] = next;
    value = next;
  }
}

class _MemoryProfileRules extends ProfileRules {
  static final Map<int, List<Rule>> store = {};

  @override
  Stream<List<Rule>> build(int profileId) =>
      Stream.value(store[profileId] ?? const []);

  @override
  void optimistic(List<Rule> next, FutureOr<void> Function() action) {
    expect(ref.read(profilesProvider).getProfile(profileId), isNotNull);
    store[profileId] = next;
    value = next;
  }
}

class _RecordingProfilesAction extends ProfilesAction {
  @override
  void putProfile(Profile profile) {
    ref.read(profilesProvider.notifier).put(profile);
  }
}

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

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUpAll(() {
    registerFallbackValue(
      const TestDelayParams(
        proxyName: 'x',
        testUrl: 'https://example.com',
        timeout: 5000,
      ),
    );
  });

  setUp(() {
    _MemoryProxyGroups.store.clear();
    _MemoryProfileRules.store.clear();
  });

  ({
    ProviderContainer container,
    _MockCore core,
    List<(String, String)> writtenFiles,
    _NoopProviders providersNotifier,
    _NoopProxiesAction proxiesAction,
  })
  buildTestHarness({List<CustomProxy> initialProxies = const []}) {
    final core = _MockCore();
    final writtenFiles = <(String, String)>[];
    final providersNotifier = _NoopProviders();
    final proxiesAction = _NoopProxiesAction();

    when(() => core.validateProxies(any())).thenAnswer((_) async => const {});
    when(
      () => core.sideLoadExternalProvider(
        providerName: any(named: 'providerName'),
        data: any(named: 'data'),
      ),
    ).thenAnswer((_) async => '');

    final container = ProviderContainer(
      overrides: [
        coreHandlerProvider.overrideWithValue(CoreController.scoped(core)),
        profilesProvider.overrideWith(() => TestProfiles()),
        profilesActionProvider.overrideWith(() => _RecordingProfilesAction()),
        customProxiesProvider.overrideWith(
          () => _MemoryCustomProxies(initialProxies),
        ),
        customGroupNamesProvider.overrideWith(
          (_) => Stream.value(const <String>{}),
        ),
        proxyGroupsProvider.overrideWith2((_) => _MemoryProxyGroups()),
        profileRulesProvider.overrideWith2((_) => _MemoryProfileRules()),
        providersProvider.overrideWith(() => providersNotifier),
        proxiesActionProvider.overrideWith(() => proxiesAction),
      ],
    );
    addTearDown(container.dispose);

    container.listen(customProxiesProvider, (_, _) {}, fireImmediately: true);
    container
        .read(nodePoolActionProvider.notifier)
        .debugPoolWriter = (allYaml, fastYaml) async {
      writtenFiles.add((allYaml, fastYaml));
    };

    return (
      container: container,
      core: core,
      writtenFiles: writtenFiles,
      providersNotifier: providersNotifier,
      proxiesAction: proxiesAction,
    );
  }

  test(
    'appendInput creates Master Pool Profile, merges nodes, and hot-swaps providers when connected',
    () async {
      final (
        :container,
        :core,
        :writtenFiles,
        :providersNotifier,
        :proxiesAction,
      ) = buildTestHarness();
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

      int? filesWrittenWhenActivated;
      container.listen(currentProfileIdProvider, (_, next) {
        if (next != null) {
          filesWrittenWhenActivated = writtenFiles.length;
        }
      });

      final action = container.read(nodePoolActionProvider.notifier);
      final res = await action.appendInput(
        'vless://a@sg.example.com:443#SG\nhy2://pw@jp.example.com:8443#JP',
      );

      expect(res.added, 2);
      expect(filesWrittenWhenActivated, 1);
      expect(writtenFiles.single.$1, contains('SG-VLESS'));
      expect(container.read(profilesProvider), hasLength(1));
      final poolProfile = container.read(profilesProvider).single;
      expect(container.read(currentProfileIdProvider), poolProfile.id);
      expect(writtenFiles, hasLength(1));
      expect(providersNotifier.synced, 1);
      expect(proxiesAction.updated, 1);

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
      expect(container.read(customProxiesProvider).value, hasLength(3));
    },
  );

  test(
    'saveYamlNode, setNodeEnabled, setNodesEnabled, removeSubscriptionSource, and deleteNodes update pool',
    () async {
      final (
        :container,
        core: _,
        :writtenFiles,
        providersNotifier: _,
        proxiesAction: _,
      ) = buildTestHarness();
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
      final created = container.read(customProxiesProvider).value!.single;
      expect(created.name, 'Raw-Snell');
      expect(created.type, 'snell');

      await action.setNodeEnabled(created.id, false);
      expect(
        container.read(customProxiesProvider).value!.single.enabled,
        isFalse,
      );

      await action.setNodesEnabled([created.id], true);
      expect(
        container.read(customProxiesProvider).value!.single.enabled,
        isTrue,
      );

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
        container.read(customProxiesProvider).value!.single.name,
        'Raw-Snell-v4',
      );

      await expectLater(
        action.saveYamlNode('not_a_proxy: [1, 2]'),
        throwsA(isA<Exception>()),
      );

      await action.deleteNodes([created.id]);
      expect(container.read(customProxiesProvider).value, isEmpty);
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
      container.read(customProxiesProvider.notifier).setAll([subNode]);
      await action.removeSubscriptionSource('https://sub.example.com/list');
      expect(container.read(customProxiesProvider).value, isEmpty);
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
        writtenFiles: _,
        providersNotifier: _,
        proxiesAction: _,
      ) = buildTestHarness(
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

      final updated = container.read(customProxiesProvider).value!;
      expect(updated.first.enabled, isFalse);
      expect(updated.last.lastDelay, 38);
      expect(container.read(nodePoolTestingProvider), isEmpty);
    },
  );
}
