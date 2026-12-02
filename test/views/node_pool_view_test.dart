import 'dart:async';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/core/controller.dart';
import 'package:fl_clash/core/interface.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/providers/action.dart';
import 'package:fl_clash/providers/app.dart';
import 'package:fl_clash/providers/core.dart';
import 'package:fl_clash/providers/database.dart';
import 'package:fl_clash/state.dart';
import 'package:fl_clash/views/profiles/node_pool.dart';
import 'package:fl_clash/widgets/widgets.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mocktail/mocktail.dart';

import '../helpers/host_scaffold.dart';
import '../helpers/test_app.dart';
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
  final Map<int, List<ProxyGroup>> store;

  _MemoryProxyGroups(this.store);

  @override
  Stream<List<ProxyGroup>> build(int profileId) =>
      Stream.value(store[profileId] ?? const []);

  @override
  void optimistic(List<ProxyGroup> next, FutureOr<void> Function() action) {
    store[profileId] = next;
    value = next;
  }
}

class _MemoryProfileRules extends ProfileRules {
  final Map<int, List<Rule>> store;

  _MemoryProfileRules(this.store);

  @override
  Stream<List<Rule>> build(int profileId) =>
      Stream.value(store[profileId] ?? const []);

  @override
  void optimistic(List<Rule> next, FutureOr<void> Function() action) {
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

void main() {
  setUpAll(() {
    registerFallbackValue(
      const TestDelayParams(
        proxyName: 'x',
        testUrl: 'https://example.com',
        timeout: 5000,
      ),
    );
  });

  Future<({ProviderContainer container, _MockCore core})> pumpPoolView(
    WidgetTester tester, {
    List<CustomProxy> proxies = const [],
  }) async {
    const size = Size(1200, 900);
    tester.view.physicalSize = size;
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    final core = _MockCore();
    when(() => core.validateProxies(any())).thenAnswer((_) async => const {});
    final groupStore = <int, List<ProxyGroup>>{};
    final ruleStore = <int, List<Rule>>{};

    final container = ProviderContainer(
      overrides: [
        coreHandlerProvider.overrideWithValue(CoreController.scoped(core)),
        profilesProvider.overrideWith(() => TestProfiles()),
        profilesActionProvider.overrideWith(() => _RecordingProfilesAction()),
        customProxiesProvider.overrideWith(() => _MemoryCustomProxies(proxies)),
        proxyGroupsProvider.overrideWith2(
          (_) => _MemoryProxyGroups(groupStore),
        ),
        profileRulesProvider.overrideWith2(
          (_) => _MemoryProfileRules(ruleStore),
        ),
      ],
    );
    addTearDown(container.dispose);
    globalState.container = container;
    container.read(viewSizeProvider.notifier).update((_) => size);
    container.listen(customProxiesProvider, (_, _) {}, fireImmediately: true);
    container.read(nodePoolActionProvider.notifier).debugPoolWriter =
        (_, _) async {};

    await tester.pumpWidget(
      UncontrolledProviderScope(
        container: container,
        child: const TestApp(child: HostScaffold(body: NodePoolView())),
      ),
    );
    await tester.pump();
    await tester.pump();
    return (container: container, core: core);
  }

  testWidgets(
    'empty pool renders empty status and appends share links via dialog',
    (tester) async {
      final (:container, :core) = await pumpPoolView(tester);
      final l = currentAppLocalizations;

      expect(find.text(l.nodePoolEmptyTitle), findsOneWidget);
      when(() => core.decodeShareLinks(any())).thenAnswer(
        (_) async => [
          [
            {
              'name': 'SG-Node',
              'type': 'vless',
              'server': 'sg.example.com',
              'port': 443,
              'uuid': '00000000-0000-0000-0000-000000000001',
            },
          ],
        ],
      );

      await tester.tap(find.text(l.addToNodePool));
      await tester.pumpAndSettle();

      await tester.enterText(
        find.byType(TextField).last,
        'vless://a@sg.example.com:443#SG-Node',
      );
      await tester.tap(find.text(l.confirm));
      await tester.pumpAndSettle();

      expect(find.text('SG-Node'), findsOneWidget);
      expect(container.read(customProxiesProvider).value, hasLength(1));

      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets(
    'filters active, fast-tier, and quarantined nodes and cleans dead nodes',
    (tester) async {
      const fastNode = CustomProxy(
        id: 1,
        lastDelay: 42,
        source: 'https://sub.example.com/feed',
        definition: {
          'name': 'Tokyo-Fast',
          'type': 'hysteria2',
          'server': 'jp.example.com',
          'port': 443,
          'password': 'pw',
        },
      );
      const deadNode = CustomProxy(
        id: 2,
        enabled: false,
        failCount: 3,
        lastDelay: -1,
        definition: {
          'name': 'Dead-Trojan',
          'type': 'trojan',
          'server': 'dead.example.com',
          'port': 443,
          'password': 'pw',
        },
      );

      final (:container, core: _) = await pumpPoolView(
        tester,
        proxies: const [fastNode, deadNode],
      );
      final l = currentAppLocalizations;

      expect(find.text('Tokyo-Fast'), findsOneWidget);
      expect(find.text('Dead-Trojan'), findsOneWidget);
      expect(find.text('sub.example.com'), findsOneWidget);

      await tester.tap(find.text(l.nodePoolFilterQuarantined).first);
      await tester.pumpAndSettle();
      expect(find.text('Dead-Trojan'), findsOneWidget);
      expect(find.text('Tokyo-Fast'), findsNothing);

      await tester.tap(find.text(l.nodePoolFilterFast));
      await tester.pumpAndSettle();
      expect(find.text('Tokyo-Fast'), findsOneWidget);
      expect(find.text('Dead-Trojan'), findsNothing);

      await tester.tap(find.text(l.nodePoolFilterAll));
      await tester.pumpAndSettle();

      await tester.tap(find.text(l.nodePoolActivateProfile));
      await tester.pumpAndSettle();
      expect(find.text(l.nodePoolActivateProfile), findsNothing);
      expect(find.text(l.nodePoolActiveTag), findsNWidgets(2));

      await tester.tap(find.text(l.nodePoolCleanDead).first);
      await tester.pumpAndSettle();
      await tester.tap(find.text(l.delete));
      await tester.pumpAndSettle();

      expect(
        container.read(customProxiesProvider).value!.single.name,
        'Tokyo-Fast',
      );

      await tester.pumpWidget(const SizedBox.shrink());
    },
  );
}
