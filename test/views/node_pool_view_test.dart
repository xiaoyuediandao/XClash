import 'dart:io';

import 'package:drift/drift.dart' show driftRuntimeOptions;
import 'package:drift/native.dart';
import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/core/controller.dart';
import 'package:fl_clash/core/interface.dart';
import 'package:fl_clash/database/database.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/providers/action.dart';
import 'package:fl_clash/providers/app.dart';
import 'package:fl_clash/providers/core.dart';
import 'package:fl_clash/providers/database.dart';
import 'package:fl_clash/providers/state.dart';
import 'package:fl_clash/state.dart';
import 'package:fl_clash/views/profiles/node_pool.dart';
import 'package:fl_clash/widgets/widgets.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mocktail/mocktail.dart';

import '../helpers/app_paths.dart';
import '../helpers/host_scaffold.dart';
import '../helpers/test_app.dart';

class _MockCore extends Mock implements CoreHandlerInterface {}

void main() {
  late Directory tempDir;
  late Database db;
  late Database previousDb;

  setUpAll(() async {
    driftRuntimeOptions.dontWarnAboutMultipleDatabases = true;
    registerFallbackValue(
      const TestDelayParams(
        proxyName: 'x',
        testUrl: 'https://example.com',
        timeout: 5000,
      ),
    );
    tempDir = Directory.systemTemp.createTempSync('node_pool_view_');
    await useAppPaths(tempDir);
  });

  tearDownAll(() {
    if (tempDir.existsSync()) {
      tempDir.deleteSync(recursive: true);
    }
  });

  setUp(() {
    previousDb = database;
    db = Database(NativeDatabase.memory());
    database = db;
  });

  tearDown(() async {
    database = previousDb;
    await db.close();
  });

  Future<({ProviderContainer container, _MockCore core, Database db})>
  pumpPoolView(
    WidgetTester tester, {
    List<CustomProxy> proxies = const [],
  }) async {
    const size = Size(1200, 900);
    tester.view.physicalSize = size;
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);

    if (proxies.isNotEmpty) {
      await db.batch((b) => db.customProxiesDao.putAllWithBatch(b, proxies));
    }

    final core = _MockCore();
    when(() => core.validateProxies(any())).thenAnswer((_) async => const {});
    when(() => core.clearEffect(any())).thenAnswer((_) async {});

    final container = ProviderContainer(
      overrides: [
        coreHandlerProvider.overrideWithValue(CoreController.scoped(core)),
      ],
    );
    addTearDown(container.dispose);
    globalState.container = container;
    container.read(viewSizeProvider.notifier).update((_) => size);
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
    return (container: container, core: core, db: db);
  }

  testWidgets(
    'empty pool renders empty status and appends share links via dialog',
    (tester) async {
      final (:container, :core, :db) = await pumpPoolView(tester);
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
      expect(await db.customProxiesDao.query().get(), hasLength(1));
      expect(container.read(profilesProvider), hasLength(1));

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

      final (container: _, core: _, :db) = await pumpPoolView(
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
        (await db.customProxiesDao.query().get()).single.name,
        'Tokyo-Fast',
      );

      await tester.pumpWidget(const SizedBox.shrink());
    },
  );

  testWidgets(
    'switches between the four Clash strategies and manual node selection',
    (tester) async {
      const node = CustomProxy(
        id: 10,
        lastDelay: 35,
        definition: {
          'name': 'HK-Manual',
          'type': 'vless',
          'server': 'hk.example.com',
          'port': 443,
          'uuid': '00000000-0000-0000-0000-000000000010',
        },
      );
      final (:container, core: _, db: _) = await pumpPoolView(
        tester,
        proxies: const [node],
      );
      final l = currentAppLocalizations;

      expect(find.text(nodePoolBestGroup), findsOneWidget);
      expect(find.text(nodePoolBalancedGroup), findsOneWidget);
      expect(find.text(nodePoolStripeGroup), findsOneWidget);
      expect(find.text(nodePoolFailoverGroup), findsOneWidget);

      await tester.tap(find.text(nodePoolBalancedGroup));
      await tester.pumpAndSettle();

      expect(
        container
            .read(currentProfileProvider)
            ?.selectedMap[nodePoolSelectGroup],
        nodePoolBalancedGroup,
      );
      expect(find.text(l.nodePoolStrategyBalancedDesc), findsOneWidget);

      await tester.tap(find.text(nodePoolStripeGroup));
      await tester.pumpAndSettle();
      expect(
        container
            .read(currentProfileProvider)
            ?.selectedMap[nodePoolSelectGroup],
        nodePoolStripeGroup,
      );
      expect(find.text(l.nodePoolStrategyStripeDesc), findsOneWidget);

      await tester.tap(find.text('HK-Manual'));
      await tester.pumpAndSettle();
      expect(
        container
            .read(currentProfileProvider)
            ?.selectedMap[nodePoolSelectGroup],
        'HK-Manual',
      );

      await tester.pumpWidget(const SizedBox.shrink());
    },
  );
}
