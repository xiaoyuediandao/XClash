import 'dart:async';
import 'dart:math';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/features/form/form.dart';
import 'package:fl_clash/l10n/l10n.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/pages/editor.dart';
import 'package:fl_clash/pages/scan.dart';
import 'package:fl_clash/providers/providers.dart';
import 'package:fl_clash/state.dart';
import 'package:fl_clash/ui/icons/icons.dart';
import 'package:fl_clash/views/profiles/custom/custom_proxies.dart';
import 'package:fl_clash/views/proxies/common.dart';
import 'package:fl_clash/widgets/widgets.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

enum _NodePoolFilter { all, active, fast, quarantined }

enum _DeadCleanupChoice { disable, delete }

const _sampleYamlNodeTemplate =
    'name: my-node\n'
    'type: vless\n'
    'server: example.com\n'
    'port: 443\n'
    'uuid: 00000000-0000-0000-0000-000000000000\n'
    'tls: true\n'
    'udp: true\n';

String _formatClashProxyType(String rawType) {
  final lower = rawType.trim().toLowerCase();
  return switch (lower) {
    'vless' => 'Vless',
    'vmess' => 'Vmess',
    'hysteria2' || 'hy2' => 'Hysteria2',
    'hysteria' => 'Hysteria',
    'wireguard' || 'wg' => 'WireGuard',
    'tuic' => 'TUIC',
    'anytls' => 'AnyTLS',
    'ss' || 'shadowsocks' => 'Shadowsocks',
    'ssr' => 'ShadowsocksR',
    'trojan' => 'Trojan',
    'socks5' => 'Socks5',
    'http' => 'Http',
    'snell' => 'Snell',
    'ssh' => 'SSH',
    'mieru' => 'Mieru',
    'masque' => 'Masque',
    'direct' => 'Direct',
    'reject' => 'Reject',
    '' => '-',
    _ => '${rawType[0].toUpperCase()}${rawType.substring(1)}',
  };
}

String _nodePoolStrategySubtitle(AppLocalizations l, String groupName) {
  return switch (groupName) {
    nodePoolBestGroup => l.nodePoolStrategySubBest,
    nodePoolBalancedGroup => l.nodePoolStrategySubBalanced,
    nodePoolStripeGroup => l.nodePoolStrategySubStripe,
    nodePoolFailoverGroup => l.nodePoolStrategySubFailover,
    _ => '',
  };
}

String _nodePoolStrategyDescription(AppLocalizations l, String selectedName) {
  return switch (selectedName) {
    '' || nodePoolBestGroup => l.nodePoolStrategyBestDesc,
    nodePoolBalancedGroup => l.nodePoolStrategyBalancedDesc,
    nodePoolStripeGroup => l.nodePoolStrategyStripeDesc,
    nodePoolFailoverGroup => l.nodePoolStrategyFailoverDesc,
    _ => l.nodePoolManualNodeDesc(selectedName),
  };
}

int? _resolveMasterPoolProfileId(WidgetRef ref) {
  final masterLabel = currentAppLocalizations.nodePoolMasterProfileLabel;
  for (final profile in ref.watch(profilesProvider)) {
    if (profile.type != ProfileType.custom) {
      continue;
    }
    if (isNodePoolMasterLabel(profile.label, extraLabel: masterLabel)) {
      return profile.id;
    }
    final groups =
        ref.watch(proxyGroupsProvider(profile.id)).value ??
        const <ProxyGroup>[];
    if (groups.any(
      (group) => group.use?.any(nodePoolProviderNames.contains) ?? false,
    )) {
      return profile.id;
    }
  }
  return null;
}

Future<void> _selectNodePoolStrategy(WidgetRef ref, String targetName) async {
  final liveSelect = ref.read(groupsProvider).getGroup(nodePoolSelectGroup);
  if (liveSelect != null) {
    ref
        .read(proxiesActionProvider.notifier)
        .changeProxyDebounce(nodePoolSelectGroup, targetName);
    return;
  }
  final masterId = await ref
      .read(nodePoolActionProvider.notifier)
      .ensureMasterPoolProfile(activate: true);
  if (!ref.context.mounted) {
    return;
  }
  ref
      .read(profilesActionProvider.notifier)
      .setSelection(masterId, nodePoolSelectGroup, targetName);
}

List<Group> buildOfflineNodePoolGroups({
  required List<CustomProxy> allProxies,
  required Map<String, int?> liveDelays,
  required String testUrl,
  required ProxiesSortType sortType,
  required Map<String, String> selectedMap,
}) {
  final enabled = [
    for (final proxy in allProxies)
      if (proxy.enabled) proxy,
  ];
  if (enabled.isEmpty) {
    return const [];
  }
  final fast = selectFastTierProxies(enabled, liveDelays: liveDelays);
  final allNodes = [
    for (final item in enabled)
      Proxy(
        name: item.name,
        type: _formatClashProxyType(item.type),
        providerName: kNodePoolAllProvider,
      ),
  ];
  final fastNodes = [
    for (final item in fast)
      Proxy(
        name: item.name,
        type: _formatClashProxyType(item.type),
        providerName: kNodePoolFastProvider,
      ),
  ];
  String? bestNodeName;
  int? bestDelay;
  for (final item in enabled) {
    final delay = liveDelays[item.name] ?? item.lastDelay;
    if (delay != null &&
        delay > 0 &&
        (bestDelay == null || delay < bestDelay)) {
      bestDelay = delay;
      bestNodeName = item.name;
    }
  }
  bestNodeName ??= enabled.first.name;
  final savedSelect = selectedMap[nodePoolSelectGroup];
  final activeSelect = savedSelect != null && savedSelect.isNotEmpty
      ? savedSelect
      : nodePoolBestGroup;

  final rawGroups = <Group>[
    Group(
      name: nodePoolSelectGroup,
      type: GroupType.Selector,
      now: activeSelect,
      testUrl: testUrl,
      all: [
        const Proxy(name: nodePoolBestGroup, type: 'URLTest'),
        const Proxy(name: nodePoolBalancedGroup, type: 'LoadBalance'),
        const Proxy(name: nodePoolStripeGroup, type: 'LoadBalance'),
        const Proxy(name: nodePoolFailoverGroup, type: 'Fallback'),
        const Proxy(name: 'DIRECT', type: 'Direct'),
        ...allNodes,
      ],
    ),
    Group(
      name: nodePoolBestGroup,
      type: GroupType.URLTest,
      now: selectedMap[nodePoolBestGroup] ?? bestNodeName,
      testUrl: testUrl,
      all: allNodes,
    ),
    Group(
      name: nodePoolBalancedGroup,
      type: GroupType.LoadBalance,
      testUrl: testUrl,
      all: fastNodes,
    ),
    Group(
      name: nodePoolStripeGroup,
      type: GroupType.LoadBalance,
      testUrl: testUrl,
      all: fastNodes,
    ),
    Group(
      name: nodePoolFailoverGroup,
      type: GroupType.Fallback,
      now: selectedMap[nodePoolFailoverGroup] ?? enabled.first.name,
      testUrl: testUrl,
      all: allNodes,
    ),
    Group(
      name: nodePoolDirectGroup,
      type: GroupType.Selector,
      now: selectedMap[nodePoolDirectGroup] ?? 'DIRECT',
      testUrl: testUrl,
      all: const [
        Proxy(name: 'DIRECT', type: 'Direct'),
        Proxy(name: nodePoolSelectGroup, type: 'Selector'),
      ],
    ),
  ];

  if (sortType == ProxiesSortType.none) {
    return rawGroups;
  }
  final mergedDelayMap = <String, Map<String, int?>>{
    testUrl: {
      for (final item in enabled)
        if ((liveDelays[item.name] ?? item.lastDelay) case final int d)
          item.name: d,
    },
  };
  return computeSort(
    groups: rawGroups,
    sortType: sortType,
    delayMap: mergedDelayMap,
    selectedMap: selectedMap,
    defaultTestUrl: testUrl,
  );
}

Future<NodePoolMergeResult?> showAddToNodePoolDialog(
  BuildContext context,
  WidgetRef ref,
) async {
  final result = await dialogs.showCommonDialog<NodePoolMergeResult>(
    context: context,
    child: _AddToNodePoolDialog(ref: ref),
  );
  if (result != null && context.mounted) {
    final l = context.appLocalizations;
    dialogs.showBanner(
      l.nodePoolMergeSummary(result.added, result.updated, result.skipped),
      level: BannerLevel.success,
    );
  }
  return result;
}

Future<NodePoolMergeResult?> pasteClipboardIntoNodePool(
  BuildContext context,
  WidgetRef ref,
) async {
  final l = context.appLocalizations;
  final data = await Clipboard.getData('text/plain');
  final raw = data?.text?.trim() ?? '';
  if (raw.isEmpty) {
    dialogs.showBanner(l.emptyTip(l.link), level: BannerLevel.warning);
    return null;
  }
  try {
    final merged = await ref
        .read(nodePoolActionProvider.notifier)
        .appendInput(raw);
    if (context.mounted) {
      dialogs.showBanner(
        l.nodePoolMergeSummary(merged.added, merged.updated, merged.skipped),
        level: BannerLevel.success,
      );
    }
    return merged;
  } catch (error) {
    await dialogs.showAlert(message: TextSpan(text: compactError(error)));
    return null;
  }
}

Future<NodePoolMergeResult?> importFileIntoNodePool(
  BuildContext context,
  WidgetRef ref,
) async {
  try {
    final merged = await ref
        .read(nodePoolActionProvider.notifier)
        .appendFromFilePicker();
    if (merged == null || !context.mounted) {
      return merged;
    }
    final l = context.appLocalizations;
    dialogs.showBanner(
      l.nodePoolMergeSummary(merged.added, merged.updated, merged.skipped),
      level: BannerLevel.success,
    );
    return merged;
  } catch (error) {
    await dialogs.showAlert(message: TextSpan(text: compactError(error)));
    return null;
  }
}

Future<void> editNodePoolForm(
  BuildContext context,
  WidgetRef ref, {
  CustomProxy? proxy,
}) async {
  final before = ref.read(customProxiesProvider).value;
  await showCustomProxyFormSheet(context, proxy: proxy);
  if (!context.mounted) {
    return;
  }
  final after = ref.read(customProxiesProvider).value;
  if (!identical(before, after) && after != null && after.isNotEmpty) {
    await ref
        .read(nodePoolActionProvider.notifier)
        .ensureMasterPoolProfile(
          activate: proxy == null,
          proxiesOverride: after,
        );
  }
}

Future<void> editNodePoolYaml(
  BuildContext context,
  WidgetRef ref, {
  CustomProxy? proxy,
}) async {
  final l = context.appLocalizations;
  final initial = proxy == null
      ? _sampleYamlNodeTemplate
      : yaml.encode(proxy.definition);
  final action = ref.read(nodePoolActionProvider.notifier);
  await showQuickEdit(
    context,
    title: proxy == null ? l.nodePoolNewYamlNode : proxy.name,
    content: initial,
    schema: EditorSchema.proxy,
    invalidMessage: l.nodePoolYamlInvalid,
    apply: (content) => action.saveYamlNode(content, previous: proxy),
  );
}

Future<void> scanQrIntoNodePool(BuildContext context, WidgetRef ref) async {
  final action = ref.read(nodePoolActionProvider.notifier);
  String? raw;
  if (system.isDesktop) {
    raw = await globalState.safeRun<String?>(picker.pickerConfigQRCode);
  } else {
    raw = await BaseNavigator.push<String>(context, const ScanPage());
    if (raw != null && context.mounted) {
      await whenRouteUncovered(context);
    }
  }
  if (raw == null || raw.trim().isEmpty) {
    return;
  }
  try {
    final merged = await action.appendInput(raw);
    final l = currentAppLocalizations;
    dialogs.showBanner(
      l.nodePoolMergeSummary(merged.added, merged.updated, merged.skipped),
      level: BannerLevel.success,
    );
  } catch (error) {
    await dialogs.showAlert(message: TextSpan(text: compactError(error)));
  }
}

class NodePoolView extends ConsumerStatefulWidget {
  const NodePoolView({super.key});

  @override
  ConsumerState<NodePoolView> createState() => _NodePoolViewState();
}

class _NodePoolViewState extends ConsumerState<NodePoolView> {
  final _searchTexts = Expando<String>();
  var _query = SearchQuery('');
  var _filter = _NodePoolFilter.all;
  var _selected = <int>{};
  var _activating = false;

  void _handleSearch(String query) {
    setState(() {
      _query = SearchQuery(query);
    });
  }

  void _handleToggleSelected(int id) {
    setState(() {
      _selected = {..._selected}..addOrRemove(id);
    });
  }

  void _handleSelectAll(Set<int> ids) {
    setState(() {
      _selected = _selected.containsAll(ids) ? {} : ids;
    });
  }

  Future<void> _handleActivatePoolProfile() async {
    if (_activating) {
      return;
    }
    setState(() {
      _activating = true;
    });
    try {
      await ref
          .read(nodePoolActionProvider.notifier)
          .ensureMasterPoolProfile(activate: true);
    } catch (error) {
      await dialogs.showAlert(message: TextSpan(text: compactError(error)));
    } finally {
      if (mounted) {
        setState(() {
          _activating = false;
        });
      }
    }
  }

  Future<void> _handleTestAll() async {
    try {
      final summary = await ref
          .read(nodePoolActionProvider.notifier)
          .testPoolNodes();
      if (!mounted) {
        return;
      }
      final l = context.appLocalizations;
      dialogs.showBanner(
        l.nodePoolTestDone(
          summary.aliveCount,
          summary.failedCount,
          summary.autoQuarantinedCount,
        ),
        level: summary.aliveCount > 0
            ? BannerLevel.success
            : BannerLevel.warning,
      );
    } catch (error) {
      await dialogs.showAlert(message: TextSpan(text: compactError(error)));
    }
  }

  Future<void> _handleTestSingle(int id) async {
    try {
      await ref
          .read(nodePoolActionProvider.notifier)
          .testPoolNodes(onlyIds: [id]);
    } catch (error) {
      await dialogs.showAlert(message: TextSpan(text: compactError(error)));
    }
  }

  Future<void> _handleBatchEnable(
    Set<int> ids,
    bool enabled, {
    required Set<int> kept,
  }) async {
    await ref
        .read(nodePoolActionProvider.notifier)
        .setNodesEnabled(ids, enabled);
    if (!mounted) {
      return;
    }
    setState(() {
      _selected = kept;
    });
  }

  Future<void> _handleDelete(Set<int> ids, {required Set<int> kept}) async {
    final l = context.appLocalizations;
    final confirmed = await dialogs.showMessage(
      title: l.tip,
      message: TextSpan(
        text: ids.length == 1
            ? l.deleteTip(l.proxies)
            : l.deleteMultipTip(l.proxies),
      ),
      destructive: true,
      confirmText: l.delete,
    );
    if (confirmed != true || !mounted) {
      return;
    }
    await ref.read(nodePoolActionProvider.notifier).deleteNodes(ids);
    if (!mounted) {
      return;
    }
    setState(() {
      _selected = kept;
    });
  }

  Future<void> _handleCleanDead(List<CustomProxy> all) async {
    final l = context.appLocalizations;
    final dead = [
      for (final proxy in all)
        if (!proxy.enabled ||
            proxy.failCount > 0 ||
            (proxy.lastDelay != null && proxy.lastDelay! <= 0))
          proxy,
    ];
    if (dead.isEmpty) {
      dialogs.showBanner(l.nodePoolNoDeadNodes, level: BannerLevel.info);
      return;
    }
    final hasActiveDead = dead.any((item) => item.enabled);
    final previewNames = dead.take(6).map((item) => item.name).join(', ');
    final suffix = dead.length > 6 ? ' (+${dead.length - 6})' : '';
    final choice = await dialogs.showCommonDialog<_DeadCleanupChoice>(
      context: context,
      child: Builder(
        builder: (dialogContext) => AlertDialog(
          title: l.nodePoolCleanDead,
          destructive: true,
          actions: [
            TextButton(
              onPressed: () => Navigator.of(dialogContext).pop(),
              child: Text(l.cancel),
            ),
            if (hasActiveDead)
              TextButton(
                onPressed: () =>
                    Navigator.of(dialogContext).pop(_DeadCleanupChoice.disable),
                child: Text(l.nodePoolDisableDead),
              ),
            TextButton(
              onPressed: () =>
                  Navigator.of(dialogContext).pop(_DeadCleanupChoice.delete),
              child: Text(l.delete),
            ),
          ],
          child: Text(
            '${l.nodePoolCleanDeadAsk(dead.length)}\n$previewNames$suffix',
          ),
        ),
      ),
    );
    if (choice == null || !mounted) {
      return;
    }
    final ids = {for (final item in dead) item.id};
    final action = ref.read(nodePoolActionProvider.notifier);
    switch (choice) {
      case _DeadCleanupChoice.disable:
        await action.setNodesEnabled(ids, false);
      case _DeadCleanupChoice.delete:
        await action.deleteNodes(ids);
        if (mounted) {
          setState(() {
            _selected = _selected.difference(ids);
          });
        }
    }
  }

  Future<void> _handleSyncSubscription(String url) async {
    try {
      final res = await ref
          .read(nodePoolActionProvider.notifier)
          .refreshSubscription(url);
      if (!mounted) {
        return;
      }
      final l = context.appLocalizations;
      dialogs.showBanner(
        l.nodePoolSyncSummary(res.added, res.updated, res.removed),
        level: BannerLevel.success,
      );
    } catch (error) {
      await dialogs.showAlert(message: TextSpan(text: compactError(error)));
    }
  }

  Future<void> _handleSyncAllSubscriptions() async {
    try {
      final res = await ref
          .read(nodePoolActionProvider.notifier)
          .refreshAllSubscriptions();
      if (!mounted) {
        return;
      }
      final l = context.appLocalizations;
      dialogs.showBanner(
        l.nodePoolSyncSummary(res.added, res.updated, res.removed),
        level: BannerLevel.success,
      );
    } catch (error) {
      await dialogs.showAlert(message: TextSpan(text: compactError(error)));
    }
  }

  Future<void> _handleRemoveSubscription(String url, int count) async {
    final l = context.appLocalizations;
    final host = Uri.tryParse(url)?.host ?? '';
    final sourceLabel = host.isNotEmpty ? host : url;
    final confirmed = await dialogs.showMessage(
      title: l.tip,
      message: TextSpan(
        text: l.nodePoolRemoveSubscriptionAsk(sourceLabel, count),
      ),
      destructive: true,
      confirmText: l.delete,
    );
    if (confirmed != true || !mounted) {
      return;
    }
    await ref
        .read(nodePoolActionProvider.notifier)
        .removeSubscriptionSource(url);
  }

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    final proxies = ref.watch(customProxiesProvider).value;
    final all = proxies ?? const <CustomProxy>[];
    final testUrl = ref.watch(
      patchClashConfigProvider.select((state) => state.testUrl),
    );
    final liveDelays = ref
        .watch(
          delayDataSourceProvider.select(
            (state) => SelectValue(state[testUrl] ?? const <String, int?>{}),
          ),
        )
        .value;
    final testingIds = ref.watch(nodePoolTestingProvider);
    final syncingUrls = ref.watch(nodePoolSyncingProvider);
    final currentProfileId = ref.watch(currentProfileIdProvider);
    final masterPoolId = _resolveMasterPoolProfileId(ref);
    final isPoolProfileActive =
        masterPoolId != null && currentProfileId == masterPoolId;
    final profiles = ref.watch(profilesProvider);
    final masterProfile = masterPoolId == null
        ? null
        : profiles.where((p) => p.id == masterPoolId).firstOrNull;
    final liveSelectedTarget = ref.watch(
      selectedProxyNameProvider(nodePoolSelectGroup),
    );
    final activeTarget =
        (liveSelectedTarget != null && liveSelectedTarget.isNotEmpty)
        ? liveSelectedTarget
        : (masterProfile?.selectedMap[nodePoolSelectGroup] ??
              nodePoolBestGroup);

    final fastProxies = selectFastTierProxies(all, liveDelays: liveDelays);
    final fastIds = {for (final item in fastProxies) item.id};
    final activeCount = all.where((item) => item.enabled).length;
    final quarantinedCount = all.length - activeCount;

    final subscriptionCounts = <String, int>{};
    for (final item in all) {
      final src = item.source;
      if (isRemoteSubscriptionSource(src)) {
        subscriptionCounts[src!] = (subscriptionCounts[src] ?? 0) + 1;
      }
    }
    final subscriptionEntries = subscriptionCounts.entries.toList();

    final filtered = [
      for (final proxy in all)
        if (switch (_filter) {
          _NodePoolFilter.all => true,
          _NodePoolFilter.active => proxy.enabled,
          _NodePoolFilter.fast => fastIds.contains(proxy.id),
          _NodePoolFilter.quarantined => !proxy.enabled,
        })
          proxy,
    ];
    final visible = filtered
        .whereMatches(
          _query,
          (proxy) => [proxy.name, proxy.type, proxy.server, proxy.source ?? ''],
          texts: _searchTexts,
        )
        .toList();

    final selected = _selected.intersection({
      for (final proxy in all) proxy.id,
    });
    final visibleIds = {for (final proxy in visible) proxy.id};
    final visibleSelected = selected.intersection(visibleIds);
    final isTestingAny = testingIds.isNotEmpty;

    return PopGuard(
      onPop: selected.isEmpty
          ? null
          : (_) {
              setState(() {
                _selected = {};
              });
              return false;
            },
      child: Scaffold(
        title: l.nodePool,
        searchState: AppBarSearchState(onSearch: _handleSearch),
        iconActions: selected.isNotEmpty || all.isEmpty
            ? const []
            : [
                IconButtonData(
                  glyph: AppGlyphs.bolt,
                  tooltip: isTestingAny ? l.nodePoolTesting : l.nodePoolTestAll,
                  onPressed: isTestingAny ? null : _handleTestAll,
                ),
                IconButtonData(
                  glyph: AppGlyphs.clearAll,
                  tooltip: l.nodePoolCleanDead,
                  onPressed: () => _handleCleanDead(all),
                ),
              ],
        actions: selected.isNotEmpty
            ? null
            : [
                PopupAnchor(
                  targetBuilder: (open) => IconButton(
                    tooltip: l.add,
                    onPressed: open,
                    icon: const GlyphIcon(AppGlyphs.addCircle),
                  ),
                  popupBuilder: (_) => PopupMenu(
                    items: [
                      PopupMenuItem(
                        glyph: AppGlyphs.layers,
                        label: l.addToNodePool,
                        onPressed: () => showAddToNodePoolDialog(context, ref),
                      ),
                      PopupMenuItem(
                        glyph: AppGlyphs.paste,
                        label: l.nodePoolPasteClipboard,
                        onPressed: () =>
                            pasteClipboardIntoNodePool(context, ref),
                      ),
                      PopupMenuItem(
                        glyph: AppGlyphs.importFile,
                        label: l.nodePoolImportFile,
                        onPressed: () => importFileIntoNodePool(context, ref),
                      ),
                      PopupMenuItem(
                        glyph: AppGlyphs.qrCode,
                        label: l.qrcode,
                        onPressed: () => scanQrIntoNodePool(context, ref),
                      ),
                      PopupMenuItem(
                        section: const PopupMenuSection(),
                        glyph: AppGlyphs.edit,
                        label: l.addCustomProxy,
                        onPressed: () => editNodePoolForm(context, ref),
                      ),
                      PopupMenuItem(
                        glyph: AppGlyphs.code,
                        label: l.nodePoolNewYamlNode,
                        onPressed: () => editNodePoolYaml(context, ref),
                      ),
                    ],
                  ),
                ),
              ],
        selectionActions: selected.isEmpty
            ? const []
            : [
                IconButtonData(
                  glyph: AppGlyphs.toggleOn,
                  tooltip: l.turnOn,
                  onPressed: visibleSelected.isEmpty
                      ? null
                      : () => _handleBatchEnable(
                          visibleSelected,
                          true,
                          kept: selected.difference(visibleSelected),
                        ),
                ),
                IconButtonData(
                  glyph: AppGlyphs.block,
                  tooltip: l.nodePoolQuarantinedBadge,
                  onPressed: visibleSelected.isEmpty
                      ? null
                      : () => _handleBatchEnable(
                          visibleSelected,
                          false,
                          kept: selected.difference(visibleSelected),
                        ),
                ),
                IconButtonData(
                  glyph: AppGlyphs.delete,
                  tooltip: l.delete,
                  onPressed: visibleSelected.isEmpty
                      ? null
                      : () => _handleDelete(
                          visibleSelected,
                          kept: selected.difference(visibleSelected),
                        ),
                ),
                IconButtonData(
                  glyph: AppGlyphs.selectAll,
                  tooltip: l.selectAll,
                  onPressed: () => _handleSelectAll(visibleIds),
                ),
              ],
        body: NullStatusSwitcher(
          isLoading: proxies == null,
          isEmpty: all.isEmpty,
          nullStatus: NullStatus(
            label: l.nodePoolEmptyTitle,
            description: l.nodePoolEmptyTip,
            illustration: NullStatusIllustration.proxies,
            action: TonalButton(
              size: TonalButtonSize.bar,
              glyph: AppGlyphs.addCircle,
              label: l.addToNodePool,
              onPressed: () => showAddToNodePoolDialog(context, ref),
            ),
          ),
          child: Builder(
            builder: (context) => ArrivalCacheExtentBuilder(
              builder: (cacheExtent) => CustomScrollView(
                scrollCacheExtent: cacheExtent,
                slivers: [
                  SliverToBoxAdapter(
                    child: SizedBox(height: context.contentTopPadding),
                  ),
                  SliverPadding(
                    padding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
                    sliver: SliverToBoxAdapter(
                      child: _NodePoolSummaryCard(
                        activeCount: activeCount,
                        fastCount: fastIds.length,
                        quarantinedCount: quarantinedCount,
                        isPoolProfileActive: isPoolProfileActive,
                        isActivating: _activating,
                        isTestingAny: isTestingAny,
                        activeTarget: activeTarget,
                        onSelectStrategy: (strategy) =>
                            _selectNodePoolStrategy(ref, strategy),
                        onActivateProfile: _handleActivatePoolProfile,
                        onAddNodes: () => showAddToNodePoolDialog(context, ref),
                        onPasteNodes: () =>
                            pasteClipboardIntoNodePool(context, ref),
                        onTestAll: _handleTestAll,
                        onCleanDead: () => _handleCleanDead(all),
                      ),
                    ),
                  ),
                  if (subscriptionEntries.isNotEmpty)
                    SliverPadding(
                      padding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
                      sliver: SliverToBoxAdapter(
                        child: _SubscriptionSourcesSection(
                          entries: subscriptionEntries,
                          syncingUrls: syncingUrls,
                          onSyncAll: _handleSyncAllSubscriptions,
                          onSyncOne: _handleSyncSubscription,
                          onRemoveOne: _handleRemoveSubscription,
                        ),
                      ),
                    ),
                  SliverPadding(
                    padding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
                    sliver: SliverToBoxAdapter(
                      child: SegmentedControl<_NodePoolFilter>(
                        size: TonalButtonSize.compact,
                        stretches: true,
                        value: _filter,
                        segments: [
                          (_NodePoolFilter.all, l.nodePoolFilterAll),
                          (_NodePoolFilter.active, l.nodePoolFilterActive),
                          (_NodePoolFilter.fast, l.nodePoolFilterFast),
                          (
                            _NodePoolFilter.quarantined,
                            l.nodePoolFilterQuarantined,
                          ),
                        ],
                        onChanged: (next) {
                          setState(() {
                            _filter = next;
                          });
                        },
                      ),
                    ),
                  ),
                  if (visible.isEmpty)
                    SliverPadding(
                      padding: EdgeInsets.fromLTRB(
                        16,
                        24,
                        16,
                        24 + context.bottomInset,
                      ),
                      sliver: SliverToBoxAdapter(
                        child: Center(
                          child: Text(
                            l.noData,
                            style: AppTextStyle.subheadline
                                .of(context)
                                .toLighter,
                          ),
                        ),
                      ),
                    )
                  else
                    SliverPadding(
                      padding: EdgeInsets.fromLTRB(
                        16,
                        0,
                        16,
                        16 + context.bottomInset,
                      ),
                      sliver: SliverLayoutBuilder(
                        builder: (_, constraints) {
                          final columns = getProxiesTabColumns(
                            max(constraints.crossAxisExtent, 0),
                            ProxiesLayout.tight,
                          );
                          return SliverGrid(
                            gridDelegate:
                                SliverGridDelegateWithFixedCrossAxisCount(
                                  crossAxisCount: columns,
                                  mainAxisSpacing: proxyGridSpacing,
                                  crossAxisSpacing: 8,
                                  mainAxisExtent: getItemHeight(
                                    ProxyCardType.compact,
                                  ),
                                ),
                            delegate: SliverChildBuilderDelegate(
                              (_, index) {
                                final proxy = visible[index];
                                final isTesting = testingIds.contains(proxy.id);
                                final displayDelay =
                                    liveDelays[proxy.name] ?? proxy.lastDelay;
                                final isFast = fastIds.contains(proxy.id);
                                final isEditing = selected.isNotEmpty;
                                final isSelected = selected.contains(proxy.id);
                                final isManualTarget =
                                    isPoolProfileActive &&
                                    activeTarget == proxy.name;
                                return MemoBuilder(
                                  key: ValueKey(proxy.id),
                                  inputs: [
                                    proxy,
                                    isTesting,
                                    displayDelay,
                                    isFast,
                                    isEditing,
                                    isSelected,
                                    isManualTarget,
                                  ],
                                  builder: (_) => _NodePoolGridCard(
                                    proxy: proxy,
                                    isTesting: isTesting,
                                    displayDelay: displayDelay,
                                    isFast: isFast,
                                    isEditing: isEditing,
                                    isSelected: isSelected,
                                    isManualTarget: isManualTarget,
                                    onSelected: () =>
                                        _handleToggleSelected(proxy.id),
                                    onUseNode: proxy.enabled
                                        ? () => _selectNodePoolStrategy(
                                            ref,
                                            proxy.name,
                                          )
                                        : null,
                                    onEditForm: () => editNodePoolForm(
                                      context,
                                      ref,
                                      proxy: proxy,
                                    ),
                                    onTest: () => _handleTestSingle(proxy.id),
                                    onEditYaml: () => editNodePoolYaml(
                                      context,
                                      ref,
                                      proxy: proxy,
                                    ),
                                    onToggleEnabled: () => ref
                                        .read(nodePoolActionProvider.notifier)
                                        .setNodeEnabled(
                                          proxy.id,
                                          !proxy.enabled,
                                        ),
                                    onDelete: () => _handleDelete({
                                      proxy.id,
                                    }, kept: {...selected}..remove(proxy.id)),
                                  ),
                                );
                              },
                              childCount: visible.length,
                              addAutomaticKeepAlives: false,
                            ),
                          );
                        },
                      ),
                    ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _NodePoolSummaryCard extends StatelessWidget {
  final int activeCount;
  final int fastCount;
  final int quarantinedCount;
  final bool isPoolProfileActive;
  final bool isActivating;
  final bool isTestingAny;
  final String activeTarget;
  final ValueChanged<String> onSelectStrategy;
  final VoidCallback onActivateProfile;
  final VoidCallback onAddNodes;
  final VoidCallback onPasteNodes;
  final VoidCallback onTestAll;
  final VoidCallback onCleanDead;

  const _NodePoolSummaryCard({
    required this.activeCount,
    required this.fastCount,
    required this.quarantinedCount,
    required this.isPoolProfileActive,
    required this.isActivating,
    required this.isTestingAny,
    required this.activeTarget,
    required this.onSelectStrategy,
    required this.onActivateProfile,
    required this.onAddNodes,
    required this.onPasteNodes,
    required this.onTestAll,
    required this.onCleanDead,
  });

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    final colorScheme = context.colorScheme;
    return Card(
      radius: AppCorner.xl,
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          spacing: 10,
          children: [
            Row(
              spacing: 8,
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    spacing: 2,
                    children: [
                      Text(
                        l.nodePoolMasterProfileLabel,
                        style: AppTextStyle.headline.of(context),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                      Text(
                        l.nodePoolSummaryCounts(
                          activeCount,
                          fastCount,
                          quarantinedCount,
                        ),
                        style: AppTextStyle.footnote
                            .of(context, emphasized: true)
                            .toLight,
                      ),
                    ],
                  ),
                ),
                if (isPoolProfileActive)
                  TonalChip(
                    label: l.nodePoolActiveTag,
                    color: colorScheme.primary.opacity15,
                    foregroundColor: colorScheme.primary,
                  )
                else
                  TonalButton(
                    size: TonalButtonSize.compact,
                    glyph: AppGlyphs.checkCircle,
                    label: l.nodePoolActivateProfile,
                    onPressed: isActivating ? null : onActivateProfile,
                  ),
              ],
            ),
            Column(
              spacing: 8,
              children: [
                Row(
                  spacing: 8,
                  children: [
                    Expanded(
                      child: _StrategyGridTile(
                        name: nodePoolBestGroup,
                        subtitle: _nodePoolStrategySubtitle(
                          l,
                          nodePoolBestGroup,
                        ),
                        selected:
                            isPoolProfileActive &&
                            activeTarget == nodePoolBestGroup,
                        onPressed: () => onSelectStrategy(nodePoolBestGroup),
                      ),
                    ),
                    Expanded(
                      child: _StrategyGridTile(
                        name: nodePoolBalancedGroup,
                        subtitle: _nodePoolStrategySubtitle(
                          l,
                          nodePoolBalancedGroup,
                        ),
                        selected:
                            isPoolProfileActive &&
                            activeTarget == nodePoolBalancedGroup,
                        onPressed: () =>
                            onSelectStrategy(nodePoolBalancedGroup),
                      ),
                    ),
                  ],
                ),
                Row(
                  spacing: 8,
                  children: [
                    Expanded(
                      child: _StrategyGridTile(
                        name: nodePoolStripeGroup,
                        subtitle: _nodePoolStrategySubtitle(
                          l,
                          nodePoolStripeGroup,
                        ),
                        selected:
                            isPoolProfileActive &&
                            activeTarget == nodePoolStripeGroup,
                        onPressed: () => onSelectStrategy(nodePoolStripeGroup),
                      ),
                    ),
                    Expanded(
                      child: _StrategyGridTile(
                        name: nodePoolFailoverGroup,
                        subtitle: _nodePoolStrategySubtitle(
                          l,
                          nodePoolFailoverGroup,
                        ),
                        selected:
                            isPoolProfileActive &&
                            activeTarget == nodePoolFailoverGroup,
                        onPressed: () =>
                            onSelectStrategy(nodePoolFailoverGroup),
                      ),
                    ),
                  ],
                ),
              ],
            ),
            DecoratedBox(
              decoration: ShapeDecoration(
                color: colorScheme.onSurface.withValues(alpha: 0.05),
                shape: AppShape.all(AppCorner.sm),
              ),
              child: Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 10,
                  vertical: 8,
                ),
                child: EmojiText(
                  _nodePoolStrategyDescription(l, activeTarget),
                  style: AppTextStyle.caption1.of(context).toLight,
                  maxLines: 2,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            ),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                TonalButton(
                  size: TonalButtonSize.compact,
                  glyph: AppGlyphs.addCircle,
                  label: l.addToNodePool,
                  onPressed: onAddNodes,
                ),
                TonalButton(
                  size: TonalButtonSize.compact,
                  glyph: AppGlyphs.paste,
                  label: l.nodePoolPasteClipboard,
                  onPressed: onPasteNodes,
                ),
                TonalButton(
                  size: TonalButtonSize.compact,
                  glyph: AppGlyphs.bolt,
                  label: isTestingAny ? l.nodePoolTesting : l.nodePoolTestAll,
                  onPressed: isTestingAny ? null : onTestAll,
                ),
                TonalButton(
                  size: TonalButtonSize.compact,
                  glyph: AppGlyphs.clearAll,
                  label: l.nodePoolCleanDead,
                  onPressed: onCleanDead,
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

class _StrategyGridTile extends StatelessWidget {
  final String name;
  final String subtitle;
  final bool selected;
  final VoidCallback onPressed;

  const _StrategyGridTile({
    required this.name,
    required this.subtitle,
    required this.selected,
    required this.onPressed,
  });

  @override
  Widget build(BuildContext context) {
    final colorScheme = context.colorScheme;
    return Card(
      radius: AppCorner.md,
      isSelected: selected,
      fillsSelection: true,
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
      onPressed: onPressed,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisSize: MainAxisSize.min,
        spacing: 4,
        children: [
          EmojiText(
            name,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: AppTextStyle.subheadline
                .of(context, emphasized: true)
                .copyWith(
                  color: selected
                      ? colorScheme.onPrimary
                      : colorScheme.onSurface,
                ),
          ),
          Text(
            subtitle,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: AppTextStyle.footnote
                .of(context)
                .copyWith(
                  color: selected
                      ? colorScheme.onPrimary.opacity80
                      : colorScheme.onSurfaceVariant,
                ),
          ),
        ],
      ),
    );
  }
}

class _SubscriptionSourcesSection extends StatelessWidget {
  final List<MapEntry<String, int>> entries;
  final Set<String> syncingUrls;
  final VoidCallback onSyncAll;
  final ValueChanged<String> onSyncOne;
  final void Function(String url, int count) onRemoveOne;

  const _SubscriptionSourcesSection({
    required this.entries,
    required this.syncingUrls,
    required this.onSyncAll,
    required this.onSyncOne,
    required this.onRemoveOne,
  });

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    final isSyncingAny = syncingUrls.isNotEmpty;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 8,
      children: [
        Padding(
          padding: const EdgeInsets.symmetric(horizontal: 4),
          child: Row(
            children: [
              Expanded(
                child: Text(
                  l.nodePoolSubscriptions,
                  style: AppTextStyle.subheadline.of(context, emphasized: true),
                ),
              ),
              TonalButton(
                size: TonalButtonSize.compact,
                glyph: AppGlyphs.sync,
                label: l.nodePoolSyncAllSubscriptions,
                onPressed: isSyncingAny ? null : onSyncAll,
              ),
            ],
          ),
        ),
        Column(
          children: [
            for (final (index, entry) in entries.indexed)
              ItemPositionProvider(
                position: ItemPosition.get(index, entries.length),
                child: _SubscriptionSourceItem(
                  url: entry.key,
                  count: entry.value,
                  isSyncing: syncingUrls.contains(entry.key),
                  onSync: () => onSyncOne(entry.key),
                  onRemove: () => onRemoveOne(entry.key, entry.value),
                ),
              ),
          ],
        ),
      ],
    );
  }
}

class _SubscriptionSourceItem extends StatelessWidget {
  final String url;
  final int count;
  final bool isSyncing;
  final VoidCallback onSync;
  final VoidCallback onRemove;

  const _SubscriptionSourceItem({
    required this.url,
    required this.count,
    required this.isSyncing,
    required this.onSync,
    required this.onRemove,
  });

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    final host = Uri.tryParse(url)?.host ?? '';
    final title = host.isNotEmpty ? host : url;
    final colorScheme = context.colorScheme;
    return ContextMenuRegion(
      menuItems: [
        PopupMenuItem(
          glyph: AppGlyphs.sync,
          label: l.sync,
          onPressed: isSyncing ? null : onSync,
        ),
        PopupMenuItem(
          glyph: AppGlyphs.copy,
          label: l.copyLink,
          onPressed: () async {
            await Clipboard.setData(ClipboardData(text: url));
            if (context.mounted) {
              dialogs.showBanner(l.copySuccess, level: BannerLevel.success);
            }
          },
        ),
        PopupMenuItem(
          danger: true,
          glyph: AppGlyphs.delete,
          label: l.delete,
          onPressed: onRemove,
        ),
      ],
      child: DecorationListItem(
        onPressed: isSyncing ? null : onSync,
        title: Text(title, maxLines: 1, overflow: TextOverflow.ellipsis),
        subtitle: Text(url, maxLines: 1, overflow: TextOverflow.ellipsis),
        trailing: Row(
          mainAxisSize: MainAxisSize.min,
          spacing: 8,
          children: [
            TonalChip(
              label: '$count',
              color: colorScheme.primary.opacity15,
              foregroundColor: colorScheme.primary,
            ),
            if (isSyncing)
              const RepaintBoundary(child: ActivityIndicator(size: 18))
            else
              IconButton(
                tooltip: l.sync,
                onPressed: onSync,
                icon: const GlyphIcon(AppGlyphs.sync, size: 18),
              ),
          ],
        ),
      ),
    );
  }
}

class _NodePoolGridCard extends StatelessWidget {
  final CustomProxy proxy;
  final bool isTesting;
  final int? displayDelay;
  final bool isFast;
  final bool isEditing;
  final bool isSelected;
  final bool isManualTarget;
  final VoidCallback onSelected;
  final VoidCallback? onUseNode;
  final VoidCallback onEditForm;
  final VoidCallback onTest;
  final VoidCallback onEditYaml;
  final VoidCallback onToggleEnabled;
  final VoidCallback onDelete;

  const _NodePoolGridCard({
    required this.proxy,
    required this.isTesting,
    required this.displayDelay,
    required this.isFast,
    required this.isEditing,
    required this.isSelected,
    required this.isManualTarget,
    required this.onSelected,
    required this.onUseNode,
    required this.onEditForm,
    required this.onTest,
    required this.onEditYaml,
    required this.onToggleEnabled,
    required this.onDelete,
  });

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    final colorScheme = context.colorScheme;
    final measure = globalState.measure;
    final filled = isEditing ? isSelected : isManualTarget;
    final subtitleParts = <String>[
      _formatClashProxyType(proxy.type),
      if (!proxy.enabled)
        l.nodePoolQuarantinedBadge
      else if (isFast)
        l.nodePoolFastBadge,
    ];
    final delay = displayDelay;
    final slot = measure.textHeight(AppTextStyle.footnote);

    return ContextMenuRegion(
      menuItems: [
        if (onUseNode != null)
          PopupMenuItem(
            glyph: AppGlyphs.checkCircle,
            label: l.select,
            checked: isManualTarget,
            onPressed: onUseNode,
          ),
        PopupMenuItem(
          glyph: AppGlyphs.bolt,
          label: l.delayTest,
          onPressed: isTesting ? null : onTest,
        ),
        PopupMenuItem(
          glyph: AppGlyphs.edit,
          label: l.edit,
          onPressed: onEditForm,
        ),
        PopupMenuItem(
          glyph: AppGlyphs.code,
          label: l.nodePoolEditYaml,
          onPressed: onEditYaml,
        ),
        PopupMenuItem(
          glyph: AppGlyphs.selectAll,
          label: l.selectAll,
          checked: isSelected,
          onPressed: onSelected,
        ),
        PopupMenuItem(
          glyph: proxy.enabled ? AppGlyphs.block : AppGlyphs.checkCircle,
          label: proxy.enabled ? l.nodePoolQuarantinedBadge : l.turnOn,
          onPressed: onToggleEnabled,
        ),
        PopupMenuItem(
          danger: true,
          glyph: AppGlyphs.delete,
          label: l.delete,
          onPressed: onDelete,
        ),
      ],
      child: Card(
        radius: AppCorner.md,
        isSelected: filled,
        fillsSelection: true,
        padding: const EdgeInsets.symmetric(horizontal: 10),
        onPressed: isEditing ? onSelected : (onUseNode ?? onEditForm),
        child: LayoutBuilder(
          builder: (_, constraints) {
            final nameText = SizedBox(
              height: measure.textHeight(AppTextStyle.footnote),
              child: EmojiText(
                proxy.name.isEmpty ? '-' : proxy.name,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: AppTextStyle.footnote
                    .of(context, emphasized: true)
                    .copyWith(
                      color: filled
                          ? colorScheme.onPrimary
                          : proxy.enabled
                          ? colorScheme.onSurface
                          : colorScheme.onSurface.opacity38,
                    ),
              ),
            );
            final subtitleText = SizedBox(
              height: measure.textHeight(AppTextStyle.caption1),
              child: Text(
                subtitleParts.join(' · '),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: AppTextStyle.caption1
                    .of(context)
                    .copyWith(
                      color: filled
                          ? colorScheme.onPrimary.opacity80
                          : !proxy.enabled
                          ? colorScheme.error
                          : colorScheme.onSurfaceVariant,
                    ),
              ),
            );
            final Widget? trailing = isEditing
                ? GlyphIcon(
                    AppGlyphs.checkCircle,
                    size: 16,
                    fill: isSelected ? 1 : 0,
                    color: filled
                        ? colorScheme.onPrimary
                        : colorScheme.onSurfaceVariant.opacity38,
                  )
                : isTesting
                ? RepaintBoundary(
                    child: ActivityIndicator(
                      size: slot,
                      color: filled ? colorScheme.onPrimary : null,
                    ),
                  )
                : delay != null
                ? GestureDetector(
                    behavior: HitTestBehavior.opaque,
                    onTap: onTest,
                    child: Text(
                      delay > 0 ? '$delay ms' : l.timeout,
                      maxLines: 1,
                      style: AppTextStyle.caption2
                          .of(context, emphasized: true)
                          .toTabular
                          .copyWith(
                            color: filled
                                ? colorScheme.onPrimary
                                : colorScheme.delayColor(delay),
                          ),
                    ),
                  )
                : null;
            if (constraints.maxWidth >= 132 || trailing == null) {
              return Row(
                crossAxisAlignment: CrossAxisAlignment.center,
                children: [
                  Expanded(
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        nameText,
                        const SizedBox(height: 3),
                        subtitleText,
                      ],
                    ),
                  ),
                  if (trailing != null) ...[const SizedBox(width: 6), trailing],
                ],
              );
            }
            return Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                nameText,
                const SizedBox(height: 3),
                Row(
                  crossAxisAlignment: CrossAxisAlignment.center,
                  children: [
                    Expanded(child: subtitleText),
                    const SizedBox(width: 4),
                    trailing,
                  ],
                ),
              ],
            );
          },
        ),
      ),
    );
  }
}

class _AddToNodePoolDialog extends StatefulWidget {
  final WidgetRef ref;

  const _AddToNodePoolDialog({required this.ref});

  @override
  State<_AddToNodePoolDialog> createState() => _AddToNodePoolDialogState();
}

class _AddToNodePoolDialogState extends State<_AddToNodePoolDialog> {
  final _controller = TextEditingController();
  String? _error;
  bool _submitting = false;

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  Future<void> _handlePasteClipboard() async {
    final data = await Clipboard.getData('text/plain');
    final pasted = data?.text?.trim() ?? '';
    if (pasted.isEmpty || !mounted) {
      return;
    }
    final current = _controller.text.trim();
    _controller.text = current.isEmpty ? pasted : '$current\n$pasted';
    _controller.selection = TextSelection.collapsed(
      offset: _controller.text.length,
    );
    if (_error != null) {
      setState(() {
        _error = null;
      });
    }
  }

  Future<void> _handleImportFile() async {
    if (_submitting) {
      return;
    }
    setState(() {
      _submitting = true;
      _error = null;
    });
    try {
      final res = await widget.ref
          .read(nodePoolActionProvider.notifier)
          .appendFromFilePicker();
      if (!mounted) {
        return;
      }
      if (res != null) {
        Navigator.of(context).pop(res);
      }
    } catch (error) {
      if (mounted) {
        setState(() {
          _error = compactError(error);
        });
      }
    } finally {
      if (mounted) {
        setState(() {
          _submitting = false;
        });
      }
    }
  }

  Future<void> _handleOpenAlternative(Future<void> Function() open) async {
    if (_submitting) {
      return;
    }
    Navigator.of(context).pop();
    await open();
  }

  Future<void> _submit() async {
    final raw = _controller.text.trim();
    if (raw.isEmpty) {
      setState(() {
        _error = context.appLocalizations.emptyTip(
          context.appLocalizations.link,
        );
      });
      return;
    }
    if (_submitting) {
      return;
    }
    setState(() {
      _submitting = true;
      _error = null;
    });
    try {
      final res = await widget.ref
          .read(nodePoolActionProvider.notifier)
          .appendInput(raw);
      if (mounted) {
        Navigator.of(context).pop(res);
      }
    } catch (error) {
      if (mounted) {
        setState(() {
          _error = compactError(error);
        });
      }
    } finally {
      if (mounted) {
        setState(() {
          _submitting = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    final parentContext = widget.ref.context;
    return AlertDialog(
      title: l.addToNodePool,
      hasFields: true,
      actions: [
        TextButton(
          onPressed: _submitting ? null : () => Navigator.of(context).pop(),
          child: Text(l.cancel),
        ),
        TextButton(
          onPressed: _submitting ? null : _submit,
          child: Text(l.confirm),
        ),
      ],
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        spacing: 12,
        children: [
          Text(
            l.addToNodePoolDesc,
            style: AppTextStyle.footnote.of(context).toLighter,
          ),
          TextField(
            controller: _controller,
            autofocus: true,
            minLines: 4,
            maxLines: null,
            keyboardType: TextInputType.multiline,
            decoration: InputDecoration(
              hintText: l.nodePoolInputHint,
              errorText: _error,
              errorMaxLines: 3,
            ),
          ),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              TonalButton(
                size: TonalButtonSize.compact,
                glyph: AppGlyphs.paste,
                label: l.nodePoolPasteClipboard,
                onPressed: _submitting ? null : _handlePasteClipboard,
              ),
              TonalButton(
                size: TonalButtonSize.compact,
                glyph: AppGlyphs.importFile,
                label: l.nodePoolImportFile,
                onPressed: _submitting ? null : _handleImportFile,
              ),
              TonalButton(
                size: TonalButtonSize.compact,
                glyph: AppGlyphs.qrCode,
                label: l.qrcode,
                onPressed: _submitting
                    ? null
                    : () => _handleOpenAlternative(() async {
                        if (parentContext.mounted) {
                          await scanQrIntoNodePool(parentContext, widget.ref);
                        }
                      }),
              ),
              TonalButton(
                size: TonalButtonSize.compact,
                glyph: AppGlyphs.edit,
                label: l.addCustomProxy,
                onPressed: _submitting
                    ? null
                    : () => _handleOpenAlternative(() async {
                        if (parentContext.mounted) {
                          await editNodePoolForm(parentContext, widget.ref);
                        }
                      }),
              ),
              TonalButton(
                size: TonalButtonSize.compact,
                glyph: AppGlyphs.code,
                label: l.nodePoolNewYamlNode,
                onPressed: _submitting
                    ? null
                    : () => _handleOpenAlternative(() async {
                        if (parentContext.mounted) {
                          await editNodePoolYaml(parentContext, widget.ref);
                        }
                      }),
              ),
            ],
          ),
        ],
      ),
    );
  }
}
