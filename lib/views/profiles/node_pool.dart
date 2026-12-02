import 'dart:async';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/features/form/form.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/pages/editor.dart';
import 'package:fl_clash/pages/scan.dart';
import 'package:fl_clash/providers/providers.dart';
import 'package:fl_clash/state.dart';
import 'package:fl_clash/ui/icons/icons.dart';
import 'package:fl_clash/views/profiles/custom/custom_proxies.dart';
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

  Future<void> _handleImportFile() async {
    try {
      final merged = await ref
          .read(nodePoolActionProvider.notifier)
          .appendFromFilePicker();
      if (merged == null || !mounted) {
        return;
      }
      final l = context.appLocalizations;
      dialogs.showBanner(
        l.nodePoolMergeSummary(merged.added, merged.updated, merged.skipped),
        level: BannerLevel.success,
      );
    } catch (error) {
      await dialogs.showAlert(message: TextSpan(text: compactError(error)));
    }
  }

  Future<void> _handleEditForm({CustomProxy? proxy}) async {
    final before = ref.read(customProxiesProvider).value;
    await showCustomProxyFormSheet(context, proxy: proxy);
    if (!mounted) {
      return;
    }
    final after = ref.read(customProxiesProvider).value;
    if (!identical(before, after) && after != null && after.isNotEmpty) {
      await ref
          .read(nodePoolActionProvider.notifier)
          .ensureMasterPoolProfile(activate: false, proxiesOverride: after);
    }
  }

  Future<void> _handleEditYaml({CustomProxy? proxy}) async {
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

  int? _resolveMasterPoolId() {
    for (final profile in ref.watch(profilesProvider)) {
      if (profile.type != ProfileType.custom) {
        continue;
      }
      final groups =
          ref.watch(proxyGroupsProvider(profile.id)).value ?? const [];
      if (groups.any(
        (group) => group.use?.any(nodePoolProviderNames.contains) ?? false,
      )) {
        return profile.id;
      }
    }
    return null;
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
    final masterPoolId = _resolveMasterPoolId();
    final isPoolProfileActive =
        masterPoolId != null && currentProfileId == masterPoolId;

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
                        glyph: AppGlyphs.importFile,
                        label: l.nodePoolImportFile,
                        onPressed: _handleImportFile,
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
                        onPressed: _handleEditForm,
                      ),
                      PopupMenuItem(
                        glyph: AppGlyphs.code,
                        label: l.nodePoolNewYamlNode,
                        onPressed: _handleEditYaml,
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
                        onActivateProfile: _handleActivatePoolProfile,
                        onAddNodes: () => showAddToNodePoolDialog(context, ref),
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
                      sliver: SliverPrismList(
                        itemCount: visible.length,
                        itemBuilder: (_, index) {
                          final proxy = visible[index];
                          final position = ItemPosition.get(
                            index,
                            visible.length,
                          );
                          final isTesting = testingIds.contains(proxy.id);
                          final displayDelay =
                              liveDelays[proxy.name] ?? proxy.lastDelay;
                          final isFast = fastIds.contains(proxy.id);
                          final isEditing = selected.isNotEmpty;
                          final isSelected = selected.contains(proxy.id);
                          return MemoBuilder(
                            key: ValueKey(proxy.id),
                            inputs: [
                              proxy,
                              position,
                              isTesting,
                              displayDelay,
                              isFast,
                              isEditing,
                              isSelected,
                            ],
                            builder: (_) => ItemPositionProvider(
                              position: position,
                              child: _NodePoolItem(
                                proxy: proxy,
                                isTesting: isTesting,
                                displayDelay: displayDelay,
                                isFast: isFast,
                                isEditing: isEditing,
                                isSelected: isSelected,
                                onSelected: () =>
                                    _handleToggleSelected(proxy.id),
                                onPressed: () => _handleEditForm(proxy: proxy),
                                onTest: () => _handleTestSingle(proxy.id),
                                onEditYaml: () => _handleEditYaml(proxy: proxy),
                                onToggleEnabled: () => ref
                                    .read(nodePoolActionProvider.notifier)
                                    .setNodeEnabled(proxy.id, !proxy.enabled),
                                onDelete: () => _handleDelete({
                                  proxy.id,
                                }, kept: {...selected}..remove(proxy.id)),
                              ),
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
  final VoidCallback onActivateProfile;
  final VoidCallback onAddNodes;
  final VoidCallback onTestAll;
  final VoidCallback onCleanDead;

  const _NodePoolSummaryCard({
    required this.activeCount,
    required this.fastCount,
    required this.quarantinedCount,
    required this.isPoolProfileActive,
    required this.isActivating,
    required this.isTestingAny,
    required this.onActivateProfile,
    required this.onAddNodes,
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
          crossAxisAlignment: CrossAxisAlignment.start,
          spacing: 10,
          children: [
            Row(
              spacing: 8,
              children: [
                Expanded(
                  child: Text(
                    l.nodePoolMasterProfileLabel,
                    style: AppTextStyle.headline.of(context),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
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
            Text(
              l.nodePoolSummaryCounts(activeCount, fastCount, quarantinedCount),
              style: AppTextStyle.subheadline.of(context, emphasized: true),
            ),
            Text(
              l.nodePoolStrategiesTip,
              style: AppTextStyle.footnote.of(context).toLighter,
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

class _NodePoolItem extends StatelessWidget {
  final CustomProxy proxy;
  final bool isTesting;
  final int? displayDelay;
  final bool isFast;
  final bool isEditing;
  final bool isSelected;
  final VoidCallback onSelected;
  final VoidCallback onPressed;
  final VoidCallback onTest;
  final VoidCallback onEditYaml;
  final VoidCallback onToggleEnabled;
  final VoidCallback onDelete;

  const _NodePoolItem({
    required this.proxy,
    required this.isTesting,
    required this.displayDelay,
    required this.isFast,
    required this.isEditing,
    required this.isSelected,
    required this.onSelected,
    required this.onPressed,
    required this.onTest,
    required this.onEditYaml,
    required this.onToggleEnabled,
    required this.onDelete,
  });

  String _sourceLabel(BuildContext context) {
    final l = context.appLocalizations;
    final src = proxy.source?.trim() ?? '';
    if (src.isEmpty) {
      return l.nodePoolManualSource;
    }
    if (src.startsWith('file:')) {
      return src.substring(5);
    }
    if (isRemoteSubscriptionSource(src)) {
      final host = Uri.tryParse(src)?.host ?? '';
      return host.isNotEmpty ? host : src;
    }
    return src;
  }

  @override
  Widget build(BuildContext context) {
    final l = context.appLocalizations;
    final colorScheme = context.colorScheme;
    final subtitleParts = <String>[
      proxy.type.toUpperCase(),
      _sourceLabel(context),
      if (proxy.enabled && proxy.failCount > 0)
        l.nodePoolConsecutiveFailures(proxy.failCount),
    ];
    final delay = displayDelay;

    return ContextMenuRegion(
      menuItems: [
        PopupMenuItem(
          glyph: AppGlyphs.bolt,
          label: l.delayTest,
          onPressed: isTesting ? null : onTest,
        ),
        PopupMenuItem(
          glyph: AppGlyphs.edit,
          label: l.edit,
          onPressed: onPressed,
        ),
        PopupMenuItem(
          glyph: AppGlyphs.code,
          label: l.nodePoolEditYaml,
          onPressed: onEditYaml,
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
      child: DecorationListItem(
        isSelected: isSelected,
        contentPadding: EdgeInsetsDirectional.only(
          start: context.listInsets.leading,
          end: context.listInsets.trailing - Checkbox.edgeInset,
        ),
        onPressed: isEditing ? onSelected : onPressed,
        title: EmojiText(
          proxy.name.isEmpty ? '-' : proxy.name,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: proxy.enabled ? null : AppTextStyle.body.of(context).toLighter,
        ),
        subtitle: Text(
          subtitleParts.join(' · '),
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
        ),
        trailing: Row(
          mainAxisSize: MainAxisSize.min,
          spacing: 6,
          children: [
            if (isTesting)
              const RepaintBoundary(child: ActivityIndicator(size: 18))
            else if (!proxy.enabled)
              TonalChip(
                label: l.nodePoolQuarantinedBadge,
                color: colorScheme.error.opacity15,
                foregroundColor: colorScheme.error,
              )
            else ...[
              if (isFast)
                TonalChip(
                  label: l.nodePoolFastBadge,
                  color: colorScheme.primary.opacity15,
                  foregroundColor: colorScheme.primary,
                ),
              if (delay != null)
                Text(
                  delay > 0 ? '${delay}ms' : 'Timeout',
                  style: AppTextStyle.footnote
                      .of(context, emphasized: true)
                      .toTabular
                      .copyWith(color: colorScheme.delayColor(delay)),
                ),
            ],
            Checkbox(
              value: isSelected,
              isCircle: true,
              onChanged: (_) => onSelected(),
            ),
          ],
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
            ],
          ),
        ],
      ),
    );
  }
}
