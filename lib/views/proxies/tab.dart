import 'dart:async';
import 'dart:math';

import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/providers/providers.dart';
import 'package:fl_clash/ui/icons/icons.dart';
import 'package:fl_clash/views/profiles/node_pool.dart';
import 'package:fl_clash/widgets/widgets.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'card.dart';
import 'common.dart';
import 'group_tabs.dart';

class ProxiesTabView extends ConsumerStatefulWidget {
  const ProxiesTabView({super.key, this.allowAddNode = false});

  final bool allowAddNode;

  static Map<String, PageStorageKey> pageListStoreMap = {};

  @override
  ConsumerState<ProxiesTabView> createState() => ProxiesTabViewState();
}

class ProxiesTabViewState extends ConsumerState<ProxiesTabView>
    with TickerProviderStateMixin {
  TabController? _tabController;
  final Map<String, ScrollController> _scrollControllers = {};
  List<Group> _displayedGroups = const [];
  List<String> _controllerGroupNames = const [];
  int _columns = 1;

  @override
  void initState() {
    super.initState();
    ref.listenManual(proxiesTabControllerStateProvider, (prev, next) {
      if (prev == next) {
        return;
      }
      if (!stringListEquality.equals(prev?.groupNames, next.groupNames)) {
        _syncTabController(next.groupNames, next.currentGroupName);
      }
    }, fireImmediately: true);
  }

  @override
  void dispose() {
    _destroyTabController();
    for (final controller in _scrollControllers.values) {
      controller.dispose();
    }
    super.dispose();
  }

  ScrollController _scrollControllerOf(String groupName) {
    return _scrollControllers.putIfAbsent(
      groupName,
      () => sheetScrollController(context),
    );
  }

  void _pruneScrollControllers(List<Group> groups) {
    final names = {for (final group in groups) group.name};
    final dropped = [
      for (final entry in _scrollControllers.entries)
        if (!names.contains(entry.key)) entry,
    ];
    for (final entry in dropped) {
      _scrollControllers.remove(entry.key);
      WidgetsBinding.instance.addPostFrameCallback(
        (_) => entry.value.dispose(),
      );
    }
  }

  void scrollToGroupSelected() {
    final group = currentGroup;
    final controller = _scrollControllers[group?.name];
    if (group == null || controller == null) {
      return;
    }
    final cardType = ref.read(proxiesTabStateProvider).proxyCardType;
    final selectedName =
        ref.read(selectedProxyNameProvider(group.name)) ??
        ref.read(proxyNameProvider(group.name));
    final rowOffset = selectedRowOffset(
      proxies: group.all,
      selectedProxyName: selectedName,
      columns: _columns,
      rowExtent: getRowExtent(cardType),
    );
    if (rowOffset == null) {
      return;
    }
    animateScrollTo(controller, rowOffset);
  }

  Future<void> delayTestCurrentGroup() async {
    final group = currentGroup;
    if (group == null) {
      return;
    }
    if (ref.read(groupsProvider).isEmpty &&
        nodePoolExpectedGroupNames.contains(group.name)) {
      await ref.read(nodePoolActionProvider.notifier).testPoolNodes();
      return;
    }
    await ref
        .read(proxiesActionProvider.notifier)
        .delayTestPageGroup(group.name);
  }

  Group? get currentGroup {
    return _getGroup(_tabController?.index);
  }

  Group? _getGroup(int? index) {
    final coreGroups = ref.read(proxiesTabStateProvider).groups;
    final groups = coreGroups.isNotEmpty ? coreGroups : _displayedGroups;
    if (index == null || index < 0 || index >= groups.length) {
      return null;
    }
    return groups[index];
  }

  void _tabControllerListener([int? index]) {
    final group = _getGroup(index ?? _tabController?.index);
    if (group == null) {
      return;
    }
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) {
        return;
      }
      ref
          .read(proxiesActionProvider.notifier)
          .updateCurrentGroupName(group.name);
    });
  }

  void _destroyTabController() {
    _tabController?.removeListener(_tabControllerListener);
    _tabController?.dispose();
    _tabController = null;
    _controllerGroupNames = const [];
  }

  void _syncTabController(List<String> groupNames, String? currentGroupName) {
    if (groupNames.isEmpty ||
        stringListEquality.equals(_controllerGroupNames, groupNames)) {
      return;
    }
    _destroyTabController();
    _controllerGroupNames = List.unmodifiable(groupNames);
    final index = groupNames.indexWhere((item) => item == currentGroupName);
    final realIndex = index == -1 ? 0 : index;
    final controller = TabController(
      length: groupNames.length,
      initialIndex: realIndex,
      vsync: this,
    );
    _tabController = controller;
    _tabControllerListener(realIndex);
    controller.addListener(_tabControllerListener);
  }

  List<Group> _resolveOfflinePoolGroups({
    required String rawQuery,
    required ProxiesSortType sortType,
  }) {
    final canReadPool =
        ref.watch(initProvider) || ref.exists(customProxiesProvider);
    if (!canReadPool) {
      return const [];
    }
    final allProxies =
        ref.watch(customProxiesProvider).value ?? const <CustomProxy>[];
    if (!allProxies.any((item) => item.enabled)) {
      return const [];
    }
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
    final selectedMap = ref.watch(selectedMapProvider);
    final built = buildOfflineNodePoolGroups(
      allProxies: allProxies,
      liveDelays: liveDelays,
      testUrl: testUrl,
      sortType: sortType,
      selectedMap: selectedMap,
    );
    final search = SearchQuery(rawQuery);
    if (search.isEmpty) {
      return built;
    }
    return [
      for (final group in built)
        if (group.all.where((p) => search.matches(p.searchFields)).toList()
            case final matched when matched.isNotEmpty)
          group.copyWith(all: matched),
    ];
  }

  @override
  Widget build(BuildContext context) {
    final appLocalizations = context.appLocalizations;
    ref.watch(themeSettingProvider.select((state) => state.textScale));
    final coreGroups = ref.watch(
      proxiesTabStateProvider.select((state) => state.groups),
    );
    final cardType = ref.watch(
      proxiesTabStateProvider.select((state) => state.proxyCardType),
    );
    final proxiesLayout = ref.watch(
      proxiesStyleSettingProvider.select((state) => state.layout),
    );
    final sortType = ref.watch(
      proxiesStyleSettingProvider.select((state) => state.sortType),
    );
    final rawQuery = ref.watch(queryProvider(QueryTag.proxies));
    final isSearching = SearchQuery(rawQuery).isNotEmpty;
    final groups = coreGroups.isNotEmpty || !widget.allowAddNode
        ? coreGroups
        : _resolveOfflinePoolGroups(rawQuery: rawQuery, sortType: sortType);
    _displayedGroups = groups;

    if (coreGroups.isEmpty && groups.isNotEmpty) {
      final currentGroupName = ref.watch(
        currentProfileProvider.select((state) => state?.currentGroupName),
      );
      _syncTabController([
        for (final group in groups) group.name,
      ], currentGroupName);
    }

    _pruneScrollControllers(groups);
    final controller = _tabController;

    return NullStatusSwitcher(
      isEmpty: groups.isEmpty || controller == null,
      isSearching: isSearching,
      nullStatus: NullStatus(
        illustration: NullStatusIllustration.proxies,
        label: appLocalizations.nullTip(appLocalizations.proxies),
        description: widget.allowAddNode && !isSearching
            ? appLocalizations.nodePoolEmptyTip
            : null,
        action: widget.allowAddNode && !isSearching
            ? Wrap(
                spacing: 8,
                runSpacing: 8,
                alignment: WrapAlignment.center,
                children: [
                  TonalButton(
                    size: TonalButtonSize.bar,
                    glyph: AppGlyphs.addCircle,
                    label: appLocalizations.addToNodePool,
                    onPressed: () => showAddToNodePoolDialog(context, ref),
                  ),
                  TonalButton(
                    size: TonalButtonSize.bar,
                    glyph: AppGlyphs.paste,
                    label: appLocalizations.nodePoolPasteClipboard,
                    onPressed: () => pasteClipboardIntoNodePool(context, ref),
                  ),
                ],
              )
            : null,
      ),
      child: controller == null
          ? const SizedBox.shrink()
          : Stack(
              children: [
                AppBarClearance(
                  child: Column(
                    children: [
                      Padding(
                        padding: EdgeInsets.only(
                          top: context.contentTopPadding - context.appBarInset,
                          bottom: 16,
                        ),
                        child: GroupTabs(
                          controller: controller,
                          groups: groups,
                          trailing: widget.allowAddNode
                              ? TonalButtonTheme(
                                  size: TonalButtonSize.section,
                                  child: ElasticPress(
                                    child: IconButton(
                                      tooltip: appLocalizations.addToNodePool,
                                      onPressed: () =>
                                          showAddToNodePoolDialog(context, ref),
                                      icon: const GlyphIcon(
                                        AppGlyphs.addCircle,
                                      ),
                                    ),
                                  ),
                                )
                              : null,
                        ),
                      ),
                      Expanded(
                        child: WidthBuilder(
                          builder: (_, width) {
                            final columns = getProxiesTabColumns(
                              max(width - 32, 0),
                              proxiesLayout,
                            );
                            _columns = columns;
                            return TabBarView(
                              controller: controller,
                              children: [
                                for (final group in groups)
                                  ProxyGroupView(
                                    key: ValueKey(group.name),
                                    controller: _scrollControllerOf(group.name),
                                    group: group,
                                    columns: columns,
                                    cardType: cardType,
                                    extraBottomInset: widget.allowAddNode
                                        ? 72
                                        : 0,
                                  ),
                              ],
                            );
                          },
                        ),
                      ),
                    ],
                  ),
                ),
                if (widget.allowAddNode)
                  PositionedDirectional(
                    end: 16,
                    bottom: 16 + context.bottomInset,
                    child: _FloatingSpeedTestButton(
                      isOfflinePool: coreGroups.isEmpty,
                      onPressed: delayTestCurrentGroup,
                    ),
                  ),
              ],
            ),
    );
  }
}

class _FloatingSpeedTestButton extends ConsumerWidget {
  final bool isOfflinePool;
  final VoidCallback onPressed;

  const _FloatingSpeedTestButton({
    required this.isOfflinePool,
    required this.onPressed,
  });

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final isLoading =
        ref.watch(currentGroupDelayTestingProvider) ||
        (isOfflinePool &&
            (ref.watch(initProvider) || ref.exists(nodePoolTestingProvider)) &&
            ref.watch(nodePoolTestingProvider.select((ids) => ids.isNotEmpty)));
    final colorScheme = context.colorScheme;
    final strength = colorScheme.brightness == Brightness.dark ? 3.0 : 1.0;
    return DecoratedBox(
      decoration: ShapeDecoration(
        shape: AppShape.circle,
        shadows: [
          BoxShadow(
            color: colorScheme.shadow.withValues(alpha: 0.12 * strength),
            blurRadius: 16,
            offset: const Offset(0, 4),
          ),
          BoxShadow(
            color: colorScheme.shadow.withValues(alpha: 0.06 * strength),
            blurRadius: 4,
            offset: const Offset(0, 1),
          ),
        ],
      ),
      child: ElasticPress(
        child: IconButton.filled(
          tooltip: context.appLocalizations.delayTest,
          onPressed: isLoading ? null : onPressed,
          style: ButtonStyle(
            fixedSize: Size.square(TonalButtonSize.docked.button),
            padding: EdgeInsets.zero,
          ),
          icon: isLoading
              ? ActivityIndicator(size: 20, color: colorScheme.onPrimary)
              : const GlyphIcon(AppGlyphs.bolt, fill: 1, size: 22),
        ),
      ),
    );
  }
}

class ProxyGroupView extends ConsumerWidget {
  final Group group;
  final ScrollController controller;
  final int columns;
  final ProxyCardType cardType;
  final double extraBottomInset;

  const ProxyGroupView({
    super.key,
    required this.group,
    required this.controller,
    required this.columns,
    required this.cardType,
    this.extraBottomInset = 0,
  });

  PageStorageKey _getPageStorageKey(WidgetRef ref) {
    final profile = ref.read(currentProfileProvider);
    final key =
        '${profile?.id}_${ScrollPositionCacheKey.proxiesTabList.name}_${group.name}';
    return ProxiesTabView.pageListStoreMap.updateCacheValue(
      key,
      () => PageStorageKey(key),
    );
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final proxies = group.all;
    return Scrollbar(
      controller: controller,
      thumbVisibility: true,
      child: ArrivalCacheExtentBuilder(
        builder: (cacheExtent) => GridView.builder(
          key: _getPageStorageKey(ref),
          controller: controller,
          scrollCacheExtent: cacheExtent,
          padding: context.listInsets.page(
            bottom: 16 + extraBottomInset + context.bottomInset,
          ),
          gridDelegate: SliverGridDelegateWithFixedCrossAxisCount(
            crossAxisCount: columns,
            mainAxisSpacing: proxyGridSpacing,
            crossAxisSpacing: 8,
            mainAxisExtent: getItemHeight(cardType),
          ),
          itemCount: proxies.length,
          addAutomaticKeepAlives: false,
          findChildIndexCallback: proxyIndexFinder(proxies),
          itemBuilder: (_, index) {
            final proxy = proxies[index];
            return MemoBuilder(
              key: ValueKey(proxy.name),
              inputs: [proxy, group.name, group.type, group.testUrl, cardType],
              builder: (_) => ProxyCard(
                testUrl: group.testUrl,
                groupType: group.type,
                type: cardType,
                proxy: proxy,
                groupName: group.name,
              ),
            );
          },
        ),
      ),
    );
  }
}
