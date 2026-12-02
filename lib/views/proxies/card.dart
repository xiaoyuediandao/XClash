import 'package:fl_clash/common/common.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/models/models.dart';
import 'package:fl_clash/providers/providers.dart';
import 'package:fl_clash/state.dart';
import 'package:fl_clash/ui/icons/icons.dart';
import 'package:fl_clash/views/profiles/node_pool.dart';
import 'package:fl_clash/widgets/widgets.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

void selectGroupProxy(
  WidgetRef ref, {
  required String groupName,
  required GroupType groupType,
  required String proxyName,
}) {
  final isComputedSelected = groupType.isComputedSelected;
  if (isComputedSelected || groupType == GroupType.Selector) {
    final currentProxyName = ref.read(proxyNameProvider(groupName));
    final nextProxyName = switch (isComputedSelected) {
      true => currentProxyName == proxyName ? '' : proxyName,
      false => proxyName,
    };
    if (ref.read(groupsProvider).isEmpty) {
      ref
          .read(profilesActionProvider.notifier)
          .updateCurrentSelectedMap(groupName, nextProxyName);
      return;
    }
    ref
        .read(proxiesActionProvider.notifier)
        .changeProxyDebounce(groupName, nextProxyName);
    return;
  }
  dialogs.showBanner(
    currentAppLocalizations.notSelectedTip,
    level: BannerLevel.warning,
  );
}

bool _isAddableToLocal(Proxy proxy, {required bool isCustomProfile}) {
  return (proxy.providerName != null || !isCustomProfile) &&
      !nodePoolProviderNames.contains(proxy.providerName) &&
      !reservedCustomProxyNames.contains(proxy.name) &&
      !reservedNodePoolNames.contains(proxy.name) &&
      GroupTypeExtension.getGroupType(proxy.type) == null;
}

class ProxyCard extends ConsumerWidget {
  final String groupName;
  final Proxy proxy;
  final GroupType groupType;
  final ProxyCardType type;
  final String? testUrl;

  const ProxyCard({
    super.key,
    required this.groupName,
    required this.testUrl,
    required this.proxy,
    required this.groupType,
    required this.type,
  });

  Measure get measure => globalState.measure;

  Widget _buildProxyNameText(BuildContext context, {required Color color}) {
    final isCompact = type == ProxyCardType.compact;
    final token = isCompact ? AppTextStyle.footnote : AppTextStyle.subheadline;
    final style = token.of(context, emphasized: true).copyWith(color: color);
    if (isCompact) {
      return SizedBox(
        height: measure.textHeight(token),
        child: EmojiText(
          proxy.name,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: style,
        ),
      );
    }
    return SizedBox(
      height: measure.textHeight(token) * 2,
      child: EmojiText(
        proxy.name,
        maxLines: 2,
        overflow: TextOverflow.ellipsis,
        style: style,
      ),
    );
  }

  void _handleSelect(WidgetRef ref) {
    selectGroupProxy(
      ref,
      groupName: groupName,
      groupType: groupType,
      proxyName: proxy.name,
    );
  }

  void _handleTestDelay(WidgetRef ref, CustomProxy? poolProxy) {
    if (ref.read(groupsProvider).isEmpty && poolProxy != null) {
      ref
          .read(nodePoolActionProvider.notifier)
          .testPoolNodes(onlyIds: [poolProxy.id]);
      return;
    }
    ref.read(proxiesActionProvider.notifier).proxyDelayTest(proxy, testUrl);
  }

  void _handleAddToLocalProxies(WidgetRef ref) {
    final proxiesAction = ref.read(proxiesActionProvider.notifier);
    globalState.safeRun(() => proxiesAction.addToLocalProxies(proxy.name));
  }

  Future<void> _handleDeletePoolNode(
    BuildContext context,
    WidgetRef ref,
    CustomProxy poolProxy,
  ) async {
    final l = context.appLocalizations;
    final confirmed = await dialogs.showMessage(
      title: l.tip,
      message: TextSpan(text: l.deleteTip(proxy.name)),
      destructive: true,
      confirmText: l.delete,
    );
    if (confirmed != true || !context.mounted) {
      return;
    }
    await ref.read(nodePoolActionProvider.notifier).deleteNodes({poolProxy.id});
  }

  List<PopupMenuItem> _menuItems(
    BuildContext context,
    WidgetRef ref, {
    required bool inUse,
    required bool pinned,
    required bool addable,
    required CustomProxy? poolProxy,
  }) {
    final appLocalizations = context.appLocalizations;
    return [
      if (groupType == GroupType.Selector)
        PopupMenuItem(
          glyph: AppGlyphs.checkCircle,
          label: appLocalizations.select,
          checked: inUse,
          onPressed: () => _handleSelect(ref),
        )
      else if (groupType.isComputedSelected)
        PopupMenuItem(
          glyph: AppGlyphs.pin,
          label: appLocalizations.preferred,
          checked: pinned,
          onPressed: () => _handleSelect(ref),
        ),
      PopupMenuItem(
        glyph: AppGlyphs.bolt,
        label: appLocalizations.delayTest,
        onPressed: () => _handleTestDelay(ref, poolProxy),
      ),
      if (addable)
        PopupMenuItem(
          glyph: AppGlyphs.listAdd,
          label: appLocalizations.addToLocalProxies,
          onPressed: () => _handleAddToLocalProxies(ref),
        ),
      if (poolProxy != null) ...[
        PopupMenuItem(
          section: const PopupMenuSection(),
          glyph: AppGlyphs.edit,
          label: appLocalizations.edit,
          onPressed: () => editNodePoolForm(context, ref, proxy: poolProxy),
        ),
        PopupMenuItem(
          glyph: AppGlyphs.code,
          label: appLocalizations.nodePoolEditYaml,
          onPressed: () => editNodePoolYaml(context, ref, proxy: poolProxy),
        ),
        PopupMenuItem(
          glyph: AppGlyphs.block,
          label: appLocalizations.nodePoolQuarantinedBadge,
          onPressed: () => ref
              .read(nodePoolActionProvider.notifier)
              .setNodeEnabled(poolProxy.id, false),
        ),
        PopupMenuItem(
          danger: true,
          glyph: AppGlyphs.delete,
          label: appLocalizations.delete,
          onPressed: () => _handleDeletePoolNode(context, ref, poolProxy),
        ),
      ],
    ];
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final measure = globalState.measure;
    final isCompact = type == ProxyCardType.compact;
    final isLoose = type == ProxyCardType.loose;
    return Consumer(
      builder: (context, ref, _) {
        final colorScheme = context.colorScheme;
        final liveSelected = ref.watch(selectedProxyNameProvider(groupName));
        final savedSelected = ref.watch(proxyNameProvider(groupName));
        final resolvedSelected =
            liveSelected ??
            ((savedSelected != null && savedSelected.isNotEmpty)
                ? savedSelected
                : (groupName == nodePoolSelectGroup ? nodePoolBestGroup : ''));
        final inUse = resolvedSelected == proxy.name;
        final pinned =
            groupType.isComputedSelected && savedSelected == proxy.name;
        final isCustomProfile = ref.watch(
          currentProfileProvider.select(
            (profile) => profile?.type == ProfileType.custom,
          ),
        );
        final isPoolNode = nodePoolProviderNames.contains(proxy.providerName);
        final poolProxy = isPoolNode
            ? ref.watch(
                customProxiesProvider.select(
                  (state) => state.value
                      ?.where((item) => item.name == proxy.name)
                      .firstOrNull,
                ),
              )
            : null;
        final titleColor = inUse
            ? colorScheme.onPrimary
            : colorScheme.onSurface;
        final typeStyle = AppTextStyle.caption1
            .of(context)
            .copyWith(
              overflow: TextOverflow.ellipsis,
              color: inUse
                  ? colorScheme.onPrimary.opacity80
                  : colorScheme.onSurfaceVariant,
            );
        final nameRow = Row(
          crossAxisAlignment: CrossAxisAlignment.center,
          spacing: 4,
          children: [
            Expanded(child: _buildProxyNameText(context, color: titleColor)),
            if (pinned)
              GlyphIcon(
                Glyphs.pin,
                size: 13,
                fill: 1,
                color: inUse ? colorScheme.onPrimary : colorScheme.primary,
              ),
          ],
        );
        final descLine = SizedBox(
          height: measure.textHeight(AppTextStyle.caption1),
          child: _ProxyDesc(proxy: proxy, style: typeStyle),
        );
        final delayText = _DelayText(
          proxy: proxy,
          poolProxy: poolProxy,
          testUrl: testUrl,
          inUse: inUse,
          isCompact: isCompact,
          hideIdleIndicator: !isLoose,
          leadingGap: isLoose ? 0 : 6,
          alignment: isLoose ? Alignment.centerLeft : Alignment.centerRight,
        );
        final content = isLoose
            ? Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  nameRow,
                  const SizedBox(height: 4),
                  descLine,
                  const SizedBox(height: 6),
                  delayText,
                ],
              )
            : LayoutBuilder(
                builder: (_, constraints) {
                  if (constraints.maxWidth >= 132) {
                    return Row(
                      crossAxisAlignment: CrossAxisAlignment.center,
                      children: [
                        Expanded(
                          child: Column(
                            mainAxisSize: MainAxisSize.min,
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              nameRow,
                              SizedBox(height: isCompact ? 3 : 4),
                              descLine,
                            ],
                          ),
                        ),
                        delayText,
                      ],
                    );
                  }
                  return Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      nameRow,
                      SizedBox(height: isCompact ? 3 : 4),
                      Row(
                        crossAxisAlignment: CrossAxisAlignment.center,
                        children: [
                          Expanded(child: descLine),
                          delayText,
                        ],
                      ),
                    ],
                  );
                },
              );
        return ContextMenuRegion(
          menuItems: _menuItems(
            context,
            ref,
            inUse: inUse,
            pinned: pinned,
            addable: _isAddableToLocal(proxy, isCustomProfile: isCustomProfile),
            poolProxy: poolProxy,
          ),
          child: Card(
            radius: AppCorner.md,
            enterActionsOnRight: true,
            key: key,
            onPressed: () => _handleSelect(ref),
            isSelected: inUse,
            fillsSelection: true,
            padding: EdgeInsets.symmetric(horizontal: isCompact ? 10 : 12),
            child: content,
          ),
        );
      },
    );
  }
}

class _ProxyDesc extends ConsumerWidget {
  const _ProxyDesc({required this.proxy, required this.style});

  final Proxy proxy;
  final TextStyle style;

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final l = context.appLocalizations;
    final isGroup = GroupType.values.any((type) => type.name == proxy.type);
    final nodeName = isGroup
        ? ref.watch(
            realSelectedProxyStateProvider(
              proxy.name,
            ).select((state) => state.proxyName),
          )
        : proxy.name;
    final text = switch (proxy.name) {
      nodePoolBalancedGroup => l.nodePoolStrategySubBalanced,
      nodePoolStripeGroup => l.nodePoolStrategySubStripe,
      nodePoolBestGroup
          when nodeName.isEmpty ||
              nodeName == proxy.name ||
              nodeName == nodePoolFallbackProxyName =>
        l.nodePoolStrategySubBest,
      nodePoolFailoverGroup
          when nodeName.isEmpty ||
              nodeName == proxy.name ||
              nodeName == nodePoolFallbackProxyName =>
        l.nodePoolStrategySubFailover,
      _ => nodeName == proxy.name ? proxy.type : '${proxy.type}($nodeName)',
    };
    return EmojiText(
      text,
      maxLines: 1,
      overflow: TextOverflow.ellipsis,
      style: style,
    );
  }
}

class _DelayText extends ConsumerStatefulWidget {
  const _DelayText({
    required this.proxy,
    required this.poolProxy,
    required this.testUrl,
    required this.inUse,
    required this.isCompact,
    required this.hideIdleIndicator,
    required this.leadingGap,
    required this.alignment,
  });

  final Proxy proxy;
  final CustomProxy? poolProxy;
  final String? testUrl;
  final bool inUse;
  final bool isCompact;
  final bool hideIdleIndicator;
  final double leadingGap;
  final Alignment alignment;

  @override
  ConsumerState<_DelayText> createState() => _DelayTextState();
}

class _DelayTextState extends ConsumerState<_DelayText> {
  final FocusNode _focusNode = SkipTraversalFocusNode();
  bool _isFocused = false;

  @override
  void initState() {
    super.initState();
    _focusNode.addListener(_handleFocusChange);
  }

  @override
  void dispose() {
    _focusNode.removeListener(_handleFocusChange);
    _focusNode.dispose();
    super.dispose();
  }

  void _handleFocusChange() {
    final isFocused = _focusNode.hasPrimaryFocus;
    if (isFocused == _isFocused) {
      return;
    }
    setState(() {
      _isFocused = isFocused;
    });
  }

  void _handleTestCurrentDelay() {
    final poolProxy = widget.poolProxy;
    if (ref.read(groupsProvider).isEmpty && poolProxy != null) {
      ref
          .read(nodePoolActionProvider.notifier)
          .testPoolNodes(onlyIds: [poolProxy.id]);
      return;
    }
    ref
        .read(proxiesActionProvider.notifier)
        .proxyDelayTest(widget.proxy, widget.testUrl);
  }

  Widget _withFocusRing(BuildContext context, Widget child) {
    if (!_isFocused) {
      return child;
    }
    return Stack(
      clipBehavior: Clip.none,
      children: [
        child,
        Positioned(
          top: -2,
          right: -3,
          bottom: -2,
          left: -3,
          child: IgnorePointer(
            child: DecoratedBox(
              decoration: ShapeDecoration(
                shape: AppShape.xs.copyWith(
                  side: focusRingSide(context.colorScheme),
                ),
              ),
            ),
          ),
        ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final slot = globalState.measure.textHeight(AppTextStyle.footnote);
    final colorScheme = context.colorScheme;
    final liveDelay = ref.watch(
      delayProvider(proxyName: widget.proxy.name, testUrl: widget.testUrl),
    );
    final poolProxy = widget.poolProxy;
    final delay = liveDelay ?? poolProxy?.lastDelay;
    final corePhase = ref.watch(
      delayTestPhaseProvider(
        proxyName: widget.proxy.name,
        testUrl: widget.testUrl,
      ),
    );
    final isPoolTesting =
        poolProxy != null &&
        ref.watch(
          nodePoolTestingProvider.select((ids) => ids.contains(poolProxy.id)),
        );
    final phase = isPoolTesting ? DelayTestPhase.running : corePhase;
    final inUse = widget.inUse;
    final hideIdle =
        widget.hideIdleIndicator &&
        phase == null &&
        delay == null &&
        !_isFocused;

    final Widget indicator;
    if (hideIdle) {
      indicator = const SizedBox.shrink();
    } else {
      final body = SizedBox(
        height: slot,
        child: FadeBox(
          alignment: widget.alignment,
          child: phase != null || delay == null
              ? SizedBox(
                  height: slot,
                  width: slot,
                  child: _withFocusRing(context, switch (phase) {
                    DelayTestPhase.running => ActivityIndicator(
                      size: slot,
                      color: inUse ? colorScheme.onPrimary : null,
                    ),
                    DelayTestPhase.queued => GlyphIcon(
                      AppGlyphs.clock,
                      size: slot,
                      color: inUse
                          ? colorScheme.onPrimary.opacity60
                          : colorScheme.onSurfaceVariant.opacity38,
                    ),
                    null => HoverTooltip(
                      message: context.appLocalizations.delayTest,
                      child: GestureDetector(
                        behavior: HitTestBehavior.opaque,
                        onTap: _handleTestCurrentDelay,
                        child: GlyphIcon(
                          AppGlyphs.bolt,
                          size: slot,
                          color: inUse
                              ? colorScheme.onPrimary.opacity80
                              : colorScheme.onSurfaceVariant.opacity60,
                        ),
                      ),
                    ),
                  }),
                )
              : GestureDetector(
                  behavior: HitTestBehavior.opaque,
                  onTap: _handleTestCurrentDelay,
                  child: _withFocusRing(
                    context,
                    Text(
                      delay > 0
                          ? '$delay ms'
                          : delayFailureText(delay, context.appLocalizations),
                      maxLines: 1,
                      style:
                          (widget.isCompact
                                  ? AppTextStyle.caption2
                                  : AppTextStyle.caption1)
                              .of(context, emphasized: true)
                              .toTabular
                              .copyWith(
                                overflow: TextOverflow.ellipsis,
                                color: inUse
                                    ? colorScheme.onPrimary
                                    : colorScheme.delayColor(delay),
                              ),
                    ),
                  ),
                ),
        ),
      );
      indicator = widget.leadingGap > 0
          ? Padding(
              padding: EdgeInsetsDirectional.only(start: widget.leadingGap),
              child: body,
            )
          : body;
    }

    return Actions(
      actions: {
        ActivateIntent: CallbackAction<ActivateIntent>(
          onInvoke: (_) {
            _handleTestCurrentDelay();
            return null;
          },
        ),
      },
      child: Focus(focusNode: _focusNode, child: indicator),
    );
  }
}
