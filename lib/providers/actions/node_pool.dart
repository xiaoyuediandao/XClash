part of '../action.dart';

bool isRemoteSubscriptionSource(String? source) {
  if (source == null) {
    return false;
  }
  return source.startsWith('http://') || source.startsWith('https://');
}

@Riverpod(keepAlive: true)
class NodePoolTesting extends _$NodePoolTesting {
  @override
  Set<int> build() => const {};

  void addAll(Iterable<int> ids) {
    state = {...state, ...ids};
  }

  void remove(int id) {
    if (!state.contains(id)) {
      return;
    }
    final next = Set<int>.from(state)..remove(id);
    state = next;
  }

  void clear() {
    if (state.isNotEmpty) {
      state = const {};
    }
  }
}

@Riverpod(keepAlive: true)
class NodePoolSyncing extends _$NodePoolSyncing {
  @override
  Set<String> build() => const {};

  bool start(String url) {
    if (state.contains(url)) {
      return false;
    }
    state = {...state, url};
    return true;
  }

  void stop(String url) {
    if (!state.contains(url)) {
      return;
    }
    final next = Set<String>.from(state)..remove(url);
    state = next;
  }
}

@Riverpod(keepAlive: true)
class NodePoolAction extends _$NodePoolAction {
  CoreController get _core => ref.read(coreHandlerProvider);

  final TaskPool _probePool = TaskPool(maxConcurrentDelayTests);

  @visibleForTesting
  Future<void> Function(String allYaml, String fastYaml)? debugPoolWriter;

  @override
  void build() {}

  Future<List<CustomProxy>> _currentProxies() async {
    return ref.read(customProxiesProvider).value ??
        await database.customProxiesDao.query().get();
  }

  Future<int?> findMasterPoolProfileId() async {
    for (final profile in ref.read(profilesProvider)) {
      if (profile.type != ProfileType.custom) {
        continue;
      }
      final groups =
          ref.read(proxyGroupsProvider(profile.id)).value ??
          await database.proxyGroupsDao.query(profile.id).get();
      final usesPool = groups.any(
        (group) => group.use?.any(nodePoolProviderNames.contains) ?? false,
      );
      if (usesPool) {
        return profile.id;
      }
    }
    return null;
  }

  Future<int> ensureMasterPoolProfile({
    bool activate = true,
    List<CustomProxy>? proxiesOverride,
  }) async {
    final existingId = await findMasterPoolProfileId();
    if (existingId != null) {
      await syncPoolProviders(proxiesOverride: proxiesOverride);
      if ((activate || ref.read(currentProfileIdProvider) == null) &&
          ref.read(currentProfileIdProvider) != existingId) {
        ref.read(currentProfileIdProvider.notifier).value = existingId;
      }
      return existingId;
    }

    final profile =
        Profile.custom(
          label: currentAppLocalizations.nodePoolMasterProfileLabel,
        ).copyWith(
          overrides: buildNodePoolProfileOverrides(),
          selectedMap: const {nodePoolSelectGroup: nodePoolBestGroup},
        );
    final groups = buildNodePoolProxyGroups(nextId: () => snowflake.id);
    final rules = buildNodePoolRules(nextId: () => snowflake.id);

    ref.read(profilesProvider.notifier).put(profile);
    ref.read(proxyGroupsProvider(profile.id).notifier).setAll(groups);
    ref.read(profileRulesProvider(profile.id).notifier).setAll(rules);
    await syncPoolProviders(
      proxiesOverride: proxiesOverride,
      poolProfileIdOverride: profile.id,
    );
    if ((activate || ref.read(currentProfileIdProvider) == null) &&
        ref.read(currentProfileIdProvider) != profile.id) {
      ref.read(currentProfileIdProvider.notifier).value = profile.id;
    }
    return profile.id;
  }

  Future<void> syncPoolProviders({
    List<CustomProxy>? proxiesOverride,
    int? poolProfileIdOverride,
  }) async {
    if ((poolProfileIdOverride ?? await findMasterPoolProfileId()) == null) {
      return;
    }
    final proxies = proxiesOverride ?? await _currentProxies();
    final testUrl = ref.read(patchClashConfigProvider).testUrl;
    final liveDelays =
        ref.read(delayDataSourceProvider)[testUrl] ?? const <String, int?>{};

    final allYaml = buildNodePoolProviderYaml(proxies);
    final fastYaml = buildNodePoolProviderYaml(
      selectFastTierProxies(proxies, liveDelays: liveDelays),
    );

    final writer = debugPoolWriter;
    if (writer != null) {
      await writer(allYaml, fastYaml);
    } else {
      final (allPath, fastPath) = await (
        appPath.nodePoolAllPath,
        appPath.nodePoolFastPath,
      ).wait;
      await (
        File(allPath).safeWriteAsString(allYaml),
        File(fastPath).safeWriteAsString(fastYaml),
      ).wait;
    }

    if (!ref.mounted || ref.read(coreStatusProvider) != CoreStatus.connected) {
      return;
    }

    var sideLoaded = false;
    try {
      await _core.sideLoadExternalProvider(
        providerName: kNodePoolAllProvider,
        data: allYaml,
      );
      sideLoaded = true;
    } catch (_) {}
    try {
      await _core.sideLoadExternalProvider(
        providerName: kNodePoolFastProvider,
        data: fastYaml,
      );
      sideLoaded = true;
    } catch (_) {}

    if (sideLoaded && ref.mounted) {
      await ref.read(providersProvider.notifier).syncProviders();
      await ref.read(proxiesActionProvider.notifier).updateGroups();
    }
  }

  Future<List<Map<String, dynamic>>> _validateAccepted(
    List<Map<String, dynamic>> candidates,
  ) async {
    if (candidates.isEmpty) {
      return const [];
    }
    final sanitized = [
      for (final item in candidates)
        Map<String, dynamic>.from(item)..remove('dialer-proxy'),
    ];
    final issues = await _core.validateProxies(sanitized);
    final valid = <Map<String, dynamic>>[];
    String? firstError;
    for (final (index, item) in candidates.indexed) {
      final err = issues[index] ?? '';
      if (err.isEmpty) {
        valid.add(item);
      } else {
        firstError ??= err;
      }
    }
    if (valid.isEmpty && firstError != null) {
      throw MessageException(firstError);
    }
    return valid;
  }

  Future<List<Map<String, dynamic>>> _decodeSubscriptionBytes(
    Uint8List rawBytes,
  ) async {
    final bytes = decompressUnlabeled(rawBytes);
    final text = utf8.decode(bytes, allowMalformed: true);
    final classified = classifyNodePoolInput(text);
    if (classified.yamlProxies.isNotEmpty) {
      return _validateAccepted(classified.yamlProxies);
    }
    if (classified.decodeLines.isNotEmpty) {
      final decoded = await _core.decodeShareLinks(classified.decodeLines);
      final flattened = [for (final batch in decoded) ...batch];
      if (flattened.isNotEmpty) {
        return _validateAccepted(flattened);
      }
    }
    final tempPath = '${await appPath.tempFilePath}.${snowflake.id}';
    final tempFile = File(tempPath);
    await tempFile.safeWriteAsBytes(bytes);
    try {
      final converted = await _core.convertProxies(tempPath);
      return await _validateAccepted(converted);
    } finally {
      await tempFile.safeDelete();
    }
  }

  Future<NodePoolMergeResult> appendInput(
    String rawInput, {
    String? sourceOverride,
    bool activatePoolProfile = true,
  }) async {
    final classified = classifyNodePoolInput(rawInput);
    if (classified.isEmpty) {
      throw MessageException(currentAppLocalizations.shareLinksInvalid);
    }

    final directDefinitions = <Map<String, dynamic>>[...classified.yamlProxies];
    if (classified.decodeLines.isNotEmpty) {
      final decoded = await _core.decodeShareLinks(classified.decodeLines);
      for (final batch in decoded) {
        directDefinitions.addAll(batch);
      }
    }

    if (directDefinitions.isEmpty && classified.subscriptionUrls.isEmpty) {
      throw MessageException(currentAppLocalizations.shareLinksInvalid);
    }

    var working = await _currentProxies();
    var totalAdded = 0;
    var totalUpdated = 0;
    var totalSkipped = 0;
    var totalRemoved = 0;

    if (directDefinitions.isNotEmpty) {
      final accepted = await _validateAccepted(directDefinitions);
      final merged = mergeIntoNodePool(
        existing: working,
        incoming: accepted,
        source: sourceOverride,
      );
      working = merged.next;
      totalAdded += merged.added;
      totalUpdated += merged.updated;
      totalSkipped += merged.skipped;
    }

    for (final url in classified.subscriptionUrls) {
      final response = await request.getFileResponseForUrl(url);
      final fetched = await _decodeSubscriptionBytes(
        response.data ?? Uint8List(0),
      );
      if (fetched.isEmpty) {
        throw MessageException(currentAppLocalizations.shareLinksInvalid);
      }
      final merged = mergeIntoNodePool(
        existing: working,
        incoming: fetched,
        source: url,
        reconcileSource: true,
      );
      working = merged.next;
      totalAdded += merged.added;
      totalUpdated += merged.updated;
      totalSkipped += merged.skipped;
      totalRemoved += merged.removed;
    }

    if (totalAdded == 0 && totalUpdated == 0 && totalSkipped == 0) {
      throw MessageException(currentAppLocalizations.shareLinksInvalid);
    }

    ref.read(customProxiesProvider.notifier).setAll(working);
    await ensureMasterPoolProfile(
      activate: activatePoolProfile,
      proxiesOverride: working,
    );

    return NodePoolMergeResult(
      next: working,
      added: totalAdded,
      updated: totalUpdated,
      skipped: totalSkipped,
      removed: totalRemoved,
    );
  }

  Future<NodePoolMergeResult?> appendFromFilePicker({
    bool activatePoolProfile = true,
  }) async {
    final platformFile = await globalState.safeRun(picker.pickerFile);
    if (platformFile == null) {
      return null;
    }
    final bytes = await platformFile.readBytes();
    return appendBytes(
      bytes,
      fileName: platformFile.name,
      activatePoolProfile: activatePoolProfile,
    );
  }

  Future<NodePoolMergeResult> appendBytes(
    Uint8List bytes, {
    String? fileName,
    bool activatePoolProfile = true,
  }) async {
    final sourceTag = fileName != null && fileName.trim().isNotEmpty
        ? 'file:${fileName.trim()}'
        : null;
    final decoded = await _decodeSubscriptionBytes(bytes);
    if (decoded.isEmpty) {
      final text = utf8.decode(
        decompressUnlabeled(bytes),
        allowMalformed: true,
      );
      return appendInput(
        text,
        sourceOverride: sourceTag,
        activatePoolProfile: activatePoolProfile,
      );
    }
    final existing = await _currentProxies();
    final merged = mergeIntoNodePool(
      existing: existing,
      incoming: decoded,
      source: sourceTag,
    );
    ref.read(customProxiesProvider.notifier).setAll(merged.next);
    await ensureMasterPoolProfile(
      activate: activatePoolProfile,
      proxiesOverride: merged.next,
    );
    return merged;
  }

  Future<NodePoolMergeResult> refreshSubscription(String url) async {
    final syncing = ref.read(nodePoolSyncingProvider.notifier);
    if (!syncing.start(url)) {
      return NodePoolMergeResult(next: await _currentProxies());
    }
    try {
      final response = await request.getFileResponseForUrl(url);
      final fetched = await _decodeSubscriptionBytes(
        response.data ?? Uint8List(0),
      );
      if (fetched.isEmpty) {
        throw MessageException(currentAppLocalizations.shareLinksInvalid);
      }
      final existing = await _currentProxies();
      final merged = mergeIntoNodePool(
        existing: existing,
        incoming: fetched,
        source: url,
        reconcileSource: true,
      );
      ref.read(customProxiesProvider.notifier).setAll(merged.next);
      await syncPoolProviders(proxiesOverride: merged.next);
      return merged;
    } finally {
      if (ref.mounted) {
        syncing.stop(url);
      }
    }
  }

  Future<NodePoolMergeResult> refreshAllSubscriptions() async {
    final existing = await _currentProxies();
    final urls = <String>{
      for (final item in existing)
        if (isRemoteSubscriptionSource(item.source)) item.source!,
    };
    var added = 0;
    var updated = 0;
    var skipped = 0;
    var removed = 0;
    for (final url in urls) {
      final res = await refreshSubscription(url);
      added += res.added;
      updated += res.updated;
      skipped += res.skipped;
      removed += res.removed;
    }
    return NodePoolMergeResult(
      next: await _currentProxies(),
      added: added,
      updated: updated,
      skipped: skipped,
      removed: removed,
    );
  }

  Future<void> removeSubscriptionSource(String url) async {
    final existing = await _currentProxies();
    final next = [
      for (final proxy in existing)
        if (proxy.source != url) proxy,
    ];
    ref.read(customProxiesProvider.notifier).setAll(next);
    await syncPoolProviders(proxiesOverride: next);
  }

  Future<void> setNodeEnabled(int id, bool enabled) async {
    final existing = await _currentProxies();
    final next = [
      for (final proxy in existing)
        if (proxy.id == id)
          proxy.copyWith(
            enabled: enabled,
            failCount: enabled ? 0 : proxy.failCount,
          )
        else
          proxy,
    ];
    ref.read(customProxiesProvider.notifier).setAll(next);
    await syncPoolProviders(proxiesOverride: next);
  }

  Future<void> setNodesEnabled(Iterable<int> ids, bool enabled) async {
    final idSet = ids.toSet();
    if (idSet.isEmpty) {
      return;
    }
    final existing = await _currentProxies();
    final next = [
      for (final proxy in existing)
        if (idSet.contains(proxy.id))
          proxy.copyWith(
            enabled: enabled,
            failCount: enabled ? 0 : proxy.failCount,
          )
        else
          proxy,
    ];
    ref.read(customProxiesProvider.notifier).setAll(next);
    await syncPoolProviders(proxiesOverride: next);
  }

  Future<void> deleteNodes(Iterable<int> ids) async {
    final idSet = ids.toSet();
    if (idSet.isEmpty) {
      return;
    }
    final existing = await _currentProxies();
    final next = [
      for (final proxy in existing)
        if (!idSet.contains(proxy.id)) proxy,
    ];
    ref.read(customProxiesProvider.notifier).setAll(next);
    await syncPoolProviders(proxiesOverride: next);
  }

  Future<void> saveYamlNode(String rawYaml, {CustomProxy? previous}) async {
    final parsed = parseSingleProxyYaml(rawYaml);
    if (parsed == null) {
      throw MessageException(currentAppLocalizations.nodePoolYamlInvalid);
    }
    final type = parsed['type']?.toString().trim() ?? '';
    final server = parsed['server']?.toString().trim() ?? '';
    if (type.isEmpty || server.isEmpty) {
      throw MessageException(currentAppLocalizations.nodePoolYamlInvalid);
    }
    final issues = await _core.validateProxies([
      Map<String, dynamic>.from(parsed)..remove('dialer-proxy'),
    ]);
    if ((issues[0] ?? '').isNotEmpty) {
      throw MessageException(issues[0]!);
    }

    final existing = await _currentProxies();
    final groupNames =
        ref.read(customGroupNamesProvider).value ?? const <String>{};
    final taken = <String>{
      ...reservedNodePoolNames,
      ...groupNames,
      for (final item in existing)
        if (item.id != previous?.id) item.name,
    };
    final desiredName = freeProxyName(linkProxyName(parsed), taken);
    final cleanDef = {...parsed, 'name': desiredName};

    if (previous != null) {
      final updated = previous.copyWith(definition: cleanDef, failCount: 0);
      ref.read(customProxiesProvider.notifier).put(updated);
      final nextList = [
        for (final item in existing)
          if (item.id == previous.id) updated else item,
      ];
      await syncPoolProviders(proxiesOverride: nextList);
      return;
    }

    final created = CustomProxy.fromDefinition(cleanDef);
    final nextList = [...existing, created];
    ref.read(customProxiesProvider.notifier).put(created);
    await ensureMasterPoolProfile(activate: false, proxiesOverride: nextList);
  }

  Future<BatchProbeSummary> testPoolNodes({Iterable<int>? onlyIds}) async {
    final proxies = await _currentProxies();
    final filterIds = onlyIds?.toSet();
    final targets = [
      for (final proxy in proxies)
        if (filterIds == null ? proxy.enabled : filterIds.contains(proxy.id))
          proxy,
    ];
    if (targets.isEmpty) {
      return BatchProbeSummary(
        next: proxies,
        aliveCount: 0,
        failedCount: 0,
        autoQuarantinedCount: 0,
        networkHealthy: false,
      );
    }

    final testing = ref.read(nodePoolTestingProvider.notifier);
    testing.addAll([for (final item in targets) item.id]);
    final testUrl = ref.read(patchClashConfigProvider).testUrl;
    final timeout = ref.read(appSettingProvider).delayTestTimeout;
    final resultsById = <int, int>{};
    final measuredDelays = <Delay>[];

    try {
      await Future.wait(
        targets.map(
          (proxy) => _probePool.run(() async {
            try {
              final delay = await _core.testDelay(
                TestDelayParams(
                  proxyName: proxy.name,
                  testUrl: testUrl,
                  timeout: timeout,
                  proxy: proxy.definition,
                ),
              );
              final value = delay.value ?? -2;
              resultsById[proxy.id] = value;
              measuredDelays.add(
                Delay(name: proxy.name, url: testUrl, value: value),
              );
            } catch (_) {
              resultsById[proxy.id] = -2;
            } finally {
              if (ref.mounted) {
                testing.remove(proxy.id);
              }
            }
          }),
        ),
      );
    } finally {
      if (ref.mounted && onlyIds == null) {
        testing.clear();
      }
    }

    if (!ref.mounted) {
      return BatchProbeSummary(
        next: proxies,
        aliveCount: 0,
        failedCount: 0,
        autoQuarantinedCount: 0,
        networkHealthy: false,
      );
    }

    if (measuredDelays.isNotEmpty) {
      ref.read(delayDataSourceProvider.notifier).setDelays(measuredDelays);
    }

    final latest = await _currentProxies();
    final summary = applyBatchProbeResults(
      proxies: latest,
      resultsById: resultsById,
    );
    ref.read(customProxiesProvider.notifier).setAll(summary.next);
    await syncPoolProviders(proxiesOverride: summary.next);
    return summary;
  }
}
