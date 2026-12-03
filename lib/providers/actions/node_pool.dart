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
  final SerialTaskScheduler _masterPoolScheduler = SerialTaskScheduler();

  @visibleForTesting
  Future<void> Function(String allYaml, String fastYaml)? debugPoolWriter;

  @override
  void build() {}

  Future<List<CustomProxy>> _currentProxies() async {
    return ref.read(customProxiesProvider).value ??
        await database.customProxiesDao.query().get();
  }

  Future<void> _persistProxies(List<CustomProxy> next) {
    return ref.read(customProxiesProvider.notifier).setAllAsync(next);
  }

  Future<List<ProxyGroup>> _groupsOf(int profileId) async {
    final cached = ref.read(proxyGroupsProvider(profileId)).value;
    if (cached != null && cached.isNotEmpty) {
      return cached;
    }
    return database.proxyGroupsDao.query(profileId).get();
  }

  bool _usesNodePool(List<ProxyGroup> groups) {
    return groups.any(
      (group) => group.use?.any(nodePoolProviderNames.contains) ?? false,
    );
  }

  Future<int?> findMasterPoolProfileId() async {
    for (final profile in ref.read(profilesProvider)) {
      if (profile.type != ProfileType.custom) {
        continue;
      }
      if (_usesNodePool(await _groupsOf(profile.id))) {
        return profile.id;
      }
    }
    return null;
  }

  Future<int?> repairCorruptedMasterPoolProfiles({
    List<CustomProxy>? proxiesOverride,
  }) {
    return _masterPoolScheduler.run(
      () => _repairCorruptedMasterPoolProfilesLocked(
        proxiesOverride: proxiesOverride,
      ),
    );
  }

  Future<int?> _repairCorruptedMasterPoolProfilesLocked({
    List<CustomProxy>? proxiesOverride,
  }) async {
    final masterLabel = currentAppLocalizations.nodePoolMasterProfileLabel;
    final profiles = ref.read(profilesProvider);
    final candidates =
        <
          ({
            Profile profile,
            List<ProxyGroup> groups,
            int ruleCount,
            bool isMasterName,
            bool isHealthy,
          })
        >[];

    for (final profile in profiles) {
      if (profile.type != ProfileType.custom) {
        continue;
      }
      final groups = await database.proxyGroupsDao.query(profile.id).get();
      final usesPool = _usesNodePool(groups);
      final isMasterName = isNodePoolMasterLabel(
        profile.label,
        extraLabel: masterLabel,
      );
      if (!usesPool && !isMasterName) {
        continue;
      }
      final rules = await database.rulesDao.queryProfileRules(profile.id).get();
      candidates.add((
        profile: profile,
        groups: groups,
        ruleCount: rules.length,
        isMasterName: isMasterName,
        isHealthy:
            isHealthyNodePoolGroups(groups) && isCurrentNodePoolRules(rules),
      ));
    }

    if (candidates.isEmpty) {
      return null;
    }

    final currentId = ref.read(currentProfileIdProvider);
    var proxies = proxiesOverride ?? await _currentProxies();
    var sanitizedProxyCount = 0;
    final sanitizedProxies = <CustomProxy>[];
    for (final proxy in proxies) {
      final result = sanitizeStoredProxyDefinition(proxy.definition);
      if (result.changed) {
        sanitizedProxyCount++;
        final wasAutoQuarantined =
            !proxy.enabled && proxy.failCount >= kNodePoolQuarantineFailures;
        sanitizedProxies.add(
          proxy.copyWith(
            definition: result.definition,
            enabled: wasAutoQuarantined ? true : proxy.enabled,
            failCount: 0,
            lastDelay: null,
          ),
        );
      } else {
        sanitizedProxies.add(proxy);
      }
    }
    if (sanitizedProxyCount > 0) {
      proxies = sanitizedProxies;
      await _persistProxies(proxies);
      commonPrint.log(
        'node pool sanitized legacy definitions: fixed=$sanitizedProxyCount',
      );
    }
    final selectedCandidate = candidates
        .where((item) => item.profile.id == currentId)
        .firstOrNull;
    final allEmptyShells = candidates.every(
      (item) => item.groups.isEmpty && item.ruleCount == 0,
    );
    if (proxies.isEmpty && selectedCandidate == null && allEmptyShells) {
      for (final item in candidates) {
        await ref.read(profilesProvider.notifier).del(item.profile.id);
        await ref
            .read(profilesActionProvider.notifier)
            .clearEffect(item.profile.id);
      }
      return null;
    }

    final target =
        selectedCandidate ??
        candidates.where((item) => item.isHealthy).firstOrNull ??
        candidates.first;
    final deleteIds = [
      for (final item in candidates)
        if (item.profile.id != target.profile.id) item.profile.id,
    ];
    final targetLabel = target.isMasterName
        ? masterLabel
        : target.profile.label;
    final needsRepair =
        !target.isHealthy ||
        target.profile.label != targetLabel ||
        target.profile.overrides.dnsOverrideKeys.isEmpty ||
        target.profile.overrides.dns.fallbackFilter.geoip;

    if (!needsRepair && deleteIds.isEmpty) {
      final (:allYaml, :fastYaml) = await _writePoolProviderFiles(
        proxiesOverride: proxies,
      );
      if (sanitizedProxyCount > 0 && currentId == target.profile.id) {
        await _hotReloadCoreProviders(allYaml, fastYaml);
      }
      commonPrint.log(
        'node pool ready: id=${target.profile.id} proxies=${proxies.length} enabled=${proxies.where((p) => p.enabled).length}',
      );
      return target.profile.id;
    }

    final previousSelected = target.profile.selectedMap[nodePoolSelectGroup];
    final keepSelected =
        previousSelected != null &&
        previousSelected.isNotEmpty &&
        previousSelected != 'DIRECT' &&
        (nodePoolExpectedGroupNames.contains(previousSelected) ||
            proxies.any((p) => p.enabled && p.name == previousSelected));
    final repaired = target.profile.copyWith(
      label: targetLabel,
      overrides: buildNodePoolProfileOverrides(),
      selectedMap: {
        ...target.profile.selectedMap,
        nodePoolSelectGroup: keepSelected
            ? previousSelected
            : nodePoolBestGroup,
      },
    );
    final groups = buildNodePoolProxyGroups(nextId: () => snowflake.id);
    final rules = buildNodePoolRules(nextId: () => snowflake.id);
    await ref
        .read(profilesProvider.notifier)
        .repairCustomAtomic(
          repaired,
          groups: groups,
          rules: rules,
          deleteIds: deleteIds,
        );
    for (final id in deleteIds) {
      await ref.read(profilesActionProvider.notifier).clearEffect(id);
    }
    final nextCurrentId = currentId != null && deleteIds.contains(currentId)
        ? repaired.id
        : currentId;
    if (nextCurrentId != currentId) {
      ref.read(currentProfileIdProvider.notifier).value = nextCurrentId;
    }
    await _writePoolProviderFiles(proxiesOverride: proxies);
    commonPrint.log(
      'node pool repaired: id=${repaired.id} label=${repaired.label} proxies=${proxies.length} enabled=${proxies.where((p) => p.enabled).length} removed=${deleteIds.length}',
    );
    if (nextCurrentId == repaired.id &&
        ref.mounted &&
        ref.read(initProvider) &&
        ref.read(coreStatusProvider) == CoreStatus.connected) {
      await ref
          .read(setupActionProvider.notifier)
          .applyProfile(force: true, silence: true);
    }
    return repaired.id;
  }

  Future<int> ensureMasterPoolProfile({
    bool activate = true,
    List<CustomProxy>? proxiesOverride,
  }) {
    return _masterPoolScheduler.run(() async {
      var masterId = await _repairCorruptedMasterPoolProfilesLocked(
        proxiesOverride: proxiesOverride,
      );
      if (masterId == null) {
        final profile =
            Profile.custom(
              label: currentAppLocalizations.nodePoolMasterProfileLabel,
            ).copyWith(
              overrides: buildNodePoolProfileOverrides(),
              selectedMap: const {nodePoolSelectGroup: nodePoolBestGroup},
            );
        final groups = buildNodePoolProxyGroups(nextId: () => snowflake.id);
        final rules = buildNodePoolRules(nextId: () => snowflake.id);
        final created = await ref
            .read(profilesProvider.notifier)
            .createCustomAtomic(profile, groups: groups, rules: rules);
        masterId = created.id;
      }

      final (:allYaml, :fastYaml) = await _writePoolProviderFiles(
        proxiesOverride: proxiesOverride,
      );
      if (!ref.mounted) {
        return masterId;
      }

      final currentId = ref.read(currentProfileIdProvider);
      if ((activate || currentId == null) && currentId != masterId) {
        ref.read(currentProfileIdProvider.notifier).value = masterId;
      } else if (currentId == masterId) {
        await _hotReloadCoreProviders(allYaml, fastYaml);
      }
      return masterId;
    });
  }

  Future<({String allYaml, String fastYaml})> _writePoolProviderFiles({
    List<CustomProxy>? proxiesOverride,
  }) async {
    final proxies = proxiesOverride ?? await _currentProxies();
    final testUrl = ref.read(patchClashConfigProvider).testUrl;
    final liveDelays =
        ref.read(delayDataSourceProvider)[testUrl] ?? const <String, int?>{};

    final allYaml = buildNodePoolProviderYaml(
      proxies,
      liveDelays: liveDelays,
      sortByDelay: true,
    );
    final fastYaml = buildNodePoolProviderYaml(
      selectFastTierProxies(proxies, liveDelays: liveDelays),
      liveDelays: liveDelays,
      sortByDelay: true,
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
    return (allYaml: allYaml, fastYaml: fastYaml);
  }

  Future<void> _hotReloadCoreProviders(String allYaml, String fastYaml) async {
    if (!ref.mounted || ref.read(coreStatusProvider) != CoreStatus.connected) {
      return;
    }
    var needsFullReload = false;
    for (final (name, data) in [
      (kNodePoolAllProvider, allYaml),
      (kNodePoolFastProvider, fastYaml),
    ]) {
      try {
        await _core.sideLoadExternalProvider(providerName: name, data: data);
      } catch (error) {
        needsFullReload = true;
        commonPrint.log(
          'node pool sideLoad($name) failed: ${compactError(error)}',
          logLevel: LogLevel.warning,
        );
      }
    }
    if (!ref.mounted) {
      return;
    }
    if (needsFullReload) {
      await ref
          .read(setupActionProvider.notifier)
          .applyProfile(force: true, silence: true);
      return;
    }
    await ref.read(providersProvider.notifier).syncProviders();
    await ref.read(proxiesActionProvider.notifier).updateGroups();
  }

  Future<void> syncPoolProviders({
    List<CustomProxy>? proxiesOverride,
    int? poolProfileIdOverride,
  }) async {
    final masterId = poolProfileIdOverride ?? await findMasterPoolProfileId();
    if (masterId == null) {
      return;
    }
    final (:allYaml, :fastYaml) = await _writePoolProviderFiles(
      proxiesOverride: proxiesOverride,
    );
    if (!ref.mounted || ref.read(currentProfileIdProvider) != masterId) {
      return;
    }
    await _hotReloadCoreProviders(allYaml, fastYaml);
  }

  Future<
    ({List<Map<String, dynamic>> accepted, int rejected, String? firstError})
  >
  _validateAccepted(List<Map<String, dynamic>> candidates) async {
    if (candidates.isEmpty) {
      return (
        accepted: const <Map<String, dynamic>>[],
        rejected: 0,
        firstError: null,
      );
    }
    final sanitized = [
      for (final item in candidates)
        Map<String, dynamic>.from(item)..remove('dialer-proxy'),
    ];
    final issues = await _core.validateProxies(sanitized);
    final valid = <Map<String, dynamic>>[];
    var rejected = 0;
    String? firstError;
    for (final (index, item) in candidates.indexed) {
      final err = issues[index] ?? '';
      if (err.isEmpty) {
        valid.add(item);
      } else {
        rejected++;
        firstError ??= err;
      }
    }
    if (valid.isEmpty && firstError != null) {
      throw MessageException(firstError);
    }
    if (rejected > 0) {
      commonPrint.log(
        'node pool rejected $rejected invalid candidate(s): $firstError',
        logLevel: LogLevel.warning,
      );
    }
    return (accepted: valid, rejected: rejected, firstError: firstError);
  }

  Future<
    ({List<Map<String, dynamic>> accepted, int rejected, String? firstError})
  >
  _decodeSubscriptionBytes(Uint8List rawBytes) async {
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
    var undecodableLines = 0;
    if (classified.decodeLines.isNotEmpty) {
      final decoded = await _core.decodeShareLinks(classified.decodeLines);
      for (final batch in decoded) {
        if (batch.isEmpty) {
          undecodableLines++;
        } else {
          directDefinitions.addAll(batch);
        }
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
    var totalRejected = undecodableLines;
    String? firstRejectedReason;

    if (directDefinitions.isNotEmpty) {
      final validation = await _validateAccepted(directDefinitions);
      totalRejected += validation.rejected;
      firstRejectedReason ??= validation.firstError;
      final merged = mergeIntoNodePool(
        existing: working,
        incoming: validation.accepted,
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
      if (fetched.accepted.isEmpty) {
        throw MessageException(currentAppLocalizations.shareLinksInvalid);
      }
      totalRejected += fetched.rejected;
      firstRejectedReason ??= fetched.firstError;
      final merged = mergeIntoNodePool(
        existing: working,
        incoming: fetched.accepted,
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

    await _persistProxies(working);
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
      rejected: totalRejected,
      firstRejectedReason: firstRejectedReason,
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
    if (decoded.accepted.isEmpty) {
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
      incoming: decoded.accepted,
      source: sourceTag,
    );
    await _persistProxies(merged.next);
    await ensureMasterPoolProfile(
      activate: activatePoolProfile,
      proxiesOverride: merged.next,
    );
    return NodePoolMergeResult(
      next: merged.next,
      added: merged.added,
      updated: merged.updated,
      skipped: merged.skipped,
      removed: merged.removed,
      rejected: decoded.rejected,
      firstRejectedReason: decoded.firstError,
    );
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
      if (fetched.accepted.isEmpty) {
        throw MessageException(currentAppLocalizations.shareLinksInvalid);
      }
      final existing = await _currentProxies();
      final merged = mergeIntoNodePool(
        existing: existing,
        incoming: fetched.accepted,
        source: url,
        reconcileSource: true,
      );
      await _persistProxies(merged.next);
      await syncPoolProviders(proxiesOverride: merged.next);
      return NodePoolMergeResult(
        next: merged.next,
        added: merged.added,
        updated: merged.updated,
        skipped: merged.skipped,
        removed: merged.removed,
        rejected: fetched.rejected,
        firstRejectedReason: fetched.firstError,
      );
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
    await _persistProxies(next);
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
    await _persistProxies(next);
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
    await _persistProxies(next);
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
    await _persistProxies(next);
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
      final nextList = [
        for (final item in existing)
          if (item.id == previous.id) updated else item,
      ];
      await _persistProxies(nextList);
      await syncPoolProviders(proxiesOverride: nextList);
      return;
    }

    final created = CustomProxy.fromDefinition(cleanDef);
    final nextList = [...existing, created];
    await _persistProxies(nextList);
    await ensureMasterPoolProfile(activate: false, proxiesOverride: nextList);
  }

  Future<void> syncMeasuredDelays(
    Map<String, int> delaysByName, {
    bool allowAutoQuarantine = false,
  }) async {
    if (delaysByName.isEmpty || !ref.mounted) {
      return;
    }
    final proxies = await _currentProxies();
    if (proxies.isEmpty) {
      return;
    }
    final resultsById = <int, int>{};
    for (final proxy in proxies) {
      final measured = delaysByName[proxy.name];
      if (measured != null) {
        resultsById[proxy.id] = measured;
      }
    }
    if (resultsById.isEmpty) {
      return;
    }
    final summary = applyBatchProbeResults(
      proxies: proxies,
      resultsById: resultsById,
      allowAutoQuarantine: allowAutoQuarantine,
    );
    await _persistProxies(summary.next);
    await syncPoolProviders(proxiesOverride: summary.next);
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
    await _persistProxies(summary.next);
    await syncPoolProviders(proxiesOverride: summary.next);
    return summary;
  }
}
