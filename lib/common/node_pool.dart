import 'dart:convert';
import 'dart:math' as math;

import 'package:collection/collection.dart';
import 'package:fl_clash/common/constant.dart';
import 'package:fl_clash/common/share_link_profile.dart';
import 'package:fl_clash/common/yaml.dart';
import 'package:fl_clash/enum/enum.dart';
import 'package:fl_clash/models/clash_config.dart';
import 'package:yaml/yaml.dart';

const kNodePoolAllProvider = 'xclash-pool-all';
const kNodePoolFastProvider = 'xclash-pool-fast';

const nodePoolProviderNames = {kNodePoolAllProvider, kNodePoolFastProvider};

const nodePoolSelectGroup = shareLinkSelectGroup;
const nodePoolDirectGroup = shareLinkDirectGroup;
const nodePoolBestGroup = '⚡ 智能最优';
const nodePoolBalancedGroup = '🌐 均衡并发';
const nodePoolStripeGroup = '⚡ 极速并发';
const nodePoolFailoverGroup = '🛡️ 故障切换';

const nodePoolFallbackProxyName = 'POOL-EMPTY-FALLBACK';

const kNodePoolFastTierMax = 12;
const kNodePoolFastTierMinRedundancy = 3;
const kNodePoolBestToleranceMs = 120;
const kNodePoolQuarantineFailures = 3;

const _udpHeavyProxyTypes = {
  'hysteria',
  'hysteria2',
  'tuic',
  'wireguard',
  'masque',
  'shadowquic',
};

bool _isUdpHeavyProxy(CustomProxy proxy) =>
    _udpHeavyProxyTypes.contains(proxy.type.trim().toLowerCase());

const reservedNodePoolNames = {
  ...reservedShareLinkProxyNames,
  nodePoolBestGroup,
  nodePoolBalancedGroup,
  nodePoolStripeGroup,
  nodePoolFailoverGroup,
  nodePoolFallbackProxyName,
};

const _knownNodePoolMasterLabels = {
  '聚合节点池',
  'Unified Node Pool',
  '統合ノードプール',
  '통합 노드 풀',
  'Pool de nodos unificado',
  'Pool de nœuds unifié',
  'Единый пул узлов',
};

final _duplicateLabelSuffix = RegExp(r'\s*\(\d+\)$');

bool isNodePoolMasterLabel(String label, {String? extraLabel}) {
  final base = label.trim().replaceFirst(_duplicateLabelSuffix, '').trim();
  if (base.isEmpty) {
    return false;
  }
  if (extraLabel != null && base == extraLabel.trim()) {
    return true;
  }
  return _knownNodePoolMasterLabels.contains(base);
}

class NodePoolMergeResult {
  const NodePoolMergeResult({
    required this.next,
    this.added = 0,
    this.updated = 0,
    this.skipped = 0,
    this.removed = 0,
    this.rejected = 0,
    this.firstRejectedReason,
  });

  final List<CustomProxy> next;
  final int added;
  final int updated;
  final int skipped;
  final int removed;
  final int rejected;
  final String? firstRejectedReason;

  bool get hasChanges => added > 0 || updated > 0 || removed > 0;
}

class ClassifiedNodePoolInput {
  const ClassifiedNodePoolInput({
    this.decodeLines = const [],
    this.yamlProxies = const [],
    this.subscriptionUrls = const [],
  });

  final List<String> decodeLines;
  final List<Map<String, dynamic>> yamlProxies;
  final List<String> subscriptionUrls;

  bool get isEmpty =>
      decodeLines.isEmpty && yamlProxies.isEmpty && subscriptionUrls.isEmpty;
}

class BatchProbeSummary {
  const BatchProbeSummary({
    required this.next,
    required this.aliveCount,
    required this.failedCount,
    required this.autoQuarantinedCount,
    required this.networkHealthy,
  });

  final List<CustomProxy> next;
  final int aliveCount;
  final int failedCount;
  final int autoQuarantinedCount;
  final bool networkHealthy;
}

String proxyEndpointKey(Map<String, dynamic> definition) {
  final type = (definition['type']?.toString() ?? '').trim().toLowerCase();
  final server = (definition['server']?.toString() ?? '').trim().toLowerCase();
  final port = (definition['port']?.toString() ?? '').trim();
  final portRange = (definition['port-range']?.toString() ?? '').trim();
  final network = (definition['network']?.toString() ?? '')
      .trim()
      .toLowerCase();
  final transport = (definition['transport']?.toString() ?? '')
      .trim()
      .toLowerCase();
  final wsOpts = definition['ws-opts'];
  final wsPath = wsOpts is Map ? (wsOpts['path']?.toString() ?? '').trim() : '';
  final grpcOpts = definition['grpc-opts'];
  final grpcSvc = grpcOpts is Map
      ? (grpcOpts['grpc-service-name']?.toString() ?? '').trim()
      : '';
  final h2Opts = definition['h2-opts'];
  final h2Path = h2Opts is Map ? (h2Opts['path']?.toString() ?? '').trim() : '';
  final xhttpOpts = definition['xhttp-opts'];
  final xhttpPath = xhttpOpts is Map
      ? (xhttpOpts['path']?.toString() ?? '').trim()
      : '';
  final sni =
      (definition['servername']?.toString() ??
              definition['sni']?.toString() ??
              '')
          .trim()
          .toLowerCase();
  return [
    type,
    server,
    port,
    portRange,
    network,
    transport,
    wsPath,
    grpcSvc,
    h2Path,
    xhttpPath,
    sni,
  ].join('|');
}

bool proxyPayloadEquals(Map<String, dynamic> a, Map<String, dynamic> b) {
  final cleanA = _normalizedMapWithoutName(a);
  final cleanB = _normalizedMapWithoutName(b);
  return const DeepCollectionEquality().equals(cleanA, cleanB);
}

Map<String, Object?> _normalizedMapWithoutName(Map<String, dynamic> map) {
  final result = <String, Object?>{};
  for (final entry in map.entries) {
    if (entry.key == 'name' || entry.value == null) {
      continue;
    }
    result[entry.key] = _normalizeValue(entry.value);
  }
  return result;
}

Object? _normalizeValue(Object? value) {
  if (value is Map) {
    return {
      for (final entry in value.entries)
        if (entry.value != null)
          entry.key.toString(): _normalizeValue(entry.value),
    };
  }
  if (value is List) {
    return [for (final item in value) _normalizeValue(item)];
  }
  if (value is int || value is bool) {
    return value;
  }
  final text = value.toString();
  final asInt = int.tryParse(text);
  if (asInt != null && asInt.toString() == text) {
    return asInt;
  }
  return text;
}

NodePoolMergeResult mergeIntoNodePool({
  required List<CustomProxy> existing,
  required List<Map<String, dynamic>> incoming,
  String? source,
  bool reconcileSource = false,
}) {
  final normalizedSource = source?.trim().isEmpty == true
      ? null
      : source?.trim();
  if (incoming.isEmpty && !reconcileSource) {
    return NodePoolMergeResult(next: existing);
  }

  final retained = <CustomProxy>[];
  final sourcePoolByEndpoint = <String, CustomProxy>{};
  for (final item in existing) {
    if (reconcileSource &&
        normalizedSource != null &&
        item.source == normalizedSource) {
      sourcePoolByEndpoint[proxyEndpointKey(item.definition)] = item;
    } else {
      retained.add(item);
    }
  }

  final next = List<CustomProxy>.from(retained);
  final indexByEndpoint = <String, int>{
    for (final (idx, item) in next.indexed)
      proxyEndpointKey(item.definition): idx,
  };
  final takenNames = <String>{
    ...reservedNodePoolNames,
    for (final item in next) item.name,
  };

  var added = 0;
  var updated = 0;
  var skipped = 0;
  final matchedSourceIds = <int>{};

  for (final rawDef in incoming) {
    final cleaned = sanitizeStoredProxyDefinition(rawDef).definition;
    final type = cleaned['type']?.toString().trim() ?? '';
    final server = cleaned['server']?.toString().trim() ?? '';
    if (type.isEmpty || (server.isEmpty && type != 'direct')) {
      continue;
    }
    final key = proxyEndpointKey(cleaned);

    if (reconcileSource && normalizedSource != null) {
      final prior = sourcePoolByEndpoint[key];
      if (prior != null && !matchedSourceIds.contains(prior.id)) {
        matchedSourceIds.add(prior.id);
        final chosenName = freeProxyName(linkProxyName(cleaned), takenNames);
        final mergedDef = {...cleaned, 'name': chosenName};
        final samePayload = proxyPayloadEquals(prior.definition, mergedDef);
        next.add(
          prior.copyWith(
            definition: mergedDef,
            source: normalizedSource,
            enabled: samePayload ? prior.enabled : true,
            failCount: samePayload ? prior.failCount : 0,
            lastDelay: samePayload ? prior.lastDelay : null,
          ),
        );
        indexByEndpoint[key] = next.length - 1;
        if (!samePayload || prior.name != chosenName) {
          updated++;
        } else {
          skipped++;
        }
        continue;
      }
    }

    final existingIdx = indexByEndpoint[key];
    if (existingIdx != null) {
      final current = next[existingIdx];
      final incomingRemark = cleaned['name']?.toString().trim() ?? '';
      final keepCurrentName =
          current.name.isNotEmpty &&
          (incomingRemark.isEmpty ||
              incomingRemark == '${current.server}:${current.port}');
      final targetName = keepCurrentName
          ? current.name
          : (incomingRemark == current.name
                ? current.name
                : freeProxyName(
                    incomingRemark,
                    takenNames..remove(current.name),
                  ));
      takenNames.add(targetName);
      final mergedDef = {...cleaned, 'name': targetName};
      if (proxyPayloadEquals(current.definition, mergedDef) &&
          current.enabled &&
          (normalizedSource == null || current.source == normalizedSource)) {
        skipped++;
        continue;
      }
      next[existingIdx] = current.copyWith(
        definition: mergedDef,
        enabled: true,
        failCount: 0,
        source: normalizedSource ?? current.source,
      );
      updated++;
      continue;
    }

    final uniqueName = freeProxyName(linkProxyName(cleaned), takenNames);
    final created = CustomProxy.fromDefinition({
      ...cleaned,
      'name': uniqueName,
    }, source: normalizedSource);
    indexByEndpoint[key] = next.length;
    next.add(created);
    added++;
  }

  final removed = reconcileSource && normalizedSource != null
      ? sourcePoolByEndpoint.length - matchedSourceIds.length
      : 0;

  return NodePoolMergeResult(
    next: next,
    added: added,
    updated: updated,
    skipped: skipped,
    removed: math.max(0, removed),
  );
}

ClassifiedNodePoolInput classifyNodePoolInput(String rawInput) {
  final trimmed = rawInput.trim();
  if (trimmed.isEmpty) {
    return const ClassifiedNodePoolInput();
  }

  final expanded = _maybeDecodeBase64Bundle(trimmed);
  if (_looksLikeWireGuardConf(expanded)) {
    return ClassifiedNodePoolInput(decodeLines: [expanded]);
  }

  final yamlExtracted = _tryExtractYamlProxies(expanded);
  if (yamlExtracted.isNotEmpty) {
    return ClassifiedNodePoolInput(yamlProxies: yamlExtracted);
  }

  final decodeLines = <String>[];
  final yamlProxies = <Map<String, dynamic>>[];
  final subscriptionUrls = <String>[];

  for (final rawLine in expanded.split('\n')) {
    final line = rawLine.trim();
    if (line.isEmpty || line.startsWith('#') || line.startsWith('//')) {
      continue;
    }
    if (line.startsWith('{') && line.endsWith('}')) {
      final inlineYaml = _tryExtractYamlProxies(line);
      if (inlineYaml.isNotEmpty) {
        yamlProxies.addAll(inlineYaml);
        continue;
      }
    }
    final schemeSep = line.indexOf('://');
    if (schemeSep <= 0) {
      continue;
    }
    final scheme = line.substring(0, schemeSep).toLowerCase();
    if (shareLinkSchemes.contains(scheme)) {
      decodeLines.add(line);
      continue;
    }
    if (scheme == 'http' || scheme == 'https') {
      if (_isDirectHttpProxyUri(line)) {
        decodeLines.add(line);
      } else if (!subscriptionUrls.contains(line)) {
        subscriptionUrls.add(line);
      }
    }
  }

  return ClassifiedNodePoolInput(
    decodeLines: decodeLines,
    yamlProxies: yamlProxies,
    subscriptionUrls: subscriptionUrls,
  );
}

bool _looksLikeWireGuardConf(String text) {
  final lower = text.toLowerCase();
  return lower.contains('[interface]') && lower.contains('[peer]');
}

bool _isDirectHttpProxyUri(String line) {
  final uri = Uri.tryParse(line);
  if (uri == null || !uri.hasAuthority || !uri.hasPort) {
    return false;
  }
  if (uri.userInfo.isEmpty) {
    return false;
  }
  return uri.path.isEmpty || uri.path == '/';
}

String _maybeDecodeBase64Bundle(String text) {
  if (text.contains('://') ||
      text.contains('proxies:') ||
      _looksLikeWireGuardConf(text) ||
      text.startsWith('{') ||
      text.startsWith('-')) {
    return text;
  }
  final compact = text.replaceAll(RegExp(r'\s+'), '');
  if (compact.length < 12) {
    return text;
  }
  try {
    var normalized = compact.replaceAll('-', '+').replaceAll('_', '/');
    while (normalized.length % 4 != 0) {
      normalized += '=';
    }
    final decoded = utf8.decode(base64Decode(normalized), allowMalformed: true);
    if (decoded.contains('://') || _looksLikeWireGuardConf(decoded)) {
      return decoded;
    }
  } catch (_) {}
  return text;
}

List<Map<String, dynamic>> _tryExtractYamlProxies(String text) {
  try {
    final doc = loadYaml(text);
    if (doc is YamlMap) {
      final rawList = doc['proxies'] ?? doc['payload'];
      if (rawList is YamlList) {
        return _extractProxyMapsFromList(rawList);
      }
      if (doc['type'] != null && doc['server'] != null) {
        return [_plainStringDynamicMap(doc)];
      }
    } else if (doc is YamlList) {
      return _extractProxyMapsFromList(doc);
    }
  } catch (_) {}
  return const [];
}

List<Map<String, dynamic>> _extractProxyMapsFromList(Iterable<Object?> items) {
  final out = <Map<String, dynamic>>[];
  for (final item in items) {
    if (item is Map && item['type'] != null && item['server'] != null) {
      out.add(_plainStringDynamicMap(item));
    }
  }
  return out;
}

Map<String, dynamic> _plainStringDynamicMap(Map<Object?, Object?> raw) {
  return {
    for (final entry in raw.entries)
      if (entry.key != null && entry.value != null)
        entry.key.toString(): _plainYamlValue(entry.value),
  };
}

Object? _plainYamlValue(Object? value) {
  if (value is Map) {
    return {
      for (final entry in value.entries)
        if (entry.key != null && entry.value != null)
          entry.key.toString(): _plainYamlValue(entry.value),
    };
  }
  if (value is Iterable) {
    return [for (final item in value) _plainYamlValue(item)];
  }
  return value;
}

Map<String, dynamic>? parseSingleProxyYaml(String rawYaml) {
  final trimmed = rawYaml.trim();
  if (trimmed.isEmpty) {
    return null;
  }
  final parsed = loadYaml(trimmed);
  if (parsed is YamlList && parsed.length == 1 && parsed.first is Map) {
    return _plainStringDynamicMap(parsed.first as Map);
  }
  if (parsed is Map) {
    if (parsed['proxies'] is YamlList &&
        (parsed['proxies'] as YamlList).length == 1 &&
        (parsed['proxies'] as YamlList).first is Map) {
      return _plainStringDynamicMap(
        (parsed['proxies'] as YamlList).first as Map,
      );
    }
    return _plainStringDynamicMap(parsed);
  }
  return null;
}

List<CustomProxy> selectFastTierProxies(
  Iterable<CustomProxy> proxies, {
  Map<String, int?> liveDelays = const {},
}) {
  final enabledList = [
    for (final proxy in proxies)
      if (proxy.enabled) proxy,
  ];
  if (enabledList.isEmpty) {
    return const [];
  }

  final measuredAlive = <({CustomProxy proxy, int delay})>[];
  var hasAnyMeasurement = false;
  for (final proxy in enabledList) {
    final delay = liveDelays.containsKey(proxy.name)
        ? liveDelays[proxy.name]
        : proxy.lastDelay;
    if (delay != null) {
      hasAnyMeasurement = true;
      if (delay > 0) {
        measuredAlive.add((proxy: proxy, delay: delay));
      }
    }
  }

  if (measuredAlive.isNotEmpty) {
    measuredAlive.sort((a, b) => a.delay.compareTo(b.delay));
    final minDelay = measuredAlive.first.delay;
    final dynamicSpread = math.max(150, (minDelay * 0.45).round());
    final cutoff = minDelay + dynamicSpread;
    final picked = <CustomProxy>[
      for (final entry in measuredAlive)
        if (entry.delay <= cutoff) entry.proxy,
    ];
    final backupCap = math
        .max(minDelay + 250, (minDelay * 1.8).round())
        .clamp(300, 1200);
    if (picked.length < 2) {
      for (final entry in measuredAlive) {
        if (picked.length >= kNodePoolFastTierMinRedundancy) {
          break;
        }
        if (entry.delay <= backupCap && !picked.contains(entry.proxy)) {
          picked.add(entry.proxy);
        }
      }
    }
    if (picked.isNotEmpty && picked.every(_isUdpHeavyProxy)) {
      final tcpCap = math
          .max(minDelay + 300, (minDelay * 2.0).round())
          .clamp(400, 1200);
      final tcpBackup = measuredAlive
          .where(
            (entry) => !_isUdpHeavyProxy(entry.proxy) && entry.delay <= tcpCap,
          )
          .firstOrNull;
      if (tcpBackup != null && !picked.contains(tcpBackup.proxy)) {
        picked.add(tcpBackup.proxy);
      }
    }
    if (picked.isNotEmpty) {
      return picked.take(kNodePoolFastTierMax).toList();
    }
    return measuredAlive
        .take(math.min(4, measuredAlive.length))
        .map((entry) => entry.proxy)
        .toList();
  }

  if (!hasAnyMeasurement) {
    return enabledList.take(kNodePoolFastTierMax).toList();
  }

  final unfailed = [
    for (final proxy in enabledList)
      if (proxy.failCount == 0 && (proxy.lastDelay ?? 0) >= 0) proxy,
  ];
  if (unfailed.isNotEmpty) {
    return unfailed.take(kNodePoolFastTierMax).toList();
  }
  return enabledList.take(math.min(4, enabledList.length)).toList();
}

({String host, Map<String, String> headers}) _unpackJsonHost(String raw) {
  final trimmed = raw.trim();
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) {
    return (host: trimmed, headers: const {});
  }
  try {
    final decoded = jsonDecode(trimmed);
    if (decoded is! Map) {
      return (host: trimmed, headers: const {});
    }
    var host = '';
    final headers = <String, String>{};
    for (final entry in decoded.entries) {
      final key = entry.key.toString().trim();
      final value = entry.value;
      String? text;
      if (value is String && value.trim().isNotEmpty) {
        text = value.trim();
      } else if (value is List) {
        for (final item in value) {
          if (item is String && item.trim().isNotEmpty) {
            text = item.trim();
            break;
          }
        }
      }
      if (key.isEmpty || text == null) {
        continue;
      }
      if (key.toLowerCase() == 'host') {
        if (host.isEmpty) {
          host = text;
        }
      } else {
        headers[key] = text;
      }
    }
    if (host.isNotEmpty || headers.isNotEmpty) {
      return (host: host, headers: headers);
    }
  } catch (_) {}
  return (host: trimmed, headers: const {});
}

({Map<String, dynamic> definition, bool changed}) sanitizeStoredProxyDefinition(
  Map<String, dynamic> raw,
) {
  final def = _plainStringDynamicMap(raw);
  var changed = false;

  void repairSingleHostField(String optsKey, String fieldKey) {
    final opts = def[optsKey];
    if (opts is! Map) {
      return;
    }
    final map = Map<String, dynamic>.from(opts);
    final val = map[fieldKey];
    if (val is String && val.trim().startsWith('{')) {
      final unpacked = _unpackJsonHost(val);
      if (unpacked.host.isNotEmpty && unpacked.host != val) {
        map[fieldKey] = unpacked.host;
        def[optsKey] = map;
        changed = true;
      }
    } else if (val is List) {
      var listChanged = false;
      final nextList = [
        for (final item in val)
          if (item is String && item.trim().startsWith('{'))
            (() {
              final unpacked = _unpackJsonHost(item);
              if (unpacked.host.isNotEmpty && unpacked.host != item) {
                listChanged = true;
                return unpacked.host;
              }
              return item;
            })()
          else
            item,
      ];
      if (listChanged) {
        map[fieldKey] = nextList;
        def[optsKey] = map;
        changed = true;
      }
    }
  }

  void repairHeaderHost(String optsKey, {required bool listValues}) {
    final opts = def[optsKey];
    if (opts is! Map) {
      return;
    }
    final map = Map<String, dynamic>.from(opts);
    final rawHeaders = map['headers'];
    if (rawHeaders is! Map) {
      return;
    }
    final headers = Map<String, dynamic>.from(rawHeaders);
    String? hostKey;
    for (final key in headers.keys) {
      if (key.toLowerCase() == 'host') {
        hostKey = key;
        break;
      }
    }
    if (hostKey == null) {
      return;
    }
    final rawVal = headers[hostKey];
    String? candidate;
    if (rawVal is String) {
      candidate = rawVal;
    } else if (rawVal is List && rawVal.isNotEmpty && rawVal.first is String) {
      candidate = rawVal.first as String;
    }
    if (candidate == null || !candidate.trim().startsWith('{')) {
      return;
    }
    final unpacked = _unpackJsonHost(candidate);
    if (unpacked.host.isEmpty && unpacked.headers.isEmpty) {
      return;
    }
    if (unpacked.host.isNotEmpty) {
      headers[hostKey] = listValues ? [unpacked.host] : unpacked.host;
    } else {
      headers.remove(hostKey);
    }
    for (final entry in unpacked.headers.entries) {
      headers[entry.key] = listValues ? [entry.value] : entry.value;
    }
    map['headers'] = headers;
    def[optsKey] = map;
    changed = true;
  }

  repairHeaderHost('ws-opts', listValues: false);
  repairHeaderHost('http-opts', listValues: true);
  repairHeaderHost('xhttp-opts', listValues: false);
  repairSingleHostField('h2-opts', 'host');
  repairSingleHostField('xhttp-opts', 'host');
  repairSingleHostField('plugin-opts', 'host');
  repairSingleHostField('obfs-opts', 'host');

  if (_hasConflictingUtlsAlpn(def)) {
    def.remove('client-fingerprint');
    changed = true;
  }

  return (definition: def, changed: changed);
}

bool _hasConflictingUtlsAlpn(Map<String, dynamic> def) {
  final fp = def['client-fingerprint']?.toString().trim() ?? '';
  if (fp.isEmpty) {
    return false;
  }
  final type = def['type']?.toString().trim().toLowerCase() ?? '';
  const streamTlsTypes = {'trojan', 'vless', 'vmess', 'anytls', 'http'};
  if (!streamTlsTypes.contains(type)) {
    return false;
  }
  final reality = def['reality-opts'];
  if (reality is Map && reality.isNotEmpty) {
    return false;
  }
  final network = def['network']?.toString().trim().toLowerCase() ?? '';
  if (network.isNotEmpty && network != 'tcp') {
    return false;
  }
  final rawAlpn = def['alpn'];
  String? firstAlpn;
  if (rawAlpn is List) {
    for (final item in rawAlpn) {
      final token = item?.toString().trim().toLowerCase() ?? '';
      if (token.isNotEmpty) {
        firstAlpn = token;
        break;
      }
    }
  } else if (rawAlpn is String) {
    for (final part in rawAlpn.split(',')) {
      final token = part.trim().toLowerCase();
      if (token.isNotEmpty) {
        firstAlpn = token;
        break;
      }
    }
  }
  return firstAlpn != null && firstAlpn != 'h2';
}

List<CustomProxy> sortProxiesByDelay(
  Iterable<CustomProxy> proxies, {
  Map<String, int?> liveDelays = const {},
}) {
  final indexed = proxies.toList().indexed.toList();
  int rankOf(CustomProxy proxy) {
    final delay = liveDelays.containsKey(proxy.name)
        ? liveDelays[proxy.name]
        : proxy.lastDelay;
    if (delay != null && delay > 0) {
      return 0;
    }
    if (delay == null && proxy.failCount == 0) {
      return 1;
    }
    return 2;
  }

  int delayOf(CustomProxy proxy) {
    final delay = liveDelays.containsKey(proxy.name)
        ? liveDelays[proxy.name]
        : proxy.lastDelay;
    return (delay != null && delay > 0) ? delay : 1 << 30;
  }

  indexed.sort((a, b) {
    final rankDiff = rankOf(a.$2).compareTo(rankOf(b.$2));
    if (rankDiff != 0) {
      return rankDiff;
    }
    final delayDiff = delayOf(a.$2).compareTo(delayOf(b.$2));
    if (delayDiff != 0) {
      return delayDiff;
    }
    return a.$1.compareTo(b.$1);
  });
  return [for (final item in indexed) item.$2];
}

String buildNodePoolProviderYaml(
  Iterable<CustomProxy> proxies, {
  Map<String, int?> liveDelays = const {},
  bool sortByDelay = false,
}) {
  final enabled = [
    for (final proxy in proxies)
      if (proxy.enabled) proxy,
  ];
  final ordered = sortByDelay
      ? sortProxiesByDelay(enabled, liveDelays: liveDelays)
      : enabled;
  final definitions = [
    for (final proxy in ordered)
      Map<String, dynamic>.from(
        sanitizeStoredProxyDefinition(proxy.definition).definition,
      )..remove('dialer-proxy'),
  ];
  if (definitions.isEmpty) {
    definitions.add({'name': nodePoolFallbackProxyName, 'type': 'reject'});
  }
  return yaml.encode({'proxies': definitions});
}

Map<String, dynamic> nodePoolAllProviderDefinition(String path) {
  return {
    'type': 'file',
    'path': path,
    'health-check': {
      'enable': true,
      'url': defaultTestUrl,
      'interval': 180,
      'timeout': defaultDelayTestTimeout,
      'lazy': true,
    },
  };
}

Map<String, dynamic> nodePoolFastProviderDefinition(String path) {
  return {
    'type': 'file',
    'path': path,
    'health-check': {
      'enable': true,
      'url': defaultTestUrl,
      'interval': 180,
      'timeout': defaultDelayTestTimeout,
      'lazy': true,
    },
  };
}

const nodePoolExpectedGroupNames = {
  nodePoolSelectGroup,
  nodePoolBestGroup,
  nodePoolBalancedGroup,
  nodePoolStripeGroup,
  nodePoolFailoverGroup,
  nodePoolDirectGroup,
};

bool isHealthyNodePoolGroups(List<ProxyGroup> groups) {
  if (groups.length != nodePoolExpectedGroupNames.length) {
    return false;
  }
  final byName = {for (final group in groups) group.name: group};
  if (!byName.keys.toSet().containsAll(nodePoolExpectedGroupNames)) {
    return false;
  }
  final select = byName[nodePoolSelectGroup]!;
  final best = byName[nodePoolBestGroup]!;
  final balanced = byName[nodePoolBalancedGroup]!;
  final stripe = byName[nodePoolStripeGroup]!;
  final failover = byName[nodePoolFailoverGroup]!;
  return (select.use?.contains(kNodePoolAllProvider) ?? false) &&
      (best.use?.contains(kNodePoolAllProvider) ?? false) &&
      (balanced.use?.contains(kNodePoolFastProvider) ?? false) &&
      (stripe.use?.contains(kNodePoolFastProvider) ?? false) &&
      (failover.use?.contains(kNodePoolAllProvider) ?? false) &&
      best.timeout == defaultDelayTestTimeout &&
      best.tolerance == kNodePoolBestToleranceMs &&
      failover.timeout == defaultDelayTestTimeout &&
      balanced.timeout == defaultDelayTestTimeout &&
      balanced.maxFailedTimes == 2 &&
      stripe.timeout == defaultDelayTestTimeout &&
      stripe.maxFailedTimes == 2;
}

bool isCurrentNodePoolRules(List<Rule> rules) {
  if (rules.length != shareLinkTop500WhitelistRules.length) {
    return false;
  }
  for (final rule in rules) {
    if (rule.rawValue == 'DOMAIN-SUFFIX,cn,$nodePoolDirectGroup') {
      return false;
    }
  }
  return true;
}

List<ProxyGroup> buildNodePoolProxyGroups({required int Function() nextId}) {
  return [
    ProxyGroup(
      id: nextId(),
      name: nodePoolSelectGroup,
      type: GroupType.Selector,
      proxies: const [
        nodePoolBestGroup,
        nodePoolBalancedGroup,
        nodePoolStripeGroup,
        nodePoolFailoverGroup,
        'DIRECT',
      ],
      use: const [kNodePoolAllProvider],
    ),
    ProxyGroup(
      id: nextId(),
      name: nodePoolBestGroup,
      type: GroupType.URLTest,
      use: const [kNodePoolAllProvider],
      url: defaultTestUrl,
      interval: 180,
      timeout: defaultDelayTestTimeout,
      tolerance: kNodePoolBestToleranceMs,
      maxFailedTimes: 3,
      emptyFallback: 'REJECT',
    ),
    ProxyGroup(
      id: nextId(),
      name: nodePoolBalancedGroup,
      type: GroupType.LoadBalance,
      strategy: LoadBalanceStrategy.consistentHashing,
      use: const [kNodePoolFastProvider],
      url: defaultTestUrl,
      interval: 180,
      timeout: defaultDelayTestTimeout,
      maxFailedTimes: 2,
      lazy: true,
      emptyFallback: 'REJECT',
    ),
    ProxyGroup(
      id: nextId(),
      name: nodePoolStripeGroup,
      type: GroupType.LoadBalance,
      strategy: LoadBalanceStrategy.roundRobin,
      use: const [kNodePoolFastProvider],
      url: defaultTestUrl,
      interval: 180,
      timeout: defaultDelayTestTimeout,
      maxFailedTimes: 2,
      lazy: true,
      emptyFallback: 'REJECT',
    ),
    ProxyGroup(
      id: nextId(),
      name: nodePoolFailoverGroup,
      type: GroupType.Fallback,
      use: const [kNodePoolAllProvider],
      url: defaultTestUrl,
      interval: 180,
      timeout: defaultDelayTestTimeout,
      maxFailedTimes: 2,
      emptyFallback: 'REJECT',
    ),
    ProxyGroup(
      id: nextId(),
      name: nodePoolDirectGroup,
      type: GroupType.Selector,
      proxies: const ['DIRECT', nodePoolSelectGroup],
    ),
  ];
}

List<Rule> buildNodePoolRules({required int Function() nextId}) {
  return [
    for (final line in shareLinkTop500WhitelistRules)
      Rule.parse(line, id: nextId()),
  ];
}

ProfileOverrides buildNodePoolProfileOverrides() {
  final applied = defaultDns.applyOverrideYaml(yaml.encode(shareLinkDnsConfig));
  return ProfileOverrides(dns: applied.dns, dnsOverrideKeys: applied.keys);
}

BatchProbeSummary applyBatchProbeResults({
  required List<CustomProxy> proxies,
  required Map<int, int> resultsById,
  bool allowAutoQuarantine = true,
}) {
  final networkHealthy = resultsById.values.any((delay) => delay > 0);
  var aliveCount = 0;
  var failedCount = 0;
  var autoQuarantinedCount = 0;

  final next = <CustomProxy>[];
  for (final proxy in proxies) {
    if (!resultsById.containsKey(proxy.id)) {
      next.add(proxy);
      continue;
    }
    final delay = resultsById[proxy.id]!;
    if (delay > 0) {
      aliveCount++;
      next.add(proxy.copyWith(lastDelay: delay, failCount: 0));
    } else {
      failedCount++;
      if (!networkHealthy) {
        next.add(proxy.copyWith(lastDelay: delay));
        continue;
      }
      final nextFailCount = proxy.failCount + 1;
      final shouldQuarantine =
          allowAutoQuarantine &&
          proxy.enabled &&
          nextFailCount >= kNodePoolQuarantineFailures;
      if (shouldQuarantine) {
        autoQuarantinedCount++;
      }
      next.add(
        proxy.copyWith(
          lastDelay: delay,
          failCount: nextFailCount,
          enabled: shouldQuarantine ? false : proxy.enabled,
        ),
      );
    }
  }

  return BatchProbeSummary(
    next: next,
    aliveCount: aliveCount,
    failedCount: failedCount,
    autoQuarantinedCount: autoQuarantinedCount,
    networkHealthy: networkHealthy,
  );
}
