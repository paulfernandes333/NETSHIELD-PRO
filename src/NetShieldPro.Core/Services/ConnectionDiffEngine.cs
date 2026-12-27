using NetShieldPro.Core.Models;

namespace NetShieldPro.Core.Services;

public sealed record ConnectionDiffResult
{
    public List<ConnectionEntry> EnrichedConnections { get; init; } = new();
    public List<ConnectionEntry> NewConnections { get; init; } = new();
    public List<(ConnectionEntry Entry, TimeSpan Duration)> ClosedConnections { get; init; } = new();
    public List<ConnectionEntry> NewListeners { get; init; } = new();
    public int SynSentBurstCount { get; init; }
    public bool IsFirstSnapshot { get; init; }
}

public sealed class ConnectionDiffEngine
{
    private readonly Dictionary<ConnectionKey, ConnectionEntry> _active = new();
    private readonly HashSet<string> _seenListeners = new(StringComparer.OrdinalIgnoreCase);
    private bool _initialized;

    public ConnectionDiffResult Update(IReadOnlyList<ConnectionEntry> current, DateTimeOffset nowUtc)
    {
        var enriched = new List<ConnectionEntry>(current.Count);
        var newConns = new List<ConnectionEntry>();
        var newListeners = new List<ConnectionEntry>();
        var currentKeys = new HashSet<ConnectionKey>();
        bool firstSnapshot = !_initialized;
        int synSentCount = 0;

        foreach (var raw in current)
        {
            var key = raw.Key;
            if (!currentKeys.Add(key))
                continue;

            var remoteScope = IpClassifier.Classify(raw.RemoteAddress);
            var isExternal = remoteScope == IpScope.Public;
            var isListening = raw.State.Equals("Listen", StringComparison.OrdinalIgnoreCase)
                              || (raw.Protocol.Equals("UDP", StringComparison.OrdinalIgnoreCase) && raw.RemotePort == 0);
            var isAllIf = isListening && IpClassifier.IsAnyInterface(raw.LocalAddress);

            var direction = isListening
                ? ConnectionDirection.Listening
                : remoteScope is IpScope.Loopback or IpScope.Unspecified
                    ? ConnectionDirection.Local
                    : raw.LocalPort >= 49152
                        ? ConnectionDirection.Outbound
                        : raw.RemotePort >= 49152
                            ? ConnectionDirection.Inbound
                            : ConnectionDirection.Outbound;

            if (raw.State.Equals("SynSent", StringComparison.OrdinalIgnoreCase))
                synSentCount++;

            if (_active.TryGetValue(key, out var existing))
            {
                var updated = raw with
                {
                    FirstSeenUtc = existing.FirstSeenUtc,
                    LastSeenUtc = nowUtc,
                    IsNew = (nowUtc - existing.FirstSeenUtc) < TimeSpan.FromSeconds(5),
                    RemoteScope = remoteScope,
                    IsExternal = isExternal,
                    IsListeningOnAllInterfaces = isAllIf,
                    Direction = direction
                };
                _active[key] = updated;
                enriched.Add(updated);
            }
            else
            {
                var added = raw with
                {
                    FirstSeenUtc = nowUtc,
                    LastSeenUtc = nowUtc,
                    IsNew = !firstSnapshot,
                    RemoteScope = remoteScope,
                    IsExternal = isExternal,
                    IsListeningOnAllInterfaces = isAllIf,
                    Direction = direction
                };
                _active[key] = added;
                enriched.Add(added);

                if (!firstSnapshot)
                    newConns.Add(added);

                if (isListening)
                {
                    var listenerKey = $"{raw.Protocol}|{raw.LocalAddress}|{raw.LocalPort}|{raw.ProcessName}";
                    if (_seenListeners.Add(listenerKey) && !firstSnapshot)
                        newListeners.Add(added);
                }
            }
        }

        var closed = new List<(ConnectionEntry Entry, TimeSpan Duration)>();
        var staleKeys = _active.Keys.Where(k => !currentKeys.Contains(k)).ToList();
        foreach (var k in staleKeys)
        {
            var entry = _active[k];
            closed.Add((entry, nowUtc - entry.FirstSeenUtc));
            _active.Remove(k);
        }

        _initialized = true;

        return new ConnectionDiffResult
        {
            EnrichedConnections = enriched,
            NewConnections = newConns,
            ClosedConnections = closed,
            NewListeners = newListeners,
            SynSentBurstCount = synSentCount,
            IsFirstSnapshot = firstSnapshot
        };
    }

    public void Reset()
    {
        _active.Clear();
        _seenListeners.Clear();
        _initialized = false;
    }
}
