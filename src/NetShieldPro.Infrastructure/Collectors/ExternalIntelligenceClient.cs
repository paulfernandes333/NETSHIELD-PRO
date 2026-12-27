using System.Net.Http.Headers;
using System.Text.Json;
using NetShieldPro.Core.Interfaces;
using NetShieldPro.Core.Models;
using NetShieldPro.Core.Services;
using NetShieldPro.Infrastructure.Storage;

namespace NetShieldPro.Infrastructure.Collectors;

/// <summary>
/// Consent-gated external IP & reputation client.
/// Strictly performs ZERO outbound network requests unless OutboundConsentGranted is true
/// and the user has explicitly selected a provider.
/// </summary>
public sealed class ExternalIntelligenceClient : IExternalIntelligenceClient
{
    private readonly HttpClient _http;
    private readonly INetworkRepository _repository;

    private const int MaxResponseBytes = 65_536;

    public ExternalIntelligenceClient(INetworkRepository repository, HttpClient? httpClient = null)
    {
        _repository = repository;
        _http = httpClient ?? new HttpClient(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            ConnectTimeout = TimeSpan.FromSeconds(5)
        })
        {
            Timeout = TimeSpan.FromSeconds(8),
            MaxResponseContentBufferSize = MaxResponseBytes
        };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("NetShieldPro/1.0");
    }

    private static bool IsSafeExternalHttpsUri(string? url, out Uri? uri)
    {
        uri = null;
        if (string.IsNullOrWhiteSpace(url)) return false;
        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var parsed)) return false;
        if (parsed.Scheme != Uri.UriSchemeHttps) return false;

        var host = parsed.DnsSafeHost;
        if (string.IsNullOrWhiteSpace(host) ||
            host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".local", StringComparison.OrdinalIgnoreCase))
            return false;

        // Block private/loopback/link-local/metadata IP literals (SSRF protection)
        if (System.Net.IPAddress.TryParse(host, out var literalIp) &&
            !IpClassifier.IsExternalPublic(literalIp.ToString()))
            return false;

        uri = parsed;
        return true;
    }

    private static string ScrubSecret(string message, string? secret) =>
        string.IsNullOrEmpty(secret) ? message : message.Replace(secret, "***REDACTED***", StringComparison.Ordinal);

    public async Task<List<IpAddressInfo>> LookupPublicIpAsync(ExternalProviderSettings settings, CancellationToken ct)
    {
        var results = new List<IpAddressInfo>();
        if (!settings.OutboundConsentGranted || settings.PublicIpProvider == PublicIpProviderKind.None)
            return results;

        try
        {
            switch (settings.PublicIpProvider)
            {
                case PublicIpProviderKind.Ipify:
                {
                    var v4 = await TryGetStringAsync("https://api.ipify.org?format=json", ct);
                    if (v4 is not null)
                    {
                        using var doc = JsonDocument.Parse(v4);
                        if (doc.RootElement.TryGetProperty("ip", out var ipEl) && ipEl.GetString() is { } ipStr)
                        {
                            results.Add(new IpAddressInfo
                            {
                                Timestamp = DateTimeOffset.UtcNow,
                                Scope = "public",
                                Family = ipStr.Contains(':') ? "v6" : "v4",
                                Address = ipStr,
                                SourceProvider = "api.ipify.org"
                            });
                        }
                    }

                    var v6 = await TryGetStringAsync("https://api64.ipify.org?format=json", ct);
                    if (v6 is not null)
                    {
                        using var doc = JsonDocument.Parse(v6);
                        if (doc.RootElement.TryGetProperty("ip", out var ipEl) && ipEl.GetString() is { } ipStr && ipStr.Contains(':'))
                        {
                            results.Add(new IpAddressInfo
                            {
                                Timestamp = DateTimeOffset.UtcNow,
                                Scope = "public",
                                Family = "v6",
                                Address = ipStr,
                                SourceProvider = "api64.ipify.org"
                            });
                        }
                    }
                    break;
                }
                case PublicIpProviderKind.IpInfo:
                {
                    var raw = await TryGetStringAsync("https://ipinfo.io/json", ct);
                    if (raw is not null)
                    {
                        using var doc = JsonDocument.Parse(raw);
                        var root = doc.RootElement;
                        if (root.TryGetProperty("ip", out var ipEl) && ipEl.GetString() is { } ipStr)
                        {
                            var org = root.TryGetProperty("org", out var oEl) ? oEl.GetString() : null;
                            string? asn = null, isp = org;
                            if (org is not null && org.StartsWith("AS", StringComparison.OrdinalIgnoreCase))
                            {
                                var sp = org.IndexOf(' ');
                                if (sp > 0)
                                {
                                    asn = org[..sp];
                                    isp = org[(sp + 1)..];
                                }
                            }
                            results.Add(new IpAddressInfo
                            {
                                Timestamp = DateTimeOffset.UtcNow,
                                Scope = "public",
                                Family = ipStr.Contains(':') ? "v6" : "v4",
                                Address = ipStr,
                                Asn = asn,
                                Isp = isp,
                                Country = root.TryGetProperty("country", out var cEl) ? cEl.GetString() : null,
                                SourceProvider = "ipinfo.io"
                            });
                        }
                    }
                    break;
                }
                case PublicIpProviderKind.Custom:
                {
                    if (IsSafeExternalHttpsUri(settings.CustomPublicIpUrl, out var uri) && uri is not null)
                    {
                        var text = (await TryGetStringAsync(uri.ToString(), ct))?.Trim();
                        if (!string.IsNullOrWhiteSpace(text) && System.Net.IPAddress.TryParse(text, out var parsed))
                        {
                            results.Add(new IpAddressInfo
                            {
                                Timestamp = DateTimeOffset.UtcNow,
                                Scope = "public",
                                Family = parsed.ToString().Contains(':') ? "v6" : "v4",
                                Address = parsed.ToString(),
                                SourceProvider = uri.Host
                            });
                        }
                    }
                    break;
                }
            }
        }
        catch
        {
            // Keep UI responsive on offline/timeout
        }

        return results;
    }

    public async Task<ReputationResult?> LookupReputationAsync(string ipAddress, ExternalProviderSettings settings, CancellationToken ct)
    {
        if (!IpClassifier.IsExternalPublic(ipAddress))
        {
            return new ReputationResult
            {
                IpAddress = ipAddress,
                Provider = "Local Classifier",
                Summary = $"Non-public address ({IpClassifier.Classify(ipAddress)}). External lookup skipped.",
                EpistemicTag = EpistemicTag.ConfirmedObservation
            };
        }

        var cached = await _repository.GetCachedReputationAsync(ipAddress, ct);
        if (cached is not null)
            return cached;

        if (!settings.OutboundConsentGranted || settings.ReputationProvider == ReputationProviderKind.None)
            return null;

        var apiKey = SecretProtector.Unprotect(settings.ReputationApiKeyEncrypted);

        try
        {
            ReputationResult? result = settings.ReputationProvider switch
            {
                ReputationProviderKind.AbuseIpDb => await QueryAbuseIpDbAsync(ipAddress, apiKey, ct),
                ReputationProviderKind.VirusTotal => await QueryVirusTotalAsync(ipAddress, apiKey, ct),
                ReputationProviderKind.Custom => await QueryCustomAsync(ipAddress, settings.CustomReputationUrlTemplate, ct),
                _ => null
            };

            if (result is not null)
                await _repository.SaveReputationCacheAsync(result, ct);

            return result;
        }
        catch (Exception ex)
        {
            return new ReputationResult
            {
                IpAddress = ipAddress,
                Provider = settings.ReputationProvider.ToString(),
                Summary = $"Lookup failed: {ScrubSecret(ex.Message, apiKey)}",
                EpistemicTag = EpistemicTag.UnverifiedPossibility
            };
        }
    }

    private async Task<ReputationResult?> QueryAbuseIpDbAsync(string ip, string apiKey, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(apiKey))
            return new ReputationResult
            {
                IpAddress = ip,
                Provider = "AbuseIPDB",
                Summary = "API key required. Configure in Settings → External Providers.",
                EpistemicTag = EpistemicTag.UnverifiedPossibility
            };

        using var req = new HttpRequestMessage(HttpMethod.Get, $"https://api.abuseipdb.com/api/v2/check?ipAddress={Uri.EscapeDataString(ip)}&maxAgeInDays=90");
        req.Headers.Add("Key", apiKey);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        using var resp = await _http.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
        var data = doc.RootElement.GetProperty("data");
        int score = data.TryGetProperty("abuseConfidenceScore", out var s) ? s.GetInt32() : 0;
        int reports = data.TryGetProperty("totalReports", out var r) ? r.GetInt32() : 0;
        string? isp = data.TryGetProperty("isp", out var i) ? i.GetString() : null;
        string? cc = data.TryGetProperty("countryCode", out var c) ? c.GetString() : null;

        return new ReputationResult
        {
            IpAddress = ip,
            Provider = "AbuseIPDB",
            RiskScore = score,
            TotalReports = reports,
            Isp = isp,
            CountryCode = cc,
            Summary = $"Abuse confidence: {score}% across {reports} report(s). Third-party crowd reports are indicators, not proof.",
            EpistemicTag = score >= 50 ? EpistemicTag.SuspiciousIndicator : EpistemicTag.UnverifiedPossibility,
            FetchedAtUtc = DateTimeOffset.UtcNow,
            ExpiresAtUtc = DateTimeOffset.UtcNow.AddHours(24)
        };
    }

    private async Task<ReputationResult?> QueryVirusTotalAsync(string ip, string apiKey, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(apiKey))
            return new ReputationResult
            {
                IpAddress = ip,
                Provider = "VirusTotal",
                Summary = "API key required. Configure in Settings → External Providers.",
                EpistemicTag = EpistemicTag.UnverifiedPossibility
            };

        using var req = new HttpRequestMessage(HttpMethod.Get, $"https://www.virustotal.com/api/v3/ip_addresses/{Uri.EscapeDataString(ip)}");
        req.Headers.Add("x-apikey", apiKey);

        using var resp = await _http.SendAsync(req, ct);
        resp.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct));
        var attrs = doc.RootElement.GetProperty("data").GetProperty("attributes");
        var stats = attrs.GetProperty("last_analysis_stats");
        int malicious = stats.TryGetProperty("malicious", out var m) ? m.GetInt32() : 0;
        int suspicious = stats.TryGetProperty("suspicious", out var s) ? s.GetInt32() : 0;
        string? owner = attrs.TryGetProperty("as_owner", out var o) ? o.GetString() : null;
        string? cc = attrs.TryGetProperty("country", out var c) ? c.GetString() : null;

        return new ReputationResult
        {
            IpAddress = ip,
            Provider = "VirusTotal",
            RiskScore = Math.Min(100, malicious * 15 + suspicious * 5),
            TotalReports = malicious + suspicious,
            Isp = owner,
            CountryCode = cc,
            Summary = $"{malicious} engine(s) flagged malicious, {suspicious} suspicious. Verify context before acting.",
            EpistemicTag = malicious > 0 ? EpistemicTag.SuspiciousIndicator : EpistemicTag.UnverifiedPossibility,
            FetchedAtUtc = DateTimeOffset.UtcNow,
            ExpiresAtUtc = DateTimeOffset.UtcNow.AddHours(24)
        };
    }

    private async Task<ReputationResult?> QueryCustomAsync(string ip, string? urlTemplate, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(urlTemplate) || !urlTemplate.Contains("{ip}"))
            return null;

        var url = urlTemplate.Replace("{ip}", Uri.EscapeDataString(ip));
        if (!IsSafeExternalHttpsUri(url, out var uri) || uri is null)
            return new ReputationResult
            {
                IpAddress = ip,
                Provider = "Custom URL Rejected",
                Summary = "Custom reputation endpoint must be an external public HTTPS URL (localhost/private/link-local hosts blocked).",
                EpistemicTag = EpistemicTag.ConfirmedObservation
            };

        var body = await TryGetStringAsync(uri.ToString(), ct);
        if (body is null) return null;
        if (body.Length > 300) body = body[..300] + "…";

        return new ReputationResult
        {
            IpAddress = ip,
            Provider = uri.Host,
            Summary = body,
            EpistemicTag = EpistemicTag.UnverifiedPossibility,
            FetchedAtUtc = DateTimeOffset.UtcNow,
            ExpiresAtUtc = DateTimeOffset.UtcNow.AddHours(12)
        };
    }

    private async Task<string?> TryGetStringAsync(string url, CancellationToken ct)
    {
        using var resp = await _http.GetAsync(url, HttpCompletionOption.ResponseContentRead, ct);
        if (!resp.IsSuccessStatusCode) return null;
        var bytes = await resp.Content.ReadAsByteArrayAsync(ct);
        if (bytes.Length > MaxResponseBytes) return null;
        return System.Text.Encoding.UTF8.GetString(bytes);
    }
}
