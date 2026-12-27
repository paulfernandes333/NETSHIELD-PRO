using System.Net;
using System.Text;
using System.Text.Json;
using NetShieldPro.Core.Models;
using NetShieldPro.Core.Services;

namespace NetShieldPro.Application;

public static class ReportExporter
{
    public static async Task ExportAlertsJsonAsync(string filePath, IncidentReportSummary summary, SecurityScoreReport score, IReadOnlyList<SecurityAlert> alerts, IReadOnlyList<AuditLogEntry> auditLogs)
    {
        var payload = new
        {
            GeneratedAtUtc = DateTimeOffset.UtcNow,
            Product = "NETSHIELD PRO",
            Disclaimer = "NETSHIELD PRO reports observed OS telemetry, baseline deviations, and unverified indicators. It is not antivirus software and does not claim surveillance detection or anonymity.",
            Summary = summary,
            SecurityScore = score,
            Alerts = alerts,
            UserApprovedActions = auditLogs
        };
        await File.WriteAllTextAsync(filePath, JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true }), Encoding.UTF8);
    }

    public static async Task ExportAlertsCsvAsync(string filePath, IReadOnlyList<SecurityAlert> alerts)
    {
        var sb = new StringBuilder();
        sb.AppendLine("TimestampUtc,Severity,Module,EpistemicClassification,Status,Title,Reason,InvestigationSteps,RecommendedAction,UserNote");
        foreach (var a in alerts)
        {
            sb.AppendLine(string.Join(",",
                Csv(a.Timestamp.ToString("o")),
                Csv(a.Severity.ToString()),
                Csv(a.Module),
                Csv(a.EpistemicTag.ToString()),
                Csv(a.Status.ToString()),
                Csv(a.Title),
                Csv(a.Reason),
                Csv(a.InvestigationSteps.Replace('\n', ' ')),
                Csv(a.RecommendedAction),
                Csv(a.UserNote ?? "")));
        }
        await File.WriteAllTextAsync(filePath, sb.ToString(), Encoding.UTF8);
    }

    public static async Task ExportIncidentHtmlAsync(
        string filePath,
        IncidentReportSummary summary,
        SecurityScoreReport score,
        IReadOnlyList<SecurityAlert> alerts,
        IReadOnlyList<AuditLogEntry> auditLogs)
    {
        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>NETSHIELD PRO Incident Report</title>");
        sb.AppendLine("<style>body{font-family:Segoe UI,sans-serif;background:#0B1120;color:#E2E8F0;margin:32px;line-height:1.5}h1,h2{color:#38BDF8}.card{background:#111827;border:1px solid #1E293B;border-radius:10px;padding:18px;margin-bottom:18px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}.kpi{background:#0F172A;border:1px solid #1E293B;border-radius:8px;padding:12px}.kpi .val{font-size:24px;font-weight:700;color:#F8FAFC}table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:8px 10px;border-bottom:1px solid #1E293B;text-align:left;vertical-align:top}th{color:#94A3B8}.Critical{color:#F87171;font-weight:700}.High{color:#FB923C;font-weight:700}.Medium{color:#FACC15;font-weight:600}.Informational{color:#38BDF8}.note{font-size:12px;color:#94A3B8;margin-top:8px}</style></head><body>");
        sb.AppendLine($"<h1>NETSHIELD PRO — Security &amp; Network Incident Report</h1>");
        sb.AppendLine($"<p class='note'>Period: {Enc(summary.PeriodLabel)} ({summary.FromUtc:u} to {summary.ToUtc:u}) | Generated: {DateTimeOffset.UtcNow:u}</p>");
        sb.AppendLine("<div class='card'><div class='grid'>");
        sb.AppendLine($"<div class='kpi'><div>Security Score</div><div class='val'>{score.Score}/100 ({Enc(score.Rating)})</div><div class='note'>Confidence: {score.ObservableChecks}/{score.TotalChecks} checks active</div></div>");
        sb.AppendLine($"<div class='kpi'><div>Data Downloaded</div><div class='val'>{FormatHelpers.FormatBytes(summary.TotalBytesReceived)}</div><div class='note'>Peak: {FormatHelpers.FormatSpeed(summary.PeakDownloadBps)}</div></div>");
        sb.AppendLine($"<div class='kpi'><div>Data Uploaded</div><div class='val'>{FormatHelpers.FormatBytes(summary.TotalBytesSent)}</div><div class='note'>Peak: {FormatHelpers.FormatSpeed(summary.PeakUploadBps)}</div></div>");
        sb.AppendLine($"<div class='kpi'><div>Alerts</div><div class='val'>{summary.TotalAlerts}</div><div class='note'>{summary.CriticalAlerts} Crit · {summary.HighAlerts} High · {summary.MediumAlerts} Med</div></div>");
        sb.AppendLine($"<div class='kpi'><div>Approved Actions</div><div class='val'>{summary.UserApprovedActions}</div><div class='note'>DNS changes: {summary.DnsChanges} · IP changes: {summary.IpChanges}</div></div>");
        sb.AppendLine("</div></div>");

        sb.AppendLine("<div class='card'><h2>Security Events</h2><table><tr><th>Time (UTC)</th><th>Severity</th><th>Evidence Type</th><th>Module</th><th>Event &amp; Explanation</th><th>Recommended Action</th></tr>");
        foreach (var a in alerts)
        {
            sb.AppendLine($"<tr><td>{a.Timestamp:yyyy-MM-dd HH:mm:ss}</td><td class='{a.Severity}'>{a.Severity}</td><td>{a.EpistemicTag}</td><td>{Enc(a.Module)}</td><td><strong>{Enc(a.Title)}</strong><br/>{Enc(a.Reason)}</td><td>{Enc(a.RecommendedAction)}</td></tr>");
        }
        sb.AppendLine("</table></div>");

        sb.AppendLine("<div class='card'><h2>User-Approved Action Audit Log</h2><table><tr><th>Time (UTC)</th><th>Action</th><th>Target</th><th>Outcome</th><th>Details</th></tr>");
        foreach (var log in auditLogs.Take(100))
        {
            sb.AppendLine($"<tr><td>{log.Timestamp:yyyy-MM-dd HH:mm:ss}</td><td>{Enc(log.ActionType)}</td><td>{Enc(log.Target)}</td><td>{Enc(log.Outcome)}</td><td>{Enc(log.Details)}</td></tr>");
        }
        sb.AppendLine("</table></div>");
        sb.AppendLine("<p class='note'>Important Disclosure: NETSHIELD PRO distinguishes directly observed OS facts (ConfirmedObservation) from baseline deviations (SuspiciousIndicator) and contextual possibilities (UnverifiedPossibility). It is not antivirus software, does not inspect encrypted HTTPS payloads, and cannot prove ISP surveillance or guarantee anonymity.</p></body></html>");

        await File.WriteAllTextAsync(filePath, sb.ToString(), Encoding.UTF8);
    }

    private static string Csv(string value) =>
        "\"" + value.Replace("\"", "\"\"").Replace("\r", " ").Replace("\n", " ") + "\"";

    private static string Enc(string value) => WebUtility.HtmlEncode(value);
}
