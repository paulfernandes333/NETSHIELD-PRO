using System.Windows;
using NetShieldPro.Application;
using NetShieldPro.Core.Interfaces;
using NetShieldPro.Core.Models;
using NetShieldPro.Core.Services;
using NetShieldPro.Infrastructure.Collectors;

namespace NetShieldPro.UI.Dialogs;

public partial class ProcessInspectorDialog : Window
{
    private readonly ProcessInspectionDetails _details;
    private readonly ResponseGuard _responseGuard;
    private readonly IExternalIntelligenceClient _intelClient;
    private readonly AppSettings _settings;

    public ProcessInspectorDialog(
        ProcessInspectionDetails details,
        ResponseGuard responseGuard,
        IExternalIntelligenceClient intelClient,
        AppSettings settings)
    {
        InitializeComponent();
        _details = details;
        _responseGuard = responseGuard;
        _intelClient = intelClient;
        _settings = settings;

        HeaderText.Text = $"{details.ProcessName} (PID {details.ProcessId})";
        SubHeaderText.Text = details.IsCriticalSystemProcess
            ? "Protected Windows/Security Process — termination blocked by safety policy."
            : details.IsProtectedProcess
                ? "Elevated or exited process — some metadata may require Administrator."
                : "Observed running process metadata.";

        PathText.Text = details.ExecutablePath ?? "(Unavailable — requires Administrator or system process)";
        HashText.Text = details.Sha256Hash ?? "(Unavailable)";
        SigText.Text = string.IsNullOrEmpty(details.Publisher)
            ? details.SignatureStatus
            : $"{details.SignatureStatus} — {details.Publisher}";
        MemText.Text = $"Started: {details.StartTimeUtc?.LocalDateTime.ToString("yyyy-MM-dd HH:mm:ss") ?? "N/A"}  |  Memory: {details.WorkingSetMb:F1} MB";

        SocketsGrid.ItemsSource = details.ActiveConnections;
        DnsList.ItemsSource = details.RecentDnsQueries.Count > 0
            ? details.RecentDnsQueries
            : new[] { "(No per-PID DNS events captured — enable Admin ETW)" };

        KillBtn.IsEnabled = !details.IsCriticalSystemProcess && details.ProcessId > 4;
    }

    private async void LookupIp_Click(object sender, RoutedEventArgs e)
    {
        var selected = SocketsGrid.SelectedItem as ConnectionEntry
                       ?? _details.ActiveConnections.FirstOrDefault(c => c.IsExternal);
        if (selected is null)
        {
            RepText.Text = "No external socket selected.";
            return;
        }

        RepBtn.IsEnabled = false;
        RepText.Text = $"Checking {selected.RemoteAddress}…";
        try
        {
            var res = await _intelClient.LookupReputationAsync(selected.RemoteAddress, _settings.ExternalProviders, CancellationToken.None);
            if (res is null)
            {
                RepText.Text = "Offline mode active (no cached entry). Enable an external reputation provider with consent in Settings to query live verdicts.";
            }
            else
            {
                var cacheTag = res.FromCache ? " [Cached]" : "";
                RepText.Text = $"{res.Provider}{cacheTag} ({res.EpistemicTag}): {res.Summary}";
            }
        }
        finally
        {
            RepBtn.IsEnabled = true;
        }
    }

    private void Copy_Click(object sender, RoutedEventArgs e)
    {
        var summary = $"NETSHIELD PRO Process Inspection\nProcess: {_details.ProcessName} (PID {_details.ProcessId})\nPath: {_details.ExecutablePath}\nSHA-256: {_details.Sha256Hash}\nSignature: {_details.SignatureStatus} ({_details.Publisher})\nActive Sockets: {_details.ActiveConnections.Count}\nExternal IPs: {string.Join(", ", _details.ActiveConnections.Where(c => c.IsExternal).Select(c => $"{c.RemoteAddress}:{c.RemotePort}").Distinct())}";
        System.Windows.Clipboard.SetText(summary);
        System.Windows.MessageBox.Show("IOC summary copied to clipboard.", "NETSHIELD PRO", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private async void Kill_Click(object sender, RoutedEventArgs e)
    {
        var req = SafeActionPolicy.BuildRequest(RepairActionKind.TerminateProcess, $"{_details.ProcessId}:{_details.ProcessName}");
        var dlg = new ActionConfirmDialog(req, WindowsPrivilegeHelper.IsAdministrator()) { Owner = this };
        if (dlg.ShowDialog() != true) return;

        var res = await _responseGuard.ExecuteAsync(req with { IsUserConfirmed = true });
        System.Windows.MessageBox.Show(res.Message, "NETSHIELD PRO", MessageBoxButton.OK,
            res.Success ? MessageBoxImage.Information : MessageBoxImage.Warning);
        if (res.Success) Close();
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Close();
}
