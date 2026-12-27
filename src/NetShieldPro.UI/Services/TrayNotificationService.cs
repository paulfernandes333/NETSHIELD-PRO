using System.Drawing;
using System.Media;
using System.Windows.Forms;
using NetShieldPro.Core.Interfaces;
using NetShieldPro.Core.Models;

namespace NetShieldPro.UI.Services;

/// <summary>
/// Portable system-tray host and Windows desktop notification service (no installer AUMID required).
/// </summary>
public sealed class TrayNotificationService : INotificationService, IDisposable
{
    private readonly NotifyIcon _notifyIcon;

    public event Action? RestoreRequested;
    public event Action? PauseToggleRequested;
    public event Action? ExitRequested;

    public TrayNotificationService()
    {
        _notifyIcon = new NotifyIcon
        {
            Icon = SystemIcons.Shield,
            Text = "NETSHIELD PRO — Real-Time Security Monitor",
            Visible = true
        };

        var menu = new ContextMenuStrip();
        menu.Items.Add("Open Dashboard", null, (_, _) => RestoreRequested?.Invoke());
        menu.Items.Add("Pause / Resume Monitoring", null, (_, _) => PauseToggleRequested?.Invoke());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit NETSHIELD PRO", null, (_, _) => ExitRequested?.Invoke());
        _notifyIcon.ContextMenuStrip = menu;
        _notifyIcon.DoubleClick += (_, _) => RestoreRequested?.Invoke();
    }

    public void ShowAlert(SecurityAlert alert, bool playSound)
    {
        var icon = alert.Severity switch
        {
            AlertSeverity.Critical => ToolTipIcon.Error,
            AlertSeverity.High => ToolTipIcon.Warning,
            AlertSeverity.Medium => ToolTipIcon.Warning,
            _ => ToolTipIcon.Info
        };

        var body = $"{alert.Title}\n[{alert.EpistemicTag}]";
        if (body.Length > 200) body = body[..200] + "…";
        _notifyIcon.ShowBalloonTip(5000, $"NETSHIELD PRO — {alert.Severity}", body, icon);

        if (playSound)
        {
            try
            {
                if (alert.Severity >= AlertSeverity.High) SystemSounds.Hand.Play();
                else SystemSounds.Asterisk.Play();
            }
            catch { }
        }
    }

    public void UpdateTooltip(string text)
    {
        _notifyIcon.Text = text.Length <= 63 ? text : text[..63];
    }

    public void Dispose()
    {
        _notifyIcon.Visible = false;
        _notifyIcon.Dispose();
    }
}
