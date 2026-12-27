using System.Windows;
using NetShieldPro.Core.Models;

namespace NetShieldPro.UI.Dialogs;

public partial class ActionConfirmDialog : Window
{
    public bool Approved { get; private set; }

    public ActionConfirmDialog(ActionRequest request, bool isAdministrator)
    {
        InitializeComponent();
        TitleText.Text = request.DisplayTitle;
        TargetText.Text = request.Target;
        CommandText.Text = request.CommandPreview;
        RiskText.Text = request.RiskNotice;

        var reqs = new List<string>();
        if (request.RequiresAdministrator && !isAdministrator)
            reqs.Add("⚠ Requires Administrator privileges (currently running as Standard User).");
        if (request.RequiresReboot)
            reqs.Add("⚠ A Windows restart will be required to complete this change.");

        if (reqs.Count > 0)
        {
            RequirementsText.Text = string.Join("\n", reqs);
            RequirementsText.Visibility = Visibility.Visible;
        }
    }

    private void AckCheck_Changed(object sender, RoutedEventArgs e)
    {
        ApproveBtn.IsEnabled = AckCheck.IsChecked == true;
    }

    private void Approve_Click(object sender, RoutedEventArgs e)
    {
        Approved = true;
        DialogResult = true;
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        Approved = false;
        DialogResult = false;
    }
}
