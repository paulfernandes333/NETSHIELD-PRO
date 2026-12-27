using System.Windows;

namespace NetShieldPro.UI.Dialogs;

public partial class ConsentDialog : Window
{
    public ConsentDialog(string details)
    {
        InitializeComponent();
        DisclosureText.Text = details;
    }

    private void Consent_Click(object sender, RoutedEventArgs e) => DialogResult = true;
    private void Decline_Click(object sender, RoutedEventArgs e) => DialogResult = false;
}
