using System.Windows;
using NetShieldPro.Application;
using NetShieldPro.Infrastructure.Collectors;
using NetShieldPro.Infrastructure.Storage;
using NetShieldPro.UI.Services;

namespace NetShieldPro.UI;

public partial class App : System.Windows.Application
{
    private MonitoringCoordinator? _coordinator;
    private TrayNotificationService? _tray;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        DispatcherUnhandledException += (_, args) =>
        {
            System.Windows.MessageBox.Show(
                $"NETSHIELD PRO caught an unexpected UI error:\n\n{args.Exception.Message}",
                "NETSHIELD PRO",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
            args.Handled = true;
        };

        var storageInfo = StoragePathResolver.Resolve();
        var repository = new SqliteNetworkRepository(storageInfo);
        _tray = new TrayNotificationService();

        var externalClient = new ExternalIntelligenceClient(repository);
        _coordinator = new MonitoringCoordinator(
            new WindowsAdapterTrafficCollector(),
            new WindowsConnectionCollector(),
            new WindowsDnsCollector(),
            new WindowsProxyVpnCollector(),
            new WindowsFirewallCollector(),
            new WindowsLanDiscoveryCollector(),
            new WindowsEtwNetworkMonitor(),
            externalClient,
            repository,
            _tray);

        await _coordinator.InitializeAsync();
        var responseGuard = new ResponseGuard(repository, _coordinator);

        var mainWindow = new MainWindow(_coordinator, repository, responseGuard, externalClient, _tray);
        MainWindow = mainWindow;
        mainWindow.Show();

        await _coordinator.StartAsync();
    }

    protected override async void OnExit(ExitEventArgs e)
    {
        if (_coordinator is not null)
        {
            await _coordinator.StopAsync();
            _coordinator.Dispose();
        }
        _tray?.Dispose();
        base.OnExit(e);
    }
}
