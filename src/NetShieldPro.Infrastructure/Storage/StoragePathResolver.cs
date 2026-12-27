using NetShieldPro.Core.Models;

namespace NetShieldPro.Infrastructure.Storage;

/// <summary>
/// Resolves portable storage beside the EXE first, falling back to %LOCALAPPDATA%\NetShieldPro\data
/// if the executable directory is read-only (e.g., write-protected USB drive or Program Files).
/// </summary>
public static class StoragePathResolver
{
    public static StorageLocationInfo Resolve(string? preferredBaseDirectory = null, string? fallbackBaseDirectory = null)
    {
        var exeDir = preferredBaseDirectory ?? AppContext.BaseDirectory;
        var primaryDataDir = Path.Combine(exeDir, "data");

        if (TryEnsureWritable(primaryDataDir, out var error))
        {
            var dbPath = Path.Combine(primaryDataDir, "netshield.db");
            return new StorageLocationInfo
            {
                ActiveDataDirectory = primaryDataDir,
                ActiveDatabasePath = dbPath,
                UsedFallback = false,
                DatabaseSizeBytes = File.Exists(dbPath) ? new FileInfo(dbPath).Length : 0
            };
        }

        var localBase = fallbackBaseDirectory ??
                        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var fallbackDataDir = Path.Combine(localBase, "NetShieldPro", "data");
        Directory.CreateDirectory(fallbackDataDir);
        var fallbackDbPath = Path.Combine(fallbackDataDir, "netshield.db");

        return new StorageLocationInfo
        {
            ActiveDataDirectory = fallbackDataDir,
            ActiveDatabasePath = fallbackDbPath,
            UsedFallback = true,
            FallbackReason = $"Portable folder '{primaryDataDir}' is not writable ({error}). Using local fallback.",
            DatabaseSizeBytes = File.Exists(fallbackDbPath) ? new FileInfo(fallbackDbPath).Length : 0
        };
    }

    private static bool TryEnsureWritable(string directory, out string reason)
    {
        try
        {
            Directory.CreateDirectory(directory);
            var probeFile = Path.Combine(directory, $".write_probe_{Guid.NewGuid():N}.tmp");
            File.WriteAllText(probeFile, "ok");
            File.Delete(probeFile);
            reason = string.Empty;
            return true;
        }
        catch (Exception ex)
        {
            reason = ex.Message;
            return false;
        }
    }
}
