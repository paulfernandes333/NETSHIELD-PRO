using System.Security.Cryptography;
using System.Text;

namespace NetShieldPro.Infrastructure.Storage;

/// <summary>
/// Encrypts optional external provider API keys using Windows DPAPI (CurrentUser scope).
/// Note: DPAPI blobs are tied to the current Windows user/machine; moving a portable USB drive
/// to a different PC requires re-entering the API key.
/// </summary>
public static class SecretProtector
{
    private const string DpapiPrefix = "dpapi:";
    private const string PlainPrefix = "plain:";

    public static string Protect(string? plainText, bool useDpapi)
    {
        if (string.IsNullOrEmpty(plainText))
            return string.Empty;

        var bytes = Encoding.UTF8.GetBytes(plainText);
        if (useDpapi && OperatingSystem.IsWindows())
        {
            var encrypted = ProtectedData.Protect(bytes, null, DataProtectionScope.CurrentUser);
            return DpapiPrefix + Convert.ToBase64String(encrypted);
        }

        return PlainPrefix + Convert.ToBase64String(bytes);
    }

    public static string Unprotect(string? stored)
    {
        if (string.IsNullOrEmpty(stored))
            return string.Empty;

        try
        {
            if (stored.StartsWith(DpapiPrefix, StringComparison.Ordinal) && OperatingSystem.IsWindows())
            {
                var encrypted = Convert.FromBase64String(stored[DpapiPrefix.Length..]);
                var bytes = ProtectedData.Unprotect(encrypted, null, DataProtectionScope.CurrentUser);
                return Encoding.UTF8.GetString(bytes);
            }

            if (stored.StartsWith(PlainPrefix, StringComparison.Ordinal))
            {
                var bytes = Convert.FromBase64String(stored[PlainPrefix.Length..]);
                return Encoding.UTF8.GetString(bytes);
            }
        }
        catch
        {
            // Different user/machine profile when moved via USB — caller treats empty as needing re-entry.
            return string.Empty;
        }

        return stored;
    }
}
