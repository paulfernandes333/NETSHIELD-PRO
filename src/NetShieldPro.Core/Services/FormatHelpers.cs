namespace NetShieldPro.Core.Services;

public static class FormatHelpers
{
    public static string FormatSpeed(double bytesPerSec)
    {
        if (bytesPerSec < 0) bytesPerSec = 0;
        if (bytesPerSec >= 1_000_000_000) return $"{bytesPerSec / 1_000_000_000:F2} GB/s";
        if (bytesPerSec >= 1_000_000) return $"{bytesPerSec / 1_000_000:F2} MB/s";
        if (bytesPerSec >= 1_000) return $"{bytesPerSec / 1_000:F1} KB/s";
        return $"{bytesPerSec:F0} B/s";
    }

    public static string FormatBytes(ulong bytes)
    {
        double v = bytes;
        if (v >= 1_099_511_627_776) return $"{v / 1_099_511_627_776:F2} TB";
        if (v >= 1_073_741_824) return $"{v / 1_073_741_824:F2} GB";
        if (v >= 1_048_576) return $"{v / 1_048_576:F1} MB";
        if (v >= 1_024) return $"{v / 1_024:F1} KB";
        return $"{bytes} B";
    }

    public static string FormatDuration(TimeSpan span)
    {
        if (span.TotalDays >= 1) return $"{(int)span.TotalDays}d {span.Hours}h";
        if (span.TotalHours >= 1) return $"{(int)span.TotalHours}h {span.Minutes}m";
        if (span.TotalMinutes >= 1) return $"{(int)span.TotalMinutes}m {span.Seconds}s";
        return $"{Math.Max(0, (int)span.TotalSeconds)}s";
    }
}
