using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NetShieldPro.Core.Interfaces;
using NetShieldPro.Core.Models;
using NetShieldPro.Core.Services;

namespace NetShieldPro.Infrastructure.Collectors;

public sealed class WindowsConnectionCollector : IConnectionCollector
{
    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;
    private const int UDP_TABLE_OWNER_PID = 1;

    private readonly Dictionary<int, (DateTime StartTimeUtc, string Name, string? Path, string SigStatus, string? Publisher, DateTimeOffset CachedAt)> _procCache = new();
    private readonly TimeSpan _cacheTtl = TimeSpan.FromMinutes(3);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int dwOutBufLen, bool sort, int ipVersion, int tblClass, uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(IntPtr pUdpTable, ref int dwOutBufLen, bool sort, int ipVersion, int tblClass, uint reserved);

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint state;
        public uint localAddr;
        public uint localPort;
        public uint remoteAddr;
        public uint remotePort;
        public int owningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] localAddr;
        public uint localScopeId;
        public uint localPort;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] remoteAddr;
        public uint remoteScopeId;
        public uint remotePort;
        public uint state;
        public int owningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_UDPROW_OWNER_PID
    {
        public uint localAddr;
        public uint localPort;
        public int owningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_UDP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] localAddr;
        public uint localScopeId;
        public uint localPort;
        public int owningPid;
    }

    public List<ConnectionEntry> Collect()
    {
        var list = new List<ConnectionEntry>(256);
        CollectTcp4(list);
        CollectTcp6(list);
        CollectUdp4(list);
        CollectUdp6(list);
        CleanupCache();
        return list;
    }

    private void CollectTcp4(List<ConnectionEntry> list)
    {
        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, true, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if (size <= 0) return;

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buffer, ref size, true, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != 0)
                return;

            int count = Marshal.ReadInt32(buffer);
            var rowPtr = IntPtr.Add(buffer, 4);
            int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();

            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                rowPtr = IntPtr.Add(rowPtr, rowSize);
                var meta = GetProcessMeta(row.owningPid);
                list.Add(new ConnectionEntry
                {
                    Protocol = "TCP",
                    AddressFamily = "IPv4",
                    LocalAddress = new IPAddress(row.localAddr).ToString(),
                    LocalPort = DecodePort(row.localPort),
                    RemoteAddress = new IPAddress(row.remoteAddr).ToString(),
                    RemotePort = DecodePort(row.remotePort),
                    State = TcpStateName(row.state),
                    ProcessId = row.owningPid,
                    ProcessName = meta.Name,
                    ExecutablePath = meta.Path,
                    SignatureStatus = meta.SigStatus,
                    Publisher = meta.Publisher
                });
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private void CollectTcp6(List<ConnectionEntry> list)
    {
        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, true, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
        if (size <= 0) return;

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buffer, ref size, true, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0) != 0)
                return;

            int count = Marshal.ReadInt32(buffer);
            var rowPtr = IntPtr.Add(buffer, 4);
            int rowSize = Marshal.SizeOf<MIB_TCP6ROW_OWNER_PID>();

            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MIB_TCP6ROW_OWNER_PID>(rowPtr);
                rowPtr = IntPtr.Add(rowPtr, rowSize);
                var meta = GetProcessMeta(row.owningPid);
                list.Add(new ConnectionEntry
                {
                    Protocol = "TCP",
                    AddressFamily = "IPv6",
                    LocalAddress = new IPAddress(row.localAddr).ToString(),
                    LocalPort = DecodePort(row.localPort),
                    RemoteAddress = new IPAddress(row.remoteAddr).ToString(),
                    RemotePort = DecodePort(row.remotePort),
                    State = TcpStateName(row.state),
                    ProcessId = row.owningPid,
                    ProcessName = meta.Name,
                    ExecutablePath = meta.Path,
                    SignatureStatus = meta.SigStatus,
                    Publisher = meta.Publisher
                });
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private void CollectUdp4(List<ConnectionEntry> list)
    {
        int size = 0;
        GetExtendedUdpTable(IntPtr.Zero, ref size, true, AF_INET, UDP_TABLE_OWNER_PID, 0);
        if (size <= 0) return;

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedUdpTable(buffer, ref size, true, AF_INET, UDP_TABLE_OWNER_PID, 0) != 0)
                return;

            int count = Marshal.ReadInt32(buffer);
            var rowPtr = IntPtr.Add(buffer, 4);
            int rowSize = Marshal.SizeOf<MIB_UDPROW_OWNER_PID>();

            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MIB_UDPROW_OWNER_PID>(rowPtr);
                rowPtr = IntPtr.Add(rowPtr, rowSize);
                var meta = GetProcessMeta(row.owningPid);
                list.Add(new ConnectionEntry
                {
                    Protocol = "UDP",
                    AddressFamily = "IPv4",
                    LocalAddress = new IPAddress(row.localAddr).ToString(),
                    LocalPort = DecodePort(row.localPort),
                    RemoteAddress = "*",
                    RemotePort = 0,
                    State = "UDP",
                    ProcessId = row.owningPid,
                    ProcessName = meta.Name,
                    ExecutablePath = meta.Path,
                    SignatureStatus = meta.SigStatus,
                    Publisher = meta.Publisher
                });
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private void CollectUdp6(List<ConnectionEntry> list)
    {
        int size = 0;
        GetExtendedUdpTable(IntPtr.Zero, ref size, true, AF_INET6, UDP_TABLE_OWNER_PID, 0);
        if (size <= 0) return;

        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedUdpTable(buffer, ref size, true, AF_INET6, UDP_TABLE_OWNER_PID, 0) != 0)
                return;

            int count = Marshal.ReadInt32(buffer);
            var rowPtr = IntPtr.Add(buffer, 4);
            int rowSize = Marshal.SizeOf<MIB_UDP6ROW_OWNER_PID>();

            for (int i = 0; i < count; i++)
            {
                var row = Marshal.PtrToStructure<MIB_UDP6ROW_OWNER_PID>(rowPtr);
                rowPtr = IntPtr.Add(rowPtr, rowSize);
                var meta = GetProcessMeta(row.owningPid);
                list.Add(new ConnectionEntry
                {
                    Protocol = "UDP",
                    AddressFamily = "IPv6",
                    LocalAddress = new IPAddress(row.localAddr).ToString(),
                    LocalPort = DecodePort(row.localPort),
                    RemoteAddress = "*",
                    RemotePort = 0,
                    State = "UDP",
                    ProcessId = row.owningPid,
                    ProcessName = meta.Name,
                    ExecutablePath = meta.Path,
                    SignatureStatus = meta.SigStatus,
                    Publisher = meta.Publisher
                });
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    public ProcessInspectionDetails InspectProcess(
        int pid,
        IReadOnlyList<ConnectionEntry> allConnections,
        IReadOnlyList<DnsQueryEntry> recentDns)
    {
        var meta = GetProcessMeta(pid, forceRefresh: true);
        string? sha256 = null;
        DateTimeOffset? startTime = null;
        double wsMb = 0;
        bool isProtected = false;

        try
        {
            using var proc = Process.GetProcessById(pid);
            wsMb = Math.Round(proc.WorkingSet64 / 1_048_576.0, 1);
            try { startTime = proc.StartTime.ToUniversalTime(); } catch { isProtected = true; }
        }
        catch { isProtected = pid > 4; }

        if (!string.IsNullOrEmpty(meta.Path) && File.Exists(meta.Path))
        {
            try
            {
                using var stream = File.OpenRead(meta.Path);
                if (stream.Length <= 150_000_000) // Skip hashing huge binaries >150 MB
                    sha256 = Convert.ToHexString(SHA256.HashData(stream));
            }
            catch { /* Access denied or locked */ }
        }

        return new ProcessInspectionDetails
        {
            ProcessId = pid,
            ProcessName = meta.Name,
            ExecutablePath = meta.Path,
            Sha256Hash = sha256,
            SignatureStatus = meta.SigStatus,
            Publisher = meta.Publisher,
            StartTimeUtc = startTime,
            WorkingSetMb = wsMb,
            ActiveConnections = allConnections.Where(c => c.ProcessId == pid).ToList(),
            RecentDnsQueries = recentDns.Where(d => d.ProcessId == pid).Select(d => $"{d.Domain} ({d.RecordType})").Distinct().Take(25).ToList(),
            IsProtectedProcess = isProtected,
            IsCriticalSystemProcess = SafeActionPolicy.IsCriticalSystemProcess(meta.Name, pid)
        };
    }

    private (DateTime StartTimeUtc, string Name, string? Path, string SigStatus, string? Publisher, DateTimeOffset CachedAt) GetProcessMeta(int pid, bool forceRefresh = false)
    {
        if (pid == 0) return (DateTime.MinValue, "Idle", null, "System", "Microsoft Corporation", DateTimeOffset.UtcNow);
        if (pid == 4) return (DateTime.MinValue, "System", null, "System", "Microsoft Corporation", DateTimeOffset.UtcNow);

        var now = DateTimeOffset.UtcNow;
        if (!forceRefresh && _procCache.TryGetValue(pid, out var cached))
        {
            // Shorter TTL for unsigned/unknown processes reduces PID-reuse window
            var effectiveTtl = cached.SigStatus is "Signed" or "System" ? _cacheTtl : TimeSpan.FromSeconds(15);
            if ((now - cached.CachedAt) < effectiveTtl)
                return cached;
        }

        string name = $"PID {pid}";
        string? path = null;
        string sigStatus = "Unknown";
        string? publisher = null;
        DateTime startUtc = DateTime.MinValue;

        try
        {
            using var proc = Process.GetProcessById(pid);
            name = proc.ProcessName;
            try { startUtc = proc.StartTime.ToUniversalTime(); } catch { }
            try { path = proc.MainModule?.FileName; } catch { }
        }
        catch
        {
            // Process exited or access denied
        }

        if (!string.IsNullOrEmpty(path) && File.Exists(path))
        {
            (sigStatus, publisher) = CheckAuthenticodeLight(path);
        }

        var entry = (startUtc, name, path, sigStatus, publisher, now);
        _procCache[pid] = entry;
        return entry;
    }

    private static (string Status, string? Publisher) CheckAuthenticodeLight(string filePath)
    {
        try
        {
#pragma warning disable SYSLIB0057 // Lightweight embedded cert check without slow network CRL fetch
            using var cert = X509Certificate.CreateFromSignedFile(filePath);
#pragma warning restore SYSLIB0057
            using var cert2 = new X509Certificate2(cert);
            var subject = cert2.GetNameInfo(X509NameType.SimpleName, false);
            bool validDate = DateTime.UtcNow >= cert2.NotBefore.ToUniversalTime() && DateTime.UtcNow <= cert2.NotAfter.ToUniversalTime();
            return (validDate ? "Signed" : "ExpiredCert", subject);
        }
        catch (CryptographicException)
        {
            return ("Unsigned", null);
        }
        catch
        {
            return ("Unknown", null);
        }
    }

    private void CleanupCache()
    {
        if (_procCache.Count < 400) return;
        var cutoff = DateTimeOffset.UtcNow - _cacheTtl;
        foreach (var k in _procCache.Where(kv => kv.Value.CachedAt < cutoff).Select(kv => kv.Key).ToList())
            _procCache.Remove(k);
    }

    private static int DecodePort(uint rawPort) =>
        (int)(((rawPort & 0xFF) << 8) | ((rawPort & 0xFF00) >> 8));

    private static string TcpStateName(uint state) => state switch
    {
        1 => "Closed",
        2 => "Listen",
        3 => "SynSent",
        4 => "SynReceived",
        5 => "Established",
        6 => "FinWait1",
        7 => "FinWait2",
        8 => "CloseWait",
        9 => "Closing",
        10 => "LastAck",
        11 => "TimeWait",
        12 => "DeleteTcb",
        _ => $"State({state})"
    };
}
