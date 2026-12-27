using NetShieldPro.Core.Models;

namespace NetShieldPro.Core.Services;

public sealed record SensitivityThresholds
{
    public int ConnectionBurstThreshold { get; init; }
    public int FailureChurnThreshold { get; init; }
    public double BandwidthSpikeMultiplier { get; init; }
    public double MinBandwidthSpikeBytesPerSec { get; init; }
    public bool AlertOnUnknownAppExternal { get; init; }
    public bool AlertOnNewListenerLocalOnly { get; init; }
}

public static class SensitivityConfig
{
    public static SensitivityThresholds For(AlertSensitivity sensitivity) => sensitivity switch
    {
        AlertSensitivity.Low => new SensitivityThresholds
        {
            ConnectionBurstThreshold = 60,
            FailureChurnThreshold = 25,
            BandwidthSpikeMultiplier = 6.0,
            MinBandwidthSpikeBytesPerSec = 5_000_000,
            AlertOnUnknownAppExternal = false,
            AlertOnNewListenerLocalOnly = false
        },
        AlertSensitivity.High => new SensitivityThresholds
        {
            ConnectionBurstThreshold = 15,
            FailureChurnThreshold = 8,
            BandwidthSpikeMultiplier = 2.5,
            MinBandwidthSpikeBytesPerSec = 1_000_000,
            AlertOnUnknownAppExternal = true,
            AlertOnNewListenerLocalOnly = true
        },
        _ => new SensitivityThresholds
        {
            ConnectionBurstThreshold = 30,
            FailureChurnThreshold = 14,
            BandwidthSpikeMultiplier = 4.0,
            MinBandwidthSpikeBytesPerSec = 2_500_000,
            AlertOnUnknownAppExternal = true,
            AlertOnNewListenerLocalOnly = false
        }
    };
}
