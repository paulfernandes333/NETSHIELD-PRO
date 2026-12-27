using System.Globalization;
using System.Windows;
using System.Windows.Media;
using Brushes = System.Windows.Media.Brushes;
using Color = System.Windows.Media.Color;
using FontFamily = System.Windows.Media.FontFamily;
using Pen = System.Windows.Media.Pen;
using Point = System.Windows.Point;
using Size = System.Windows.Size;

namespace NetShieldPro.UI.Controls;

/// <summary>
/// Circular arc gauge displaying the transparent 0-100 Security Score.
/// </summary>
public sealed class ScoreRingControl : FrameworkElement
{
    private int _score = 100;
    private string _rating = "Strong";
    private static readonly Typeface ScoreFont = new(new FontFamily("Segoe UI"), FontStyles.Normal, FontWeights.Bold, FontStretches.Normal);
    private static readonly Typeface SubFont = new(new FontFamily("Segoe UI"), FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal);

    public void Update(int score, string rating)
    {
        _score = Math.Clamp(score, 0, 100);
        _rating = rating;
        InvalidateVisual();
    }

    protected override void OnRender(DrawingContext dc)
    {
        base.OnRender(dc);
        double size = Math.Min(ActualWidth, ActualHeight);
        if (size < 40) return;

        double cx = ActualWidth / 2;
        double cy = ActualHeight / 2;
        double radius = size / 2 - 12;
        const double stroke = 10;

        var trackPen = new Pen(new SolidColorBrush(Color.FromRgb(30, 41, 59)), stroke);
        dc.DrawEllipse(null, trackPen, new Point(cx, cy), radius, radius);

        Color arcColor = _score switch
        {
            >= 85 => Color.FromRgb(16, 185, 129),
            >= 65 => Color.FromRgb(56, 189, 248),
            >= 40 => Color.FromRgb(245, 158, 11),
            _ => Color.FromRgb(239, 68, 68)
        };

        var arcPen = new Pen(new SolidColorBrush(arcColor), stroke)
        {
            StartLineCap = PenLineCap.Round,
            EndLineCap = PenLineCap.Round
        };

        double sweepAngle = _score / 100.0 * 359.9;
        double startRad = -Math.PI / 2;
        double endRad = startRad + sweepAngle * Math.PI / 180.0;

        var startPt = new Point(cx + radius * Math.Cos(startRad), cy + radius * Math.Sin(startRad));
        var endPt = new Point(cx + radius * Math.Cos(endRad), cy + radius * Math.Sin(endRad));

        var geo = new StreamGeometry();
        using (var ctx = geo.Open())
        {
            ctx.BeginFigure(startPt, false, false);
            ctx.ArcTo(endPt, new Size(radius, radius), 0, sweepAngle > 180, SweepDirection.Clockwise, true, false);
        }
        geo.Freeze();
        dc.DrawGeometry(null, arcPen, geo);

        double dpi = VisualTreeHelper.GetDpi(this).PixelsPerDip;
        var scoreText = new FormattedText(_score.ToString(), CultureInfo.InvariantCulture,
            System.Windows.FlowDirection.LeftToRight, ScoreFont, 32, Brushes.White, dpi);
        dc.DrawText(scoreText, new Point(cx - scoreText.Width / 2, cy - scoreText.Height / 2 - 6));

        var ratingText = new FormattedText(_rating.ToUpperInvariant(), CultureInfo.InvariantCulture,
            System.Windows.FlowDirection.LeftToRight, SubFont, 10, new SolidColorBrush(arcColor), dpi);
        dc.DrawText(ratingText, new Point(cx - ratingText.Width / 2, cy + 16));
    }
}
