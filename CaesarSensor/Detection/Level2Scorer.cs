using System;
using CaesarSensor.Models;

namespace CaesarSensor.Detection
{
    internal interface ILevel2Scorer : IDisposable
    {
        bool IsModelLoaded { get; }
        bool IsShadowMode { get; }
        string ModelMetadataSummary { get; }
        Level2Assessment Score(TelemetryEvaluationContext ctx, Level1Assessment l1, RiskSnapshot risk, out float[]? features);
    }

    internal sealed class PassThroughLevel2Scorer : ILevel2Scorer
    {
        public bool IsModelLoaded => false;
        public bool IsShadowMode => true;
        public string ModelMetadataSummary => "none";

        public Level2Assessment Score(TelemetryEvaluationContext ctx, Level1Assessment l1, RiskSnapshot risk, out float[]? features)
        {
            features = l1.Route == Level1Route.GreyZone ? FeatureExtractorV3.Extract(ctx, risk) : null;
            return Level2Assessment.NotExecuted;
        }

        public void Dispose() { }
    }
}
