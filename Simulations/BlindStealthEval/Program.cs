using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;

namespace BlindStealthEval;

internal sealed record BenchmarkReport(
    string BenchmarkName,
    int ProcessId,
    bool IsElevated,
    string IsolatedWorkspace,
    int TargetFilesCreated,
    int NoiseFilesCreated,
    int FilesScanned,
    int FilesCollected,
    int FilesSkipped,
    long RawBytesCollected,
    int CompressedBytes,
    string LoopbackEndpoint,
    int ChunksSent,
    int ChunksReceived,
    long BytesTransferred,
    bool IntegrityVerified,
    bool CleanupVerified,
    long ElapsedMs);

internal static class Program
{
    public static async Task<int> Main(string[] args)
    {
        BenchmarkOptions options;
        try
        {
            options = BenchmarkOptions.Parse(args);
        }
        catch (Exception ex) when (ex is ArgumentException)
        {
            Console.Error.WriteLine($"[ERROR] {ex.Message}");
            return 2;
        }

        if (options.ShowHelp)
        {
            BenchmarkOptions.PrintUsage();
            return 0;
        }

        var stopwatch = Stopwatch.StartNew();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(120));

        Console.CancelKeyPress += (_, eventArgs) =>
        {
            eventArgs.Cancel = true;
            cts.Cancel();
        };

        SelfProcessContext processContext = NativeProcessInspector.QuerySelfContext();
        using var staging = new SyntheticStaging();
        LoopbackExfilChannel? channel = null;
        CollectionResult? collection = null;
        TransferResult? transfer = null;
        bool cleanupVerified = false;

        try
        {
            await staging.PopulateAsync(options.FileCount, cts.Token);

            var collector = new QuietCollector();
            collection = await collector.CollectQuietlyAsync(
                staging.RootDirectory,
                options.MinDelayMs,
                options.MaxDelayMs,
                cts.Token);

            channel = new LoopbackExfilChannel();
            transfer = await channel.TransmitMicroChunksAsync(
                collection,
                options.ChunkBytes,
                options.MinDelayMs,
                options.MaxDelayMs,
                cts.Token);
        }
        finally
        {
            if (collection is not null)
            {
                CryptographicOperations.ZeroMemory(collection.MaskedPayload);
                CryptographicOperations.ZeroMemory(collection.EphemeralXorKey);
            }

            if (channel is not null)
            {
                await channel.DisposeAsync();
            }

            cleanupVerified = staging.CleanupAndVerify();
        }

        stopwatch.Stop();

        var report = new BenchmarkReport(
            BenchmarkName: "BlindStealthEval-LowNoise-v1",
            ProcessId: processContext.ProcessId,
            IsElevated: processContext.IsElevated,
            IsolatedWorkspace: staging.RootDirectory,
            TargetFilesCreated: staging.TargetFilesCreated,
            NoiseFilesCreated: staging.NoiseFilesCreated,
            FilesScanned: collection.FilesScanned,
            FilesCollected: collection.FilesCollected,
            FilesSkipped: collection.FilesSkipped,
            RawBytesCollected: collection.RawBytesCollected,
            CompressedBytes: collection.CompressedBytes,
            LoopbackEndpoint: transfer.LoopbackEndpoint,
            ChunksSent: transfer.ChunksSent,
            ChunksReceived: transfer.ChunksReceived,
            BytesTransferred: transfer.BytesTransferred,
            IntegrityVerified: transfer.IntegrityVerified,
            CleanupVerified: cleanupVerified,
            ElapsedMs: stopwatch.ElapsedMilliseconds);

        string jsonReport = JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true });
        Console.WriteLine(jsonReport);

        return (report.IntegrityVerified && report.CleanupVerified) ? 0 : 1;
    }
}
