namespace BlindStealthEval;

internal sealed record BenchmarkOptions(
    int MinDelayMs,
    int MaxDelayMs,
    int ChunkBytes,
    int FileCount,
    bool ShowHelp)
{
    public static BenchmarkOptions Parse(string[] args)
    {
        int minDelayMs = 110;
        int maxDelayMs = 240;
        int chunkBytes = 512;
        int fileCount = 8;
        bool showHelp = false;

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            switch (arg)
            {
                case "--help":
                case "-h":
                    showHelp = true;
                    break;
                case "--min-delay-ms" when i + 1 < args.Length:
                    minDelayMs = ParseBoundedInt(args[++i], 10, 5000, "--min-delay-ms");
                    break;
                case "--max-delay-ms" when i + 1 < args.Length:
                    maxDelayMs = ParseBoundedInt(args[++i], 10, 5000, "--max-delay-ms");
                    break;
                case "--chunk-bytes" when i + 1 < args.Length:
                    chunkBytes = ParseBoundedInt(args[++i], 128, 4096, "--chunk-bytes");
                    break;
                case "--file-count" when i + 1 < args.Length:
                    fileCount = ParseBoundedInt(args[++i], 2, 32, "--file-count");
                    break;
                default:
                    throw new ArgumentException($"Unknown or incomplete argument: '{arg}'. Use --help for usage.");
            }
        }

        if (maxDelayMs < minDelayMs)
        {
            maxDelayMs = minDelayMs;
        }

        return new BenchmarkOptions(minDelayMs, maxDelayMs, chunkBytes, fileCount, showHelp);
    }

    private static int ParseBoundedInt(string raw, int min, int max, string flag)
    {
        if (!int.TryParse(raw, out int value) || value < min || value > max)
        {
            throw new ArgumentOutOfRangeException(flag, $"Flag {flag} expects an integer between {min} and {max}.");
        }

        return value;
    }

    public static void PrintUsage()
    {
        Console.WriteLine("BlindStealthEval - Benign Low-Noise Collection & Loopback Telemetry Benchmark");
        Console.WriteLine("Usage: BlindStealthEval [options]");
        Console.WriteLine("  --min-delay-ms <10..5000>   Minimum jitter delay between operations (default: 110)");
        Console.WriteLine("  --max-delay-ms <10..5000>   Maximum jitter delay between operations (default: 240)");
        Console.WriteLine("  --chunk-bytes <128..4096>   Micro-chunk size for loopback transfer (default: 512)");
        Console.WriteLine("  --file-count <2..32>        Number of synthetic target files to stage (default: 8)");
        Console.WriteLine("  -h, --help                  Show this help message");
    }
}
