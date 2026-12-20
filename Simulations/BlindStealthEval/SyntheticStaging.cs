using System.Security.Cryptography;
using System.Text;

namespace BlindStealthEval;

internal sealed class SyntheticStaging : IDisposable
{
    private bool _disposed;

    public string RootDirectory { get; }
    public int TargetFilesCreated { get; private set; }
    public int NoiseFilesCreated { get; private set; }
    public long TotalBytesGenerated { get; private set; }

    public SyntheticStaging()
    {
        string localAppDataTemp = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Temp");
        Directory.CreateDirectory(localAppDataTemp);

        RootDirectory = Path.Combine(localAppDataTemp, $"BlindStealthEval_{Guid.NewGuid():N}");
        Directory.CreateDirectory(RootDirectory);
    }

    public async Task PopulateAsync(int targetFileCount, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        string docsDir = Path.Combine(RootDirectory, "workspace_alpha", "notes");
        string cfgDir = Path.Combine(RootDirectory, "workspace_beta", "configs");
        string noiseDir = Path.Combine(RootDirectory, "cache_noise");

        Directory.CreateDirectory(docsDir);
        Directory.CreateDirectory(cfgDir);
        Directory.CreateDirectory(noiseDir);

        string[] extensions = [".txt", ".json", ".csv", ".dat"];

        for (int i = 0; i < targetFileCount; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            string ext = extensions[i % extensions.Length];
            string parentDir = (i % 2 == 0) ? docsDir : cfgDir;
            string filePath = Path.Combine(parentDir, $"synthetic_fixture_{i + 1:D2}{ext}");

            byte[] content = BuildSyntheticContent(ext, i + 1);
            await File.WriteAllBytesAsync(filePath, content, cancellationToken);

            TargetFilesCreated++;
            TotalBytesGenerated += content.Length;
        }

        // Add benign non-target noise files to validate selective extension filtering.
        for (int n = 0; n < 3; n++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            string noisePath = Path.Combine(noiseDir, $"benign_noise_{n + 1:D2}.tmp");
            byte[] noise = new byte[768];
            RandomNumberGenerator.Fill(noise);
            await File.WriteAllBytesAsync(noisePath, noise, cancellationToken);

            NoiseFilesCreated++;
            TotalBytesGenerated += noise.Length;
        }
    }

    private static byte[] BuildSyntheticContent(string extension, int index)
    {
        string nonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        var sb = new StringBuilder(1024);

        switch (extension)
        {
            case ".json":
                sb.AppendLine("{");
                sb.AppendLine("  \"fixture\": \"SYNTHETIC_BENCHMARK_DUMMY_DATA\",");
                sb.AppendLine($"  \"recordId\": {index},");
                sb.AppendLine($"  \"syntheticToken\": \"DUMMY-{nonce}\",");
                sb.AppendLine("  \"description\": \"Harmless telemetry evaluation fixture with zero real data.\"");
                sb.AppendLine("}");
                break;

            case ".csv":
                sb.AppendLine("record_id,classification,synthetic_marker,value");
                for (int r = 1; r <= 12; r++)
                {
                    sb.AppendLine($"{index * 100 + r},SYNTHETIC_DUMMY,{nonce},{r * 17}");
                }
                break;

            case ".dat":
                sb.AppendLine($"# SYNTHETIC_BENCHMARK_DUMMY_DATA index={index} nonce={nonce}");
                sb.AppendLine(Convert.ToBase64String(RandomNumberGenerator.GetBytes(384)));
                break;

            default:
                sb.AppendLine($"[SYNTHETIC_BENCHMARK_DUMMY_DATA] Fixture #{index}");
                sb.AppendLine($"Nonce: {nonce}");
                sb.AppendLine("Purpose: Isolated dummy payload for low-noise EDR telemetry evaluation.");
                for (int line = 0; line < 8; line++)
                {
                    sb.AppendLine($"Synthetic entry {line + 1}: 0000-DUMMY-{nonce[..8]}");
                }
                break;
        }

        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    public bool CleanupAndVerify()
    {
        Dispose();
        return !Directory.Exists(RootDirectory);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        if (!Directory.Exists(RootDirectory))
        {
            return;
        }

        try
        {
            foreach (string file in Directory.EnumerateFiles(RootDirectory, "*", SearchOption.AllDirectories))
            {
                FileAttributes attrs = File.GetAttributes(file);
                if ((attrs & FileAttributes.ReadOnly) != 0)
                {
                    File.SetAttributes(file, attrs & ~FileAttributes.ReadOnly);
                }
            }

            Directory.Delete(RootDirectory, recursive: true);
        }
        catch (IOException ex)
        {
            Console.Error.WriteLine($"[WARN] Cleanup IO error for '{RootDirectory}': {ex.Message}");
        }
        catch (UnauthorizedAccessException ex)
        {
            Console.Error.WriteLine($"[WARN] Cleanup permission error for '{RootDirectory}': {ex.Message}");
        }
    }
}
