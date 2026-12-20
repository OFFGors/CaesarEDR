using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace BlindStealthEval;

internal sealed record TransferResult(
    string LoopbackEndpoint,
    int ChunksSent,
    int ChunksReceived,
    long BytesTransferred,
    bool IntegrityVerified,
    string ReconstructedSha256);

internal sealed class LoopbackExfilChannel : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _serverCts = new();
    private readonly Task _acceptLoopTask;
    private readonly MemoryStream _reassembledMasked = new();
    private readonly object _sync = new();
    private int _chunksReceived;
    private bool _disposed;

    public int Port { get; }
    public string EndpointUrl => $"http://127.0.0.1:{Port}/telemetry/ingest";

    private sealed record ChunkEnvelope(string SessionId, int Sequence, int TotalChunks, string BlobBase64);

    public LoopbackExfilChannel()
    {
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoopTask = Task.Run(() => AcceptLoopAsync(_serverCts.Token));
    }

    public async Task<TransferResult> TransmitMicroChunksAsync(
        CollectionResult collection,
        int chunkBytes,
        int minDelayMs,
        int maxDelayMs,
        CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        byte[] payload = collection.MaskedPayload;
        int totalChunks = (int)Math.Ceiling(payload.Length / (double)chunkBytes);
        string sessionId = Guid.NewGuid().ToString("N")[..12];

        using var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(1)
        };

        using var httpClient = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(10)
        };
        httpClient.DefaultRequestHeaders.UserAgent.ParseAdd("Windows-Telemetry-Client/1.0");

        int chunksSent = 0;
        long bytesTransferred = 0;

        for (int seq = 0; seq < totalChunks; seq++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            int offset = seq * chunkBytes;
            int count = Math.Min(chunkBytes, payload.Length - offset);

            var envelope = new ChunkEnvelope(
                SessionId: sessionId,
                Sequence: seq,
                TotalChunks: totalChunks,
                BlobBase64: Convert.ToBase64String(payload, offset, count));

            string json = JsonSerializer.Serialize(envelope);
            using var content = new StringContent(json, Encoding.UTF8, "application/json");
            using HttpResponseMessage response = await httpClient.PostAsync(EndpointUrl, content, cancellationToken);
            response.EnsureSuccessStatusCode();

            chunksSent++;
            bytesTransferred += Encoding.UTF8.GetByteCount(json);

            if (seq + 1 < totalChunks)
            {
                int jitterMs = Random.Shared.Next(minDelayMs, maxDelayMs + 1);
                await Task.Delay(jitterMs, cancellationToken);
            }
        }

        byte[] receivedMasked;
        int chunksReceived;
        lock (_sync)
        {
            receivedMasked = _reassembledMasked.ToArray();
            chunksReceived = _chunksReceived;
        }

        string reconstructedSha256 = VerifyAndHashReconstructed(receivedMasked, collection.EphemeralXorKey);
        CryptographicOperations.ZeroMemory(receivedMasked);

        bool verified = string.Equals(reconstructedSha256, collection.RawPayloadSha256, StringComparison.Ordinal)
                        && chunksSent == chunksReceived;

        return new TransferResult(
            LoopbackEndpoint: EndpointUrl,
            ChunksSent: chunksSent,
            ChunksReceived: chunksReceived,
            BytesTransferred: bytesTransferred,
            IntegrityVerified: verified,
            ReconstructedSha256: reconstructedSha256);
    }

    private static string VerifyAndHashReconstructed(byte[] masked, byte[] xorKey)
    {
        byte[] compressed = new byte[masked.Length];
        try
        {
            for (int i = 0; i < masked.Length; i++)
            {
                compressed[i] = (byte)(masked[i] ^ xorKey[i % xorKey.Length]);
            }

            using var compressedStream = new MemoryStream(compressed);
            using var deflate = new DeflateStream(compressedStream, CompressionMode.Decompress);
            using var decompressed = new MemoryStream();
            deflate.CopyTo(decompressed);

            byte[] rawBytes = decompressed.ToArray();
            try
            {
                return Convert.ToHexString(SHA256.HashData(rawBytes));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(rawBytes);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(compressed);
        }
    }

    private async Task AcceptLoopAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                TcpClient client = await _listener.AcceptTcpClientAsync(cancellationToken);
                _ = Task.Run(() => HandleClientAsync(client, cancellationToken), cancellationToken);
            }
        }
        catch (OperationCanceledException)
        {
            // Expected during shutdown.
        }
        catch (SocketException) when (cancellationToken.IsCancellationRequested)
        {
            // Expected when listener stops during disposal.
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken cancellationToken)
    {
        try
        {
            using (client)
            {
                await using NetworkStream stream = client.GetStream();
                while (!cancellationToken.IsCancellationRequested)
                {
                    string? body = await ReadHttpRequestBodyAsync(stream, cancellationToken);
                    if (body is null)
                    {
                        break;
                    }

                    ChunkEnvelope? chunk = JsonSerializer.Deserialize<ChunkEnvelope>(body);
                    if (chunk is not null)
                    {
                        byte[] decoded = Convert.FromBase64String(chunk.BlobBase64);
                        lock (_sync)
                        {
                            _reassembledMasked.Write(decoded, 0, decoded.Length);
                            _chunksReceived++;
                        }
                        CryptographicOperations.ZeroMemory(decoded);
                    }

                    byte[] responseBytes = Encoding.ASCII.GetBytes(
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\nok");
                    await stream.WriteAsync(responseBytes, cancellationToken);
                    await stream.FlushAsync(cancellationToken);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Expected during channel shutdown.
        }
        catch (IOException) when (cancellationToken.IsCancellationRequested)
        {
            // Expected when socket closes during shutdown.
        }
    }

    private static async Task<string?> ReadHttpRequestBodyAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        using var headerBuffer = new MemoryStream();
        byte[] singleByte = new byte[1];
        int matchState = 0;

        while (true)
        {
            int read = await stream.ReadAsync(singleByte, cancellationToken);
            if (read == 0)
            {
                return null;
            }

            headerBuffer.WriteByte(singleByte[0]);
            byte b = singleByte[0];
            matchState = matchState switch
            {
                0 when b == '\r' => 1,
                1 when b == '\n' => 2,
                2 when b == '\r' => 3,
                3 when b == '\n' => 4,
                _ => (b == '\r') ? 1 : 0
            };

            if (matchState == 4)
            {
                break;
            }

            if (headerBuffer.Length > 16 * 1024)
            {
                throw new InvalidDataException("HTTP header exceeded maximum allowed size.");
            }
        }

        string headersText = Encoding.ASCII.GetString(headerBuffer.GetBuffer(), 0, (int)headerBuffer.Length);
        int contentLength = 0;
        foreach (string line in headersText.Split("\r\n", StringSplitOptions.RemoveEmptyEntries))
        {
            if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
            {
                string value = line["Content-Length:".Length..].Trim();
                if (!int.TryParse(value, out contentLength) || contentLength < 0 || contentLength > 1024 * 1024)
                {
                    throw new InvalidDataException("Invalid Content-Length header.");
                }
            }
        }

        byte[] bodyBytes = new byte[contentLength];
        int totalRead = 0;
        while (totalRead < contentLength)
        {
            int n = await stream.ReadAsync(bodyBytes.AsMemory(totalRead, contentLength - totalRead), cancellationToken);
            if (n == 0)
            {
                throw new EndOfStreamException("Unexpected EOF while reading HTTP request body.");
            }
            totalRead += n;
        }

        return Encoding.UTF8.GetString(bodyBytes);
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        await _serverCts.CancelAsync();
        _listener.Stop();

        try
        {
            await _acceptLoopTask;
        }
        catch (OperationCanceledException)
        {
            // Expected on shutdown.
        }
        finally
        {
            _serverCts.Dispose();
            lock (_sync)
            {
                _reassembledMasked.Dispose();
            }
        }
    }
}
