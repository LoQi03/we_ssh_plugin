using System.Text;

namespace WeSshPlugin;

/// <summary>Reads a stream to its end, keeping at most a fixed number of bytes and dropping the rest.</summary>
internal sealed class CappedOutput
{
    private readonly MemoryStream kept = new();
    private readonly int limit;

    /// <summary>Initializes a new instance of the <see cref="CappedOutput"/> class.</summary>
    /// <param name="limit">The most bytes to keep.</param>
    public CappedOutput(int limit)
    {
        this.limit = limit;
    }

    /// <summary>Gets a value indicating whether bytes were dropped.</summary>
    public bool Truncated { get; private set; }

    /// <summary>Gets the total number of bytes seen.</summary>
    public long TotalBytes { get; private set; }

    /// <summary>
    /// Drains <paramref name="stream"/>. Reading continues past the limit (and discards) so the remote side is
    /// never blocked and nothing piles up in memory.
    /// </summary>
    /// <param name="stream">The stream.</param>
    /// <returns>A task that completes at the end of the stream.</returns>
    public async Task DrainAsync(Stream stream)
    {
        var buffer = new byte[16 * 1024];
        while (true)
        {
            int read;
            try
            {
                read = await stream.ReadAsync(buffer).ConfigureAwait(false);
            }
            catch (ObjectDisposedException)
            {
                return;
            }

            if (read <= 0)
            {
                return;
            }

            this.Append(buffer.AsSpan(0, read));
        }
    }

    /// <summary>Adds bytes.</summary>
    /// <param name="bytes">The bytes.</param>
    public void Append(ReadOnlySpan<byte> bytes)
    {
        lock (this.kept)
        {
            this.TotalBytes += bytes.Length;
            var room = this.limit - (int)this.kept.Length;
            if (bytes.Length > room)
            {
                this.Truncated = true;
                bytes = bytes[..Math.Max(room, 0)];
            }

            this.kept.Write(bytes);
        }
    }

    /// <summary>Decodes what was kept as UTF-8 (a character cut in half at the limit becomes U+FFFD).</summary>
    /// <returns>The text.</returns>
    public string GetText()
    {
        lock (this.kept)
        {
            return Encoding.UTF8.GetString(this.kept.GetBuffer(), 0, (int)this.kept.Length);
        }
    }
}
