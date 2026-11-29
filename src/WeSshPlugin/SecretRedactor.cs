namespace WeSshPlugin;

/// <summary>Replaces known secret values with <c>***</c> in console lines, error messages and command output.</summary>
internal sealed class SecretRedactor
{
    /// <summary>Shorter values are not redacted: replacing every "ab" in the output would make it unreadable.</summary>
    public const int MinLength = 4;

    private readonly List<string> secrets = [];

    /// <summary>Registers a secret value.</summary>
    /// <param name="secret">The value; ignored when shorter than <see cref="MinLength"/>.</param>
    public void Add(string? secret)
    {
        if (secret is null)
        {
            return;
        }

        secret = secret.Trim();
        if (secret.Length >= MinLength && !this.secrets.Contains(secret, StringComparer.Ordinal))
        {
            this.secrets.Add(secret);

            // Longest first, so a secret that contains another one is replaced as a whole.
            this.secrets.Sort((a, b) => b.Length.CompareTo(a.Length));
        }
    }

    /// <summary>Registers a private key: the whole text and every line of its body.</summary>
    /// <param name="key">The key text.</param>
    public void AddPrivateKey(string? key)
    {
        if (string.IsNullOrEmpty(key))
        {
            return;
        }

        this.Add(key);
        foreach (var line in key.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (line.Length >= 16 && !line.StartsWith("-----", StringComparison.Ordinal) && !line.Contains(':', StringComparison.Ordinal))
            {
                this.Add(line);
            }
        }
    }

    /// <summary>Redacts every registered secret in <paramref name="text"/>.</summary>
    /// <param name="text">The text.</param>
    /// <returns>The text with secrets replaced by <c>***</c>.</returns>
    public string Redact(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return string.Empty;
        }

        foreach (var secret in this.secrets)
        {
            text = text.Replace(secret, "***", StringComparison.Ordinal);
        }

        return text;
    }
}
