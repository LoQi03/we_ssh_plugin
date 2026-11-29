using System.Text.RegularExpressions;

namespace WeSshPlugin;

/// <summary>
/// Decides whether a server's host key is trusted: it must match one of the pinned fingerprints, unless the
/// user explicitly turned verification off. Pinning is what stops a man in the middle from receiving the
/// password, or the commands and their output.
/// </summary>
internal sealed partial class HostKeyPolicy
{
    private readonly HashSet<string> sha256 = new(StringComparer.Ordinal);
    private readonly HashSet<string> md5 = new(StringComparer.OrdinalIgnoreCase);

    private HostKeyPolicy(bool skipVerification)
    {
        this.SkipVerification = skipVerification;
    }

    /// <summary>Gets a value indicating whether any host key is accepted.</summary>
    public bool SkipVerification { get; }

    /// <summary>Gets how many fingerprints are pinned.</summary>
    public int Count => this.sha256.Count + this.md5.Count;

    [GeneratedRegex(@"^[A-Za-z0-9+/]{43}=?$")]
    private static partial Regex Sha256Regex();

    [GeneratedRegex(@"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){15}$")]
    private static partial Regex Md5Regex();

    /// <summary>
    /// Parses the pinned fingerprints. Accepts one or more of <c>SHA256:base64</c> (what <c>ssh-keygen -lf</c> and
    /// the first-connect prompt of <c>ssh</c> show), bare unpadded base64, <c>MD5:aa:bb:...</c> or <c>aa:bb:...</c>,
    /// separated by new lines, commas, semicolons or spaces. Whole <c>ssh-keygen -lf</c> lines can be pasted:
    /// the bit count, host name and key type in them are ignored.
    /// </summary>
    /// <param name="text">The field value.</param>
    /// <param name="skipVerification">The explicit opt-out switch.</param>
    /// <param name="policy">The policy.</param>
    /// <param name="error">Why the value was refused.</param>
    /// <returns>Whether a usable policy was built.</returns>
    public static bool TryCreate(string? text, bool skipVerification, out HostKeyPolicy? policy, out string? error)
    {
        policy = new HostKeyPolicy(skipVerification);
        error = null;
        if (skipVerification)
        {
            return true;
        }

        foreach (var raw in (text ?? string.Empty).Split([' ', '\t', '\r', '\n', ',', ';'], StringSplitOptions.RemoveEmptyEntries))
        {
            var token = raw.Trim();
            if (token.StartsWith("SHA256:", StringComparison.OrdinalIgnoreCase))
            {
                var value = token[7..];
                if (!Sha256Regex().IsMatch(value))
                {
                    policy = null;
                    error = $"Host key fingerprint '{token}' is not a valid SHA256 fingerprint (expected SHA256: followed by 43 base64 characters).";
                    return false;
                }

                policy.sha256.Add(value.TrimEnd('='));
            }
            else if (token.StartsWith("MD5:", StringComparison.OrdinalIgnoreCase))
            {
                var value = token[4..];
                if (!Md5Regex().IsMatch(value))
                {
                    policy = null;
                    error = $"Host key fingerprint '{token}' is not a valid MD5 fingerprint (expected 16 colon-separated hex bytes).";
                    return false;
                }

                policy.md5.Add(value);
            }
            else if (Md5Regex().IsMatch(token))
            {
                policy.md5.Add(token);
            }
            else if (Sha256Regex().IsMatch(token))
            {
                policy.sha256.Add(token.TrimEnd('='));
            }

            // Anything else (bit count, host name, "(ED25519)", key type) is part of a pasted ssh-keygen line.
        }

        if (policy.Count == 0)
        {
            policy = null;
            error = "Host key fingerprint is required. Get it with `ssh-keyscan -p <port> <host> | ssh-keygen -lf -` "
                + "(check it on the server itself with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`) and paste the "
                + "SHA256:... value. Only if you accept the risk of a man-in-the-middle attack, turn on 'Skip Host Key Verification'.";
            return false;
        }

        return true;
    }

    /// <summary>Checks the presented key.</summary>
    /// <param name="key">The server's key.</param>
    /// <returns>Whether it is trusted.</returns>
    public bool IsTrusted(PresentedHostKey key) =>
        this.SkipVerification
        || this.sha256.Contains(key.Sha256.TrimEnd('='))
        || this.md5.Contains(key.Md5);
}
