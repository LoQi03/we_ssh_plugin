using System.Net;

namespace WeSshPlugin;

/// <summary>Credentials for one connection. Exactly one of <see cref="Password"/> and <see cref="PrivateKey"/> is set.</summary>
/// <param name="Password">The password (password / keyboard-interactive authentication).</param>
/// <param name="PrivateKey">The private key text (OpenSSH, PEM or PuTTY format).</param>
/// <param name="Passphrase">The private key's passphrase, if it is encrypted.</param>
internal sealed record SshCredentials(string? Password, string? PrivateKey, string? Passphrase);

/// <summary>Where and how to connect.</summary>
/// <param name="Host">The host name as the user wrote it (for messages only).</param>
/// <param name="Address">The vetted address to connect to: the connection never resolves the name again.</param>
/// <param name="Port">The TCP port.</param>
/// <param name="Username">The user name.</param>
/// <param name="Credentials">The credentials.</param>
/// <param name="ConnectTimeout">Limit for TCP connect + key exchange + authentication.</param>
internal sealed record SshTarget(
    string Host,
    IPAddress Address,
    int Port,
    string Username,
    SshCredentials Credentials,
    TimeSpan ConnectTimeout);

/// <summary>The host key the server presented during key exchange.</summary>
/// <param name="Algorithm">Key algorithm, e.g. <c>ssh-ed25519</c>.</param>
/// <param name="Sha256">SHA256 fingerprint as OpenSSH prints it, without the <c>SHA256:</c> prefix (unpadded base64).</param>
/// <param name="Md5">MD5 fingerprint as colon-separated lowercase hex, without the <c>MD5:</c> prefix.</param>
internal sealed record PresentedHostKey(string Algorithm, string Sha256, string Md5)
{
    /// <summary>Gets the fingerprint in the form <c>ssh-keygen -lf</c> prints and users pin.</summary>
    public string Display => "SHA256:" + this.Sha256;
}

/// <summary>What a finished (or stopped) remote command produced.</summary>
/// <param name="Stdout">Standard output, at most the configured byte limit.</param>
/// <param name="Stderr">Standard error, at most the configured byte limit.</param>
/// <param name="ExitCode">The exit status, or <see langword="null"/> when the server sent none (killed, timed out).</param>
/// <param name="ExitSignal">The signal that ended the command, if any (e.g. <c>KILL</c>).</param>
/// <param name="TimedOut">Whether the command was stopped because it ran past the timeout.</param>
/// <param name="Truncated">Whether stdout or stderr was longer than the limit and was cut.</param>
internal sealed record SshCommandOutcome(
    string Stdout,
    string Stderr,
    int? ExitCode,
    string? ExitSignal,
    bool TimedOut,
    bool Truncated);

/// <summary>Opens SSH connections. The real implementation is <see cref="SshNetConnector"/>; tests use a fake.</summary>
internal interface ISshConnector
{
    /// <summary>Connects and authenticates.</summary>
    /// <param name="target">Where and how to connect.</param>
    /// <param name="verifyHostKey">Called with the server's host key during key exchange; returning false aborts the connection.</param>
    /// <param name="cancellationToken">Cancels the attempt.</param>
    /// <returns>An authenticated session.</returns>
    Task<ISshSession> ConnectAsync(SshTarget target, Func<PresentedHostKey, bool> verifyHostKey, CancellationToken cancellationToken);
}

/// <summary>An authenticated SSH connection.</summary>
internal interface ISshSession : IDisposable
{
    /// <summary>Runs one command (through the user's login shell on the server) and collects its output.</summary>
    /// <param name="command">The command line.</param>
    /// <param name="timeout">How long the command may run before it is killed.</param>
    /// <param name="maxOutputBytes">Per-stream limit for stdout and stderr; anything beyond it is read and dropped.</param>
    /// <param name="cancellationToken">Cancels the run (the remote command is signalled).</param>
    /// <returns>The outcome. A timeout is reported in the outcome, not thrown.</returns>
    Task<SshCommandOutcome> RunAsync(string command, TimeSpan timeout, int maxOutputBytes, CancellationToken cancellationToken);
}

/// <summary>The private key could not be loaded. The message is safe to show (it never contains key material).</summary>
/// <param name="message">The message.</param>
internal sealed class PrivateKeyException(string message) : Exception(message);
