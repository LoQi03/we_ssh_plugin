using System.Text;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace WeSshPlugin;

/// <summary><see cref="ISshConnector"/> on top of SSH.NET.</summary>
internal sealed class SshNetConnector : ISshConnector
{
    /// <inheritdoc/>
    public async Task<ISshSession> ConnectAsync(SshTarget target, Func<PresentedHostKey, bool> verifyHostKey, CancellationToken cancellationToken)
    {
        var disposables = new List<IDisposable>();
        try
        {
            var methods = new List<AuthenticationMethod>();
            if (target.Credentials.PrivateKey is { } keyText)
            {
                var keyFile = LoadKey(keyText, target.Credentials.Passphrase);
                disposables.Add(keyFile);
                methods.Add(new PrivateKeyAuthenticationMethod(target.Username, keyFile));
            }
            else
            {
                var password = target.Credentials.Password ?? string.Empty;
                methods.Add(new PasswordAuthenticationMethod(target.Username, password));

                // Many servers only offer keyboard-interactive for passwords (PAM). Answer password prompts only.
                var interactive = new KeyboardInteractiveAuthenticationMethod(target.Username);
                interactive.AuthenticationPrompt += (_, e) =>
                {
                    foreach (var prompt in e.Prompts)
                    {
                        if (prompt.Request.Contains("password", StringComparison.OrdinalIgnoreCase))
                        {
                            prompt.Response = password;
                        }
                    }
                };
                methods.Add(interactive);
            }

            foreach (var method in methods)
            {
                if (method is IDisposable d)
                {
                    disposables.Add(d);
                }
            }

            // Connect to the vetted address, never to the name: it was resolved and checked once already.
            var info = new ConnectionInfo(target.Address.ToString(), target.Port, target.Username, [.. methods])
            {
                Timeout = target.ConnectTimeout,
            };

            var client = new SshClient(info);
            disposables.Insert(0, client);
            client.HostKeyReceived += (_, e) =>
                e.CanTrust = verifyHostKey(new PresentedHostKey(e.HostKeyName, e.FingerPrintSHA256, e.FingerPrintMD5));

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(target.ConnectTimeout);
            await client.ConnectAsync(timeout.Token).ConfigureAwait(false);
            return new Session(client, disposables);
        }
        catch
        {
            foreach (var d in disposables)
            {
                d.Dispose();
            }

            throw;
        }
    }

    private static PrivateKeyFile LoadKey(string keyText, string? passphrase)
    {
        using var keyStream = new MemoryStream(Encoding.UTF8.GetBytes(keyText));
        try
        {
            return string.IsNullOrEmpty(passphrase) ? new PrivateKeyFile(keyStream) : new PrivateKeyFile(keyStream, passphrase);
        }
        catch (SshPassPhraseNullOrEmptyException)
        {
            throw new PrivateKeyException("The private key is encrypted: set Key Passphrase (from a secret environment variable).");
        }
        catch (Exception ex) when (ex is SshException or ArgumentException or FormatException or InvalidOperationException or NotSupportedException or System.Security.Cryptography.CryptographicException)
        {
            // The inner message is not passed on: parser errors can quote parts of the input.
            throw new PrivateKeyException(
                "The private key could not be read: wrong format or wrong passphrase. Use an OpenSSH (-----BEGIN OPENSSH PRIVATE KEY-----), PEM or PuTTY private key, "
                + $"with its line breaks (or with \\n in place of them). ({ex.GetType().Name})");
        }
    }

    private sealed class Session(SshClient client, List<IDisposable> disposables) : ISshSession
    {
        /// <summary>How long to wait for the output streams to finish after the command ended.</summary>
        private static readonly TimeSpan DrainGrace = TimeSpan.FromSeconds(5);

        public async Task<SshCommandOutcome> RunAsync(string command, TimeSpan timeout, int maxOutputBytes, CancellationToken cancellationToken)
        {
            using var cmd = client.CreateCommand(command, Encoding.UTF8);
            var stdout = new CappedOutput(maxOutputBytes);
            var stderr = new CappedOutput(maxOutputBytes);

            using var timeoutCts = new CancellationTokenSource(timeout);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);

            var execute = cmd.ExecuteAsync(linked.Token);
            var drain = Task.WhenAll(
                Task.Run(() => stdout.DrainAsync(cmd.OutputStream), CancellationToken.None),
                Task.Run(() => stderr.DrainAsync(cmd.ExtendedOutputStream), CancellationToken.None));

            var timedOut = false;
            try
            {
                await execute.ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (timeoutCts.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
            {
                timedOut = true;
            }
            catch (SshOperationTimeoutException)
            {
                timedOut = true;
            }

            await Task.WhenAny(drain, Task.Delay(DrainGrace, CancellationToken.None)).ConfigureAwait(false);

            return new SshCommandOutcome(
                stdout.GetText(),
                stderr.GetText(),
                cmd.ExitStatus,
                cmd.ExitSignal,
                timedOut,
                stdout.Truncated || stderr.Truncated);
        }

        public void Dispose()
        {
            try
            {
                if (client.IsConnected)
                {
                    client.Disconnect();
                }
            }
            catch (Exception)
            {
                // Best effort: the connection is going away anyway.
            }

            foreach (var d in disposables)
            {
                d.Dispose();
            }
        }
    }
}
