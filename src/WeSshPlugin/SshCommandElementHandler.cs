using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Renci.SshNet.Common;
using WorkflowEngine.Abstraction.Attributes;
using WorkflowEngine.Abstraction.Elements;

namespace WeSshPlugin;

/// <summary>
/// "SSH Command" workflow element: connects to a server over SSH, verifies its host key against a pinned
/// fingerprint, authenticates with a password or a private key (both normally taken from secret tenant
/// environment variables, e.g. <c>{{env.SshPrivateKey}}</c>), runs one command and returns its output and exit code.
/// </summary>
[RegisterDI(typeof(IWorkflowElementHandler))]
public sealed class SshCommandElementHandler : IWorkflowElementHandler
{
    /// <summary>The element type key saved in workflows. Never change it: saved workflows refer to it.</summary>
    public const string ElementType = "ssh-run-command";

    /// <summary>Longest command line accepted (after placeholders are filled in).</summary>
    internal const int MaxCommandLength = 64 * 1024;

    internal const string AuthPassword = "password";
    internal const string AuthPrivateKey = "privateKey";
    internal const string PlaceholdersQuoted = "quoted";
    internal const string PlaceholdersRaw = "raw";

    private readonly ISshConnector connector;
    private readonly Func<string, CancellationToken, Task<IPAddress[]>> resolve;

    /// <summary>Initializes a new instance of the <see cref="SshCommandElementHandler"/> class.</summary>
    public SshCommandElementHandler()
        : this(new SshNetConnector(), (host, ct) => Dns.GetHostAddressesAsync(host, ct))
    {
    }

    /// <summary>Initializes a new instance of the <see cref="SshCommandElementHandler"/> class (tests).</summary>
    /// <param name="connector">Opens connections.</param>
    /// <param name="resolve">Resolves host names.</param>
    internal SshCommandElementHandler(ISshConnector connector, Func<string, CancellationToken, Task<IPAddress[]>> resolve)
    {
        this.connector = connector;
        this.resolve = resolve;
    }

    /// <inheritdoc/>
    public string Type => ElementType;

    /// <inheritdoc/>
    public WorkflowElementMetadata Metadata => new(
        Category: "action",
        Label: "SSH Command",
        Icon: "terminal",
        Description: "Run a command on a server over SSH. Pin the server's host key fingerprint and keep the password or private key in a secret environment variable.",
        Fields:
        [
            new ElementFieldSchema("host", "Host", ElementFieldKind.Text, Required: true),
            new ElementFieldSchema("port", "Port", ElementFieldKind.Number, Default: 22),
            new ElementFieldSchema("username", "Username", ElementFieldKind.Text, Required: true),
            new ElementFieldSchema("authMethod", "Authentication", ElementFieldKind.Select, Options: [AuthPrivateKey, AuthPassword], Default: AuthPrivateKey),
            new ElementFieldSchema("privateKey", "Private Key (use a secret env variable)", ElementFieldKind.Text, Default: "{{env.SshPrivateKey}}"),
            new ElementFieldSchema("passphrase", "Key Passphrase (optional)", ElementFieldKind.Text),
            new ElementFieldSchema("password", "Password (use a secret env variable)", ElementFieldKind.Text, Default: "{{env.SshPassword}}"),
            new ElementFieldSchema("hostKeyFingerprint", "Host Key Fingerprint (SHA256:...)", ElementFieldKind.Text, Required: true),
            new ElementFieldSchema("skipHostKeyCheck", "Skip Host Key Verification (insecure)", ElementFieldKind.Switch, Default: false),
            new ElementFieldSchema("command", "Command", ElementFieldKind.TextArea, Required: true),
            new ElementFieldSchema("placeholderMode", "Placeholder Values in Command", ElementFieldKind.Select, Options: [PlaceholdersQuoted, PlaceholdersRaw], Default: PlaceholdersQuoted),
            new ElementFieldSchema("failOnNonZeroExit", "Fail Step on Non-Zero Exit Code", ElementFieldKind.Switch, Default: true),
            new ElementFieldSchema("trimOutput", "Trim Trailing Whitespace from Output", ElementFieldKind.Switch, Default: true),
            new ElementFieldSchema("connectTimeoutMs", "Connect Timeout (ms)", ElementFieldKind.Number, Default: 15000),
            new ElementFieldSchema("commandTimeoutMs", "Command Timeout (ms)", ElementFieldKind.Number, Default: 60000),
            new ElementFieldSchema("maxOutputKb", "Max Output per Stream (KB)", ElementFieldKind.Number, Default: 1024),
        ],
        Outputs:
        [
            new ElementOutputSchema("stdout", "Standard Output", "string", "What the command wrote to stdout (secrets redacted, cut at the output limit)."),
            new ElementOutputSchema("stderr", "Standard Error", "string", "What the command wrote to stderr (secrets redacted, cut at the output limit)."),
            new ElementOutputSchema("exitCode", "Exit Code", "number", "The command's exit status; -1 when the server reported none (killed or timed out)."),
            new ElementOutputSchema("success", "Success", "boolean", "True when the command finished with exit code 0."),
            new ElementOutputSchema("exitSignal", "Exit Signal", "string", "The signal that ended the command (e.g. KILL), if any."),
            new ElementOutputSchema("timedOut", "Timed Out", "boolean", "True when the command was stopped at the command timeout."),
            new ElementOutputSchema("truncated", "Output Truncated", "boolean", "True when stdout or stderr was longer than the limit."),
            new ElementOutputSchema("hostKeyFingerprint", "Host Key Fingerprint", "string", "SHA256 fingerprint of the key the server presented."),
            new ElementOutputSchema("durationMs", "Duration (ms)", "number", "Connect plus run time."),
        ]);

    /// <inheritdoc/>
    public async Task<ElementExecutionResult> ExecuteAsync(ElementExecutionContext context, CancellationToken cancellationToken = default)
    {
        var variables = context.Variables as IReadOnlyDictionary<string, object?> ?? new Dictionary<string, object?>(context.Variables);
        string Raw(string key) => context.Config.GetValueOrDefault(key)?.ToString() ?? string.Empty;
        string Field(string key) => TemplateResolver.Resolve(Raw(key), variables, context.Inputs).Trim();

        var redactor = new SecretRedactor();
        ElementExecutionResult Fail(string error, Dictionary<string, object?>? output = null)
        {
            error = redactor.Redact(error);
            context.Log("Error", error);
            return new ElementExecutionResult(false, output ?? [], Error: error);
        }

        // --- Credentials first, so everything after this point is redacted. -----------------------------------
        var authMethod = Field("authMethod");
        if (authMethod.Length == 0)
        {
            authMethod = AuthPrivateKey;
        }

        SshCredentials credentials;
        if (string.Equals(authMethod, AuthPassword, StringComparison.OrdinalIgnoreCase))
        {
            var password = TemplateResolver.Resolve(Raw("password"), variables, context.Inputs);
            redactor.Add(password);
            WarnIfLiteralSecret(context, Raw("password"), "Password");
            if (password.Length == 0)
            {
                return Fail("Password is empty. Set it in a secret environment variable (e.g. SshPassword) and reference it as {{env.SshPassword}}.");
            }

            credentials = new SshCredentials(password, null, null);
        }
        else if (string.Equals(authMethod, AuthPrivateKey, StringComparison.OrdinalIgnoreCase))
        {
            var key = NormalizePrivateKey(TemplateResolver.Resolve(Raw("privateKey"), variables, context.Inputs));
            var passphrase = TemplateResolver.Resolve(Raw("passphrase"), variables, context.Inputs);
            redactor.AddPrivateKey(key);
            redactor.Add(passphrase);
            WarnIfLiteralSecret(context, Raw("privateKey"), "Private Key");
            WarnIfLiteralSecret(context, Raw("passphrase"), "Key Passphrase");
            if (key.Length == 0)
            {
                return Fail("Private key is empty. Put the key (the whole -----BEGIN ... END----- text) in a secret environment variable (e.g. SshPrivateKey) and reference it as {{env.SshPrivateKey}}.");
            }

            credentials = new SshCredentials(null, key, passphrase.Length == 0 ? null : passphrase);
        }
        else
        {
            return Fail($"Unknown authentication method '{authMethod}'. Use '{AuthPrivateKey}' or '{AuthPassword}'.");
        }

        // --- Command. ------------------------------------------------------------------------------------------
        var commandTemplate = Raw("command");
        foreach (var expression in TemplateResolver.Expressions(commandTemplate))
        {
            if (expression.StartsWith("env.", StringComparison.OrdinalIgnoreCase))
            {
                // Environment variables used in the command are often secrets (tokens, DB passwords): keep them
                // out of the console, the error message and the captured output.
                redactor.Add(TemplateResolver.Format(TemplateResolver.ResolveExpression(expression, variables, context.Inputs)));
            }
        }

        var placeholderMode = Field("placeholderMode");
        var quote = !string.Equals(placeholderMode, PlaceholdersRaw, StringComparison.OrdinalIgnoreCase);
        string? commandError = null;
        var riskyPlaceholders = new List<string>();
        var command = TemplateResolver.Resolve(commandTemplate, variables, context.Inputs, (expression, value) =>
        {
            if (value.Contains('\0', StringComparison.Ordinal))
            {
                commandError ??= $"The value of {{{{{expression}}}}} contains a NUL character, which can't be passed in a command.";
                return string.Empty;
            }

            if (quote)
            {
                return ShellQuoting.Quote(value);
            }

            if (ShellQuoting.HasSpecialCharacters(value))
            {
                riskyPlaceholders.Add(expression);
            }

            return value;
        }).Trim();

        if (commandError is not null)
        {
            return Fail(commandError);
        }

        if (command.Length == 0)
        {
            return Fail("Command is required.");
        }

        if (command.Length > MaxCommandLength)
        {
            return Fail($"Command is {command.Length} characters long after placeholders were filled in; the limit is {MaxCommandLength}.");
        }

        if (riskyPlaceholders.Count > 0)
        {
            context.Log(
                "Warning",
                $"Placeholder values are inserted unquoted (raw mode) and {string.Join(", ", riskyPlaceholders.Distinct().Select(e => "{{" + e + "}}"))} "
                + "contain shell special characters. If such a value can come from outside (a webhook, an HTTP response, a user), it can run arbitrary commands on the server.");
        }

        // --- Target. -------------------------------------------------------------------------------------------
        if (!AddressPolicy.TryNormalizeHost(Field("host"), out var host))
        {
            return Fail("Host must be a host name or an IP address (no user name, port or scheme: those have their own fields).");
        }

        var port = ToInt(context.Config.GetValueOrDefault("port"), 22);
        if (port is < 1 or > 65535)
        {
            return Fail($"Port {port} is out of range (1-65535).");
        }

        var username = Field("username");
        if (username.Length is 0 or > 255 || username.Any(char.IsControl) || username.Any(char.IsWhiteSpace))
        {
            return Fail("Username is required and can't contain spaces or control characters.");
        }

        var skipHostKeyCheck = ToBool(context.Config.GetValueOrDefault("skipHostKeyCheck"));
        if (!HostKeyPolicy.TryCreate(Field("hostKeyFingerprint"), skipHostKeyCheck, out var hostKeyPolicy, out var hostKeyError))
        {
            return Fail(hostKeyError!);
        }

        var connectTimeout = TimeSpan.FromMilliseconds(Math.Clamp(ToInt(context.Config.GetValueOrDefault("connectTimeoutMs"), 15000), 1000, 120000));
        var commandTimeout = TimeSpan.FromMilliseconds(Math.Clamp(ToInt(context.Config.GetValueOrDefault("commandTimeoutMs"), 60000), 1000, 3600000));
        var maxOutputBytes = Math.Clamp(ToInt(context.Config.GetValueOrDefault("maxOutputKb"), 1024), 1, 10240) * 1024;
        var failOnNonZeroExit = context.Config.TryGetValue("failOnNonZeroExit", out var failValue) && failValue is not null ? ToBool(failValue) : true;
        var trimOutput = context.Config.TryGetValue("trimOutput", out var trimValue) && trimValue is not null ? ToBool(trimValue) : true;

        IPAddress address;
        try
        {
            if (!IPAddress.TryParse(host, out address!))
            {
                using var dnsTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                dnsTimeout.CancelAfter(connectTimeout);
                var addresses = await this.resolve(host, dnsTimeout.Token).ConfigureAwait(false);
                if (addresses.Length == 0)
                {
                    return Fail($"Host '{host}' could not be resolved.");
                }

                // Every address must pass, so a name can't smuggle in a blocked one next to an allowed one.
                foreach (var candidate in addresses)
                {
                    if (AddressPolicy.IsBlocked(candidate, out var why))
                    {
                        return Fail($"Host '{host}' resolves to {candidate}, {why}. Connections there are not allowed.");
                    }
                }

                address = addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? addresses[0];
            }
            else if (AddressPolicy.IsBlocked(address, out var why))
            {
                return Fail($"Host {host} is {why}. Connections there are not allowed.");
            }
        }
        catch (Exception ex) when (ex is SocketException || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            return Fail($"Host '{host}' could not be resolved: {ex.Message}");
        }

        // --- Connect, verify, run. -----------------------------------------------------------------------------
        var target = new SshTarget(host, address, port, username, credentials, connectTimeout);
        var display = $"{username}@{host}:{port}";
        PresentedHostKey? presented = null;
        var hostKeyRejected = false;
        bool VerifyHostKey(PresentedHostKey key)
        {
            presented = key;
            hostKeyRejected = !hostKeyPolicy!.IsTrusted(key);
            return !hostKeyRejected;
        }

        context.Log("Info", $"Connecting to {display}...");
        var stopwatch = Stopwatch.StartNew();
        ISshSession session;
        try
        {
            session = await this.connector.ConnectAsync(target, VerifyHostKey, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested || ex is not OperationCanceledException)
        {
            if (hostKeyRejected)
            {
                return Fail(
                    $"Host key verification failed for {display}: the server presented {presented!.Algorithm} {presented.Display}, which is not a pinned fingerprint. "
                    + "If the server's key was changed on purpose, check the new fingerprint on the server and update the field. Otherwise someone may be intercepting the connection.",
                    new Dictionary<string, object?> { ["hostKeyFingerprint"] = presented.Display, ["success"] = false, ["exitCode"] = -1 });
            }

            return Fail(DescribeConnectError(ex, display, connectTimeout));
        }

        using (session)
        {
            if (hostKeyPolicy!.SkipVerification)
            {
                context.Log("Warning", $"Host key NOT verified (Skip Host Key Verification is on). The server presented {presented?.Display ?? "an unknown key"}; pin it to protect the connection.");
            }
            else
            {
                context.Log("Info", $"Host key verified ({presented?.Display}).");
            }

            context.Log("Info", $"Running command ({command.Length} characters, timeout {commandTimeout.TotalSeconds:0.#} s): {Preview(redactor.Redact(commandTemplate))}");

            SshCommandOutcome outcome;
            try
            {
                outcome = await session.RunAsync(command, commandTimeout, maxOutputBytes, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (!cancellationToken.IsCancellationRequested || ex is not OperationCanceledException)
            {
                return Fail($"Running the command on {display} failed: {ex.Message}");
            }

            stopwatch.Stop();
            var stdout = redactor.Redact(outcome.Stdout);
            var stderr = redactor.Redact(outcome.Stderr);
            if (trimOutput)
            {
                stdout = stdout.TrimEnd();
                stderr = stderr.TrimEnd();
            }

            var exitCode = outcome.ExitCode ?? -1;
            var success = !outcome.TimedOut && outcome.ExitCode == 0;
            var output = new Dictionary<string, object?>
            {
                ["stdout"] = stdout,
                ["stderr"] = stderr,
                ["exitCode"] = exitCode,
                ["success"] = success,
                ["exitSignal"] = outcome.ExitSignal,
                ["timedOut"] = outcome.TimedOut,
                ["truncated"] = outcome.Truncated,
                ["hostKeyFingerprint"] = presented?.Display,
                ["durationMs"] = stopwatch.ElapsedMilliseconds,
            };

            if (outcome.Truncated)
            {
                context.Log("Warning", $"Output was longer than {maxOutputBytes / 1024} KB per stream and was cut.");
            }

            if (outcome.TimedOut)
            {
                return Fail($"Command on {display} did not finish within {commandTimeout.TotalSeconds:0.#} s and was stopped.", output);
            }

            if (!success)
            {
                var detail = stderr.Length > 0 ? $": {Preview(stderr)}" : string.Empty;
                var how = outcome.ExitCode is null ? $"ended without an exit code{(outcome.ExitSignal is null ? string.Empty : $" (signal {outcome.ExitSignal})")}" : $"exited with code {exitCode}";
                if (failOnNonZeroExit)
                {
                    return Fail($"Command on {display} {how}{detail}", output);
                }

                context.Log("Warning", $"Command {how}{detail}");
                return ElementExecutionResult.Ok(output);
            }

            context.Log("Info", $"Command finished with exit code 0 in {stopwatch.ElapsedMilliseconds} ms.");
            return ElementExecutionResult.Ok(output);
        }
    }

    /// <summary>
    /// Accepts a private key pasted as-is, with literal <c>\n</c> sequences (single-line environment variables), or
    /// base64-encoded as a whole.
    /// </summary>
    /// <param name="key">The value.</param>
    /// <returns>The key text.</returns>
    internal static string NormalizePrivateKey(string key)
    {
        key = key.Trim();
        if (key.Length == 0)
        {
            return key;
        }

        if (!key.Contains('\n', StringComparison.Ordinal) && key.Contains("\\n", StringComparison.Ordinal))
        {
            key = key.Replace("\\r\\n", "\n", StringComparison.Ordinal).Replace("\\n", "\n", StringComparison.Ordinal);
        }

        if (!key.Contains("-----BEGIN", StringComparison.Ordinal) && !key.StartsWith("PuTTY-User-Key-File", StringComparison.Ordinal))
        {
            try
            {
                var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(key));
                if (decoded.Contains("-----BEGIN", StringComparison.Ordinal) || decoded.StartsWith("PuTTY-User-Key-File", StringComparison.Ordinal))
                {
                    key = decoded.Trim();
                }
            }
            catch (FormatException)
            {
                // Not base64: leave it, SSH.NET will report the format error.
            }
        }

        return key.Replace("\r\n", "\n", StringComparison.Ordinal) + "\n";
    }

    private static string DescribeConnectError(Exception ex, string display, TimeSpan connectTimeout) => ex switch
    {
        SshAuthenticationException => $"Authentication failed for {display}: {ex.Message} Check the user name and the password or key, and that the server allows this authentication method.",
        PrivateKeyException => ex.Message,
        SocketException se => $"Could not connect to {display}: {se.SocketErrorCode} ({se.Message}).",
        SshOperationTimeoutException or OperationCanceledException or TimeoutException => $"Connecting to {display} timed out after {connectTimeout.TotalSeconds:0.#} s.",
        SshConnectionException => $"SSH connection to {display} failed: {ex.Message}",
        _ => $"SSH connection to {display} failed: {ex.Message}",
    };

    private static void WarnIfLiteralSecret(ElementExecutionContext context, string raw, string label)
    {
        if (raw.Trim().Length > 0 && !raw.Contains("{{", StringComparison.Ordinal))
        {
            context.Log("Warning", $"{label} is typed directly into the workflow, where anyone who can open it can read it. Store it as a secret environment variable and use {{{{env.Name}}}} instead.");
        }
    }

    private static string Preview(string text)
    {
        text = text.Trim().ReplaceLineEndings(" ⏎ ");
        return text.Length <= 300 ? text : text[..300] + "...";
    }

    private static int ToInt(object? value, int fallback) =>
        value is not null && double.TryParse(value.ToString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var parsed) ? (int)Math.Clamp(parsed, int.MinValue, int.MaxValue) : fallback;

    private static bool ToBool(object? value) =>
        value is bool b ? b : bool.TryParse(value?.ToString(), out var parsed) && parsed;
}
