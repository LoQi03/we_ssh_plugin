using System.Net;
using WorkflowEngine.Abstraction.Elements;

namespace WeSshPlugin.Tests;

/// <summary>A connector that records what it was asked and answers from a script, without any network.</summary>
internal sealed class FakeConnector : ISshConnector
{
    public PresentedHostKey HostKey { get; set; } = new("ssh-ed25519", TestSupport.Sha256, TestSupport.Md5);

    public Exception? ConnectError { get; set; }

    public SshTarget? Target { get; private set; }

    public bool? HostKeyAccepted { get; private set; }

    public FakeSession Session { get; } = new();

    public int Connects { get; private set; }

    public Task<ISshSession> ConnectAsync(SshTarget target, Func<PresentedHostKey, bool> verifyHostKey, CancellationToken cancellationToken)
    {
        this.Connects++;
        this.Target = target;
        this.HostKeyAccepted = verifyHostKey(this.HostKey);
        if (this.HostKeyAccepted == false)
        {
            // What SSH.NET does when HostKeyReceived sets CanTrust = false.
            throw new Renci.SshNet.Common.SshConnectionException("Key exchange negotiation failed.");
        }

        if (this.ConnectError is not null)
        {
            throw this.ConnectError;
        }

        return Task.FromResult<ISshSession>(this.Session);
    }
}

internal sealed class FakeSession : ISshSession
{
    public SshCommandOutcome Outcome { get; set; } = new("ok\n", string.Empty, 0, null, false, false);

    public List<(string Command, TimeSpan Timeout, int MaxOutputBytes)> Commands { get; } = [];

    public bool Disposed { get; private set; }

    public Task<SshCommandOutcome> RunAsync(string command, TimeSpan timeout, int maxOutputBytes, CancellationToken cancellationToken)
    {
        this.Commands.Add((command, timeout, maxOutputBytes));
        return Task.FromResult(this.Outcome);
    }

    public void Dispose() => this.Disposed = true;
}

/// <summary>Collects console lines.</summary>
internal sealed class TestConsole : IExecutionConsole
{
    public List<(string Level, string Message)> Lines { get; } = [];

    public string All => string.Join("\n", this.Lines.Select(l => l.Message));

    public void Log(Guid runId, bool broadcastLive, string elementId, string level, string message) => this.Lines.Add((level, message));

    public IReadOnlyList<ConsoleLogEntry> DrainBuffer(Guid runId) => [];
}

internal static class TestSupport
{
    public const string Sha256 = "ohD8VZEXGWo6Ez8GSEJQ9WpafgLFsOfLOtGGQCQo6Og";

    public const string Md5 = "97:70:33:82:fd:29:3a:73:39:af:6a:07:ad:f8:80:49";

    public const string Password = "S3cr3t-Pa55word!";

    public const string PrivateKey =
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        + "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
        + "QyNTUxOQAAACBkZXZlbG9wZXJfdGVzdF9rZXlfbm90X3JlYWxfMDAwMAAAAJgAAAAAAAAA\n"
        + "-----END OPENSSH PRIVATE KEY-----";

    public static (SshCommandElementHandler Handler, FakeConnector Connector) Create(params IPAddress[] dns)
    {
        var connector = new FakeConnector();
        IPAddress[] answer = dns.Length > 0 ? dns : [IPAddress.Parse("10.0.0.5")];
        var handler = new SshCommandElementHandler(connector, (_, _) => Task.FromResult(answer));
        return (handler, connector);
    }

    /// <summary>A valid password-auth config; override entries per test.</summary>
    public static Dictionary<string, object?> Config(params (string Key, object? Value)[] overrides)
    {
        var config = new Dictionary<string, object?>
        {
            ["host"] = "server.example.com",
            ["port"] = 22,
            ["username"] = "deploy",
            ["authMethod"] = "password",
            ["password"] = "{{env.SshPassword}}",
            ["hostKeyFingerprint"] = "SHA256:" + Sha256,
            ["command"] = "uptime",
        };
        foreach (var (key, value) in overrides)
        {
            config[key] = value;
        }

        return config;
    }

    public static Dictionary<string, object?> Env(params (string Key, object? Value)[] extra)
    {
        var env = new Dictionary<string, object?>
        {
            ["SshPassword"] = Password,
            ["SshPrivateKey"] = PrivateKey,
        };
        foreach (var (key, value) in extra)
        {
            env[key] = value;
        }

        return new Dictionary<string, object?> { ["env"] = env };
    }

    public static ElementExecutionContext Context(
        Dictionary<string, object?> config,
        Dictionary<string, object?>? variables = null,
        Dictionary<string, object?>? inputs = null,
        TestConsole? console = null) =>
        new("ssh-1", config, variables ?? Env(), inputs ?? [], Console: console);
}
