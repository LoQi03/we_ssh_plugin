using System.Net;
using System.Net.Sockets;
using System.Text;
using Renci.SshNet.Common;
using WorkflowEngine.Abstraction.Elements;

namespace WeSshPlugin.Tests;

public class SshCommandElementHandlerTests
{
    [Fact]
    public void Type_And_Metadata()
    {
        var (handler, _) = TestSupport.Create();
        Assert.Equal("ssh-run-command", handler.Type);
        Assert.StartsWith("ssh-", handler.Type);
        var fields = handler.Metadata.Fields.ToDictionary(f => f.Key);
        Assert.True(fields["host"].Required);
        Assert.True(fields["username"].Required);
        Assert.True(fields["command"].Required);
        Assert.True(fields["hostKeyFingerprint"].Required);
        Assert.Equal(false, fields["skipHostKeyCheck"].Default);
        Assert.Equal("quoted", fields["placeholderMode"].Default);
        Assert.Equal("{{env.SshPrivateKey}}", fields["privateKey"].Default);
        Assert.Contains(handler.Metadata.Outputs!, o => o.Key == "exitCode");
        Assert.Contains(handler.Metadata.Outputs!, o => o.Key == "stdout");
    }

    [Fact]
    public async Task Runs_Command_And_Returns_Outputs()
    {
        var (handler, connector) = TestSupport.Create();
        connector.Session.Outcome = new("line1\nline2\n\n", "warn\n", 0, null, false, false);
        var console = new TestConsole();

        var result = await handler.ExecuteAsync(TestSupport.Context(TestSupport.Config(("port", "2222")), console: console));

        Assert.True(result.Success, result.Error);
        Assert.Equal("line1\nline2", result.Output!["stdout"]);
        Assert.Equal("warn", result.Output!["stderr"]);
        Assert.Equal(0, result.Output!["exitCode"]);
        Assert.Equal(true, result.Output!["success"]);
        Assert.Equal(false, result.Output!["timedOut"]);
        Assert.Equal("SHA256:" + TestSupport.Sha256, result.Output!["hostKeyFingerprint"]);

        Assert.Equal("uptime", Assert.Single(connector.Session.Commands).Command);
        Assert.True(connector.Session.Disposed);
        Assert.Equal(IPAddress.Parse("10.0.0.5"), connector.Target!.Address);
        Assert.Equal(2222, connector.Target.Port);
        Assert.Equal("deploy", connector.Target.Username);
        Assert.Equal(TestSupport.Password, connector.Target.Credentials.Password);
        Assert.Null(connector.Target.Credentials.PrivateKey);
        Assert.Contains(console.Lines, l => l.Level == "Info" && l.Message.Contains("Host key verified"));
    }

    [Fact]
    public async Task Untrimmed_Output_When_Trim_Is_Off()
    {
        var (handler, connector) = TestSupport.Create();
        connector.Session.Outcome = new("a \n", string.Empty, 0, null, false, false);

        var result = await handler.ExecuteAsync(TestSupport.Context(TestSupport.Config(("trimOutput", false))));

        Assert.Equal("a \n", result.Output!["stdout"]);
    }

    [Fact]
    public async Task Placeholder_Values_Are_Shell_Quoted_By_Default()
    {
        var (handler, connector) = TestSupport.Create();
        var inputs = new Dictionary<string, object?> { ["branch"] = "main; rm -rf / #", ["name"] = "it's" };

        var result = await handler.ExecuteAsync(TestSupport.Context(
            TestSupport.Config(("command", "git checkout {{inputs.branch}} && echo {{prev.name}}")),
            inputs: inputs));

        Assert.True(result.Success, result.Error);
        Assert.Equal("git checkout 'main; rm -rf / #' && echo 'it'\\''s'", connector.Session.Commands[0].Command);
    }

    [Fact]
    public async Task Raw_Mode_Inserts_Values_As_Is_And_Warns_About_Special_Characters()
    {
        var (handler, connector) = TestSupport.Create();
        var console = new TestConsole();
        var inputs = new Dictionary<string, object?> { ["args"] = "-la /tmp", ["plain"] = "abc" };

        var result = await handler.ExecuteAsync(TestSupport.Context(
            TestSupport.Config(("command", "ls {{inputs.args}} {{inputs.plain}}"), ("placeholderMode", "raw")),
            inputs: inputs,
            console: console));

        Assert.True(result.Success, result.Error);
        Assert.Equal("ls -la /tmp abc", connector.Session.Commands[0].Command);
        var warning = Assert.Single(console.Lines, l => l.Level == "Warning");
        Assert.Contains("{{inputs.args}}", warning.Message);
        Assert.DoesNotContain("{{inputs.plain}}", warning.Message);
    }

    [Fact]
    public async Task Nul_In_Placeholder_Value_Is_Refused()
    {
        var (handler, connector) = TestSupport.Create();
        var inputs = new Dictionary<string, object?> { ["x"] = "a\0b" };

        var result = await handler.ExecuteAsync(TestSupport.Context(TestSupport.Config(("command", "echo {{inputs.x}}")), inputs: inputs));

        Assert.False(result.Success);
        Assert.Contains("NUL", result.Error);
        Assert.Equal(0, connector.Connects);
    }

    [Fact]
    public async Task Secrets_Never_Reach_Console_Error_Or_Output()
    {
        var (handler, connector) = TestSupport.Create();
        const string token = "tok_9f8e7d6c5b4a";
        connector.Session.Outcome = new($"pw={TestSupport.Password} token={token}", $"bad {token}", 3, null, false, false);
        var console = new TestConsole();

        var result = await handler.ExecuteAsync(TestSupport.Context(
            TestSupport.Config(("command", "curl -H \"Authorization: {{env.ApiToken}}\" https://x")),
            TestSupport.Env(("ApiToken", token)),
            console: console));

        Assert.False(result.Success);
        Assert.Equal("pw=*** token=***", result.Output!["stdout"]);
        Assert.Equal("bad ***", result.Output!["stderr"]);
        foreach (var text in new[] { console.All, result.Error ?? string.Empty })
        {
            Assert.DoesNotContain(TestSupport.Password, text);
            Assert.DoesNotContain(token, text);
        }

        // The value still reaches the server, quoted.
        Assert.Contains($"'{token}'", connector.Session.Commands[0].Command);
    }

    [Fact]
    public async Task Private_Key_Auth_Passes_Key_And_Passphrase_And_Redacts_Them()
    {
        var (handler, connector) = TestSupport.Create();
        var console = new TestConsole();
        var keyLine = TestSupport.PrivateKey.Split('\n')[1];
        connector.Session.Outcome = new(keyLine, string.Empty, 0, null, false, false);

        var result = await handler.ExecuteAsync(TestSupport.Context(
            TestSupport.Config(("authMethod", "privateKey"), ("privateKey", "{{env.SshPrivateKey}}"), ("passphrase", "{{env.KeyPass}}")),
            TestSupport.Env(("KeyPass", "horse-battery")),
            console: console));

        Assert.True(result.Success, result.Error);
        Assert.Equal(TestSupport.PrivateKey + "\n", connector.Target!.Credentials.PrivateKey);
        Assert.Equal("horse-battery", connector.Target.Credentials.Passphrase);
        Assert.Null(connector.Target.Credentials.Password);
        Assert.Equal("***", result.Output!["stdout"]);
        Assert.DoesNotContain(keyLine, console.All);
    }

    [Fact]
    public async Task Empty_Private_Key_Fails_Before_Connecting()
    {
        var (handler, connector) = TestSupport.Create();

        var result = await handler.ExecuteAsync(TestSupport.Context(
            TestSupport.Config(("authMethod", "privateKey"), ("privateKey", "{{env.Missing}}"))));

        Assert.False(result.Success);
        Assert.Contains("Private key is empty", result.Error);
        Assert.Equal(0, connector.Connects);
    }

    [Fact]
    public async Task Literal_Password_In_Workflow_Gets_A_Warning()
    {
        var (handler, _) = TestSupport.Create();
        var console = new TestConsole();

        var result = await handler.ExecuteAsync(TestSupport.Context(TestSupport.Config(("password", "hunter22")), console: console));

        Assert.True(result.Success, result.Error);
        Assert.Contains(console.Lines, l => l.Level == "Warning" && l.Message.Contains("secret environment variable"));
        Assert.DoesNotContain("hunter22", console.All);
    }

    [Fact]
    public async Task Missing_Fingerprint_Fails_Before_Connecting()
    {
        var (handler, connector) = TestSupport.Create();

        var result = await handler.ExecuteAsync(TestSupport.Context(TestSupport.Config(("hostKeyFingerprint", ""))));

        Assert.False(result.Success);
        Assert.Contains("ssh-keyscan", result.Error);
        Assert.Equal(0, connector.Connects);
    }

    [Fact]
    public async Task Host_Key_Mismatch_Fails_And_Reports_The_Presented_Key()
    {
        var (handler, connector) = TestSupport.Create();
        connector.HostKey = new("ssh-rsa", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00");

        var result = await handler.ExecuteAsync(TestSupport.Context(TestSupport.Config()));

        Assert.False(result.Success);
        Assert.False(connector.HostKeyAccepted);
        Assert.Contains("Host key verification failed", result.Error);
        Assert.Contains("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", result.Error);
        Assert.Empty(connector.Session.Commands);
    }

    [Fact]
    public async Task Md5_Fingerprint_Is_Accepted()
    {
        var (handler, connector) = TestSupport.Create();

        var result = await handler.ExecuteAsync(TestSupport.Context(TestSupport.Config(("hostKeyFingerprint", "MD5:" + TestSupport.Md5.ToUpperInvariant()))));

        Assert.True(result.Success, result.Error);
        Assert.True(connector.HostKeyAccepted);
    }

    [Fact]
    public async Task Skip_Host_Key_Check_Connects_With_A_Warning()
    {
        var (handler, connector) = TestSupport.Create();
        connector.HostKey = new("ssh-rsa", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", "00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00");
        var console = new TestConsole();

        var result = await handler.ExecuteAsync(TestSupport.Context(
            TestSupport.Config(("hostKeyFingerprint", ""), ("skipHostKeyCheck", "true")),
            console: console));

        Assert.True(result.Success, result.Error);
        Assert.Contains(console.Lines, l => l.Level == "Warning" && l.Message.Contains("NOT verified") && l.Message.Contains("SHA256:BBBB"));
    }

    [Fact]
    public async Task Non_Zero_Exit_Fails_The_Step_By_Default()
    {
        var (handler, connector) = TestSupport.Create();
        connector.Session.Outcome = new(string.Empty, "No such file\n", 2, null, false, false);

        var result = await handler.ExecuteAsync(TestSupport.Context(TestSupport.Config()));

        Assert.False(result.Success);
        Assert.Contains("exited with code 2", result.Error);
        Assert.Contains("No such file", result.Error);
        Assert.Equal(2, result.Output!["exitCode"]);
        Assert.Equal(false, result.Output!["success"]);
    }

    [Fact]
    public async Task Non_Zero_Exit_Can_Be_Allowed()
    {
        var (handler, connector) = TestSupport.Create();
        connector.Session.Outcome = new(string.Empty, string.Empty, 1, null, false, false);
        var console = new TestConsole();

        var result = await handler.ExecuteAsync(TestSupport.Context(TestSupport.Config(("failOnNonZeroExit", false)), console: console));

        Assert.True(result.Success);
        Assert.Equal(1, result.Output!["exitCode"]);
        Assert.Equal(false, result.Output!["success"]);
        Assert.Contains(console.Lines, l => l.Level == "Warning");
    }

    [Fact]
    public async Task Timeout_Fails_Even_When_Non_Zero_Exit_Is_Allowed()
    {
        var (handler, connector) = TestSupport.Create();
        connector.Session.Outcome = new("partial", string.Empty, null, "KILL", true, false);

        var result = await handler.ExecuteAsync(TestSupport.Context(
            TestSupport.Config(("failOnNonZeroExit", false), ("commandTimeoutMs", 5000))));

        Assert.False(result.Success);
        Assert.Contains("did not finish within 5 s", result.Error);
        Assert.Equal(true, result.Output!["timedOut"]);
        Assert.Equal(-1, result.Output!["exitCode"]);
        Assert.Equal("partial", result.Output!["stdout"]);
        Assert.Equal(TimeSpan.FromSeconds(5), connector.Session.Commands[0].Timeout);
    }

    [Fact]
    public async Task Limits_Are_Clamped()
    {
        var (handler, connector) = TestSupport.Create();

        await handler.ExecuteAsync(TestSupport.Context(TestSupport.Config(
            ("commandTimeoutMs", "999999999"), ("maxOutputKb", 1_000_000), ("connectTimeoutMs", 1))));

        var (_, timeout, max) = connector.Session.Commands[0];
        Assert.Equal(TimeSpan.FromHours(1), timeout);
        Assert.Equal(10240 * 1024, max);
        Assert.Equal(TimeSpan.FromSeconds(1), connector.Target!.ConnectTimeout);
    }

    [Fact]
    public async Task Truncated_Output_Is_Flagged()
    {
        var (handler, connector) = TestSupport.Create();
        connector.Session.Outcome = new("x", string.Empty, 0, null, false, true);
        var console = new TestConsole();

        var result = await handler.ExecuteAsync(TestSupport.Context(TestSupport.Config(("maxOutputKb", 4)), console: console));

        Assert.Equal(true, result.Output!["truncated"]);
        Assert.Contains(console.Lines, l => l.Level == "Warning" && l.Message.Contains("4 KB"));
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    [InlineData("169.254.169.254")]
    [InlineData("0.0.0.0")]
    [InlineData("224.0.0.1")]
    [InlineData("fe80::1")]
    public async Task Blocked_Ip_Literals_Are_Refused(string host)
    {
        var (handler, connector) = TestSupport.Create();

        var result = await handler.ExecuteAsync(TestSupport.Context(TestSupport.Config(("host", host))));

        Assert.False(result.Success);
        Assert.Contains("not allowed", result.Error);
        Assert.Equal(0, connector.Connects);
    }

    [Fact]
    public async Task Private_Addresses_Are_Allowed()
    {
        var (handler, connector) = TestSupport.Create();

        var result = await handler.ExecuteAsync(TestSupport.Context(TestSupport.Config(("host", "192.168.1.20"))));

        Assert.True(result.Success, result.Error);
        Assert.Equal(IPAddress.Parse("192.168.1.20"), connector.Target!.Address);
    }

    [Fact]
    public async Task Name_Resolving_To_A_Blocked_Address_Is_Refused()
    {
        var (handler, connector) = TestSupport.Create(IPAddress.Parse("10.0.0.1"), IPAddress.Loopback);

        var result = await handler.ExecuteAsync(TestSupport.Context(TestSupport.Config(("host", "evil.example.com"))));

        Assert.False(result.Success);
        Assert.Contains("127.0.0.1", result.Error);
        Assert.Equal(0, connector.Connects);
    }

    [Fact]
    public async Task Connects_To_The_Vetted_Address_Preferring_IPv4()
    {
        var (handler, connector) = TestSupport.Create(IPAddress.Parse("2001:db8::5"), IPAddress.Parse("203.0.113.7"));

        await handler.ExecuteAsync(TestSupport.Context(TestSupport.Config()));

        Assert.Equal(IPAddress.Parse("203.0.113.7"), connector.Target!.Address);
        Assert.Equal("server.example.com", connector.Target.Host);
    }

    [Theory]
    [InlineData("ssh://server")]
    [InlineData("user@server")]
    [InlineData("server:22")]
    [InlineData("server name")]
    [InlineData("")]
    public async Task Invalid_Host_Is_Refused(string host)
    {
        var (handler, connector) = TestSupport.Create();

        var result = await handler.ExecuteAsync(TestSupport.Context(TestSupport.Config(("host", host))));

        Assert.False(result.Success);
        Assert.Contains("Host must be", result.Error);
        Assert.Equal(0, connector.Connects);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(70000)]
    public async Task Port_Out_Of_Range_Is_Refused(int port)
    {
        var (handler, _) = TestSupport.Create();

        var result = await handler.ExecuteAsync(TestSupport.Context(TestSupport.Config(("port", port))));

        Assert.False(result.Success);
        Assert.Contains("out of range", result.Error);
    }

    [Fact]
    public async Task Empty_Command_Is_Refused()
    {
        var (handler, _) = TestSupport.Create();

        var result = await handler.ExecuteAsync(TestSupport.Context(TestSupport.Config(("command", "  "))));

        Assert.False(result.Success);
        Assert.Contains("Command is required", result.Error);
    }

    [Fact]
    public async Task Authentication_Failure_Is_Explained_Without_The_Password()
    {
        var (handler, connector) = TestSupport.Create();
        connector.ConnectError = new SshAuthenticationException($"Permission denied (password). {TestSupport.Password}");

        var result = await handler.ExecuteAsync(TestSupport.Context(TestSupport.Config()));

        Assert.False(result.Success);
        Assert.Contains("Authentication failed for deploy@server.example.com:22", result.Error);
        Assert.DoesNotContain(TestSupport.Password, result.Error);
    }

    [Fact]
    public async Task Connection_Refused_Is_Explained()
    {
        var (handler, connector) = TestSupport.Create();
        connector.ConnectError = new SocketException((int)SocketError.ConnectionRefused);

        var result = await handler.ExecuteAsync(TestSupport.Context(TestSupport.Config()));

        Assert.False(result.Success);
        Assert.Contains("ConnectionRefused", result.Error);
    }

    [Fact]
    public async Task Connect_Timeout_Is_Explained()
    {
        var (handler, connector) = TestSupport.Create();
        connector.ConnectError = new SshOperationTimeoutException("Socket read operation has timed out");

        var result = await handler.ExecuteAsync(TestSupport.Context(TestSupport.Config(("connectTimeoutMs", 3000))));

        Assert.False(result.Success);
        Assert.Contains("timed out after 3 s", result.Error);
    }

    [Fact]
    public async Task Unknown_Auth_Method_Is_Refused()
    {
        var (handler, _) = TestSupport.Create();

        var result = await handler.ExecuteAsync(TestSupport.Context(TestSupport.Config(("authMethod", "kerberos"))));

        Assert.False(result.Success);
        Assert.Contains("Unknown authentication method", result.Error);
    }

    [Fact]
    public async Task Host_And_User_Can_Come_From_Placeholders()
    {
        var (handler, connector) = TestSupport.Create();

        var result = await handler.ExecuteAsync(TestSupport.Context(
            TestSupport.Config(("host", "{{env.SshHost}}"), ("username", "{{variables.user}}")),
            new Dictionary<string, object?>
            {
                ["env"] = new Dictionary<string, object?> { ["SshHost"] = "10.1.2.3", ["SshPassword"] = TestSupport.Password },
                ["user"] = "ops",
            }));

        Assert.True(result.Success, result.Error);
        Assert.Equal(IPAddress.Parse("10.1.2.3"), connector.Target!.Address);
        Assert.Equal("ops", connector.Target.Username);
    }

    [Fact]
    public void Private_Key_With_Escaped_Newlines_Is_Restored()
    {
        var escaped = TestSupport.PrivateKey.Replace("\n", "\\n");

        Assert.Equal(TestSupport.PrivateKey + "\n", SshCommandElementHandler.NormalizePrivateKey(escaped));
    }

    [Fact]
    public void Base64_Encoded_Private_Key_Is_Decoded()
    {
        var encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(TestSupport.PrivateKey + "\r\n"));

        Assert.Equal(TestSupport.PrivateKey + "\n", SshCommandElementHandler.NormalizePrivateKey(encoded));
    }

    [Fact]
    public async Task Real_Connector_Rejects_A_Garbage_Key_Without_Echoing_It()
    {
        var connector = new SshNetConnector();
        var target = new SshTarget("h", IPAddress.Parse("192.0.2.1"), 22, "u", new SshCredentials(null, "-----BEGIN OPENSSH PRIVATE KEY-----\nnotakey-secretbits\n-----END OPENSSH PRIVATE KEY-----\n", null), TimeSpan.FromSeconds(1));

        var ex = await Assert.ThrowsAsync<PrivateKeyException>(() => connector.ConnectAsync(target, _ => true, CancellationToken.None));

        Assert.Contains("could not be read", ex.Message);
        Assert.DoesNotContain("secretbits", ex.Message);
    }
}
