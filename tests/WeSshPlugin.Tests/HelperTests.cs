using System.Net;
using System.Text;

namespace WeSshPlugin.Tests;

public class HostKeyPolicyTests
{
    private static readonly PresentedHostKey Key = new("ssh-ed25519", TestSupport.Sha256, TestSupport.Md5);

    [Theory]
    [InlineData("SHA256:" + TestSupport.Sha256)]
    [InlineData(TestSupport.Sha256)]
    [InlineData(TestSupport.Sha256 + "=")]
    [InlineData("256 SHA256:" + TestSupport.Sha256 + " server.example.com (ED25519)")]
    [InlineData("MD5:" + TestSupport.Md5)]
    [InlineData(TestSupport.Md5)]
    [InlineData("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nSHA256:" + TestSupport.Sha256)]
    [InlineData("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA, SHA256:" + TestSupport.Sha256)]
    public void Accepts_Pinned_Fingerprint_Formats(string pinned)
    {
        Assert.True(HostKeyPolicy.TryCreate(pinned, false, out var policy, out var error), error);
        Assert.True(policy!.IsTrusted(Key));
    }

    [Fact]
    public void Rejects_Other_Keys()
    {
        Assert.True(HostKeyPolicy.TryCreate("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", false, out var policy, out _));
        Assert.False(policy!.IsTrusted(Key));
    }

    [Fact]
    public void Sha256_Is_Case_Sensitive()
    {
        Assert.True(HostKeyPolicy.TryCreate("SHA256:" + TestSupport.Sha256.ToLowerInvariant(), false, out var policy, out _));
        Assert.False(policy!.IsTrusted(Key));
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("server.example.com ssh-ed25519")]
    public void Requires_A_Fingerprint(string? pinned)
    {
        Assert.False(HostKeyPolicy.TryCreate(pinned, false, out _, out var error));
        Assert.Contains("required", error);
    }

    [Theory]
    [InlineData("SHA256:tooshort")]
    [InlineData("MD5:aa:bb")]
    public void Refuses_Malformed_Fingerprints(string pinned)
    {
        Assert.False(HostKeyPolicy.TryCreate(pinned, false, out _, out var error));
        Assert.Contains("not a valid", error);
    }

    [Fact]
    public void Skip_Trusts_Anything()
    {
        Assert.True(HostKeyPolicy.TryCreate(null, true, out var policy, out _));
        Assert.True(policy!.IsTrusted(new PresentedHostKey("x", "y", "z")));
    }
}

public class ShellQuotingTests
{
    [Theory]
    [InlineData("abc", "'abc'")]
    [InlineData("", "''")]
    [InlineData("it's", "'it'\\''s'")]
    [InlineData("$(reboot)", "'$(reboot)'")]
    [InlineData("`id`; rm -rf /", "'`id`; rm -rf /'")]
    [InlineData("a\nb", "'a\nb'")]
    public void Quotes_As_One_Literal_Word(string value, string expected) => Assert.Equal(expected, ShellQuoting.Quote(value));

    [Theory]
    [InlineData("abc-1.2_3/x", false)]
    [InlineData("a b", true)]
    [InlineData("a;b", true)]
    [InlineData("$HOME", true)]
    [InlineData("a|b", true)]
    public void Detects_Special_Characters(string value, bool expected) => Assert.Equal(expected, ShellQuoting.HasSpecialCharacters(value));
}

public class SecretRedactorTests
{
    [Fact]
    public void Redacts_Longest_Secret_First_And_Skips_Short_Ones()
    {
        var redactor = new SecretRedactor();
        redactor.Add("abc");
        redactor.Add("pass");
        redactor.Add("password123");

        Assert.Equal("x=*** y=*** abc", redactor.Redact("x=password123 y=pass abc"));
    }

    [Fact]
    public void Redacts_Private_Key_Lines()
    {
        var redactor = new SecretRedactor();
        redactor.AddPrivateKey(TestSupport.PrivateKey);
        var line = TestSupport.PrivateKey.Split('\n')[2];

        Assert.Equal("got ***", redactor.Redact("got " + line));
        Assert.Equal("-----BEGIN OPENSSH PRIVATE KEY-----", redactor.Redact("-----BEGIN OPENSSH PRIVATE KEY-----"));
    }
}

public class CappedOutputTests
{
    [Fact]
    public async Task Keeps_Up_To_The_Limit_And_Drains_The_Rest()
    {
        var output = new CappedOutput(10);
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(new string('a', 100_000)));

        await output.DrainAsync(stream);

        Assert.Equal(new string('a', 10), output.GetText());
        Assert.True(output.Truncated);
        Assert.Equal(100_000, output.TotalBytes);
        Assert.Equal(stream.Length, stream.Position);
    }

    [Fact]
    public async Task Short_Output_Is_Not_Truncated()
    {
        var output = new CappedOutput(1024);
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes("héllo"));

        await output.DrainAsync(stream);

        Assert.Equal("héllo", output.GetText());
        Assert.False(output.Truncated);
    }
}

public class AddressPolicyTests
{
    [Theory]
    [InlineData("127.0.0.2")]
    [InlineData("::ffff:127.0.0.1")]
    [InlineData("169.254.1.1")]
    [InlineData("255.255.255.255")]
    [InlineData("::")]
    [InlineData("ff02::1")]
    public void Blocks(string ip) => Assert.True(AddressPolicy.IsBlocked(IPAddress.Parse(ip), out _));

    [Theory]
    [InlineData("10.0.0.1")]
    [InlineData("172.16.5.4")]
    [InlineData("192.168.0.10")]
    [InlineData("100.64.0.1")]
    [InlineData("8.8.8.8")]
    [InlineData("fd00::1")]
    [InlineData("2001:db8::1")]
    public void Allows(string ip) => Assert.False(AddressPolicy.IsBlocked(IPAddress.Parse(ip), out _));

    [Theory]
    [InlineData("server.example.com", true, "server.example.com")]
    [InlineData("[2001:db8::1]", true, "2001:db8::1")]
    [InlineData("10.0.0.1", true, "10.0.0.1")]
    [InlineData("my_host", false, "")]
    [InlineData("-bad.example.com", false, "")]
    public void Normalizes_Host(string host, bool ok, string expected)
    {
        Assert.Equal(ok, AddressPolicy.TryNormalizeHost(host, out var normalized));
        if (ok)
        {
            Assert.Equal(expected, normalized);
        }
    }
}

public class TemplateResolverTests
{
    [Fact]
    public void Resolves_Env_Variables_Inputs_And_Nodes()
    {
        var variables = new Dictionary<string, object?>
        {
            ["env"] = new Dictionary<string, object?> { ["Host"] = "srv" },
            ["count"] = 3,
            ["node1"] = new Dictionary<string, object?> { ["id"] = "n-1" },
        };
        var inputs = new Dictionary<string, object?> { ["name"] = "x" };

        Assert.Equal("srv 3 x x n-1", TemplateResolver.Resolve("{{env.Host}} {{variables.count}} {{inputs.name}} {{prev.name}} {{nodes.node1.id}}", variables, inputs));
    }

    [Fact]
    public void Render_Callback_Sees_Each_Placeholder()
    {
        var inputs = new Dictionary<string, object?> { ["a"] = "1" };

        var text = TemplateResolver.Resolve("x {{inputs.a}} {{missing}}", new Dictionary<string, object?>(), inputs, (e, v) => $"<{e}={v}>");

        Assert.Equal("x <inputs.a=1> <missing=>", text);
        Assert.Equal(["inputs.a", "missing"], TemplateResolver.Expressions("x {{inputs.a}} {{ missing }}"));
    }
}
