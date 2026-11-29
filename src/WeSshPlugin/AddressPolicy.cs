using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace WeSshPlugin;

/// <summary>
/// Validates the host field and vets the resolved address. SSH targets are usually internal servers, so private
/// (RFC 1918 / ULA) addresses are allowed; what is refused is the WorkflowEngine host itself (loopback), link-local
/// addresses (cloud metadata endpoints live there) and addresses that are not unicast.
/// </summary>
internal static partial class AddressPolicy
{
    [GeneratedRegex(@"^[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*\.?$")]
    private static partial Regex HostNameRegex();

    /// <summary>Checks the syntax of a host name or IP literal.</summary>
    /// <param name="host">The value (an IPv6 literal may be in brackets).</param>
    /// <param name="normalized">The host without brackets.</param>
    /// <returns>Whether it is a usable host.</returns>
    public static bool TryNormalizeHost(string host, out string normalized)
    {
        normalized = host.Trim();
        if (normalized.StartsWith('[') && normalized.EndsWith(']'))
        {
            normalized = normalized[1..^1];
        }

        if (normalized.Length is 0 or > 253)
        {
            return false;
        }

        return IPAddress.TryParse(normalized, out _) || HostNameRegex().IsMatch(normalized);
    }

    /// <summary>Whether connecting to <paramref name="address"/> is refused, and why.</summary>
    /// <param name="address">The address.</param>
    /// <param name="reason">The reason.</param>
    /// <returns><see langword="true"/> if refused.</returns>
    public static bool IsBlocked(IPAddress address, out string reason)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        reason = string.Empty;
        if (IPAddress.IsLoopback(address))
        {
            reason = "a loopback address (the WorkflowEngine server itself)";
            return true;
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = address.GetAddressBytes();
            if (b[0] == 0)
            {
                reason = "an unspecified (0.0.0.0/8) address";
                return true;
            }

            if (b[0] == 169 && b[1] == 254)
            {
                reason = "a link-local address (169.254.0.0/16, used by cloud metadata services)";
                return true;
            }

            if (b[0] >= 224)
            {
                reason = "a multicast, reserved or broadcast address";
                return true;
            }

            return false;
        }

        if (address.Equals(IPAddress.IPv6Any) || address.IsIPv6LinkLocal || address.IsIPv6Multicast || address.IsIPv6SiteLocal)
        {
            reason = "an unspecified, link-local, site-local or multicast IPv6 address";
            return true;
        }

        return false;
    }
}
