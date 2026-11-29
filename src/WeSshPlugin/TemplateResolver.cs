using System.Collections;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace WeSshPlugin;

/// <summary>
/// Resolves <c>{{...}}</c> placeholders in field values the same way the host's built-in elements do:
/// <c>{{variables.x}}</c>, <c>{{inputs.x}}</c> / <c>{{prev.x}}</c>, <c>{{nodes.nodeId.x}}</c>,
/// <c>{{env.Name}}</c> (tenant environment variable), <c>{{properties.Name}}</c> (workflow property) and bare
/// <c>{{name}}</c> / <c>{{a.b[0]}}</c> (inputs first, then variables). The host's own interpolator is not part
/// of the plugin SDK, so the plugin carries this copy (the same one as the Discord, Slack, Teams and Telegram plugins).
/// </summary>
internal static partial class TemplateResolver
{
    /// <summary>Run variable the engine stores tenant environment variables under.</summary>
    private const string EnvKey = "env";

    /// <summary>Run variable the engine stores workflow properties under.</summary>
    private const string PropertiesKey = "properties";

    [GeneratedRegex(@"\{\{\s*(.*?)\s*\}\}")]
    private static partial Regex PlaceholderRegex();

    [GeneratedRegex(@"^([^\[\]]+)((?:\[\d+\])*)$")]
    private static partial Regex SegmentRegex();

    [GeneratedRegex(@"\[(\d+)\]")]
    private static partial Regex IndexRegex();

    /// <summary>Replaces every placeholder in <paramref name="template"/> with its value as text.</summary>
    /// <param name="template">The raw field value.</param>
    /// <param name="variables">The run's variables.</param>
    /// <param name="inputs">The upstream element's output.</param>
    /// <returns>The resolved text; unresolvable placeholders become empty.</returns>
    public static string Resolve(string? template, IReadOnlyDictionary<string, object?> variables, IReadOnlyDictionary<string, object?> inputs)
    {
        if (string.IsNullOrEmpty(template))
        {
            return string.Empty;
        }

        return PlaceholderRegex().Replace(template, m => Format(ResolveExpression(m.Groups[1].Value.Trim(), variables, inputs)));
    }

    /// <summary>
    /// Replaces every placeholder in <paramref name="template"/> with what <paramref name="render"/> makes of it, so
    /// a caller can quote or check each value before it is put into the text.
    /// </summary>
    /// <param name="template">The raw field value.</param>
    /// <param name="variables">The run's variables.</param>
    /// <param name="inputs">The upstream element's output.</param>
    /// <param name="render">Gets the placeholder expression and its value as text, returns the replacement.</param>
    /// <returns>The resolved text.</returns>
    public static string Resolve(
        string? template,
        IReadOnlyDictionary<string, object?> variables,
        IReadOnlyDictionary<string, object?> inputs,
        Func<string, string, string> render)
    {
        if (string.IsNullOrEmpty(template))
        {
            return string.Empty;
        }

        return PlaceholderRegex().Replace(template, m =>
        {
            var expression = m.Groups[1].Value.Trim();
            return render(expression, Format(ResolveExpression(expression, variables, inputs)));
        });
    }

    /// <summary>Lists the placeholder expressions in <paramref name="template"/>.</summary>
    /// <param name="template">The raw field value.</param>
    /// <returns>The expressions, in order.</returns>
    public static IEnumerable<string> Expressions(string? template) =>
        string.IsNullOrEmpty(template) ? [] : PlaceholderRegex().Matches(template).Select(m => m.Groups[1].Value.Trim());

    /// <summary>Resolves one placeholder expression (the text between the braces) to its raw value.</summary>
    /// <param name="expression">The expression.</param>
    /// <param name="variables">The run's variables.</param>
    /// <param name="inputs">The upstream element's output.</param>
    /// <returns>The value, or <see langword="null"/>.</returns>
    public static object? ResolveExpression(string expression, IReadOnlyDictionary<string, object?> variables, IReadOnlyDictionary<string, object?> inputs)
    {
        if (TryStrip(expression, "variables.", out var rest))
        {
            return ResolvePath(rest, variables);
        }

        if (TryStrip(expression, "inputs.", out rest) || TryStrip(expression, "prev.", out rest))
        {
            return ResolvePath(rest, inputs);
        }

        if (TryStrip(expression, "nodes.", out rest))
        {
            return ResolvePath(rest, variables);
        }

        if (TryStrip(expression, EnvKey + ".", out rest))
        {
            return variables.TryGetValue(EnvKey, out var env) ? ResolvePath(rest, env) : null;
        }

        if (TryStrip(expression, PropertiesKey + ".", out rest))
        {
            return variables.TryGetValue(PropertiesKey, out var props) ? ResolvePath(rest, props) : null;
        }

        if (inputs.TryGetValue(expression, out var fromInputs))
        {
            return fromInputs;
        }

        if (variables.TryGetValue(expression, out var fromVariables))
        {
            return fromVariables;
        }

        if (expression.Contains('.') || expression.Contains('['))
        {
            return ResolvePath(expression, inputs) ?? ResolvePath(expression, variables);
        }

        return null;
    }

    /// <summary>Formats a resolved value as text, like the host does.</summary>
    /// <param name="value">The value.</param>
    /// <returns>Its text form.</returns>
    public static string Format(object? value) => value switch
    {
        null => string.Empty,
        string s => s,
        bool b => b ? "true" : "false",
        IFormattable f when value is int or long or short or byte or double or float or decimal => f.ToString(null, CultureInfo.InvariantCulture),
        JsonElement { ValueKind: JsonValueKind.String } e => e.GetString() ?? string.Empty,
        JsonElement e => e.ToString(),
        _ => JsonSerializer.Serialize(value),
    };

    private static bool TryStrip(string expression, string prefix, out string rest)
    {
        if (expression.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            rest = expression[prefix.Length..];
            return true;
        }

        rest = string.Empty;
        return false;
    }

    private static object? ResolvePath(string path, object? root)
    {
        var current = root;
        foreach (var segment in path.Split('.'))
        {
            var match = SegmentRegex().Match(segment);
            var key = match.Success ? match.Groups[1].Value : segment;
            current = Member(current, key);
            if (current is null)
            {
                return null;
            }

            if (match.Success)
            {
                foreach (Match index in IndexRegex().Matches(match.Groups[2].Value))
                {
                    current = Item(current, int.Parse(index.Groups[1].Value, CultureInfo.InvariantCulture));
                    if (current is null)
                    {
                        return null;
                    }
                }
            }
        }

        return current;
    }

    private static object? Member(object? current, string key) => current switch
    {
        IReadOnlyDictionary<string, object?> d => d.TryGetValue(key, out var v) ? v : null,
        IDictionary<string, object?> d => d.TryGetValue(key, out var v) ? v : null,
        JsonElement { ValueKind: JsonValueKind.Object } e when e.TryGetProperty(key, out var p) => p,
        _ => null,
    };

    private static object? Item(object current, int index) => current switch
    {
        JsonElement { ValueKind: JsonValueKind.Array } e when index < e.GetArrayLength() => e[index],
        IList list when index < list.Count => list[index],
        _ => null,
    };
}
