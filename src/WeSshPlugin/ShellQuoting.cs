namespace WeSshPlugin;

/// <summary>POSIX shell quoting for values that are put into a command line.</summary>
internal static class ShellQuoting
{
    /// <summary>Characters that change how a POSIX shell reads an unquoted word.</summary>
    private static readonly char[] Special =
        [' ', '\t', '\n', '\r', ';', '&', '|', '<', '>', '(', ')', '$', '`', '\\', '"', '\'', '*', '?', '[', ']', '#', '~', '=', '%', '{', '}', '!'];

    /// <summary>
    /// Wraps <paramref name="value"/> in single quotes so that sh, bash, zsh, dash and ash read it as one literal
    /// word: nothing inside single quotes is special except the single quote itself, which becomes <c>'\''</c>.
    /// </summary>
    /// <param name="value">The value.</param>
    /// <returns>The quoted word (<c>''</c> for an empty value).</returns>
    public static string Quote(string value) => "'" + value.Replace("'", "'\\''", StringComparison.Ordinal) + "'";

    /// <summary>Whether the value would be read as more than plain text if put into a command unquoted.</summary>
    /// <param name="value">The value.</param>
    /// <returns><see langword="true"/> if it contains shell metacharacters or whitespace.</returns>
    public static bool HasSpecialCharacters(string value) => value.IndexOfAny(Special) >= 0;
}
