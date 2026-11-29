using System.Diagnostics;
using System.Text;

public sealed record AdbCommandOutput(string Text, bool Truncated, int ExitCode);

public sealed class AdbClient
{
    private readonly string _adbPath = Environment.GetEnvironmentVariable("ADB_PATH") ?? "adb";

    public async Task<AdbCommandOutput> RunAsync(
        IEnumerable<string> arguments,
        CancellationToken cancellationToken,
        int maxOutputCharacters = 1_048_576,
        int timeoutSeconds = 90)
    {
        if (maxOutputCharacters is < 1 or > 4_194_304)
            throw new ArgumentOutOfRangeException(nameof(maxOutputCharacters));
        if (timeoutSeconds is < 1 or > 300)
            throw new ArgumentOutOfRangeException(nameof(timeoutSeconds));

        var startInfo = new ProcessStartInfo(_adbPath)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        foreach (var argument in arguments)
            startInfo.ArgumentList.Add(argument);

        using var process = new Process { StartInfo = startInfo };
        try
        {
            if (!process.Start())
                throw new InvalidOperationException("Não foi possível iniciar o Android Debug Bridge (adb). Instale platform-tools ou defina ADB_PATH.");
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            throw new InvalidOperationException("adb não foi encontrado. Instale Android platform-tools, coloque adb no PATH ou defina ADB_PATH.", ex);
        }

        var stdoutTask = ReadLimitedAsync(process.StandardOutput, maxOutputCharacters, cancellationToken);
        var stderrTask = ReadLimitedAsync(process.StandardError, 16_384, cancellationToken);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
        try
        {
            await process.WaitForExitAsync(timeout.Token);
        }
        catch (OperationCanceledException)
        {
            try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            if (!cancellationToken.IsCancellationRequested)
                throw new TimeoutException($"O comando adb excedeu {timeoutSeconds} segundos.");
            throw;
        }

        var stdout = await stdoutTask;
        var stderr = await stderrTask;
        var output = stdout.Text.Trim();
        if (process.ExitCode != 0)
        {
            var detail = string.IsNullOrWhiteSpace(stderr.Text) ? output : stderr.Text.Trim();
            throw new InvalidOperationException($"adb terminou com código {process.ExitCode}: {detail}");
        }

        return new AdbCommandOutput(output, stdout.Truncated, process.ExitCode);
    }

    private static async Task<(string Text, bool Truncated)> ReadLimitedAsync(
        StreamReader reader, int maximumCharacters, CancellationToken cancellationToken)
    {
        var buffer = new char[4096];
        var result = new StringBuilder(Math.Min(maximumCharacters, 16_384));
        var truncated = false;
        while (true)
        {
            var read = await reader.ReadAsync(buffer.AsMemory(), cancellationToken);
            if (read == 0) break;
            var remaining = maximumCharacters - result.Length;
            if (remaining > 0)
                result.Append(buffer, 0, Math.Min(read, remaining));
            if (read > remaining)
                truncated = true;
        }
        return (result.ToString(), truncated);
    }
}
