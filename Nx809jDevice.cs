using System.Security.Cryptography;
using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

public sealed record Nx809jDeviceStatus(
    string Serial,
    string Model,
    string Product,
    string BuildType,
    string AndroidRelease,
    string BuildFingerprint,
    string KernelRelease,
    bool RootAvailable);

public sealed record RootCommandResult(
    string Model,
    string Command,
    string Output,
    string OutputSha256,
    bool Truncated,
    DateTimeOffset ExecutedAt);

public sealed record KernelDiagnostics(
    Nx809jDeviceStatus Device,
    string ReadOnlyCommand,
    string Output,
    string OutputSha256,
    bool Truncated,
    DateTimeOffset CollectedAt);

public sealed record KernelConfigFlagsResult(
    string Model,
    string KernelRelease,
    string[] Flags,
    bool ConfigAvailable,
    string OutputSha256,
    DateTimeOffset CollectedAt);

public sealed record CollectedDeviceArtifact(
    string Model,
    string ArtifactKind,
    string RemotePath,
    string LocalPath,
    long ByteSize,
    string Sha256,
    DateTimeOffset CollectedAt);

public sealed record TouchSpiTraceResult(
    string Model,
    string AndroidRelease,
    string BuildType,
    string KernelRelease,
    int DurationMilliseconds,
    string[] TraceEvents,
    string LocalPath,
    string MetadataPath,
    long ByteSize,
    string Sha256,
    DateTimeOffset CollectedAt,
    string InterpretationLimitations,
    bool RemoteTemporaryFilesCleaned);

public sealed record TouchSpiTraceOutcome(
    string Status,
    string? FailureCode,
    string? Message,
    TouchSpiTraceResult? Capture);

public sealed record TouchSpiTraceReadiness(
    string Status,
    int? ActivePerfettoSessions,
    int AvailableTracepointCount,
    int RequiredTracepointCount,
    bool PerfettoAvailable,
    bool WatchdogAvailable,
    bool AdbShellStdinRoundTrip,
    string? PerfettoVersion,
    string Model,
    string KernelRelease,
    string? Detail,
    DateTimeOffset CheckedAt);

public sealed record AdbSyncTransportProbeResult(
    string Status,
    bool RoundTripPassed,
    bool RemoteTemporaryFileRemoved,
    bool LocalTemporaryFilesRemoved,
    int ByteCount,
    string? FailedStage,
    string? Detail,
    DateTimeOffset CheckedAt);

public sealed class PerfettoSessionBusyException() : InvalidOperationException(
    "Perfetto já tem uma sessão ativa; nenhuma nova captura foi iniciada.")
{
}

public sealed class TouchTraceStageException(
    string stage,
    string detail,
    bool timedOut,
    Exception innerException) : Exception(detail, innerException)
{
    public string Stage { get; } = stage;
    public bool TimedOut { get; } = timedOut;
    public bool? RemoteTemporaryFilesCleaned { get; internal set; }
}

public sealed class Nx809jDevice(AdbClient adb)
{
    private static readonly Regex PersistentOrDestructive = new(
        @"(?i)(?:\b(?:reboot|poweroff|shutdown|wipe|mkfs(?:\.\w+)?|fastboot|flash|dd|format|setenforce|rm|rmdir|mv|cp|truncate|parted|fdisk|mount|umount|chattr)\b|/dev/block/|\bpm\s+(?:clear|uninstall)\b|\bsettings\s+delete\b|\bsetprop\s+ro\.)",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);

    private static readonly Regex ReadOnlyRootCommandSegment = new(
        @"(?i)^\s*(?:getprop|uname|id|cat|zcat|ls|dmesg|grep|head|tail|wc|stat|sha256sum|ps|top|free|df)\b",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);

    private static readonly (string Group, string Name)[] TouchTraceEvents =
    [
        ("spi", "spi_message_submit"),
        ("spi", "spi_message_start"),
        ("spi", "spi_message_done"),
        ("spi", "spi_transfer_start"),
        ("spi", "spi_transfer_stop"),
        ("irq", "irq_handler_entry"),
        ("irq", "irq_handler_exit"),
        ("qup_spi_trace", "spi_log_info")
    ];

    private const int TouchTraceDurationMilliseconds = 8_000;
    private const int TouchTraceMaximumOutputBytes = 4 * 1024 * 1024;
    private const int TouchTraceRemoteTimeoutSeconds = 18;
    private const int TouchTraceRemoteKillGraceSeconds = 2;
    private const int TouchTraceAdbTimeoutSeconds = 25;

    public async Task<AdbSyncTransportProbeResult> ProbeAdbSyncTransportAsync(
        CancellationToken cancellationToken)
    {
        var device = await RequireNx809jAsync(cancellationToken);
        var probeId = Guid.NewGuid().ToString("N");
        var localDirectory = Path.Combine(Path.GetTempPath(), "NX809JDriverLab");
        var localSource = Path.Combine(localDirectory, $"adb-sync-{probeId}.src");
        var localCopy = Path.Combine(localDirectory, $"adb-sync-{probeId}.dst");
        var remotePath = $"/data/local/tmp/nx809j-adb-sync-{probeId}.probe";
        var expected = Encoding.ASCII.GetBytes($"NX809J-ADB-SYNC-PROBE-v1:{probeId}\n");
        var stage = "write_local_probe";
        string? failedStage = null;
        string? detail = null;
        var remoteMayExist = false;
        var roundTripPassed = false;
        var remoteRemoved = false;
        var localRemoved = false;

        try
        {
            Directory.CreateDirectory(localDirectory);
            await File.WriteAllBytesAsync(localSource, expected, cancellationToken);
            stage = "adb_push";
            remoteMayExist = true;
            await adb.RunAsync(["-s", device.Serial, "push", localSource, remotePath],
                cancellationToken, 4096, 15);
            stage = "adb_pull";
            await adb.RunAsync(["-s", device.Serial, "pull", remotePath, localCopy],
                cancellationToken, 4096, 15);
            stage = "compare_bytes";
            var received = await File.ReadAllBytesAsync(localCopy, cancellationToken);
            roundTripPassed = received.AsSpan().SequenceEqual(expected);
            if (!roundTripPassed)
                throw new InvalidOperationException("Os bytes recebidos diferem do marcador temporário enviado.");
        }
        catch (Exception exception) when (exception is IOException or InvalidOperationException or TimeoutException)
        {
            failedStage = stage;
            detail = exception.Message.Replace(device.Serial, "[serial]", StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (remoteMayExist)
            {
                try
                {
                    await adb.RunAsync(["-s", device.Serial, "shell", "rm", "-f", remotePath],
                        CancellationToken.None, 4096, 10);
                    await adb.RunAsync(["-s", device.Serial, "shell", "test", "!", "-e", remotePath],
                        CancellationToken.None, 4096, 10);
                    remoteRemoved = true;
                }
                catch (Exception exception) when (exception is IOException or InvalidOperationException or TimeoutException)
                {
                    if (failedStage is null)
                    {
                        failedStage = "cleanup_remote_probe";
                        detail = exception.Message.Replace(device.Serial, "[serial]", StringComparison.OrdinalIgnoreCase);
                    }
                }
            }
            else
            {
                remoteRemoved = true;
            }

            try
            {
                if (File.Exists(localSource)) File.Delete(localSource);
                if (File.Exists(localCopy)) File.Delete(localCopy);
                localRemoved = true;
            }
            catch (IOException exception)
            {
                if (failedStage is null)
                {
                    failedStage = "cleanup_local_probe";
                    detail = exception.Message;
                }
            }
        }

        var passed = roundTripPassed && remoteRemoved && localRemoved;
        return new AdbSyncTransportProbeResult(
            passed ? "passed" : "failed", roundTripPassed, remoteRemoved, localRemoved,
            expected.Length, failedStage, detail, DateTimeOffset.UtcNow);
    }

    public async Task<TouchSpiTraceReadiness> InspectTouchSpiTraceReadinessAsync(
        CancellationToken cancellationToken)
    {
        var device = await RequireNx809jAsync(cancellationToken);
        var kernelRelease = (await adb.RunAsync(
            ["-s", device.Serial, "shell", "uname", "-r"], cancellationToken, 4096, 10)).Text;
        var buildType = await GetPropAsync(device.Serial, "ro.build.type", cancellationToken);
        if (!string.Equals(buildType, "userdebug", StringComparison.Ordinal))
            return new TouchSpiTraceReadiness("unsupported", null, 0, TouchTraceEvents.Length,
                false, false, false, null, device.Model, kernelRelease,
                $"A coleta requer userdebug; o aparelho informou '{buildType}'.", DateTimeOffset.UtcNow);

        await EnsureRootAsync(device.Serial, cancellationToken);
        var perfettoAvailable = await IsExecutableAsync(device.Serial, "/system/bin/perfetto", cancellationToken);
        var watchdogAvailable = await IsExecutableAsync(device.Serial, "/system/bin/timeout", cancellationToken);
        if (!perfettoAvailable || !watchdogAvailable)
            return new TouchSpiTraceReadiness("unsupported", null, 0, TouchTraceEvents.Length,
                perfettoAvailable, watchdogAvailable, false, null, device.Model, kernelRelease,
                "Perfetto ou o watchdog /system/bin/timeout não está disponível.", DateTimeOffset.UtcNow);

        var state = await adb.RunAsync(
            ["-s", device.Serial, "shell", "/system/bin/perfetto", "--query"], cancellationToken, 65_536, 10);
        var sessionMatch = Regex.Match(
            state.Text, @"(?m)^\s*Tracing sessions:\s*(?<count>\d+)\b", RegexOptions.CultureInvariant);
        if (!sessionMatch.Success || !int.TryParse(sessionMatch.Groups["count"].Value, out var activeSessions))
            return new TouchSpiTraceReadiness("unknown", null, 0, TouchTraceEvents.Length,
                perfettoAvailable, watchdogAvailable, false, null, device.Model, kernelRelease,
                "Perfetto não retornou a contagem de sessões; não inicie uma captura.", DateTimeOffset.UtcNow);

        var adbShellStdinRoundTrip = false;
        var sentinel = Encoding.ASCII.GetBytes("nx809j-driver-lab-stdin-probe-v1");
        try
        {
            var echo = await adb.RunBinaryWithInputAsync(
                ["-s", device.Serial, "shell", "-T", "/system/bin/cat"], sentinel,
                cancellationToken, 128, 5);
            var echoedText = Encoding.ASCII.GetString(echo).Replace("\r\n", "\n", StringComparison.Ordinal).TrimEnd('\n');
            adbShellStdinRoundTrip = string.Equals(echoedText, Encoding.ASCII.GetString(sentinel), StringComparison.Ordinal);
        }
        catch (Exception exception) when (exception is TimeoutException or InvalidOperationException)
        {
            // Report the transport probe as failed without blocking the remaining read-only checks.
        }

        string? perfettoVersion = null;
        try
        {
            perfettoVersion = (await adb.RunAsync(
                ["-s", device.Serial, "exec-out", "/system/bin/perfetto", "--version"],
                cancellationToken, 4096, 10)).Text;
        }
        catch (InvalidOperationException)
        {
            // The shell query below remains the authoritative session-state check.
        }

        var availableTracepoints = 0;
        foreach (var traceEvent in TouchTraceEvents)
        {
            var traceEventIdPath = $"/sys/kernel/tracing/events/{traceEvent.Group}/{traceEvent.Name}/id";
            try
            {
                var id = await adb.RunAsync(
                    ["-s", device.Serial, "shell", "su", "0", "cat", traceEventIdPath], cancellationToken, 4096, 10);
                if (int.TryParse(id.Text, out _))
                    availableTracepoints++;
            }
            catch (InvalidOperationException)
            {
                // Keep the count only; this fixed read-only probe never enables a tracepoint.
            }
        }

        var status = activeSessions > 0 ? "busy"
            : availableTracepoints != TouchTraceEvents.Length ? "unsupported"
            : !adbShellStdinRoundTrip ? "transport_failed"
            : "ready";
        var detail = activeSessions > 0
            ? "Existe sessão Perfetto ativa; nenhuma nova captura deve começar."
            : availableTracepoints != TouchTraceEvents.Length
                ? "Um ou mais tracepoints SPI/IRQ fixos não estão disponíveis."
                : !adbShellStdinRoundTrip
                    ? "A prova de ida e volta de stdin/stdout pelo adb shell -T falhou; não inicie captura."
                : "Pré-checagens passaram; a captura ainda exige consentimento atual do usuário.";
        return new TouchSpiTraceReadiness(status, activeSessions, availableTracepoints,
            TouchTraceEvents.Length, perfettoAvailable, watchdogAvailable, adbShellStdinRoundTrip,
            perfettoVersion, device.Model,
            kernelRelease, detail, DateTimeOffset.UtcNow);
    }

    private async Task<bool> IsExecutableAsync(
        string serial, string path, CancellationToken cancellationToken)
    {
        try
        {
            await adb.RunAsync(["-s", serial, "shell", "test", "-x", path],
                cancellationToken, 4096, 10);
            return true;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    public async Task<Nx809jDeviceStatus> GetStatusAsync(CancellationToken cancellationToken)
    {
        var device = await RequireNx809jAsync(cancellationToken);
        var rootAvailable = false;
        try
        {
            var root = await adb.RunAsync(
                ["-s", device.Serial, "shell", "su", "0", "id", "-u"], cancellationToken, 4096, 10);
            rootAvailable = root.Text == "0";
        }
        catch (InvalidOperationException)
        {
            rootAvailable = false;
        }
        var release = await adb.RunAsync(["-s", device.Serial, "shell", "uname", "-r"], cancellationToken, 4096, 10);
        return new Nx809jDeviceStatus(
            device.Serial,
            device.Model,
            await GetPropAsync(device.Serial, "ro.product.device", cancellationToken),
            await GetPropAsync(device.Serial, "ro.build.type", cancellationToken),
            await GetPropAsync(device.Serial, "ro.build.version.release", cancellationToken),
            await GetPropAsync(device.Serial, "ro.build.fingerprint", cancellationToken),
            release.Text,
            rootAvailable);
    }

    private async Task<RootCommandResult> RunRootCommandAsync(
        string command,
        int timeoutSeconds,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(command) || command.Length > 2048 || command.Contains('\0'))
            throw new ArgumentException("command precisa ter entre 1 e 2048 caracteres e não pode conter NUL.", nameof(command));
        if (timeoutSeconds is < 1 or > 120)
            throw new ArgumentOutOfRangeException(nameof(timeoutSeconds), "timeout_seconds aceita de 1 a 120.");
        if (PersistentOrDestructive.IsMatch(command))
            throw new InvalidOperationException("O comando foi recusado porque pode apagar dados, reiniciar, gravar partições ou alterar a política de segurança do aparelho.");
        var readOnly = !command.Any(character => character is '\r' or '\n' or ';' or '>' or '<' or '`' or '$') &&
            !Regex.IsMatch(command, @"(?i)\bdmesg\s+-c\b", RegexOptions.CultureInvariant) &&
            Regex.Split(command, @"\s+\|\s+").All(ReadOnlyRootCommandSegment.IsMatch);
        if (!readOnly)
            throw new InvalidOperationException("Este MCP permite apenas comandos root de leitura. Mutações de tracefs, carregamento de módulos, reinicialização e gravação estão fora do protocolo de coleta.");

        var device = await RequireNx809jAsync(cancellationToken);
        await EnsureRootAsync(device.Serial, cancellationToken);
        var remote = $"su 0 sh -c {QuoteForPosixShell(command)}";
        var output = await adb.RunAsync(
            ["-s", device.Serial, "shell", remote], cancellationToken, 65_536, timeoutSeconds);
        return new RootCommandResult(
            device.Model, command, output.Text, Sha256(output.Text), output.Truncated, DateTimeOffset.UtcNow);
    }

    public async Task<KernelDiagnostics> CollectKernelDiagnosticsAsync(CancellationToken cancellationToken)
    {
        var device = await GetStatusAsync(cancellationToken);
        if (!device.RootAvailable)
            throw new InvalidOperationException("O root nativo via su não está disponível.");

        const string modulesCommand = "cat /proc/modules | head -n 160";
        const string messagesCommand = "dmesg | grep -iE 'touch|tpd|finger|input|i2c|spi|goodix|synaptics|focaltech' | tail -n 160";
        var modules = await RunRootCommandAsync(modulesCommand, 25, cancellationToken);
        var messages = await RunRootCommandAsync(messagesCommand, 25, cancellationToken);
        var combined = $"== /proc/modules ==\n{modules.Output}\n== filtered dmesg ==\n{messages.Output}";
        return new KernelDiagnostics(device, $"{modulesCommand}; {messagesCommand}", combined,
            Sha256(combined), modules.Truncated || messages.Truncated, messages.ExecutedAt);
    }

    public async Task<KernelConfigFlagsResult> CollectKernelConfigFlagsAsync(CancellationToken cancellationToken)
    {
        var device = await RequireNx809jAsync(cancellationToken);
        await EnsureRootAsync(device.Serial, cancellationToken);

        try
        {
            await adb.RunAsync(
                ["-s", device.Serial, "shell", "su", "0", "test", "-r", "/proc/config.gz"], cancellationToken, 4096, 10);
        }
        catch (InvalidOperationException ex)
        {
            throw new NotSupportedException("/proc/config.gz não está legível neste kernel; a consulta encerrou sem tentar outra fonte.", ex);
        }

        const string command = "zcat /proc/config.gz | grep -E '^(CONFIG_MODVERSIONS|CONFIG_EXTENDED_MODVERSIONS|CONFIG_MODULE_REL_CRCS|CONFIG_IKCONFIG_PROC|CONFIG_LTO_CLANG|CONFIG_CFI_CLANG)='";
        var kernelRelease = (await adb.RunAsync(
            ["-s", device.Serial, "shell", "uname", "-r"], cancellationToken, 4096, 10)).Text;

        string output;
        try
        {
            output = (await RunRootCommandAsync(command, 20, cancellationToken)).Output;
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("código 1: sem detalhes", StringComparison.Ordinal))
        {
            output = string.Empty;
        }

        var flags = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(line => line.StartsWith("CONFIG_", StringComparison.Ordinal) && line.Contains('='))
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)
            .ToArray();
        return new KernelConfigFlagsResult(
            device.Model, kernelRelease, flags, true, Sha256(output), DateTimeOffset.UtcNow);
    }

    public async Task<TouchSpiTraceResult> CollectTouchSpiTraceAsync(
        bool consentToOneBoundedCapture,
        CancellationToken cancellationToken)
    {
        if (!consentToOneBoundedCapture)
            throw new InvalidOperationException("A captura foi recusada: confirme explicitamente uma única coleta Perfetto de 8 segundos.");

        var device = await RequireNx809jAsync(cancellationToken);
        var buildType = await GetPropAsync(device.Serial, "ro.build.type", cancellationToken);
        if (!string.Equals(buildType, "userdebug", StringComparison.Ordinal))
            throw new InvalidOperationException($"A coleta exige a ROM userdebug prevista no protocolo; o aparelho informou build type '{buildType}'.");

        var androidRelease = await GetPropAsync(device.Serial, "ro.build.version.release", cancellationToken);
        var kernelRelease = (await adb.RunAsync(
            ["-s", device.Serial, "shell", "uname", "-r"], cancellationToken, 4096, 10)).Text;
        await EnsureRootAsync(device.Serial, cancellationToken);

        try
        {
            await adb.RunAsync(
                ["-s", device.Serial, "shell", "test", "-x", "/system/bin/perfetto"], cancellationToken, 4096, 10);
        }
        catch (InvalidOperationException ex)
        {
            throw new NotSupportedException("/system/bin/perfetto não está disponível; a coleta parou sem tocar no tracefs.", ex);
        }

        try
        {
            await adb.RunAsync(
                ["-s", device.Serial, "shell", "test", "-x", "/system/bin/timeout"], cancellationToken, 4096, 10);
        }
        catch (InvalidOperationException ex)
        {
            throw new NotSupportedException("/system/bin/timeout não está disponível para limitar o processo Perfetto no aparelho.", ex);
        }

        var perfettoState = await adb.RunAsync(
            ["-s", device.Serial, "shell", "/system/bin/perfetto", "--query"], cancellationToken, 65_536, 10);
        var activeSessionMatch = Regex.Match(
            perfettoState.Text, @"(?m)^\s*Tracing sessions:\s*(?<count>\d+)\b",
            RegexOptions.CultureInvariant);
        if (!activeSessionMatch.Success || !int.TryParse(activeSessionMatch.Groups["count"].Value, out var activeSessions))
            throw new NotSupportedException("Perfetto não retornou a contagem de sessões; a coleta parou sem iniciar um trace.");
        if (activeSessions > 0)
            throw new PerfettoSessionBusyException();

        foreach (var traceEvent in TouchTraceEvents)
        {
            var traceEventIdPath = $"/sys/kernel/tracing/events/{traceEvent.Group}/{traceEvent.Name}/id";
            try
            {
                var id = await adb.RunAsync(
                    ["-s", device.Serial, "shell", "su", "0", "cat", traceEventIdPath], cancellationToken, 4096, 10);
                if (!int.TryParse(id.Text, out _))
                    throw new NotSupportedException($"O tracepoint {traceEvent.Group}/{traceEvent.Name} não retornou um ID válido.");
            }
            catch (InvalidOperationException ex)
            {
                throw new NotSupportedException(
                    $"O tracepoint {traceEvent.Group}/{traceEvent.Name} não está disponível. A coleta parou sem habilitar eventos manualmente.", ex);
            }
        }

        var config = new StringBuilder()
            .Append("duration_ms: ").Append(TouchTraceDurationMilliseconds).AppendLine()
            .AppendLine("unique_session_name: \"nx809j-touch-spi\"")
            .AppendLine("buffers { size_kb: 2048 fill_policy: DISCARD }")
            .AppendLine("data_sources { config { name: \"linux.ftrace\" ftrace_config {");
        foreach (var traceEvent in TouchTraceEvents)
            config.Append("ftrace_events: \"").Append(traceEvent.Group).Append('/').Append(traceEvent.Name).AppendLine("\"");
        config.AppendLine("} } }");
        var artifactDirectory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "NX809JDriverLab", "MCP", "artifacts");
        Directory.CreateDirectory(artifactDirectory);
        var transferId = Guid.NewGuid().ToString("N");
        var configPath = Path.Combine(artifactDirectory, $".touch-spi-{transferId}.pbtxt");
        var stagingPath = Path.Combine(artifactDirectory, $".touch-spi-{transferId}.trace.part");
        var remoteConfigPath = $"/data/local/tmp/nx809j-touch-spi-{transferId}.pbtxt";
        var remoteTracePath = $"/data/local/tmp/nx809j-touch-spi-{transferId}.perfetto-trace";
        var traceBytes = Array.Empty<byte>();
        var traceFileSize = 0L;
        var remoteFilesMayExist = false;
        var remoteCleanupAttempted = false;
        var remoteTemporaryFilesCleaned = false;
        var stage = "write_local_config";
        TouchTraceStageException? stageFailure = null;

        try
        {
            await File.WriteAllTextAsync(configPath, config.ToString(), new UTF8Encoding(false), cancellationToken);
            remoteFilesMayExist = true;
            stage = "push_config";
            await adb.RunAsync(
                ["-s", device.Serial, "push", configPath, remoteConfigPath], cancellationToken, 4096, 15);

            stage = "run_perfetto";
            await adb.RunAsync(
                ["-s", device.Serial, "shell", "-T", "/system/bin/timeout", "-k",
                 $"{TouchTraceRemoteKillGraceSeconds}s", $"{TouchTraceRemoteTimeoutSeconds}s",
                 "/system/bin/perfetto", "--txt", "-c", remoteConfigPath, "-o", remoteTracePath],
                cancellationToken, 4096, TouchTraceAdbTimeoutSeconds);

            stage = "stat_trace";
            var sizeResult = await adb.RunAsync(
                ["-s", device.Serial, "shell", "stat", "-c", "%s", remoteTracePath],
                cancellationToken, 4096, 10);
            if (!long.TryParse(sizeResult.Text.Trim(), out traceFileSize) || traceFileSize < 32)
                throw new InvalidOperationException("Perfetto encerrou sem produzir um trace válido; nenhum arquivo de evidência foi gravado.");
            if (traceFileSize > TouchTraceMaximumOutputBytes)
                throw new InvalidOperationException($"O trace no aparelho excedeu o limite de {TouchTraceMaximumOutputBytes} bytes; a cópia foi recusada.");

            stage = "pull_trace";
            await adb.RunAsync(
                ["-s", device.Serial, "pull", remoteTracePath, stagingPath],
                cancellationToken, 4096, TouchTraceAdbTimeoutSeconds);
            traceBytes = await File.ReadAllBytesAsync(stagingPath, cancellationToken);
            if (traceBytes.LongLength != traceFileSize || traceBytes.Length < 32)
                throw new InvalidOperationException("O tamanho do trace recebido não corresponde ao arquivo temporário no aparelho.");
        }
        catch (Exception exception) when (exception is InvalidOperationException or TimeoutException or IOException)
        {
            var safeDetail = exception.Message.Replace(device.Serial, "[serial]", StringComparison.OrdinalIgnoreCase);
            stageFailure = new TouchTraceStageException(stage, safeDetail, exception is TimeoutException, exception);
            throw stageFailure;
        }
        finally
        {
            if (remoteFilesMayExist && !remoteCleanupAttempted)
            {
                remoteCleanupAttempted = true;
                remoteTemporaryFilesCleaned = await TryCleanupRemoteTouchTraceAsync(
                    device.Serial, remoteConfigPath, remoteTracePath);
            }
            if (stageFailure is not null && remoteFilesMayExist)
                stageFailure.RemoteTemporaryFilesCleaned = remoteTemporaryFilesCleaned;
            if (File.Exists(configPath))
                File.Delete(configPath);
            if (File.Exists(stagingPath))
                File.Delete(stagingPath);
        }

        var sha256 = Convert.ToHexStringLower(SHA256.HashData(traceBytes));
        var collectedAt = DateTimeOffset.UtcNow;
        var finalPath = Path.Combine(artifactDirectory, $"touch-spi-{sha256}.perfetto-trace");
        var metadataPath = Path.Combine(artifactDirectory, $"touch-spi-{sha256}.json");

        try
        {
            if (File.Exists(finalPath))
            {
                var existingHash = Convert.ToHexStringLower(
                    SHA256.HashData(await File.ReadAllBytesAsync(finalPath, cancellationToken)));
                if (!string.Equals(existingHash, sha256, StringComparison.Ordinal))
                    throw new InvalidOperationException("O arquivo local existente não corresponde ao hash do trace recebido.");
            }
            else
            {
                await File.WriteAllBytesAsync(stagingPath, traceBytes, cancellationToken);
                File.Move(stagingPath, finalPath);
            }

            var traceEventNames = TouchTraceEvents.Select(traceEvent => $"{traceEvent.Group}/{traceEvent.Name}").ToArray();
            var metadata = new
            {
                schemaVersion = 1,
                model = device.Model,
                androidRelease,
                buildType,
                kernelRelease,
                source = "Perfetto linux.ftrace",
                durationMilliseconds = TouchTraceDurationMilliseconds,
                maximumTraceBytes = TouchTraceMaximumOutputBytes,
                traceEvents = traceEventNames,
                byteSize = traceBytes.LongLength,
                sha256,
                remoteTemporaryFilesCleaned,
                userConfirmedOneBoundedCapture = true,
                collectedAt,
                interpretationLimitations = "Shows SPI and IRQ events during the touch window. It does not provide a C function call graph, prove function semantics, or validate a candidate kernel module."
            };
            await File.WriteAllTextAsync(metadataPath,
                JsonSerializer.Serialize(metadata, new JsonSerializerOptions { WriteIndented = true }), cancellationToken);

            return new TouchSpiTraceResult(
                device.Model, androidRelease, buildType, kernelRelease, TouchTraceDurationMilliseconds,
                traceEventNames, finalPath, metadataPath, traceBytes.LongLength, sha256, collectedAt,
                metadata.interpretationLimitations, remoteTemporaryFilesCleaned);
        }
        finally
        {
            if (File.Exists(stagingPath))
                File.Delete(stagingPath);
        }
    }

    private async Task<bool> TryCleanupRemoteTouchTraceAsync(
        string serial, string configPath, string tracePath)
    {
        try
        {
            var state = await adb.RunAsync(
                ["-s", serial, "shell", "/system/bin/perfetto", "--query"],
                CancellationToken.None, 65_536, 10);
            var sessionMatch = Regex.Match(
                state.Text, @"(?m)^\s*Tracing sessions:\s*(?<count>\d+)\b", RegexOptions.CultureInvariant);
            if (!sessionMatch.Success || !int.TryParse(sessionMatch.Groups["count"].Value, out var activeSessions) || activeSessions != 0)
                return false;

            await adb.RunAsync(
                ["-s", serial, "shell", "rm", "-f", configPath, tracePath],
                CancellationToken.None, 4096, 10);
            await adb.RunAsync(
                ["-s", serial, "shell", "test", "!", "-e", configPath],
                CancellationToken.None, 4096, 10);
            await adb.RunAsync(
                ["-s", serial, "shell", "test", "!", "-e", tracePath],
                CancellationToken.None, 4096, 10);
            return true;
        }
        catch (Exception exception) when (exception is InvalidOperationException or TimeoutException)
        {
            return false;
        }
    }

    public async Task<CollectedDeviceArtifact> CollectKheadersModuleAsync(CancellationToken cancellationToken)
    {
        const string remotePath = "/system_dlkm/lib/modules/kheaders.ko";
        const long maximumBytes = 20 * 1024 * 1024;

        var device = await RequireNx809jAsync(cancellationToken);
        await EnsureRootAsync(device.Serial, cancellationToken);

        var sizeResult = await RunRootCommandAsync($"stat -c %s {remotePath}", 15, cancellationToken);
        if (!long.TryParse(sizeResult.Output.Trim(), out var remoteSize) || remoteSize is < 20 or > maximumBytes)
            throw new InvalidOperationException("O kheaders.ko do aparelho não tem tamanho válido ou excede o limite local de 20 MiB.");

        var artifactDirectory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "NX809JDriverLab", "MCP", "artifacts");
        Directory.CreateDirectory(artifactDirectory);
        var stagingPath = Path.Combine(artifactDirectory, $".kheaders-{Guid.NewGuid():N}.ko.part");

        try
        {
            var bytes = await adb.RunBinaryAsync(
                ["-s", device.Serial, "exec-out", "su", "0", "cat", remotePath],
                cancellationToken, checked((int)maximumBytes), 120);
            if (bytes.LongLength != remoteSize)
                throw new InvalidOperationException("O tamanho do fluxo binário não corresponde ao tamanho lido no telefone.");
            if (bytes.Length < 20 || bytes[0] != 0x7F || bytes[1] != (byte)'E' || bytes[2] != (byte)'L' ||
                bytes[3] != (byte)'F' || bytes[4] != 2 || bytes[5] != 1 ||
                BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(18, 2)) != 183)
                throw new InvalidOperationException("O arquivo transferido não é um módulo ELF64 little-endian AArch64.");

            var sha256 = Convert.ToHexStringLower(SHA256.HashData(bytes));
            var finalPath = Path.Combine(artifactDirectory, $"kheaders-{sha256}.ko");
            if (File.Exists(finalPath))
            {
                var existingHash = Convert.ToHexStringLower(SHA256.HashData(await File.ReadAllBytesAsync(finalPath, cancellationToken)));
                if (!string.Equals(existingHash, sha256, StringComparison.Ordinal))
                    throw new InvalidOperationException("O arquivo local existente não corresponde ao SHA-256 calculado.");
            }
            else
            {
                await File.WriteAllBytesAsync(stagingPath, bytes, cancellationToken);
                File.Move(stagingPath, finalPath);
            }

            return new CollectedDeviceArtifact(
                device.Model, "system_dlkm_kheaders_module", remotePath, finalPath,
                bytes.LongLength, sha256, DateTimeOffset.UtcNow);
        }
        finally
        {
            if (File.Exists(stagingPath))
                File.Delete(stagingPath);
        }
    }

    private async Task<ConnectedDevice> RequireNx809jAsync(CancellationToken cancellationToken)
    {
        var output = await adb.RunAsync(["devices", "-l"], cancellationToken, 32_768, 10);
        var devices = output.Text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(line => !line.StartsWith("List of devices attached", StringComparison.OrdinalIgnoreCase))
            .Select(line => line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
            .Where(parts => parts.Length >= 2)
            .ToArray();
        if (devices.Length != 1 || devices[0][1] != "device")
            throw new InvalidOperationException($"Conecte exatamente um aparelho autorizado por ADB. Linhas de dispositivo encontradas: {devices.Length}.");

        var serial = devices[0][0];
        var model = await GetPropAsync(serial, "ro.product.model", cancellationToken);
        if (!string.Equals(model, "NX809J", StringComparison.Ordinal))
            throw new InvalidOperationException($"Este MCP só opera no NX809J; o aparelho conectado informou '{model}'.");
        return new ConnectedDevice(serial, model);
    }

    private async Task EnsureRootAsync(string serial, CancellationToken cancellationToken)
    {
        var output = await adb.RunAsync(["-s", serial, "shell", "su", "0", "id", "-u"], cancellationToken, 4096, 10);
        if (output.Text != "0")
            throw new InvalidOperationException("O comando su 0 id -u não confirmou UID 0.");
    }

    private async Task<string> GetPropAsync(string serial, string property, CancellationToken cancellationToken)
    {
        var output = await adb.RunAsync(["-s", serial, "shell", "getprop", property], cancellationToken, 8192, 10);
        return output.Text;
    }

    private static string QuoteForPosixShell(string value) => "'" + value.Replace("'", "'\\''", StringComparison.Ordinal) + "'";

    private static string Sha256(string text) => Convert.ToHexStringLower(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(text)));

    private sealed record ConnectedDevice(string Serial, string Model);
}
