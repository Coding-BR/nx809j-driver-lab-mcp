using System.Security.Cryptography;
using System.Buffers.Binary;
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

public sealed record StagedKernelModule(
    string ModuleName,
    string DevicePath,
    string Sha256,
    long ByteSize,
    bool HubCandidateHashMatched,
    string Instruction);

public sealed record CollectedDeviceArtifact(
    string Model,
    string ArtifactKind,
    string RemotePath,
    string LocalPath,
    long ByteSize,
    string Sha256,
    DateTimeOffset CollectedAt);

public sealed class Nx809jDevice(AdbClient adb)
{
    private static readonly Regex PersistentOrDestructive = new(
        @"(?i)(?:\b(?:reboot|poweroff|shutdown|wipe|mkfs(?:\.\w+)?|fastboot|flash|dd|format|setenforce|rm|rmdir|mv|cp|truncate|parted|fdisk|mount|umount|chattr)\b|/dev/block/|\bpm\s+(?:clear|uninstall)\b|\bsettings\s+delete\b|\bsetprop\s+ro\.)",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);

    private static readonly Regex ReadOnlyRootCommandSegment = new(
        @"(?i)^\s*(?:getprop|uname|id|cat|zcat|ls|dmesg|grep|head|tail|wc|stat|sha256sum|ps|top|free|df)\b",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);

    private static readonly Regex AllowedTemporaryMutation = new(
        @"(?i)^\s*(?:echo\s+(?:0|1|nop)\s*>\s*/sys/kernel/(?:tracing|debug/tracing)/[a-z0-9_./-]+|insmod\s+/data/local/tmp/nx809j-driver-lab/[a-f0-9]{64}\.ko|rmmod\s+[a-z0-9_]+)\s*$",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);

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

    public async Task<RootCommandResult> RunRootCommandAsync(
        string command,
        bool allowTemporaryChanges,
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
        var allowedTemporaryMutation = allowTemporaryChanges && AllowedTemporaryMutation.IsMatch(command) &&
            !command.Split('/', StringSplitOptions.RemoveEmptyEntries).Contains("..", StringComparer.Ordinal);
        if (!readOnly && !allowedTemporaryMutation)
            throw new InvalidOperationException("Use um comando de leitura permitido. Testes temporários aceitos: toggle de tracefs, insmod apenas de .ko na pasta MCP e rmmod; outras mutações são recusadas.");
        if (allowTemporaryChanges && PersistentOrDestructive.IsMatch(command))
            throw new InvalidOperationException("O comando pode alterar dados persistentes ou segurança do aparelho e foi recusado.");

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
        var modules = await RunRootCommandAsync(modulesCommand, false, 25, cancellationToken);
        var messages = await RunRootCommandAsync(messagesCommand, false, 25, cancellationToken);
        var combined = $"== /proc/modules ==\n{modules.Output}\n== filtered dmesg ==\n{messages.Output}";
        return new KernelDiagnostics(device, $"{modulesCommand}; {messagesCommand}", combined,
            Sha256(combined), modules.Truncated || messages.Truncated, messages.ExecutedAt);
    }

    public async Task<StagedKernelModule> StageCandidateModuleAsync(
        string moduleName,
        string localPath,
        string expectedCandidateSha256,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(moduleName) || moduleName.Length > 80)
            throw new ArgumentException("module_name inválido.", nameof(moduleName));
        if (!Regex.IsMatch(expectedCandidateSha256, @"^[a-f0-9]{64}$", RegexOptions.CultureInvariant))
            throw new ArgumentException("expected_candidate_sha256 precisa ser SHA-256 hexadecimal minúsculo.", nameof(expectedCandidateSha256));
        if (string.IsNullOrWhiteSpace(localPath))
            throw new ArgumentException("local_path é obrigatório.", nameof(localPath));

        var fullPath = Path.GetFullPath(localPath);
        var file = new FileInfo(fullPath);
        if (!file.Exists || !string.Equals(file.Extension, ".ko", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Informe um arquivo .ko existente no computador.");
        if (file.Length is < 20 or > 20 * 1024 * 1024)
            throw new InvalidOperationException("O módulo precisa ter entre 20 bytes e 20 MiB.");

        var bytes = await File.ReadAllBytesAsync(fullPath, cancellationToken);
        if (bytes.Length < 20 || bytes[0] != 0x7F || bytes[1] != (byte)'E' || bytes[2] != (byte)'L' ||
            bytes[3] != (byte)'F' || bytes[4] != 2 || bytes[5] != 1 ||
            BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(18, 2)) != 183)
            throw new InvalidOperationException("O artefato não é um ELF64 little-endian para AArch64.");

        var sha256 = Convert.ToHexStringLower(SHA256.HashData(bytes));
        if (!string.Equals(sha256, expectedCandidateSha256, StringComparison.Ordinal))
            throw new InvalidOperationException("O SHA-256 local não corresponde ao candidate_sha256 do Hub.");

        var device = await RequireNx809jAsync(cancellationToken);
        await EnsureRootAsync(device.Serial, cancellationToken);
        const string remoteDirectory = "/data/local/tmp/nx809j-driver-lab";
        var remotePath = $"{remoteDirectory}/{sha256}.ko";
        await adb.RunAsync(["-s", device.Serial, "shell", "mkdir", "-p", remoteDirectory], cancellationToken, 4096, 15);
        await adb.RunAsync(["-s", device.Serial, "push", fullPath, remotePath], cancellationToken, 16_384, 120);
        await adb.RunAsync(["-s", device.Serial, "shell", "su", "0", "chmod", "0700", remoteDirectory], cancellationToken, 4096, 10);
        await adb.RunAsync(["-s", device.Serial, "shell", "su", "0", "chmod", "0600", remotePath], cancellationToken, 4096, 10);
        var remoteHash = await adb.RunAsync(["-s", device.Serial, "shell", "su", "0", "sha256sum", remotePath], cancellationToken, 4096, 15);
        var returnedHash = remoteHash.Text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
        if (!string.Equals(returnedHash, sha256, StringComparison.Ordinal))
            throw new InvalidOperationException("O SHA-256 do arquivo staged no telefone não confere; não execute insmod.");

        return new StagedKernelModule(moduleName, remotePath, sha256, bytes.Length, true,
            $"Para carregar somente durante o teste, chame run_nx809j_root_command com command=insmod {remotePath} e allow_temporary_changes=true. Remova o módulo com rmmod quando o teste terminar.");
    }

    public async Task<CollectedDeviceArtifact> CollectKheadersModuleAsync(CancellationToken cancellationToken)
    {
        const string remotePath = "/system_dlkm/lib/modules/kheaders.ko";
        const long maximumBytes = 20 * 1024 * 1024;

        var device = await RequireNx809jAsync(cancellationToken);
        await EnsureRootAsync(device.Serial, cancellationToken);

        var sizeResult = await RunRootCommandAsync($"stat -c %s {remotePath}", false, 15, cancellationToken);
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
