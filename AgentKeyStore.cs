using System.Security.Cryptography;
using System.Text;

public sealed class AgentKeyStore : IDisposable
{
    private const string KeyPurposePrefix = "NX809J-DRIVER-LAB\0";
    private readonly ECDsa _key;
    private readonly object _gate = new();

    public AgentKeyStore()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("O MCP local usa DPAPI para proteger a chave de assinatura e requer Windows.");

        var configuredPath = Environment.GetEnvironmentVariable("NX809J_AGENT_KEY_PATH");
        var keyPath = string.IsNullOrWhiteSpace(configuredPath)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "NX809JDriverLab", "MCP", "agent-signing-key.dpapi")
            : Path.GetFullPath(configuredPath);
        Directory.CreateDirectory(Path.GetDirectoryName(keyPath)!);

        if (File.Exists(keyPath))
        {
            var protectedBytes = File.ReadAllBytes(keyPath);
            var privateBytes = ProtectedData.Unprotect(protectedBytes, null, DataProtectionScope.CurrentUser);
            _key = ECDsa.Create();
            _key.ImportPkcs8PrivateKey(privateBytes, out var bytesRead);
            CryptographicOperations.ZeroMemory(privateBytes);
            if (bytesRead != privateBytes.Length)
                throw new CryptographicException("A chave ECDSA local contém bytes excedentes.");
            return;
        }

        _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rawKey = _key.ExportPkcs8PrivateKey();
        var encrypted = ProtectedData.Protect(rawKey, null, DataProtectionScope.CurrentUser);
        CryptographicOperations.ZeroMemory(rawKey);
        var temporaryPath = keyPath + ".new";
        File.WriteAllBytes(temporaryPath, encrypted);
        File.Move(temporaryPath, keyPath);
    }

    public string PublicKeySpkiBase64
    {
        get { lock (_gate) return Convert.ToBase64String(_key.ExportSubjectPublicKeyInfo()); }
    }

    public string Fingerprint
    {
        get { lock (_gate) return Convert.ToHexStringLower(SHA256.HashData(_key.ExportSubjectPublicKeyInfo())); }
    }

    public string Sign(string payloadJson, string purpose)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(purpose);
        var payload = Encoding.UTF8.GetBytes(payloadJson);
        var prefix = Encoding.UTF8.GetBytes(KeyPurposePrefix + purpose + "\0");
        var message = new byte[prefix.Length + payload.Length];
        prefix.CopyTo(message, 0);
        payload.CopyTo(message, prefix.Length);
        lock (_gate)
            return Convert.ToBase64String(_key.SignData(message, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
    }

    public void Dispose() => _key.Dispose();
}
