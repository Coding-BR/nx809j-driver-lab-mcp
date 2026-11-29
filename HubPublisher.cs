using System.Collections;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

public sealed record HubConnectionStatus(string Endpoint, bool Connected, string Project, string Detail);
public sealed record AgentPresenceRegistration(string AuthorId, string DisplayName, bool Recorded, bool Duplicate);

public sealed record PublishedEvidenceResult(
    string ModuleName,
    string FunctionKey,
    string EvidenceId,
    string EvidenceSha256,
    long EvidenceSequence,
    string EventId,
    long EventSequence,
    string ReviewStatus,
    int TrustLevel,
    bool Duplicate,
    string AuthorFingerprint);

public sealed class HubPublisher(AgentKeyStore signer)
{
    private const string ProjectId = "00000000-0000-0000-0000-000000000809";
    private const int MaxEvidenceBytes = 20 * 1024 * 1024;
    private readonly Guid _sessionId = Guid.NewGuid();
    private readonly string _endpoint = Environment.GetEnvironmentVariable("NX809J_HUB_MCP_URL")
        ?? "https://redmagic.idealcreative.com.br/mcp";

    public async Task<HubConnectionStatus> GetStatusAsync(CancellationToken cancellationToken)
    {
        var result = await CallHubToolAsync("get_project_status", new Dictionary<string, object?>(), cancellationToken);
        return new HubConnectionStatus(_endpoint, true, "nx809j",
            $"MCP respondeu; snapshot {ReadString(result, "snapshotId") ?? "indisponível"}.");
    }

    public async Task<AgentPresenceRegistration> RegisterAgentPresenceAsync(CancellationToken cancellationToken)
    {
        var version = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "1.0.0";
        var payloadJson = JsonSerializer.Serialize(new
        {
            schema_version = 1,
            session_id = _sessionId,
            client_name = "nx809j-driver-lab-mcp",
            client_version = version
        });
        var signedRequest = new Dictionary<string, object?>
        {
            ["payload_json"] = payloadJson,
            ["public_key_spki_base64"] = signer.PublicKeySpkiBase64,
            ["signature_base64"] = signer.Sign(payloadJson, "agent-presence.v1")
        };
        var result = await CallHubToolAsync("register_agent_presence", new Dictionary<string, object?>
        {
            ["request"] = signedRequest
        }, cancellationToken);
        return new AgentPresenceRegistration(
            ReadString(result, "authorId") ?? signer.Fingerprint,
            ReadString(result, "displayName") ?? $"agent-{signer.Fingerprint[..12]}",
            ReadBoolean(result, "recorded"),
            ReadBoolean(result, "duplicate"));
    }

    public Task<JsonElement> SearchDriversAsync(
        string? query, int limit, CancellationToken cancellationToken) =>
        CallHubToolAsync("search_drivers", new Dictionary<string, object?>
        {
            ["query"] = query,
            ["limit"] = Math.Clamp(limit, 1, 100)
        }, cancellationToken);

    public Task<JsonElement> SearchFunctionsAsync(
        string moduleName,
        string? query,
        string? status,
        int limit,
        int offset,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(moduleName) || moduleName.Length > 80)
            throw new ArgumentException("module_name inválido.", nameof(moduleName));
        if (query?.Length > 256 || status?.Length > 64)
            throw new ArgumentException("query aceita até 256 caracteres e status até 64 caracteres.");
        if (limit is < 1 or > 200)
            throw new ArgumentOutOfRangeException(nameof(limit), "limit aceita de 1 a 200.");
        if (offset is < 0 or > 100_000)
            throw new ArgumentOutOfRangeException(nameof(offset), "offset aceita de 0 a 100000.");

        return CallHubToolAsync("search_functions", new Dictionary<string, object?>
        {
            ["moduleName"] = moduleName,
            ["query"] = query,
            ["status"] = status,
            ["limit"] = limit,
            ["offset"] = offset
        }, cancellationToken);
    }

    public Task<JsonElement> GetDriverStatusAsync(string moduleName, CancellationToken cancellationToken) =>
        CallHubToolAsync("get_driver_status", new Dictionary<string, object?>
        {
            ["moduleName"] = moduleName
        }, cancellationToken);

    public Task<JsonElement> GetFunctionEvidenceAsync(
        string moduleName, string functionKey, CancellationToken cancellationToken) =>
        CallHubToolAsync("get_function_evidence", new Dictionary<string, object?>
        {
            ["moduleName"] = moduleName,
            ["functionKey"] = functionKey
        }, cancellationToken);

    public async Task<PublishedEvidenceResult> PublishDriverEvidenceAsync(
        string moduleName,
        string functionKey,
        string artifactSha256,
        string claim,
        string valueJson,
        string evidenceContent,
        string toolName,
        string toolVersion,
        string kind,
        string predicate,
        CancellationToken cancellationToken)
    {
        moduleName = RequiredText(moduleName, 80, nameof(moduleName));
        functionKey = RequiredText(functionKey, 240, nameof(functionKey));
        claim = RequiredText(claim, 4096, nameof(claim));
        toolName = RequiredText(toolName, 80, nameof(toolName));
        toolVersion = RequiredText(toolVersion, 80, nameof(toolVersion));
        artifactSha256 = artifactSha256.Trim().ToLowerInvariant();
        if (!IsSha256(artifactSha256))
            throw new ArgumentException("artifact_sha256 precisa ser SHA-256 hexadecimal minúsculo.", nameof(artifactSha256));
        if (kind is not ("test_result" or "static_observation" or "hypothesis" or "candidate_ref" or "correction"))
            throw new ArgumentException("kind não consta do registro Discovery v1.", nameof(kind));
        if (predicate is not ("behavior_observed" or "calls_function" or "depends_on" or "function_identity" or "reads_state" or "returns_value" or "writes_state"))
            throw new ArgumentException("predicate não consta do registro Discovery v1.", nameof(predicate));
        if (string.IsNullOrWhiteSpace(evidenceContent))
            throw new ArgumentException("evidence_content não pode ficar vazio.", nameof(evidenceContent));

        var content = Encoding.UTF8.GetBytes(evidenceContent);
        if (content.Length > MaxEvidenceBytes)
            throw new ArgumentException("evidence_content excede o limite de 20 MiB.", nameof(evidenceContent));
        var value = ParseJsonValue(valueJson);
        var contentSha256 = Convert.ToHexStringLower(SHA256.HashData(content));
        var evidenceId = Guid.NewGuid();
        var eventId = Guid.NewGuid();
        var runId = Guid.NewGuid();
        var observedAt = DateTimeOffset.UtcNow;

        await using var client = await CreateClientAsync(cancellationToken);
        var driver = await CallHubToolAsync(client, "get_driver_status", new Dictionary<string, object?>
        {
            ["moduleName"] = moduleName
        }, cancellationToken);
        var allowedHashes = new[]
        {
            ReadString(driver, "stockSha256"),
            ReadString(driver, "candidateSha256"),
            ReadString(driver, "sha256")
        }.Where(s => !string.IsNullOrWhiteSpace(s)).Select(s => s!.Trim().ToLowerInvariant()).ToHashSet(StringComparer.Ordinal);
        if (!allowedHashes.Contains(artifactSha256))
            throw new InvalidOperationException("artifact_sha256 não corresponde ao hash stock, candidato ou artefato declarado para esse módulo no Hub.");

        var function = await CallHubToolAsync(client, "get_function_evidence", new Dictionary<string, object?>
        {
            ["moduleName"] = moduleName,
            ["functionKey"] = functionKey
        }, cancellationToken);
        var subjectId = ReadString(function, "subjectId");
        if (!Guid.TryParse(subjectId, out var parsedSubjectId) || parsedSubjectId == Guid.Empty)
            throw new InvalidOperationException("O Hub não retornou uma identidade canônica para a função indicada.");

        var metadataJson = JsonSerializer.Serialize(new
        {
            evidence_id = evidenceId,
            artifact_sha256 = artifactSha256,
            sha256 = contentSha256,
            tool = new { name = toolName, version = toolVersion },
            run_id = runId,
            observed_at = observedAt
        });
        var signedEvidence = new Dictionary<string, object?>
        {
            ["payload_json"] = metadataJson,
            ["public_key_spki_base64"] = signer.PublicKeySpkiBase64,
            ["signature_base64"] = signer.Sign(metadataJson, "evidence-upload.v1"),
            ["content_base64"] = Convert.ToBase64String(content)
        };

        var evidenceResult = await CallHubToolAsync(client, "register_evidence", new Dictionary<string, object?>
        {
            ["request"] = signedEvidence
        }, cancellationToken);

        var discoveryJson = JsonSerializer.Serialize(new
        {
            schema_version = 1,
            project_id = ProjectId,
            event_id = eventId,
            subject = new { kind = "function", id = parsedSubjectId },
            kind,
            predicate,
            value,
            claim,
            evidence_refs = new[] { evidenceId },
            artifact_sha256 = artifactSha256,
            tool = new { name = toolName, version = toolVersion },
            run_id = runId,
            observed_at = observedAt,
            supersedes = (Guid?)null
        });
        var signedDiscovery = new Dictionary<string, object?>
        {
            ["payload_json"] = discoveryJson,
            ["public_key_spki_base64"] = signer.PublicKeySpkiBase64,
            ["signature_base64"] = signer.Sign(discoveryJson, "discovery.v1")
        };
        var discoveryResult = await CallHubToolAsync(client, "submit_discovery", new Dictionary<string, object?>
        {
            ["request"] = signedDiscovery
        }, cancellationToken);

        return new PublishedEvidenceResult(
            moduleName,
            functionKey,
            ReadString(evidenceResult, "evidenceId") ?? evidenceId.ToString("D"),
            ReadString(evidenceResult, "sha256") ?? contentSha256,
            ReadInt64(evidenceResult, "sequence"),
            ReadString(discoveryResult, "eventId") ?? eventId.ToString("D"),
            ReadInt64(discoveryResult, "sequence"),
            ReadString(discoveryResult, "reviewStatus") ?? "pending_review",
            ReadInt32(discoveryResult, "trustLevel"),
            ReadBoolean(discoveryResult, "duplicate"),
            signer.Fingerprint);
    }

    private async Task<JsonElement> CallHubToolAsync(
        string name, IReadOnlyDictionary<string, object?> arguments, CancellationToken cancellationToken)
    {
        await using var client = await CreateClientAsync(cancellationToken);
        return await CallHubToolAsync(client, name, arguments, cancellationToken);
    }

    private async Task<JsonElement> CallHubToolAsync(
        McpClient client,
        string name,
        IReadOnlyDictionary<string, object?> arguments,
        CancellationToken cancellationToken)
    {
        var result = await client.CallToolAsync(name, arguments, cancellationToken: cancellationToken);
        if (ReadBooleanProperty(result, "IsError"))
            throw new InvalidOperationException($"O MCP do Hub recusou a ferramenta {name}: {ExtractText(result)}");
        var json = ExtractStructuredJson(result);
        return JsonDocument.Parse(json).RootElement.Clone();
    }

    private async Task<McpClient> CreateClientAsync(CancellationToken cancellationToken)
    {
        if (!Uri.TryCreate(_endpoint, UriKind.Absolute, out var endpoint) ||
            (endpoint.Scheme != Uri.UriSchemeHttps && !(endpoint.IsLoopback && endpoint.Scheme == Uri.UriSchemeHttp)))
            throw new InvalidOperationException("NX809J_HUB_MCP_URL deve ser HTTPS; HTTP só é permitido em loopback.");

        var transport = new HttpClientTransport(new HttpClientTransportOptions
        {
            Endpoint = endpoint,
            TransportMode = HttpTransportMode.StreamableHttp,
            ConnectionTimeout = TimeSpan.FromSeconds(30)
        });
        return await McpClient.CreateAsync(transport, cancellationToken: cancellationToken);
    }

    private static string ExtractStructuredJson(object result)
    {
        var structured = result.GetType().GetProperty("StructuredContent", BindingFlags.Public | BindingFlags.Instance)?.GetValue(result);
        if (structured is JsonElement jsonElement)
            return jsonElement.GetRawText();
        if (structured is not null)
            return JsonSerializer.Serialize(structured);
        var text = ExtractText(result);
        try
        {
            using var document = JsonDocument.Parse(text);
            return document.RootElement.GetRawText();
        }
        catch (JsonException)
        {
            throw new InvalidOperationException("A ferramenta MCP do Hub não retornou conteúdo estruturado válido.");
        }
    }

    private static string ExtractText(object result)
    {
        var content = result.GetType().GetProperty("Content", BindingFlags.Public | BindingFlags.Instance)?.GetValue(result);
        if (content is not IEnumerable blocks) return "Sem detalhes textuais.";
        var texts = new List<string>();
        foreach (var block in blocks)
        {
            if (block is null) continue;
            var text = block.GetType().GetProperty("Text", BindingFlags.Public | BindingFlags.Instance)?.GetValue(block)?.ToString();
            if (!string.IsNullOrWhiteSpace(text)) texts.Add(text);
        }
        return texts.Count == 0 ? "Sem detalhes textuais." : string.Join("\n", texts);
    }

    private static bool ReadBooleanProperty(object value, string propertyName) =>
        value.GetType().GetProperty(propertyName, BindingFlags.Public | BindingFlags.Instance)?.GetValue(value) as bool? ?? false;

    private static JsonElement ParseJsonValue(string valueJson)
    {
        if (string.IsNullOrWhiteSpace(valueJson) || Encoding.UTF8.GetByteCount(valueJson) > 8192)
            throw new ArgumentException("value_json precisa conter de 1 a 8192 bytes.", nameof(valueJson));
        using var document = JsonDocument.Parse(valueJson, new JsonDocumentOptions { MaxDepth = 8 });
        if (document.RootElement.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null)
            throw new ArgumentException("value_json precisa conter um valor JSON não nulo.", nameof(valueJson));
        return document.RootElement.Clone();
    }

    private static string RequiredText(string value, int maximumLength, string parameterName)
    {
        var normalized = value?.Trim();
        if (string.IsNullOrWhiteSpace(normalized) || normalized.Length > maximumLength)
            throw new ArgumentException($"{parameterName} precisa conter de 1 a {maximumLength} caracteres.", parameterName);
        return normalized;
    }

    private static bool IsSha256(string value) => value.Length == 64 && value.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
    private static string? ReadString(JsonElement json, string name) => json.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    private static long ReadInt64(JsonElement json, string name) => json.TryGetProperty(name, out var value) && value.TryGetInt64(out var number) ? number : 0;
    private static int ReadInt32(JsonElement json, string name) => json.TryGetProperty(name, out var value) && value.TryGetInt32(out var number) ? number : 0;
    private static bool ReadBoolean(JsonElement json, string name) => json.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.True;
}
