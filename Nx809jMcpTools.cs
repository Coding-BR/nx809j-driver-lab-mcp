using System.ComponentModel;
using System.Text.Json;
using ModelContextProtocol.Server;

[McpServerToolType]
public sealed class Nx809jMcpTools(Nx809jDevice device, HubPublisher hub)
{
    [McpServerTool(Name = "get_nx809j_device_status", UseStructuredContent = true),
     Description("Verifica ADB, modelo NX809J, versão Android/kernel e acesso root su 0. Não altera o telefone nem envia dados ao Hub.")]
    public Task<Nx809jDeviceStatus> GetDeviceStatus(CancellationToken cancellationToken = default) =>
        device.GetStatusAsync(cancellationToken);

    [McpServerTool(Name = "collect_nx809j_kernel_diagnostics", UseStructuredContent = true),
     Description("Com root, lê /proc/modules e linhas dmesg relacionadas a touch/input/I2C/SPI. O resultado fica na resposta do MCP local e não é enviado automaticamente.")]
    public Task<KernelDiagnostics> CollectKernelDiagnostics(CancellationToken cancellationToken = default) =>
        device.CollectKernelDiagnosticsAsync(cancellationToken);

    [McpServerTool(Name = "stage_nx809j_candidate_module", UseStructuredContent = true),
     Description("Copia um módulo .ko local para /data/local/tmp/nx809j-driver-lab somente se for ELF64 AArch64 e seu SHA-256 corresponder exatamente ao candidate_sha256 do Hub para o módulo. Confirma o hash remoto e define permissões restritas; não executa insmod.")]
    public async Task<StagedKernelModule> StageCandidateModule(
        [Description("Nome exato do módulo no inventário do Hub.")] string moduleName,
        [Description("Caminho absoluto do .ko no computador conectado ao ADB.")] string localPath,
        CancellationToken cancellationToken = default)
    {
        var driver = await hub.GetDriverStatusAsync(moduleName, cancellationToken);
        if (!driver.TryGetProperty("candidateSha256", out var candidateHashElement) ||
            candidateHashElement.ValueKind != JsonValueKind.String ||
            string.IsNullOrWhiteSpace(candidateHashElement.GetString()))
            throw new InvalidOperationException("O Hub não declara candidate_sha256 para esse módulo. O MCP só stageia candidatos registrados.");
        return await device.StageCandidateModuleAsync(moduleName, localPath, candidateHashElement.GetString()!, cancellationToken);
    }

    [McpServerTool(Name = "run_nx809j_root_command", UseStructuredContent = true),
     Description("Executa o comando informado com su 0 no único NX809J autorizado. Saída limitada a 64 Ki caracteres e timeout máximo 120 s. Recusa comandos de apagar dados, reiniciar, gravar partições ou mudar política de segurança. Comandos de escrita exigem allow_temporary_changes=true. Use apenas ações necessárias ao teste; chamadas não enviam a saída ao Hub.")]
    public Task<RootCommandResult> RunRootCommand(
        [Description("Comando shell a executar no NX809J como root. A entrada é local ao MCP; o Hub não envia comandos ao telefone.")] string command,
        [Description("Defina true somente para uma alteração temporária necessária a um teste autorizado. Ação persistente/destrutiva continua bloqueada.")] bool allowTemporaryChanges = false,
        [Description("Timeout em segundos, de 1 a 120.")] int timeoutSeconds = 30,
        CancellationToken cancellationToken = default) =>
        device.RunRootCommandAsync(command, allowTemporaryChanges, timeoutSeconds, cancellationToken);

    [McpServerTool(Name = "collect_nx809j_kheaders_module", UseStructuredContent = true),
     Description("Copia somente o arquivo fixo /system_dlkm/lib/modules/kheaders.ko do NX809J para armazenamento local, depois de validar UID 0, tamanho máximo de 20 MiB e ELF64/AArch64. Retorna caminho local e SHA-256. É uma leitura: não carrega o módulo nem envia o arquivo ao Hub.")]
    public Task<CollectedDeviceArtifact> CollectKheadersModule(CancellationToken cancellationToken = default) =>
        device.CollectKheadersModuleAsync(cancellationToken);

    [McpServerTool(Name = "get_nx809j_hub_status", UseStructuredContent = true),
     Description("Consulta o MCP remoto do Hub pelo endpoint HTTPS. A presença assinada deste cliente é registrada ao iniciar o servidor e não representa contribuição técnica.")]
    public Task<HubConnectionStatus> GetHubStatus(CancellationToken cancellationToken = default) =>
        hub.GetStatusAsync(cancellationToken);

    [McpServerTool(Name = "search_nx809j_drivers", UseStructuredContent = true),
     Description("Pesquisa módulos e estados no Hub remoto através do MCP. Não altera o Hub.")]
    public Task<JsonElement> SearchDrivers(
        [Description("Filtro opcional pelo nome do módulo.")] string? query = null,
        [Description("Máximo entre 1 e 100.")] int limit = 25,
        CancellationToken cancellationToken = default) =>
        hub.SearchDriversAsync(query, limit, cancellationToken);

    [McpServerTool(Name = "search_nx809j_functions", UseStructuredContent = true),
     Description("Busca somente leitura no mapa canônico do Hub e retorna chaves exatas de função, nomes e estados; use antes de consultar ou publicar evidência ligada a uma função.")]
    public Task<JsonElement> SearchFunctions(
        [Description("Nome exato do módulo, por exemplo zte_tpd.")] string moduleName,
        [Description("Filtro opcional de nome, endereço ou símbolo.")] string? query = null,
        [Description("Filtro opcional pelo estado registrado no mapa.")] string? status = null,
        [Description("Máximo entre 1 e 200.")] int limit = 50,
        [Description("Quantidade de registros a pular; use para paginar.")] int offset = 0,
        CancellationToken cancellationToken = default) =>
        hub.SearchFunctionsAsync(moduleName, query, status, limit, offset, cancellationToken);

    [McpServerTool(Name = "get_nx809j_driver_status", UseStructuredContent = true),
     Description("Obtém do Hub remoto os hashes stock/candidato e o estado de um módulo.")]
    public Task<JsonElement> GetDriverStatus(
        [Description("Nome do módulo, por exemplo zte_tpd.")] string moduleName,
        CancellationToken cancellationToken = default) =>
        hub.GetDriverStatusAsync(moduleName, cancellationToken);

    [McpServerTool(Name = "get_nx809j_function_evidence", UseStructuredContent = true),
     Description("Obtém do Hub a identidade canônica e o mapa de uma função.")]
    public Task<JsonElement> GetFunctionEvidence(
        [Description("Nome exato do módulo.")] string moduleName,
        [Description("Chave de função exata do mapa.")] string functionKey,
        CancellationToken cancellationToken = default) =>
        hub.GetFunctionEvidenceAsync(moduleName, functionKey, cancellationToken);

    [McpServerTool(Name = "publish_nx809j_driver_evidence", UseStructuredContent = true),
     Description("Publica no Hub, pelo MCP remoto, evidência assinada ECDSA P-256 e um discovery ligado a uma função do mapa. O Hub recalcula SHA-256, valida o hash do artefato, registra autoria pelo fingerprint, grava o evento como pending_review com confiança 0 e nunca executa o texto recebido. Antes de chamar, remova serial, tokens e dados pessoais do conteúdo. A publicação é pública e irreversível no feed append-only.")]
    public Task<PublishedEvidenceResult> PublishDriverEvidence(
        [Description("Módulo do inventário do Hub.")] string moduleName,
        [Description("Chave exata de função registrada no mapa.")] string functionKey,
        [Description("SHA-256 stock ou candidato mostrado por get_nx809j_driver_status.")] string artifactSha256,
        [Description("Conclusão factual concisa baseada no conteúdo anexado. Será marcada pending_review.")] string claim,
        [Description("Valor JSON do discovery; máximo 8 KiB, profundidade 8.")] string valueJson,
        [Description("Texto ou JSON da evidência, limitado a 20 MiB. Não inclua serial, tokens ou dados pessoais.")] string evidenceContent,
        [Description("Nome da ferramenta usada para coletar/analisar a evidência.")] string toolName,
        [Description("Versão da ferramenta.")] string toolVersion,
        [Description("test_result, static_observation, hypothesis, candidate_ref ou correction.")] string kind = "test_result",
        [Description("Predicado do registro Discovery v1, por exemplo behavior_observed.")] string predicate = "behavior_observed",
        CancellationToken cancellationToken = default) =>
        hub.PublishDriverEvidenceAsync(moduleName, functionKey, artifactSha256, claim, valueJson,
            evidenceContent, toolName, toolVersion, kind, predicate, cancellationToken);
}
