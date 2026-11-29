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

    [McpServerTool(Name = "collect_nx809j_kernel_config_flags", UseStructuredContent = true),
     Description("Lê somente seis flags KMI/build fixas de /proc/config.gz por su 0. Não aceita comando ou caminho fornecido pelo agente; retorna unsupported se a fonte não estiver disponível.")]
    public Task<KernelConfigFlagsResult> CollectKernelConfigFlags(CancellationToken cancellationToken = default) =>
        device.CollectKernelConfigFlagsAsync(cancellationToken);

    [McpServerTool(Name = "collect_nx809j_kheaders_module", UseStructuredContent = true),
     Description("Copia somente o arquivo fixo /system_dlkm/lib/modules/kheaders.ko do NX809J para armazenamento local, depois de validar UID 0, tamanho máximo de 20 MiB e ELF64/AArch64. Retorna caminho local e SHA-256. É uma leitura: não carrega o módulo nem envia o arquivo ao Hub.")]
    public Task<CollectedDeviceArtifact> CollectKheadersModule(CancellationToken cancellationToken = default) =>
        device.CollectKheadersModuleAsync(cancellationToken);

    [McpServerTool(Name = "inspect_nx809j_touch_spi_readiness", UseStructuredContent = true),
     Description("Consulta somente leitura as sessões Perfetto, o watchdog, os IDs fixos SPI/IRQ e uma ida-e-volta inofensiva de stdin/stdout no adb shell -T. Não inicia captura nem altera tracefs; status ready não substitui consentimento atual.")]
    public Task<TouchSpiTraceReadiness> InspectTouchSpiReadiness(CancellationToken cancellationToken = default) =>
        device.InspectTouchSpiTraceReadinessAsync(cancellationToken);

    [McpServerTool(Name = "probe_nx809j_adb_sync_transport", UseStructuredContent = true),
     Description("Faz uma transferência binária de ida e volta de um marcador aleatório pequeno usando adb push/pull em /data/local/tmp; remove o arquivo remoto e os arquivos locais temporários e retorna o estado da limpeza. Não usa root, não inicia Perfetto e não altera tracefs.")]
    public Task<AdbSyncTransportProbeResult> ProbeAdbSyncTransport(CancellationToken cancellationToken = default) =>
        device.ProbeAdbSyncTransportAsync(cancellationToken);

    [McpServerTool(Name = "capture_nx809j_touch_spi_trace", UseStructuredContent = true),
     Description("Retorna status estruturado para uma captura Perfetto de 8 segundos, limitada a 4 MiB, com eventos SPI/IRQ fixos. Só invoque após consentimento atual e prontidão para um toque. Exige ROM userdebug; recusa uma sessão Perfetto já ativa; o processo no aparelho tem timeout e encerramento forçado de segurança. Não altera tracefs nem carrega módulos; salva localmente e não publica no Hub. O trace não é um grafo de chamadas C nem valida um candidato.")]
    public async Task<TouchSpiTraceOutcome> CaptureTouchSpiTrace(
        [Description("Confirme true somente após o usuário autorizar esta coleta limitada e informar que está pronto para o toque físico.")] bool consentToOneBoundedCapture,
        CancellationToken cancellationToken = default)
    {
        if (!consentToOneBoundedCapture)
            return new TouchSpiTraceOutcome("denied", "consent_required",
                "A captura exige consentimento atual para uma única coleta de 8 segundos.", null);

        try
        {
            var capture = await device.CollectTouchSpiTraceAsync(true, cancellationToken);
            return new TouchSpiTraceOutcome("captured", null, null, capture);
        }
        catch (PerfettoSessionBusyException exception)
        {
            return new TouchSpiTraceOutcome("busy", "perfetto_session_active", exception.Message, null);
        }
        catch (NotSupportedException exception)
        {
            return new TouchSpiTraceOutcome("unsupported", "trace_source_unavailable", exception.Message, null);
        }
        catch (TouchTraceStageException exception)
        {
            var failureCode = exception.TimedOut ? "host_timeout" : $"{exception.Stage}_failed";
            var cleanup = exception.RemoteTemporaryFilesCleaned switch
            {
                true => " Temporários remotos removidos.",
                false => " Não confirmei a limpeza dos temporários remotos; consulte a prontidão antes de prosseguir.",
                _ => string.Empty
            };
            return new TouchSpiTraceOutcome("failed", failureCode,
                $"Etapa {exception.Stage}: {exception.Message}{cleanup}", null);
        }
        catch (TimeoutException)
        {
            return new TouchSpiTraceOutcome("failed", "host_timeout",
                "ADB excedeu o limite local durante uma checagem; o estado do Perfetto precisa ser consultado antes de nova tentativa.", null);
        }
        catch (InvalidOperationException exception) when (exception.Message.Contains("código 124", StringComparison.OrdinalIgnoreCase))
        {
            return new TouchSpiTraceOutcome("failed", "device_timeout",
                "O watchdog do aparelho encerrou o comando Perfetto ao atingir o limite de segurança; nenhum trace válido foi salvo.", null);
        }
        catch (InvalidOperationException)
        {
            return new TouchSpiTraceOutcome("failed", "capture_failed",
                "ADB ou Perfetto rejeitou a captura. Nenhuma repetição automática foi feita; verifique o estado do aparelho antes de tentar novamente.", null);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            return new TouchSpiTraceOutcome("failed", "unexpected_error",
                $"Falha local {exception.GetType().Name}; nenhuma repetição automática foi feita.", null);
        }
    }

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
