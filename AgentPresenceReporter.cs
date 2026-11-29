using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

public sealed class AgentPresenceReporter(
    HubPublisher hub,
    ILogger<AgentPresenceReporter> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            var presence = await hub.RegisterAgentPresenceAsync(stoppingToken);
            if (presence.Recorded)
                logger.LogInformation("Assinatura de presença MCP registrada para {DisplayName}.", presence.DisplayName);
            else
                logger.LogDebug("Presença MCP já registrada recentemente ({DisplayName}, duplicate={Duplicate}).",
                    presence.DisplayName, presence.Duplicate);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
        catch (Exception exception)
        {
            logger.LogWarning(exception, "Não foi possível registrar a presença MCP no Hub; o MCP local continua disponível.");
        }
    }
}
