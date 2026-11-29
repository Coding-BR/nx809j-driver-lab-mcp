using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Server;

var builder = Host.CreateApplicationBuilder(args);
builder.Logging.ClearProviders();
builder.Logging.AddConsole(options => options.LogToStandardErrorThreshold = LogLevel.Trace);
builder.Services.AddSingleton<AdbClient>();
builder.Services.AddSingleton<Nx809jDevice>();
builder.Services.AddSingleton<AgentKeyStore>();
builder.Services.AddSingleton<HubPublisher>();
builder.Services.AddHostedService<AgentPresenceReporter>();
builder.Services
    .AddMcpServer()
    .WithStdioServerTransport()
    .WithTools<Nx809jMcpTools>();

await builder.Build().RunAsync();
