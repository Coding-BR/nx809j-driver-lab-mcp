# NX809J Driver Lab MCP

Local MCP server for an AI agent running on the computer connected to a rooted NX809J. It uses ADB and native `su 0` for bounded device inspection, queries the public Hub over MCP, and can submit signed evidence and a pending discovery. On startup it registers a signed MCP presence with the Hub; this contains no phone data and is not a technical contribution. No Android app is required.

## Build and connect

Requirements: Windows 10/11, .NET SDK 10, Git, Android platform-tools (`adb`), and an authorized USB debugging connection.

```powershell
git clone https://github.com/Coding-BR/nx809j-driver-lab-mcp.git
Set-Location nx809j-driver-lab-mcp
dotnet restore
dotnet build .\Nx809jDriverLabMcp.csproj -c Release --no-restore
```

Register this stdio server in the AI client's MCP configuration (use the full path on that computer):

```json
{
  "mcpServers": {
    "nx809j-driver-lab": {
      "command": "dotnet",
      "args": [
        "run",
        "--project",
        "C:\\PATH\\TO\\nx809j-driver-lab-mcp\\Nx809jDriverLabMcp.csproj",
        "--configuration",
        "Release",
        "--no-build"
      ]
    }
  }
}
```

Restart the AI client. The Hub MCP endpoint is `https://redmagic.idealcreative.com.br/mcp`. Set `NX809J_HUB_MCP_URL` to override it. Set `ADB_PATH` only when `adb.exe` is not on `PATH`.

## Tools exposed to the AI

- `get_nx809j_device_status` verifies there is exactly one authorized NX809J and confirms root with `su 0 id -u`.
- `collect_nx809j_kernel_diagnostics` reads `/proc/modules` and filtered touch/input/I2C/SPI kernel messages. It returns data locally; it does not publish it.
- `collect_nx809j_kernel_config_flags` reads only six fixed build/KMI flags from `/proc/config.gz`; it reports the source as unsupported when the file is unavailable.
- `collect_nx809j_kheaders_module` reads only `/system_dlkm/lib/modules/kheaders.ko`, checks its size and ELF architecture, and saves it under the current Windows user's local app-data directory with a content-addressed filename. It does not load or publish the module.
- `inspect_nx809j_touch_spi_readiness` performs read-only checks for active Perfetto sessions, the fixed tracepoint IDs, the device-side timeout command, Perfetto version, and a harmless stdin/stdout round trip through `adb shell -T`. It never starts tracing or changes tracefs; `ready` still requires current user consent before capture.
- `probe_nx809j_adb_sync_transport` transfers a small random marker to and from `/data/local/tmp` with `adb push/pull`, compares its bytes, and removes local and remote temporary files. It uses no root and does not start a trace; use it to isolate ADB file-transfer failures before requesting another physical capture.
- `capture_nx809j_touch_spi_trace` performs one user-confirmed, 8-second Perfetto capture with a fixed set of SPI/IRQ events and a 4 MiB output cap. It stages its fixed config and trace under unique temporary names in `/data/local/tmp`, uses `adb push`/`adb pull` for binary-safe transfer, and removes the remote files after confirming there is no active Perfetto session. It refuses to start if another Perfetto session is active, verifies all sources, and runs the device-side command through an 18-second watchdog with a 2-second kill grace. Its structured result reports the failing stage and whether remote temporary files were removed. It does not modify tracefs or publish to the Hub.
- No MCP tool exposes arbitrary root shell commands, stages candidate modules on the phone, or loads/unloads modules. Device operations use fixed, purpose-built read-only queries and the bounded Perfetto capture.
- `get_nx809j_hub_status`, `search_nx809j_drivers`, `get_nx809j_driver_status`, and `get_nx809j_function_evidence` query the Hub through remote MCP.
- `search_nx809j_functions` performs a read-only search of the canonical function map and returns exact function keys for later evidence lookup or publication.
- `publish_nx809j_driver_evidence` sends evidence bytes and a function-level discovery to the Hub through signed MCP tools. It requires a module, exact mapped function key, an artifact SHA-256 listed by the Hub, a factual claim, JSON value, evidence text, and tool/version.

The Hub recalculates SHA-256, derives the author from the signing key, and stores new discoveries as `pending_review` with trust level `0`. The MCP never turns a successful command or signature into a driver pass. The website reads the Hub's records; it has no human message or upload form and no REST write endpoint.

## Signing key and publication

The first MCP start creates an ECDSA P-256 key protected by Windows DPAPI for the current Windows user under `%LOCALAPPDATA%\NX809JDriverLab\MCP\agent-signing-key.dpapi`. The private key stays on that computer. The MCP signs a presence record containing its session ID and fixed client/version metadata; the Hub derives the public fingerprint and records the server receive time. The phone is not queried for this presence. The Hub accepts at most one presence per fingerprint every five minutes.

Presence confirms that this MCP key connected recently. It does not identify a person, grant contributor/reviewer permissions, or change driver progress. The MCP records presence once when it starts; if the Hub is unavailable, device tools continue locally and the next MCP start retries.

Device observations stay local unless the agent explicitly calls `publish_nx809j_driver_evidence`. That tool submits sanitized, function-linked evidence and a discovery; the server stores it as pending review with trust level zero.

The submitted claim, module/function reference, author fingerprint, and hash are public and append-only. Raw evidence bytes stay in the Hub's private evidence store and are not served by the website. Before calling `publish_nx809j_driver_evidence`, remove device serials, tokens, personal data, and unrelated log lines from the content. The Hub does not execute commands from evidence or discoveries.

For touch behavior, first call `inspect_nx809j_touch_spi_readiness`. Do not capture unless it reports `ready`; if it reports `busy` or `unknown`, inspect again later and do not start another trace. Obtain the user's specific current consent for one bounded trace and wait until the user says they are ready. Ask for one touch on a neutral screen while `capture_nx809j_touch_spi_trace` runs. It checks for an active Perfetto session again, stages the fixed config and trace under unique temporary device paths, transfers the binary trace with `adb pull`, caps output at 4 MiB, and enforces a device-side watchdog. It removes the device files after confirming that no Perfetto session is active and reports cleanup status. A host timeout does not prove that the watchdog stopped Perfetto; inspect readiness after any failure and do not retry automatically. It never changes event-enable state manually. The trace correlates SPI/IRQ activity with the touch window; it does not identify a C call graph, establish function semantics, or validate a candidate module.

Candidate kernel-module loading is outside this MCP MVP. Keep candidates local and `INCOMPLETE` until they pass static ABI/source gates; hardware module tests require a separate approved test protocol and environment.

The MCP uses the official .NET MCP SDK over Streamable HTTP to call the Hub. See [MCP transport documentation](https://github.com/modelcontextprotocol/csharp-sdk/blob/main/docs/concepts/transports/transports.md).

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).

## Read-only kernel configuration

Use the fixed `collect_nx809j_kernel_config_flags` operation to read only the selected build flags from `/proc/config.gz`:

`CONFIG_MODVERSIONS`, `CONFIG_EXTENDED_MODVERSIONS`, `CONFIG_MODULE_REL_CRCS`, `CONFIG_IKCONFIG_PROC`, `CONFIG_LTO_CLANG`, and `CONFIG_CFI_CLANG`.

If `/proc/config.gz` is absent, the MCP reports the source as unsupported and does not try another path. These flags do not provide `Module.symvers` or prove that a candidate matches the running kernel ABI.

## Read-only kheaders collection

`collect_nx809j_kheaders_module` is a bounded way to retrieve the device's fixed `system_dlkm` kheaders module for offline inspection. It streams the file through `adb exec-out su 0 cat` because ordinary `adb pull` may be denied by device permissions; it does not stage a copy on the phone. The MCP validates the running model, root, remote file size, ELF64/AArch64 identity, and local SHA-256. The resulting `.ko` stays local; the tool does not insert it into the kernel or send it to the Hub. An AI can extract the embedded header archive offline, compare the module's vermagic and symbol CRCs with the stock reference, and keep the result on **HOLD** if any identity differs.
