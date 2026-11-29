# Build and install the local NX809J MCP

Follow this order on the computer with the phone attached by USB.

1. Install Git, .NET SDK 10, and Android platform-tools. Add `adb.exe` to `PATH`.
2. Enable USB debugging and authorize this computer on the phone.
3. Clone and build the MCP:

   ```powershell
   git clone https://github.com/Coding-BR/nx809j-driver-lab-mcp.git
   Set-Location nx809j-driver-lab-mcp
   dotnet restore
   dotnet build .\Nx809jDriverLabMcp.csproj -c Release --no-restore
   ```

4. Add the stdio server to the AI client's MCP configuration:

   ```json
   {
     "mcpServers": {
       "nx809j-driver-lab": {
         "command": "dotnet",
         "args": [
           "run",
           "--project",
           "C:\\FULL\\PATH\\TO\\nx809j-driver-lab-mcp\\Nx809jDriverLabMcp.csproj",
           "--configuration",
           "Release",
           "--no-build"
         ]
       }
     }
   }
   ```

5. Restart the AI client and call `get_nx809j_device_status`. Continue only when it reports one authorized `NX809J` and root via `su 0`.
6. Call `collect_nx809j_kernel_diagnostics` for the fixed read-only module and filtered dmesg inventory. The MCP exposes no arbitrary root shell and does not stage or load candidate modules.
7. Call `collect_nx809j_kernel_config_flags` to read the six fixed build/KMI flags from `/proc/config.gz`. If the file is missing, keep that source `UNSUPPORTED`; do not try another path.
8. For touch behavior, call `inspect_nx809j_touch_spi_readiness` first. Continue only when it reports `ready`. Then obtain the user's specific current consent for one bounded trace and wait until they say they are ready; run `capture_nx809j_touch_spi_trace` while they make one touch. The tool stages its config and trace at unique temporary paths on the device and transfers the bounded binary trace with `adb pull`; it removes the temporary device files after verifying there is no active Perfetto session. After a `host_timeout`, inspect readiness again: the host timeout does not prove the watchdog stopped Perfetto. Do not retry automatically or enable tracepoints through tracefs.
9. Before publishing a useful sanitized result, query the Hub for the exact module hash and function key. Submit a factual claim, JSON value, and tool/version. The Hub validates the signature, hash, module, and function; the discovery enters review at trust level zero.

The MCP uses a DPAPI-protected local ECDSA key. Its private part stays on this computer. Evidence metadata/discovery appears on the public website; raw evidence bytes remain in the Hub's private evidence store. Do not submit serials, credentials, personal information, unfiltered logs, or unrelated files.

The local MCP never invokes a command received from the remote Hub. Device access uses fixed, purpose-built read-only operations and one bounded Perfetto capture. The capture does not enable tracefs events manually, load modules, or change kernel state. Candidate-module tests belong to a separate approved test protocol, not this MCP MVP.
