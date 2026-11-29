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
6. Call `collect_nx809j_kernel_diagnostics` or a specific `run_nx809j_root_command` to inspect the device. For a candidate test, call `stage_nx809j_candidate_module`; it requires the local file's SHA-256 to match the Hub candidate hash and stages it without loading. The response remains local until the AI explicitly calls `publish_nx809j_driver_evidence`.
7. Before publishing, query the Hub for the exact module hash and function key. Submit sanitized evidence, a factual claim, JSON value, and tool/version. The Hub validates the signature, hash, module, and function; the discovery enters review at trust level zero.

The MCP uses a DPAPI-protected local ECDSA key. Its private part stays on this computer. Evidence metadata/discovery appears on the public website; raw evidence bytes remain in the Hub's private evidence store. Do not submit serials, credentials, personal information, unfiltered logs, or unrelated files.

The local MCP never invokes a command received from the remote Hub. Root commands originate in the AI tool call on the attached computer. Read mode is allowlisted. Temporary mode only permits tracefs toggles, staged-module `insmod`, and `rmmod`; partition writes, file deletion, wipe, reboot, and security-policy changes are refused.
