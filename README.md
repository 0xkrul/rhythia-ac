# rhythia-ac

Windows x64. `rac_agent.dll` scans the game process every five seconds and sends signed reports.

## Build

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

The server and tests use Python 3.8+.

## Load from Rhythia

Put `rac_agent.dll` beside `rhythia.exe`. Call `RacStart(logPath, 0, url, 0)` at startup and `RacStop()` at shutdown. The zeroes leave input hooks off and select the default interval.

```csharp
using System.Runtime.InteropServices;

[DllImport("rac_agent.dll", ExactSpelling = true, CharSet = CharSet.Unicode)]
static extern int RacStart(string logPath, int observeInput, string serverUrl, uint intervalMs);

[DllImport("rac_agent.dll", ExactSpelling = true)]
static extern void RacStop();
```

## Checks

- Modules: unsigned DLLs outside the game bundle and Windows directories.
- Memory: private executable pages and PE headers outside the loader list.
- Code: game `.text` and hooks on GLFW, buffer swaps, input APIs and QPC.
- Threads: starts outside loader-listed images.
- Handles: other processes with write, memory-operation or thread-creation rights.
- Input: Windows injected-input flags when enabled.

## Server

`python server/rac_server.py` runs the SQLite collector on `127.0.0.1:8765`. `POST /v1/session` issues a key. `POST /v1/report` verifies and stores reports. `GET /v1/sessions[/<id>]` shows status and flags.

Flags cover missing reports, abrupt ends, bad MACs, sequence gaps/replays, clock jumps/skew, long intervals and high findings.
