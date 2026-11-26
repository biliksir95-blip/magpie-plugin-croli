# Emit the local Croli signed-proxy endpoint as one-line JSON on stdout:
#   {"base":"http://127.0.0.1:<port>/r/<token>/v1","key":"...","source":"codex","pid":123}
# Exit 0 when found, 2 when no live Croli agent process carries the endpoint.
#
# Why this is needed: Croli 0.0.19 mints a session key at every launch and hands
# it only to its agent child processes; the port changes too. The endpoint is
# not persisted anywhere. Reading the agent's environment is the only way to
# reuse the signed proxy without reimplementing device signing.
#
# Secret handling: the key is written to stdout (the caller consumes it); it is
# never written to stderr, a file, or a log.
$ErrorActionPreference = "Stop"

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class CroliEnv {
    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_BASIC_INFORMATION {
        public IntPtr ExitStatus;
        public IntPtr PebBaseAddress;
        public IntPtr AffinityMask;
        public IntPtr BasePriority;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
    }

    [DllImport("ntdll.dll")]
    public static extern int NtQueryInformationProcess(IntPtr h, int cls, ref PROCESS_BASIC_INFORMATION pbi, int len, out int ret);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(int access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, int size, out IntPtr read);

    [DllImport("kernel32.dll")]
    public static extern bool CloseHandle(IntPtr h);

    public static IntPtr ReadPtr(IntPtr h, IntPtr addr) {
        byte[] b = new byte[8];
        IntPtr n;
        if (!ReadProcessMemory(h, addr, b, 8, out n) || (long)n != 8) return IntPtr.Zero;
        return (IntPtr)BitConverter.ToInt64(b, 0);
    }

    public static string ReadEnv(IntPtr h, IntPtr envPtr) {
        foreach (int size in new int[] { 65536, 32768, 16384, 8192, 4096 }) {
            byte[] b = new byte[size];
            IntPtr n;
            if (ReadProcessMemory(h, envPtr, b, size, out n) && (long)n > 0) {
                return Encoding.Unicode.GetString(b, 0, (int)n);
            }
        }
        return null;
    }
}
'@

function Get-EnvBlock([int]$procId) {
    $h = [CroliEnv]::OpenProcess(0x0410, $false, $procId)
    if ($h -eq [IntPtr]::Zero) { return $null }
    try {
        $pbi = New-Object CroliEnv+PROCESS_BASIC_INFORMATION
        $ret = 0
        $status = [CroliEnv]::NtQueryInformationProcess($h, 0, [ref]$pbi, [Runtime.InteropServices.Marshal]::SizeOf($pbi), [ref]$ret)
        if ($status -ne 0) { return $null }
        $params = [CroliEnv]::ReadPtr($h, [IntPtr]($pbi.PebBaseAddress.ToInt64() + 0x20))
        if ($params -eq [IntPtr]::Zero) { return $null }
        $envPtr = [CroliEnv]::ReadPtr($h, [IntPtr]($params.ToInt64() + 0x80))
        if ($envPtr -eq [IntPtr]::Zero) { return $null }
        return [CroliEnv]::ReadEnv($h, $envPtr)
    } finally {
        [CroliEnv]::CloseHandle($h) | Out-Null
    }
}

function Read-Vars([string]$block) {
    $map = @{}
    foreach ($entry in ($block -split ([char]0))) {
        $idx = $entry.IndexOf('=')
        if ($idx -lt 1) { continue }
        $map[$entry.Substring(0, $idx)] = $entry.Substring($idx + 1)
    }
    return $map
}

# Agent processes are node.exe (ACP shims) or codex.exe. Only same-user
# processes can be opened; failures are skipped silently.
$candidates = @(Get-CimInstance Win32_Process |
    Where-Object { $_.Name -match '^(node|codex.*)\.exe$' } |
    Sort-Object CreationDate -Descending)

foreach ($proc in $candidates) {
    $block = Get-EnvBlock ([int]$proc.ProcessId)
    if (-not $block) { continue }
    $envMap = Read-Vars $block

    $key = $envMap['CROLI_FREE_CODEX_KEY']
    $base = $null
    $source = $null
    if ($key -and $envMap['CODEX_CONFIG']) {
        $m = [regex]::Match($envMap['CODEX_CONFIG'], '"base_url":"(http://127\.0\.0\.1:\d+/r/[0-9a-f]+[^"]*)"')
        if ($m.Success) { $base = $m.Groups[1].Value; $source = 'codex' }
    }
    if (-not $base) {
        $anthropicBase = $envMap['ANTHROPIC_BASE_URL']
        $anthropicKey = $envMap['ANTHROPIC_AUTH_TOKEN']
        if ($anthropicBase -match '^(http://127\.0\.0\.1:\d+/r/[0-9a-f]+)') {
            if ($anthropicKey -and $anthropicKey.Length -ge 32) {
                $base = $Matches[1]
                $key = $anthropicKey
                $source = 'claude'
            }
        }
    }
    if (-not $base -or -not $key) { continue }

    $base = $base.TrimEnd('/')
    if ($base -notmatch '/v1$') { $base = "$base/v1" }

    $out = [ordered]@{
        base = $base
        key = $key
        source = $source
        pid = [int]$proc.ProcessId
    }
    $out | ConvertTo-Json -Compress
    exit 0
}

exit 2
