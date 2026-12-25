# Lets traffic through again if Arash VPN blocked it and can no longer be started.
# Run it from PowerShell opened with "Run as administrator".
$ErrorActionPreference = 'Stop'
Add-Type -Namespace ArashVPN -Name Filters -MemberDefinition @'
[DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineOpen0(IntPtr server, uint authn, IntPtr id, IntPtr session, out IntPtr engine);
[DllImport("fwpuclnt.dll")] public static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);
[DllImport("fwpuclnt.dll")] public static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);
[DllImport("fwpuclnt.dll")] public static extern uint FwpmProviderDeleteByKey0(IntPtr engine, ref Guid key);
[DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineClose0(IntPtr engine);
'@
$api = [ArashVPN.Filters]
$tail = '-6d1e-4c8b-9b57-3a1d5e7c40aa'
$engine = [IntPtr]::Zero
$code = $api::FwpmEngineOpen0([IntPtr]::Zero, 10, [IntPtr]::Zero, [IntPtr]::Zero, [ref]$engine)
if ($code -ne 0) { throw ('Could not open the Windows filtering platform (0x{0:x}). Run this as administrator.' -f $code) }
$failed = 0
function Check($code) { if ($code -ne 0 -and ('{0:x}' -f $code) -notin '80320003', '80320005', '80320007') { $script:failed = $code } }
for ($i = 0; $i -lt 512; $i++) {
  $key = [Guid]((0x5f0c2000 + $i).ToString('x8') + $tail)
  Check ($api::FwpmFilterDeleteByKey0($engine, [ref]$key))
}
$key = [Guid]('5f0c1002' + $tail); Check ($api::FwpmSubLayerDeleteByKey0($engine, [ref]$key))
$key = [Guid]('5f0c1001' + $tail); Check ($api::FwpmProviderDeleteByKey0($engine, [ref]$key))
[void]$api::FwpmEngineClose0($engine)
$rule = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\{5f0c1003' + $tail + '}'
if (Test-Path $rule) { Remove-Item $rule; Clear-DnsClientCache }
if ($failed -ne 0) { throw ('Some filters could not be removed (0x{0:x}). Run this as administrator.' -f $failed) }
'Traffic is no longer blocked. If Arash VPN starts again with its setting on, it blocks traffic again.'
