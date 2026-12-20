param(
    [Parameter(Mandatory = $true)][string]$FilePath,
    [string]$TimestampUrl = "http://timestamp.acs.microsoft.com/",
    [switch]$DryRun
)

if (-not (Test-Path $FilePath)) {
    throw "Artifact not found: $FilePath"
}

if ($DryRun -or -not $env:AZURE_CLIENT_ID -or -not $env:AZURE_TENANT_ID) {
    Write-Host "[unsigned-dry-run] Azure Artifact Signing credentials absent; verified artifact exists: $FilePath"
    exit 0
}

# Mandatory RFC 3161 timestamp because Azure Artifact Signing leaf certs expire in 3 days.
& signtool.exe sign /v /fd SHA256 /tr $TimestampUrl /td SHA256 $FilePath
if ($LASTEXITCODE -ne 0) {
    throw "signtool failed with exit code $LASTEXITCODE"
}
