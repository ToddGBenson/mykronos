<#
.SYNOPSIS
  The operator's real host details, read from a private file outside this
  public repository (TheHub #63037). Dot-source it.

.DESCRIPTION
  This repository is public, so a real LAN address does not belong in it -
  not as a parameter default, not in a comment. A script that needs one asks
  for it here:

      . (Join-Path $PSScriptRoot '..\OperatorEndpoint.ps1')
      $hub = Get-OperatorEndpoint -Name HubLanAddress

  WHERE THE VALUE COMES FROM, first that answers:

    1. The environment: MYKRONOS_HUB_LAN_ADDRESS for HubLanAddress (the name
       in upper snake case after MYKRONOS_). For a one-off run.
    2. The operator's config file: the path in MYKRONOS_OPERATOR_CONFIG, else

           $env:USERPROFILE\Documents\Projects\mykronos-operator\endpoints.psd1

       which lives in the private operator folder, never in this repository.
       It is a PowerShell data file, read with Import-PowerShellDataFile, so
       nothing in it runs:

           @{
               HubLanAddress = '<the hub host''s LAN address>'
           }

       deploy/operator-endpoints.example.psd1 is the template.

  The file is the place DOT-4 (TheHub #62937) puts the rest of the estate's
  endpoints, so one file holds them all.

  FAILS CLOSED. No value, a file that cannot be read, or a value that is a
  placeholder - an RFC 5737 documentation address (192.0.2.0/24,
  198.51.100.0/24, 203.0.113.0/24) or a <...> marker - is an error that names
  the file and how to create it. There is no default: a deploy key pinned to
  a documentation address, or a firewall check run against one, would look
  like it worked.

  -Optional returns $null when nothing is configured, for scripts that only
  print the value in a hint. A configured placeholder still throws.

.NOTES
  ASCII only - see deploy\concourse\setup.ps1.
#>

# RFC 5737's three /24s, by their first three octets.
$script:OperatorEndpointPlaceholderNets = @('192.0.2', '198.51.100', '203.0.113')

function Get-OperatorConfigPath {
    if ($env:MYKRONOS_OPERATOR_CONFIG) { return $env:MYKRONOS_OPERATOR_CONFIG }
    $profileDir = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
    return (Join-Path $profileDir 'Documents\Projects\mykronos-operator\endpoints.psd1')
}

function ConvertTo-OperatorEndpointEnvName {
    param([Parameter(Mandatory)] [string]$Name)
    # HubLanAddress -> MYKRONOS_HUB_LAN_ADDRESS
    $snake = [regex]::Replace($Name, '(?<=[a-z0-9])(?=[A-Z])', '_').ToUpperInvariant()
    return "MYKRONOS_$snake"
}

function Test-OperatorEndpointPlaceholder {
    param([Parameter(Mandatory)] [AllowEmptyString()] [string]$Value)
    if ($Value -match '[<>]') { return $true }
    $address = $null
    if (-not [System.Net.IPAddress]::TryParse($Value, [ref]$address)) { return $false }
    if ($address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
        # RFC 3849, the IPv6 documentation prefix.
        return $Value.ToLowerInvariant().StartsWith('2001:db8:')
    }
    # The three documentation ranges are all /24s: the first three octets decide.
    $prefix = ($address.GetAddressBytes()[0..2]) -join '.'
    return $prefix -in $script:OperatorEndpointPlaceholderNets
}

function Get-OperatorEndpoint {
    <#
    .SYNOPSIS
      One value from the operator's private config. Throws when it is missing
      or a placeholder, unless -Optional (missing only).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)] [ValidatePattern('^[A-Za-z][A-Za-z0-9]*$')] [string]$Name,
        [switch]$Optional
    )

    $envName = ConvertTo-OperatorEndpointEnvName -Name $Name
    $path = Get-OperatorConfigPath
    $value = [Environment]::GetEnvironmentVariable($envName)
    $source = "environment variable $envName"

    if (-not $value) {
        $source = $path
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            try {
                $data = Import-PowerShellDataFile -LiteralPath $path -ErrorAction Stop
            } catch {
                throw "The operator config $path cannot be read: $($_.Exception.Message). Fix the file; nothing falls back to a default."
            }
            if ($data.ContainsKey($Name)) { $value = [string]$data[$Name] }
        }
    }

    if ($value) { $value = $value.Trim() }
    if (-not $value) {
        if ($Optional) { return $null }
        throw ("$Name is not configured. Set it in $path (template: deploy/operator-endpoints.example.psd1) " +
            "or in the environment as $envName. This repository is public, so the real value is never " +
            "a default here, and nothing falls back to a placeholder.")
    }
    if (Test-OperatorEndpointPlaceholder -Value $value) {
        throw ("$Name from $source is a placeholder (a documentation address or a <...> marker), " +
            "not a real endpoint. Put the real value in $path.")
    }
    return $value
}
