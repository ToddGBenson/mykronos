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

  THE ONE EXCEPTION: CONCOURSE (TheHub #63313, DOT-4). Get-ConcourseEndpoint
  answers with today's address when nothing is configured, because the
  address is loopback and public already, and every consumer has to keep
  working the day this ships, before Concourse moves. See that function.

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

# ---------------------------------------------------------------------------
# Concourse (TheHub #63313, a child of DOT-4 #62937)
# ---------------------------------------------------------------------------

# Today's address: the web node this host runs, published on loopback by
# deploy\concourse\docker-compose.yml. The one default every PowerShell
# consumer shares; backend/tests/test_concourse_address_is_one_setting.py
# fails when a script grows a second.
$script:ConcourseDefaultUrl = 'http://127.0.0.1:8080'

function Get-ConcourseEndpoint {
    <#
    .SYNOPSIS
      The Concourse web node as this host's scripts reach it: Url, CaCert
      and Source.

    .DESCRIPTION
      Every script here that talks to Concourse (the fly logins, the deploy
      verdict, Auto Deploy) asks this, so moving Concourse is a change of
      value, not of code. Two values, read as a PAIR from the first source
      that names either:

        1. The environment: CONCOURSE_URL and CONCOURSE_CA_CERT, for a one-off
           run. When it names one, the other comes from it too (unset is the
           default), never from the file: a URL is never paired with another
           source's CA.
        2. The operator's config file (Get-OperatorConfigPath): the keys
           ConcourseUrl and ConcourseCaCert.
        3. The default: $script:ConcourseDefaultUrl (today's address, on
           loopback) and no CA.

      CaCert is the path of a PEM file holding the CA that signed the web
      node's certificate; empty is the system's trust store. It never means
      "do not verify": nothing here offers that.

      FAILS CLOSED, naming the source and never printing the URL (it might
      hold a credential):
        - a URL that is not absolute http(s), or has a user name or password
          (a credential never goes in a URL), a path, a query or a fragment;
        - a placeholder host: a documentation address or a <...> marker;
        - a CA with an http URL (it would protect nothing);
        - a CA file that does not exist: it never falls back to the system's
          trust;
        - a config file that cannot be read.
    #>
    [CmdletBinding()]
    param()

    $path = Get-OperatorConfigPath
    $url = [Environment]::GetEnvironmentVariable('CONCOURSE_URL')
    $ca = [Environment]::GetEnvironmentVariable('CONCOURSE_CA_CERT')
    $source = 'the environment (CONCOURSE_URL, CONCOURSE_CA_CERT)'
    if (-not $url -and -not $ca) {
        $source = 'the default'
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            try {
                $data = Import-PowerShellDataFile -LiteralPath $path -ErrorAction Stop
            } catch {
                throw "The operator config $path cannot be read: $($_.Exception.Message). Fix the file; nothing falls back to a default."
            }
            if ($data.ContainsKey('ConcourseUrl') -or $data.ContainsKey('ConcourseCaCert')) {
                $url = [string]$data['ConcourseUrl']
                $ca = [string]$data['ConcourseCaCert']
                $source = "$path (ConcourseUrl, ConcourseCaCert)"
            }
        }
    }

    $url = if ($url) { $url.Trim() } else { '' }
    $ca = if ($ca) { $ca.Trim() } else { '' }
    if (-not $url) { $url = $script:ConcourseDefaultUrl }

    if ($url -match '[<>]') {
        throw "The Concourse URL from $source is a placeholder (a <...> marker), not a real endpoint."
    }
    $uri = $null
    if (-not [Uri]::TryCreate($url, [UriKind]::Absolute, [ref]$uri) -or ($uri.Scheme -notin @('http', 'https'))) {
        throw "The Concourse URL from $source is not an absolute http or https URL."
    }
    if ($uri.UserInfo) {
        throw "The Concourse URL from $source carries a user name or password. A credential never goes in a URL."
    }
    if ($uri.AbsolutePath -ne '/' -or $uri.Query -or $uri.Fragment) {
        throw "The Concourse URL from $source has a path, a query or a fragment. It must be the web node's base URL."
    }
    if (Test-OperatorEndpointPlaceholder -Value $uri.DnsSafeHost) {
        throw "The Concourse URL from $source is a placeholder (a documentation address), not a real endpoint."
    }
    # scheme://host[:port], which fly and the readers join API paths onto.
    $url = $uri.GetLeftPart([UriPartial]::Authority)

    if ($ca) {
        if ($uri.Scheme -ne 'https') {
            throw "A Concourse CA is set in $source but the URL is not https. A CA protects nothing over http: set both, or neither."
        }
        if ($ca -match '[<>]') {
            throw "The Concourse CA from $source is a placeholder (a <...> marker), not a file."
        }
        if (-not (Test-Path -LiteralPath $ca -PathType Leaf)) {
            throw "The Concourse CA file from $source does not exist: $ca. Nothing falls back to the system's trust store."
        }
        $ca = (Resolve-Path -LiteralPath $ca).ProviderPath
    }

    return [pscustomobject]@{ Url = $url; CaCert = $ca; Source = $source }
}

function Get-FlyCaCertArgument {
    <#
    .SYNOPSIS
      The fly login argument that makes fly verify an https Concourse
      against a CA: @('--ca-cert=<path>'), or nothing without a CA.

    .DESCRIPTION
      ONE argument, the way the password is passed: fly's flag parser reads
      a separate value that starts with '-' as an option. fly keeps the CA
      with the target, so every later `fly -t <target>` call verifies with
      it. There is no --insecure here, and no way to ask for one.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)] [string]$Url,
        [AllowEmptyString()] [string]$CaCert = ''
    )
    if (-not $CaCert) { return [string[]]@() }
    if (-not $Url.StartsWith('https://', [StringComparison]::OrdinalIgnoreCase)) {
        throw "A Concourse CA was given for a URL that is not https. A CA protects nothing over http."
    }
    if (-not (Test-Path -LiteralPath $CaCert -PathType Leaf)) {
        throw "The Concourse CA file $CaCert does not exist."
    }
    return [string[]]@("--ca-cert=$((Resolve-Path -LiteralPath $CaCert).ProviderPath)")
}

function Resolve-ConcourseLogin {
    <#
    .SYNOPSIS
      What a fly login uses: Url, CaCert and CaArgs (Get-FlyCaCertArgument).

    .DESCRIPTION
      -Concourse and -CaCert are what a caller passed; either empty is the
      setting (Get-ConcourseEndpoint). The setting's CA goes only with the
      setting's URL: a -Concourse that points elsewhere has a CA only when
      -CaCert names one.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyString()] [string]$Concourse = '',
        [AllowEmptyString()] [string]$CaCert = ''
    )
    $url = $Concourse.Trim().TrimEnd('/')
    if (-not $url -or -not $CaCert) {
        $endpoint = Get-ConcourseEndpoint
        if (-not $url) { $url = $endpoint.Url }
        if (-not $CaCert -and $url -eq $endpoint.Url) { $CaCert = $endpoint.CaCert }
    }
    $caArgs = @(Get-FlyCaCertArgument -Url $url -CaCert $CaCert)
    return [pscustomobject]@{ Url = $url; CaCert = $CaCert; CaArgs = $caArgs }
}

function Get-FlyTargetUrl {
    <#
    .SYNOPSIS
      The URL fly holds for -Target (`fly targets`), or '' when it holds none.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [string]$Fly, [Parameter(Mandatory)] [string]$Target)
    $lines = & $Fly targets 2>$null
    if ($LASTEXITCODE -ne 0) { return '' }
    foreach ($line in @($lines)) {
        $cells = "$line".Trim() -split '\s+'
        if ($cells.Count -ge 2 -and $cells[0] -ceq $Target) { return $cells[1].TrimEnd('/') }
    }
    return ''
}
