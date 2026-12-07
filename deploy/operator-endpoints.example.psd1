# The operator's private endpoints (TheHub #63037), read by
# deploy/OperatorEndpoint.ps1. A TEMPLATE: the real file is
#
#     $env:USERPROFILE\Documents\Projects\mykronos-operator\endpoints.psd1
#
# (or the path in MYKRONOS_OPERATOR_CONFIG), in the private operator folder,
# never in this public repository. Every value below is an RFC 5737
# documentation address, which OperatorEndpoint.ps1 refuses: a copy of this
# file used as it stands fails, rather than pointing a script at nobody.
#
# Data only: Import-PowerShellDataFile reads it, and nothing in it runs.
@{
    # The hub host's address on the home LAN: the host that runs Concourse,
    # the registry, SILO, TheHub and MyKronos. Used by
    # deploy/thehub/Install-DeployKey.ps1 (the deploy target whose host key is
    # pinned) and in the verification hints of Set-AppPortScope.ps1 and
    # Set-RegistryScope.ps1.
    HubLanAddress = '192.0.2.10'
}
