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

    # Concourse (TheHub #63313), read by Get-ConcourseEndpoint: the fly
    # logins (Connect-AgentFly.ps1, set-*-pipeline.ps1), the deploy verdict
    # (deploy/mykronos/ConcourseRead.ps1) and Auto Deploy. Unlike the value
    # above these have a default, today's loopback address with no CA,
    # so they stay commented out until Concourse moves. Then set both: the
    # web node's https base URL and the PEM file of the CA that signed its
    # certificate (empty = the Windows trust store). CONCOURSE_URL and
    # CONCOURSE_CA_CERT in the environment override the pair for one run.
    # ConcourseUrl = 'https://192.0.2.20'
    # ConcourseCaCert = '<path to the operator CA, ca.crt>'

    # The registry this host's deploys pull from (TheHub #63474), read by
    # Get-RegistryEndpoint: deploy/mykronos/deploy.ps1 (-Fast, -Restore and
    # the published-digest pull) and Auto Deploy. host[:port] only, as in a
    # docker reference: no scheme, the registry API is asked over https
    # unless it is this host. It has a default, today's localhost:5000, so
    # it stays commented out until the registry moves. deploy.ps1 -Registry
    # overrides it for one run; no environment variable names it, though
    # MYKRONOS_OPERATOR_CONFIG chooses which file this is, for every key.
    # Registry = 'registry.example.test'

    # Where deploy.ps1 -Fast deploys MyKronos (TheHub #63477), read by
    # deploy/mykronos/StackDeployClient.ps1 from this FILE only, never the
    # environment. Absent, the target is 'local': this host's Docker, as
    # before. 'stack-deploy' is the stack host's deploy tool, over an ssh
    # alias whose host, user, key and pinned host key live in that ssh config
    # (MykronosStackDeploySshConfig, or ssh's default user config).
    # The ssh client defaults to Windows' own OpenSSH.
    # MykronosDeployTarget = 'stack-deploy'
    # MykronosStackDeployAlias = '<ssh config alias>'
    # MykronosStackDeploySshConfig = '<path to the ssh config that defines the alias>'
    # MykronosStackDeploySsh = 'C:\Windows\System32\OpenSSH\ssh.exe'
    # What this target needs of its own, because backend/.env left with the
    # backend: a file only the deploying account can read, NAME=value lines,
    # MYKRONOS_VIEWER_TOKEN and MYKRONOS_LEDGER_KEY (64 random lower-case hex)
    # and, if used, MYKRONOS_DEPLOY_RECORDER. The admin token is refused in it.
    # MykronosStackDeployCallerFile = '<path to that file>'
}
