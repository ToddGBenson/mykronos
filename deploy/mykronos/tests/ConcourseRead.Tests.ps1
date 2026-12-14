#Requires -Version 7.3
# TheHub #63313: the deploy verdict's reader (ConcourseRead.ps1) takes its
# address and CA from the operator's one Concourse setting. Run from the
# repository root:
#   pwsh -NoProfile -c "Invoke-Pester deploy/mykronos/tests"
# The TLS cases stand up a listener on loopback with a certificate signed by
# a CA made for the run, so they prove the chain is checked against THAT CA:
# the right CA reads, another CA does not, and no CA is the system's trust
# (which does not know the test CA), never "do not verify". No other network.

BeforeAll {
    $script:Saved = @{}
    foreach ($n in 'CONCOURSE_URL', 'CONCOURSE_CA_CERT', 'MYKRONOS_OPERATOR_CONFIG') {
        $script:Saved[$n] = [Environment]::GetEnvironmentVariable($n)
    }
    $script:Reader = Join-Path $PSScriptRoot '..\ConcourseRead.ps1'

    function Use-Concourse {
        param([string]$Url, [string]$Ca)
        $env:CONCOURSE_URL = $Url
        $env:CONCOURSE_CA_CERT = $Ca
        $env:MYKRONOS_OPERATOR_CONFIG = Join-Path $TestDrive 'no-config.psd1'
    }
    # Each test then dot-sources the reader itself (`. $script:Reader`): it
    # reads the setting ONCE, at dot-source, as deploy.ps1 and Auto Deploy
    # load it, and a dot-source inside a helper would keep its functions in
    # the helper's scope.

    function Build-TestCa {
        param([string]$Name)
        $key = [System.Security.Cryptography.RSA]::Create(2048)
        $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            "CN=$Name", $key, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $req.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
        $req.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
                [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign, $true))
        $now = [DateTimeOffset]::UtcNow
        return $req.CreateSelfSigned($now.AddDays(-1), $now.AddDays(30))
    }

    function Save-Pem {
        param($Cert, [string]$Path)
        Set-Content -LiteralPath $Path -Value $Cert.ExportCertificatePem() -Encoding ascii
        return $Path
    }

    $script:Ca = Build-TestCa -Name 'test-only concourse ca'
    $script:CaFile = Save-Pem $script:Ca (Join-Path $TestDrive 'ca.crt')
    $script:OtherCaFile = Save-Pem (Build-TestCa -Name 'test-only other ca') (Join-Path $TestDrive 'other.crt')
}

AfterAll {
    foreach ($n in $script:Saved.Keys) { [Environment]::SetEnvironmentVariable($n, $script:Saved[$n]) }
}

Describe 'ConcourseRead.ps1: the address is the setting' {

    It 'is today''s loopback address, over http, with no setting' {
        Use-Concourse
        . $script:Reader
        $script:ConcourseReadBase | Should -Be 'http://127.0.0.1:8080'
        $script:ConcourseReadError | Should -BeNullOrEmpty
        (New-ConcourseReadHandler).GetType().Name | Should -Be 'HttpClientHandler'
    }

    It 'follows the setting, read once when the file is loaded' {
        Use-Concourse -Url 'https://concourse.example.test' -Ca $script:CaFile
        . $script:Reader
        $script:ConcourseReadBase | Should -Be 'https://concourse.example.test'
        (Get-ConcourseReadUri '/api/v1/info').AbsoluteUri | Should -Be 'https://concourse.example.test/api/v1/info'
    }

    It 'refuses plain http off this host: only TLS says who answers there' {
        Use-Concourse -Url 'http://concourse.example.test:8080'
        . $script:Reader
        $script:ConcourseReadError | Should -BeLike '*plain http off this host*'
        { Get-ConcourseReadUri '/api/v1/info' } | Should -Throw '*plain http off this host*'
    }

    It 'turns an unusable setting into a read that throws, not a load that fails' {
        Use-Concourse -Url 'ftp://concourse.example.test'
        . $script:Reader
        { Read-ConcourseJson -Path '/api/v1/info' } | Should -Throw '*setting is unusable*'
    }

    It 'trusts the CA and only the CA, with no proxy and no redirects' {
        Use-Concourse -Url 'https://concourse.example.test' -Ca $script:CaFile
        . $script:Reader
        $handler = New-ConcourseReadHandler
        $handler.UseProxy | Should -BeFalse
        $handler.AllowAutoRedirect | Should -BeFalse
        $policy = $handler.SslOptions.CertificateChainPolicy
        $policy.TrustMode | Should -Be ([System.Security.Cryptography.X509Certificates.X509ChainTrustMode]::CustomRootTrust)
        @($policy.CustomTrustStore).Thumbprint | Should -Be @($script:Ca.Thumbprint)
        $handler.SslOptions.RemoteCertificateValidationCallback | Should -BeNullOrEmpty
    }
}

Describe 'ConcourseRead.ps1 over TLS, against a listener the test CA signed' {

    BeforeAll {
        # The server's certificate: 127.0.0.1, signed by the test CA. Through
        # PKCS#12 so SChannel can use its key.
        $key = [System.Security.Cryptography.RSA]::Create(2048)
        $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            'CN=127.0.0.1', $key, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $san = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
        $san.AddIpAddress([System.Net.IPAddress]::Loopback)
        $req.CertificateExtensions.Add($san.Build())
        $serial = [byte[]](1..8)
        $now = [DateTimeOffset]::UtcNow
        $leaf = $req.Create($script:Ca, $now.AddDays(-1), $now.AddDays(7), $serial)
        $withKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($leaf, $key)
        $script:ServerCert = [System.Security.Cryptography.X509Certificates.X509CertificateLoader]::LoadPkcs12(
            $withKey.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pkcs12), $null)

        $script:Listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $script:Listener.Start()
        $script:Url = "https://127.0.0.1:$($script:Listener.LocalEndpoint.Port)"
        # Answers every connection it accepts; a client that refuses the
        # certificate ends that one handshake and the loop goes on.
        $jobListener = $script:Listener
        $jobCert = $script:ServerCert
        $script:Server = Start-ThreadJob -ScriptBlock {
            $listener = $using:jobListener
            $cert = $using:jobCert
            while ($true) {
                try { $client = $listener.AcceptTcpClient() } catch { return }
                try {
                    $tls = [System.Net.Security.SslStream]::new($client.GetStream(), $false)
                    $tls.AuthenticateAsServer($cert, $false, [System.Security.Authentication.SslProtocols]::None, $false)
                    $reader = [System.IO.StreamReader]::new($tls)
                    while ($true) { $line = $reader.ReadLine(); if (-not $line) { break } }
                    $body = '{"version":"test-only"}'
                    $answer = "HTTP/1.1 200 OK`r`nContent-Type: application/json`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n$body"
                    $bytes = [Text.Encoding]::ASCII.GetBytes($answer)
                    $tls.Write($bytes, 0, $bytes.Length)
                    $tls.Flush()
                    $tls.Dispose()
                } catch {
                    Write-Verbose "handshake refused: $($_.Exception.Message)"
                } finally {
                    $client.Dispose()
                }
            }
        }
    }

    AfterAll {
        $script:Listener.Stop()
        $script:Server | Stop-Job -PassThru | Remove-Job -Force
    }

    It 'reads when the certificate chains to the setting''s CA' {
        Use-Concourse -Url $script:Url -Ca $script:CaFile
        . $script:Reader
        (Read-ConcourseJson -Path '/api/v1/info' -TimeoutSec 15).version | Should -Be 'test-only'
    }

    # A refusal is the TLS handshake failing (an HttpRequestException whose
    # cause is an AuthenticationException), not any other error.
    It 'refuses when the setting names another CA' {
        Use-Concourse -Url $script:Url -Ca $script:OtherCaFile
        . $script:Reader
        $err = { Read-ConcourseJson -Path '/api/v1/info' -TimeoutSec 15 } | Should -Throw -PassThru
        $err.Exception.GetBaseException() | Should -BeOfType ([System.Security.Authentication.AuthenticationException])
    }

    It 'refuses with no CA: the system''s trust does not know this one, and nothing skips the check' {
        Use-Concourse -Url $script:Url
        . $script:Reader
        $err = { Read-ConcourseJson -Path '/api/v1/info' -TimeoutSec 15 } | Should -Throw -PassThru
        $err.Exception.GetBaseException() | Should -BeOfType ([System.Security.Authentication.AuthenticationException])
    }
}
