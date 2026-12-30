# ABiT Remote, DEV-02 only. Does not activate a previously unbound private certificate.
[CmdletBinding()]
param([switch]$Inspect)
$ErrorActionPreference='Stop'
if($env:COMPUTERNAME -ne 'DEV-02'){throw 'Incorrect host'}
$store='Cert:\LocalMachine\My'
$rootThumb='87719B62D9DBE04047539CE9F6E40CB207DDBB9E'
$rootSha='2641F44094BC7723ECFD6CCFB1AEE34EBC209CA226E1F103919DB0C898E901AD'
$leafName='ABiT Remote DEV-02 RDP server leaf v2'
$hostName='dev-02.abitcons.com'
$root=Get-Item -LiteralPath "$store\$rootThumb"
$sha=[Security.Cryptography.SHA256]::Create()
try{$actual=([BitConverter]::ToString($sha.ComputeHash($root.RawData))).Replace('-','')}finally{$sha.Dispose()}
if($actual -ne $rootSha -or !$root.HasPrivateKey -or $root.NotAfter -le (Get-Date).AddDays(120)){throw 'Private CA missing, mismatch, or approaching expiry; reviewed root rotation required'}
function Get-Listener {Get-CimInstance -Namespace root/cimv2/TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'"}
function Assert-ScopedLeaf($cert){
 if(!$cert.HasPrivateKey -or $cert.FriendlyName -ne $leafName -or $cert.Issuer -ne $root.Subject -or $cert.Subject -ne "CN=$hostName"){throw 'Leaf identity mismatch'}
 $dns=@($cert.DnsNameList | ForEach-Object Unicode)
 if($dns.Count -ne 1 -or $dns[0] -ne $hostName){throw 'Leaf SAN mismatch'}
 $eku=@($cert.EnhancedKeyUsageList | ForEach-Object {if($_.ObjectId -is [string]){$_.ObjectId}else{$_.ObjectId.Value}})
 if($eku.Count -ne 1 -or $eku[0] -ne '1.3.6.1.5.5.7.3.1'){throw 'Leaf EKU mismatch'}
 $chain=New-Object Security.Cryptography.X509Certificates.X509Chain
 try{
  # Private CA is intentionally NOT installed as a Windows-wide root. Verify
  # signatures in a scoped chain and require the exact independently pinned CA.
  $chain.ChainPolicy.ExtraStore.Add($root)|Out-Null
  $chain.ChainPolicy.RevocationMode='NoCheck'
  $chain.ChainPolicy.VerificationFlags='AllowUnknownCertificateAuthority'
  $chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1'))|Out-Null
  if(!$chain.Build($cert) -or $chain.ChainElements.Count -ne 2 -or $chain.ChainElements[1].Certificate.Thumbprint -ne $rootThumb){throw 'Scoped chain verification failed'}
  foreach($s in $chain.ChainStatus){if($s.Status -ne 'UntrustedRoot' -and $s.Status -ne 'NoError'){throw 'Scoped chain status failed'}}
 }finally{$chain.Dispose()}
}
function Grant-ListenerKeyRead($cert){
 $key=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
 try{
  if($key -isnot [Security.Cryptography.RSACng] -or !$key.Key.IsMachineKey -or $key.Key.ExportPolicy -ne 'None'){throw 'Unexpected private key provider or export policy'}
  $dir=Join-Path $env:ProgramData 'Microsoft\Crypto\Keys'
  $file=Join-Path $dir $key.Key.UniqueName
  $item=Get-Item -LiteralPath $file
  if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Unexpected key file reparse point'}
  $acl=Get-Acl -LiteralPath $file
  $sid=[Security.Principal.SecurityIdentifier]::new('S-1-5-20')
  $rule=[Security.AccessControl.FileSystemAccessRule]::new($sid,'Read','Allow')
  $acl.AddAccessRule($rule)
  Set-Acl -LiteralPath $file -AclObject $acl
 }finally{$key.Dispose()}
}
$listener=Get-Listener
$current=Get-Item -LiteralPath "$store\$($listener.SSLCertificateSHA1Hash)" -ErrorAction SilentlyContinue
if($null -eq $current -or $current.FriendlyName -ne $leafName){'NOT_ACTIVE: existing listener left unchanged';return}
Assert-ScopedLeaf $current
if($Inspect -or $current.NotAfter -gt (Get-Date).AddDays(30)){'HEALTHY: no renewal due';return}
$old=$current.Thumbprint
$new=New-SelfSignedCertificate -Type Custom -Subject "CN=$hostName" -DnsName $hostName -FriendlyName $leafName -Signer $root -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 -KeyExportPolicy NonExportable -KeyUsage DigitalSignature,KeyEncipherment -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.1','2.5.29.19={critical}{text}ca=false') -CertStoreLocation $store -NotAfter (Get-Date).AddDays(90)
Assert-ScopedLeaf $new
Grant-ListenerKeyRead $new
$listener=Get-Listener
if($listener.SSLCertificateSHA1Hash -ne $old){throw 'Listener changed during issuance; new cert remains unbound'}
try{
 Set-CimInstance -InputObject $listener -Property @{SSLCertificateSHA1Hash=$new.Thumbprint}|Out-Null
 if((Get-Listener).SSLCertificateSHA1Hash -ne $new.Thumbprint){throw 'Binding readback mismatch'}
 'RENEWED: verified scoped listener binding; previous certificate preserved'
}catch{
 $observed=Get-Listener
 if($observed.SSLCertificateSHA1Hash -eq $new.Thumbprint){Set-CimInstance -InputObject $observed -Property @{SSLCertificateSHA1Hash=$old}|Out-Null}
 throw
}
