'use strict';
const { X509Certificate } = require('node:crypto');
const { checkServerIdentity } = require('node:tls');
const DEVICE='node/console/xqoml2ziSW8BIZaRAm6hlyk7TBN8RTYvTrB8y23ez2NNVEUSTWEFRzoqQt8FM5Qw';
const HOST='dev-02.abitcons.com';
// Public CA only, pinned to this exact enrolled device. No shared/system trust store.
const CA_DER='MIIELzCCApegAwIBAgIQFrn3mQpZ05VC+8ewkknqqjANBgkqhkiG9w0BAQsFADAwMS4wLAYDVQQDDCVBQmlUIFJlbW90ZSBERVYtMDIgaXNvbGF0ZWQgUkRQIENBIHYxMB4XDTI2MTIyMjE4MDc1NFoXDTMxMTIyMjE4MTc1NFowMDEuMCwGA1UEAwwlQUJpVCBSZW1vdGUgREVWLTAyIGlzb2xhdGVkIFJEUCBDQSB2MTCCAaIwDQYJKoZIhvcNAQEBBQADggGPADCCAYoCggGBAMXrMDZW4R7pGyVZU+4EeVvj6TF79Xf6s1huYg3EKZ3moriOM3UR9LfFb/NgWdiviz8XPkWguCyElBfAjFB0Wj7G5b+xcarNUbN554bmLyXhg66TzIlM3FgumigaC0iTXaj7DzOiYxpioGeQbtdis7cj4VRypCiq9BQz+7FAkCY9qCmvDmi8cyed09C+RpgRPjWKgx7k03OWmJAi5MFk5SCKO9Zur9Tnz+Lhvb29fzsb2zBhts4XEsnNJjAF+nngsKAhdZ5tfEDWFJ3uI1VsBX9le3gBmtkE4zRL5N9FQcLFNVsocLyTpMo12bABaI91nnJTj9gLvoCblL72k0JBcsbMqYLBirhDNkBJGCaseyN0oDT1AgD37cemT7w/ecLuZQma7I7bxn1O4/P05tshn4n5QeO46GVm+oAQ0CZnbrTaS4KnBpquTCpWQ51nhgZF86WYdsBHW4TW6xyVydjb/jZXPlCk6hXXJRG05oNCF0H8sF5SO288FBFGtokFFVtHOQIDAQABo0UwQzAOBgNVHQ8BAf8EBAMCAQYwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQUcaJj4X4yTiv7wTRhO/UpNX9JgxEwDQYJKoZIhvcNAQELBQADggGBAFhKBoN5RbxfDhFxLA94H2bJ7ySPzpka4olWV+edYSOTaRom4cBK6MjUfeIIJdbbCiQX4QAuC9GIaaOhBjkn/+8gLk6qZDEbFjUVzhI71/TZgQYxbDA4wtcOs6k4iz1MNdRS7BT4qJNqa6mRteHGKtvdQBvu5M+yHmdOoEkj7oP71LDxWHzVSXwVfXG7/uwSgG/RvFzBapSlTWmOLgK9yoJhyMSQRX4FJzQ3LuuBDJu6ZleKmHZHxi2RqxiDn39T+3GV0t6xriiBUYtmWeGFAq4AAYs68RIrHIRuMOF2baMSO3VYzZiz5VSGwHASNGuT56nSDQ3aCN6YVVBUnfCsvTNVk37axaViLJle6cBEnjSYrgt8/qfdu+FufXIeBqNSuoZp408orahwoVq5LJoJE7zr+I7eezoAm0CJBXyht35JOInChnz5NBFJd04YMXkdSEY7Px3f59IUyEVok6JZofhIrQgbzZe9B1V20wPlXjLBV/LMFqWT3AW80mno4Y75kw==';
const CA_SHA256='26:41:F4:40:94:BC:77:23:EC:FD:6C:CF:B1:AE:E3:4E:BC:20:9C:A2:26:E1:F1:03:91:9D:B0:C8:98:E9:01:AD';
function strictOptions(ca,hostname,expectedFingerprint) {
 const cert=new X509Certificate(ca);
 if(!cert.ca || cert.fingerprint256!==expectedFingerprint || Date.parse(cert.validFrom)>Date.now() || Date.parse(cert.validTo)<=Date.now()) throw new Error('ABIT_RDP_CA_INVALID');
 return Object.freeze({ca:cert.toString(),servername:hostname,minVersion:'TLSv1.2',rejectUnauthorized:true,checkServerIdentity:(_name,peer)=>checkServerIdentity(hostname,peer)});
}
function trustForNode(nodeId) {
 if(nodeId!==DEVICE)return null;
 return strictOptions(Buffer.from(CA_DER,'base64'),HOST,CA_SHA256);
}
module.exports={trustForNode,strictOptions,DEVICE,HOST,CA_SHA256};
