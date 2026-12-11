#!/bin/sh
# Regenerates the validation record fixtures for tests/record.rs: a test
# root, an intermediate, and records shaped like Apple's (BER CMS
# SignedData, an XML plist inside), for the identifiers 15555550100 and
# alice@example.com. Certificates are valid for 100 years from the day
# this runs. Nothing here is Apple's.
#
#   record.ber             signed by a marked leaf, SHA-1 as Apple signs
#   record-sha256.ber      the same, SHA-256
#   record-unmarked.ber    signed by a leaf without the record-signing marker
#   root.der               the trust anchor
set -eu
cd "$(dirname "$0")"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT

cat > "$W/ext.cnf" <<'EOF'
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
[leaf]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
1.2.840.113635.100.6.25 = ASN1:NULL
[plain]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
EOF

key() { openssl genrsa -out "$W/$1.key" 2048 2>/dev/null; }
key root
key int
key leaf
key plain
openssl req -x509 -new -key "$W/root.key" -subj "/C=US/O=Owly Test/CN=Owly Test Root CA" \
  -days 36500 -sha256 -extensions ca -config "$W/ext.cnf" -out "$W/root.pem" 2>/dev/null
cert() { # name subject issuer extensions
  openssl req -new -key "$W/$1.key" -subj "$2" -out "$W/$1.csr" 2>/dev/null
  openssl x509 -req -in "$W/$1.csr" -CA "$W/$3.pem" -CAkey "$W/$3.key" -CAcreateserial \
    -days 36500 -sha256 -extfile "$W/ext.cnf" -extensions "$4" -out "$W/$1.pem" 2>/dev/null
}
cert int "/C=US/O=Owly Test/CN=Owly Test Application Integration CA" root ca
cert leaf "/CN=AppleIDValidationRecordSigning99" int leaf
cert plain "/CN=AppleIDValidationRecordSigning98" int plain

hash() { printf %s "$1" | openssl dgst -sha256 -r | cut -d' ' -f1; }
cat > "$W/payload.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>SuggestValidDuration</key>
	<integer>2592000</integer>
	<key>ValidAsOf</key>
	<date>2026-12-07T16:36:49Z</date>
	<key>ValidatedEmailHashes</key>
	<array>
		<string>$(hash alice@example.com)</string>
	</array>
	<key>ValidatedPhoneHashes</key>
	<array>
		<string>$(hash 15555550100)</string>
	</array>
	<key>Version</key>
	<integer>2</integer>
	<key>altDsID</key>
	<string>000000-00-00000000-0000-0000-0000-000000000000</string>
</dict>
</plist>
EOF

# -stream with DER output writes BER with indefinite lengths, as Apple's do.
sign() {
  OPENSSL_ENABLE_SHA1_SIGNATURES=1 openssl cms -sign -binary -nodetach -stream \
    -in "$W/payload.plist" -signer "$W/$1.pem" -inkey "$W/$1.key" -certfile "$W/int.pem" \
    -md "$2" -nosmimecap -outform DER -out "$3" 2>/dev/null
}
sign leaf sha1 record.ber
sign leaf sha256 record-sha256.ber
sign plain sha1 record-unmarked.ber
openssl x509 -in "$W/root.pem" -outform DER -out root.der
