# coding: US-ASCII
require File.expand_path('../test_helper', File.dirname(__FILE__))

class TestX509Extension < TestCase

  def setup; require 'openssl' end

  def test_new
    assert_raise(ArgumentError) { OpenSSL::X509::Extension.new }
    # OpenSSL::X509::ExtensionError: nested asn1 error
    assert_raise(OpenSSL::X509::ExtensionError) { OpenSSL::X509::Extension.new '1' }
    ext = OpenSSL::X509::Extension.new('1.1.1.1.1.1', 'foo')
    if RUBY_VERSION >= '2.0.0' || defined? JRUBY_VERSION
      assert ext.inspect.index('#<OpenSSL::X509::Extension:') == 0, ext.inspect
    end
    assert_equal '1.1.1.1.1.1 = foo', ext.to_s

    ext.critical = true
    assert_equal '1.1.1.1.1.1 = critical, foo', ext.to_s
  end

  def test_attrs
    ext = OpenSSL::X509::Extension.new('1.1.1.1.1.1', 'foo')
    assert_equal false, ext.critical?

    ext.critical = nil
    assert_equal false, ext.critical?

    ext.critical = true
    assert_equal true, ext.critical?

    assert_equal 'foo', ext.value

    ext.value = 'bar'
    assert_equal 'bar', ext.value

    assert_equal '1.1.1.1.1.1', ext.oid

    ext.oid = '1.2'
    assert_equal 'member-body', ext.oid
  end

  def test_sym_name
    ext = OpenSSL::X509::Extension.new('1.1.1.1.1.1', 'foo')
    ext.oid = '1.2'
    assert_equal 'member-body', ext.oid
  end

  def test_set_value
    ext = OpenSSL::X509::Extension.new('1.1.1.1.1.1', 'foo')
    assert_equal 'foo', ext.value
    ext.oid = '1.2'
    assert_equal 'foo', ext.value

    ext = OpenSSL::X509::Extension.new('keyUsage', 'XXXXXXXXXX')
    assert_equal 'XXXXXXXXXX', ext.value
  end

  def test_subject_alt_name
    ext = OpenSSL::X509::Extension.new('subjectAltName', 'IP:127.0.0.1')
    assert_equal 'subjectAltName', ext.oid
    assert_equal 'IP:127.0.0.1', ext.value

    ext = OpenSSL::X509::Extension.new('2.5.29.17', 'IP Address:127.0.0.1')
    assert_equal 'subjectAltName', ext.oid
    assert_equal 'IP Address:127.0.0.1', ext.value

    ext = OpenSSL::X509::Extension.new('2.5.29.17', 'IP:127.0.0.1,email:some@example.com')
    assert_equal 'subjectAltName', ext.oid
    assert_equal 'IP:127.0.0.1,email:some@example.com', ext.value
  end

  def test_subject_alt_name_invalid_ip
    error = assert_raise(OpenSSL::X509::ExtensionError) {
      OpenSSL::X509::ExtensionFactory.new.create_ext('subjectAltName', 'IP:not.a.valid.ip.address')
    }
    assert_equal 'subjectAltName = IP:not.a.valid.ip.address: error in extension ' \
      '(name=subjectAltName, value=IP:not.a.valid.ip.address)', error.message
  end

  def test_extension_factory_accepts_shifted_array_arguments
    args = [:discard, 'basicConstraints', 'CA:FALSE']
    args.shift

    ext = OpenSSL::X509::ExtensionFactory.new.create_extension(args)
    assert_equal 'basicConstraints', ext.oid
    assert_equal 'CA:FALSE', ext.value
  end

  def test_extension_factory_create_extension_forms
    ef = OpenSSL::X509::ExtensionFactory.new
    exts = [
      ef.create_extension('basicConstraints = CA:FALSE'),
      ef.create_extension(['basicConstraints', 'CA:FALSE']),
      ef.create_extension('oid' => 'basicConstraints', 'value' => 'CA:FALSE'),
      ef.create_extension('basicConstraints', 'CA:FALSE', nil)
    ]
    exts.each do |ext|
      assert_equal ['basicConstraints', 'CA:FALSE', false], ext.to_a
      assert_equal "0\t\x06\x03U\x1D\x13\x04\x020\x00".b, ext.to_der # DEFAULT FALSE cA is omitted
    end
    ext = ef.create_extension('basicConstraints = critical, CA:FALSE, pathlen:1')
    assert_equal ['basicConstraints', 'CA:FALSE, pathlen:1', true], ext.to_a

    name = Object.new
    def name.to_str; 'basicConstraints' end
    value = Object.new
    def value.to_str; 'CA:TRUE' end
    assert_equal ['basicConstraints', 'CA:TRUE', false], ef.create_ext(name, value).to_a

    assert_raise(TypeError) { ef.create_ext('basicConstraints', 1) }
    assert_raise(TypeError) { ef.create_ext(:basicConstraints, 'CA:FALSE') }
    assert_raise(NoMethodError) { ef.create_extension(1) }
    assert_raise(NoMethodError) { ef.create_ext_from_string(value) }
  end

  def test_basic_constraints_parsing
    ef = OpenSSL::X509::ExtensionFactory.new

    # repeated keys: last value wins and DER has at most [cA, pathLenConstraint]
    ext = ef.create_ext('basicConstraints', 'CA:TRUE, CA:FALSE')
    assert_equal ['basicConstraints', 'CA:FALSE', false], ext.to_a
    assert_equal "0\t\x06\x03U\x1D\x13\x04\x020\x00".b, ext.to_der

    ext = ef.create_ext('basicConstraints', 'CA:TRUE, CA:TRUE')
    assert_equal ['basicConstraints', 'CA:TRUE', false], ext.to_a
    assert_equal "0\f\x06\x03U\x1D\x13\x04\x050\x03\x01\x01\xFF".b, ext.to_der

    ext = ef.create_ext('basicConstraints', 'CA:FALSE, pathlen:0, pathlen:1')
    assert_equal ['basicConstraints', 'CA:FALSE, pathlen:1', false], ext.to_a
    assert_equal "0\f\x06\x03U\x1D\x13\x04\x050\x03\x02\x01\x01".b, ext.to_der

    ext = ef.create_ext('basicConstraints', 'CA:TRUE, pathlen:0, pathlen:2')
    assert_equal ['basicConstraints', 'CA:TRUE, pathlen:2', false], ext.to_a

    assert_equal 'CA:TRUE, pathlen:1', ef.create_ext('basicConstraints', 'pathlen:1, CA:TRUE').value
    assert_equal 'CA:FALSE, pathlen:1', ef.create_ext('basicConstraints', 'pathlen:1').value
    assert_equal 'CA:TRUE', ef.create_ext('basicConstraints', 'CA:yes').value
    assert_equal 'CA:FALSE', ef.create_ext('basicConstraints', 'CA:N').value
    assert_equal 'CA:TRUE, pathlen:16', ef.create_ext('basicConstraints', 'CA:TRUE, pathlen:0x10').value
    assert_equal 'CA:TRUE, pathlen:-1', ef.create_ext('basicConstraints', 'CA:TRUE, pathlen:-1').value
    assert_equal 'CA:TRUE, pathlen:99999999999999999999',
      ef.create_ext('basicConstraints', 'CA:TRUE, pathlen:99999999999999999999').value

    ['', 'CA:invalid', 'CA:', 'pathlen:', 'foo:bar', 'CA:FALSE,', 'CA:TRUE, pathlen:+1', 'CA:TRUE, pathlen:abc'].each do |bad|
      assert_raise(OpenSSL::X509::ExtensionError, "expected ExtensionError for #{bad.inspect}") do
        ef.create_ext('basicConstraints', bad)
      end
    end
  end

  def test_basic_constraints_malformed_value
    build = lambda do |payload|
      der = OpenSSL::ASN1::Sequence([
        OpenSSL::ASN1::ObjectId('basicConstraints'),
        OpenSSL::ASN1::OctetString(payload)
      ]).to_der
      OpenSSL::X509::Extension.new(der)
    end

    assert_equal '', build.call('').value
    assert_equal 'garbage', build.call('garbage').value
    assert_equal '0.......', build.call(
      OpenSSL::ASN1::Sequence([OpenSSL::ASN1::Integer(1), OpenSSL::ASN1::Integer(2)]).to_der
    ).value
    assert_equal '0.......', build.call(
      OpenSSL::ASN1::Sequence([OpenSSL::ASN1::Boolean(true), OpenSSL::ASN1::Boolean(true)]).to_der
    ).value
    assert_equal '0..........', build.call(
      OpenSSL::ASN1::Sequence([OpenSSL::ASN1::Boolean(true), OpenSSL::ASN1::Integer(1), OpenSSL::ASN1::Integer(2)]).to_der
    ).value
    assert_equal '..*', build.call(OpenSSL::ASN1::Integer(42).to_der).value
  end

  def test_to_a
    ext = OpenSSL::X509::Extension.new('1.1.1.1.1.1', 'foo')
    assert_equal [ '1.1.1.1.1.1', 'foo', false ], ext.to_a
  end

  def test_to_h
    ext = OpenSSL::X509::Extension.new('1.1.1.1.1.1', 'foo', true)
    hash = { 'oid' => '1.1.1.1.1.1', 'value' => 'foo', 'critical' => true }
    assert_equal hash, ext.to_h
  end

  def test_to_der # reproducing #389
    ext = OpenSSL::X509::Extension.new('1.1.1.1.1.1', 'foo')

    mri_to_der = "0\f\x06\x05)\x01\x01\x01\x01\x04\x03foo"
    assert_equal mri_to_der, ext.to_der
    # MRI 1.8  "0\f\006\005)\001\001\001\001\004\003foo"
    # MRI 2.x  "0\f\x06\x05)\x01\x01\x01\x01\x04\x03foo"

    dec = OpenSSL::ASN1.decode(ext.to_der)

    assert_instance_of OpenSSL::ASN1::Sequence, dec
    assert_equal 2, ( value = dec.value ).size

    assert_instance_of OpenSSL::ASN1::ObjectId, value[0]
    # assert_equal 4, value[0].tag
    assert_equal '1.1.1.1.1.1', value[0].value

    assert_instance_of OpenSSL::ASN1::OctetString, value[1]
    # assert_equal 6, value[1].tag
    assert_equal 'foo', value[1].value
  end

  def test_value_der
    value = OpenSSL::ASN1::Sequence([OpenSSL::ASN1::Boolean(true)])
    ext = OpenSSL::X509::Extension.new('basicConstraints', value)

    assert_equal value.to_der, ext.value_der
    decoded = OpenSSL::ASN1.decode(ext.value_der)
    assert_equal OpenSSL::ASN1::Sequence, decoded.class
    assert_equal true, decoded.value.first.value
  end

  def test_to_der_is_the_same_for_non_critical
    ext1 = OpenSSL::X509::Extension.new('1.1.1.1.1.1', 'foo')
    ext2 = OpenSSL::X509::Extension.new('1.1.1.1.1.1', 'foo', false)

    assert_equal ext1.to_der, ext2.to_der

    ext1.critical = nil

    assert_equal ext1.to_der, ext2.to_der

    ext1.critical = false

    assert_equal ext1.to_der, ext2.to_der

    ext1.critical = true

    assert ext1.to_der != ext2.to_der
  end

  def test_subject_key_identifier_hash
    #key = Fixtures.pkey("rsa1024")
    key = OpenSSL::PKey::RSA.new(2048)
    subject = "/C=FR/ST=IDF/L=PARIS/O=Company/CN=myhost.example"
    cert = OpenSSL::X509::Certificate.new
    cert.subject = cert.issuer = OpenSSL::X509::Name.parse(subject)

    cert.not_before = now = Time.new(2020)
    cert.not_after = now + 5 * 365 * 24 * 60 * 60
    cert.public_key = key.public_key
    cert.serial = 0x0
    cert.version = 2

    ef = OpenSSL::X509::ExtensionFactory.new
    ef.subject_certificate = ef.issuer_certificate = cert

    cert.add_extension ef.create_extension('basicConstraints', 'CA:FALSE', true)
    cert.add_extension ef.create_extension('keyUsage', 'keyEncipherment,dataEncipherment,digitalSignature')

    sequence = rsa_key_seq(cert.public_key)
    pp sequence if $DEBUG

    cert.add_extension ef.create_extension('subjectKeyIdentifier', 'hash')
    cert.add_extension ef.create_extension('authorityKeyIdentifier', 'keyid:always,issuer:always')

    cert.sign key, OpenSSL::Digest::SHA256.new

    assert_equal 4, cert.extensions.size
    assert_equal 'subjectKeyIdentifier', cert.extensions[2].oid

    assert_equal rsa_key_id(cert.public_key), cert.extensions[2].value
    #assert_equal "D1:FE:F9:FB:F8:AE:1B:C1:60:CB:FA:03:E2:59:6D:D8:73:08:92:13", rsa_key_id(cert.public_key)
    #assert_equal "D1:FE:F9:FB:F8:AE:1B:C1:60:CB:FA:03:E2:59:6D:D8:73:08:92:13", cert.extensions[2].value

    # keyid:...\nDirName:/C=FR/ST=IDF/L=PARIS/O=Company/CN=myhost.example\nserial:00\n
    auth_key_id_value = cert.extensions[3].value
    key_id, dir_name, serial = auth_key_id_value.split("\n")
    # assert_equal 'keyid:' + rsa_key_id(key), key_id
    # assert_equal "DirName:#{subject}", dir_name
    # assert_equal 'serial:00', serial
  end

  def rsa_key_seq(public_key)
    OpenSSL::ASN1::Sequence [ OpenSSL::ASN1::Integer.new(public_key.n), OpenSSL::ASN1::Integer.new(public_key.e) ]
  end

  def rsa_key_id(public_key)
    key_id = OpenSSL::Digest::SHA1.hexdigest(rsa_key_seq(public_key).to_der)
    key_id.scan(/../).join(':').upcase
  end

  def test_subject_alt_name_sign_to_pem
    domain_list = 'test.example.com,test2.example.com,example.com,www.example.com'

    rsa_key = OpenSSL::PKey::RSA.new(2048)
    csr = OpenSSL::X509::Request.new
    csr.subject = OpenSSL::X509::Name.new [ ["C", 'AU'], ["ST", "NSW"], ["O", 'org'], ["CN", 'www.example.com'] ]
    csr.public_key = rsa_key.public_key

    extensions = OpenSSL::ASN1::Set [ OpenSSL::ASN1::Sequence([ subject_alt_name(domain_list) ]) ]
    csr.add_attribute(OpenSSL::X509::Attribute.new('extReq', extensions))
    csr.add_attribute(OpenSSL::X509::Attribute.new('msExtReq', extensions))

    csr.sign rsa_key, OpenSSL::Digest::SHA256.new

    puts csr.to_text if $DEBUG

    csr = OpenSSL::X509::Request.new pem = csr.to_pem
    assert_equal 2, csr.attributes.length
    ext_set = csr.attributes.first.value ; seq = ext_set.first.value
    assert_equal 'subjectAltName', seq.first.value.first.value
    dns = seq.first.value.last.value
    assert dns =~ /test.example.com.*?test2.example.com.*?example.com.*?www.example.com/
  end

  def test_subject_alt_name_sequence
    tests = [
        {
            :input => "email:foo@bar.com,DNS:a.b.com,email:baz@bar.com",
            :output => "email:foo@bar.com, DNS:a.b.com, email:baz@bar.com",
            :der => "0,\x06\x03U\x1D\x11\x04%0#\x81\vfoo@bar.com\x82\aa.b.com\x81\vbaz@bar.com",
        },
        {
            :input => "DNS:a.b.com, email:foo@bar.com",
            :der => "0\x1f\x06\x03U\x1d\x11\x04\x180\x16\x82\x07a.b.com\x81\x0bfoo@bar.com",
        },
        {
            :input => "URI:https://a.b.com/, DNS:a.b.com",
            :der => "0$\x06\x03U\x1d\x11\x04\x1d0\x1b\x86\x10https://a.b.com/\x82\x07a.b.com",
        },
        {
            :input => "IP:1.2.3.4,IP: fe80::12:345:5678, email:foo@bar.com, dirName: CN=John Doe+CN=Doe\\\\\\, John\\,O=Acme",
            :output => "IP:1.2.3.4, IP:fe80:0:0:0:0:12:345:5678, email:foo@bar.com, DirName:CN=John Doe+CN=Doe\\, John,O=Acme",
            :der => "0f\x06\x03U\x1d\x11\x04_0]\x87\x04\x01\x02\x03\x04\x87\x10\xfe\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x12\x03EVx\x81\x0bfoo@bar.com\xa46041#0\x0f\x06\x03U\x04\x03\x0c\x08John Doe0\x10\x06\x03U\x04\x03\x0c\x09Doe, John1\x0d0\x0b\x06\x03U\x04\x0a\x0c\x04Acme"
        },
        {
            :input => "RID:1.3.6.1.3.100.200",
            :der => "0\x12\x06\x03U\x1d\x11\x04\x0b0\x09\x88\x07+\x06\x01\x03d\x81H",
        },
    ]

    extensions = OpenSSL::X509::ExtensionFactory.new
    tests.each { |test|
        ext = extensions.create_extension("subjectAltName", test[:input])
        assert_equal 'subjectAltName', ext.oid
        assert_equal (test[:output] || test[:input]), ext.value
        assert_equal test[:der], ext.to_der
    }
  end

  # -- SAN with otherName + nameConstraints value formatting -------------------
  # built straight from DER so both engines decode byte-identical input

  MS_UPN_OID = '1.3.6.1.4.1.311.20.2.3' # otherName type used by Active Directory

  # [0] IMPLICIT OtherName ::= SEQUENCE { type-id OBJECT IDENTIFIER, value [0] EXPLICIT ANY }
  def other_name(oid, value)
    seq = OpenSSL::ASN1::Sequence.new([
        OpenSSL::ASN1::ObjectId.new(oid),
        OpenSSL::ASN1::ASN1Data.new([ OpenSSL::ASN1::UTF8String.new(value) ], 0, :CONTEXT_SPECIFIC)
    ])
    OpenSSL::ASN1::ASN1Data.new(seq.value, 0, :CONTEXT_SPECIFIC)
  end

  def dns_name(name); OpenSSL::ASN1::ASN1Data.new(name, 2, :CONTEXT_SPECIFIC) end

  def san_extension(*entries)
    OpenSSL::X509::Extension.new('subjectAltName', OpenSSL::ASN1::Sequence.new(entries).to_der, false)
  end

  def test_subject_alt_name_value_with_other_name_upn
    ext = san_of(cert_with_san(other_name(MS_UPN_OID, 'HOST1$@example.com'),
                               dns_name('host1.example.com'), dns_name('example.com')))
    assert_equal 'othername: UPN:HOST1$@example.com, DNS:host1.example.com, DNS:example.com', ext.value
  end

  def test_subject_alt_name_value_with_generic_other_name
    ext = san_of(cert_with_san(other_name('1.2.3.4', 'xx'), dns_name('a.example.com')))
    assert_equal 'othername: 1.2.3.4:xx, DNS:a.example.com', ext.value
  end

  def san_of(cert); cert.extensions.find { |e| e.oid == 'subjectAltName' } end

  # GH-324: the otherName dump used to leak ", " (and a ';' separator) into the value,
  # which made ssl.rb's split(/,\s+/) swallow the DNS entry that followed
  def test_verify_certificate_identity_with_other_name
    cert = cert_with_san(other_name(MS_UPN_OID, 'HOST1$@example.com'),
                         dns_name('host1.example.com'), dns_name('example.com'))
    assert_equal true, OpenSSL::SSL.verify_certificate_identity(cert, 'host1.example.com')
    assert_equal true, OpenSSL::SSL.verify_certificate_identity(cert, 'example.com')
    assert_equal false, OpenSSL::SSL.verify_certificate_identity(cert, 'other.example.com')
  end

  def uri_name(uri); OpenSSL::ASN1::ASN1Data.new(uri, 6, :CONTEXT_SPECIFIC) end
  def email_name(mail); OpenSSL::ASN1::ASN1Data.new(mail, 1, :CONTEXT_SPECIFIC) end

  # [4] EXPLICIT Name
  def dir_name(cn)
    name = OpenSSL::X509::Name.new([ [ 'CN', cn ] ])
    OpenSSL::ASN1::ASN1Data.new([ OpenSSL::ASN1.decode(name.to_der) ], 4, :CONTEXT_SPECIFIC)
  end

  def test_verify_certificate_identity_injected_san_text_keeps_cn_fallback
    cert = cert_with_san(email_name('x, DNS:other.test'))
    assert_equal true, OpenSSL::SSL.verify_certificate_identity(cert, 'not.the.name')
    assert_equal false, OpenSSL::SSL.verify_certificate_identity(cert, 'other.test')
  end

  def test_verify_certificate_identity_with_dns_and_ip_san
    cert = cert_with_san(uri_name('https://a.example/'), dns_name('*.example.com'),
                         OpenSSL::ASN1::ASN1Data.new("\x7F\x00\x00\x01".b, 7, :CONTEXT_SPECIFIC))
    assert_equal true, OpenSSL::SSL.verify_certificate_identity(cert, 'www.example.com')
    assert_equal true, OpenSSL::SSL.verify_certificate_identity(cert, '127.0.0.1')
    assert_equal false, OpenSSL::SSL.verify_certificate_identity(cert, 'a.example')
    assert_equal false, OpenSSL::SSL.verify_certificate_identity(cert, 'not.the.name')
  end

  def test_verify_certificate_identity_with_malformed_san
    cert = OpenSSL::X509::Certificate.new
    cert.subject = OpenSSL::X509::Name.parse('/CN=not.the.name')
    cert.add_extension OpenSSL::X509::Extension.new('subjectAltName', "\x30\x05\x82\x07ab".b, false)
    assert_equal false, OpenSSL::SSL.verify_certificate_identity(cert, 'not.the.name')
  end

  # text inside non-DNS SAN entries must not match as dNSName/iPAddress
  def test_verify_certificate_identity_ignores_injected_san_text
    [ uri_name('https://rogue.example/x, DNS:victim.test'),
      email_name('x, DNS:victim.test'),
      other_name(MS_UPN_OID, 'x, DNS:victim.test'),
      dir_name('Foo, DNS:victim.test') ].each do |entry|
      cert = cert_with_san(entry)
      assert_equal false, OpenSSL::SSL.verify_certificate_identity(cert, 'victim.test'), san_of(cert).value
    end
    cert = cert_with_san(other_name(MS_UPN_OID, 'x, IP:127.0.0.1'))
    assert_equal false, OpenSSL::SSL.verify_certificate_identity(cert, '127.0.0.1')
  end

  # only a primitive context-specific [2] / [7] is a dNSName / iPAddress
  def test_verify_certificate_identity_ignores_other_tagged_entries
    [ OpenSSL::ASN1::ASN1Data.new([ OpenSSL::ASN1::IA5String('victim.test') ], 2, :CONTEXT_SPECIFIC), # constructed
      OpenSSL::ASN1::ASN1Data.new('victim.test', 2, :APPLICATION),
      OpenSSL::ASN1::ASN1Data.new('victim.test', 2, :PRIVATE) ].each do |entry|
      assert_equal false, OpenSSL::SSL.verify_certificate_identity(cert_with_san(entry), 'victim.test')
    end
    cert = cert_with_san(OpenSSL::ASN1::ASN1Data.new("\x7F\x00\x00\x01".b, 7, :APPLICATION))
    assert_equal false, OpenSSL::SSL.verify_certificate_identity(cert, '127.0.0.1')
  end

  def test_name_constraints_value
    ext = OpenSSL::X509::ExtensionFactory.new.
        create_extension('nameConstraints', 'permitted;DNS:example.com,permitted;DNS:bla.example.net', true)
    assert_equal "Permitted:\n  DNS:example.com\n  DNS:bla.example.net", ext.value
  end

  # signed + re-parsed (as received over the wire);
  # subject CN deliberately does not match so the identity check can only pass through the SAN
  def cert_with_san(*entries)
    key = OpenSSL::PKey::RSA.new(2048)
    cert = OpenSSL::X509::Certificate.new
    cert.subject = cert.issuer = OpenSSL::X509::Name.parse('/CN=not.the.name')
    cert.not_before = Time.now - 60; cert.not_after = Time.now + 3600
    cert.public_key = key.public_key; cert.serial = 1; cert.version = 2
    cert.add_extension(san_extension(*entries))
    cert.sign(key, OpenSSL::Digest.new('SHA256'))
    OpenSSL::X509::Certificate.new(cert.to_der)
  end

  def test_authority_key_identifier
    cn = [ %w[CN localhost] ]
    # key = OpenSSL::PKey::RSA.new TEST_KEY_RSA2048
    key = Fixtures.pkey("dsa512") # DSA
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = 1
    name = OpenSSL::X509::Name.new(cn)
    cert.subject = name
    cert.issuer = name # self-signed
    cert.not_before = Time.now
    cert.not_after = Time.now + (365*24*60*60)
    cert.public_key = key.public_key

    ef = OpenSSL::X509::ExtensionFactory.new(nil, cert)
    ef.issuer_certificate = cert
    cert.extensions = [
        ef.create_extension("basicConstraints","CA:FALSE"),
        ef.create_extension("subjectKeyIdentifier", "hash"),
        #ef.create_extension("extendedKeyUsage", "serverAuth"),
        ef.create_extension("nsComment", __method__.to_s),
    ]

    ext = ef.create_extension("authorityKeyIdentifier", "keyid")
    cert.add_extension(ext)

    assert_equal 4, cert.extensions.size

    ext = cert.extensions.last
    assert_equal keyid = "keyid:91:0D:0C:A9:43:73:DF:8C:A9:E3:C2:0A:05:E3:CF:BE:A7:38:8D:DD\n", ext.value
    assert !ext.critical?
    assert_equal [ "authorityKeyIdentifier", keyid, false ], ext.to_a

    issuer = "DirName:/CN=localhost\n" + "serial:01\n"
    ext = ef.create_extension("authorityKeyIdentifier", "keyid,issuer")
    assert_equal keyid, ext.value
    assert_equal [ "authorityKeyIdentifier", keyid, false ], ext.to_a

    ext = ef.create_extension("authorityKeyIdentifier", "issuer")
    assert_equal [ "authorityKeyIdentifier", issuer, false ], ext.to_a

    ext = ef.create_extension("authorityKeyIdentifier", "keyid:always,issuer:always")
    assert_equal keyid + issuer, ext.value
    assert_equal [ "authorityKeyIdentifier", keyid + issuer, false ], ext.to_a

    ext = ef.create_extension("authorityKeyIdentifier", "keyid:always,issuer")
    assert_equal keyid, ext.value
    assert_equal [ "authorityKeyIdentifier", keyid, false ], ext.to_a

    # cert.sign(key, OpenSSL::Digest::SHA1.new)
  end

  def test_authority_key_identifier_whitespace_value
    key = OpenSSL::PKey::RSA.new(2048)
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = 1
    cert.public_key = key.public_key
    cert.not_before = Time.now
    cert.not_after = Time.now + 3600

    ef = OpenSSL::X509::ExtensionFactory.new
    ef.issuer_certificate = cert

    tests = [
      ["", "DirName:/CN="],
      ["foo   bar", "DirName:/CN=foo   bar"],
      [" ", defined?(JRUBY_VERSION) ? "DirName:/CN=\\ " : "DirName:/CN= "],
      ["   ", defined?(JRUBY_VERSION) ? "DirName:/CN=\\ \\ \\ " : "DirName:/CN=   "],
      [" foo ", defined?(JRUBY_VERSION) ? "DirName:/CN=\\ foo\\ " : "DirName:/CN= foo "],
    ]

    tests.each do |input, expected|
      name = OpenSSL::X509::Name.new([["CN", input, OpenSSL::ASN1::UTF8STRING]])
      cert.subject = cert.issuer = name
      cert.sign(key, OpenSSL::Digest.new("SHA256"))
      ext = ef.create_extension("authorityKeyIdentifier", "issuer:always")
      dir_name = ext.value.split("\n")[0]
      assert_equal expected, dir_name
    end
  end

  def test_subject_alt_name_sign_to_pem_through_cert
    domain_list = 'test.example.com,test2.example.com,example.com,www.example.com'
    rsa_key = OpenSSL::PKey::RSA.new(2048)
    crt = OpenSSL::X509::Certificate.new
    crt.subject = OpenSSL::X509::Name.new [ ["C", 'AU'], ["ST", "NSW"], ["O", 'org'], ["CN", 'www.example.com'] ]
    crt.issuer = crt.subject
    crt.not_before = Time.now
    crt.not_after = Time.now + 1 * 24 * 60 * 60
    crt.serial = 0
    crt.version = 2

    crt.public_key = rsa_key.public_key

    ef = OpenSSL::X509::ExtensionFactory.new
    ef.subject_certificate = crt
    ef.issuer_certificate = crt
    crt.add_extension ef.create_extension("subjectAltName", domain_list.split(',').map { |d| "DNS:#{d}" }.join(', '))

    crt.sign rsa_key, OpenSSL::Digest::SHA256.new

    #puts crt.to_text if $VERBOSE
    #puts crt.to_pem if $VERBOSE

    assert_equal 1, crt.extensions.select{ |e| e.oid == 'subjectAltName' }.count

    crt = OpenSSL::X509::Certificate.new(crt.to_pem)
    assert_equal 1, crt.extensions.select{ |e| e.oid == 'subjectAltName' }.count

    ext = crt.extensions.find { |e| e.oid == 'subjectAltName' }
    #assert ext.value =~ /test.example.com.*?test2.example.com.*?example.com.*?www.example.com/
    assert_equal "DNS:test.example.com, DNS:test2.example.com, DNS:example.com, DNS:www.example.com", ext.value
  end

  def test_ns_comment_der_encoding
    ef = OpenSSL::X509::ExtensionFactory.new
    ext = ef.create_extension("nsComment", "my test comment")

    # Value round-trips correctly
    assert_equal "my test comment", ext.value

    # Inner encoding must be IA5String (tag 0x16), not OCTET STRING (tag 0x04)
    seq = OpenSSL::ASN1.decode(ext.to_der)
    inner = OpenSSL::ASN1.decode(seq.value[-1].value)
    assert_instance_of OpenSSL::ASN1::IA5String, inner
    assert_equal "my test comment", inner.value
  end

  def test_ns_base_url_der_encoding
    ef = OpenSSL::X509::ExtensionFactory.new
    ext = ef.create_extension("nsBaseUrl", "https://example.com/")

    seq = OpenSSL::ASN1.decode(ext.to_der)
    inner = OpenSSL::ASN1.decode(seq.value[-1].value)
    assert_instance_of OpenSSL::ASN1::IA5String, inner
    assert_equal "https://example.com/", inner.value
  end

  def test_extended_key_usage_rejects_unknown_oid
    ef = OpenSSL::X509::ExtensionFactory.new

    error = assert_raise(OpenSSL::X509::ExtensionError) do
      ef.create_extension('extendedKeyUsage', 'definitelyNotAnEku')
    end
    assert_equal 'extendedKeyUsage = definitelyNotAnEku: error in extension (name=extendedKeyUsage, value=definitelyNotAnEku)', error.message

    error = assert_raise(OpenSSL::X509::ExtensionError) do
      ef.create_extension('extendedKeyUsage', 'critical,definitelyNotAnEku')
    end
    assert_equal 'extendedKeyUsage = critical,definitelyNotAnEku: error in extension (name=extendedKeyUsage, value=definitelyNotAnEku)', error.message
  end

  def test_extended_key_usage_accepts_numeric_oid
    ext = OpenSSL::X509::ExtensionFactory.new.create_extension('extendedKeyUsage', '1.2.3.4')

    assert_equal "\x30\x05\x06\x03\x2a\x03\x04".b, ext.value_der
  end

  def test_extended_key_usage_trims_purpose_names
    ext = OpenSSL::X509::ExtensionFactory.new.create_extension('extendedKeyUsage', ' serverAuth ,  timeStamping ')

    assert_equal "\x30\x14\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x08".b, ext.value_der
  end

  def subject_alt_name(domains)
    ef = OpenSSL::X509::ExtensionFactory.new
    ef.create_extension("subjectAltName", domains.split(',').map { |d| "DNS: #{d}" }.join(', '))
  end
  private :subject_alt_name

  def test_new_from_to_der_object
    ext = OpenSSL::X509::Extension.new("subjectKeyIdentifier", "hash")

    obj = Object.new
    der = ext.to_der
    obj.define_singleton_method(:to_der) { der }
    ext2 = OpenSSL::X509::Extension.new(obj)
    assert_equal ext.oid, ext2.oid
  end

  def test_set_value_from_to_der_object
    ext = OpenSSL::X509::Extension.new('1.1.1.1.1.1', 'foo')
    obj = Object.new
    obj.define_singleton_method(:to_der) { "bar" }
    ext.value = obj
    assert_equal "bar", ext.value
  end

end
