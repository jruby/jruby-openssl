# coding: US-ASCII
require File.expand_path('test_helper', File.dirname(__FILE__))

class TestPKey < TestCase

  KEY = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArTlm5TxJp3WHMNmWIfo/\nWvkyhJCXc1S78Y9B8lSXxXnkRqX8Twxu5EkdUP0TwgD5gp0TGy7UPm/SgWlQOcqX\nqtdOWq/Hk29Ve9z6k6wTmst7NTefmm/7OqkeYmBhfhoECLCKBADM8ctjoqD63R0e\n3bUW2knq6vCS5YMmD76/5UoU647BzB9CjgDzjuTKEbXL5AvcO5wWDgHSp7CA+2t4\nIFQvQMrPso5mvm2hNvD19vI0VjiY21rKgkJQAXSrLgkJg/fTL2wQiz10d2GnYsmx\nDeJCiBMwC+cmRW2eWePqaCPaWJwr92KsIiry+LgyGb3y01SUVV8kQgQXazutHqfu\ncQIDAQAB\n-----END PUBLIC KEY-----\n"

  def test_pkey_read
    pkey = OpenSSL::PKey.read(KEY)
    assert_same OpenSSL::PKey::RSA, pkey.class
    assert_true pkey.public?
    assert_false pkey.private?
    assert_equal OpenSSL::PKey::RSA.new(KEY).n, pkey.n
    assert_equal OpenSSL::PKey::RSA.new(KEY).e, pkey.e
  end

  def test_read_files
    custom_fixtures_path = File.expand_path('fixtures/pkey/custom', File.dirname(__FILE__))

    key = OpenSSL::PKey.read(File.read(File.join(custom_fixtures_path, 'ec256-private-v2.pem')))
    assert_equal OpenSSL::PKey::EC, key.class
    assert key.private_key?

    key = OpenSSL::PKey.read(File.read(File.join(custom_fixtures_path, 'ec256k-private.pem')))
    assert_equal OpenSSL::PKey::EC, key.class
    assert key.private_key?
    assert_equal 'secp256k1', key.group.curve_name

    key = OpenSSL::PKey.read(File.read(File.join(custom_fixtures_path, 'ec256k-public.pem')))
    assert_equal OpenSSL::PKey::EC, key.class
    assert key.public_key?

    key = OpenSSL::PKey.read(File.read(File.join(custom_fixtures_path, 'ec256-public-v2.pem')))
    assert_equal OpenSSL::PKey::EC, key.class
    assert key.public_key?
    assert_equal 'prime256v1', key.group.curve_name

    key = OpenSSL::PKey.read(File.read(File.join(custom_fixtures_path, 'ec512-private.pem')))
    assert_equal OpenSSL::PKey::EC, key.class
    assert key.private_key?
    assert_equal 'secp521r1', key.group.curve_name

    key = OpenSSL::PKey.read(File.read(File.join(custom_fixtures_path, 'ec512-public.pem')))
    assert_equal OpenSSL::PKey::EC, key.class
    assert key.public_key?
    assert_equal 'secp521r1', key.group.curve_name

    key = OpenSSL::PKey.read(File.read(File.join(custom_fixtures_path, 'rsa-2048-private.pem')))
    assert_equal OpenSSL::PKey::RSA, key.class
    assert key.private?
    key = OpenSSL::PKey.read(File.read(File.join(custom_fixtures_path, 'rsa-2048-public.pem')))
    assert_equal OpenSSL::PKey::RSA, key.class
    assert key.public?
  end

  def test_pkey_read_pkcs8_and_check_with_cert
    pkey = File.expand_path('pkey-pkcs8.pem', File.dirname(__FILE__))
    pkey = OpenSSL::PKey.read(File.read(pkey), nil)

    assert_true pkey.private?
    assert_true pkey.public?
    assert pkey.public_key.to_s

    cert = File.expand_path('pkey-cert.pem', File.dirname(__FILE__))
    cert = OpenSSL::X509::Certificate.new(File.read(cert))

    assert_true cert.check_private_key(pkey)
  end

  # #to_der writes PKCS#1 (RSA, DSA) or SEC1 (EC), PKey.read only handled PKCS#8
  def test_pkey_read_der_round_trip
    %w[rsa2048 dsa2048 p256].each do |name|
      key = Fixtures.pkey(name)
      read = OpenSSL::PKey.read(key.to_der)
      assert_instance_of key.class, read
      assert_equal key.to_der, read.to_der
    end
  end

  # MRI also reports provider=... which has no meaning in terms of Java
  def test_pkey_inspect
    rsa = OpenSSL::PKey::RSA.new(2048)
    assert_match(/\A#<OpenSSL::PKey::RSA:0x\h+ /, rsa.inspect)
    assert_match(/oid=rsaEncryption/, rsa.inspect)
    assert_match(/type_name=RSA/, rsa.inspect)

    ec = OpenSSL::PKey::EC.generate('prime256v1')
    assert_match(/oid=id-ecPublicKey/, ec.inspect)
    assert_match(/type_name=EC/, ec.inspect)

    dh = Fixtures.pkey_dh('dh2048_ffdhe2048')
    assert_match(/oid=dhKeyAgreement/, dh.inspect)
    assert_match(/type_name=DH/, dh.inspect)
  end

  # SubjectPublicKeyInfo with an unsupported algorithm (used to escape as a Java exception)
  def test_pkey_read_public_key_unknown_algorithm
    spki = OpenSSL::ASN1::Sequence([
      OpenSSL::ASN1::Sequence([ OpenSSL::ASN1::ObjectId('1.2.3.4.5.6.7.8') ]),
      OpenSSL::ASN1::BitString("\x00" * 32)
    ])
    pem = "-----BEGIN PUBLIC KEY-----\n" + [spki.to_der].pack('m') + "-----END PUBLIC KEY-----\n"

    assert_raise(OpenSSL::PKey::PKeyError) { OpenSSL::PKey.read(pem) }
    assert_raise(OpenSSL::PKey::PKeyError) { OpenSSL::PKey.read(spki.to_der) }
  end

  def test_pkey_pem_file_error
    begin
      ret = OpenSSL::PKey.read('not a PEM file')
      fail "expected OpenSSL::PKey.read to raise (got: #{ret.inspect})"
    rescue OpenSSL::PKey::PKeyError => e
      assert_equal 'Could not parse PKey: unsupported', e.message
    end

    begin
      ret = OpenSSL::PKey::RSA.new('not a PEM file')
      fail "expected OpenSSL::PKey::RSA.new to raise (got: #{ret.inspect})"
    rescue OpenSSL::PKey::PKeyError
      assert true
    end
  end

  def test_pkey_dh
    dh = OpenSSL::PKey::DH.new
    assert_equal nil, dh.p
    assert_equal nil, dh.priv_key

    # OpenSSL::PKey::PKeyError: dh#set_pqg= is incompatible with OpenSSL 3.0
    if defined? JRUBY_VERSION
      dh.set_pqg(1_000_000, nil, 10)
      assert_equal 1_000_000, dh.p
      assert_equal 10, dh.g
    end
    assert_equal nil, dh.q
  end

  def test_hmac_sign_verify
    pkey = OpenSSL::PKey.generate_key("HMAC", { "key" => "abcd" })

    assert_instance_of OpenSSL::PKey::PKey, pkey
    assert_equal "HMAC", pkey.oid
    assert_equal false, pkey.public?
    assert_equal true, pkey.private?
    assert_equal "abcd", pkey.raw_private_key

    hmac = OpenSSL::HMAC.new("abcd", "SHA256").update("data").digest
    assert_equal hmac, pkey.sign("SHA256", "data")
    assert_match(/HMAC Private-Key/, pkey.to_text)

    assert_raise(OpenSSL::PKey::PKeyError) { pkey.verify("SHA256", hmac, "data") }
    assert_raise(OpenSSL::PKey::PKeyError) { pkey.raw_public_key }
  rescue OpenSSL::HMACError => e
    if fips? && e.message.include?("approved mode")
      skip 'BC-FIPS approved-only mode rejects SHA-256/HMAC'
    end
    raise(e)
  end

  def test_hmac_new_raw_private_key
    pkey = OpenSSL::PKey.new_raw_private_key("HMAC", "secret")

    assert_instance_of OpenSSL::PKey::PKey, pkey
    assert_equal "secret", pkey.raw_private_key
    assert_equal OpenSSL::HMAC.digest("SHA256", "secret", "payload"), pkey.sign("SHA256", "payload")
  rescue OpenSSL::HMACError => e
    if fips? && e.message.include?("approved mode")
      skip 'BC-FIPS approved-only mode rejects SHA-256/HMAC'
    end
    raise(e)
  end

  def test_hmac_generate_key_requires_key_option
    assert_raise(OpenSSL::PKey::PKeyError) { OpenSSL::PKey.generate_key("HMAC") }
    assert_raise(OpenSSL::PKey::PKeyError) { OpenSSL::PKey.generate_key("HMAC", {}) }
  end

  def test_generate_key_from_ec_params
    ec_params = OpenSSL::PKey::EC.new("secp384r1")

    pkey = OpenSSL::PKey.generate_key(ec_params)

    assert_instance_of OpenSSL::PKey::EC, pkey
    assert_equal "secp384r1", pkey.group.curve_name
    assert_not_nil pkey.private_key
    assert_not_nil pkey.public_key
    assert_nil ec_params.private_key
  end

  def test_generate_key_from_dsa_params
    omit_on_fips 'DSA key generation is not FIPS-approved'
    original = Fixtures.pkey("dsa1024")
    dsa_params = OpenSSL::PKey::DSA.new
    dsa_params.set_pqg(original.p, original.q, original.g)

    pkey = OpenSSL::PKey.generate_key(dsa_params)

    assert_instance_of OpenSSL::PKey::DSA, pkey
    assert_equal original.p, pkey.p
    assert_equal original.q, pkey.q
    assert_equal original.g, pkey.g
    assert_not_nil pkey.priv_key
    assert_not_nil pkey.pub_key
    assert_nil dsa_params.priv_key
    assert_nil dsa_params.pub_key
  end

  # RSA key carries no parameters - only selects the algorithm,
  # the size comes from rsa_keygen_bits (or the 2048 default), not from the key
  def test_generate_key_from_rsa_key
    rsa = OpenSSL::PKey::RSA.new(3072) # deliberately not the 2048 default
    pkey = OpenSSL::PKey.generate_key(rsa)

    assert_instance_of OpenSSL::PKey::RSA, pkey
    assert pkey.private?
    assert_equal 2048, pkey.n.num_bits
    assert_not_equal rsa.n, pkey.n
  end

  def test_generate_key_from_rsa_key_honours_keygen_bits
    pkey = OpenSSL::PKey.generate_key(Fixtures.pkey("rsa2048"), "rsa_keygen_bits" => 3072)

    assert_equal 3072, pkey.n.num_bits
  end

  def test_generate_key_from_public_rsa_key
    rsa = Fixtures.pkey("rsa2048")
    public_rsa = OpenSSL::PKey::RSA.new(rsa.public_to_der)
    assert_false public_rsa.private?

    pkey = OpenSSL::PKey.generate_key(public_rsa)

    assert_instance_of OpenSSL::PKey::RSA, pkey
    assert pkey.private?
    assert_not_equal rsa.n, pkey.n
  end

  # an HMAC key has nothing to generate from - CRuby raises here as well
  def test_generate_key_from_unsupported_key
    hmac = OpenSSL::PKey.generate_key("HMAC", { "key" => "0123456789abcdef" })

    assert_raise(OpenSSL::PKey::PKeyError) { OpenSSL::PKey.generate_key(hmac) }
  end

  def test_generate_key_rejects_non_string_algorithm
    [ 42, nil, :RSA ].each do |arg|
      err = assert_raise(TypeError) { OpenSSL::PKey.generate_key(arg) }
      assert_match(/no implicit conversion of .* into String/, err.message)
    end
  end

  def test_generate_parameters_ec
    pkey = OpenSSL::PKey.generate_parameters("EC", {
      "ec_paramgen_curve" => "secp384r1"
    })

    assert_instance_of OpenSSL::PKey::EC, pkey
    assert_equal "secp384r1", pkey.group.curve_name
    assert_equal nil, pkey.private_key
  end

  def test_generate_parameters_ec_invalid_option
    assert_raise(OpenSSL::PKey::PKeyError) do
      OpenSSL::PKey.generate_parameters("EC", "invalid" => "option")
    end
  end

  def test_generate_parameters_dsa
    omit_on_fips 'DSA key generation is not FIPS-approved'

    pkey = OpenSSL::PKey.generate_parameters("DSA", {
      "dsa_paramgen_bits" => 1024
    })

    assert_instance_of OpenSSL::PKey::DSA, pkey
    assert_equal 1024, pkey.p.num_bits
    assert_not_nil pkey.p
    assert_not_nil pkey.q
    assert_not_nil pkey.g
    assert_nil pkey.priv_key
    assert_nil pkey.pub_key
  end

  def test_generate_parameters_dh
    omit_on_fips 'DH parameters below 2048 bits'
    pkey = OpenSSL::PKey.generate_parameters("DH", {
      "dh_paramgen_prime_len" => 512,
      "dh_paramgen_generator" => 5
    })

    assert_instance_of OpenSSL::PKey::DH, pkey
    assert_equal 512, pkey.p.num_bits
    assert_equal 5, pkey.g.to_i
    assert_nil pkey.priv_key
    assert_nil pkey.pub_key
  end

  def test_generate_key_rsa_with_options
    pkey = OpenSSL::PKey.generate_key("RSA", {
      "rsa_keygen_bits" => 1024,
      "rsa_keygen_pubexp" => 3
    })

    assert_instance_of OpenSSL::PKey::RSA, pkey
    assert_equal 1024, pkey.n.num_bits
    assert_equal 3, pkey.e.to_i
    assert pkey.private?
  rescue OpenSSL::PKey::RSAError => e
    if fips? && e.message.include?("RSA key size too small for FIPS")
      skip 'BC-FIPS approved-only mode rejects RSA-1024 signing'
    end
    raise(e)
  end

  def test_generate_key_ec_with_options
    pkey = OpenSSL::PKey.generate_key("EC", {
      "ec_paramgen_curve" => "secp384r1"
    })

    assert_instance_of OpenSSL::PKey::EC, pkey
    assert_equal "secp384r1", pkey.group.curve_name
    assert_not_nil pkey.private_key
  end

  # generate_key does not generate parameters (MRI rejects paramgen controls)
  def test_generate_key_dh_requires_parameters
    assert_raise(OpenSSL::PKey::PKeyError) { OpenSSL::PKey.generate_key("DH") }
    assert_raise(OpenSSL::PKey::PKeyError) do
      OpenSSL::PKey.generate_key("DH", { "dh_paramgen_prime_len" => 512 })
    end
  end

  def test_generate_key_dh_from_generated_parameters
    # 512 bits is below the 2048-bit DH floor the module enforces
    # (C OpenSSL refuses PKCS#3 parameter generation under FIPS)
    omit_on_fips 'DH parameters below 2048 bits'
    # DH keys are generated from parameters in two steps
    params = OpenSSL::PKey.generate_parameters("DH", {
      "dh_paramgen_prime_len" => 512,
      "dh_paramgen_generator" => 5
    })
    assert_nil params.priv_key

    pkey = OpenSSL::PKey.generate_key(params)

    assert_instance_of OpenSSL::PKey::DH, pkey
    assert_equal 512, pkey.p.num_bits
    assert_equal 5, pkey.g.to_i
    assert_not_nil pkey.pub_key
    assert_not_nil pkey.priv_key
  end

  def test_generate_key_dsa_requires_parameters
    assert_raise(OpenSSL::PKey::PKeyError) { OpenSSL::PKey.generate_key("DSA") }
    assert_raise(OpenSSL::PKey::PKeyError) do
      OpenSSL::PKey.generate_key("DSA", { "dsa_paramgen_bits" => 1024 })
    end
  end

  def test_generate_key_dsa_from_generated_parameters
    omit_on_fips 'DSA key generation is not FIPS-approved'

    params = OpenSSL::PKey.generate_parameters("DSA", { "dsa_paramgen_bits" => 1024 })
    assert_nil params.priv_key

    pkey = OpenSSL::PKey.generate_key(params)

    assert_instance_of OpenSSL::PKey::DSA, pkey
    assert_equal 1024, pkey.p.num_bits
    assert_not_nil pkey.pub_key
    assert_not_nil pkey.priv_key
  end

  def test_raw_initialize_errors
    assert_raise(OpenSSL::PKey::PKeyError) { OpenSSL::PKey.new_raw_private_key("foo123", "xxx") }
    assert_raise(OpenSSL::PKey::PKeyError) { OpenSSL::PKey.new_raw_private_key("ED25519", "xxx") }
    assert_raise(OpenSSL::PKey::PKeyError) { OpenSSL::PKey.new_raw_public_key("foo123", "xxx") }
    assert_raise(OpenSSL::PKey::PKeyError) { OpenSSL::PKey.new_raw_public_key("ED25519", "xxx") }
  end

  def test_oid_and_inspect
    rsa = Fixtures.pkey("rsa-1.pem")
    assert_equal "rsaEncryption", rsa.oid
    assert_match(/OpenSSL::PKey::RSA/, rsa.inspect)
  end

  def test_read_pem_skip_non_key_blocks
    orig = Fixtures.pkey("rsa-1.pem")
    subject = OpenSSL::X509::Name.new([["CN", "test"]])
    cert = issue_cert(subject, orig, 1, [], nil, nil)

    input = cert.to_text + cert.to_pem + orig.to_text + orig.private_to_pem
    pkey = OpenSSL::PKey.read(input)
    assert_equal orig.private_to_der, pkey.private_to_der
  end

  def test_compare?
    key1 = Fixtures.pkey("rsa-1.pem")
    key2 = Fixtures.pkey("rsa-1.pem")
    key3 = Fixtures.pkey("rsa-2.pem")
    key4 = Fixtures.pkey("p256")

    assert_equal(true, key1.compare?(key2))
    assert_equal(true, key1.public_key.compare?(key2))
    assert_equal(true, key2.compare?(key1))
    assert_equal(true, key2.public_key.compare?(key1))

    assert_equal(false, key1.compare?(key3))

    assert_raise(TypeError) do
      key1.compare?(key4)
    end
  end

  def test_compare_with_certificate_public_key
    fixtures = File.dirname(__FILE__)
    cert = OpenSSL::X509::Certificate.new(File.read(File.join(fixtures, 'pkey-cert.pem')))
    matching_key = OpenSSL::PKey.read(File.read(File.join(fixtures, 'pkey-pkcs8.pem')))
    other_key    = Fixtures.pkey("rsa-1.pem")

    assert_equal true,  matching_key.compare?(cert.public_key)
    assert_equal false, other_key.compare?(cert.public_key)
  end

  def test_lazy_password_block
    rsa = Fixtures.pkey("rsa2048")
    ec = Fixtures.pkey("p256")
    pass = "password-long-enough-for-fips"
    should_not_call = proc { flunk "password block should not be called" }

    # unencrypted private, public, and curve-name inputs must not invoke block
    assert_equal rsa.to_der, OpenSSL::PKey::RSA.new(rsa.to_pem, &should_not_call).to_der
    assert_equal rsa.public_to_der, OpenSSL::PKey::RSA.new(rsa.public_to_pem, &should_not_call).public_to_der
    assert_equal ec.public_to_der, OpenSSL::PKey::EC.new(ec.to_pem, &should_not_call).public_to_der
    assert_equal "prime256v1", OpenSSL::PKey::EC.new("prime256v1", &should_not_call).group.curve_name
    assert_equal rsa.to_der, OpenSSL::PKey.read(rsa.to_pem, &should_not_call).to_der
    unless fips?
      dsa = Fixtures.pkey("dsa1024")
      assert_equal dsa.to_der, OpenSSL::PKey::DSA.new(dsa.to_pem, &should_not_call).to_der
    end

    # explicit password arg takes precedence and is validated upfront
    enc_p8_pem = rsa.private_to_pem("aes-128-cbc", pass)
    enc_p8_der = rsa.private_to_der("aes-128-cbc", pass)
    assert_raise(OpenSSL::PKey::RSAError) { OpenSSL::PKey::RSA.new(enc_p8_pem, "wrong-but-long-enough-x", &should_not_call) }
    assert_raise(OpenSSL::PKey::PKeyError) { OpenSSL::PKey.read(enc_p8_pem, "wrong-but-long-enough-x", &should_not_call) }
    assert_raise(TypeError) { OpenSSL::PKey::RSA.new(rsa.to_pem, 123) }
    assert_raise(TypeError) { OpenSSL::PKey.read(rsa.to_pem, 123) }
    assert_raise(OpenSSL::OpenSSLError) { OpenSSL::PKey.read(rsa.to_pem, "x" * 1025) }

    # encrypted PKCS#8 PEM/DER lazily invokes block with false
    [enc_p8_pem, enc_p8_der].each do |enc|
      flag = :unset
      loaded = OpenSSL::PKey.read(enc) { |f| flag = f; pass }
      assert_equal false, flag
      assert_equal rsa.to_der, loaded.to_der
    end
    flag = :unset
    loaded = OpenSSL::PKey::RSA.new(enc_p8_pem, nil) { |f| flag = f; pass }
    assert_equal false, flag
    assert_equal rsa.to_der, loaded.to_der

    # block returning nil, invalid type, or raising suppresses error -> PKeyError/RSAError
    assert_raise(OpenSSL::PKey::RSAError) { OpenSSL::PKey::RSA.new(enc_p8_pem) { nil } }
    assert_raise(OpenSSL::PKey::RSAError) { OpenSSL::PKey::RSA.new(enc_p8_pem) { 123 } }
    assert_raise(OpenSSL::PKey::RSAError) { OpenSSL::PKey::RSA.new(enc_p8_pem) { raise "boom" } }
    assert_raise(OpenSSL::PKey::PKeyError) { OpenSSL::PKey.read(enc_p8_pem) { nil } }
    assert_raise(OpenSSL::PKey::PKeyError) { OpenSSL::PKey.read(enc_p8_pem) { raise "boom" } }
  end

  def test_to_java
    pkey = OpenSSL::PKey.read(KEY)
    assert_kind_of java.security.PublicKey, pkey.to_java
    assert_kind_of java.security.PublicKey, pkey.to_java(java.security.PublicKey)
    assert_kind_of java.security.PublicKey, pkey.to_java(java.security.interfaces.RSAPublicKey)
    assert_kind_of java.security.PublicKey, pkey.to_java(java.security.Key)
    pub_key = pkey.to_java(java.security.PublicKey)
    bc_jce_available = true
    begin
      org.bouncycastle.jcajce.provider.asymmetric.rsa.BCRSAPublicKey
    rescue NameError => e
      bc_jce_available = false
      raise(e) unless fips?
    end
    if bc_jce_available && pub_key.is_a?(org.bouncycastle.jcajce.provider.asymmetric.rsa.BCRSAPublicKey)
      assert_kind_of java.security.PublicKey, pkey.to_java(org.bouncycastle.jcajce.provider.asymmetric.rsa.BCRSAPublicKey)
    end
    assert_raise_kind_of(TypeError) { pkey.to_java(java.security.interfaces.ECPublicKey) }
    # NOTE: won't fail as it's a marker that is neither a PublicKey or PrivateKey (also does not sub-class Key)
    #assert_raise_kind_of(TypeError) { pkey.to_java(java.security.interfaces.ECKey) }
  end if defined?(JRUBY_VERSION)

end
