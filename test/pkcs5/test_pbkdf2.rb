require File.expand_path('../test_helper', File.dirname(__FILE__))

class TestPKCS5 < TestCase

  def test_pbkdf2_hmac_sha1
    omit_on_fips 'test vector uses HMAC key shorter than 112 bits'

    pass = 'secret'
    salt = 'sugar0'
    iter = 42
    keylen = 24
    expected = "\a\xB6I\xE1)\xD8\xA6\x84\xC8D\b\xB2h(]\xBA\x87\xDE\e\xFC\x7F\e\xC3\x06"
    expected.force_encoding('ASCII-8BIT') if ''.respond_to?(:force_encoding)
    assert_equal expected, OpenSSL::PKCS5.pbkdf2_hmac_sha1(pass, salt, iter, keylen)
  end

  def test_pbkdf2_hmac_sha1_with_empty_salt
    omit_on_fips 'test vector uses HMAC key shorter than 112 bits'

    pass = ' '
    expected = "\x81\e\xE9F\xD8op\xA6\x9D\xF4=\tX\x13\x82D\xF7\xF3\x7F\xC8aFR+"
    expected.force_encoding('ASCII-8BIT') if ''.respond_to?(:force_encoding)
    assert_equal expected, OpenSSL::PKCS5.pbkdf2_hmac_sha1(pass, '', 16, 24)
  end

  def test_pbkdf2_hmac
    omit_on_fips 'test vector uses unapproved digest or HMAC key shorter than 112 bits'

    pass = 'SecreT2'
    salt = '0123456789001234567890'

    digest = OpenSSL::Digest::MD5.new
    expected = "\xC10D2\x8F\xEA}\xF7ag\xB5\xC8Ad\xFBN9Ff\x9D}\xA6\a\x86\x8F\xC4&HI\x85\x89<cGl\x02W\xF9\xD8\xF9\x1C\xAB\xFF\xA3\xC9C>U"
    expected.force_encoding('ASCII-8BIT') if ''.respond_to?(:force_encoding)
    assert_equal expected, OpenSSL::PKCS5.pbkdf2_hmac(pass, salt, 120, 48, digest)
    assert_equal expected, OpenSSL::PKCS5.pbkdf2_hmac(pass, salt, 120, 48, digest)

    digest = OpenSSL::Digest::SHA256.new
    expected = "}\xF4\xE3\xBF\xA7u\xB3[l\xE0(\x84\x96W\xFA\x00h\xA1l#\xB8\xC0Ptirz\v\xBA\x0Es\n<\xF8\xB5(\x85\xDA\xFE\x02y\x14\xB5A`\x8F\xA3\x03\x95\xA7G\xB4pU\xB6pf=Q\x1Fz\x12u\x83"
    expected.force_encoding('ASCII-8BIT') if ''.respond_to?(:force_encoding)
    assert_equal expected, OpenSSL::PKCS5.pbkdf2_hmac(pass, salt, 100, 64, digest)

    expected = "\x03\x1C\x86\xC7N?\xC3\xBC\xF30W\xEC\x9B\x89I\x8D\xE6|\xA1Y\xEF\bt\xB4\x17\xA9\x87\xCB\xEA\x7F\x92\xDB\x88N@\xCB\x17\xDF\xC4\x8F\xE48L\x1Dy<\xD8\x9B\x8Cx\x85\x93\n\xA3`\xE9]\x90\xA2\x10I[\xE9\x84"
    expected.force_encoding('ASCII-8BIT') if ''.respond_to?(:force_encoding)
    assert_equal expected, OpenSSL::PKCS5.pbkdf2_hmac(pass, salt, 100, 64, 'SHA512')
  end


  def test_pbkdf2_hmac_fips_approved
    pass = 'passwordpassword'
    salt = '0123456789001234567890'
    digest = OpenSSL::Digest::SHA256.new
    expected = ["c5c6ef07ec47a52962b958f18e6bea610e3cce77ea4be6902efda71aeb19e0224ff21d692ba8a37d2ba3a9e7e942381542234fbdced87eb8cddb5129da58cc33"].pack("H*")
    expected.force_encoding('ASCII-8BIT') if ''.respond_to?(:force_encoding)
    assert_equal expected, OpenSSL::PKCS5.pbkdf2_hmac(pass, salt, 100, 64, digest)
  end


  def test_pbkdf2_hmac_sha1_rfc6070_c_4096_len_16
    omit_on_fips 'test vector uses HMAC key shorter than 112 bits'

    p ="pass\0word"
    s = "sa\0lt"
    c = 4096
    len = 16
    raw = %w{ 56 fa 6a a7 55 48 09 9d cc 37 d7 f0 34 25 e0 c3 }
    expected = [raw.join('')].pack('H*')
    value = OpenSSL::KDF.pbkdf2_hmac(p, salt: s, iterations: c, length: len, hash: 'sha1')
    assert_equal(expected, value)
  end

  def test_pbkdf2_hmac_sha256_c_20000_len_32
    p = fips? ? "passwordpassword" : "password"
    s = OpenSSL::Random.random_bytes(16)
    c = 20000
    len = 32
    digest = OpenSSL::Digest::SHA256.new
    value1 = OpenSSL::PKCS5.pbkdf2_hmac(p, s, c, len, digest)
    value2 = OpenSSL::KDF.pbkdf2_hmac(p, salt: s, iterations: c, length: len, hash: digest)
    assert_equal(value1, value2)
  end

  # pbkdf2_hmac_sha1 must use the raw password bytes, not a char->byte cast
  def test_pbkdf2_hmac_sha1_non_ascii_password_matches_pbkdf2_hmac
    omit_on_fips 'test vector uses HMAC key shorter than 112 bits'

    pass = "päss" # "päss" (UTF-8: 70 c3 a4 73 73)
    salt = 'salt'
    legacy  = OpenSSL::PKCS5.pbkdf2_hmac_sha1(pass, salt, 1000, 20)
    generic = OpenSSL::PKCS5.pbkdf2_hmac(pass, salt, 1000, 20, 'SHA1')
    assert_equal generic, legacy
  end

  # iterations < 1 must raise, not silently return an all-zero key
  def test_pbkdf2_rejects_non_positive_iterations
    assert_raise(OpenSSL::KDF::KDFError) do
      OpenSSL::PKCS5.pbkdf2_hmac_sha1('password', 'salt', 0, 20)
    end
    assert_raise(OpenSSL::KDF::KDFError) do
      OpenSSL::PKCS5.pbkdf2_hmac('password', 'salt', 0, 32, 'SHA256')
    end
    assert_raise(OpenSSL::KDF::KDFError) do
      OpenSSL::KDF.pbkdf2_hmac('password', salt: 'salt', iterations: 0, length: 32, hash: 'SHA256')
    end
    assert_raise(OpenSSL::KDF::KDFError) do
      OpenSSL::PKCS5.pbkdf2_hmac_sha1('password', 'salt', -1, 20)
    end
  end

  def test_pbkdf2_hmac_sha1_conversion
    pass = Object.new
    def pass.to_str; 'password-fips!!' end # FIPS requires HMAC key >= 112 bits
    iter = Object.new
    def iter.to_int; 2 end
    expected = OpenSSL::PKCS5.pbkdf2_hmac_sha1('password-fips!!', 'saltsalt', 2, 20)
    assert_equal expected, OpenSSL::PKCS5.pbkdf2_hmac_sha1(pass, 'saltsalt', iter, 20)

    assert_raise(TypeError) { OpenSSL::PKCS5.pbkdf2_hmac_sha1(1, 'saltsalt', 2, 20) }
    assert_raise(TypeError) { OpenSSL::PKCS5.pbkdf2_hmac_sha1('password', nil, 2, 20) }
    assert_raise(RangeError) { OpenSSL::PKCS5.pbkdf2_hmac_sha1('password', 'saltsalt', 2**32 + 1, 20) }
    assert_raise(ArgumentError) { OpenSSL::PKCS5.pbkdf2_hmac_sha1('password', 'saltsalt', 1, -1) }
    assert_raise(ArgumentError) { OpenSSL::KDF.pbkdf2_hmac('password', salt: 'saltsalt', iterations: 1, length: -1, hash: 'SHA256') }
  end

end