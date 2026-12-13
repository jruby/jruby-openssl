# coding: US-ASCII
require File.expand_path('test_helper', File.dirname(__FILE__))

class TestRandom < TestCase

  def test_api
    assert_equal 24, OpenSSL::Random.random_bytes(24).size
    assert_equal 1024, OpenSSL::Random.random_bytes(1024).size

    OpenSSL::Random.seed OpenSSL::Random.random_bytes(24)
    assert_equal 42, OpenSSL::Random.random_bytes(42).size

    assert_equal true, OpenSSL::Random.status?

    assert_equal 24, OpenSSL::Random.pseudo_bytes(24).size
    assert_equal 1024, OpenSSL::Random.pseudo_bytes(1024).size
  end

  def test_bytes_length_conversion
    len = Object.new
    def len.to_int; 16 end
    assert_equal 16, OpenSSL::Random.random_bytes(len).bytesize
    assert_equal 16, OpenSSL::Random.pseudo_bytes(len).bytesize
    assert_equal 16, OpenSSL::Random.random_bytes(16.5).bytesize

    assert_raise(TypeError) { OpenSSL::Random.random_bytes(nil) }
    assert_raise(TypeError) { OpenSSL::Random.random_bytes('16') }
    assert_raise(RangeError) { OpenSSL::Random.random_bytes(2**40) }
    assert_raise(ArgumentError) { OpenSSL::Random.random_bytes(-1) }
  end

  def test_seed_conversion
    seed = Object.new
    def seed.to_str; 'DATA' end
    assert_equal 'DATA', OpenSSL::Random.seed(seed)
    assert_equal OpenSSL::Random, OpenSSL::Random.random_add(seed, 1)

    assert_raise(TypeError) { OpenSSL::Random.seed(1) }
    assert_raise(TypeError) { OpenSSL::Random.seed(nil) }
    assert_raise(TypeError) { OpenSSL::Random.random_add(1, 0.0) }
  end

  def test_stubs
    OpenSSL::Random.random_add('42', :entropy)
    OpenSSL::Random.egd('hello.rb')
    OpenSSL::Random.egd_bytes('hello.rb', 42)
  end

end