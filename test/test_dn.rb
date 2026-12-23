require_relative 'test_helper'

class TestDN < Test::Unit::TestCase
  def test_escape
    assert_equal '\\,\\+\\"\\\\\\<\\>\\;', Net::LDAP::DN.escape(',+"\\<>;')
  end

  def test_escape_pound_sign
    assert_equal '\\#test', Net::LDAP::DN.escape('#test')
  end

  def test_escape_space
    assert_equal '\\ before_after\\ ', Net::LDAP::DN.escape(' before_after ')
  end

  def test_retain_spaces
    dn = Net::LDAP::DN.new('CN=Foo.bar.baz, OU=Foo   \ ,OU=\  Bar, O=Baz')
    assert_equal "CN=Foo.bar.baz, OU=Foo   \\ ,OU=\\  Bar, O=Baz", dn.to_s
    assert_equal ["CN", "Foo.bar.baz", "OU", "Foo    ", "OU", "  Bar", "O", "Baz"], dn.to_a
  end

  def test_escape_on_initialize
    dn = Net::LDAP::DN.new('cn', ',+"\\<>;', 'ou=company')
    assert_equal 'cn=\\,\\+\\"\\\\\\<\\>\\;,ou=company', dn.to_s
  end

  def test_to_a
    dn = Net::LDAP::DN.new('cn=James, ou=Company\\,\\20LLC')
    assert_equal ['cn', 'James', 'ou', 'Company, LLC'], dn.to_a
  end

  def test_to_a_parenthesis
    dn = Net::LDAP::DN.new('cn =  \ James , ou  =  "Comp\28ny"  ')
    assert_equal ['cn', ' James ', 'ou', 'Comp(ny'], dn.to_a
  end

  def test_to_a_hash_symbol
    dn = Net::LDAP::DN.new('1.23.4=  #A3B4D5  ,ou=Company')
    assert_equal ['1.23.4', '#A3B4D5', 'ou', 'Company'], dn.to_a
  end

  def test_bad_input_raises_error
    [
      'cn=James,',
      'cn=#aa aa',
      'cn="James',
      'cn=J\ames',
      'cn=\\',
      '1.2.d=Value',
      'd1.2=Value',
    ].each do |input|
      dn = Net::LDAP::DN.new(input)
      assert_raises(Net::LDAP::InvalidDNError) { dn.to_a }
    end
  end

  def test_to_a_multibyte_with_other_default_external_encoding
    default_external = Encoding.default_external
    verbose, $VERBOSE = $VERBOSE, nil
    Encoding.default_external = Encoding::US_ASCII
    assert_equal ["cn", "M\u00FCller"], Net::LDAP::DN.new("cn=M\\C3\\BCller").to_a
    assert_equal ["cn", "\u00FC\u00FC"], Net::LDAP::DN.new("cn=\\C3\\BC\u00FC").to_a
  ensure
    Encoding.default_external = default_external
    $VERBOSE = verbose
  end
end
