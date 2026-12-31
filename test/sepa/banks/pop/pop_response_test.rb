require 'test_helper'

# There are no real responses from POP Pankki yet, so these are built from its schemas and signed
# with a throwaway root certificate.
class PopResponseTest < ActiveSupport::TestCase
  KEYS = Hash.new { |keys, name| keys[name] = OpenSSL::PKey::RSA.new(2048) }

  setup do
    @root   = issue('POP CA')
    @bank   = issue('POP Bank', @root)
    @issued = issue('12345678', @root)
  end

  test 'root certificates are the ones for each environment' do
    production = Sepa::PopResponse.new(command: :download_file_list, environment: :production)
    test       = Sepa::PopResponse.new(command: :download_file_list, environment: :test)

    assert_equal '/C=FI/O=POP Pankkikeskus/CN=POP CA v1', production.send(:root_certificate).subject.to_s
    assert_equal '/C=FI/O=POP Pankkikeskus/CN=POP Test CA v1', test.send(:root_certificate).subject.to_s
  end

  test 'file list is read from a signed response' do
    response = file_list_response

    assert response.valid?, response.errors.full_messages.join(', ')
    assert_equal '00', response.response_code
    assert_equal 'OK', response.response_text
    assert_equal %w(REF1), response.file_references
  end

  test 'file response from an untrusted signer or without a signature is not valid' do
    refute file_list_response(signer: issue('Other', issue('Other CA'))).valid?
    refute file_list_response(signer: nil).valid?
  end

  test 'response signed with a customer certificate is not valid' do
    refute file_list_response(signer: @issued).valid?
    refute certificate_response(signer: @issued).valid?
  end

  test 'changed file response is not valid' do
    response = file_list_response { |xml| xml.sub('<bxd:SenderId>12345678', '<bxd:SenderId>87654321') }

    refute response.valid?
  end

  test 'issued certificate is returned whether it is sent as PEM or DER' do
    [@issued.to_pem, @issued.to_der].each do |content|
      response = certificate_response(content: content)

      assert response.valid?, response.errors.full_messages.join(', ')
      assert_equal @issued.to_pem, response.own_signing_certificate
    end
  end

  test 'signed certificate response is valid and is checked' do
    assert certificate_response(signer: @bank).valid?
    refute certificate_response(signer: issue('Other', issue('Other CA'))).valid?
    refute certificate_response(signer: @bank) { |xml| xml.sub('<cer:SenderId>12345678', '<cer:SenderId>8') }.valid?
  end

  test 'certificate not issued by POP or missing is not valid' do
    refute certificate_response(content: issue('12345678', issue('Other CA')).to_pem).valid?
    refute certificate_response(content: nil).valid?
  end

  test 'certificate for another key than the one in the request is not valid' do
    refute certificate_response(content: issue('87654321', @root).to_pem).valid?
    refute certificate_response(csr: nil).valid?
  end

  test 'client passes the request to the response' do
    client   = Sepa::Client.new(pop_renew_certificate_params.merge(signing_csr: csr('12345678')))
    response = client.send(:initialize_response, nil, certificate_response.to_s)
    root     = @root
    response.define_singleton_method(:root_certificate) { root }

    assert response.valid?, response.errors.full_messages.join(', ')
  end

  test 'application response added to the soap header is not used' do
    fake     = "<bxd:ApplicationResponse xmlns:bxd='#{BXD}'>#{encode('<fake/>')}</bxd:ApplicationResponse>"
    response = file_list_response { |xml| xml.sub('<env:Header>', "<env:Header>#{fake}") }

    assert response.valid?, response.errors.full_messages.join(', ')
    assert_equal %w(REF1), response.file_references
  end

  test 'body that the signature does not refer to is not valid' do
    original = file_list_response.to_s
    body     = original[%r{<env:Body.*</env:Body>}m]
    fake     = body.sub('<bxd:SenderId>12345678', '<bxd:SenderId>87654321')
    other_id = fake.sub("wsu:Id='body'", "wsu:Id='fake'")
    digest   = calculate_digest(Nokogiri::XML(original.sub(body, fake)).at('//e:Body', e: ENVELOPE),
                                digest_method: :sha256)
    unsigned = "<ds:Reference xmlns:ds='#{DSIG}' URI='#body'><ds:DigestMethod " \
               "Algorithm='http://www.w3.org/2001/04/xmlenc#sha256'/><ds:DigestValue>#{digest}</ds:DigestValue></ds:Reference>"

    # The soap schema allows only elements from other namespaces in the header
    moved    = "<x:moved xmlns:x='urn:x'>#{body}</x:moved>"

    {
      'signed body moved to the header'                 => [other_id, moved],
      'signed body moved to the header, same id'        => [fake, moved],
      'digest of the fake body outside the signed part' => [fake, unsigned],
    }.each do |name, (new_body, extra)|
      # Added last in the header, after the real signature
      soap = original.sub(body, new_body).sub('</env:Header>', "#{extra}</env:Header>")

      refute response(:download_file_list, soap).valid?, name
    end
  end

  test 'issued certificate must be valid now, but a small clock difference is allowed' do
    now = Time.now

    refute certificate_response(content: issue('12345678', @root, from: now - 7200, to: now - 3600).to_pem).valid?
    refute certificate_response(content: issue('12345678', @root, from: now + 3600, to: now + 7200).to_pem).valid?
    assert certificate_response(content: issue('12345678', @root, from: now + 120, to: now + 7200).to_pem).valid?
  end

  test 'signer of the response must be valid now, but a small clock difference is allowed' do
    now     = Time.now
    expired = issue('POP Bank', @root, from: now - 7200, to: now - 3600)
    future  = issue('POP Bank', @root, from: now + 3600, to: now + 7200)
    ahead   = issue('POP Bank', @root, from: now + 120, to: now + 7200)

    [expired, future].each do |signer|
      refute file_list_response(signer: signer).valid?
      refute certificate_response(signer: signer).valid?
    end

    assert file_list_response(signer: ahead).valid?
    assert certificate_response(signer: ahead).valid?
  end

  test 'failure in either the header or the application response is not hidden by the other' do
    [%w(00 07), %w(07 00)].each do |header_code, code|
      response = certificate_response(header_code: header_code, code: code)

      assert_equal '07', response.response_code
      refute response.valid?
    end

    assert_equal 'text', certificate_response(header_code: '00', code: '07').response_text

    response = file_list_response(code: '07')
    assert_equal %w(07 Failed), [response.response_code, response.response_text]
    refute response.valid?
  end

  test 'empty response code in the header is not taken as ok' do
    response = certificate_response(header_code: '', code: '07', content: nil)

    assert_equal '07', response.response_code
    refute response.valid?

    empty = Sepa::PopResponse.new(command: :renew_certificate, environment: :production,
                                  response: certificate_soap('', nil))
    assert_nil empty.response_code
    refute empty.valid?
  end

  test 'soap fault has no response code and keeps the error' do
    fault    = "<env:Envelope xmlns:env='#{ENVELOPE}'><env:Body><env:Fault><faultcode>env:Client</faultcode>" \
               '<faultstring>Internal Error</faultstring></env:Fault></env:Body></env:Envelope>'
    response = Sepa::PopResponse.new(command: :download_file_list, environment: :production, error: fault)

    assert_nil response.response_code
    assert_nil response.content
    assert_equal fault, response.error
    refute response.valid?
  end

  private

    def issue(name, issuer = nil, from: Time.now - 60, to: Time.now + 3600)
      certificate            = OpenSSL::X509::Certificate.new
      certificate.version    = 2
      certificate.serial     = SecureRandom.random_number(2**64)
      certificate.subject    = OpenSSL::X509::Name.parse("/C=FI/CN=#{name}")
      certificate.issuer     = issuer ? issuer.subject : certificate.subject
      certificate.public_key = KEYS[name].public_key
      certificate.not_before = from
      certificate.not_after  = to
      certificate.sign(KEYS[certificate.issuer.to_a.last[1]], OpenSSL::Digest.new('SHA256'))
    end

    def csr(name)
      request            = OpenSSL::X509::Request.new
      request.subject    = OpenSSL::X509::Name.parse("/CN=#{name}")
      request.public_key = KEYS[name].public_key
      request.sign(KEYS[name], OpenSSL::Digest.new('SHA256')).to_pem
    end

    def response(command, soap, csr: nil)
      root     = @root
      response = Sepa::PopResponse.new(command: command, environment: :production, response: soap, signing_csr: csr)
      response.define_singleton_method(:root_certificate) { root }
      response
    end

    def file_list_response(signer: @bank, code: '00')
      ar = "<ApplicationResponse xmlns='#{XML_DATA}'><ResponseCode>#{code}</ResponseCode>" \
           "<ResponseText>#{code == '00' ? 'OK' : 'Failed'}</ResponseText><FileDescriptors><FileDescriptor>" \
           '<FileReference>REF1</FileReference></FileDescriptor></FileDescriptors></ApplicationResponse>'

      soap = envelope(<<-XML, signer)
        <cor:downloadFileListout xmlns:cor="http://bxd.fi/CorporateFileService" xmlns:bxd="#{BXD}">
          <bxd:ResponseHeader><bxd:SenderId>12345678</bxd:SenderId><bxd:ResponseCode>00</bxd:ResponseCode><bxd:ResponseText>OK</bxd:ResponseText></bxd:ResponseHeader>
          <bxd:ApplicationResponse>#{encode(ar)}</bxd:ApplicationResponse>
        </cor:downloadFileListout>
      XML

      response(:download_file_list, block_given? ? yield(soap) : soap)
    end

    def certificate_response(content: @issued.to_pem, signer: nil, header_code: '00', code: '00', csr: csr('12345678'))
      certificates = "<Certificates><Certificate><Name>12345678</Name><Certificate>#{encode(content)}</Certificate>" \
                     '<CertificateFormat>X509v3</CertificateFormat></Certificate></Certificates>' if content
      ar           = "<CertApplicationResponse xmlns='#{POP_XML_DATA}'><CustomerId>12345678</CustomerId>" \
                     "<Timestamp>2026-12-31T10:00:00Z</Timestamp><ResponseCode>#{code}</ResponseCode>" \
                     "<ResponseText>text</ResponseText>#{certificates}</CertApplicationResponse>"
      assert_valid_against_schema 'pop/CertApplicationResponse.xsd', Nokogiri::XML(ar)

      soap = certificate_soap(header_code, ar, signer)
      response(:renew_certificate, block_given? ? yield(soap) : soap, csr: csr)
    end

    def certificate_soap(header_code, application_response, signer = nil)
      envelope(<<-XML, signer)
        <cer:getCertificateout xmlns:cer="#{POP_PKI}">
          <cer:ResponseHeader><cer:SenderId>12345678</cer:SenderId><cer:ResponseCode>#{header_code}</cer:ResponseCode></cer:ResponseHeader>
          <cer:ApplicationResponse>#{encode(application_response.to_s)}</cer:ApplicationResponse>
        </cer:getCertificateout>
      XML
    end

    def envelope(body, signer)
      soap = "<env:Envelope xmlns:env='#{ENVELOPE}'><env:Header/>" \
             "<env:Body xmlns:wsu='#{OASIS_UTILITY}' wsu:Id='body'>#{body}</env:Body></env:Envelope>"
      return soap unless signer

      digest = calculate_digest(Nokogiri::XML(soap).at('//e:Body', e: ENVELOPE), digest_method: :sha256)
      info   = "<ds:SignedInfo xmlns:ds='#{DSIG}'>" \
               "<ds:CanonicalizationMethod Algorithm='http://www.w3.org/2001/10/xml-exc-c14n#'/>" \
               "<ds:SignatureMethod Algorithm='http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'/>" \
               "<ds:Reference URI='#body'><ds:DigestMethod Algorithm='http://www.w3.org/2001/04/xmlenc#sha256'/>" \
               "<ds:DigestValue>#{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"
      value  = KEYS[signer.subject.to_a.last[1]].sign('SHA256', canonicalize_exclusively(Nokogiri::XML(info).root))

      soap.sub('<env:Header/>', <<-XML.strip)
        <env:Header><wsse:Security xmlns:wsse="#{OASIS_SECEXT}"><wsse:BinarySecurityToken>#{encode(signer.to_der)}</wsse:BinarySecurityToken><ds:Signature xmlns:ds="#{DSIG}">#{info}<ds:SignatureValue>#{encode(value)}</ds:SignatureValue></ds:Signature></wsse:Security></env:Header>
      XML
    end
end
