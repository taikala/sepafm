require 'test_helper'

class PopRequestTest < ActiveSupport::TestCase
  ACTION = 'http://bxd.fi/CorporateFileService/'.freeze

  test 'requests are valid and use the right addresses' do
    [pop_generic_params, pop_get_certificate_params, pop_renew_certificate_params].each do |params|
      client = Sepa::Client.new(params)

      assert client.valid?, client.errors.full_messages.join(', ')
    end

    assert_equal 'https://pft.poppankki.fi/CorporateFileService-v1', address(pop_generic_params)
    assert_equal 'https://pft.poppankki.fi/CertificateService-v1', address(pop_get_certificate_params)
    assert_equal 'https://pft.poppankki.fi/CertificateService-v1', address(pop_renew_certificate_params)
    assert_equal 'https://popstagepft.crosskey.fi/CorporateFileService-v1',
                 address(pop_generic_params.merge(environment: :test))
    assert_equal 'https://popstagepft.crosskey.fi/CertificateService-v1',
                 address(pop_get_certificate_params.merge(environment: :test))
  end

  test 'soap action names the operation' do
    assert_equal "#{ACTION}downloadFileListin", locals(pop_generic_params)[:soap_action]
    assert_equal "#{ACTION}downloadFilein", locals(pop_generic_params.merge(command: :download_file))[:soap_action]
    assert_equal "#{POP_PKI}/getCertificatein", locals(pop_get_certificate_params)[:soap_action]
    assert_equal "#{POP_PKI}/getCertificatein", locals(pop_renew_certificate_params)[:soap_action]
  end

  test 'soap action can be overridden and is left alone for other banks' do
    params = pop_generic_params.merge(savon_options: { locals: { soap_action: '' } })

    assert_equal '', locals(params)[:soap_action]
    refute locals(samlink_generic_params).key?(:soap_action)
  end

  test 'file requests are addressed to POP and signed' do
    [:download_file_list, :download_file].each do |command|
      doc = soap(pop_generic_params.merge(command: command))
      ar  = application_request(doc, BXD)

      assert_valid_against_schema 'soap.xsd', doc
      assert_valid_against_schema 'application_request.xsd', ar
      assert_equal 'POPFFI22', doc.at('//m:ReceiverId', m: BXD).content
      assert_nil doc.at('//w:Security', w: OASIS_SECEXT).attribute_with_ns('mustUnderstand', ENVELOPE)
      assert_soap_signed doc, 'SHA1'
      assert_application_request_signed ar, 'SHA1'
    end
  end

  test 'signing certificate is identified by issuer and serial' do
    ar          = application_request(soap(pop_generic_params), BXD)
    certificate = x509_certificate(pop_generic_params[:own_signing_certificate])

    assert_equal certificate.issuer.to_s(OpenSSL::X509::Name::RFC2253), ar.at('//d:X509IssuerName', d: DSIG).content
    assert_equal certificate.serial.to_s, ar.at('//d:X509SerialNumber', d: DSIG).content
  end

  test 'status is only sent when listing files and downloaded is called DLD' do
    list     = application_request(soap(pop_generic_params.merge(status: 'DOWNLOADED')), BXD)
    download = application_request(soap(pop_generic_params.merge(command: :download_file)), BXD)

    assert_equal 'DLD', list.at('//x:Status', x: XML_DATA).content
    assert_nil download.at('//x:Status', x: XML_DATA)
  end

  test 'get certificate sends the transfer key and the whole PEM, unsigned' do
    params = pop_get_certificate_params
    doc    = soap(params)
    ar     = application_request(doc, POP_PKI)

    assert_valid_against_schema 'soap.xsd', doc
    assert_valid_against_schema 'pop/CertApplicationRequest.xsd', ar
    assert_body_matches_wsdl doc
    assert_equal params[:pin], ar.at('//x:TransferKey', x: POP_XML_DATA).content
    assert_equal 'PRODUCTION', ar.at('//x:Environment', x: POP_XML_DATA).content
    assert_csr_content params, ar
    assert_nil doc.at('//d:Signature', d: DSIG)
    assert_nil ar.at('//d:Signature', d: DSIG)
    assert_equal %w(Timestamp), doc.at('//w:Security', w: OASIS_SECEXT).element_children.map(&:name)
    refute_empty doc.at('//u:Created', u: OASIS_UTILITY).content
  end

  test 'renewal is signed with the old certificate and has no transfer key' do
    params = pop_renew_certificate_params
    doc    = soap(params)
    ar     = application_request(doc, POP_PKI)

    assert_valid_against_schema 'soap.xsd', doc
    assert_valid_against_schema 'pop/CertApplicationRequest.xsd', ar
    assert_body_matches_wsdl doc
    assert_nil ar.at('//x:TransferKey', x: POP_XML_DATA)
    assert_csr_content params, ar
    assert_soap_signed doc, 'SHA256'
    assert_application_request_signed ar, 'SHA256'
  end

  private

    def locals(params)
      Sepa::Client.new(params).send(:savon_locals)
    end

    def soap(params)
      Nokogiri::XML(locals(params)[:xml], &:strict)
    end

    def address(params)
      Nokogiri::XML(File.read(Sepa::Client.new(params).send(:wsdl)))
              .at('//s:address', s: 'http://schemas.xmlsoap.org/wsdl/soap/')['location']
    end

    def application_request(doc, namespace)
      Nokogiri::XML(decode(doc.at('//n:ApplicationRequest', n: namespace).content), &:strict)
    end

    def assert_csr_content(params, application_request)
      pem = decode(application_request.at('//x:Content', x: POP_XML_DATA).content)

      assert pem.start_with?('-----BEGIN CERTIFICATE REQUEST-----')
      assert_equal OpenSSL::X509::Request.new(params[:signing_csr]).to_der, OpenSSL::X509::Request.new(pem).to_der
    end

    def assert_body_matches_wsdl(doc)
      wsdl    = Nokogiri::XML(File.read("#{WSDL_PATH}/wsdl_pop_cert_production.xml"))
      schema  = wsdl.at("//s:schema[@targetNamespace='#{POP_PKI}']", s: 'http://www.w3.org/2001/XMLSchema')
      schema.at('./s:import', s: 'http://www.w3.org/2001/XMLSchema').remove
      body    = Nokogiri::XML(doc.at('//n:getCertificatein', n: POP_PKI).to_xml)

      assert_empty Nokogiri::XML::Schema(schema.to_xml).validate(body)
    end

    # The signatures are checked here from the finished xml, not with the code that made them
    def assert_soap_signed(doc, digest)
      references = doc.xpath('//e:Header//d:Reference', d: DSIG, e: ENVELOPE)
      signed     = references.map do |reference|
        node = doc.at("//*[@u:Id='#{reference['URI'].delete('#')}']", u: OASIS_UTILITY)
        assert_digest reference, node.canonicalize(Nokogiri::XML::XML_C14N_EXCLUSIVE_1_0), digest
        node.name
      end

      assert_equal %w(Body Timestamp), signed.sort
      token = doc.at('//w:BinarySecurityToken', w: OASIS_SECEXT).content
      assert_signature doc, token, Nokogiri::XML::XML_C14N_EXCLUSIVE_1_0, digest
    end

    def assert_application_request_signed(doc, digest)
      unsigned = doc.dup
      unsigned.at('//d:Signature', d: DSIG).remove

      assert_digest doc.at('//d:Reference', d: DSIG), unsigned.canonicalize(Nokogiri::XML::XML_C14N_1_0), digest
      assert_signature doc, doc.at('//d:X509Certificate', d: DSIG).content, Nokogiri::XML::XML_C14N_1_0, digest
    end

    def assert_digest(reference, data, digest)
      assert reference.at('./d:DigestMethod', d: DSIG)['Algorithm'].end_with?("##{digest.downcase}")
      assert_equal Base64.strict_encode64(OpenSSL::Digest.digest(digest, data)),
                   reference.at('./d:DigestValue', d: DSIG).content
    end

    def assert_signature(doc, certificate, canonicalization, digest)
      signed_info = doc.at('//d:SignedInfo', d: DSIG)
      signature   = decode(doc.at('//d:SignatureValue', d: DSIG).content)
      key         = OpenSSL::X509::Certificate.new(decode(certificate)).public_key

      assert signed_info.at('./d:SignatureMethod', d: DSIG)['Algorithm'].end_with?("#rsa-#{digest.downcase}")
      assert key.verify(digest, signature, signed_info.canonicalize(canonicalization))
    end
end
