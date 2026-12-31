module Sepa
  # Handles POP Pankki specific response logic. Mainly certificate specific stuff.
  class PopResponse < Response
    CERTIFICATE_COMMANDS = %i(get_certificate renew_certificate).freeze
    OK_CODES             = %w(00 24).freeze

    # How many seconds POP Pankki's clock can be ahead of ours. A new certificate that is rejected
    # is lost, so a small difference must not matter.
    CLOCK_DIFFERENCE = 300

    # Both the soap header and the application response have a response code. A failure in either
    # one is returned before a success. The code can be empty, which must not be treated as "00".
    #
    # @see Response#response_code
    def response_code
      response_status.first
    end

    # @see Response#response_text
    def response_text
      response_status.last
    end

    # @see Response#application_response
    def application_response
      super(namespace: soap_namespace)
    end

    # Extracts own signing certificate from the response
    #
    # @return [String] own signing certificate as string if it is found
    # @return [nil] if the certificate cannot be found
    def own_signing_certificate
      return unless certificate_command? && application_response

      node = xml_doc(application_response).at('xmlns|Certificate > xmlns|Certificate', xmlns: POP_XML_DATA)

      x509_certificate(decode(node.content)).to_s if node
    end

    # The digests cover the body only if the signature refers to it, so that is checked as well
    #
    # @see Response#hashes_match?
    def hashes_match?(options = {})
      body_is_signed? && super
    end

    # In certificate responses the issued certificate must always come from POP Pankki and be for
    # the key in the request. The soap's own certificate is checked whenever the soap is signed.
    #
    # @return [true] if certificate is trusted
    # @return [false] if certificate fails to verify
    def certificate_is_trusted?
      return false if certificate_command? && !issued_certificate_is_trusted?
      return true if unsigned_certificate_response?

      valid_and_issued_by_pop?(certificate) && !customer_certificate?(certificate)
    end

    private

      # @return [Array] response code and the text that belongs to it
      def response_status
        statuses = [
          [header_value('ResponseCode'), header_value('ResponseText')],
          [application_response_value('ResponseCode'), application_response_value('ResponseText')],
        ]
        statuses = statuses.select(&:first).map { |code, text| [code.rjust(2, '0'), text] }

        statuses.find { |code, _| !OK_CODES.include?(code) } || statuses.first || []
      end

      def certificate_command?
        CERTIFICATE_COMMANDS.include?(command)
      end

      def soap_namespace
        certificate_command? ? POP_PKI : BXD
      end

      def root_certificate
        environment == :test ? POP_TEST_CERTIFICATE : POP_ROOT_CERTIFICATE
      end

      def issued_certificate_is_trusted?
        return false if own_signing_certificate.blank?

        issued = x509_certificate(own_signing_certificate)
        valid_and_issued_by_pop?(issued) && matches_request?(issued)
      end

      def matches_request?(certificate)
        return false if @signing_csr.blank?

        OpenSSL::X509::Request.new(@signing_csr).public_key.to_der == certificate.public_key.to_der
      end

      def valid_and_issued_by_pop?(certificate)
        return false unless verify_certificate_against_root_certificate(certificate, root_certificate)

        now = Time.now
        certificate.not_before <= now + CLOCK_DIFFERENCE && certificate.not_after > now
      end

      # The same root certificate issues POP Pankki's own and its customers' certificates, and a
      # customer must not be able to sign responses. POP Pankki doesn't document the name of its own
      # certificate, but a customer's CN is always the customer id, which has only digits.
      def customer_certificate?(certificate)
        names = certificate.subject.to_a.select { |type, _| type == 'CN' }.map { |_, value| value }

        names.empty? || names.any? { |name| name.match?(/\A\d+\z/) }
      end

      def soap_body(document = doc)
        document.at_xpath('/env:Envelope/env:Body', env: ENVELOPE)
      end

      # Content outside the signed body must not be used
      #
      # @see Response#extract_application_response
      def extract_application_response(namespace)
        node = soap_body&.at('xmlns|ApplicationResponse', xmlns: namespace)
        decode(node.content) if node
      end

      # Checks that the verified signature refers to the body the content is read from. No other
      # element can have the same id, and there can't be references outside the signed part.
      def body_is_signed?
        document    = doc
        signed_info = document.at('xmlns|SignedInfo', xmlns: DSIG)
        id          = soap_body(document)&.attribute_with_ns('Id', OASIS_UTILITY)&.value
        return false if signed_info.nil? || id.blank?

        references = signed_info.css('xmlns|Reference', xmlns: DSIG)

        references.any? { |reference| reference['URI'] == "##{id}" } &&
          references.size == document.css('xmlns|Reference', xmlns: DSIG).size &&
          document.xpath('//*[@wsu:Id]', wsu: OASIS_UTILITY)
                  .one? { |node| node.attribute_with_ns('Id', OASIS_UTILITY).value == id }
      end

      # POP Pankki doesn't promise that certificate responses are signed
      def unsigned_certificate_response?
        certificate_command? && doc.at('xmlns|Signature', xmlns: DSIG).nil?
      end

      def validate_hashes
        super unless unsigned_certificate_response?
      end

      def verify_signature
        super unless unsigned_certificate_response?
      end

      def header_value(name)
        node = soap_body&.at("xmlns|#{name}", xmlns: soap_namespace)
        node.content.strip.presence if node
      end

      def application_response_value(name)
        return unless application_response

        node = xml_doc(application_response).at("xmlns|#{name}", xmlns: certificate_command? ? POP_XML_DATA : XML_DATA)
        node.content.strip.presence if node
      end
  end
end
