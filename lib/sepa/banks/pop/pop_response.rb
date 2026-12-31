module Sepa
  # Handles POP Pankki specific response logic. Mainly certificate specific stuff.
  class PopResponse < Response
    CERTIFICATE_COMMANDS = %i(get_certificate renew_certificate).freeze

    # The code in the soap header can be empty, in which case the one in the application response is
    # used. An empty code must not be treated as "00".
    #
    # @see Response#response_code
    def response_code
      code = header_value('ResponseCode') || application_response_value('ResponseCode')
      code && code.rjust(2, '0')
    end

    # @see Response#response_text
    def response_text
      header_value('ResponseText') || application_response_value('ResponseText')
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

    # In certificate responses the issued certificate must always come from POP Pankki. The soap's
    # own certificate is checked whenever the soap is signed.
    #
    # @return [true] if certificate is trusted
    # @return [false] if certificate fails to verify
    def certificate_is_trusted?
      return false if certificate_command? && !issued_certificate_is_trusted?
      return true if unsigned_certificate_response?

      verify_certificate_against_root_certificate(certificate, root_certificate)
    end

    private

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
        issued = own_signing_certificate

        issued.present? && verify_certificate_against_root_certificate(x509_certificate(issued), root_certificate)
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
        node = doc.at("xmlns|#{name}", xmlns: soap_namespace)
        node.content.strip.presence if node
      end

      def application_response_value(name)
        return unless application_response

        node = xml_doc(application_response).at("xmlns|#{name}", xmlns: certificate_command? ? POP_XML_DATA : XML_DATA)
        node.content.strip.presence if node
      end
  end
end
