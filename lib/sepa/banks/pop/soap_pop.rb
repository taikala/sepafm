module Sepa
  # Contains POP Pankki specific soap building functionality. The service is Crosskey's PKI File
  # Transfer.
  module PopSoapRequest
    # @see SoapBuilder#soap_action
    def soap_action
      return "#{POP_PKI}/getCertificatein" unless STANDARD_COMMANDS.include?(@command)

      "http://bxd.fi/CorporateFileService/#{@command.to_s.camelize(:lower)}in"
    end

    private

      def set_receiver_id
        set_node @template, 'bxd|ReceiverId', 'POPFFI22'
      end

      def cert_ns
        POP_PKI
      end

      # The first certificate is requested with a transfer key and isn't signed. A renewal is signed
      # with the old certificate, both in the application request and in the soap.
      def build_certificate_request
        set_body_contents

        return add_timestamp_to_header unless @command == :renew_certificate

        process_header
        add_body_to_header
      end

      # Adds an unsigned timestamp to the header
      def add_timestamp_to_header
        security = @header_template.at('wsse|Security')
        security.element_children.each { |node| node.remove unless node.name == 'Timestamp' }
        security.at('wsu|Timestamp').remove_attribute('Id')
        security.remove_attribute('mustUnderstand')
        set_node(@header_template, 'wsu|Created', iso_time)
        set_node(@header_template, 'wsu|Expires', (Time.now.utc + 300).iso8601)

        @template.at('env|Header').add_child(security)
        @template
      end

      # The mustUnderstand attribute isn't part of what is signed, so removing it keeps the
      # signature valid
      def process_header
        super
        @header_template.at('wsse|Security').remove_attribute('mustUnderstand')
      end

      # Renewals follow Crosskey's description, which allows both SHA1 and SHA256
      def digest_method
        @command == :renew_certificate ? :sha256 : :sha1
      end
  end
end
