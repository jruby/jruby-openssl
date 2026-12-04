# frozen_string_literal: true
module JOpenSSL
  VERSION = '0.19.6.dev'
  BOUNCY_CASTLE_VERSION = '1.87'

  # @private
  BOUNCY_CASTLE_PATCH_VERSIONS = {}.freeze
  private_constant :BOUNCY_CASTLE_PATCH_VERSIONS

  # @private
  def self.version(artifact_id)
    BOUNCY_CASTLE_PATCH_VERSIONS.fetch(artifact_id, BOUNCY_CASTLE_VERSION)
  end
end
