local parse_legacy_secrets = require("kong.plugins.jwt-keycloak.validators.legacy_secrets").parse_legacy_secrets

-- base64("hello") = "aGVsbG8="   base64("world") = "d29ybGQ="
local B64_HELLO = "aGVsbG8="
local B64_WORLD = "d29ybGQ="

describe("Validator", function()
  describe("for legacy secrets should", function()

    it("return nil for nil secret string", function()
      local result = parse_legacy_secrets(nil, false)
      assert.is_nil(result)
    end)

    it("return nil for empty string", function()
      local result = parse_legacy_secrets("", false)
      assert.is_nil(result)
    end)

    it("return nil for whitespace-only string", function()
      local result = parse_legacy_secrets("   ", false)
      assert.is_nil(result)
    end)

    it("parse a single plain secret", function()
      local result = parse_legacy_secrets("mysecret", false)
      assert.same({ "mysecret" }, result)
    end)

    it("parse multiple plain secrets separated by comma", function()
      local result = parse_legacy_secrets("secret1,secret2,secret3", false)
      assert.same({ "secret1", "secret2", "secret3" }, result)
    end)

    it("trim whitespace from each secret entry", function()
      local result = parse_legacy_secrets("  secret1  ,  secret2  ", false)
      assert.same({ "secret1", "secret2" }, result)
    end)

    it("skip empty entries between commas", function()
      local result = parse_legacy_secrets("secret1,,secret2", false)
      assert.same({ "secret1", "secret2" }, result)
    end)

    describe("with base64 decoding", function()

      it("decode a single base64 secret", function()
        local result = parse_legacy_secrets(B64_HELLO, true)
        assert.is_not_nil(result)
        assert.same({ "hello" }, result)
      end)

      it("decode multiple base64 secrets separated by comma", function()
        local result = parse_legacy_secrets(B64_HELLO .. "," .. B64_WORLD, true)
        assert.is_not_nil(result)
        assert.same({ "hello", "world" }, result)
      end)

      it("return nil and error message when a base64 entry is invalid", function()
        local result, err = parse_legacy_secrets("!!!not_valid_base64!!!", true)
        assert.is_nil(result)
        assert.is_not_nil(err)
        assert.equals("invalid base64 secret entry", err)
      end)

    end)

  end)
end)
